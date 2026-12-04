"""Bounded, persistent collection of projected Docker events."""

from contextlib import closing
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import time

from .docker import integer, mapping, text
from .server import BackendError

MAX_BATCH = 4096
NANOSECONDS = 10**9


def project(raw):
    row = mapping(raw)
    nanos = integer(row.get('timeNano')) or integer(row.get('time')) * NANOSECONDS
    kind = text(row.get('Type'))
    action = text(row.get('Action') or row.get('status'))
    # Docker includes the exec command after a colon in these actions.
    prefix = action.partition(':')[0]
    if prefix in ('exec_create', 'exec_start', 'exec_die'):
        action = prefix
    if not (0 < nanos <= 2**63 - 1 and re.fullmatch(r'[a-z_]{1,32}', kind)
            and re.fullmatch(r'[a-z][a-z0-9_.-]{0,63}', action)):
        return None
    actor = mapping(row.get('Actor'))
    actor_id = text(actor.get('ID')) or text(row.get('id'))
    name = text(mapping(actor.get('Attributes')).get('name')) or actor_id
    fingerprint = hashlib.sha256(json.dumps((nanos, kind, action, actor_id, name))
                                 .encode('ascii')).digest()
    return fingerprint, nanos, kind, action, name


class EventStore:
    def __init__(self, path, *, max_age=7 * 86400, max_rows=5000):
        if max_age < 1 or max_rows < 1:
            raise ValueError('event retention must be positive')
        self.path = Path(path)
        self.max_age = max_age
        self.max_rows = max_rows
        with closing(self.connect()) as db, db:
            db.executescript('''
                CREATE TABLE IF NOT EXISTS events (
                    fingerprint BLOB PRIMARY KEY NOT NULL,
                    nanos INTEGER NOT NULL,
                    type TEXT NOT NULL,
                    action TEXT NOT NULL,
                    name TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS event_order ON events (nanos DESC, fingerprint DESC);
                CREATE TABLE IF NOT EXISTS cursor (
                    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                    stamp INTEGER NOT NULL
                );
            ''')

    def connect(self):
        return sqlite3.connect(self.path, timeout=3)

    def prune(self, db, cutoff):
        db.execute('DELETE FROM events WHERE nanos < ?', (cutoff,))
        db.execute('''DELETE FROM events WHERE fingerprint IN (
            SELECT fingerprint FROM events ORDER BY nanos DESC, fingerprint DESC LIMIT -1 OFFSET ?
        )''', (self.max_rows,))

    def collect(self, docker, *, now=None):
        now = int(time.time()) if now is None else now
        oldest = max(0, now - self.max_age)
        cutoff = oldest * NANOSECONDS
        with closing(self.connect()) as db, db:
            self.prune(db, cutoff)
            saved = db.execute('SELECT stamp FROM cursor WHERE singleton = 1').fetchone()
        # Docker keeps only a finite replay buffer. Overlap one second to
        # cover interval edges within that buffer; inserts are idempotent.
        since = max(oldest, min(now, saved[0]) - 1) if saved else oldest
        batch = []
        deadline = time.monotonic() + 10
        with closing(docker.events(since, now)) as stream:
            for i, raw in enumerate(stream):
                if i >= MAX_BATCH or time.monotonic() > deadline:
                    raise BackendError('Docker event window exceeded its budget')
                row = project(raw)
                if row and cutoff <= row[1] < (now + 1) * NANOSECONDS:
                    batch.append(row)
        with closing(self.connect()) as db, db:
            db.executemany('INSERT OR IGNORE INTO events VALUES (?, ?, ?, ?, ?)', batch)
            self.prune(db, cutoff)
            db.execute('INSERT OR REPLACE INTO cursor VALUES (1, ?)', (now,))

    def items(self, *, now=None):
        now = int(time.time()) if now is None else now
        with closing(self.connect()) as db:
            rows = db.execute('''SELECT nanos, type, action, name FROM events WHERE nanos >= ?
                ORDER BY nanos DESC, fingerprint DESC LIMIT ?''',
                              ((now - self.max_age) * NANOSECONDS, self.max_rows))
            return [dict(time=nanos // NANOSECONDS, type=kind, action=action, name=name)
                    for nanos, kind, action, name in rows]

    def run(self, docker, stop):
        while not stop.is_set():
            try:
                self.collect(docker)
            except (BackendError, sqlite3.Error):
                # Retry without losing the last successful cursor or exposing daemon data.
                pass
            stop.wait(1)
