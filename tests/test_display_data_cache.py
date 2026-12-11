"""T016: opt-in display cache (load_display_data_cached) invalidation.

For every in-process writer a primed cache must serve the NEW document
after the commit even when mtime_ns and size are forced back to the
primed values: invalidation comes from the per-path generation bump
(save_data after atomic_json; RecoveryStore.commit centrally), not stat.
"""
import io
import json
import os
import secrets
import tempfile
import threading
import unittest
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from fastapi import UploadFile

import app as panel
import peer_recovery


def base_doc(title='AAAA', subtitle='x' * 300, traffic_used=100):
    return {
        'servers': [{'uid': 'node-1', 'name': 'node', 'host': '192.0.2.10',
                     'ssh_port': 22, 'username': 'root', 'protocols': {}}],
        'users': [{'id': 'admin-id', 'username': 'admin', 'role': 'admin',
                   'enabled': True, 'traffic_used': traffic_used}],
        'user_connections': [],
        'settings': {'appearance': {'title': title, 'logo': 'X',
                                    'subtitle': subtitle}},
    }


class DisplayCacheTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self._data_file = panel.DATA_FILE
        panel.DATA_FILE = os.path.join(self.tmp.name, 'data.json')
        self.addCleanup(setattr, panel, 'DATA_FILE', self._data_file)
        panel.peer_lifecycle_lock.configure(panel.DATA_FILE)
        self.addCleanup(panel.peer_lifecycle_lock.configure, self._data_file)
        self._conn_monitor_started = panel._conn_monitor_started
        panel._conn_monitor_started = True
        self.addCleanup(setattr, panel, '_conn_monitor_started',
                        self._conn_monitor_started)
        ssh = mock.patch.object(panel, 'get_ssh',
                                side_effect=AssertionError('SSH forbidden'))
        ssh.start()
        self.addCleanup(ssh.stop)

    def write_raw(self, doc):
        Path(panel.DATA_FILE).write_text(json.dumps(doc), encoding='utf-8')

    def normalize(self):
        panel.save_data(panel.load_data())

    def stat(self):
        st = os.stat(panel.DATA_FILE)
        return st.st_atime_ns, st.st_mtime_ns, st.st_size

    def restore_stat(self, stat_tuple):
        os.utime(panel.DATA_FILE, ns=(stat_tuple[0], stat_tuple[1]))
        current = os.stat(panel.DATA_FILE)
        self.assertEqual(current.st_size, stat_tuple[2])
        self.assertEqual(current.st_mtime_ns, stat_tuple[1])

    def title(self, doc):
        return doc['settings']['appearance']['title']

    def commit_with_title(self, title):
        doc = panel.load_data()
        doc['settings']['appearance']['title'] = title
        before = Path(panel.DATA_FILE).read_bytes()
        result = panel.commit_finalize(
            panel.DATA_FILE, uuid.uuid4().hex, 'admin', 'test_kind',
            panel.recovery_digest({'title': title}), before, doc)
        self.assertEqual(result['status'], 'success')
        return result

    def prime_with_generation(self):
        """Normalized file carrying _recovery_generation, cache primed."""
        self.write_raw(base_doc())
        self.normalize()
        self.commit_with_title('AAAA')
        primed = panel.load_display_data_cached()
        self.assertEqual(self.title(primed), 'AAAA')
        return self.stat()

    def fit_size_to_stat(self, stat_tuple):
        """Make the file exactly the primed size again (subtitle slack or
        trailing-space padding), then restore the primed timestamps."""
        raw = Path(panel.DATA_FILE).read_bytes()
        delta = len(raw) - stat_tuple[2]
        if delta > 0:
            doc = json.loads(raw)
            subtitle = doc['settings']['appearance']['subtitle']
            self.assertGreaterEqual(len(subtitle), delta)
            trimmed = subtitle[:len(subtitle) - delta]
            doc['settings']['appearance']['subtitle'] = trimmed
            raw = json.dumps(doc, indent=2, ensure_ascii=False,
                             allow_nan=False).encode()
            delta = len(raw) - stat_tuple[2]
        if delta < 0:
            raw += b' ' * (-delta)
        Path(panel.DATA_FILE).write_bytes(raw)
        self.assertEqual(os.stat(panel.DATA_FILE).st_size, stat_tuple[2])
        self.restore_stat(stat_tuple)

    def test_save_data_invalidates_despite_identical_stat(self):
        self.write_raw(base_doc())
        self.normalize()
        primed = panel.load_display_data_cached()
        self.assertEqual(self.title(primed), 'AAAA')
        stat = self.stat()
        for title in ('BBBB', 'CCCC'):
            doc = panel.load_data()
            doc['settings']['appearance']['title'] = title
            panel.save_data(doc)
            self.restore_stat(stat)
            got = panel.load_display_data_cached()
            self.assertEqual(self.title(got), title)

    def test_commit_finalize_invalidates_despite_identical_stat(self):
        stat = self.prime_with_generation()
        self.commit_with_title('BBBB')
        self.restore_stat(stat)
        got = panel.load_display_data_cached()
        self.assertEqual(self.title(got), 'BBBB')

    def test_direct_recovery_commit_invalidates_despite_identical_stat(self):
        stat = self.prime_with_generation()
        doc = panel.load_data()
        doc['settings']['appearance']['title'] = 'BBBB'
        before = Path(panel.DATA_FILE).read_bytes()
        store = peer_recovery.RecoveryStore(panel.DATA_FILE)
        result = store.commit(
            uuid.uuid4().hex, 'admin', 'test_kind',
            panel.recovery_digest({'title': 'BBBB'}), before, doc)
        self.assertEqual(result['status'], 'success')
        self.restore_stat(stat)
        got = panel.load_display_data_cached()
        self.assertEqual(self.title(got), 'BBBB')

    def test_external_atomic_replace_with_new_mtime_is_seen(self):
        stat = self.prime_with_generation()
        doc = panel.load_data()
        doc['settings']['appearance']['title'] = 'ZZZZ'
        peer_recovery.atomic_json(panel.DATA_FILE, doc)
        os.utime(panel.DATA_FILE, ns=(stat[0], stat[1] + 5_000_000_000))
        got = panel.load_display_data_cached()
        self.assertEqual(self.title(got), 'ZZZZ')

    def test_load_data_stays_fresh_for_external_same_stat_rewrite(self):
        # Documented boundary (design §5): an external same-size,
        # same-mtime rewrite is invisible to the cache, but load_data()
        # keeps its always-fresh semantics.
        stat = self.prime_with_generation()
        doc = panel.load_data()
        doc['settings']['appearance']['title'] = 'BBBB'
        peer_recovery.atomic_json(panel.DATA_FILE, doc)
        self.restore_stat(stat)
        self.assertEqual(self.title(panel.load_data()), 'BBBB')

    def test_truncate_to_invalid_json_raises_never_serves_stale(self):
        self.prime_with_generation()
        Path(panel.DATA_FILE).write_bytes(b'{"servers": [')
        with self.assertRaises(ValueError):
            panel.load_display_data_cached()

    def test_missing_file_never_cached_as_old_or_empty(self):
        self.prime_with_generation()
        os.unlink(panel.DATA_FILE)
        got = panel.load_display_data_cached()
        self.assertEqual(got['servers'], [])
        self.assertNotEqual(self.title(got), 'AAAA')
        self.assertNotIn(os.path.abspath(panel.DATA_FILE),
                         peer_recovery._DISPLAY_CACHE)
        self.write_raw(base_doc(title='CCCC'))
        got = panel.load_display_data_cached()
        self.assertEqual(self.title(got), 'CCCC')

    def test_failed_stat_falls_back_to_fresh_read(self):
        stat = self.prime_with_generation()
        doc = panel.load_data()
        doc['settings']['appearance']['title'] = 'BBBB'
        peer_recovery.atomic_json(panel.DATA_FILE, doc)
        self.restore_stat(stat)
        with mock.patch('os.stat', side_effect=OSError('boom')):
            got = panel.load_display_data_cached()
        # Stale primed entry must not be served: stat failure forces a
        # fresh read. Its exact shape is platform-dependent (Windows
        # exists() bypasses the patched os.stat and re-reads 'BBBB';
        # POSIX exists() honors it and load_data() returns defaults) —
        # either way the primed 'AAAA' must never come back.
        self.assertNotEqual(self.title(got), 'AAAA')

    def test_returned_mutation_touches_neither_cache_nor_disk(self):
        self.prime_with_generation()
        before = Path(panel.DATA_FILE).read_bytes()
        hit = panel.load_display_data_cached()
        hit['settings']['appearance']['title'] = 'HACKED'
        hit['users'].append({'id': 'fake'})
        again = panel.load_display_data_cached()
        self.assertEqual(self.title(again), 'AAAA')
        self.assertEqual(len(again['users']), 1)
        self.assertEqual(Path(panel.DATA_FILE).read_bytes(), before)

    def test_generation_is_per_absolute_path(self):
        self.prime_with_generation()
        other = os.path.join(self.tmp.name, 'other.json')
        Path(other).write_text(json.dumps(base_doc()), encoding='utf-8')
        before_other = peer_recovery.display_generation(other)
        before_main = peer_recovery.display_generation(panel.DATA_FILE)
        doc = panel.load_data()
        doc['settings']['appearance']['title'] = 'BBBB'
        panel.save_data(doc)
        self.assertEqual(peer_recovery.display_generation(other), before_other)
        self.assertGreater(peer_recovery.display_generation(panel.DATA_FILE),
                           before_main)

    def test_parallel_readers_and_writer_never_see_partial_document(self):
        self.prime_with_generation()
        pairs = {('AAAA', 100), ('BBBB', 200)}
        violations = []
        barrier = threading.Barrier(5)

        def writer():
            barrier.wait(timeout=10)
            for i in range(60):
                doc = panel.load_data()
                title, traffic = ('AAAA', 100) if i % 2 == 0 else ('BBBB', 200)
                doc['settings']['appearance']['title'] = title
                doc['users'][0]['traffic_used'] = traffic
                panel.save_data(doc)

        def reader():
            barrier.wait(timeout=10)
            for _ in range(250):
                doc = panel.load_display_data_cached()
                pair = (self.title(doc), doc['users'][0]['traffic_used'])
                if pair not in pairs:
                    violations.append(pair)

        threads = [threading.Thread(target=writer)]
        threads += [threading.Thread(target=reader) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=180)
        self.assertFalse(any(t.is_alive() for t in threads))
        self.assertEqual(violations, [])

    def test_seal_migration_never_caches_plaintext(self):
        self.write_raw({
            'servers': [{'uid': 'n1', 'name': 'n', 'host': '192.0.2.1',
                         'username': 'root', 'password': 'secret123',
                         'private_key': '', 'protocols': {}}],
            'users': [], 'user_connections': []})
        for _ in range(3):
            doc = panel.load_display_data_cached()
            self.assertNotIn('secret123', json.dumps(doc))
            self.assertNotIn('password', doc['servers'][0])
        text = Path(panel.DATA_FILE).read_text(encoding='utf-8')
        self.assertNotIn('secret123', text)

    async def test_ordinary_restore_invalidates_despite_identical_stat(self):
        stat = self.prime_with_generation()
        backup = panel.load_data()
        backup['settings']['appearance']['title'] = 'BBBB'
        content = json.dumps(backup).encode()
        request = SimpleNamespace(headers={}, cookies={}, session={},
                                  base_url='http://testserver')
        with mock.patch.object(panel, '_backup_admin',
                               return_value={'id': 'admin-id'}):
            result = await panel.api_backup_restore(
                request,
                UploadFile(filename='backup.json', file=io.BytesIO(content)),
                operation_id=secrets.token_hex(16))
        self.assertEqual(result['status'], 'success',
                         getattr(result, 'body', result))
        self.fit_size_to_stat(stat)
        got = panel.load_display_data_cached()
        self.assertEqual(self.title(got), 'BBBB')

    async def test_orphan_recovery_invalidates_despite_identical_stat(self):
        doc = base_doc(title='AAAA')
        doc['settings']['appearance']['subtitle'] = 'x' * 2000
        doc['users'] = [{'id': 'u1x', 'username': 'target', 'role': 'user',
                         'enabled': True, 'traffic_used': 0}]
        doc['user_connections'] = [{
            'id': 'orphan1', 'user_id': 'gho', 'server_id': 0,
            'protocol': 'awg3', 'client_id': 'peer1', 'last_bytes': 0}]
        self.write_raw(doc)
        self.normalize()
        self.commit_with_title('AAAA')
        primed = panel.load_display_data_cached()
        self.assertEqual(self.title(primed), 'AAAA')
        stat = self.stat()
        peers = [{'clientId': 'peer1',
                  'userData': {'dataReceivedBytes': 3, 'dataSentBytes': 4}}]
        req = panel.OrphanRecoveryRequest(
            operation_id=uuid.uuid4().hex, connection_id='orphan1',
            expected_digest=panel.recovery_digest(panel.load_data()),
            expected_peer_digest=panel.recovery_digest(peers),
            mode='repair', target_user_id='u1x',
            confirmation='RESTORE OWNERSHIP; USAGE IS UNVERIFIED')
        request = SimpleNamespace(cookies={}, headers={}, session={},
                                  base_url='http://testserver')
        with mock.patch.object(panel, '_check_admin',
                               return_value={'id': 'admin-id', 'role': 'admin'}), \
             mock.patch.object(panel, '_read_orphan_peers', return_value=peers):
            result = await panel.api_orphan_recovery(request, req)
        self.assertEqual(result['status'], 'success',
                         getattr(result, 'body', result))
        self.fit_size_to_stat(stat)
        healed = panel.load_display_data_cached()
        conn = next(c for c in healed['user_connections'] if c['id'] == 'orphan1')
        self.assertEqual(conn['user_id'], 'u1x')

    async def test_warm_users_consumer_costs_one_physical_read(self):
        # Prime the display cache, then a full middleware+handler pass over
        # GET /users must pay only the fresh auth read (load_data count 1).
        self.write_raw(base_doc())
        self.normalize()
        panel.load_display_data_cached()
        original = panel.load_data
        calls = {'n': 0}

        def counting():
            calls['n'] += 1
            return original()

        request = SimpleNamespace(
            method='GET', url=SimpleNamespace(path='/users'),
            session={'user_id': 'admin-id'}, cookies={}, headers={},
            state=SimpleNamespace())

        async def call_next(req):
            return panel.users_page(req)

        with mock.patch.object(panel, 'load_data', counting):
            response = await panel.users_display_snapshot_middleware(
                request, call_next)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(calls['n'], 1)


    def test_writer_between_load_and_put_save_data_same_stat_not_cached(self):
        stat = self.prime_with_generation()
        peer_recovery.bump_display_generation(panel.DATA_FILE)
        original_load = panel.load_data

        def intervening_load():
            doc = original_load()
            writer_doc = original_load()
            writer_doc['settings']['appearance']['title'] = 'BBBB'
            panel.save_data(writer_doc)
            self.restore_stat(stat)
            return doc

        with mock.patch.object(panel, 'load_data', intervening_load):
            first = panel.load_display_data_cached()
        self.assertEqual(self.title(first), 'AAAA')
        second = panel.load_display_data_cached()
        self.assertEqual(self.title(second), 'BBBB')

    def test_writer_between_load_and_put_commit_same_stat_not_cached(self):
        stat = self.prime_with_generation()
        peer_recovery.bump_display_generation(panel.DATA_FILE)
        original_load = panel.load_data

        def intervening_load():
            doc = original_load()
            writer_doc = original_load()
            writer_doc['settings']['appearance']['title'] = 'BBBB'
            before = Path(panel.DATA_FILE).read_bytes()
            store = peer_recovery.RecoveryStore(panel.DATA_FILE)
            result = store.commit(
                uuid.uuid4().hex, 'admin', 'test_kind',
                panel.recovery_digest({'title': 'BBBB'}), before, writer_doc)
            self.assertEqual(result['status'], 'success')
            self.restore_stat(stat)
            return doc

        with mock.patch.object(panel, 'load_data', intervening_load):
            first = panel.load_display_data_cached()
        self.assertEqual(self.title(first), 'AAAA')
        second = panel.load_display_data_cached()
        self.assertEqual(self.title(second), 'BBBB')

    def test_cold_refill_storm_with_identical_stat_never_stale_after_writer(self):
        stat = self.prime_with_generation()
        peer_recovery.bump_display_generation(panel.DATA_FILE)
        pairs = {('AAAA', 100), ('BBBB', 200)}
        violations = []
        errors = []
        barrier = threading.Barrier(5)

        def writer():
            try:
                barrier.wait(timeout=10)
                for i in range(60):
                    doc = panel.load_data()
                    title, traffic = ('AAAA', 100) if i % 2 == 0 else ('BBBB', 200)
                    doc['settings']['appearance']['title'] = title
                    doc['users'][0]['traffic_used'] = traffic
                    panel.save_data(doc)
                    self.restore_stat(stat)
            except Exception as exc:  # noqa: BLE001 - collected for assert below
                errors.append(exc)

        def reader():
            try:
                barrier.wait(timeout=10)
                for _ in range(250):
                    doc = panel.load_display_data_cached()
                    pair = (self.title(doc), doc['users'][0]['traffic_used'])
                    if pair not in pairs:
                        violations.append(pair)
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=writer)]
        threads += [threading.Thread(target=reader) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=180)
        self.assertFalse(any(t.is_alive() for t in threads))
        self.assertEqual(errors, [])
        self.assertEqual(violations, [])
        self.assertEqual(self.title(panel.load_display_data_cached()), 'BBBB')


    def test_writer_between_load_and_put_save_data_same_stat_not_cached(self):
        # Regression (review HIGH): a save_data writer landing between the
        # refill load_data() and display_cache_put, with mtime/size forced
        # back to the primed values, must not let the stale in-flight
        # document be stored under the writer's new generation.
        stat_tuple = self.prime_with_generation()
        peer_recovery.bump_display_generation(panel.DATA_FILE)
        original = panel.load_data

        def intervening_load():
            doc = original()
            writer_doc = original()
            writer_doc['settings']['appearance']['title'] = 'BBBB'
            panel.save_data(writer_doc)
            self.restore_stat(stat_tuple)
            return doc

        with mock.patch.object(panel, 'load_data', intervening_load):
            first = panel.load_display_data_cached()
        self.assertEqual(self.title(first), 'AAAA')
        second = panel.load_display_data_cached()
        self.assertEqual(self.title(second), 'BBBB')

    def test_writer_between_load_and_put_commit_same_stat_not_cached(self):
        # Same race with a RecoveryStore.commit writer between load and put.
        stat_tuple = self.prime_with_generation()
        peer_recovery.bump_display_generation(panel.DATA_FILE)
        original = panel.load_data

        def intervening_load():
            doc = original()
            writer_doc = original()
            writer_doc['settings']['appearance']['title'] = 'BBBB'
            before = Path(panel.DATA_FILE).read_bytes()
            store = peer_recovery.RecoveryStore(panel.DATA_FILE)
            result = store.commit(
                uuid.uuid4().hex, 'admin', 'test_kind',
                panel.recovery_digest({'title': 'BBBB'}), before, writer_doc)
            self.assertEqual(result['status'], 'success')
            self.restore_stat(stat_tuple)
            return doc

        with mock.patch.object(panel, 'load_data', intervening_load):
            first = panel.load_display_data_cached()
        self.assertEqual(self.title(first), 'AAAA')
        second = panel.load_display_data_cached()
        self.assertEqual(self.title(second), 'BBBB')

    def test_parallel_cold_refill_with_identical_stat_never_stale_after_writer(self):
        # Storm coverage for the refill race: readers refill a cold cache
        # while the writer rewrites with mtime/size forced identical.
        stat_tuple = self.prime_with_generation()
        peer_recovery.bump_display_generation(panel.DATA_FILE)
        pairs = {('AAAA', 100), ('BBBB', 200)}
        violations = []
        last_title = {}
        barrier = threading.Barrier(5)

        def writer():
            barrier.wait(timeout=10)
            for i in range(40):
                title, traffic = ('AAAA', 100) if i % 2 == 0 else ('BBBB', 200)
                doc = panel.load_data()
                doc['settings']['appearance']['title'] = title
                doc['users'][0]['traffic_used'] = traffic
                panel.save_data(doc)
                self.restore_stat(stat_tuple)
                last_title['t'] = title

        def reader():
            barrier.wait(timeout=10)
            for _ in range(200):
                doc = panel.load_display_data_cached()
                pair = (self.title(doc), doc['users'][0]['traffic_used'])
                if pair not in pairs:
                    violations.append(pair)

        threads = [threading.Thread(target=writer)]
        threads += [threading.Thread(target=reader) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=180)
        self.assertFalse(any(t.is_alive() for t in threads))
        self.assertEqual(violations, [])
        final = panel.load_display_data_cached()
        self.assertEqual(self.title(final), last_title['t'])


    def test_commit_holds_state_file_lock_across_data_replace(self):
        # Review MEDIUM: RecoveryStore.commit must hold STATE_FILE_LOCK
        # across check+replace+bump itself, so a save_data writer cannot
        # interleave between the before-hash check and the replacement
        # when the caller did not take the lock.
        self.prime_with_generation()
        op_id = uuid.uuid4().hex
        commit_doc = panel.load_data()
        commit_doc['settings']['appearance']['title'] = 'CCCC'
        before = Path(panel.DATA_FILE).read_bytes()
        entered = threading.Event()
        release = threading.Event()
        original_atomic = peer_recovery.atomic_bytes

        def pausing_atomic_bytes(path, raw):
            if str(path) == str(panel.DATA_FILE) and not entered.is_set():
                entered.set()
                release.wait(timeout=10)
            return original_atomic(path, raw)

        commit_errors = []

        def run_commit():
            try:
                panel.commit_finalize(
                    panel.DATA_FILE, op_id, 'admin', 'test_kind',
                    panel.recovery_digest({'title': 'CCCC'}),
                    before, commit_doc)
            except Exception as exc:  # noqa: BLE001 - asserted below
                commit_errors.append(exc)

        writer_done = threading.Event()
        writer_errors = []

        def run_writer():
            try:
                doc = panel.load_data()
                doc['settings']['appearance']['title'] = 'BBBB'
                doc[peer_recovery.GENERATION] = op_id
                panel.save_data(doc)
            except Exception as exc:  # noqa: BLE001 - asserted below
                writer_errors.append(exc)
            finally:
                writer_done.set()

        with mock.patch.object(peer_recovery, 'atomic_bytes', pausing_atomic_bytes):
            commit_thread = threading.Thread(target=run_commit)
            commit_thread.start()
            self.assertTrue(entered.wait(timeout=10))
            writer_thread = threading.Thread(target=run_writer)
            writer_thread.start()
            self.assertFalse(
                writer_done.wait(timeout=1.0),
                'save_data writer interleaved inside commit replace window')
            release.set()
            commit_thread.join(timeout=30)
            writer_thread.join(timeout=30)
        self.assertFalse(commit_thread.is_alive())
        self.assertFalse(writer_thread.is_alive())
        self.assertEqual(commit_errors, [])
        self.assertEqual(writer_errors, [])
        self.assertEqual(self.title(panel.load_data()), 'BBBB')
        self.assertEqual(self.title(panel.load_display_data_cached()), 'BBBB')


    def test_commit_holds_state_file_lock_across_data_replace(self):
        # Review MEDIUM: RecoveryStore.commit must hold STATE_FILE_LOCK
        # across the before-check, data replace and generation bump, so a
        # concurrent save_data writer cannot interleave in that window.
        self.prime_with_generation()
        op_id = uuid.uuid4().hex
        commit_doc = panel.load_data()
        commit_doc['settings']['appearance']['title'] = 'CCCC'
        before = Path(panel.DATA_FILE).read_bytes()
        writer_doc = panel.load_data()
        writer_doc['settings']['appearance']['title'] = 'BBBB'
        writer_doc[peer_recovery.GENERATION] = op_id
        entered = threading.Event()
        release = threading.Event()
        original_atomic_bytes = peer_recovery.atomic_bytes

        def pausing_atomic_bytes(path, data):
            if str(path) == str(panel.DATA_FILE) and not entered.is_set():
                entered.set()
                release.wait(timeout=10)
            return original_atomic_bytes(path, data)

        store = peer_recovery.RecoveryStore(panel.DATA_FILE)
        commit_errors = []

        def run_commit():
            try:
                result = store.commit(
                    op_id, 'admin', 'test_kind',
                    panel.recovery_digest({'title': 'CCCC'}), before, commit_doc)
                self.assertEqual(result['status'], 'success')
            except Exception as exc:  # noqa: BLE001 - asserted below
                commit_errors.append(exc)

        writer_errors = []
        writer_done = threading.Event()

        def run_writer():
            try:
                panel.save_data(writer_doc)
            except Exception as exc:  # noqa: BLE001
                writer_errors.append(exc)
            finally:
                writer_done.set()

        with mock.patch.object(peer_recovery, 'atomic_bytes', pausing_atomic_bytes):
            commit_thread = threading.Thread(target=run_commit)
            commit_thread.start()
            self.assertTrue(entered.wait(timeout=5))
            writer_thread = threading.Thread(target=run_writer)
            writer_thread.start()
            blocked = not writer_done.wait(timeout=1.0)
            release.set()
            commit_thread.join(timeout=10)
            writer_thread.join(timeout=10)
        self.assertTrue(
            blocked,
            'save_data completed while commit held no STATE_FILE_LOCK')
        self.assertEqual(commit_errors, [])
        self.assertEqual(writer_errors, [])
        self.assertEqual(self.title(panel.load_data()), 'BBBB')


    def test_registry_prunes_entries_for_missing_files(self):
        paths = []
        for i in range(10):
            path = Path(self.tmp.name) / f'prune-{i}.json'
            path.write_text(json.dumps(base_doc(title=f'T{i:03d}')),
                            encoding='utf-8')
            paths.append(path)
        for path in paths[:9]:
            st = os.stat(path)
            self.assertTrue(peer_recovery.display_cache_put(
                str(path), {'x': 1}, st.st_mtime_ns, st.st_size,
                peer_recovery.display_generation(str(path))))
        first_key = os.path.abspath(str(paths[0]))
        self.assertIn(first_key, peer_recovery._DISPLAY_CACHE)
        paths[0].unlink()
        st = os.stat(paths[9])
        self.assertTrue(peer_recovery.display_cache_put(
            str(paths[9]), {'x': 2}, st.st_mtime_ns, st.st_size,
            peer_recovery.display_generation(str(paths[9]))))
        self.assertNotIn(first_key, peer_recovery._DISPLAY_CACHE)
        self.assertIsNone(peer_recovery.display_cache_get(str(paths[0])))


    def test_registry_prunes_entries_for_missing_files(self):
        paths = []
        for i in range(10):
            p = Path(self.tmp.name) / f'cache{i}.json'
            p.write_text(json.dumps({'i': i}), encoding='utf-8')
            paths.append(p)
        for p in paths:
            st = os.stat(p)
            self.assertTrue(peer_recovery.display_cache_put(
                str(p), {'i': 1}, st.st_mtime_ns, st.st_size,
                peer_recovery.display_generation(str(p))))
        first = os.path.abspath(str(paths[0]))
        self.assertIn(first, peer_recovery._DISPLAY_CACHE)
        paths[0].unlink()
        extra = Path(self.tmp.name) / 'cache-extra.json'
        extra.write_text('{}', encoding='utf-8')
        st = os.stat(extra)
        self.assertTrue(peer_recovery.display_cache_put(
            str(extra), {'i': 99}, st.st_mtime_ns, st.st_size,
            peer_recovery.display_generation(str(extra))))
        self.assertNotIn(first, peer_recovery._DISPLAY_CACHE)
        self.assertIsNone(peer_recovery.display_cache_get(str(paths[0])))


if __name__ == '__main__':
    unittest.main()


