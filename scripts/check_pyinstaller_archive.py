"""Verify that a PyInstaller one-file binary bundles the RKN payload.

Usage: python scripts/check_pyinstaller_archive.py <binary> [payload-dir]

PyInstaller puts bundled data inside the one-file archive, which is
extracted to _MEI* at runtime. The panel reads RKN scripts from
``dirname(__file__)/scripts/rknblock``, so every file from the local payload
directory must be present under ``scripts/rknblock/`` in the archive.
"""
from __future__ import annotations

import ast
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_PAYLOAD_DIR = ROOT / 'scripts' / 'rknblock'
ARCHIVE_PREFIX = 'scripts/rknblock'


def archive_entries(listing):
    """Return normalized archive paths from ``pyi-archive_viewer -l -b`` output.

    Also accepts the detailed ``-l`` format (lines ending with a quoted,
    comma-separated path) so the checker is easy to test with both listings.
    """
    entries = set()
    for line in listing.splitlines():
        stripped = line.strip()
        if not stripped or stripped.endswith(':'):
            continue
        if stripped.startswith("'") and stripped.endswith("'"):
            try:
                name = ast.literal_eval(stripped)
            except (SyntaxError, ValueError):
                continue
            if isinstance(name, str):
                entries.add(name.replace('\\', '/'))
            continue
        if re.match(r'^\d+,\s', stripped):
            token = stripped.rsplit(', ', 1)[-1].strip()
            if len(token) >= 2 and token[0] == "'" and token[-1] == "'":
                try:
                    name = ast.literal_eval(token)
                except (SyntaxError, ValueError):
                    continue
                if isinstance(name, str):
                    entries.add(name.replace('\\', '/'))
            continue
        entries.add(stripped.replace('\\', '/'))
    return entries


def required_entries(payload_dir):
    payload_dir = Path(payload_dir)
    names = sorted(path.name for path in payload_dir.iterdir() if path.is_file())
    if not names:
        raise ValueError(f'no payload files in {payload_dir}')
    return {f'{ARCHIVE_PREFIX}/{name}' for name in names}


def missing_entries(listing, payload_dir):
    return sorted(required_entries(payload_dir) - archive_entries(listing))


def read_archive_listing(binary):
    cmd = [
        sys.executable, '-X', 'utf8', '-m',
        'PyInstaller.utils.cliutils.archive_viewer', '-l', '-b', str(binary),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        raise RuntimeError(f'pyi-archive_viewer failed ({proc.returncode}): {detail}')
    return proc.stdout


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if not argv:
        print('usage: check_pyinstaller_archive.py <binary> [payload-dir]',
              file=sys.stderr)
        return 2
    binary = Path(argv[0])
    if not binary.is_file():
        print(f'ERROR: binary not found: {binary}', file=sys.stderr)
        return 3
    payload_dir = Path(argv[1]) if len(argv) > 1 else DEFAULT_PAYLOAD_DIR
    try:
        listing = read_archive_listing(binary)
        required = required_entries(payload_dir)
        missing = sorted(required - archive_entries(listing))
    except Exception as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        return 1
    if missing:
        print('ERROR: missing from PyInstaller archive: ' + ', '.join(missing),
              file=sys.stderr)
        return 1
    print(f'OK: {len(required)} RKN payload files found in {binary.name}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
