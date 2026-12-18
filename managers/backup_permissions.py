"""Private protocol backup permission scan/migration core.

The same stdlib-only module is embedded as a self-contained remote script by
scripts/migrate_backup_permissions.py, and is executable locally against an
injected filesystem adapter for fixture tests.
"""

import base64
import hashlib
import json
import os
import re
import shlex
import stat
import tarfile
import time
import uuid

BACKUP_ROOT = '/opt/amnezia/backups'
ROLLBACK_BASE = '/var/backups/amnezia-web-panel/backup-permissions'
MODE_DIR = 0o700
MODE_ARCHIVE = 0o600
MODE_STATE_FILE = 0o600
ARCHIVE_SUFFIX = '.tar.gz'
# AWGManager._backup_container_state snapshots /opt/amnezia/awg into
# /opt/amnezia/backups/<container>-YYYYmmdd-HHMMSS. These are peer-state
# directories, not protocol archive directories; they hold config/key files
# that must also land at 0700 dirs / 0600 files.
STATE_BACKUP_DIR_RE = re.compile(r'^amnezia-[A-Za-z0-9_.-]+-\d{8}-\d{6}$')
MAX_PASSES = 6
HEREDOC = 'AWPBACKUP_S3_EOF'


class RealFs:
    """Filesystem adapter with lstat-only metadata and no symlink following."""

    def key(self, path):
        return os.path.normpath(os.path.abspath(path))

    def exists(self, path):
        try:
            os.lstat(path)
            return True
        except FileNotFoundError:
            return False

    def lstat(self, path):
        return os.lstat(path)

    def listdir(self, path):
        return sorted(os.listdir(path))

    def join(self, root, rel):
        if rel in ('', '.'):
            return root
        return os.path.join(root, *rel.split('/'))

    def read_bytes(self, path, limit=64 * 1024 * 1024):
        with open(path, 'rb') as handle:
            data = handle.read(limit + 1)
        if len(data) > limit:
            raise OSError('file is too large to read back safely')
        return data

    def write_file(self, path, data, mode):
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, 'O_BINARY'):
            flags |= os.O_BINARY
        fd = os.open(path, flags, mode)
        try:
            view = memoryview(data)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError('short write')
                view = view[written:]
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            os.chmod(path, mode)
        except OSError:
            pass

    def make_dirs(self, path, mode=0o700):
        os.makedirs(path, mode=mode, exist_ok=True)

    def chmod(self, path, mode):
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode):
            raise OSError('refusing to chmod a symlink')
        os.chmod(path, mode)

    def sha256_file(self, path):
        flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)
        if hasattr(os, 'O_BINARY'):
            flags |= os.O_BINARY
        fd = os.open(path, flags)
        digest = hashlib.sha256()
        try:
            while True:
                chunk = os.read(fd, 1024 * 1024)
                if not chunk:
                    break
                digest.update(chunk)
        finally:
            os.close(fd)
        return digest.hexdigest()

    def tar_check(self, path):
        if not os.path.isfile(path):
            raise OSError('archive is not a regular file')
        with tarfile.open(path, 'r:gz') as archive:
            for _member in archive:
                pass
        return True


def canonical_json(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=True)


def manifest_sha256(manifest):
    return hashlib.sha256(canonical_json(manifest).encode('utf-8')).hexdigest()


def _mtime_ns(st):
    value = getattr(st, 'st_mtime_ns', None)
    if value is not None:
        return int(value)
    return int(float(getattr(st, 'st_mtime', 0.0)) * 1_000_000_000)


def _entry(rel, st, kind, digest=None):
    entry = {
        'path': rel,
        'type': kind,
        'mode': stat.S_IMODE(st.st_mode),
        'uid': int(st.st_uid),
        'gid': int(st.st_gid),
        'size': int(st.st_size),
        'mtime': _mtime_ns(st),
        'nlink': int(st.st_nlink),
    }
    if digest is not None:
        entry['sha256'] = digest
    return entry


def _hash_regular(fs, path):
    return fs.sha256_file(path)


def scan_tree(root, fs=None):
    """Scan BACKUP_ROOT layout without following symlinks.

    Expected layout: root (depth 0) -> protocol directories (depth 1) ->
    regular *.tar.gz archives (depth 2), plus known AWG container-state
    snapshot directories (amnezia-*-YYYYmmdd-HHMMSS) whose regular files and
    nested directories are classified separately. Anything else is reported
    as a blocker and never modified automatically.
    """
    fs = fs or RealFs()
    root = os.path.abspath(root)
    blockers = []
    entries = []
    archives = []
    state_backup_dirs = []
    state_files = []
    symlinks = []
    hardlinks = []
    misplaced = []
    unusual_owners = []
    unsafe_dirs = []
    unsafe_archives = []
    unsafe_state_files = []

    try:
        root_st = fs.lstat(root)
    except FileNotFoundError:
        return {
            'exists': False, 'root': root, 'entries': [], 'archives': [],
            'state_backup_dirs': [], 'state_files': [],
            'blockers': [], 'symlinks': [], 'hardlinks': [], 'misplaced': [],
            'unusual_owners': [], 'unsafe_dirs': [], 'unsafe_archives': [],
            'unsafe_state_files': [],
            'counts': {'entries': 0, 'archives': 0, 'dirs': 0,
                       'protocol_dirs': 0, 'state_backup_dirs': 0,
                       'state_files': 0, 'symlinks': 0, 'hardlinks': 0,
                       'misplaced': 0, 'unusual_owners': 0},
        }

    def block(rel, kind, detail=''):
        blockers.append({'path': rel, 'kind': kind, 'detail': detail})

    if stat.S_ISLNK(root_st.st_mode):
        block('.', 'root_symlink', 'backup root itself is a symlink')
        return _scan_result(root, entries, archives, blockers, symlinks,
                            hardlinks, misplaced, unusual_owners,
                            unsafe_dirs, unsafe_archives, state_backup_dirs,
                            state_files, unsafe_state_files, exists=True)
    if not stat.S_ISDIR(root_st.st_mode):
        block('.', 'root_not_directory', 'backup root is not a directory')
        return _scan_result(root, entries, archives, blockers, symlinks,
                            hardlinks, misplaced, unusual_owners,
                            unsafe_dirs, unsafe_archives, state_backup_dirs,
                            state_files, unsafe_state_files, exists=True)

    root_uid, root_gid = int(root_st.st_uid), int(root_st.st_gid)
    allowed_uids = {0, root_uid}
    allowed_gids = {0, root_gid}

    entries.append(_entry('.', root_st, 'dir'))
    if stat.S_IMODE(root_st.st_mode) != MODE_DIR:
        unsafe_dirs.append('.')

    def check_owner(rel, st):
        if int(st.st_uid) not in allowed_uids or int(st.st_gid) not in allowed_gids:
            unusual_owners.append(rel)
            block(rel, 'unusual_owner',
                  'owner %s:%s is neither root nor the backup root owner'
                  % (st.st_uid, st.st_gid))

    def add_archive(rel, st, path):
        digest = _hash_regular(fs, path)
        entry = _entry(rel, st, 'file', digest=digest)
        entries.append(entry)
        archives.append({
            'path': rel, 'sha256': digest, 'size': entry['size'],
            'mtime': entry['mtime'], 'mode': entry['mode'],
            'uid': entry['uid'], 'gid': entry['gid'], 'nlink': entry['nlink'],
        })
        return entry

    def scan_state_children(parent_rel, parent_path):
        for child in fs.listdir(parent_path):
            child_rel = parent_rel + '/' + child
            child_path = fs.join(root, child_rel)
            try:
                cst = fs.lstat(child_path)
            except FileNotFoundError:
                continue
            cmode = stat.S_IMODE(cst.st_mode)
            if stat.S_ISLNK(cst.st_mode):
                entries.append(_entry(child_rel, cst, 'symlink'))
                symlinks.append(child_rel)
                block(child_rel, 'symlink', 'symlink is not followed')
                check_owner(child_rel, cst)
                continue
            if stat.S_ISDIR(cst.st_mode):
                entries.append(_entry(child_rel, cst, 'dir'))
                if cmode != MODE_DIR:
                    unsafe_dirs.append(child_rel)
                check_owner(child_rel, cst)
                scan_state_children(child_rel, child_path)
                continue
            if not stat.S_ISREG(cst.st_mode):
                entries.append(_entry(child_rel, cst, 'other'))
                block(child_rel, 'special_file',
                      'not a regular state backup file')
                check_owner(child_rel, cst)
                continue
            if int(cst.st_nlink) > 1:
                hardlinks.append(child_rel)
                block(child_rel, 'hardlink', 'nlink > 1')
            entries.append(_entry(child_rel, cst, 'file'))
            state_files.append(child_rel)
            if cmode != MODE_STATE_FILE:
                unsafe_state_files.append(child_rel)
            check_owner(child_rel, cst)

    for name in fs.listdir(root):
        rel = name
        path = fs.join(root, rel)
        try:
            st = fs.lstat(path)
        except FileNotFoundError:
            continue
        mode = stat.S_IMODE(st.st_mode)
        if stat.S_ISLNK(st.st_mode):
            entries.append(_entry(rel, st, 'symlink'))
            symlinks.append(rel)
            block(rel, 'symlink', 'symlink is not followed')
            check_owner(rel, st)
            continue
        if not stat.S_ISDIR(st.st_mode):
            if stat.S_ISREG(st.st_mode):
                if name.endswith(ARCHIVE_SUFFIX):
                    add_archive(rel, st, path)
                else:
                    entries.append(_entry(rel, st, 'file'))
            else:
                entries.append(_entry(rel, st, 'other'))
            misplaced.append(rel)
            block(rel, 'outside_expected_depth',
                  'expected a protocol directory at depth 1')
            check_owner(rel, st)
            continue
        entries.append(_entry(rel, st, 'dir'))
        if mode != MODE_DIR:
            unsafe_dirs.append(rel)
        check_owner(rel, st)
        if STATE_BACKUP_DIR_RE.match(name):
            state_backup_dirs.append(rel)
            scan_state_children(rel, path)
            continue
        for child in fs.listdir(path):
            child_rel = name + '/' + child
            child_path = fs.join(root, child_rel)
            try:
                cst = fs.lstat(child_path)
            except FileNotFoundError:
                continue
            cmode = stat.S_IMODE(cst.st_mode)
            if stat.S_ISLNK(cst.st_mode):
                entries.append(_entry(child_rel, cst, 'symlink'))
                symlinks.append(child_rel)
                block(child_rel, 'symlink', 'symlink is not followed')
                check_owner(child_rel, cst)
                continue
            if stat.S_ISDIR(cst.st_mode):
                entries.append(_entry(child_rel, cst, 'dir'))
                misplaced.append(child_rel)
                block(child_rel, 'outside_expected_depth',
                      'nested directory is deeper than the protocol layout')
                check_owner(child_rel, cst)
                continue
            if not stat.S_ISREG(cst.st_mode):
                entries.append(_entry(child_rel, cst, 'other'))
                stat_name = 'special_file'
                block(child_rel, stat_name, 'not a regular archive')
                check_owner(child_rel, cst)
                continue
            if int(cst.st_nlink) > 1:
                hardlinks.append(child_rel)
                block(child_rel, 'hardlink', 'nlink > 1')
            if child.endswith(ARCHIVE_SUFFIX):
                add_archive(child_rel, cst, child_path)
                if cmode != MODE_ARCHIVE:
                    unsafe_archives.append(child_rel)
            else:
                entries.append(_entry(child_rel, cst, 'file'))
                misplaced.append(child_rel)
                block(child_rel, 'unexpected_file',
                      'regular file is not a *.tar.gz archive')
            check_owner(child_rel, cst)

    entries.sort(key=lambda item: item['path'])
    archives.sort(key=lambda item: item['path'])
    for listing in (state_backup_dirs, state_files, symlinks, hardlinks,
                    misplaced, unusual_owners, unsafe_dirs, unsafe_archives,
                    unsafe_state_files):
        listing.sort()
    return _scan_result(root, entries, archives, blockers, symlinks,
                        hardlinks, misplaced, unusual_owners,
                        unsafe_dirs, unsafe_archives, state_backup_dirs,
                        state_files, unsafe_state_files, exists=True)


def _scan_result(root, entries, archives, blockers, symlinks, hardlinks,
                 misplaced, unusual_owners, unsafe_dirs, unsafe_archives,
                 state_backup_dirs, state_files, unsafe_state_files, exists):
    return {
        'exists': exists,
        'root': root,
        'entries': entries,
        'archives': archives,
        'state_backup_dirs': state_backup_dirs,
        'state_files': state_files,
        'blockers': blockers,
        'symlinks': symlinks,
        'hardlinks': hardlinks,
        'misplaced': misplaced,
        'unusual_owners': unusual_owners,
        'unsafe_dirs': unsafe_dirs,
        'unsafe_archives': unsafe_archives,
        'unsafe_state_files': unsafe_state_files,
        'counts': {
            'entries': len(entries),
            'archives': len(archives),
            'dirs': sum(1 for item in entries if item['type'] == 'dir'),
            'protocol_dirs': max(0, sum(1 for item in entries
                                        if item['type'] == 'dir') - 1),
            'state_backup_dirs': len(state_backup_dirs),
            'state_files': len(state_files),
            'symlinks': len(symlinks),
            'hardlinks': len(hardlinks),
            'misplaced': len(misplaced),
            'unusual_owners': len(unusual_owners),
        },
    }


def _manifest_from_scan(scan):
    return {
        'version': 1,
        'root': scan['root'],
        'entries': scan['entries'],
        'archives': scan['archives'],
        'state_backup_dirs': scan['state_backup_dirs'],
        'state_files': scan['state_files'],
        'blockers': scan['blockers'],
        'symlinks': scan['symlinks'],
        'hardlinks': scan['hardlinks'],
        'misplaced': scan['misplaced'],
        'unusual_owners': scan['unusual_owners'],
        'unsafe_state_files': scan['unsafe_state_files'],
        'counts': scan['counts'],
    }


def _final_scan_summary(scan):
    return {
        'exists': scan['exists'],
        'unsafe_dirs': scan['unsafe_dirs'],
        'unsafe_archives': scan['unsafe_archives'],
        'unsafe_state_files': scan['unsafe_state_files'],
        'blockers': scan['blockers'],
        'symlinks': scan['symlinks'],
        'hardlinks': scan['hardlinks'],
        'misplaced': scan['misplaced'],
        'unusual_owners': scan['unusual_owners'],
        'state_backup_dirs': scan['state_backup_dirs'],
        'state_files': scan['state_files'],
        'counts': scan['counts'],
        'archives': [{'path': a['path'], 'sha256': a['sha256']}
                     for a in scan['archives']],
    }


def dry_run(root, fs=None):
    fs = fs or RealFs()
    root = os.path.abspath(root)
    scan = scan_tree(root, fs)
    if not scan['exists']:
        return {
            'status': 'absent',
            'rollout_status': 'no_backups',
            'root': root,
            'manifest': None,
            'manifest_sha256': None,
            'blockers': [],
            'state_backup_dirs': [], 'state_files': [],
            'symlinks': [], 'hardlinks': [], 'misplaced': [],
            'unusual_owners': [],
            'unsafe_dirs': [], 'unsafe_archives': [],
            'unsafe_state_files': [],
            'counts': scan['counts'],
        }
    manifest = _manifest_from_scan(scan)
    if scan['blockers']:
        status = 'blocked'
    elif (scan['unsafe_dirs'] or scan['unsafe_archives']
          or scan['unsafe_state_files']):
        status = 'needs_migration'
    else:
        status = 'clean'
    return {
        'status': status,
        'root': root,
        'manifest': manifest,
        'manifest_sha256': manifest_sha256(manifest),
        'blockers': scan['blockers'],
        'state_backup_dirs': scan['state_backup_dirs'],
        'state_files': scan['state_files'],
        'symlinks': scan['symlinks'],
        'hardlinks': scan['hardlinks'],
        'misplaced': scan['misplaced'],
        'unusual_owners': scan['unusual_owners'],
        'unsafe_dirs': scan['unsafe_dirs'],
        'unsafe_archives': scan['unsafe_archives'],
        'unsafe_state_files': scan['unsafe_state_files'],
        'counts': scan['counts'],
        'archives': [{'path': a['path'], 'sha256': a['sha256']}
                     for a in scan['archives']],
    }


def _error_result(root, status, error, **extra):
    result = {
        'status': status,
        'root': root,
        'all_protected': False,
        'error': error,
    }
    result.update(extra)
    return result


def _create_rollback_bundle(root, pending, rollback_base, fs, now=None):
    """Write and read back manifest + sha256 + rollback script before chmod."""
    base = rollback_base or ROLLBACK_BASE
    stamp = time.strftime('%Y%m%dT%H%M%SZ', time.gmtime(now))
    bundle_dir = fs.join(base, 'run-%s-%s' % (stamp, uuid.uuid4().hex[:8]))
    entries = []
    script_lines = [
        '#!/bin/sh',
        '# Generated by backup permission migration. Restores original modes only.',
        'set -eu',
    ]
    for rel, new_mode, old_mode, kind in pending:
        entries.append({
            'path': rel,
            'type': kind,
            'old_mode': int(old_mode),
            'new_mode': int(new_mode),
        })
        abs_path = fs.join(root, rel)
        script_lines.append('chmod %04o -- %s' % (int(old_mode), shlex.quote(abs_path)))
    rollback_manifest = {
        'version': 1,
        'root': root,
        'created_at_utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(now)),
        'entries': entries,
    }
    manifest_bytes = json.dumps(
        rollback_manifest, sort_keys=True, indent=2, ensure_ascii=True
    ).encode('utf-8')
    digest = hashlib.sha256(manifest_bytes).hexdigest()
    script_bytes = ('\n'.join(script_lines) + '\n').encode('utf-8')
    try:
        fs.make_dirs(base, 0o700)
        fs.make_dirs(bundle_dir, 0o700)
        manifest_path = fs.join(bundle_dir, 'manifest.json')
        sha_path = fs.join(bundle_dir, 'manifest.sha256')
        script_path = fs.join(bundle_dir, 'rollback.sh')
        fs.write_file(manifest_path, manifest_bytes, 0o600)
        fs.write_file(sha_path, ('%s  manifest.json\n' % digest).encode('utf-8'), 0o600)
        fs.write_file(script_path, script_bytes, 0o700)
    except Exception as exc:
        return None, None, 'rollback_bundle_write_failed: %s' % exc

    try:
        read_manifest = fs.read_bytes(manifest_path)
        read_sha = fs.read_bytes(sha_path).decode('utf-8', errors='strict')
        read_script = fs.read_bytes(script_path)
        if hashlib.sha256(read_manifest).hexdigest() != digest:
            raise ValueError('manifest checksum mismatch')
        if not read_sha.strip() or read_sha.split()[0] != digest:
            raise ValueError('manifest.sha256 mismatch')
        parsed = json.loads(read_manifest.decode('utf-8'))
        if len(parsed.get('entries') or []) != len(entries):
            raise ValueError('manifest entry count mismatch')
        for rel, _new_mode, _old_mode, _kind in pending:
            if fs.join(root, rel).encode('utf-8') not in read_script:
                raise ValueError('rollback script is missing %s' % rel)
        if not read_script.startswith(b'#!/bin/sh'):
            raise ValueError('rollback script is not readable')
    except Exception as exc:
        return None, None, 'rollback_bundle_verify_failed: %s' % exc
    return bundle_dir, digest, None


def _pending_changes(entries, protected_file_paths):
    pending = []
    for entry in entries:
        rel = entry['path']
        if entry['type'] == 'dir' and entry['mode'] != MODE_DIR:
            pending.append((rel, MODE_DIR, entry['mode'], 'dir'))
        elif entry['type'] == 'file' and rel in protected_file_paths \
                and entry['mode'] != MODE_ARCHIVE:
            pending.append((rel, MODE_ARCHIVE, entry['mode'], 'file'))
    pending.sort(key=lambda item: (0 if item[3] == 'dir' else 1, item[0]))
    return pending


def apply_migration(root, expected_manifest=None, rollback_base=None, fs=None,
                    max_passes=MAX_PASSES, now=None):
    """Apply 0700/0600 to the classified layout, verify hashes, report status."""
    fs = fs or RealFs()
    root = os.path.abspath(root)
    if isinstance(expected_manifest, dict) and 'manifest' in expected_manifest:
        expected_manifest = expected_manifest.get('manifest')

    before = scan_tree(root, fs)
    if not before['exists']:
        return {
            'status': 'absent',
            'rollout_status': 'no_backups',
            'root': root,
            'all_protected': False,
            'manifest': None,
        }
    if before['blockers']:
        return _error_result(root, 'blocked', 'blockers_present',
                             blockers=before['blockers'],
                             symlinks=before['symlinks'],
                             hardlinks=before['hardlinks'],
                             misplaced=before['misplaced'],
                             unusual_owners=before['unusual_owners'])
    if expected_manifest is not None:
        if expected_manifest.get('blockers'):
            return _error_result(root, 'blocked', 'dry_run_had_blockers',
                                 blockers=expected_manifest.get('blockers'))
        expected_root = expected_manifest.get('root')
        if expected_root and os.path.abspath(expected_root) != root:
            return _error_result(root, 'error', 'manifest_root_mismatch',
                                 expected_root=expected_root)

    before_archives = {a['path']: a['sha256'] for a in before['archives']}
    expected_archives = {}
    if expected_manifest is not None:
        expected_archives = {a['path']: a['sha256']
                             for a in expected_manifest.get('archives') or []}
        current = dict(before_archives)
        missing = sorted(path for path in expected_archives if path not in current)
        changed_since = sorted(path for path, digest in expected_archives.items()
                               if path in current and current[path] != digest)
        if missing or changed_since:
            return _error_result(
                root, 'error', 'archive_changed_since_dry_run',
                missing_archives=missing,
                changed_archives=changed_since,
                archives_before=len(before_archives),
            )
        new_paths = sorted(path for path in current if path not in expected_archives)
    else:
        expected_archives = dict(before_archives)
        new_paths = []

    # Validate every archive that appeared after dry-run before touching modes.
    for rel in new_paths:
        try:
            fs.tar_check(fs.join(root, rel))
        except Exception as exc:
            return _error_result(
                root, 'error', 'invalid_new_archive: %s' % exc,
                failed_path=rel,
                archives_before=len(before_archives),
            )

    initial_hashes = dict(before_archives)
    initial_files = set(initial_hashes) | set(before['state_files'])
    pending_initial = _pending_changes(before['entries'], initial_files)
    bundle_dir = None
    rollback_sha = None
    if pending_initial:
        bundle_dir, rollback_sha, bundle_error = _create_rollback_bundle(
            root, pending_initial, rollback_base, fs, now=now)
        if bundle_error:
            return _error_result(root, 'error', bundle_error,
                                 rollback_bundle=None,
                                 archives_before=len(before_archives))

    changed = []
    final_scan = None
    for _pass in range(max(1, int(max_passes))):
        scan = scan_tree(root, fs)
        if not scan['exists']:
            return _error_result(root, 'error', 'root_disappeared_during_apply',
                                 rollback_bundle=bundle_dir,
                                 rollback_manifest_sha256=rollback_sha,
                                 changed=changed)
        if scan['blockers']:
            return _error_result(root, 'error', 'blocker_appeared_during_apply',
                                 blockers=scan['blockers'],
                                 rollback_bundle=bundle_dir,
                                 rollback_manifest_sha256=rollback_sha,
                                 changed=changed)
        scan_archives = {a['path']: a['sha256'] for a in scan['archives']}
        for rel, digest in list(initial_hashes.items()):
            if scan_archives.get(rel) != digest:
                return _error_result(
                    root, 'error', 'archive_changed_during_apply',
                    failed_path=rel, rollback_bundle=bundle_dir,
                    rollback_manifest_sha256=rollback_sha, changed=changed,
                    final_scan=_final_scan_summary(scan))
        for rel in sorted(path for path in scan_archives if path not in initial_hashes):
            try:
                fs.tar_check(fs.join(root, rel))
            except Exception as exc:
                return _error_result(
                    root, 'error', 'invalid_new_archive: %s' % exc,
                    failed_path=rel, rollback_bundle=bundle_dir,
                    rollback_manifest_sha256=rollback_sha, changed=changed)
            initial_hashes[rel] = scan_archives[rel]

        protected_files = set(scan_archives) | set(scan.get('state_files') or [])
        pending = _pending_changes(scan['entries'], protected_files)
        if not pending:
            final_scan = scan
            break
        if bundle_dir is None:
            # The tree was clean at scan start, but a new insecure object
            # appeared before the final pass: still record rollback first.
            bundle_dir, rollback_sha, bundle_error = _create_rollback_bundle(
                root, pending, rollback_base, fs, now=now)
            if bundle_error:
                return _error_result(root, 'error', bundle_error,
                                     rollback_bundle=None,
                                     archives_before=len(before_archives))
        for rel, target_mode, old_mode, kind in pending:
            path = fs.join(root, rel)
            try:
                st = fs.lstat(path)
                if stat.S_ISLNK(st.st_mode):
                    raise OSError('refusing to chmod symlink')
                if kind == 'dir' and not stat.S_ISDIR(st.st_mode):
                    raise OSError('expected a directory')
                if kind == 'file' and not stat.S_ISREG(st.st_mode):
                    raise OSError('expected a regular file')
                current_mode = stat.S_IMODE(st.st_mode)
                if current_mode != target_mode:
                    fs.chmod(path, target_mode)
                    changed.append({
                        'path': rel, 'old_mode': current_mode,
                        'new_mode': target_mode,
                    })
            except Exception as exc:
                return _error_result(
                    root, 'error', 'chmod_failed: %s' % exc,
                    failed_path=rel, rollback_bundle=bundle_dir,
                    rollback_manifest_sha256=rollback_sha, changed=changed,
                    archives_before=len(before_archives),
                )
    if final_scan is None:
        return _error_result(root, 'error', 'tree_did_not_stabilize',
                             rollback_bundle=bundle_dir,
                             rollback_manifest_sha256=rollback_sha,
                             changed=changed)

    final_hashes = {a['path']: a['sha256'] for a in final_scan['archives']}
    if len(final_hashes) < len(before_archives) or any(
            final_hashes.get(rel) != digest
            for rel, digest in initial_hashes.items()):
        return _error_result(
            root, 'error', 'archive_verification_failed',
            rollback_bundle=bundle_dir,
            rollback_manifest_sha256=rollback_sha, changed=changed,
            final_scan=_final_scan_summary(final_scan))
    sample = sorted(final_hashes)[0] if final_hashes else None
    if sample:
        try:
            fs.tar_check(fs.join(root, sample))
        except Exception as exc:
            return _error_result(
                root, 'error', 'sample_archive_invalid: %s' % exc,
                failed_path=sample, rollback_bundle=bundle_dir,
                rollback_manifest_sha256=rollback_sha, changed=changed,
                final_scan=_final_scan_summary(final_scan))
    if (final_scan['unsafe_dirs'] or final_scan['unsafe_archives']
            or final_scan['unsafe_state_files']):
        return _error_result(
            root, 'error', 'unsafe_permissions_remain',
            rollback_bundle=bundle_dir,
            rollback_manifest_sha256=rollback_sha, changed=changed,
            final_scan=_final_scan_summary(final_scan))

    final_manifest = _manifest_from_scan(final_scan)
    return {
        'status': 'migrated' if changed else 'unchanged',
        'root': root,
        'all_protected': True,
        'rollback_bundle': bundle_dir,
        'rollback_manifest_sha256': rollback_sha,
        'dry_run_manifest_sha256': (manifest_sha256(expected_manifest)
                                    if expected_manifest is not None else None),
        'final_manifest_sha256': manifest_sha256(final_manifest),
        'archives_before': len(before_archives),
        'archives_after': len(final_hashes),
        'sha256_verified': True,
        'sample_tar_ok': True,
        'sample_archive': sample,
        'final_scan': _final_scan_summary(final_scan),
        'final_archives': [{'path': path, 'sha256': final_hashes[path]}
                           for path in sorted(final_hashes)],
        'changed': changed,
        'error': None,
    }


def build_remote_script(mode, expected_manifest=None, root=None,
                        rollback_base=None):
    """Build one self-contained bash/python script for a single remote stage."""
    if mode not in ('dry_run', 'apply'):
        raise ValueError('Unknown migration mode: %r' % (mode,))
    source_path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                               'backup_permissions.py')
    with open(source_path, 'r', encoding='utf-8') as handle:
        source = handle.read()
    payload = {
        'mode': mode,
        'root': root or BACKUP_ROOT,
        'rollback_base': rollback_base or ROLLBACK_BASE,
    }
    if mode == 'apply':
        payload['manifest'] = expected_manifest
    encoded = base64.b64encode(
        json.dumps(payload, sort_keys=True, ensure_ascii=True).encode('utf-8')
    ).decode('ascii')
    dispatch = (
        "\nimport base64 as _b64\n"
        "import json as _json\n"
        "_payload = _json.loads(_b64.b64decode(" + repr(encoded) + ").decode('utf-8'))\n"
        "_fs = RealFs()\n"
        "try:\n"
        "    if _payload['mode'] == 'dry_run':\n"
        "        _result = dry_run(_payload['root'], fs=_fs)\n"
        "    else:\n"
        "        _result = apply_migration(_payload['root'], "
        "expected_manifest=_payload.get('manifest'), "
        "rollback_base=_payload.get('rollback_base'), fs=_fs)\n"
        "except Exception as _exc:\n"
        "    _result = {'status': 'error', 'all_protected': False, "
        "'error': '%s: %s' % (type(_exc).__name__, _exc)}\n"
        "print(_json.dumps(_result, sort_keys=True))\n"
    )
    python_source = source + dispatch
    wrapper = (
        "#!/bin/bash\n"
        "set -u\n"
        "if ! command -v python3 >/dev/null 2>&1; then\n"
        "  printf '%s\\n' '{\"status\":\"error\",\"error\":\"python3_missing\"}' >&2\n"
        "  exit 127\n"
        "fi\n"
        "exec python3 - <<'" + HEREDOC + "'\n"
    )
    return wrapper + python_source + "\n" + HEREDOC + "\n"
