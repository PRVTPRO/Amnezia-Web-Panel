"""S3 migration utility: dry-run manifest, verified rollback bundle, idempotent apply."""

import hashlib
import io
import json
import os
import re
import shutil
import stat
import tarfile
import tempfile
import unittest

from managers.backup_permissions import (
    RealFs,
    apply_migration,
    build_remote_script,
    dry_run,
)


class FakeStat:
    def __init__(self, st, mode, uid, gid, nlink, file_type=None):
        self.st_mode = (file_type if file_type is not None else stat.S_IFMT(st.st_mode)) | (mode & 0o7777)
        self.st_uid = uid
        self.st_gid = gid
        self.st_size = st.st_size
        self.st_mtime = st.st_mtime
        self.st_mtime_ns = st.st_mtime_ns
        self.st_nlink = nlink
        self.st_ino = st.st_ino
        self.st_dev = st.st_dev


class ModeFs(RealFs):
    """Real temp files with POSIX mode/owner metadata tracked independently of the host OS."""

    def __init__(self):
        super().__init__()
        self.modes = {}
        self.uids = {}
        self.gids = {}
        self.nlinks = {}
        self.synthetic_links = {}
        self.chmod_calls = []
        self.fail_chmod = None

    @staticmethod
    def key(path):
        return os.path.normpath(os.path.abspath(path))

    def set_meta(self, path, mode, uid=0, gid=0, nlink=1):
        key = self.key(path)
        self.modes[key] = mode
        self.uids[key] = uid
        self.gids[key] = gid
        self.nlinks[key] = nlink

    def add_symlink(self, path, target='/etc/passwd'):
        key = self.key(path)
        self.synthetic_links[key] = target
        self.modes[key] = 0o777
        # Placeholder file is never followed by the engine.
        open(path, 'wb').close()

    def listdir(self, path):
        names = set(super().listdir(path))
        base = self.key(path)
        for link in self.synthetic_links:
            if self.key(os.path.dirname(link)) == base:
                names.add(os.path.basename(link))
        return sorted(names)

    def lstat(self, path):
        key = self.key(path)
        if key in self.synthetic_links:
            st = os.lstat(path)
            return FakeStat(st, 0o777, 0, 0, 1, file_type=stat.S_IFLNK)
        st = os.lstat(path)
        mode = self.modes.get(key, stat.S_IMODE(st.st_mode))
        return FakeStat(st, mode, self.uids.get(key, 0), self.gids.get(key, 0),
                        self.nlinks.get(key, st.st_nlink))

    def chmod(self, path, mode):
        key = self.key(path)
        self.chmod_calls.append((key, mode))
        if self.fail_chmod and self.fail_chmod(key, mode):
            raise OSError('injected chmod failure at %s' % os.path.basename(key))
        self.modes[key] = mode

    def tar_check(self, path):
        with tarfile.open(path, 'r:gz') as archive:
            archive.getmembers()
        return True


def write_archive(path, payload=b'canary-payload'):
    with tarfile.open(path, 'w:gz') as archive:
        info = tarfile.TarInfo('backup-info.json')
        info.size = len(payload)
        archive.addfile(info, io.BytesIO(payload))


def sha(path):
    with open(path, 'rb') as handle:
        return hashlib.sha256(handle.read()).hexdigest()


class MigrationTestCase(unittest.TestCase):
    def setUp(self):
        self.base = tempfile.mkdtemp(prefix='awp-s3-migration-')
        self.addCleanup(lambda: shutil.rmtree(self.base, ignore_errors=True))
        self.root = os.path.join(self.base, 'backups')
        self.rollback_base = os.path.join(self.base, 'rollback-bundles')
        os.makedirs(self.root)
        self.fs = ModeFs()
        self.fs.set_meta(self.root, 0o755)

    def proto(self, name, mode=0o755):
        path = os.path.join(self.root, name)
        os.makedirs(path, exist_ok=True)
        self.fs.set_meta(path, mode)
        return path

    def archive(self, proto, name, mode=0o644, payload=b'canary-payload'):
        proto_path = self.proto(proto) if not os.path.isdir(os.path.join(self.root, proto)) \
            else os.path.join(self.root, proto)
        path = os.path.join(proto_path, name)
        write_archive(path, payload)
        self.fs.set_meta(path, mode)
        return path


class MigrationTests(MigrationTestCase):
    def test_dry_run_manifest_and_apply_change_only_allowed_inodes(self):
        old = self.archive('awg', 'old.tar.gz', mode=0o644, payload=b'secret-canary-bytes')
        protected = self.archive('xray', 'keep.tar.gz', mode=0o600)
        self.fs.set_meta(os.path.join(self.root, 'xray'), 0o700)
        empty = self.proto('dns', mode=0o755)
        outside = os.path.join(self.base, 'unrelated.conf')
        with open(outside, 'w', encoding='utf-8') as handle:
            handle.write('keep me')
        self.fs.set_meta(outside, 0o644)

        before_sha = sha(old)
        before_mtime = os.stat(old).st_mtime_ns
        before_ino = os.stat(old).st_ino
        canary_sha = sha(protected)

        result = dry_run(self.root, fs=self.fs)
        self.assertEqual(result['status'], 'needs_migration', result)
        manifest = result['manifest']
        archives = {a['path']: a for a in manifest['archives']}
        self.assertIn('awg/old.tar.gz', archives)
        self.assertEqual(archives['awg/old.tar.gz']['sha256'], before_sha)
        self.assertEqual(archives['xray/keep.tar.gz']['sha256'], canary_sha)
        entries = {e['path']: e for e in manifest['entries']}
        for field in ('type', 'mode', 'uid', 'gid', 'size', 'mtime', 'nlink'):
            self.assertIn(field, entries['awg/old.tar.gz'])
        self.assertEqual(set(result['unsafe_dirs']), {'.', 'awg', 'dns'})
        self.assertEqual(result['unsafe_archives'], ['awg/old.tar.gz'])
        self.assertEqual(result['blockers'], [])

        applied = apply_migration(self.root, expected_manifest=manifest,
                                  rollback_base=self.rollback_base, fs=self.fs)
        self.assertEqual(applied['status'], 'migrated', applied)
        self.assertTrue(applied['all_protected'])
        self.assertEqual(applied['final_scan']['unsafe_dirs'], [])
        self.assertEqual(applied['final_scan']['unsafe_archives'], [])
        self.assertEqual(applied['archives_before'], 2)
        self.assertEqual(applied['archives_after'], 2)
        self.assertTrue(applied['sha256_verified'])
        self.assertTrue(applied['sample_tar_ok'])

        def mode(path):
            return self.fs.modes[ModeFs.key(path)] & 0o7777
        self.assertEqual(mode(self.root), 0o700)
        self.assertEqual(mode(os.path.join(self.root, 'awg')), 0o700)
        self.assertEqual(mode(empty), 0o700)
        self.assertEqual(mode(old), 0o600)
        self.assertEqual(mode(protected), 0o600)
        self.assertEqual(mode(outside), 0o644)
        self.assertEqual(sha(old), before_sha)
        self.assertEqual(os.stat(old).st_mtime_ns, before_mtime)
        self.assertEqual(os.stat(old).st_ino, before_ino)
        self.assertEqual(os.stat(outside).st_ino, os.stat(outside).st_ino)

        # Only root, the unsafe protocol dir and the unsafe archive were chmodded.
        changed = {os.path.relpath(path, self.root) for path, _ in self.fs.chmod_calls}
        self.assertEqual(changed, {'.', 'awg', 'dns', 'awg\\old.tar.gz' if os.sep == '\\' else 'awg/old.tar.gz'})

        bundle = applied['rollback_bundle']
        self.assertTrue(os.path.isdir(bundle))
        self.assertFalse(ModeFs.key(bundle).startswith(ModeFs.key(self.root) + os.sep))
        manifest_path = os.path.join(bundle, 'manifest.json')
        sha_path = os.path.join(bundle, 'manifest.sha256')
        rollback_path = os.path.join(bundle, 'rollback.sh')
        for path in (manifest_path, sha_path, rollback_path):
            self.assertTrue(os.path.exists(path), path)
        with open(manifest_path, 'rb') as handle:
            raw = handle.read()
        with open(sha_path, 'r', encoding='utf-8') as handle:
            stated = handle.read().split()[0]
        self.assertEqual(stated, hashlib.sha256(raw).hexdigest())
        rollback = json.loads(raw.decode('utf-8'))
        old_modes = {entry['path']: entry['old_mode'] for entry in rollback['entries']}
        self.assertEqual(old_modes['.'], 0o755)
        self.assertEqual(old_modes['awg'], 0o755)
        self.assertEqual(old_modes['awg/old.tar.gz'], 0o644)
        with open(rollback_path, 'r', encoding='utf-8') as handle:
            script = handle.read()
        self.assertIn('chmod 0755', script)
        self.assertIn('chmod 0644', script)
        self.assertIn('old.tar.gz', script)

        calls_before = len(self.fs.chmod_calls)
        second = apply_migration(self.root, expected_manifest=manifest,
                                 rollback_base=self.rollback_base, fs=self.fs)
        self.assertEqual(second['status'], 'unchanged', second)
        self.assertEqual(len(self.fs.chmod_calls), calls_before)
        self.assertIsNone(second.get('rollback_bundle'))
        self.assertEqual(os.stat(old).st_mtime_ns, before_mtime)
        clean = dry_run(self.root, fs=self.fs)
        self.assertEqual(clean['status'], 'clean', clean)

    def test_blockers_are_classified_and_never_chmodded(self):
        good = self.archive('awg', 'good.tar.gz', mode=0o644)
        link = os.path.join(self.root, 'awg', 'link.tar.gz')
        self.fs.add_symlink(link)
        hard = os.path.join(self.root, 'awg', 'hard.tar.gz')
        write_archive(hard)
        self.fs.set_meta(hard, 0o644, nlink=2)
        misplaced = os.path.join(self.root, 'rootfile.tar.gz')
        write_archive(misplaced)
        self.fs.set_meta(misplaced, 0o644)
        nested = os.path.join(self.root, 'awg', 'nested')
        os.makedirs(nested)
        self.fs.set_meta(nested, 0o755)
        unowned = self.archive('xray', 'unowned.tar.gz', mode=0o644)
        self.fs.set_meta(unowned, 0o644, uid=1234, gid=1234)

        result = dry_run(self.root, fs=self.fs)
        self.assertEqual(result['status'], 'blocked', result)
        self.assertIn('awg/link.tar.gz', result['symlinks'])
        self.assertIn('awg/hard.tar.gz', result['hardlinks'])
        self.assertIn('rootfile.tar.gz', result['misplaced'])
        self.assertIn('awg/nested', result['misplaced'])
        self.assertIn('xray/unowned.tar.gz', result['unusual_owners'])

        calls = []
        self.fs.chmod = lambda path, mode: calls.append((path, mode))
        applied = apply_migration(self.root, expected_manifest=result['manifest'],
                                  rollback_base=self.rollback_base, fs=self.fs)
        self.assertIn(applied['status'], ('blocked', 'error'))
        self.assertFalse(applied.get('all_protected'))
        self.assertEqual(calls, [])
        self.assertEqual(self.fs.modes[ModeFs.key(good)], 0o644)
        self.assertEqual(self.fs.modes[ModeFs.key(link)], 0o777)

    def test_missing_root_reports_absent_and_is_not_created(self):
        missing = os.path.join(self.base, 'no-backups-at-all')
        result = dry_run(missing, fs=self.fs)
        self.assertEqual(result['status'], 'absent')
        applied = apply_migration(missing, expected_manifest=result.get('manifest'),
                                  rollback_base=self.rollback_base, fs=self.fs)
        self.assertEqual(applied['status'], 'absent')
        self.assertEqual(applied.get('rollout_status'), 'no_backups')
        self.assertFalse(os.path.exists(missing))

    def test_failure_on_nth_archive_is_not_success_and_rerun_finishes(self):
        first = self.archive('awg', 'a.tar.gz', mode=0o644)
        second = self.archive('awg', 'b.tar.gz', mode=0o644)
        dry = dry_run(self.root, fs=self.fs)
        self.assertEqual(dry['status'], 'needs_migration')
        target = ModeFs.key(second)
        self.fs.fail_chmod = lambda path, mode: path == target
        failed = apply_migration(self.root, expected_manifest=dry['manifest'],
                                 rollback_base=self.rollback_base, fs=self.fs)
        self.assertEqual(failed['status'], 'error', failed)
        self.assertFalse(failed.get('all_protected'))
        self.assertTrue(failed.get('error'))
        self.assertNotIn(failed['status'], ('unchanged', 'migrated'))
        self.assertEqual(self.fs.modes[ModeFs.key(second)], 0o644)
        self.assertIsNotNone(failed.get('rollback_bundle'))
        manifest_path = os.path.join(failed['rollback_bundle'], 'manifest.json')
        with open(manifest_path, 'r', encoding='utf-8') as handle:
            rollback = json.load(handle)
        old_modes = {e['path']: e['old_mode'] for e in rollback['entries']}
        self.assertEqual(old_modes['awg/a.tar.gz'], 0o644)
        self.assertEqual(old_modes['awg/b.tar.gz'], 0o644)
        self.assertEqual(old_modes['.'], 0o755)

        self.fs.fail_chmod = None
        retried = apply_migration(self.root, expected_manifest=dry['manifest'],
                                  rollback_base=self.rollback_base, fs=self.fs)
        self.assertEqual(retried['status'], 'migrated', retried)
        self.assertTrue(retried['all_protected'])
        self.assertEqual(self.fs.modes[ModeFs.key(first)], 0o600)
        self.assertEqual(self.fs.modes[ModeFs.key(second)], 0o600)
        self.assertEqual(self.fs.modes[ModeFs.key(self.root)], 0o700)

    def test_new_valid_archive_between_dry_run_and_apply_is_closed(self):
        self.archive('awg', 'old.tar.gz', mode=0o644)
        dry = dry_run(self.root, fs=self.fs)
        new = os.path.join(self.root, 'awg', 'new.tar.gz')
        write_archive(new, b'new-valid')
        self.fs.set_meta(new, 0o644)
        new_sha = sha(new)
        applied = apply_migration(self.root, expected_manifest=dry['manifest'],
                                  rollback_base=self.rollback_base, fs=self.fs)
        self.assertEqual(applied['status'], 'migrated', applied)
        self.assertTrue(applied['all_protected'])
        self.assertEqual(self.fs.modes[ModeFs.key(new)], 0o600)
        final_archives = {a['path']: a for a in applied['final_archives']}
        self.assertEqual(final_archives['awg/new.tar.gz']['sha256'], new_sha)
        self.assertEqual(applied['final_scan']['unsafe_archives'], [])

    def test_truncated_new_archive_blocks_success_before_chmod(self):
        old = self.archive('awg', 'old.tar.gz', mode=0o644)
        dry = dry_run(self.root, fs=self.fs)
        broken = os.path.join(self.root, 'awg', 'broken.tar.gz')
        with open(broken, 'wb') as handle:
            handle.write(b'not a gzip stream')
        self.fs.set_meta(broken, 0o644)
        calls_before = list(self.fs.chmod_calls)
        applied = apply_migration(self.root, expected_manifest=dry['manifest'],
                                  rollback_base=self.rollback_base, fs=self.fs)
        self.assertEqual(applied['status'], 'error', applied)
        self.assertFalse(applied.get('all_protected'))
        self.assertNotIn('all archives are protected', json.dumps(applied).lower())
        self.assertEqual(self.fs.chmod_calls, calls_before)
        self.assertEqual(self.fs.modes[ModeFs.key(old)], 0o644)
        self.assertEqual(self.fs.modes[ModeFs.key(broken)], 0o644)

    def test_changed_or_missing_manifest_archive_aborts(self):
        old = self.archive('awg', 'old.tar.gz', mode=0o644)
        dry = dry_run(self.root, fs=self.fs)
        write_archive(old, b'different-bytes')
        applied = apply_migration(self.root, expected_manifest=dry['manifest'],
                                  rollback_base=self.rollback_base, fs=self.fs)
        self.assertEqual(applied['status'], 'error', applied)
        self.assertFalse(applied.get('all_protected'))
        self.assertEqual(self.fs.chmod_calls, [])
        self.assertEqual(self.fs.modes[ModeFs.key(old)], 0o644)

    def test_awg_container_state_scratch_is_classified_and_migrated(self):
        state_rel = 'amnezia-awg-20261218-010203'
        state_dir = os.path.join(self.root, state_rel)
        os.makedirs(state_dir)
        self.fs.set_meta(state_dir, 0o755)
        warp_dir = os.path.join(state_dir, 'warp')
        os.makedirs(warp_dir)
        self.fs.set_meta(warp_dir, 0o755)
        files = {
            state_rel + '/awg0.conf': os.path.join(state_dir, 'awg0.conf'),
            state_rel + '/clientsTable': os.path.join(state_dir, 'clientsTable'),
            state_rel + '/warp/account.toml': os.path.join(warp_dir, 'account.toml'),
        }
        for _rel, path in files.items():
            with open(path, 'w', encoding='utf-8') as handle:
                handle.write('peer-state')
            self.fs.set_meta(path, 0o644)

        dry = dry_run(self.root, fs=self.fs)
        self.assertEqual(dry['status'], 'needs_migration', dry)
        self.assertEqual(dry['blockers'], [])
        self.assertEqual(dry['state_backup_dirs'], [state_rel])
        self.assertEqual(set(dry['state_files']), set(files))
        self.assertEqual(set(dry['unsafe_state_files']), set(files))
        applied = apply_migration(self.root, expected_manifest=dry['manifest'],
                                  rollback_base=self.rollback_base, fs=self.fs)
        self.assertEqual(applied['status'], 'migrated', applied)
        self.assertTrue(applied['all_protected'])
        self.assertEqual(applied['final_scan']['unsafe_dirs'], [])
        self.assertEqual(applied['final_scan']['unsafe_state_files'], [])
        self.assertEqual(self.fs.modes[ModeFs.key(state_dir)], 0o700)
        self.assertEqual(self.fs.modes[ModeFs.key(warp_dir)], 0o700)
        for path in files.values():
            self.assertEqual(self.fs.modes[ModeFs.key(path)], 0o600)
        calls_before = len(self.fs.chmod_calls)
        second = apply_migration(self.root, expected_manifest=dry['manifest'],
                                 rollback_base=self.rollback_base, fs=self.fs)
        self.assertEqual(second['status'], 'unchanged', second)
        self.assertEqual(len(self.fs.chmod_calls), calls_before)
        with open(os.path.join(applied['rollback_bundle'], 'manifest.json'),
                  'r', encoding='utf-8') as handle:
            rollback = json.load(handle)
        old_modes = {entry['path']: entry['old_mode'] for entry in rollback['entries']}
        self.assertEqual(old_modes[state_rel + '/awg0.conf'], 0o644)
        self.assertEqual(old_modes[state_rel], 0o755)

    def test_symlink_inside_state_scratch_still_blocks(self):
        state_rel = 'amnezia-awg-20261218-010204'
        state_dir = os.path.join(self.root, state_rel)
        os.makedirs(state_dir)
        self.fs.set_meta(state_dir, 0o700)
        link = os.path.join(state_dir, 'escape')
        self.fs.add_symlink(link, '/etc/passwd')
        dry = dry_run(self.root, fs=self.fs)
        self.assertEqual(dry['status'], 'blocked', dry)
        self.assertIn(state_rel + '/escape', dry['symlinks'])
        self.assertEqual(self.fs.chmod_calls, [])

    def test_already_protected_host_is_clean_and_apply_is_unchanged(self):
        self.fs.set_meta(self.root, 0o700)
        proto = self.proto('awg', mode=0o700)
        archive = self.archive('awg', 'ready.tar.gz', mode=0o600)
        self.fs.set_meta(proto, 0o700)
        self.fs.set_meta(archive, 0o600)
        dry = dry_run(self.root, fs=self.fs)
        self.assertEqual(dry['status'], 'clean', dry)
        applied = apply_migration(self.root, expected_manifest=dry['manifest'],
                                  rollback_base=self.rollback_base, fs=self.fs)
        self.assertEqual(applied['status'], 'unchanged', applied)
        self.assertTrue(applied['all_protected'])
        self.assertIsNone(applied['rollback_bundle'])
        self.assertEqual(self.fs.chmod_calls, [])

    def test_unwritable_rollback_bundle_blocks_every_chmod(self):
        archive = self.archive('awg', 'old.tar.gz', mode=0o644)
        dry = dry_run(self.root, fs=self.fs)
        blocker = os.path.join(self.base, 'rollback-is-a-file')
        with open(blocker, 'w', encoding='utf-8') as handle:
            handle.write('x')
        applied = apply_migration(self.root, expected_manifest=dry['manifest'],
                                  rollback_base=blocker, fs=self.fs)
        self.assertEqual(applied['status'], 'error', applied)
        self.assertFalse(applied.get('all_protected'))
        self.assertIn('rollback_bundle', applied.get('error', ''))
        self.assertEqual(self.fs.chmod_calls, [])
        self.assertEqual(self.fs.modes[ModeFs.key(archive)], 0o644)

    def test_unicode_spaces_empty_protocol_and_remote_script_compiles(self):
        proto = self.proto('протокол с пробелом', mode=0o755)
        archive = os.path.join(proto, 'архив 1.tar.gz')
        write_archive(archive, b'unicode-canary')
        self.fs.set_meta(archive, 0o644)
        self.proto('empty', mode=0o700)
        dry = dry_run(self.root, fs=self.fs)
        self.assertEqual(dry['status'], 'needs_migration', dry)
        applied = apply_migration(self.root, expected_manifest=dry['manifest'],
                                  rollback_base=self.rollback_base, fs=self.fs)
        self.assertEqual(applied['status'], 'migrated', applied)
        self.assertEqual(self.fs.modes[ModeFs.key(archive)], 0o600)
        self.assertEqual(self.fs.modes[ModeFs.key(proto)], 0o700)

        for mode in ('dry_run', 'apply'):
            script = build_remote_script(mode, expected_manifest=dry['manifest'])
            self.assertIn('python3', script)
            self.assertIn('AWPBACKUP_S3_EOF', script)
            body = re.search(r"<<'AWPBACKUP_S3_EOF'\n(.*?)\nAWPBACKUP_S3_EOF", script, re.S)
            self.assertIsNotNone(body)
            compile(body.group(1), '<remote-s3-%s>' % mode, 'exec')


if __name__ == '__main__':
    unittest.main()
