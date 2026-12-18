"""S3 regressions: private protocol backups, private staging and root-only uploads."""

import ast
import io
import json
import os
import shlex
import tarfile
import tempfile
import unittest
from contextlib import contextmanager
from unittest.mock import MagicMock, patch

import app as panel
from managers.awg_manager import AWGManager
from managers.backup_manager import BackupManager
from managers.ssh_manager import SSHManager


def make_archive(protocol='awg', directory=None):
    directory = directory or tempfile.mkdtemp(prefix='awp-s3-archive-')
    path = os.path.join(directory, 'backup.tar.gz')
    with tarfile.open(path, 'w:gz') as archive:
        info = json.dumps({
            'protocol': protocol,
            'container': 'amnezia-' + protocol,
            'backup_format': BackupManager.BACKUP_FORMAT,
        }).encode('utf-8')
        member = tarfile.TarInfo('backup-info.json')
        member.size = len(info)
        archive.addfile(member, io.BytesIO(info))
    return path


class ScriptSSH:
    """Records every remote command/script and answers success."""

    def __init__(self, script_out='/opt/amnezia/backups/awg/awg-20260101T000000Z.tar.gz'):
        self.scripts = []
        self.sudo = []
        self.commands = []
        self.script_out = script_out

    def run_sudo_script(self, script, timeout=120):
        self.scripts.append(script)
        return (self.script_out, '', 0)

    def run_sudo_command(self, command, timeout=60):
        self.sudo.append(command)
        return ('', '', 1 if command.startswith('test -f ') else 0)

    def run_command(self, command, timeout=60):
        self.commands.append(command)
        return ('', '', 0)

    @contextmanager
    def private_staging(self, sudo_cleanup=False):
        path = self._make_private_temp_dir()
        try:
            yield path
        finally:
            try:
                self.run_sudo_command('rm -rf -- ' + path)
            except Exception:
                pass


class BackupDirectoryModeTests(unittest.TestCase):
    def test_list_backups_makes_root_and_protocol_directories_private(self):
        ssh = ScriptSSH()
        result = BackupManager(ssh).list_backups('awg')
        self.assertEqual(result['status'], 'success')
        command = ssh.sudo[0]
        self.assertIn('0700', command)
        self.assertIn('chmod', command)
        self.assertIn('/opt/amnezia/backups', command)
        self.assertIn('/opt/amnezia/backups/awg', command)

    def test_create_backup_sets_directories_private_and_publishes_private_archive(self):
        ssh = ScriptSSH()
        result = BackupManager(ssh).create_backup('awg', 'amnezia-awg')
        self.assertEqual(result['status'], 'success')
        script = ssh.scripts[0]
        self.assertIn('umask 077', script)
        self.assertIn('chmod 0700', script)
        self.assertIn('/opt/amnezia/backups', script)
        # The archive is made root-only before it is moved into the backup dir.
        chmod_pos = script.index('chmod 0600')
        mv_pos = script.index('mv --', chmod_pos - 400) if 'mv --' in script else -1
        self.assertGreaterEqual(mv_pos, 0, 'archive must be published with mv after chmod 0600')
        self.assertLess(chmod_pos, mv_pos)

    def test_upload_backup_uses_private_staging_and_0600_before_move(self):
        staging = '/tmp/amnezia-private.UPLOAD123'
        ssh = ScriptSSH()
        ssh._make_private_temp_dir = lambda: staging
        ssh.remote_identity = lambda: ('1000', '1000')
        put_calls = []
        chmods = []

        class SFTP:
            def put(self, local, remote):
                put_calls.append((local, remote))

        @contextmanager
        def sftp_transfer(*args, **kwargs):
            yield SFTP()

        ssh.sftp_transfer = sftp_transfer
        # Track chmod of the staged file before mv.
        def run_command(command, timeout=60):
            ssh.commands.append(command)
            if command.startswith('chmod 0600'):
                chmods.append(command)
            return ('', '', 0)
        ssh.run_command = run_command

        path = make_archive('awg')
        try:
            result = BackupManager(ssh).upload_backup('awg', 'awg-20260101T000000Z.tar.gz', path)
        finally:
            os.remove(path)
            os.rmdir(os.path.dirname(path))
        self.assertEqual(result['status'], 'success', result)
        self.assertEqual(len(put_calls), 1)
        self.assertTrue(put_calls[0][1].startswith(staging + '/'))
        joined = '\n'.join(ssh.sudo + ssh.commands)
        self.assertNotIn('/tmp/_amnz_', joined)
        self.assertTrue(chmods, 'staged upload must be chmod 0600')
        staged_path = put_calls[0][1]
        self.assertTrue(chmods[0].endswith(staged_path))
        move = next(c for c in ssh.sudo if 'mv --' in c)
        self.assertIn(staged_path, move)
        self.assertIn('0700', move)
        self.assertGreaterEqual(len([c for c in ssh.commands + ssh.sudo
                                     if c.startswith('rm -rf -- ' + staging)]), 1)

    def test_upload_backup_cleans_private_staging_on_sftp_failure(self):
        staging = '/tmp/amnezia-private.UPLOADFAIL'
        ssh = ScriptSSH()
        ssh._make_private_temp_dir = lambda: staging

        class SFTP:
            def put(self, local, remote):
                raise OSError('sftp broken')

        @contextmanager
        def sftp_transfer(*args, **kwargs):
            yield SFTP()

        ssh.sftp_transfer = sftp_transfer
        path = make_archive('awg')
        try:
            result = BackupManager(ssh).upload_backup('awg', 'awg-20260101T000000Z.tar.gz', path)
        finally:
            os.remove(path)
            os.rmdir(os.path.dirname(path))
        self.assertEqual(result['status'], 'error')
        self.assertTrue(any(('rm -rf -- ' + staging) in c for c in ssh.commands + ssh.sudo))
        self.assertFalse(any('mv --' in c for c in ssh.sudo))

    def test_upload_backup_chmod_failure_aborts_before_move(self):
        staging = '/tmp/amnezia-private.UPLOADCHMOD'
        ssh = ScriptSSH()
        ssh._make_private_temp_dir = lambda: staging
        ssh.run_command = lambda command, timeout=60: (ssh.commands.append(command), ('', '', 1))[1]

        class SFTP:
            def put(self, local, remote):
                pass

        @contextmanager
        def sftp_transfer(*args, **kwargs):
            yield SFTP()

        ssh.sftp_transfer = sftp_transfer
        path = make_archive('awg')
        try:
            result = BackupManager(ssh).upload_backup('awg', 'awg-20260101T000000Z.tar.gz', path)
        finally:
            os.remove(path)
            os.rmdir(os.path.dirname(path))
        self.assertEqual(result['status'], 'error')
        self.assertFalse(any('mv --' in c for c in ssh.sudo))
        self.assertTrue(any(('rm -rf -- ' + staging) in c for c in ssh.commands + ssh.sudo))


class AwgContainerStateBackupTests(unittest.TestCase):
    def test_container_state_backup_is_created_private(self):
        ssh = ScriptSSH()
        results = []
        ok = AWGManager(ssh)._backup_container_state('amnezia-awg', results)
        self.assertTrue(ok)
        command = ssh.sudo[0]
        self.assertIn('umask 077', command)
        self.assertIn('mkdir -p -m 0700 -- /opt/amnezia/backups', command)
        self.assertIn('chmod 0700 -- /opt/amnezia/backups', command)
        self.assertIn('docker cp', command)
        self.assertIn(':/opt/amnezia/awg', command)
        self.assertIn('-type d -exec chmod 0700', command)
        self.assertIn('-type f -exec chmod 0600', command)
        self.assertTrue(any('Peer state backed up to /opt/amnezia/backups/amnezia-awg-'
                            in item for item in results))


class ValidateStagingTests(unittest.TestCase):
    def make_ssh(self, staging='/tmp/amnezia-private.VALIDATE1'):
        ssh = ScriptSSH()
        ssh._make_private_temp_dir = lambda: staging
        ssh.remote_identity = lambda: ('1000', '1000')
        gets = []

        @contextmanager
        def private_staging(sudo_cleanup=False):
            try:
                yield staging
            finally:
                try:
                    ssh.run_sudo_command('rm -rf -- ' + staging)
                except Exception:
                    pass
        ssh.private_staging = private_staging

        class SFTP:
            def get(self, remote, local):
                gets.append((remote, local))
                with open(local, 'wb') as handle:
                    handle.write(b'archive')
        @contextmanager
        def sftp_transfer(*args, **kwargs):
            yield SFTP()
        ssh.sftp_transfer = sftp_transfer
        ssh.gets = gets
        return ssh

    def test_fetch_uses_private_staging_with_chown_and_0600(self):
        ssh = self.make_ssh()
        manager = BackupManager(ssh)
        returned = manager._fetch_remote_archive('/opt/amnezia/backups/awg/a.tar.gz')
        local_path, error = returned if isinstance(returned, tuple) and len(returned) == 2 else (returned, None)
        try:
            self.assertIsNotNone(local_path, error)
            joined = '\n'.join(ssh.sudo + ssh.commands)
            self.assertNotIn('/tmp/_amnz_', joined)
            self.assertIn('/tmp/amnezia-private.VALIDATE1/a.tar.gz', joined)
            copy = next(c for c in ssh.sudo if 'cp ' in c)
            self.assertIn('chown 1000:1000', copy)
            self.assertIn('chmod 0600', copy)
            self.assertNotIn('0644', copy)
            self.assertEqual(ssh.gets[0][0], '/tmp/amnezia-private.VALIDATE1/a.tar.gz')
            self.assertTrue(any('rm -rf -- /tmp/amnezia-private.VALIDATE1' in c
                                for c in ssh.sudo + ssh.commands))
        finally:
            if local_path and os.path.exists(local_path):
                os.remove(local_path)

    def test_cleanup_error_does_not_mask_copy_error_or_raise(self):
        ssh = self.make_ssh(staging='/tmp/amnezia-private.VALIDATE2')

        def sudo(command, timeout=60):
            ssh.sudo.append(command)
            if 'rm -rf --' in command:
                raise TimeoutError('ssh gone on cleanup')
            return ('', 'not found', 1)
        ssh.run_sudo_command = sudo
        result = BackupManager(ssh)._fetch_remote_archive('/opt/amnezia/backups/awg/a.tar.gz')
        self.assertEqual(result[0], None)
        self.assertIn('not found', result[1])


class DownloadCopyModeTests(unittest.TestCase):
    def run_download(self, uid, gid):
        ssh = MagicMock()
        staging = '/tmp/amnezia-private.DOWNLOAD1'
        ssh.remote_identity.return_value = (uid, gid)
        ssh.run_sudo_command.return_value = ('', '', 0)

        @contextmanager
        def private_staging(sudo_cleanup=False):
            yield staging
            ssh.run_sudo_command('rm -rf -- ' + staging)
        ssh.private_staging = private_staging
        with patch.object(panel, '_check_admin', return_value=True), \
             patch.object(panel, 'load_data', return_value={'servers': [{}]}), \
             patch.object(panel, 'get_ssh', return_value=ssh):
            result = panel.api_protocol_backup_download(None, 0, panel.BackupDownloadRequest(
                protocol='awg', filename='backup.tar.gz'))
        return result, ssh

    def test_root_copy_is_chowned_to_sftp_user_and_mode_0600(self):
        for uid, gid in (('1000', '1001'), ('0', '0')):
            with self.subTest(uid=uid):
                result, ssh = self.run_download(uid, gid)
                try:
                    self.assertEqual(result.status_code, 200)
                    copy = next(c.args[0] for c in ssh.run_sudo_command.call_args_list
                                if 'cp ' in c.args[0])
                    self.assertIn(f'chown {uid}:{gid}', copy)
                    self.assertIn('chmod 0600', copy)
                    self.assertNotIn('0644', copy)
                    self.assertIn('rm -rf -- /tmp/amnezia-private.DOWNLOAD1',
                                  [c.args[0] for c in ssh.run_sudo_command.call_args_list])
                finally:
                    if hasattr(result, 'path') and os.path.exists(result.path):
                        os.remove(result.path)


class UploadFileSudoContractTests(unittest.TestCase):
    STAGING = '/tmp/amnezia-private.staging'

    def make_ssh(self, chmod_code=0, cleanup_error=None):
        ssh = SSHManager.__new__(SSHManager)
        ssh.ensure_connected = lambda: None
        ssh._make_private_temp_dir = lambda: self.STAGING
        self.log = []
        ssh.upload_file = lambda content, path: self.log.append(('sftp', path)) or True

        def run_command(command, **kwargs):
            self.log.append(('run', command))
            if command.startswith('rm -rf') and cleanup_error:
                raise cleanup_error
            return ('', '', chmod_code if command.startswith('chmod ') else 0)

        def run_sudo_command(command, **kwargs):
            self.log.append(('sudo', command))
            return ('', '', 0)

        ssh.run_command, ssh.run_sudo_command = run_command, run_sudo_command
        return ssh

    def commands(self):
        return [command for kind, command in self.log]

    def test_default_mode_is_0600_applied_in_staging_before_move(self):
        self.make_ssh().upload_file_sudo('{}', '/etc/amnezia/secret.conf')
        commands = self.commands()
        chmod = next(i for i, c in enumerate(commands) if c.startswith('chmod 600 '))
        move = next(i for i, c in enumerate(commands) if c.startswith('mv -- '))
        self.assertLess(chmod, move)
        self.assertFalse(any('chmod 644' in c for c in commands))

    def test_explicit_non_secret_mode_is_preserved(self):
        self.make_ssh().upload_file_sudo('{}', '/etc/unit.service', mode=0o644)
        commands = self.commands()
        chmod = next(i for i, c in enumerate(commands) if c.startswith('chmod 644 '))
        move = next(i for i, c in enumerate(commands) if c.startswith('mv -- '))
        self.assertLess(chmod, move)

    def test_write_file_propagates_mode_and_defaults_to_0600(self):
        self.make_ssh().write_file('/opt/amnezia/x', '{}')
        commands = self.commands()
        self.assertTrue(any(c.startswith('chmod 600 ') for c in commands))
        self.assertFalse(any('chmod 644' in c for c in commands))
        self.make_ssh().write_file('/opt/amnezia/y', '{}', mode=0o644)
        self.assertTrue(any(c.startswith('chmod 644 ') for c in self.commands()))

    def test_chmod_failure_never_reaches_move(self):
        with self.assertRaises(RuntimeError):
            self.make_ssh(chmod_code=1).upload_file_sudo('{}', '/etc/x')
        self.assertFalse(any(c.startswith('mv -- ') for c in self.commands()))

    def test_cleanup_failure_does_not_mask_install_failure(self):
        ssh = self.make_ssh(cleanup_error=TimeoutError('ssh gone'))
        ssh.run_sudo_command = lambda command, **kwargs: ('', 'denied', 1)
        with self.assertRaises(RuntimeError) as ctx:
            ssh.upload_file_sudo('{}', '/etc/x')
        self.assertIn('denied', str(ctx.exception))

    def test_upload_inventory_has_explicit_modes(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        files = [os.path.join(root, 'app.py')]
        managers_dir = os.path.join(root, 'managers')
        for name in os.listdir(managers_dir):
            if name.endswith('.py'):
                files.append(os.path.join(managers_dir, name))
        missing = []
        allowed = {
            'app.py': {
                '/opt/amnezia/egress-snat.sh': 0o600,
                '/etc/systemd/system/amnezia-egress-snat.service': 0o644,
            },
        }
        for path in files:
            if os.path.basename(path) == 'backup_permissions.py':
                continue
            with open(path, 'r', encoding='utf-8') as handle:
                tree = ast.parse(handle.read(), filename=path)
            rel = os.path.relpath(path, root).replace('\\', '/')
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
                    continue
                if node.func.attr not in ('upload_file_sudo', 'write_file'):
                    continue
                if not any(kw.arg == 'mode' for kw in node.keywords):
                    missing.append(f'{rel}:{node.lineno}:{node.func.attr}')
        self.assertEqual(missing, [], 'every remote upload must state its mode explicitly')


if __name__ == '__main__':
    unittest.main()
