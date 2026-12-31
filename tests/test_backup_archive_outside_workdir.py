"""Временный архив протокольного бэкапа должен лежать вне $work_dir.

Регрессия: `archive_tmp="$work_dir/archive.tar.gz"` + `tar -C "$work_dir" -czf
"$archive_tmp" .` меняет архивируемый каталог во время чтения, и tar
завершается с "file changed as we read it" (rc=1), после чего бэкап
считается неуспешным.
"""

import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
import unittest.mock
from pathlib import Path

from managers.backup_manager import BackupManager


def _bash_path(path):
    """Путь в форме, понятной bash/GNU tar (на Windows — /c/... или /tmp/...)."""
    text = Path(path).as_posix()
    if os.name != 'nt':
        return text
    try:
        out = subprocess.run(
            ['cygpath', '-u', str(path)], capture_output=True, text=True,
            check=False)
        if out.returncode == 0 and out.stdout.strip():
            return out.stdout.strip()
    except OSError:
        pass
    drive = text[0].lower()
    return '/%s%s' % (drive, text[2:])


class SandboxSSH:
    """Выполняет сгенерированный скрипт бэкапа в подменённом окружении."""

    def __init__(self, sandbox, tar_stub=None):
        self.sandbox = Path(sandbox)
        self.tar_stub = tar_stub
        self.scripts = []

    def run_sudo_script(self, script, timeout=120):
        self.scripts.append(script)
        work_prefix = _bash_path(self.sandbox) + '/amnezia-backup-'
        script = script.replace('/tmp/amnezia-backup-', work_prefix)
        if sys.platform == 'darwin':
            # BSD chmod interprets -- after a numeric mode as a filename.
            for mode in ('0700', '0600'):
                script = script.replace(f'chmod {mode} -- ', f'chmod {mode} ')
        script_path = self.sandbox / 'backup.sh'
        script_path.write_text(script, encoding='utf-8', newline='\n')
        env = dict(os.environ)
        bin_dir = self.sandbox / 'bin'
        env['PATH'] = bin_dir.as_posix() + os.pathsep + env.get('PATH', '')
        proc = subprocess.run(
            ['bash', str(script_path)], cwd=str(self.sandbox), env=env,
            capture_output=True, text=True, timeout=timeout, check=False)
        return proc.stdout, proc.stderr, proc.returncode


def _host_path(bash_path):
    """Обратно в путь ОС для проверок с Python."""
    if os.name != 'nt':
        return Path(bash_path)
    out = subprocess.run(
        ['cygpath', '-w', str(bash_path)], capture_output=True, text=True,
        check=False)
    if out.returncode == 0 and out.stdout.strip():
        return Path(out.stdout.strip())
    return Path(bash_path)


class BackupArchiveLocationTests(unittest.TestCase):
    def setUp(self):
        self.sandbox = Path(tempfile.mkdtemp(prefix='awp-backup-archive-'))
        self.addCleanup(lambda: shutil.rmtree(self.sandbox, ignore_errors=True))
        bin_dir = self.sandbox / 'bin'
        bin_dir.mkdir()
        docker = bin_dir / 'docker'
        docker.write_text(
            '#!/bin/bash\nexit 1\n', encoding='utf-8', newline='\n')
        docker.chmod(0o755)

    def _create_backup(self, ssh, protocol='awg3', container='amnezia-awg3'):
        backup_root = _bash_path(self.sandbox / 'backups')
        with unittest.mock.patch.object(BackupManager, 'BACKUP_ROOT', backup_root):
            return BackupManager(ssh).create_backup(protocol, container)

    def _install_tar_stub(self, body):
        tar_stub = self.sandbox / 'bin' / 'tar'
        tar_stub.write_text(
            '#!/bin/bash\n' + body, encoding='utf-8', newline='\n')
        tar_stub.chmod(0o755)

    def _fail_if_archive_inside_work_dir(self):
        self._install_tar_stub(
            'prev=""\nout=""\n'
            'for a in "$@"; do\n'
            '  if [ "$prev" = "-czf" ]; then out="$a"; fi\n'
            '  prev="$a"\n'
            'done\n'
            'case "$out" in\n'
            '  *amnezia-backup-*)\n'
            '    echo "tar: .: file changed as we read it" >&2; exit 1 ;;\n'
            'esac\n'
            'exec /usr/bin/tar "$@"\n')

    def test_temporary_archive_is_not_created_inside_work_dir(self):
        ssh = SandboxSSH(self.sandbox)
        self._create_backup(ssh)
        script = ssh.scripts[0]
        self.assertNotIn('archive_tmp="$work_dir/', script)
        self.assertIn('tar -C "$work_dir" -czf "$archive_tmp" .', script)
        self.assertIn('archive_tmp=$(mktemp "$backup_dir/', script)
        self.assertIn('if [ -n "$archive_tmp" ]; then rm -f -- "$archive_tmp"; fi',
                      script)
        self.assertLess(script.index('archive_tmp=$(mktemp'),
                        script.index('tar -C "$work_dir"'))

    def test_create_backup_succeeds_when_tar_rejects_work_dir_output(self):
        self._fail_if_archive_inside_work_dir()
        ssh = SandboxSSH(self.sandbox)
        result = self._create_backup(ssh)
        self.assertEqual(result['status'], 'success', result)
        archive = _host_path(result['backup']['path'])
        self.assertTrue(archive.exists(), result)
        self.assertTrue(archive.name.startswith('awg3-'))
        self.assertTrue(archive.name.endswith('.tar.gz'))
        self.assertEqual(
            sorted(p.name for p in archive.parent.iterdir()), [archive.name])
        with tarfile.open(archive, 'r:gz') as tar:
            names = tar.getnames()
            member = next(n for n in names if n.lstrip('./') == 'backup-info.json')
            info = json.loads(
                tar.extractfile(member).read().decode('utf-8'))
        self.assertEqual(info['protocol'], 'awg3')
        self.assertEqual(info['backup_format'], BackupManager.BACKUP_FORMAT)
        if os.name != 'nt':
            self.assertEqual(stat.S_IMODE(archive.stat().st_mode), 0o600)
        leftovers = list(self.sandbox.glob('amnezia-backup-*'))
        self.assertEqual(leftovers, [])

    def test_failed_tar_removes_temporary_archive_and_reports_error(self):
        self._install_tar_stub(
            'echo "tar: simulated failure" >&2\nexit 1\n')
        ssh = SandboxSSH(self.sandbox)
        result = self._create_backup(ssh)
        self.assertEqual(result['status'], 'error')
        self.assertIn('simulated failure', result['message'])
        backup_dir = self.sandbox / 'backups' / 'awg3'
        if backup_dir.exists():
            self.assertEqual(list(backup_dir.iterdir()), [])
        self.assertEqual(list(self.sandbox.glob('amnezia-backup-*')), [])


if __name__ == '__main__':
    unittest.main()
