"""T011: ожидание старта ядра — один удалённый bounded poll, без sleep 3.

Фейк stateful: poll-команда (распознаётся по READY/sleep 1/docker inspect)
возвращает READY только
когда контейнер реально запущен с целевой версией; сценарии timeout /
crash-loop / wrong-version обязаны заканчиваться rollback, а не успехом.
"""
import json
import re
import shlex
import subprocess
import unittest

from managers.xray_manager import XrayManager

SERVER_JSON = {
    'inbounds': [{'port': 443, 'protocol': 'vless',
                  'settings': {'clients': []},
                  'streamSettings': {'network': 'tcp'}}],
}


def version_output(version):
    return f'Xray {version} (Xray, Penetrates All Firewall) Custom\n'


class FakeSSH:
    def __init__(self, mode='fast', arch='x86_64'):
        self.mode = mode
        self.arch = arch
        self.container_version = '26.10.31'
        self.image_version = '26.10.31'
        self.container_running = True
        self.commands = []
        self.scripts = []
        self.uploads = []
        self.poll_calls = 0
        self.run_count = 0
        self.uname_calls = 0
        self.files = {
            '/opt/amnezia/xray/server.json': json.dumps(SERVER_JSON),
            '/opt/amnezia/xray/xray_private.key': 'priv\n',
            '/opt/amnezia/xray/xray_public.key': 'pub\n',
            '/opt/amnezia/xray/xray_short_id.key': 'abcd1234\n',
            '/opt/amnezia/xray/xray_uuid.key': '\n',
            '/opt/amnezia/xray/clientsTable': '[]',
        }

    def upload_file_sudo(self, content, remote_path, mode=None):
        self.uploads.append((content, remote_path))
        self.files[remote_path] = content
        return True

    def run_sudo_script(self, script, **kwargs):
        self.scripts.append(script.strip())
        return '', '', 0

    def run_command(self, command, **kwargs):
        self.commands.append(command.strip())
        if 'uname -m' in command:
            self.uname_calls += 1
            return self.arch + '\n', '', 0
        return '', '', 0

    def run_sudo_command(self, command, **kwargs):
        cmd = command.strip()
        self.commands.append(cmd)
        if 'READY' in cmd and 'sleep 1' in cmd and 'docker inspect' in cmd:
            self.poll_calls += 1
            return self._poll_reply(cmd)
        if cmd.startswith('sleep'):
            return '', '', 0
        if 'docker run --rm' in cmd and 'xray version' in cmd:
            match = re.search(r'XRAY_RELEASE=(\S+)', ' '.join(self.commands))
            target = (match.group(1) if match else self.image_version).lstrip('v')
            return version_output(target), '', 0
        if 'xray version' in cmd:
            return version_output(self.container_version), '', 0
        if 'docker ps --filter' in cmd:
            return ('Up 2 minutes', '', 0) if self.container_running else ('', '', 0)
        if 'docker build' in cmd:
            match = re.search(r'XRAY_RELEASE=(\S+)', cmd)
            if match:
                self.image_version = match.group(1).lstrip('v')
            return '', '', 0
        if cmd.startswith('docker run -d'):
            self.run_count += 1
            self.container_running = self.mode not in ('timeout', 'crash')
            if self.mode != 'wrong':
                self.container_version = self.image_version
            return '', '', 0
        if ' cat ' in cmd:
            path = cmd.rsplit(' cat ', 1)[-1].split(' 2>', 1)[0].strip()
            return self.files.get(path, ''), '', 0
        if cmd.startswith('ls -1'):
            dir_path = cmd.split()[2]
            names = [p[len(dir_path):].lstrip('/')
                     for p in self.files if p.startswith(dir_path + '/')]
            return '\n'.join(sorted(names)), '', 0
        return '', '', 0

    def _poll_reply(self, cmd):
        if self.mode == 'crash':
            return 'TIMEOUT crash-loop restarts rising\n', '', 1
        if self.mode == 'timeout':
            return 'TIMEOUT state=false\n', '', 1
        if self.mode == 'wrong':
            return f'TIMEOUT version={self.container_version}\n', '', 1
        match = re.search(r'target=([0-9A-Za-z.\-]*)', cmd)
        target = match.group(1) if match else ''
        if self.container_running and (
                not target or self.container_version == target):
            return f'READY {self.container_version}\n', '', 0
        return 'TIMEOUT state=false\n', '', 1


class CoreWaitTests(unittest.TestCase):
    def _mgr(self, mode='fast'):
        ssh = FakeSSH(mode)
        return ssh, XrayManager(ssh)

    def test_fast_start_one_poll_and_no_sleep3(self):
        ssh, mgr = self._mgr('fast')
        result = mgr.update_core('v26.11.7', progress=lambda s, m: None)
        self.assertEqual(result['status'], 'success')
        self.assertTrue(result['updated'])
        self.assertEqual(ssh.poll_calls, 1)
        self.assertNotIn('sleep 3', ' '.join(ssh.commands))

    def test_delayed_start_still_one_remote_poll(self):
        ssh, mgr = self._mgr('delayed')
        result = mgr.update_core('v26.11.7', progress=lambda s, m: None)
        self.assertEqual(result['status'], 'success')
        self.assertEqual(ssh.poll_calls, 1)
        poll = [c for c in ssh.commands
                if 'READY' in c and 'sleep 1' in c and 'docker inspect' in c][0]
        self.assertIn('sleep 1', poll)  # ожидание — внутри удалённой команды

    def test_poll_script_is_valid_bash_with_immediate_first_check(self):
        ssh, mgr = self._mgr('fast')
        mgr.update_core('v26.11.7', progress=lambda s, m: None)
        poll = [c for c in ssh.commands
                if 'READY' in c and 'sleep 1' in c and 'docker inspect' in c][0]
        self.assertNotIn('AWP_WAIT_CORE', poll)
        parts = shlex.split(poll)
        self.assertEqual(parts[:2], ['bash', '-c'])
        proc = subprocess.run(['bash', '-n'], input=parts[2], text=True,
                              capture_output=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        # Первая проверка — до любого sleep в цикле.
        self.assertLess(parts[2].index('READY'),
                        parts[2].index('sleep 1'))

    def _assert_rollback(self, mode):
        ssh, mgr = self._mgr(mode)
        result = mgr.update_core('v26.11.7', progress=lambda s, m: None)
        self.assertEqual(result['status'], 'error', result)
        self.assertFalse(result['updated'])
        self.assertEqual(result['version'], '26.10.31')
        self.assertEqual(ssh.poll_calls, 1)
        self.assertEqual(ssh.run_count, 2)  # новый + rollback
        self.assertIn('docker tag amneziavpn/amnezia-xray:previous '
                      'amneziavpn/amnezia-xray', ssh.commands)
        self.assertFalse(any('docker rmi' in c and ':previous' in c
                             for c in ssh.commands))

    def test_timeout_rolls_back(self):
        self._assert_rollback('timeout')

    def test_crash_loop_rolls_back(self):
        self._assert_rollback('crash')

    def test_wrong_version_rolls_back(self):
        self._assert_rollback('wrong')

    def test_recreate_uses_one_poll_and_no_sleep3(self):
        ssh, mgr = self._mgr('fast')
        result = mgr.recreate_container()
        self.assertEqual(result, {'port': 443})
        self.assertEqual(ssh.poll_calls, 1)
        self.assertNotIn('sleep 3', ' '.join(ssh.commands))

    def test_recreate_timeout_raises(self):
        ssh, mgr = self._mgr('timeout')
        with self.assertRaisesRegex(RuntimeError, 'did not start'):
            mgr.recreate_container()
        self.assertEqual(ssh.poll_calls, 1)

    def test_arch_probed_once_per_update(self):
        ssh, mgr = self._mgr('fast')
        mgr.update_core('v26.11.7', progress=lambda s, m: None)
        self.assertEqual(ssh.uname_calls, 1)

    def test_arch_probed_once_per_install(self):
        ssh, mgr = self._mgr('fast')
        mgr.install_protocol(port=443)
        self.assertEqual(ssh.uname_calls, 1)


if __name__ == '__main__':
    unittest.main()
