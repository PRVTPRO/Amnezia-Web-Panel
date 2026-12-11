"""Ревью-1: после мутации следующий статус обязан перечитать Docker.

Фейк имитирует семантику SSHManager.docker_ps_snapshot: кэш снимка,
docker_ps_invalidate его сбрасывает, инвалидация видна по счётчику
перечитываний (ps_calls) и по актуальному состоянию хоста.
"""
import json
import unittest

from managers.telemt_manager import TelemtManager
from managers.xray_manager import XrayManager


def is_poll(cmd):
    """Poll-core распознаётся по поведению: READY + sleep 1 + inspect."""
    return 'READY' in cmd and 'sleep 1' in cmd and 'docker inspect' in cmd


class SnapshotFake:
    def __init__(self):
        self.host = {}          # name -> 'running' | 'exited'
        self._cache = None
        self.ps_calls = 0
        self.invalidated = 0
        self.commands = []
        self.uploads = []

    def docker_ps_snapshot(self):
        if self._cache is None:
            self.ps_calls += 1
            self._cache = dict(self.host)
        return self._cache

    def docker_container_state(self, name):
        states = self.docker_ps_snapshot()
        return (name in states, states.get(name) == 'running')

    def docker_ps_invalidate(self):
        self.invalidated += 1
        self._cache = None

    def upload_file_sudo(self, content, remote_path, mode=None):
        self.uploads.append((remote_path, content))
        return True

    def run_sudo_script(self, script, **kwargs):
        self.commands.append(script)
        return '', '', 0


class TelemtFake(SnapshotFake):
    def __init__(self):
        super().__init__()
        self.config_text = '[access.users]\nu1 = secret1\n'
        self.raise_on_upload = False
        self.raise_on_restart = False
        self.api_users = []

    def upload_file_sudo(self, content, path, mode=None):
        if self.raise_on_upload:
            raise RuntimeError('upload boom')
        if path.endswith('config.toml'):
            self.config_text = content
        return super().upload_file_sudo(content, path, mode)

    def run_command(self, cmd, timeout=60):
        self.commands.append(cmd)
        if 'docker --version' in cmd:
            return 'Docker version 27.0', '', 0
        if 'docker compose version' in cmd:
            return 'v2.24', '', 0
        if 'docker inspect' in cmd:
            name = cmd.rsplit(' ', 1)[-1].replace('2>/dev/null', '').strip()
            return ('true\n' if self.host.get(name) == 'running'
                    else 'false\n'), '', 0
        return '', '', 0

    def run_sudo_command(self, cmd, timeout=60):
        self.commands.append(cmd)
        if 'docker rm -f' in cmd:
            self.host.pop('telemt', None)
            return '', '', 0
        if 'docker compose up' in cmd or 'docker-compose up' in cmd:
            self.host['telemt'] = 'running'
            return '', '', 0
        if 'docker kill' in cmd or 'docker restart' in cmd:
            if self.raise_on_restart:
                raise RuntimeError('restart boom')
            return '', '', 0
        if 'curl' in cmd:
            return json.dumps({'ok': True, 'data': self.api_users}), '', 0
        if cmd.startswith('cat ') and 'config.toml' in cmd:
            return self.config_text, '', 0
        return '', '', 0


class TelemtInvalidationTests(unittest.TestCase):
    def _mgr(self, fake):
        return TelemtManager(fake)

    def test_install_success_next_status_rereads(self):
        fake = TelemtFake()
        mgr = self._mgr(fake)
        self.assertFalse(mgr.check_protocol_installed())  # prime: absent
        result = mgr.install_protocol(public_host='127.0.0.1')
        self.assertEqual(result['status'], 'success')
        before = fake.ps_calls
        self.assertTrue(mgr.check_protocol_installed())
        self.assertGreater(fake.ps_calls, before)

    def test_install_failure_next_status_rereads(self):
        fake = TelemtFake()
        fake.host['telemt'] = 'running'
        mgr = self._mgr(fake)
        self.assertTrue(mgr.check_protocol_installed())  # prime: running
        fake.raise_on_upload = True
        with self.assertRaises(RuntimeError):
            mgr.install_protocol(public_host='127.0.0.1')
        before = fake.ps_calls
        self.assertFalse(mgr.check_protocol_installed())  # rm успел сработать
        self.assertGreater(fake.ps_calls, before)

    def test_save_config_restart_failure_invalidates(self):
        fake = TelemtFake()
        fake.host['telemt'] = 'running'
        mgr = self._mgr(fake)
        self.assertTrue(mgr.check_protocol_installed())
        fake.raise_on_restart = True
        with self.assertRaises(RuntimeError):
            mgr.save_server_config('telemt', 'x = 1\n')
        before = fake.ps_calls
        self.assertTrue(mgr.check_protocol_installed())
        self.assertGreater(fake.ps_calls, before)

    def test_toggle_restart_failure_invalidates(self):
        fake = TelemtFake()
        fake.host['telemt'] = 'running'
        mgr = self._mgr(fake)
        self.assertTrue(mgr.check_protocol_installed())
        fake.raise_on_restart = True
        with self.assertRaises(RuntimeError):
            mgr.toggle_client('telemt', 'u1', False, restart=True)
        before = fake.ps_calls
        self.assertTrue(mgr.check_protocol_installed())
        self.assertGreater(fake.ps_calls, before)

    def test_rename_restart_failure_invalidates(self):
        fake = TelemtFake()
        fake.host['telemt'] = 'running'
        mgr = self._mgr(fake)
        self.assertTrue(mgr.check_protocol_installed())
        fake.raise_on_restart = True
        with self.assertRaises(RuntimeError):
            mgr.rename_client('telemt', 'u1', 'u2')
        before = fake.ps_calls
        self.assertTrue(mgr.check_protocol_installed())
        self.assertGreater(fake.ps_calls, before)

    def test_get_clients_quota_restart_failure_invalidates(self):
        fake = TelemtFake()
        fake.host['telemt'] = 'running'
        fake.api_users = [{'username': 'u1', 'data_quota_bytes': 1,
                           'total_octets': 999, 'links': {}}]
        mgr = self._mgr(fake)
        self.assertTrue(mgr.check_protocol_installed())
        fake.raise_on_restart = True
        with self.assertRaises(RuntimeError):
            mgr.get_clients('telemt')
        before = fake.ps_calls
        self.assertTrue(mgr.check_protocol_installed())
        self.assertGreater(fake.ps_calls, before)


class XrayFake(SnapshotFake):
    def __init__(self):
        super().__init__()
        self.host['amnezia-xray'] = 'running'
        self.container_version = '26.10.31'
        self.image_version = '26.10.31'
        self.fail_swap_run = False
        self.poll_raise = False
        self.files = {
            '/opt/amnezia/xray/server.json': json.dumps({
                'inbounds': [{'port': 443, 'protocol': 'vless',
                              'settings': {'clients': []},
                              'streamSettings': {'network': 'tcp'}}]}),
            '/opt/amnezia/xray/clientsTable': '[]',
        }

    def run_command(self, cmd, timeout=60):
        self.commands.append(cmd)
        if 'uname -m' in cmd:
            return 'x86_64\n', '', 0
        return '', '', 0

    def run_sudo_command(self, cmd, timeout=60):
        self.commands.append(cmd)
        stripped = cmd.strip()
        if is_poll(cmd):
            if self.poll_raise:
                raise RuntimeError('poll boom')
            if self.host.get('amnezia-xray') == 'running':
                return f'READY {self.container_version}\n', '', 0
            return 'TIMEOUT state=false\n', '', 1
        if stripped.startswith('sleep'):
            return '', '', 0
        if 'docker build' in cmd:
            import re
            match = re.search(r'XRAY_RELEASE=(\S+)', cmd)
            if match:
                self.image_version = match.group(1).lstrip('v')
            return '', '', 0
        if 'docker run --rm' in cmd and 'xray version' in cmd:
            import re
            match = re.search(r'XRAY_RELEASE=(\S+)', ' '.join(self.commands))
            target = (match.group(1) if match else self.image_version).lstrip('v')
            return f'Xray {target} (Xray)\n', '', 0
        if 'xray version' in cmd:
            return f'Xray {self.container_version} (Xray)\n', '', 0
        if 'docker stop' in cmd or 'docker rm -fv' in cmd:
            self.host.pop('amnezia-xray', None)
            return '', '', 0
        if cmd.startswith('docker run -d'):
            if self.fail_swap_run:
                return '', 'run boom', 1
            self.host['amnezia-xray'] = 'running'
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
        if 'docker ps --filter' in cmd:
            return ('Up 1 min', '', 0) if self.host.get(
                'amnezia-xray') == 'running' else ('', '', 0)
        return '', '', 0


class XrayInvalidationTests(unittest.TestCase):
    def test_update_swap_run_failure_next_status_rereads(self):
        fake = XrayFake()
        mgr = XrayManager(fake)
        self.assertTrue(mgr.check_container_running())  # prime снимка
        fake.fail_swap_run = True
        with self.assertRaises(RuntimeError):
            mgr.update_core('v26.11.7', progress=lambda s, m: None)
        before = fake.ps_calls
        self.assertFalse(mgr.check_container_running())
        self.assertGreater(fake.ps_calls, before)

    def test_recreate_poll_exception_invalidates(self):
        fake = XrayFake()
        mgr = XrayManager(fake)
        self.assertTrue(mgr.check_container_running())
        fake.poll_raise = True
        with self.assertRaises(RuntimeError):
            mgr.recreate_container()
        before = fake.ps_calls
        self.assertTrue(mgr.check_container_running())
        self.assertGreater(fake.ps_calls, before)

    def test_recreate_success_next_status_rereads(self):
        fake = XrayFake()
        mgr = XrayManager(fake)
        self.assertTrue(mgr.check_container_running())
        result = mgr.recreate_container()
        self.assertEqual(result, {'port': 443})
        before = fake.ps_calls
        self.assertTrue(mgr.check_container_running())
        self.assertGreater(fake.ps_calls, before)


if __name__ == '__main__':
    unittest.main()
