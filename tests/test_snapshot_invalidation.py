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


class XrayInstallFake(SnapshotFake):
    def __init__(self):
        super().__init__()
        self.fail_build = False
        self.image_version = '26.11.9'

    def run_command(self, cmd, timeout=60):
        self.commands.append(cmd)
        if 'uname -m' in cmd:
            return 'x86_64\n', '', 0
        if 'docker --version' in cmd:
            return 'Docker version 27\n', '', 0
        if 'systemctl is-active' in cmd:
            return 'active\n', '', 0
        return '', '', 0

    def run_sudo_command(self, cmd, timeout=60):
        self.commands.append(cmd)
        if 'docker stop' in cmd or 'docker rm -fv' in cmd:
            self.host.pop('amnezia-xray', None)
            return '', '', 0
        if 'docker build' in cmd:
            return ('', 'boom', 1) if self.fail_build else ('', '', 0)
        if 'x25519' in cmd:
            return 'Private key: privXYZ\nPublic key: pubXYZ\n', '', 0
        if 'openssl rand' in cmd:
            return 'abcd1234\n', '', 0
        if 'docker run -d' in cmd:
            self.host['amnezia-xray'] = 'running'
            return '', '', 0
        return '', '', 0


class XrayInstallInvalidationTests(unittest.TestCase):
    def test_install_success_next_status_sees_container(self):
        fake = XrayInstallFake()
        mgr = XrayManager(fake)
        self.assertFalse(mgr.check_protocol_installed())  # prime: absent
        result = mgr.install_protocol(port=443)
        self.assertEqual(result['status'], 'success')
        before = fake.ps_calls
        self.assertTrue(mgr.check_protocol_installed())
        self.assertGreater(fake.ps_calls, before)

    def test_install_failure_still_invalidates(self):
        fake = XrayInstallFake()
        fake.fail_build = True
        mgr = XrayManager(fake)
        self.assertFalse(mgr.check_protocol_installed())
        with self.assertRaises(RuntimeError):
            mgr.install_protocol(port=443)
        before = fake.ps_calls
        self.assertFalse(mgr.check_protocol_installed())
        self.assertGreater(fake.ps_calls, before)


class RestartCoreFake(SnapshotFake):
    def __init__(self):
        super().__init__()
        self.host['amnezia-xray'] = 'running'
        self.fail_start = False

    def run_command(self, cmd, timeout=60):
        return '', '', 0

    def run_sudo_command(self, cmd, timeout=60):
        self.commands.append(cmd)
        if 'docker stop' in cmd:
            self.host['amnezia-xray'] = 'exited'
            return '', '', 0
        if 'docker start' in cmd:
            if self.fail_start:
                return '', 'boom', 1
            self.host['amnezia-xray'] = 'running'
            return '', '', 0
        if 'docker inspect' in cmd and 'State.Status' in cmd:
            state = self.host.get('amnezia-xray')
            word = 'running' if state == 'running' else 'exited'
            return f'{word} 0\n', '', 0
        return '', '', 0


class RestartCoreInvalidationTests(unittest.TestCase):
    def test_restart_success_next_status_rereads(self):
        from managers.xray_manager import XrayManager as XM
        fake = RestartCoreFake()
        mgr = XM(fake)
        self.assertTrue(mgr.check_container_running())
        mgr._restart_core()
        before = fake.ps_calls
        self.assertTrue(mgr.check_container_running())
        self.assertGreater(fake.ps_calls, before)

    def test_restart_failed_start_next_status_not_stale_true(self):
        fake = RestartCoreFake()
        fake.fail_start = True
        mgr = XrayManager(fake)
        self.assertTrue(mgr.check_container_running())
        with self.assertRaises(Exception):
            mgr._restart_core()
        before = fake.ps_calls
        self.assertFalse(mgr.check_container_running())
        self.assertGreater(fake.ps_calls, before)


class NginxFake(SnapshotFake):
    def __init__(self):
        super().__init__()
        self.fail_certbot_run = False

    def run_command(self, cmd, timeout=60):
        self.commands.append(cmd)
        if 'docker --version' in cmd:
            return 'Docker version 27\n', '', 0
        if 'systemctl is-active' in cmd:
            return 'active\n', '', 0
        return '', '', 0

    def run_sudo_command(self, cmd, timeout=60):
        self.commands.append(cmd)
        if 'docker run -d' in cmd and 'amnezia-nginx-certbot' in cmd:
            if self.fail_certbot_run:
                return '', 'boom', 1
            self.host['amnezia-nginx-certbot'] = 'running'
            return '', '', 0
        if 'docker run -d' in cmd and 'amnezia-nginx' in cmd:
            self.host['amnezia-nginx'] = 'running'
            return '', '', 0
        if 'docker rm -fv' in cmd or 'docker stop' in cmd:
            for name in ('amnezia-nginx-certbot', 'amnezia-nginx'):
                if name in cmd:
                    self.host.pop(name, None)
            return '', '', 0
        return '', '', 0


class NginxInvalidationTests(unittest.TestCase):
    def test_install_success_certbot_status_fresh(self):
        from managers.nginx_manager import NginxManager
        fake = NginxFake()
        mgr = NginxManager(fake)
        self.assertFalse(mgr.check_protocol_installed())  # prime: absent
        result = mgr.install_protocol(domain='example.com',
                                      email='a@example.com')
        self.assertEqual(result['status'], 'success', result)
        self.assertTrue(result['certbot_running'])
        before = fake.ps_calls
        self.assertTrue(mgr.check_certbot_running())
        self.assertGreater(fake.ps_calls, before)

    def test_install_certbot_failure_next_status_rereads(self):
        from managers.nginx_manager import NginxManager
        fake = NginxFake()
        fake.fail_certbot_run = True
        mgr = NginxManager(fake)
        self.assertFalse(mgr.check_protocol_installed())
        result = mgr.install_protocol(domain='example.com',
                                      email='a@example.com')
        self.assertEqual(result['status'], 'error')
        before = fake.ps_calls
        self.assertFalse(mgr.check_container_running())
        self.assertGreater(fake.ps_calls, before)


class WireGuardFake(SnapshotFake):
    def __init__(self):
        super().__init__()
        self.host['amnezia-wireguard'] = 'running'
        self.fail_restart = False
        self.raise_on_restart = False

    def upload_file(self, content, path, mode=None):
        self.uploads.append((path, content))
        return True

    def run_command(self, cmd, timeout=60):
        self.commands.append(cmd)
        return '', '', 0

    def run_sudo_command(self, cmd, timeout=60):
        self.commands.append(cmd)
        if 'docker restart' in cmd:
            if self.raise_on_restart:
                raise RuntimeError('restart boom')
            if self.fail_restart:
                self.host['amnezia-wireguard'] = 'exited'
            return '', '', 0
        return '', '', 0


class WireGuardInvalidationTests(unittest.TestCase):
    def test_upload_start_script_restart_failure_next_status(self):
        from unittest import mock
        from managers.wireguard_manager import WireGuardManager
        fake = WireGuardFake()
        fake.fail_restart = True
        mgr = WireGuardManager(fake)
        self.assertTrue(mgr.check_container_running())
        with mock.patch('time.sleep', lambda *a: None):
            mgr._upload_start_script(443)
        before = fake.ps_calls
        self.assertFalse(mgr.check_container_running())
        self.assertGreater(fake.ps_calls, before)

    def test_save_server_config_restart_raise_invalidates(self):
        from managers.wireguard_manager import WireGuardManager
        fake = WireGuardFake()
        fake.raise_on_restart = True
        mgr = WireGuardManager(fake)
        self.assertTrue(mgr.check_container_running())
        with self.assertRaises(RuntimeError):
            mgr.save_server_config('ListenPort = 51820\n')
        before = fake.ps_calls
        self.assertTrue(mgr.check_container_running())
        self.assertGreater(fake.ps_calls, before)


class PrefetchNoDoubleSnapshotTests(unittest.TestCase):
    def test_failed_snapshot_probed_once_per_container(self):
        from managers.awg_manager import AWGManager

        class DegradedSSH:
            def __init__(self):
                self.state_calls = 0
                self.direct_probes = 0

            def docker_container_state(self, name):
                self.state_calls += 1
                return None  # снимок недоступен: каждый вызов = docker ps

            def run_sudo_command(self, cmd, timeout=60):
                self.direct_probes += 1
                return '', 'degraded', 1  # прямой запрос тоже недоступен

        ssh = DegradedSSH()
        AWGManager(ssh).prefetch_awg_state(['awg3', 'awg2'])
        # Один вызов снимка на контейнер: fallback идёт прямым docker ps,
        # а не повторным docker_container_state.
        self.assertEqual(ssh.state_calls, 2)
        self.assertEqual(ssh.direct_probes, 2)


class AwgRemoveInvalidationTests(unittest.TestCase):
    def _fake(self, raise_on_rm=False):
        fake = SnapshotFake()
        fake.host['amnezia-awg3'] = 'running'

        def run_sudo(cmd, timeout=60):
            fake.commands.append(cmd)
            if 'docker rm -fv' in cmd and raise_on_rm:
                raise RuntimeError('rm boom')
            if 'docker rm -fv' in cmd:
                fake.host.pop('amnezia-awg3', None)
            return '', '', 0

        fake.run_sudo_command = run_sudo
        return fake

    def test_remove_success_invalidates(self):
        from managers.awg_manager import AWGManager
        fake = self._fake()
        self.assertTrue(AWGManager(fake).remove_container('awg3'))
        self.assertEqual(fake.invalidated, 1)

    def test_remove_failure_invalidates_via_finally(self):
        from managers.awg_manager import AWGManager
        fake = self._fake(raise_on_rm=True)
        with self.assertRaises(RuntimeError):
            AWGManager(fake).remove_container('awg3')
        self.assertEqual(fake.invalidated, 1)


if __name__ == '__main__':
    unittest.main()
