"""Docker installation output must reach the install journal live.

Regression: on a fresh server the install stayed on "checking Docker on the
server" for minutes while apt downloaded packages, because the Docker step
only returned a fixed status string after the whole install finished.
"""

import json
import os
import shutil
import tempfile
import threading
import time
import unittest
from unittest import mock

from fastapi.testclient import TestClient

import app as panel
from managers.ssh_manager import SSHManager


def base_data():
    return {
        'servers': [{'name': 'srv', 'host': '198.51.100.1', 'ssh_port': 22,
                     'username': 'root', 'password': 'x', 'private_key': '',
                     'server_info': {}, 'uid': 'srv-uid', 'protocols': {},
                     'ipv6_new_instances': False}],
        'users': [{'id': 'admin-id', 'username': 'admin',
                   'password_hash': panel.hash_password('admin'),
                   'role': 'admin', 'enabled': True}],
        'user_connections': [],
    }


class FakeChannel:
    """Minimal binary channel with optional gating and EOF control."""

    def __init__(self, out_chunks=(), err_chunks=(), exit_code=0, eof=True,
                 gate=None, gate_before_out_read=None):
        self.out_chunks = [bytes(chunk) for chunk in out_chunks]
        self.err_chunks = [bytes(chunk) for chunk in err_chunks]
        self.timeout = None
        self._closed = False
        self.exit_code = exit_code
        self.eof = eof
        self.gate = gate
        self.gate_before_out_read = gate_before_out_read
        self.out_reads = 0
        self.status_event = threading.Event()
        self.status_event.set()

    def settimeout(self, value):
        self.timeout = value

    def close(self):
        self._closed = True

    @property
    def closed(self):
        return self._closed

    @property
    def eof_received(self):
        return self.eof and not self.out_chunks and not self.err_chunks

    def recv_ready(self):
        return bool(self.out_chunks)

    def recv(self, n):
        if self.gate is not None and self.out_reads == self.gate_before_out_read:
            self.gate_before_out_read = None
            if not self.gate.wait(5):
                raise TimeoutError('test gate was not released')
        self.out_reads += 1
        return self.out_chunks.pop(0)[:n]

    def recv_stderr_ready(self):
        return bool(self.err_chunks)

    def recv_stderr(self, n):
        return self.err_chunks.pop(0)[:n]

    def recv_exit_status(self):
        return self.exit_code


def make_manager(channel):
    ssh = SSHManager.__new__(SSHManager)
    ssh.host = '203.0.113.10'
    ssh.port = 22
    ssh._exec_lock = threading.RLock()
    ssh._conn_lock = threading.RLock()
    ssh._is_root = True
    ssh.server_scope = None
    ssh.ensure_connected = lambda: None
    ssh.client = mock.Mock()
    stdout = mock.Mock(channel=channel)
    stderr = mock.Mock(channel=channel)
    ssh.client.exec_command.return_value = (mock.Mock(), stdout, stderr)
    return ssh


class StreamingCommandTests(unittest.TestCase):
    def test_lines_are_delivered_while_command_is_still_running(self):
        channel = FakeChannel(
            out_chunks=[b'first\n', b'second\n'],
            err_chunks=[b'warning\n'],
            gate=threading.Event(),
            gate_before_out_read=1)
        release = channel.gate
        ssh = make_manager(channel)
        seen_first = threading.Event()
        got = []
        callback_threads = []

        def on_line(line):
            callback_threads.append(threading.get_ident())
            got.append(line)
            if line == 'first':
                seen_first.set()

        result = {}

        def worker():
            result['thread_id'] = threading.get_ident()
            result['value'] = ssh.run_command(
                'install', timeout=5, on_line=on_line)

        thread = threading.Thread(target=worker)
        thread.start()
        self.assertTrue(seen_first.wait(3), 'first line was buffered until exit')
        self.assertTrue(thread.is_alive())
        self.assertIn('first', got)
        self.assertNotIn('second', got)
        release.set()
        thread.join(5)
        self.assertFalse(thread.is_alive())
        out, err, code = result['value']
        self.assertEqual((out, err, code), ('first\nsecond', 'warning', 0))
        self.assertIn('first', got)
        self.assertIn('second', got)
        self.assertIn('warning', got)
        self.assertLess(got.index('first'), got.index('second'))
        self.assertEqual(set(callback_threads), {result['thread_id']})

    def test_invalid_utf8_bytes_do_not_fail_streaming(self):
        channel = FakeChannel(out_chunks=[b'ok\n', b'bad \xff byte\n'])
        ssh = make_manager(channel)
        got = []

        out, err, code = ssh.run_command('install', timeout=5, on_line=got.append)
        self.assertEqual(code, 0)
        self.assertEqual(err, '')
        self.assertEqual(out, 'ok\nbad \ufffd byte')
        self.assertEqual(got, ['ok', 'bad \ufffd byte'])

    def test_callback_error_does_not_fail_the_command(self):
        channel = FakeChannel(out_chunks=[b'one\n', b'two\n'])
        ssh = make_manager(channel)

        def on_line(line):
            if line == 'one':
                raise RuntimeError('journal down')

        out, err, code = ssh.run_command('install', timeout=5, on_line=on_line)
        self.assertEqual((out, err, code), ('one\ntwo', '', 0))

    def test_streaming_respects_inactivity_timeout(self):
        channel = FakeChannel(eof=False)
        ssh = make_manager(channel)
        started = time.monotonic()
        out, err, code = ssh.run_command('sleep 300', timeout=0.2,
                                         on_line=lambda line: None)
        elapsed = time.monotonic() - started
        self.assertEqual(code, -1)
        self.assertEqual(out, '')
        self.assertIn('timed out', err)
        self.assertTrue(channel.closed)
        self.assertLess(elapsed, 5.0)

    def test_run_sudo_script_forwards_callback_to_run_script(self):
        ssh = SSHManager.__new__(SSHManager)
        ssh._is_root = True
        ssh.run_script = mock.Mock(return_value=('ok', '', 0))
        callback = mock.Mock()
        out, err, code = ssh.run_sudo_script('echo hi', timeout=10,
                                             on_line=callback)
        self.assertEqual((out, err, code), ('ok', '', 0))
        ssh.run_script.assert_called_once_with('echo hi', timeout=10,
                                               on_line=callback)

    def test_run_sudo_command_forwards_callback_for_non_root_with_password(self):
        ssh = SSHManager.__new__(SSHManager)
        ssh._is_root = False
        ssh.password = 'secret'
        ssh.run_command = mock.Mock(return_value=('ok', '', 0))
        callback = mock.Mock()
        out, err, code = ssh.run_sudo_command('docker ps', timeout=7,
                                              on_line=callback)
        self.assertEqual((out, err, code), ('ok', '', 0))
        ssh.run_command.assert_called_once_with(
            "sudo -S -p '' docker ps", timeout=7,
            stdin_input='secret\n', on_line=callback)


class FakeDockerSSH:
    def __init__(self, installed=False, active=None, stream_lines=None,
                 script_code=0):
        self.installed = installed
        self.active = installed if active is None else active
        self.stream_lines = list(stream_lines or [])
        self.script_code = script_code
        self.install_calls = []
        self.install_kwargs = []
        self.disconnected = False

    def connect(self, *args, **kwargs):
        pass

    def disconnect(self):
        self.disconnected = True

    def run_command(self, command, timeout=60, **kwargs):
        if command.startswith('docker --version'):
            if self.installed:
                return 'Docker version 26.1.5', '', 0
            return '', 'docker: not found', 127
        if 'systemctl is-active docker' in command:
            if self.active:
                return 'active', '', 0
            return 'inactive', '', 3
        return '', '', 0

    def run_sudo_command(self, command, timeout=60, on_line=None, **kwargs):
        if 'systemctl enable --now docker' in command or 'service docker start' in command:
            self.active = True
        return '', '', 0

    def run_sudo_script(self, script, timeout=120, on_line=None, **kwargs):
        self.install_calls.append(script)
        self.install_kwargs.append({'on_line': on_line, **kwargs})
        if on_line is not None:
            for line in self.stream_lines:
                on_line(line)
        if self.script_code == 0:
            self.installed = True
            self.active = True
        return 'Docker version 26.1.5', '', self.script_code


class DockerInstallJournalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self._data_file = panel.DATA_FILE
        panel.DATA_FILE = os.path.join(self.tmp, 'data.json')
        self.addCleanup(setattr, panel, 'DATA_FILE', self._data_file)
        self._ops = dict(panel._INSTALL_OPS)
        self._active = dict(panel._INSTALL_ACTIVE)
        self._loaded = dict(panel._INSTALL_OPS_LOADED)
        panel._INSTALL_OPS.clear()
        panel._INSTALL_ACTIVE.clear()
        panel._INSTALL_OPS_LOADED['done'] = False

        def restore():
            panel._INSTALL_OPS.clear()
            panel._INSTALL_OPS.update(self._ops)
            panel._INSTALL_ACTIVE.clear()
            panel._INSTALL_ACTIVE.update(self._active)
            panel._INSTALL_OPS_LOADED.clear()
            panel._INSTALL_OPS_LOADED.update(self._loaded)

        self.addCleanup(restore)
        with open(panel.DATA_FILE, 'w', encoding='utf-8') as handle:
            json.dump(base_data(), handle)

    def admin(self):
        client = TestClient(panel.app)
        client.__enter__()
        self.addCleanup(client.__exit__, None, None, None)
        res = client.post('/api/auth/login',
                          json={'username': 'admin', 'password': 'admin'})
        self.assertEqual(res.status_code, 200, res.text)
        return client

    def test_missing_docker_streams_install_script_output(self):
        ssh = FakeDockerSSH(
            installed=False,
            stream_lines=['Reading package lists...',
                          'Setting up docker.io (26.1.5)',
                          'Docker version 26.1.5'])
        lines = []
        result = panel.ensure_docker_installed(ssh, on_line=lines.append)

        self.assertEqual(result, 'Docker installed successfully')
        self.assertEqual(lines[0], 'Docker is not installed; installing Docker...')
        self.assertIn('Reading package lists...', lines)
        self.assertIn('Setting up docker.io (26.1.5)', lines)
        self.assertEqual(len(ssh.install_calls), 1)
        script = ssh.install_calls[0]
        self.assertIn('echo "> apt-get update"', script)
        self.assertIn('echo "> apt-get install docker.io"', script)
        self.assertIn('stdbuf -oL -eL "$@"', script)
        self.assertIsNotNone(ssh.install_kwargs[0]['on_line'])

    def test_existing_docker_skips_install_script(self):
        ssh = FakeDockerSSH(installed=True, active=True)
        lines = []
        self.assertEqual(panel.ensure_docker_installed(ssh, on_line=lines.append),
                         'Docker already installed')
        self.assertEqual(lines, [])
        self.assertEqual(ssh.install_calls, [])

    def test_inactive_docker_service_is_started_before_installing(self):
        ssh = FakeDockerSSH(installed=True, active=False)
        lines = []
        self.assertEqual(panel.ensure_docker_installed(ssh, on_line=lines.append),
                         'Docker service started')
        self.assertEqual(ssh.install_calls, [])
        self.assertIn('Docker is installed but not running; starting Docker service...',
                      lines)

    def test_missing_docker_without_callback_keeps_old_runner_signature(self):
        class StrictSSH(FakeDockerSSH):
            def run_sudo_script(self, script, timeout=120):
                self.install_calls.append(script)
                self.installed = True
                self.active = True
                return 'Docker version 26.1.5', '', 0

        ssh = StrictSSH(installed=False)
        self.assertEqual(panel.ensure_docker_installed(ssh),
                         'Docker installed successfully')
        self.assertEqual(len(ssh.install_calls), 1)

    def test_install_api_puts_docker_output_into_the_journal(self):
        ssh = FakeDockerSSH(
            installed=False,
            stream_lines=['Reading package lists...',
                          'Setting up docker.io (26.1.5)',
                          'Docker version 26.1.5'])
        manager = mock.Mock()
        manager.install_protocol.return_value = {
            'status': 'success', 'awg_params': {}, 'log': []}
        client = self.admin()
        with mock.patch.object(panel, 'get_ssh', return_value=ssh), \
                mock.patch.object(panel, 'get_protocol_manager', return_value=manager), \
                mock.patch.object(panel, 'get_used_ports', return_value={}):
            res = client.post('/api/servers/0/install',
                              json={'protocol': 'awg3', 'port': '55424'})
        self.assertEqual(res.status_code, 200, res.text)
        progress = client.get('/api/servers/0/install/progress',
                              params={'protocol': 'awg3'})
        self.assertEqual(progress.status_code, 200, progress.text)
        payload = progress.json()
        self.assertEqual(payload['state'], 'success')
        texts = [line['text'] for line in payload['lines']]
        self.assertIn('checking Docker on the server', texts)
        self.assertIn('Docker is not installed; installing Docker...', texts)
        self.assertIn('Reading package lists...', texts)
        self.assertIn('Setting up docker.io (26.1.5)', texts)
        self.assertIn('Docker installed successfully', texts)
        self.assertTrue(ssh.disconnected)


if __name__ == '__main__':
    unittest.main()
