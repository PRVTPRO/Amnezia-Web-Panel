"""Regression tests for diagnostics install claiming, live logs and tasks.

The SSH transport fake mirrors SSHManager: every stdout/stderr line, including
the remainder, reaches on_line before the command returns, and out/err are the
raw streams. No real server or network is used.
"""
import asyncio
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
from diagnostics_service import DEFAULT_SPEEDTEST_BIN, DiagnosticsStore

PROBE_OUT = ('SPEEDTEST=/usr/local/bin/speedtest\n'
             'SPEEDTEST_VERSION=Speedtest by Ookla 1.2.0.84 Linux\n'
             'MTR=/usr/bin/mtr\nPING=/usr/bin/ping\n')
PROBE_EMPTY = ('SPEEDTEST=none\nSPEEDTEST_VERSION=\n'
               'MTR=none\nPING=none\n')


class FakeSSH:
    """Faithful SSH transport double: streams every out/err line to on_line."""

    def __init__(self, sudo_handler, command_handler):
        self.sudo_handler = sudo_handler
        self.command_handler = command_handler
        self.sudo_calls = []
        self.command_calls = []

    def connect(self):
        return True

    def disconnect(self):
        return None

    def run_sudo_command(self, command, timeout=60, on_line=None):
        self.sudo_calls.append((command, timeout))
        out, err, code = self.sudo_handler(command, timeout)
        if on_line is not None:
            for line in (out or '').splitlines():
                on_line(line)
            for line in (err or '').splitlines():
                on_line(line)
        return out, err, code

    def run_command(self, command, timeout=60):
        self.command_calls.append((command, timeout))
        if self.command_handler:
            return self.command_handler(command, timeout)
        return '', '', 0


class BlockingLiveSSH(FakeSSH):
    """Blocks inside the apt step after streaming all lines to on_line."""

    def __init__(self, sudo_handler, command_handler, live_out, live_err):
        super().__init__(sudo_handler, command_handler)
        self.live_out = live_out
        self.live_err = live_err
        self.live_started = threading.Event()
        self.live_release = threading.Event()
        self.captured_on_line = None

    def run_sudo_command(self, command, timeout=60, on_line=None):
        if 'apt-get' in command:
            self.sudo_calls.append((command, timeout))
            self.captured_on_line = on_line
            if on_line is not None:
                for line in (self.live_out.splitlines()
                             + self.live_err.splitlines()):
                    on_line(line)
            self.live_started.set()
            self.live_release.wait(5)
            return self.live_out, self.live_err, 0
        return super().run_sudo_command(command, timeout, on_line=on_line)


class DiagInstallIsolation(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self._data_file = panel.DATA_FILE
        self._store = panel.diag_store
        self._install_ops = dict(panel._INSTALL_OPS)
        self._install_active = dict(panel._INSTALL_ACTIVE)
        self._install_loaded = dict(panel._INSTALL_OPS_LOADED)
        self._diag_active = set(panel._DIAG_ACTIVE)
        self._diag_started = dict(panel._DIAG_STARTED)
        self._aux_ops = dict(panel._AUX_OPS)
        self._tasks = set(panel._DIAG_INSTALL_TASKS)
        self.addCleanup(shutil.rmtree, self.tmp, True)
        panel.DATA_FILE = os.path.join(self.tmp, 'data.json')
        panel.diag_store = DiagnosticsStore(panel.DATA_FILE + '.diagnostics_state.json')
        panel._INSTALL_OPS.clear()
        panel._INSTALL_ACTIVE.clear()
        panel._INSTALL_OPS_LOADED['done'] = False
        panel._DIAG_ACTIVE.clear()
        panel._DIAG_STARTED.clear()
        panel._AUX_OPS.clear()
        panel._DIAG_INSTALL_TASKS.clear()
        self.write_data()
        self.client = TestClient(panel.app)
        self.client.__enter__()
        self.addCleanup(self.client.__exit__, None, None, None)
        login = self.client.post('/api/auth/login',
                                 json={'username': 'admin', 'password': 'admin'})
        self.assertEqual(login.status_code, 200, login.text)

    def tearDown(self):
        panel.DATA_FILE = self._data_file
        panel.diag_store = self._store
        panel._INSTALL_OPS.clear()
        panel._INSTALL_OPS.update(self._install_ops)
        panel._INSTALL_ACTIVE.clear()
        panel._INSTALL_ACTIVE.update(self._install_active)
        panel._INSTALL_OPS_LOADED.clear()
        panel._INSTALL_OPS_LOADED.update(self._install_loaded)
        panel._DIAG_ACTIVE.clear()
        panel._DIAG_ACTIVE.update(self._diag_active)
        panel._DIAG_STARTED.clear()
        panel._DIAG_STARTED.update(self._diag_started)
        panel._AUX_OPS.clear()
        panel._AUX_OPS.update(self._aux_ops)
        panel._DIAG_INSTALL_TASKS.clear()
        panel._DIAG_INSTALL_TASKS.update(self._tasks)

    def write_data(self):
        with open(panel.DATA_FILE, 'w', encoding='utf-8') as handle:
            json.dump({
                'servers': [
                    {'name': 'Diag one', 'host': '198.51.100.10',
                     'ssh_port': 22, 'username': 'root', 'password': 'x',
                     'private_key': '', 'server_info': {},
                     'uid': 'diag-uid', 'protocols': {}},
                    {'name': 'Diag two', 'host': '198.51.100.11',
                     'ssh_port': 22, 'username': 'root', 'password': 'x',
                     'private_key': '', 'server_info': {},
                     'uid': 'diag-uid-2', 'protocols': {}},
                ],
                'users': [{'id': 'admin-id', 'username': 'admin',
                           'password_hash': panel.hash_password('admin'),
                           'role': 'admin', 'enabled': True}],
                'user_connections': [],
            }, handle)

    def wait_op(self, op_id, timeout=5.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            op = panel._INSTALL_OPS.get(op_id) or {}
            if op.get('state') not in (None, 'running', 'starting'):
                return op
            time.sleep(0.01)
        self.fail('install operation did not finish in time')

    def wait_tasks_empty(self, timeout=5.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if not panel._DIAG_INSTALL_TASKS:
                return
            time.sleep(0.01)
        self.fail('diagnostics install tasks were not discarded')

    def wait_for_line(self, op_id, text, timeout=5.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            body = self.client.get(
                f'/api/servers/0/diagnostics/install/{op_id}').json()
            if any(line.get('text') == text for line in body.get('lines', [])):
                return body, True
            time.sleep(0.01)
        return body, False

    def blocking_loss_ssh(self):
        live_out = '\n'.join([
            'live output before return',
            'password=supersecret and token=abc123',
            'x' * 3000,
            'duplicate line',
            'duplicate line',
        ])
        live_err = 'note api_key=topsecret'

        def sudo_handler(command, timeout):
            if 'apt-get' in command:
                return live_out, live_err, 0
            if 'command -v ping' in command:
                return '/usr/bin/mtr', '', 0
            return '', '', 0

        def command_handler(command, timeout):
            if command == panel.DIAG_PROBE_COMMAND:
                return PROBE_OUT, '', 0
            return 'ok', '', 0

        return BlockingLiveSSH(sudo_handler, command_handler,
                               live_out, live_err)

    def simple_loss_ssh(self):
        def sudo_handler(command, timeout):
            if 'apt-get' in command:
                return 'packages installed', '', 0
            if 'command -v ping' in command:
                return '/usr/bin/ping\n/usr/bin/mtr', '', 0
            return '', '', 0

        def command_handler(command, timeout):
            if command == panel.DIAG_PROBE_COMMAND:
                return PROBE_OUT, '', 0
            return 'ok', '', 0

        return FakeSSH(sudo_handler, command_handler)


class DiagInstallClaimTests(DiagInstallIsolation):
    def test_generic_install_claim_blocks_diag_start(self):
        op, error = panel._claim_install_operation(0, 'protocol', 10)
        self.assertIsNone(error)
        try:
            blocked = self.client.post(
                '/api/servers/0/diagnostics/install/start',
                json={'app': 'loss'})
            self.assertEqual(blocked.status_code, 409, blocked.text)
            self.assertEqual(blocked.json()['code'], 'busy')
            self.assertIn('another operation', blocked.json()['error'])
        finally:
            panel.op_finish(op, 'success', result={})
        self.assertFalse(panel._install_running(0))

    def test_aux_reservation_blocks_diag_start_and_is_per_server(self):
        token = panel._aux_reserve(0, 'ipv4_egress')
        self.assertTrue(token)
        other = panel._aux_reserve(1, 'ipv4_egress')
        self.assertTrue(other)
        try:
            blocked = self.client.post(
                '/api/servers/0/diagnostics/install/start',
                json={'app': 'loss'})
            self.assertEqual(blocked.status_code, 409, blocked.text)
            self.assertEqual(blocked.json()['code'], 'busy')
            self.assertIn('another operation', blocked.json()['error'])
        finally:
            panel._aux_release(1, other)
            panel._aux_release(0, token)

    def test_diag_install_blocks_other_claims_and_other_server_allowed(self):
        ssh = self.blocking_loss_ssh()
        release = ssh.live_release
        try:
            with mock.patch.object(panel, 'get_ssh', return_value=ssh):
                first = self.client.post(
                    '/api/servers/0/diagnostics/install/start',
                    json={'app': 'loss'})
                self.assertEqual(first.status_code, 200, first.text)
                op_id = first.json()['operation_id']
                self.assertTrue(ssh.live_started.wait(3))
                second = self.client.post(
                    '/api/servers/0/diagnostics/install/start',
                    json={'app': 'loss'})
                self.assertEqual(second.status_code, 409, second.text)
                self.assertEqual(second.json()['code'], 'busy')
                self.assertIn('already running', second.json()['error'])
                claimed, error = panel._claim_install_operation(0, 'protocol', 10)
                self.assertIsNone(claimed)
                self.assertEqual(error, 'operation_in_progress')
                self.assertIsNone(panel._aux_reserve(0, 'ipv4_egress'))
                other = panel._aux_reserve(1, 'ipv4_egress')
                self.assertTrue(other)
                panel._aux_release(1, other)
                other_claim, other_error = panel._claim_install_operation(
                    1, 'protocol', 10)
                self.assertIsNone(other_error)
                panel.op_finish(other_claim, 'success', result={})
                self.assertIn(('diag-uid', 'install'), panel._DIAG_ACTIVE)
                self.assertIn(op_id, panel._INSTALL_OPS)
                release.set()
                self.wait_op(op_id)
                self.wait_tasks_empty()
        finally:
            release.set()
        self.assertNotIn(('diag-uid', 'install'), panel._DIAG_ACTIVE)
        self.assertFalse(panel._install_running(0))

    def test_diag_task_failure_creation_closes_coroutine_and_frees_busy(self):
        real_create_task = asyncio.create_task
        captured = {}

        def failing_create_task(coro, *args, **kwargs):
            if getattr(coro, '__name__', '') == '_run_diag_install':
                captured['coro'] = coro
                raise RuntimeError('launch failed')
            return real_create_task(coro, *args, **kwargs)

        with mock.patch.object(panel.asyncio, 'create_task',
                               side_effect=failing_create_task):
            response = self.client.post(
                '/api/servers/0/diagnostics/install/start',
                json={'app': 'loss'})
        self.assertEqual(response.status_code, 500, response.text)
        self.assertEqual(response.json()['code'], 'install_failed')
        self.assertIsNotNone(captured.get('coro'))
        self.assertIsNone(captured['coro'].cr_frame)
        self.assertFalse(panel._install_running(0))
        self.assertFalse(panel._INSTALL_ACTIVE)
        states = [op['state'] for op in panel._INSTALL_OPS.values()]
        self.assertEqual(states, ['failed'])

        ssh = self.simple_loss_ssh()
        with mock.patch.object(panel, 'get_ssh', return_value=ssh):
            again = self.client.post(
                '/api/servers/0/diagnostics/install/start',
                json={'app': 'loss'})
            self.assertEqual(again.status_code, 200, again.text)
            op_id = again.json()['operation_id']
            self.wait_op(op_id)
            self.wait_tasks_empty()

    def test_task_exception_rolls_back_and_discards_reference(self):
        async def broken_runner(op_id, server_id, uid, app_name):
            await asyncio.sleep(0)
            raise RuntimeError('task exploded')

        with mock.patch.object(panel, '_run_diag_install', broken_runner):
            response = self.client.post(
                '/api/servers/0/diagnostics/install/start',
                json={'app': 'loss'})
            self.assertEqual(response.status_code, 200, response.text)
            op_id = response.json()['operation_id']
            op = self.wait_op(op_id)
            self.wait_tasks_empty()
        self.assertEqual(op['state'], 'failed')
        self.assertEqual(op['error']['code'], 'install_failed')
        self.assertNotIn(('diag-uid', 'install'), panel._DIAG_ACTIVE)
        self.assertFalse(panel._install_running(0))
        self.assertNotIn(op_id, panel._INSTALL_ACTIVE.values())

    def test_abort_does_not_remove_foreign_diag_active_key(self):
        op = panel.op_create(0, 'diag_loss', panel.DIAG_LOSS_INSTALL_TOTAL,
                             app='loss', server_uid='diag-uid',
                             cancel_requested=False)
        key = ('diag-uid', 'install')
        panel._DIAG_ACTIVE.add(key)
        try:
            panel._diag_abort_install_start(op, 'launch failed')
            self.assertEqual(op['state'], 'failed')
            self.assertIn(key, panel._DIAG_ACTIVE)
        finally:
            panel._DIAG_ACTIVE.discard(key)


class DiagUninstallClaimTests(DiagInstallIsolation):
    def test_uninstall_reserves_aux_and_blocks_claims_then_releases(self):
        panel.diag_store.update('diag-uid', lambda record: record.update(
            apps={'speedtest': {'installed': True,
                                'path': DEFAULT_SPEEDTEST_BIN}}))
        started = threading.Event()
        release = threading.Event()
        calls = []

        def sudo_handler(command, timeout):
            calls.append(command)
            started.set()
            release.wait(5)
            return 'UNINSTALLED=speedtest', '', 0

        def command_handler(command, timeout):
            return PROBE_EMPTY, '', 0

        ssh = FakeSSH(sudo_handler, command_handler)

        async def scenario():
            with mock.patch.object(panel, 'get_ssh', return_value=ssh):
                task = asyncio.create_task(panel._diag_uninstall(
                    0, {'uid': 'diag-uid'}, 'speedtest'))
                while not started.is_set():
                    await asyncio.sleep(0.01)
                self.assertTrue(panel._AUX_OPS.get(0))
                self.assertIsNone(panel._aux_reserve(0, 'ipv4_egress'))
                claimed, error = panel._claim_install_operation(0, 'protocol', 10)
                self.assertIsNone(claimed)
                self.assertEqual(error, 'operation_in_progress')
                self.assertIsNone(panel._diag_begin('diag-uid', 'install'))
                self.assertIsNone(panel._diag_begin('diag-uid', 'speedtest'))
                self.assertTrue(panel._diag_begin('diag-uid', 'loss'))
                panel._diag_end(('diag-uid', 'loss'))
                release.set()
                return await task

        try:
            response = asyncio.run(scenario())
        finally:
            release.set()
        self.assertIsInstance(response, dict)
        self.assertFalse(response['apps']['speedtest']['installed'])
        self.assertFalse(any(key[0] == 'diag-uid' for key in panel._DIAG_ACTIVE))
        self.assertNotIn(0, panel._AUX_OPS)
        self.assertFalse(panel._install_running(0))
        self.assertEqual(len(calls), 1)

    def test_uninstall_refused_while_third_party_install_is_active(self):
        panel.diag_store.update('diag-uid', lambda record: record.update(
            apps={'speedtest': {'installed': True,
                                'path': DEFAULT_SPEEDTEST_BIN}}))
        op, error = panel._claim_install_operation(0, 'protocol', 10)
        self.assertIsNone(error)
        try:
            with mock.patch.object(
                    panel, 'get_ssh',
                    side_effect=AssertionError('SSH must not run')):
                response = self.client.post(
                    '/api/servers/0/diagnostics/uninstall',
                    json={'app': 'speedtest'})
        finally:
            panel.op_finish(op, 'success', result={})
        self.assertEqual(response.status_code, 409, response.text)
        self.assertEqual(response.json()['code'], 'busy')
        self.assertIn('another operation', response.json()['error'])
        self.assertNotIn(0, panel._AUX_OPS)
        self.assertFalse(any(key[0] == 'diag-uid' for key in panel._DIAG_ACTIVE))
        self.assertFalse(panel._install_running(0))

    def test_uninstall_aux_releases_on_error_and_logs_safely(self):
        panel.diag_store.update('diag-uid', lambda record: record.update(
            apps={'speedtest': {'installed': True,
                                'path': DEFAULT_SPEEDTEST_BIN}}))
        log = []

        def failing_handler(command, timeout):
            raise RuntimeError('ssh broke')

        ssh_fail = FakeSSH(failing_handler,
                           lambda command, timeout: (PROBE_EMPTY, '', 0))

        async def failing():
            with mock.patch.object(panel, 'get_ssh', return_value=ssh_fail):
                return await panel._diag_uninstall(
                    0, {'uid': 'diag-uid'}, 'speedtest', log=log)

        response = asyncio.run(failing())
        self.assertEqual(response.status_code, 502)
        self.assertIn(b'ssh broke', response.body)
        self.assertNotIn(0, panel._AUX_OPS)
        self.assertFalse(any(key[0] == 'diag-uid' for key in panel._DIAG_ACTIVE))
        self.assertFalse(panel._install_running(0))

        ssh_ok = FakeSSH(
            lambda command, timeout: (
                'UNINSTALLED=speedtest\npassword=supersecret', '', 0),
            lambda command, timeout: (PROBE_EMPTY, '', 0))

        async def success():
            with mock.patch.object(panel, 'get_ssh', return_value=ssh_ok):
                return await panel._diag_uninstall(
                    0, {'uid': 'diag-uid'}, 'speedtest', log=log)

        ok = asyncio.run(success())
        self.assertIsInstance(ok, dict)
        self.assertFalse(ok['apps']['speedtest']['installed'])
        self.assertNotIn('supersecret', ' '.join(log))
        self.assertIn('UNINSTALLED=speedtest', log)
        self.assertNotIn(0, panel._AUX_OPS)
        self.assertFalse(any(key[0] == 'diag-uid' for key in panel._DIAG_ACTIVE))


class DiagInstallStreamTests(DiagInstallIsolation):
    def test_live_lines_reach_journal_before_ssh_returns(self):
        ssh = self.blocking_loss_ssh()
        release = ssh.live_release
        try:
            with mock.patch.object(panel, 'get_ssh', return_value=ssh):
                first = self.client.post(
                    '/api/servers/0/diagnostics/install/start',
                    json={'app': 'loss'})
                self.assertEqual(first.status_code, 200, first.text)
                op_id = first.json()['operation_id']
                self.assertTrue(ssh.live_started.wait(3))
                body, found = self.wait_for_line(
                    op_id, 'live output before return')
                self.assertTrue(found, body['lines'])
                self.assertEqual(body['state'], 'running')
                self.assertLessEqual(body['percent'], 99)
                self.assertTrue(panel._DIAG_INSTALL_TASKS)
                self.assertFalse(all(task.done()
                                     for task in panel._DIAG_INSTALL_TASKS))
                release.set()
                op = self.wait_op(op_id)
                self.wait_tasks_empty()
                final = self.client.get(
                    f'/api/servers/0/diagnostics/install/{op_id}').json()
        finally:
            release.set()
        self.assertEqual(op['state'], 'success')
        self.assertEqual(final['percent'], 100)
        texts = [line['text'] for line in final['lines']
                 if line['stage'] == 'install']
        self.assertEqual(texts.count('live output before return'), 1, texts)
        self.assertEqual(texts.count('duplicate line'), 2, texts)
        self.assertFalse(any('supersecret' in text for text in texts))
        self.assertFalse(any('topsecret' in text for text in texts))
        self.assertFalse(any('abc123' in text for text in texts))
        sanitized = [text for text in texts if 'password=***' in text]
        self.assertEqual(len(sanitized), 1, texts)
        self.assertIn('token=***', sanitized[0])
        self.assertEqual(
            sum('api_key=***' in text for text in texts), 1, texts)
        self.assertTrue(all(len(text) <= 2000 for text in texts))
        self.assertTrue(any(len(text) == 2000 for text in texts))
        callback = ssh.captured_on_line
        self.assertIsNotNone(callback)
        lines_before = list(panel._INSTALL_OPS[op_id]['lines'])
        callback('late line after step finished')
        time.sleep(0.05)
        after = panel._INSTALL_OPS[op_id]['lines']
        self.assertEqual(len(after), len(lines_before))
        self.assertFalse(any('late line after step finished' in line['text']
                             for line in after))
        self.assertNotIn(('diag-uid', 'install'), panel._DIAG_ACTIVE)

    def test_stage_logs_out_and_err_when_no_live_lines_arrive(self):
        calls = []

        def fake_sudo(server, command, timeout, on_line=None):
            calls.append(command)
            if 'apt-get' in command:
                return 'out line', 'err line', 0
            if 'command -v ping' in command:
                return '/usr/bin/mtr', '', 0
            return '', '', 0

        def fake_ssh(server, command, timeout):
            if command == panel.DIAG_PROBE_COMMAND:
                return PROBE_OUT, '', 0
            return 'ok', '', 0

        with mock.patch.object(panel, '_diag_sudo_ssh', side_effect=fake_sudo), \
                mock.patch.object(panel, '_diag_ssh', side_effect=fake_ssh):
            op_id = self.client.post(
                '/api/servers/0/diagnostics/install/start',
                json={'app': 'loss'}).json()['operation_id']
            op = self.wait_op(op_id)
            self.wait_tasks_empty()
        texts = [line['text'] for line in op['lines']
                 if line['stage'] == 'install']
        self.assertEqual(texts.count('out line'), 1, texts)
        self.assertEqual(texts.count('err line'), 1, texts)
        self.assertEqual(op['state'], 'success')

    def test_relay_output_is_logged_after_live_download_failure(self):
        op = panel.op_create(
            0, 'diag_speedtest', panel.DIAG_SPEEDTEST_INSTALL_TOTAL,
            app='speedtest', server_uid='diag-uid', cancel_requested=False)
        temp_dir = '/tmp/amnezia-diag-install-0123456789abcdef'

        def fake_sudo(server, command, timeout, on_line=None):
            if on_line is not None:
                on_line('curl live failure')
            return '', 'curl: (28) timed out', 28

        async def scenario():
            with mock.patch.object(panel, '_diag_sudo_ssh',
                                   side_effect=fake_sudo), \
                    mock.patch.object(
                        panel, '_diag_relay',
                        return_value=('relayed out', 'relayed err', 0)):
                return await panel._diag_install_stage(
                    op, {'uid': 'diag-uid'}, 'download', 'curl -fsSL',
                    30, time.monotonic() + 60, temp_dir=temp_dir)

        try:
            state, error, _result = asyncio.run(scenario())
        finally:
            op_finish = panel.op_finish
            op_finish(op, 'failed', error={'code': 'cancelled',
                                           'message': 'cancelled'})
            panel._INSTALL_OPS.pop(op['id'], None)
            panel._INSTALL_ACTIVE.pop((0, 'diag_speedtest'), None)
        self.assertEqual(state, 'ok', error)
        texts = [line['text'] for line in op['lines']
                 if line['stage'] == 'download']
        self.assertEqual(texts.count('curl live failure'), 1, texts)
        self.assertEqual(texts.count('relayed out'), 1, texts)
        self.assertEqual(texts.count('relayed err'), 1, texts)
        self.assertIn('Direct download failed (curl 28); trying verified panel transfer',
                      texts)

    def test_cancel_between_steps_still_marks_cancelled(self):
        ssh = self.blocking_loss_ssh()
        release = ssh.live_release
        try:
            with mock.patch.object(panel, 'get_ssh', return_value=ssh):
                op_id = self.client.post(
                    '/api/servers/0/diagnostics/install/start',
                    json={'app': 'loss'}).json()['operation_id']
                self.assertTrue(ssh.live_started.wait(3))
                cancel = self.client.post(
                    f'/api/servers/0/diagnostics/install/{op_id}/cancel')
                self.assertEqual(cancel.status_code, 200, cancel.text)
                running = self.client.get(
                    f'/api/servers/0/diagnostics/install/{op_id}').json()
                self.assertEqual(running['state'], 'running')
                self.assertTrue(running['cancelling'])
                self.assertLessEqual(running['percent'], 99)
                release.set()
                op = self.wait_op(op_id)
                self.wait_tasks_empty()
        finally:
            release.set()
        self.assertEqual(op['state'], 'cancelled')
        self.assertEqual(op['error']['code'], 'cancelled')
        self.assertNotIn(('diag-uid', 'install'), panel._DIAG_ACTIVE)

    def test_stream_closes_on_cancelled_error(self):
        op = panel.op_create(
            0, 'diag_loss', panel.DIAG_LOSS_INSTALL_TOTAL,
            app='loss', server_uid='diag-uid', cancel_requested=False)
        started = threading.Event()
        release = threading.Event()
        captured = {}

        def fake_sudo(server, command, timeout, on_line=None):
            captured['on_line'] = on_line
            if on_line is not None:
                on_line('before cancel')
            started.set()
            release.wait(5)
            return 'before cancel', '', 0

        async def scenario():
            with mock.patch.object(panel, '_diag_sudo_ssh',
                                   side_effect=fake_sudo):
                task = asyncio.create_task(panel._diag_install_stage(
                    op, {'uid': 'diag-uid'}, 'install', 'cmd', 30,
                    time.monotonic() + 60))
                while not started.is_set():
                    await asyncio.sleep(0.01)
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    pass
                release.set()

        try:
            asyncio.run(scenario())
        finally:
            release.set()
            panel.op_finish(op, 'failed',
                            error={'code': 'cancelled', 'message': 'cancelled'})
            panel._INSTALL_OPS.pop(op['id'], None)
            panel._INSTALL_ACTIVE.pop((0, 'diag_loss'), None)
        texts = [line['text'] for line in op['lines']]
        self.assertEqual(texts.count('before cancel'), 1, texts)
        captured['on_line']('late after cancel')
        time.sleep(0.05)
        texts = [line['text'] for line in op['lines']]
        self.assertFalse(any('late after cancel' in text for text in texts))

    def test_sudo_helper_forwards_on_line_directly(self):
        received = []

        class StreamingSSH:
            def connect(self):
                return True

            def disconnect(self):
                return None

            def run_sudo_command(self, command, timeout=60, on_line=None):
                if on_line is not None:
                    on_line('first')
                received.append((command, timeout, on_line is not None))
                return 'first', '', 0

        ssh = StreamingSSH()
        with mock.patch.object(panel, 'get_ssh', return_value=ssh):
            out, err, code = panel._diag_sudo_ssh(
                {'name': 'test'}, 'echo hi', 11, on_line=lambda _line: None)
        self.assertEqual((out, err, code), ('first', '', 0))
        self.assertEqual(len(received), 1)
        self.assertTrue(received[0][2])
        self.assertEqual(received[0][1], 11)


if __name__ == '__main__':
    unittest.main()
