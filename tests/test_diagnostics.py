"""Network diagnostics add-ons: parsers, target guard and the HTTP contract.

The SSH layer is mocked: these tests fix what the panel sends, what it accepts
back and what it stores, without a server or a network.
"""
import json
import os
import shlex
import shutil
import tempfile
import threading
import time
import unittest
from unittest import mock

from fastapi.testclient import TestClient

import app as panel
from diagnostics_service import (
    DEFAULT_SPEEDTEST_BIN,
    DEFAULT_TARGETS,
    LOSS_INSTALL,
    LOSS_VERIFY_COMMAND,
    DiagnosticsStore,
    add_target,
    error_text,
    loss_uninstall_command,
    mtr_command,
    new_install_temp_dir,
    normalize_target,
    parse_mtr,
    parse_ping,
    parse_probe,
    parse_speedtest,
    parse_speedtest_progress,
    ping_command,
    ping_result_valid,
    remove_target,
    speedtest_cleanup_command,
    speedtest_command,
    speedtest_download_command,
    speedtest_existing_command,
    speedtest_extract_command,
    speedtest_install_command,
    speedtest_prepare_command,
    speedtest_uninstall_command,
    speedtest_verify_command,
    state_view,
)
from managers.ssh_manager import SSHManager

PROBE_OUT = ('SPEEDTEST=/usr/local/bin/speedtest\n'
             'SPEEDTEST_VERSION=Speedtest by Ookla 1.2.0.84 (ea6b6773cf) Linux\n'
             'MTR=/usr/bin/mtr\nPING=/usr/bin/ping\n')
FOREIGN_PROBE_OUT = ('SPEEDTEST=/usr/bin/speedtest\n'
                     'SPEEDTEST_VERSION=speedtest-cli 2.1.3\n'
                     'MTR=/usr/bin/mtr\nPING=/usr/bin/ping\n')
SPEEDTEST_OUT = json.dumps({
    'ping': {'jitter': 0.4, 'latency': 6.8},
    'download': {'bandwidth': 118000000},
    'upload': {'bandwidth': 47000000},
    'isp': 'Tele2',
    'server': {'name': 'Stockholm', 'location': 'Stockholm'},
    'result': {'url': 'https://www.speedtest.net/result/c/abc'},
})
PING_OUT = ('20 packets transmitted, 20 received, 0% packet loss, time 3800ms\n'
            'rtt min/avg/max/mdev = 6.123/7.456/9.789/0.123 ms')
PING_100_OUT = ('20 packets transmitted, 0 received, 100% packet loss, time 19000ms\n')
PING_ZERO_OUT = ('20 packets transmitted, 20 received, 0% packet loss, time 100ms\n'
                 'rtt min/avg/max/mdev = 0.000/0.000/0.000/0.000 ms')
MTR_JSON = json.dumps({'report': {'hubs': [
    {'count': 1, 'host': '198.51.100.1', 'Loss%': 0.0, 'Snt': 5,
     'Avg': 1.0, 'Best': 0.5, 'Wrst': 1.5},
    {'count': 2, 'host': '???', 'Loss%': 100.0, 'Snt': 5,
     'Avg': 0.0, 'Best': 0.0, 'Wrst': 0.0},
    {'count': 3, 'host': 'bad', 'Loss%': 'oops', 'Snt': 'bad',
     'Avg': None, 'Best': False, 'Wrst': {}},
]}})
PROBE_UNINSTALLED = ('SPEEDTEST=none\nSPEEDTEST_VERSION=\n'
                     'MTR=/usr/bin/mtr\nPING=/usr/bin/ping\n')
PROBE_EMPTY = ('SPEEDTEST=none\nSPEEDTEST_VERSION=\n'
               'MTR=none\nPING=none\n')


class RecordingSSH:
    """Fake SSH transport distinguishing run_command and run_sudo_command."""
    def __init__(self, sudo_handler=None, command_handler=None):
        self.sudo_calls = []
        self.command_calls = []
        self.sudo_handler = sudo_handler
        self.command_handler = command_handler

    def connect(self):
        return True

    def disconnect(self):
        return None

    def run_sudo_command(self, command, timeout=60, on_line=None):
        self.sudo_calls.append((command, timeout))
        if self.sudo_handler:
            return self.sudo_handler(command, timeout)
        return '', '', 0

    def run_command(self, command, timeout=60):
        self.command_calls.append((command, timeout))
        if self.command_handler:
            return self.command_handler(command, timeout)
        return '', '', 0


class ParserTests(unittest.TestCase):
    def test_targets_accept_addresses_and_reject_shell_input(self):
        self.assertEqual(normalize_target(' 1.1.1.1 '), '1.1.1.1')
        self.assertEqual(normalize_target('Example.COM.'), 'example.com')
        self.assertEqual(normalize_target('2a01:4f8::1'), '2a01:4f8::1')
        for bad in ('', 'a b', 'example.com; rm -rf /', '$(id)', '1.1.1.1/24',
                    '-oops.example', 'x' * 300):
            self.assertIsNone(normalize_target(bad), bad)

    def test_add_target_guards_duplicates_and_limit(self):
        targets, error = add_target(list(DEFAULT_TARGETS), 'example.com')
        self.assertIsNone(error)
        self.assertIn('example.com', targets)
        self.assertEqual(add_target(targets, 'example.com'), (targets, 'duplicate_target'))
        self.assertEqual(add_target(targets, 'bad host')[0], targets)
        full = ['t%d.example.com' % i for i in range(8)]
        self.assertEqual(add_target(full, 'extra.example.com')[1], 'too_many_targets')

    def test_remove_target_drops_defaults_too(self):
        targets, error = remove_target(list(DEFAULT_TARGETS), '1.1.1.1')
        self.assertIsNone(error)
        self.assertNotIn('1.1.1.1', targets)
        self.assertEqual(len(targets), 3)
        self.assertEqual(remove_target(targets, '1.1.1.1')[1], 'target_not_found')
        self.assertEqual(remove_target(targets, 'a b')[1], 'invalid_target')

    def test_emptied_list_stays_empty(self):
        targets = list(DEFAULT_TARGETS)
        for target in list(DEFAULT_TARGETS):
            targets, error = remove_target(targets, target)
            self.assertIsNone(error)
        self.assertEqual(targets, [])
        # Seeds must not reappear from the read path once removed by the user.
        self.assertEqual(state_view({'targets': []})['targets'], [])
        self.assertEqual(state_view({})['targets'], list(DEFAULT_TARGETS))

    def test_ping_command_quotes_the_target(self):
        command = ping_command('example.com')
        self.assertIn('export LC_ALL=C', command)
        self.assertIn('ping -n -c 20 -W 2', command)
        self.assertIn('example.com', command)
        self.assertIn('[ "$(id -u)" = 0 ]', command)

    def test_parse_ping_reads_loss_and_rtt(self):
        result = parse_ping(PING_OUT)
        self.assertEqual(result['loss_pct'], 0.0)
        self.assertEqual((result['rtt_min'], result['rtt_avg'], result['rtt_max']),
                         (6.1, 7.5, 9.8))
        self.assertEqual((result['sent'], result['received']), (20, 20))
        self.assertTrue(ping_result_valid(result))
        dead = parse_ping('ping: connect: Network is unreachable')
        self.assertIsNone(dead['loss_pct'])
        self.assertIsNone(dead['rtt_avg'])
        self.assertFalse(ping_result_valid(dead))

    def test_parse_ping_keeps_100_percent_and_zero_rtt(self):
        dead = parse_ping(PING_100_OUT)
        self.assertEqual(dead['loss_pct'], 100.0)
        self.assertEqual((dead['sent'], dead['received']), (20, 0))
        self.assertIsNone(dead['rtt_avg'])
        self.assertTrue(ping_result_valid(dead))
        zero = parse_ping(PING_ZERO_OUT)
        self.assertEqual((zero['rtt_min'], zero['rtt_avg'], zero['rtt_max']),
                         (0.0, 0.0, 0.0))
        self.assertEqual(zero['loss_pct'], 0.0)
        self.assertTrue(ping_result_valid(zero))
        mismatch = parse_ping(
            '20 packets transmitted, 20 received, 50% packet loss, time 1ms')
        self.assertIsNone(mismatch['loss_pct'])
        self.assertFalse(ping_result_valid(mismatch))

    def test_parse_speedtest_converts_bytes_per_second(self):
        result = parse_speedtest(SPEEDTEST_OUT)
        self.assertEqual(result['download_mbps'], 944.0)
        self.assertEqual(result['upload_mbps'], 376.0)
        self.assertEqual((result['ping_ms'], result['jitter_ms']), (6.8, 0.4))
        self.assertEqual(result['isp'], 'Tele2')
        with self.assertRaises(ValueError):
            parse_speedtest('Speedtest by Ookla\nno json here')

    def test_parse_speedtest_keeps_zero_and_nulls_missing_fields(self):
        result = parse_speedtest(json.dumps({
            'download': {'bandwidth': 0}, 'upload': {'bandwidth': 0},
            'ping': {'latency': 0, 'jitter': 0},
        }))
        self.assertEqual(result['download_mbps'], 0.0)
        self.assertEqual(result['upload_mbps'], 0.0)
        self.assertEqual((result['ping_ms'], result['jitter_ms']), (0.0, 0.0))
        self.assertIsNone(result['isp'])
        self.assertIsNone(result['server'])
        self.assertIsNone(result['url'])

    def test_parse_speedtest_rejects_non_numeric_and_broken_shapes(self):
        bad = [
            '[]', '{"download": [], "upload": {}}',
            '{"download": {"bandwidth": "fast"}, "upload": {"bandwidth": 1}}',
            '{"download": {"bandwidth": NaN}, "upload": {"bandwidth": 1}}',
            '{"download": {"bandwidth": 1}}',
        ]
        for text in bad:
            with self.subTest(text=text):
                with self.assertRaises(ValueError):
                    parse_speedtest(text)

    def test_parse_progress_returns_live_values(self):
        text = ('{"type":"ping","ping":{"latency":4.2,"jitter":0.3}}\n'
                '{"type":"download","download":{"bandwidth":150000000}}\n'
                '{"type":"upload","upload":{"bandwidth":62500000}}\n')
        state = parse_speedtest_progress(text)
        self.assertEqual(state['state'], 'running')
        self.assertEqual(state['phase'], 'upload')
        self.assertEqual(state['download_mbps'], 1200.0)
        self.assertEqual(state['upload_mbps'], 500.0)
        self.assertEqual((state['ping_ms'], state['jitter_ms']), (4.2, 0.3))

    def test_parse_progress_marks_finished_result(self):
        text = ('{"type":"result","download":{"bandwidth":125000000},'
                '"upload":{"bandwidth":62500000},"ping":{"latency":7.2,"jitter":0.5},'
                '"isp":"X","server":{"name":"S"},"result":{"url":"u"}}\n'
                '@@RC@@0\n@@ERR@@')
        state = parse_speedtest_progress(text)
        self.assertEqual(state['state'], 'done')
        self.assertEqual(state['result']['download_mbps'], 1000.0)
        self.assertEqual(state['result']['upload_mbps'], 500.0)

    def test_parse_progress_requires_rc_zero_and_valid_final(self):
        result_line = (
            '{"type":"result","download":{"bandwidth":125000000},'
            '"upload":{"bandwidth":62500000},"ping":{"latency":7.2}}')
        failed = parse_speedtest_progress(result_line + '\n@@RC@@1\n@@ERR@@boom')
        self.assertEqual(failed['state'], 'failed')
        self.assertNotIn('result', failed)
        bad_final = parse_speedtest_progress(
            '{"type":"result","download":{"bandwidth":"x"},"upload":{}}\n'
            '@@RC@@0\n@@ERR@@')
        self.assertEqual(bad_final['state'], 'failed')
        self.assertNotIn('result', bad_final)
        no_result = parse_speedtest_progress('@@RC@@0\n@@ERR@@')
        self.assertEqual(no_result['state'], 'failed')

    def test_parse_progress_keeps_zeros_and_missing_as_null(self):
        text = ('{"type":"ping","ping":{"latency":0,"jitter":0}}\n'
                '{"type":"download","download":{"bandwidth":0}}\n'
                '{"type":"upload","upload":{"bandwidth":0}}\n')
        state = parse_speedtest_progress(text)
        self.assertEqual((state['download_mbps'], state['upload_mbps']),
                         (0.0, 0.0))
        self.assertEqual((state['ping_ms'], state['jitter_ms']), (0.0, 0.0))
        missing = parse_speedtest_progress(
            '{"type":"result","download":{"bandwidth":0},"upload":{"bandwidth":0},'
            '"ping":{"latency":"bad","jitter":null}}\n@@RC@@0\n@@ERR@@')
        self.assertEqual(missing['state'], 'done')
        self.assertEqual(missing['result']['download_mbps'], 0.0)
        self.assertIsNone(missing['result']['ping_ms'])
        self.assertIsNone(missing['result']['jitter_ms'])
        broken = parse_speedtest_progress(
            '[1,2,3]\n{"type":"download","download":[]}\n'
            '{"type":"result","download":{"bandwidth":"x"},"upload":{}}\n'
            '@@RC@@0\n@@ERR@@not a crash')
        self.assertEqual(broken['state'], 'failed')

    def test_mtr_command_is_bounded_and_quotes_target(self):
        command = mtr_command('example.com')
        self.assertIn('mtr -j -n -c 5', command)
        self.assertNotIn(' -r ', command)
        self.assertNotIn('--report', command)
        self.assertIn('timeout 25', command)
        self.assertIn('example.com', command)
        with self.assertRaises(ValueError):
            mtr_command('example.com; rm -rf')

    def test_parse_mtr_maps_report_hubs_and_nulls_unknowns(self):
        hops = parse_mtr(MTR_JSON)
        self.assertEqual([hop['hop'] for hop in hops], [1, 2, 3])
        self.assertEqual(hops[0], {
            'hop': 1, 'host': '198.51.100.1', 'loss_pct': 0.0, 'sent': 5,
            'rtt_avg': 1.0, 'rtt_min': 0.5, 'rtt_max': 1.5,
        })
        self.assertIsNone(hops[1]['host'])
        self.assertEqual(hops[1]['loss_pct'], 100.0)
        self.assertIsNone(hops[1]['rtt_avg'])
        self.assertIsNone(hops[1]['rtt_min'])
        self.assertIsNone(hops[1]['rtt_max'])
        self.assertEqual(hops[2]['hop'], 3)
        for key in ('loss_pct', 'sent', 'rtt_avg', 'rtt_min', 'rtt_max'):
            self.assertIsNone(hops[2][key])
        for bad in ('', '{}', '{"report": {}}',
                    '{"report": {"hubs": []}}',
                    '{"report": {"hubs": [{}]}}',
                    '{"report": {"hubs": [{"count": 1}]}}',
                    '{"report": {"hubs": [{"host": "???"}]}}'):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    parse_mtr(bad)
        with self.assertRaises(ValueError):
            parse_mtr('{"report": {"hubs": "ok"}}')
        with self.assertRaises(ValueError):
            parse_mtr('not json')

    def test_install_stage_commands_are_staged_without_recursive_delete(self):
        temp_dir = new_install_temp_dir()
        commands = [
            speedtest_prepare_command(temp_dir),
            speedtest_download_command(temp_dir),
            speedtest_extract_command(temp_dir),
            speedtest_install_command(temp_dir),
            speedtest_verify_command(),
            speedtest_cleanup_command(temp_dir),
            LOSS_INSTALL,
            LOSS_VERIFY_COMMAND,
        ]
        joined = '\n'.join(commands)
        self.assertNotIn('rm -rf', joined)
        self.assertIn('mkdir -m 700', commands[0])
        self.assertIn('ookla-speedtest-1.2.0', commands[1])
        self.assertIn('tar xzf', commands[2])
        self.assertIn('install -m 0755', commands[3])
        self.assertIn('Speedtest by Ookla', commands[4])
        self.assertIn('rmdir', commands[5])
        self.assertIn('existing speedtest binary is not recognized', commands[0])
        self.assertIn('existing speedtest binary is not recognized', commands[3])
        self.assertIn('apt-get update', commands[0])
        self.assertIn('--no-remove', commands[6])
        self.assertIn('apt-get update', commands[6])
        self.assertIn('MTR_PRESENT=1', commands[6])
        self.assertIn('mtr-tiny', commands[6])
        self.assertIn('iputils-ping', commands[6])
        self.assertIn('command -v ping', commands[7])
        self.assertIn('command -v mtr', commands[7])
        with self.assertRaises(ValueError):
            speedtest_prepare_command('/tmp/not-a-private-dir')

    def test_uninstall_command_builders_are_safe_and_verified(self):
        speed = speedtest_uninstall_command()
        self.assertIn('EXTRA=/usr/bin/speedtest', speed)
        self.assertIn('dpkg-query -S "$EXTRA"', speed)
        self.assertIn('31f1124c5ab8acdae6b9fe1741e704df420f9f2e7d429679fabe62075453c051', speed)
        self.assertLess(speed.index('cmp -s -- "$EXTRA"'), speed.index('mv -- "$EXTRA"'))
        loss = loss_uninstall_command()
        existing = speedtest_existing_command()
        for text in (speed, loss):
            self.assertNotIn('rm -rf', text)
            self.assertIn('/var/lib/amnezia-panel-diag-backups', text)
            self.assertIn('apt-get -s remove', text)
            self.assertIn("grep -Eq '^(Inst|Purg) '", text)
            self.assertIn('package.tar.gz', text)
            self.assertIn('tar -tzf', text)
            self.assertIn('tar -dzf', text)
            self.assertIn('metadata/package-info.txt', text)
            self.assertIn('metadata/files.list', text)
        self.assertIn('Speedtest by Ookla', speed)
        self.assertIn('PKG=speedtest', speed)
        self.assertIn('speedtest.removed', speed)
        self.assertNotIn('speedtest-cli', speed)
        self.assertIn('mtr-tiny', loss)
        self.assertIn('pkg_status mtr', loss)
        self.assertNotIn('iputils-ping', loss)
        self.assertNotIn('speedtest-cli', loss)
        self.assertIn('Speedtest by Ookla', existing)
        self.assertIn('AWP_SPEEDTEST_EXISTS=', existing)
        self.assertIn('command -v ping', LOSS_INSTALL)
        self.assertIn('command -v mtr', LOSS_INSTALL)
        self.assertIn('--no-remove', LOSS_INSTALL)
        self.assertNotIn('autoremove', LOSS_INSTALL.replace('AutomaticRemove', ''))

    def test_error_text_redacts_credentials(self):
        text = error_text('password=supersecret token: abc https://u:p@example.com/x')
        self.assertNotIn('supersecret', text)
        self.assertNotIn('abc', text)
        self.assertNotIn('u:p@', text)
        self.assertIn('password=***', text)

    def test_parse_probe_reports_install_state(self):
        apps = parse_probe(PROBE_OUT)
        self.assertTrue(apps['speedtest']['installed'])
        self.assertEqual(apps['speedtest']['version'], '1.2.0.84')
        self.assertEqual(apps['speedtest']['path'], '/usr/local/bin/speedtest')
        self.assertTrue(apps['loss']['installed'])
        missing = parse_probe('SPEEDTEST=none\nSPEEDTEST_VERSION=\nMTR=none\nPING=/usr/bin/ping')
        self.assertFalse(missing['speedtest']['installed'])
        self.assertFalse(missing['loss']['installed'])

    def test_foreign_speedtest_is_not_ookla(self):
        apps = parse_probe(FOREIGN_PROBE_OUT)
        self.assertFalse(apps['speedtest']['installed'])
        self.assertEqual(apps['speedtest']['path'], '')

    def test_speedtest_command_uses_valid_path_only(self):
        self.assertEqual(speedtest_command('/opt/ookla/speedtest'),
                         '/opt/ookla/speedtest --accept-license --accept-gdpr -f json')
        self.assertTrue(speedtest_command('speedtest; rm -rf /')
                        .startswith(DEFAULT_SPEEDTEST_BIN + ' '))


class StoreTests(unittest.TestCase):
    def test_store_roundtrip_and_defaults(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        store = DiagnosticsStore(os.path.join(tmp, 'state.json'))
        self.assertEqual(store.read('srv')['targets'], list(DEFAULT_TARGETS))
        store.update('srv', lambda record: record['targets'].append('example.com'))
        store.update('srv', lambda record: record.update(speedtest={'download_mbps': 1}))
        view = store.read('srv')
        self.assertIn('example.com', view['targets'])
        self.assertEqual(view['speedtest'], {'download_mbps': 1})


class DiagnosticsApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self._data_file = panel.DATA_FILE
        self._store = panel.diag_store
        self._install_ops = dict(panel._INSTALL_OPS)
        self._install_active = dict(panel._INSTALL_ACTIVE)
        self._install_loaded = dict(panel._INSTALL_OPS_LOADED)
        self._diag_active = set(panel._DIAG_ACTIVE)
        self._diag_started = dict(panel._DIAG_STARTED)
        panel.DATA_FILE = os.path.join(self.tmp, 'data.json')
        panel.diag_store = DiagnosticsStore(panel.DATA_FILE + '.diagnostics_state.json')
        panel._INSTALL_OPS.clear()
        panel._INSTALL_ACTIVE.clear()
        panel._INSTALL_OPS_LOADED['done'] = False
        panel._DIAG_ACTIVE.clear()
        panel._DIAG_STARTED.clear()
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
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write_data(self, data=None):
        with open(panel.DATA_FILE, 'w', encoding='utf-8') as handle:
            json.dump(data or {'servers': [{
                'name': 'Diag box', 'host': '198.51.100.10', 'ssh_port': 22,
                'username': 'root', 'password': 'x', 'private_key': '',
                'server_info': {}, 'uid': 'diag-uid', 'protocols': {},
            }], 'users': [{'id': 'admin-id', 'username': 'admin',
                           'password_hash': panel.hash_password('admin'),
                           'role': 'admin', 'enabled': True}],
                'user_connections': []}, handle)

    def wait_op(self, op_id, timeout=5.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            op = panel._INSTALL_OPS.get(op_id) or {}
            if op.get('state') not in (None, 'running', 'starting'):
                return op
            time.sleep(0.01)
        self.fail('install operation did not finish in time')

    def fake_ssh(self, server, command, timeout):
        if command == panel.DIAG_PROBE_COMMAND:
            return PROBE_OUT, '', 0
        if command.endswith('--accept-license --accept-gdpr -f json'):
            return SPEEDTEST_OUT, '', 0
        return PING_OUT, '', 0

    def install_fake(self, server, command, timeout, on_line=None):
        if 'AWP_SPEEDTEST_EXISTS=' in command:
            return '', '', 0
        if command == panel.DIAG_PROBE_COMMAND:
            return PROBE_OUT, '', 0
        if 'mtr -j' in command:
            return MTR_JSON, '', 0
        if 'mkdir -m 700' in command:
            return 'prepared', '', 0
        if 'curl -fsSL' in command:
            return 'downloaded', '', 0
        if 'tar xzf' in command:
            return 'extracted', '', 0
        if 'install -m 0755' in command:
            return 'installed', '', 0
        if 'speedtest --version' in command:
            return 'Speedtest by Ookla 1.2.0', '', 0
        if 'apt-get' in command:
            return 'packages installed', '', 0
        if 'command -v ping' in command:
            return '/usr/bin/ping\n/usr/bin/mtr', '', 0
        if 'rmdir --' in command or 'find ' in command:
            return '', '', 0
        return 'ok', '', 0

    def test_status_returns_defaults(self):
        response = self.client.get('/api/servers/0/diagnostics/status')
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()['targets'], list(DEFAULT_TARGETS))

    def test_server_page_diagnostics_button_uses_stored_state_without_ssh(self):
        no_ssh = mock.Mock(side_effect=AssertionError('SSH must not run for the page'))

        def button_tag():
            response = self.client.get('/server/0')
            self.assertEqual(response.status_code, 200)
            marker = response.text.index('id="diagnosticsBtn"')
            start = response.text.rindex('<button', 0, marker)
            end = response.text.index('>', start)
            return response.text[start:end + 1]

        with mock.patch.object(panel, '_diag_ssh', no_ssh), \
                mock.patch.object(panel, '_diag_sudo_ssh', no_ssh):
            self.assertIn(' hidden', button_tag())
            cases = (
                ({'speedtest': {'installed': False},
                  'loss': {'installed': False, 'mtr': '', 'ping': '/usr/bin/ping'}}, False),
                ({'speedtest': {'installed': True, 'version': '1.2.0'},
                  'loss': {'installed': False}}, True),
                ({'speedtest': {'installed': False},
                  'loss': {'installed': True, 'mtr': '/usr/bin/mtr'}}, True),
                ({'speedtest': {'installed': True, 'version': '1.2.0'},
                  'loss': {'installed': True, 'mtr': '/usr/bin/mtr'}}, True),
            )
            for apps, visible in cases:
                panel.diag_store.update(
                    'diag-uid', lambda record, apps=apps: record.update(apps=apps))
                tag = button_tag()
                self.assertEqual(' hidden' in tag, not visible, (apps, tag))
        no_ssh.assert_not_called()

    def test_unknown_server_is_404(self):
        self.assertEqual(self.client.get('/api/servers/5/diagnostics/status').status_code, 404)

    def test_targets_accept_one_and_reject_junk(self):
        bad = self.client.post('/api/servers/0/diagnostics/targets', json={'target': '$(reboot)'})
        self.assertEqual(bad.status_code, 400)
        self.assertEqual(bad.json()['code'], 'invalid_target')
        good = self.client.post('/api/servers/0/diagnostics/targets', json={'target': 'example.com'})
        self.assertEqual(good.status_code, 200, good.text)
        self.assertIn('example.com', good.json()['targets'])

    def test_speedtest_install_start_polls_stages_and_updates_apps(self):
        with mock.patch.object(panel, '_diag_ssh', side_effect=self.install_fake), \
                mock.patch.object(panel, '_diag_sudo_ssh', side_effect=self.install_fake):
            response = self.client.post('/api/servers/0/diagnostics/install/start',
                                        json={'app': 'speedtest'})
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(list(response.json()), ['operation_id'])
            op_id = response.json()['operation_id']
            self.wait_op(op_id)
            poll = self.client.get(
                f'/api/servers/0/diagnostics/install/{op_id}')
        self.assertEqual(poll.status_code, 200, poll.text)
        body = poll.json()
        for key in ('operation_id', 'app', 'state', 'stage', 'step', 'total',
                    'percent', 'lines', 'next_offset', 'error', 'started_at',
                    'finished_at', 'cancelling'):
            self.assertIn(key, body)
        self.assertEqual(body['operation_id'], op_id)
        self.assertEqual(body['app'], 'speedtest')
        self.assertEqual(body['state'], 'success')
        self.assertEqual(body['stage'], 'done')
        self.assertEqual(body['step'], body['total'])
        self.assertEqual(body['percent'], 100)
        self.assertIsNone(body['error'])
        self.assertIsInstance(body['started_at'], int)
        self.assertIsInstance(body['finished_at'], int)
        self.assertLessEqual(body['started_at'], body['finished_at'])
        self.assertTrue(body['lines'])
        self.assertTrue(all(set(line) == {'ts', 'stage', 'text'}
                            for line in body['lines']))
        stages = list(dict.fromkeys(line['stage'] for line in body['lines']))
        self.assertEqual(stages, ['start', 'prepare', 'download', 'extract',
                                  'install', 'verify', 'done'])
        stored = panel.diag_store.read('diag-uid')
        self.assertTrue(stored['apps']['speedtest']['installed'])
        self.assertTrue(stored['apps']['loss']['installed'])
        self.assertIsInstance(stored['apps']['speedtest']['at'], int)
        self.assertNotIn(('diag-uid', 'install'), panel._DIAG_ACTIVE)

    def test_install_poll_offset_is_incremental(self):
        with mock.patch.object(panel, '_diag_ssh', side_effect=self.install_fake), \
                mock.patch.object(panel, '_diag_sudo_ssh', side_effect=self.install_fake):
            op_id = self.client.post('/api/servers/0/diagnostics/install/start',
                                     json={'app': 'loss'}).json()['operation_id']
            self.wait_op(op_id)
            full = self.client.get(
                f'/api/servers/0/diagnostics/install/{op_id}').json()
            tail = self.client.get(
                f'/api/servers/0/diagnostics/install/{op_id}?offset=2').json()
        self.assertEqual(tail['lines'], full['lines'][2:])
        self.assertEqual(tail['next_offset'], full['next_offset'])
        self.assertEqual(full['next_offset'], len(full['lines']))
        stages = list(dict.fromkeys(line['stage'] for line in full['lines']))
        self.assertEqual(stages, ['start', 'install', 'verify', 'done'])

    def test_install_rejects_unknown_app(self):
        response = self.client.post('/api/servers/0/diagnostics/install/start',
                                    json={'app': 'redis'})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()['code'], 'invalid_app')

    def test_install_busy_second_start_is_409(self):
        started = threading.Event()
        release = threading.Event()

        def fake(server, command, timeout, on_line=None):
            if 'AWP_SPEEDTEST_EXISTS=' in command:
                return '', '', 0
            if 'mkdir -m 700' in command:
                started.set()
                release.wait(5)
            return self.install_fake(server, command, timeout)

        try:
            with mock.patch.object(panel, '_diag_ssh', side_effect=fake), \
                    mock.patch.object(panel, '_diag_sudo_ssh', side_effect=fake):
                first = self.client.post('/api/servers/0/diagnostics/install/start',
                                         json={'app': 'speedtest'})
                self.assertEqual(first.status_code, 200, first.text)
                op_id = first.json()['operation_id']
                self.assertTrue(started.wait(3))
                second = self.client.post('/api/servers/0/diagnostics/install/start',
                                          json={'app': 'loss'})
                self.assertEqual(second.status_code, 409, second.text)
                self.assertEqual(second.json()['code'], 'busy')
                release.set()
                self.wait_op(op_id)
        finally:
            release.set()
        self.assertEqual(panel._INSTALL_OPS[op_id]['state'], 'success')

    def test_install_cancel_stops_between_steps_and_is_idempotent(self):
        started = threading.Event()
        release = threading.Event()

        def fake(server, command, timeout, on_line=None):
            if 'AWP_SPEEDTEST_EXISTS=' in command:
                return '', '', 0
            if 'mkdir -m 700' in command:
                started.set()
                release.wait(5)
            return self.install_fake(server, command, timeout)

        try:
            with mock.patch.object(panel, '_diag_ssh', side_effect=fake), \
                    mock.patch.object(panel, '_diag_sudo_ssh', side_effect=fake):
                op_id = self.client.post('/api/servers/0/diagnostics/install/start',
                                         json={'app': 'speedtest'}).json()['operation_id']
                self.assertTrue(started.wait(3))
                first = self.client.post(
                    f'/api/servers/0/diagnostics/install/{op_id}/cancel')
                self.assertEqual(first.status_code, 200, first.text)
                self.assertEqual(first.json(), {'status': 'cancelling'})
                again = self.client.post(
                    f'/api/servers/0/diagnostics/install/{op_id}/cancel')
                self.assertEqual(again.status_code, 200, again.text)
                running = self.client.get(
                    f'/api/servers/0/diagnostics/install/{op_id}').json()
                self.assertEqual(running['state'], 'running')
                self.assertTrue(running['cancelling'])
                release.set()
                self.wait_op(op_id)
                done = self.client.get(
                    f'/api/servers/0/diagnostics/install/{op_id}').json()
                after = self.client.post(
                    f'/api/servers/0/diagnostics/install/{op_id}/cancel')
        finally:
            release.set()
        self.assertEqual(done['state'], 'cancelled')
        self.assertEqual(done['cancelling'], False)
        self.assertEqual(done['error']['code'], 'cancelled')
        self.assertEqual(after.status_code, 409)
        self.assertFalse(panel.diag_store.read('diag-uid')['apps'])
        self.assertNotIn(('diag-uid', 'install'), panel._DIAG_ACTIVE)

    def test_install_current_returns_flat_payload_or_empty(self):
        self.assertEqual(
            self.client.get('/api/servers/0/diagnostics/install/current').json(), {})
        with mock.patch.object(panel, '_diag_ssh', side_effect=self.install_fake), \
                mock.patch.object(panel, '_diag_sudo_ssh', side_effect=self.install_fake):
            op_id = self.client.post('/api/servers/0/diagnostics/install/start',
                                     json={'app': 'loss'}).json()['operation_id']
            self.wait_op(op_id)
        current = self.client.get('/api/servers/0/diagnostics/install/current')
        self.assertEqual(current.status_code, 200, current.text)
        body = current.json()
        self.assertEqual(body['operation_id'], op_id)
        self.assertEqual(body['app'], 'loss')
        self.assertEqual(body['state'], 'success')
        self.assertNotIn('result', body)
        self.assertNotIn('flow', body)

    def test_install_unknown_and_foreign_operation_are_404(self):
        with mock.patch.object(panel, '_diag_ssh', side_effect=self.install_fake), \
                mock.patch.object(panel, '_diag_sudo_ssh', side_effect=self.install_fake):
            op_id = self.client.post('/api/servers/0/diagnostics/install/start',
                                     json={'app': 'loss'}).json()['operation_id']
            self.wait_op(op_id)
        missing = self.client.get('/api/servers/0/diagnostics/install/nope')
        self.assertEqual(missing.status_code, 404)
        cancel_missing = self.client.post(
            '/api/servers/0/diagnostics/install/nope/cancel')
        self.assertEqual(cancel_missing.status_code, 404)
        # Changing the server uid hides the operation from poll/cancel/current.
        data = json.load(open(panel.DATA_FILE, encoding='utf-8'))
        data['servers'][0]['uid'] = 'other-uid'
        self.write_data(data)
        poll = self.client.get(f'/api/servers/0/diagnostics/install/{op_id}')
        self.assertEqual(poll.status_code, 404)
        cancel = self.client.post(
            f'/api/servers/0/diagnostics/install/{op_id}/cancel')
        self.assertEqual(cancel.status_code, 404)
        self.assertEqual(
            self.client.get('/api/servers/0/diagnostics/install/current').json(), {})

    def test_install_interrupted_is_marked_failed_and_persisted(self):
        op = panel.op_create(0, 'diag_speedtest', panel.DIAG_SPEEDTEST_INSTALL_TOTAL,
                             app='speedtest', server_uid='diag-uid',
                             cancel_requested=False)
        panel._INSTALL_OPS.clear()
        panel._INSTALL_ACTIVE.clear()
        panel._INSTALL_OPS_LOADED['done'] = False
        panel._install_ops_load()
        loaded = panel._INSTALL_OPS[op['id']]
        self.assertEqual(loaded['state'], 'failed')
        self.assertEqual(loaded['error']['code'], 'interrupted')
        with open(panel._install_ops_store_path(), encoding='utf-8') as handle:
            disk = json.load(handle)
        stored = [item for item in disk if item['id'] == op['id']][0]
        self.assertEqual(stored['state'], 'failed')
        self.assertEqual(stored['error']['code'], 'interrupted')

    def test_install_timeout_uses_real_run_command_code_and_cleans_temp(self):
        calls = []

        def fake(server, command, timeout, on_line=None):
            calls.append(command)
            if 'mkdir -m 700' in command:
                return '', ('SSH command timed out after 5s '
                            '(no exit status after 5s)'), -1
            return '', '', 0

        with mock.patch.object(panel, '_diag_ssh', side_effect=fake), \
                mock.patch.object(panel, '_diag_sudo_ssh', side_effect=fake):
            op_id = self.client.post('/api/servers/0/diagnostics/install/start',
                                     json={'app': 'speedtest'}).json()['operation_id']
            self.wait_op(op_id)
            body = self.client.get(
                f'/api/servers/0/diagnostics/install/{op_id}').json()
        self.assertEqual(body['state'], 'failed')
        self.assertEqual(body['error']['code'], 'timeout')
        self.assertIn('timed out', body['error']['message'])
        self.assertFalse(panel.diag_store.read('diag-uid')['apps'])
        cleanup = [c for c in calls if 'rmdir --' in c]
        self.assertEqual(len(cleanup), 1, calls)
        self.assertIn('find ', cleanup[0])
        self.assertNotIn('rm -rf', '\n'.join(calls))
        self.assertFalse(any('curl -fsSL' in c for c in calls))

    def test_negative_one_without_timeout_text_is_install_failed(self):
        def fake(server, command, timeout, on_line=None):
            if 'mkdir -m 700' in command:
                return '', 'SSH to host is still busy with a previous command', -1
            return '', '', 0

        with mock.patch.object(panel, '_diag_ssh', side_effect=fake), \
                mock.patch.object(panel, '_diag_sudo_ssh', side_effect=fake):
            op_id = self.client.post('/api/servers/0/diagnostics/install/start',
                                     json={'app': 'speedtest'}).json()['operation_id']
            self.wait_op(op_id)
            body = self.client.get(
                f'/api/servers/0/diagnostics/install/{op_id}').json()
        self.assertEqual(body['state'], 'failed')
        self.assertEqual(body['error']['code'], 'install_failed')

    def test_install_deadline_after_probe_is_timeout_without_app_update(self):
        probe_started = threading.Event()

        def fake(server, command, timeout, on_line=None):
            if command == panel.DIAG_PROBE_COMMAND:
                probe_started.set()
                time.sleep(0.9)
                return PROBE_OUT, '', 0
            return self.install_fake(server, command, timeout)

        with mock.patch.object(panel, 'DIAG_INSTALL_DEADLINE', 0.6):
            with mock.patch.object(panel, '_diag_ssh', side_effect=fake), \
                    mock.patch.object(panel, '_diag_sudo_ssh', side_effect=fake):
                op_id = self.client.post(
                    '/api/servers/0/diagnostics/install/start',
                    json={'app': 'loss'}).json()['operation_id']
                self.assertTrue(probe_started.wait(3))
                self.wait_op(op_id)
                body = self.client.get(
                    f'/api/servers/0/diagnostics/install/{op_id}').json()
        self.assertEqual(body['state'], 'failed')
        self.assertEqual(body['error']['code'], 'timeout')
        self.assertNotIn('loss', panel.diag_store.read('diag-uid')['apps'])

    def test_probe_timeout_result_marks_timeout(self):
        def fake(server, command, timeout, on_line=None):
            if command == panel.DIAG_PROBE_COMMAND:
                return '', ('SSH command timed out after 20s '
                            '(no exit status after 20s)'), -1
            return self.install_fake(server, command, timeout)

        with mock.patch.object(panel, '_diag_ssh', side_effect=fake), \
                mock.patch.object(panel, '_diag_sudo_ssh', side_effect=fake):
            op_id = self.client.post(
                '/api/servers/0/diagnostics/install/start',
                json={'app': 'loss'}).json()['operation_id']
            self.wait_op(op_id)
            body = self.client.get(
                f'/api/servers/0/diagnostics/install/{op_id}').json()
        self.assertEqual(body['state'], 'failed')
        self.assertEqual(body['error']['code'], 'timeout')
        self.assertNotIn('loss', panel.diag_store.read('diag-uid')['apps'])

    def test_install_cancel_during_probe_is_cancelled_without_app_update(self):
        probe_started = threading.Event()
        release = threading.Event()

        def fake(server, command, timeout, on_line=None):
            if command == panel.DIAG_PROBE_COMMAND:
                probe_started.set()
                release.wait(5)
                return PROBE_OUT, '', 0
            return self.install_fake(server, command, timeout)

        try:
            with mock.patch.object(panel, '_diag_ssh', side_effect=fake), \
                    mock.patch.object(panel, '_diag_sudo_ssh', side_effect=fake):
                op_id = self.client.post(
                    '/api/servers/0/diagnostics/install/start',
                    json={'app': 'speedtest'}).json()['operation_id']
                self.assertTrue(probe_started.wait(3))
                cancel = self.client.post(
                    f'/api/servers/0/diagnostics/install/{op_id}/cancel')
                self.assertEqual(cancel.status_code, 200, cancel.text)
                running = self.client.get(
                    f'/api/servers/0/diagnostics/install/{op_id}').json()
                self.assertEqual(running['state'], 'running')
                self.assertTrue(running['cancelling'])
                release.set()
                self.wait_op(op_id)
                body = self.client.get(
                    f'/api/servers/0/diagnostics/install/{op_id}').json()
        finally:
            release.set()
        self.assertEqual(body['state'], 'cancelled')
        self.assertEqual(body['error']['code'], 'cancelled')
        self.assertFalse(panel.diag_store.read('diag-uid')['apps'])
        self.assertNotIn(('diag-uid', 'install'), panel._DIAG_ACTIVE)

    def test_install_failure_keeps_detail_safe_and_does_not_update_apps(self):
        calls = []

        def fake(server, command, timeout, on_line=None):
            calls.append(command)
            if 'mkdir -m 700' in command:
                return '', '', 0
            if 'curl -fsSL' in command:
                return '', 'curl: (22) token=supersecret failed\nsecond failure line', 22
            return '', '', 0

        with mock.patch.object(panel, '_diag_ssh', side_effect=fake), \
                mock.patch.object(panel, '_diag_sudo_ssh', side_effect=fake):
            op_id = self.client.post('/api/servers/0/diagnostics/install/start',
                                     json={'app': 'speedtest'}).json()['operation_id']
            self.wait_op(op_id)
            body = self.client.get(
                f'/api/servers/0/diagnostics/install/{op_id}').json()
        self.assertEqual(body['state'], 'failed')
        self.assertEqual(body['error']['code'], 'install_failed')
        self.assertIn('curl: (22)', body['error']['message'])
        self.assertIn('second failure line', body['error']['message'])
        self.assertNotIn('supersecret', json.dumps(body))
        self.assertFalse(panel.diag_store.read('diag-uid')['apps'])
        self.assertTrue(any('rmdir --' in c for c in calls))

    def test_loss_install_does_not_create_temp_dir(self):
        calls = []

        def fake(server, command, timeout, on_line=None):
            calls.append(command)
            return self.install_fake(server, command, timeout)

        with mock.patch.object(panel, '_diag_ssh', side_effect=fake), \
                mock.patch.object(panel, '_diag_sudo_ssh', side_effect=fake):
            op_id = self.client.post('/api/servers/0/diagnostics/install/start',
                                     json={'app': 'loss'}).json()['operation_id']
            self.wait_op(op_id)
            body = self.client.get(
                f'/api/servers/0/diagnostics/install/{op_id}').json()
        self.assertEqual(body['state'], 'success')
        self.assertEqual(list(dict.fromkeys(
            line['stage'] for line in body['lines'])),
            ['start', 'install', 'verify', 'done'])
        self.assertFalse(any('amnezia-diag-install-' in c for c in calls))
        self.assertTrue(panel.diag_store.read('diag-uid')['apps']['loss']['installed'])

    def test_speedtest_and_loss_store_results(self):
        with mock.patch.object(panel, '_diag_ssh', side_effect=self.fake_ssh):
            speed = self.client.post('/api/servers/0/diagnostics/speedtest')
            loss = self.client.post('/api/servers/0/diagnostics/loss')
        self.assertEqual(speed.status_code, 200, speed.text)
        self.assertEqual(speed.json()['speedtest']['download_mbps'], 944.0)
        self.assertEqual(loss.status_code, 200, loss.text)
        stored = loss.json()['loss']['1.1.1.1']
        self.assertEqual(stored['loss_pct'], 0.0)
        self.assertEqual(stored['rtt_avg'], 7.5)

    def test_probe_reports_missing_speedtest(self):
        with mock.patch.object(panel, '_diag_ssh',
                               return_value=('SPEEDTEST=none\nSPEEDTEST_VERSION=\nMTR=none\nPING=/usr/bin/ping', '', 0)):
            response = self.client.post('/api/servers/0/diagnostics/probe')
        self.assertEqual(response.status_code, 200, response.text)
        self.assertFalse(response.json()['apps']['speedtest']['installed'])

    def test_concurrent_run_is_409(self):
        panel._DIAG_ACTIVE.add(('diag-uid', 'speedtest'))
        response = self.client.post('/api/servers/0/diagnostics/speedtest')
        self.assertEqual(response.status_code, 409)

    def test_delete_one_target_including_default(self):
        response = self.client.request('DELETE', '/api/servers/0/diagnostics/targets',
                                       json={'target': '1.1.1.1'})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertNotIn('1.1.1.1', response.json()['targets'])
        again = self.client.request('DELETE', '/api/servers/0/diagnostics/targets',
                                    json={'target': '1.1.1.1'})
        self.assertEqual(again.status_code, 400)
        self.assertEqual(again.json()['code'], 'target_not_found')

    def test_delete_all_targets_then_status_is_empty(self):
        response = self.client.request('DELETE', '/api/servers/0/diagnostics/targets',
                                       json={'all': True})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()['targets'], [])
        status = self.client.get('/api/servers/0/diagnostics/status')
        self.assertEqual(status.json()['targets'], [])

    def test_loss_without_targets_is_409(self):
        self.client.request('DELETE', '/api/servers/0/diagnostics/targets',
                            json={'all': True})
        response = self.client.post('/api/servers/0/diagnostics/loss')
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.json()['code'], 'no_targets')

    def test_anonymous_status_is_rejected(self):
        # The global auth guard answers 401 before the handler's admin check.
        self.client.cookies.clear()
        response = self.client.get('/api/servers/0/diagnostics/status')
        self.assertEqual(response.status_code, 401)

    def test_probe_ssh_failure_is_502(self):
        with mock.patch.object(panel, '_diag_ssh', side_effect=RuntimeError('boom')):
            response = self.client.post('/api/servers/0/diagnostics/probe')
        self.assertEqual(response.status_code, 502)
        self.assertEqual(response.json()['code'], 'ssh_failed')

    def test_missing_binary_reports_not_installed(self):
        with mock.patch.object(panel, '_diag_ssh',
                               return_value=('', 'bash: line 1: speedtest: command not found', 127)):
            response = self.client.post('/api/servers/0/diagnostics/speedtest')
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.json()['code'], 'not_installed')

    def test_lookalike_cli_with_empty_stdout_is_not_installed(self):
        # speedtest-cli 2.1.3 exits 0 with usage on stderr and empty stdout.
        with mock.patch.object(panel, '_diag_ssh', return_value=('', 'usage: speedtest ...', 0)):
            response = self.client.post('/api/servers/0/diagnostics/speedtest')
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.json()['code'], 'not_installed')

    def test_blocked_cloudflare_is_reported_as_unreachable(self):
        err = ('[error] ConfigurationError - Could not retrieve or read configuration\n'
               '{"type":"log","message":"Configuration - Could not retrieve or read configuration (ConfigurationError)"}')
        with mock.patch.object(panel, '_diag_ssh', return_value=('', err, 2)):
            response = self.client.post('/api/servers/0/diagnostics/speedtest')
        self.assertEqual(response.status_code, 502)
        self.assertEqual(response.json()['code'], 'speedtest_unreachable')

    def test_probed_binary_path_is_used_for_the_run(self):
        calls = []

        def fake(server, command, timeout):
            calls.append(command)
            return SPEEDTEST_OUT, '', 0

        panel.diag_store.update('diag-uid', lambda record: record.update(
            apps={'speedtest': {'installed': True, 'version': '1.2.0.84',
                                'path': '/opt/ookla/speedtest'}}))
        with mock.patch.object(panel, '_diag_ssh', side_effect=fake):
            response = self.client.post('/api/servers/0/diagnostics/speedtest')
        self.assertEqual(response.status_code, 200, response.text)
        self.assertTrue(calls[0].startswith('/opt/ookla/speedtest '), calls)

    def test_job_progress_feeds_real_numbers_and_stores_result(self):
        jsonl = ('{"type":"ping","ping":{"latency":4.2,"jitter":0.3}}\n'
                 '{"type":"download","download":{"bandwidth":150000000}}\n'
                 '{"type":"upload","upload":{"bandwidth":62500000}}\n'
                 '{"type":"result","download":{"bandwidth":125000000},'
                 '"upload":{"bandwidth":62500000},"ping":{"latency":4.2,"jitter":0.3},'
                 '"isp":"X","server":{"name":"S"},"result":{"url":"u"}}\n'
                 '@@RC@@0\n@@ERR@@')

        def fake(server, command, timeout):
            return ('', '', 0) if 'nohup' in command else (jsonl, '', 0)

        with mock.patch.object(panel, '_diag_ssh', side_effect=fake):
            start = self.client.post('/api/servers/0/diagnostics/speedtest/start')
            self.assertEqual(start.status_code, 200, start.text)
            progress = self.client.get('/api/servers/0/diagnostics/speedtest/progress')
        self.assertEqual(progress.status_code, 200, progress.text)
        body = progress.json()
        self.assertEqual(body['state'], 'done')
        self.assertEqual(body['result']['download_mbps'], 1000.0)
        stored = panel.diag_store.read('diag-uid')['speedtest']
        self.assertEqual(stored['download_mbps'], 1000.0)
        self.assertNotIn(('diag-uid', 'speedtest'), panel._DIAG_ACTIVE)

    def test_cancel_releases_busy_slot_and_kills_group(self):
        calls = []

        def fake(server, command, timeout):
            calls.append(command)
            return ('', '', 0) if 'nohup' in command or 'setsid' in command else ('stopped', '', 0)

        with mock.patch.object(panel, '_diag_ssh', side_effect=fake):
            start = self.client.post('/api/servers/0/diagnostics/speedtest/start')
            self.assertEqual(start.status_code, 200, start.text)
            self.assertIn(('diag-uid', 'speedtest'), panel._DIAG_ACTIVE)
            cancel = self.client.post('/api/servers/0/diagnostics/speedtest/cancel')
        self.assertEqual(cancel.status_code, 200, cancel.text)
        self.assertEqual(cancel.json()['state'], 'cancelled')
        self.assertNotIn(('diag-uid', 'speedtest'), panel._DIAG_ACTIVE)
        self.assertTrue(any('kill -TERM' in c for c in calls), calls)
        idle = self.client.post('/api/servers/0/diagnostics/speedtest/cancel')
        self.assertEqual(idle.json()['state'], 'idle')

    def test_job_start_uses_a_separate_process_group(self):
        calls = []

        def fake(server, command, timeout):
            calls.append(command)
            return '', '', 0

        with mock.patch.object(panel, '_diag_ssh', side_effect=fake):
            self.client.post('/api/servers/0/diagnostics/speedtest/start')
        self.assertTrue(any('setsid' in c for c in calls), calls)

    def test_job_progress_reports_running_phase(self):
        jsonl = ('{"type":"ping","ping":{"latency":4.2,"jitter":0.3}}\n'
                 '{"type":"download","download":{"bandwidth":150000000}}\n')

        def fake(server, command, timeout):
            return ('', '', 0) if 'nohup' in command else (jsonl, '', 0)

        with mock.patch.object(panel, '_diag_ssh', side_effect=fake):
            self.client.post('/api/servers/0/diagnostics/speedtest/start')
            progress = self.client.get('/api/servers/0/diagnostics/speedtest/progress')
        body = progress.json()
        self.assertEqual(progress.status_code, 200, progress.text)
        self.assertEqual(body['state'], 'running')
        self.assertEqual(body['phase'], 'download')
        self.assertEqual(body['download_mbps'], 1200.0)
        self.assertIn(('diag-uid', 'speedtest'), panel._DIAG_ACTIVE)

    def test_speedtest_progress_rc1_with_result_is_failure_not_success(self):
        jsonl = ('{"type":"result","download":{"bandwidth":125000000},'
                 '"upload":{"bandwidth":62500000},"ping":{"latency":7.2}}\n'
                 '@@RC@@1\n@@ERR@@boom')
        calls = []

        def fake(server, command, timeout):
            calls.append(command)
            if 'setsid' in command:
                return '', '', 0
            return jsonl, '', 0

        with mock.patch.object(panel, '_diag_ssh', side_effect=fake):
            self.client.post('/api/servers/0/diagnostics/speedtest/start')
            progress = self.client.get('/api/servers/0/diagnostics/speedtest/progress')
        self.assertEqual(progress.status_code, 502, progress.text)
        self.assertEqual(progress.json()['code'], 'speedtest_failed')
        self.assertFalse(panel.diag_store.read('diag-uid')['speedtest'])
        self.assertNotIn(('diag-uid', 'speedtest'), panel._DIAG_ACTIVE)

    def test_speedtest_progress_ssh_error_stops_group_and_releases(self):
        calls = []

        def fake(server, command, timeout):
            calls.append(command)
            if 'setsid' in command:
                return '', '', 0
            if 'tail -c 12000' in command:
                raise RuntimeError('ssh lost')
            return '', '', 0

        with mock.patch.object(panel, '_diag_ssh', side_effect=fake):
            self.client.post('/api/servers/0/diagnostics/speedtest/start')
            progress = self.client.get('/api/servers/0/diagnostics/speedtest/progress')
        self.assertEqual(progress.status_code, 502, progress.text)
        self.assertEqual(progress.json()['code'], 'ssh_failed')
        self.assertTrue(any('kill -TERM -' in c for c in calls), calls)
        self.assertNotIn(('diag-uid', 'speedtest'), panel._DIAG_ACTIVE)

    def test_speedtest_timeout_uses_group_stop(self):
        calls = []

        def fake(server, command, timeout):
            calls.append(command)
            if 'setsid' in command:
                return '', '', 0
            if 'tail -c 12000' in command:
                return '{"type":"ping","ping":{"latency":1}}\n', '', 0
            return '', '', 0

        with mock.patch.object(panel, '_diag_ssh', side_effect=fake):
            self.client.post('/api/servers/0/diagnostics/speedtest/start')
            key = ('diag-uid', 'speedtest')
            panel._DIAG_STARTED[key] = time.time() - 241
            progress = self.client.get('/api/servers/0/diagnostics/speedtest/progress')
        self.assertEqual(progress.status_code, 504, progress.text)
        self.assertEqual(progress.json()['code'], 'speedtest_timeout')
        self.assertTrue(any('kill -TERM -' in c for c in calls), calls)
        self.assertNotIn(key, panel._DIAG_ACTIVE)

    def test_loss_keeps_100_percent_on_rc1_and_reports_errors_with_time(self):
        calls = []

        def fake(server, command, timeout):
            calls.append(command)
            if '1.1.1.1' in command:
                return PING_100_OUT, '', 1
            if '8.8.8.8' in command:
                return 'garbage output', '', 0
            if 'google.com' in command:
                raise RuntimeError('ssh password=supersecret')
            return PING_OUT, '', 0

        with mock.patch.object(panel, '_diag_ssh', side_effect=fake):
            response = self.client.post('/api/servers/0/diagnostics/loss')
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertIn('loss', body)
        self.assertIn('targets', body)
        dead = body['loss']['1.1.1.1']
        self.assertEqual(dead['loss_pct'], 100.0)
        self.assertEqual(dead['received'], 0)
        self.assertNotIn('error', dead)
        self.assertIsInstance(dead['at'], int)
        garbage = body['loss']['8.8.8.8']
        self.assertIsNone(garbage['loss_pct'])
        self.assertEqual(garbage['error'], 'ping_failed')
        self.assertIsInstance(garbage['at'], int)
        failed = body['loss']['google.com']
        self.assertIsNone(failed['loss_pct'])
        self.assertIsNone(failed['rtt_avg'])
        self.assertIn('error', failed)
        self.assertNotIn('supersecret', failed['error'])
        self.assertIsInstance(failed['at'], int)
        self.assertTrue(any('export LC_ALL=C' in c for c in calls), calls)

    def test_mtr_endpoint_returns_parsed_hops_and_does_not_store(self):
        calls = []

        def fake(server, command, timeout):
            calls.append(command)
            return MTR_JSON, '', 0

        before = panel.diag_store.read('diag-uid')
        with mock.patch.object(panel, '_diag_ssh', side_effect=fake):
            response = self.client.post('/api/servers/0/diagnostics/mtr',
                                        json={'target': '1.1.1.1'})
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body['target'], '1.1.1.1')
        self.assertEqual(len(body['hops']), 3)
        self.assertEqual(body['hops'][0]['loss_pct'], 0.0)
        self.assertEqual(panel.diag_store.read('diag-uid'), before)
        self.assertTrue(any('mtr -j -n -c 5' in c for c in calls), calls)
        self.assertTrue(all(' -r ' not in c for c in calls), calls)

    def test_mtr_rejects_invalid_and_unsaved_targets_without_ssh(self):
        calls = []

        def fake(server, command, timeout):
            calls.append(command)
            return MTR_JSON, '', 0

        with mock.patch.object(panel, '_diag_ssh', side_effect=fake):
            bad = self.client.post('/api/servers/0/diagnostics/mtr',
                                   json={'target': '$(id)'})
            unsaved = self.client.post('/api/servers/0/diagnostics/mtr',
                                       json={'target': 'example.com'})
        self.assertEqual(bad.status_code, 400)
        self.assertEqual(bad.json()['code'], 'invalid_target')
        self.assertEqual(unsaved.status_code, 400)
        self.assertEqual(unsaved.json()['code'], 'target_not_found')
        self.assertEqual(calls, [])

    def test_install_log_cursor_survives_ring_and_restart(self):
        op = panel.op_create(0, 'diag_loss', panel.DIAG_LOSS_INSTALL_TOTAL,
                             app='loss', server_uid='diag-uid',
                             cancel_requested=False)
        for index in range(610):
            panel.op_log(op, 'verify', 'line %d' % index)
        base = f'/api/servers/0/diagnostics/install/{op["id"]}'
        first = self.client.get(base + '?offset=0').json()
        self.assertLessEqual(len(first['lines']), 500)
        self.assertEqual(first['lines'][0]['stage'], 'notice')
        self.assertIn('earlier log lines omitted', first['lines'][0]['text'])
        self.assertEqual(first['lines'][-1]['text'], 'line 609')
        self.assertEqual(first['next_offset'], 610)
        cursor = first['next_offset']
        for index in range(610, 615):
            panel.op_log(op, 'verify', 'line %d' % index)
        tail = self.client.get(base + '?offset=%d' % cursor).json()
        self.assertEqual([line['text'] for line in tail['lines']],
                         ['line %d' % index for index in range(610, 615)])
        self.assertEqual(tail['next_offset'], 615)
        repeated = self.client.get(base + '?offset=%d' % cursor).json()
        self.assertEqual(repeated['lines'], tail['lines'])
        self.assertEqual(repeated['next_offset'], 615)
        lag = self.client.get(base + '?offset=0').json()
        self.assertLessEqual(len(lag['lines']), 500)
        self.assertEqual(lag['lines'][0]['stage'], 'notice')
        self.assertEqual(lag['lines'][-1]['text'], 'line 614')
        self.assertEqual(lag['next_offset'], 615)

        panel._INSTALL_OPS.clear()
        panel._INSTALL_ACTIVE.clear()
        panel._INSTALL_OPS_LOADED['done'] = False
        panel._install_ops_load()
        after = self.client.get(base + '?offset=615').json()
        self.assertEqual(after['state'], 'failed')
        self.assertEqual(after['error']['code'], 'interrupted')
        self.assertEqual(
            [line['text'] for line in after['lines']],
            ['panel restarted before the installation finished'])
        self.assertEqual(after['next_offset'], 616)
        self.assertEqual(self.client.get(base + '?offset=615').json()['lines'],
                         after['lines'])
        lagged = self.client.get(base + '?offset=0').json()
        self.assertLessEqual(len(lagged['lines']), 500)
        self.assertEqual(lagged['lines'][0]['stage'], 'notice')
        self.assertEqual(lagged['next_offset'], 616)

    def test_non_diag_op_log_keeps_full_history(self):
        op = panel.op_create(0, 'protocol', panel.PROTOCOL_INSTALL_TOTAL)
        for index in range(505):
            panel.op_log(op, 'docker', 'line %d' % index)
        self.assertEqual(len(op['lines']), 505)
        self.assertEqual(op['lines'][0]['text'], 'line 0')
        self.assertNotIn('lines_total', op)

    def test_mtr_unavailable_busy_and_failed_errors(self):
        def missing(server, command, timeout):
            return '', 'mtr: command not found', 127

        with mock.patch.object(panel, '_diag_ssh', side_effect=missing):
            unavailable = self.client.post('/api/servers/0/diagnostics/mtr',
                                           json={'target': '1.1.1.1'})
        self.assertEqual(unavailable.status_code, 409)
        self.assertEqual(unavailable.json()['code'], 'mtr_unavailable')

        panel._DIAG_ACTIVE.add(('diag-uid', 'mtr'))
        try:
            busy = self.client.post('/api/servers/0/diagnostics/mtr',
                                    json={'target': '1.1.1.1'})
        finally:
            panel._DIAG_ACTIVE.discard(('diag-uid', 'mtr'))
        self.assertEqual(busy.status_code, 409)
        self.assertEqual(busy.json()['code'], 'busy')

        with mock.patch.object(panel, '_diag_ssh',
                               return_value=('', 'mtr: failed token=supersecret', 1)):
            failed = self.client.post('/api/servers/0/diagnostics/mtr',
                                      json={'target': '1.1.1.1'})
        self.assertEqual(failed.status_code, 502)
        self.assertEqual(failed.json()['code'], 'mtr_failed')
        self.assertNotIn('supersecret', failed.json()['error'])
        with mock.patch.object(panel, '_diag_ssh',
                               return_value=('not json', '', 0)):
            broken = self.client.post('/api/servers/0/diagnostics/mtr',
                                      json={'target': '1.1.1.1'})
        self.assertEqual(broken.status_code, 502)
        self.assertEqual(broken.json()['code'], 'mtr_failed')
        with mock.patch.object(
                panel, '_diag_ssh',
                return_value=('{"report": {"hubs": []}}', '', 0)):
            empty = self.client.post('/api/servers/0/diagnostics/mtr',
                                     json={'target': '1.1.1.1'})
        self.assertEqual(empty.status_code, 502)
        self.assertEqual(empty.json()['code'], 'mtr_failed')


    def test_uninstall_speedtest_local_success_updates_probe_state(self):
        panel.diag_store.update('diag-uid', lambda record: record.update(
            apps={'speedtest': {'installed': True,
                                'path': DEFAULT_SPEEDTEST_BIN}},
            targets=['example.com'], speedtest={'download_mbps': 12.5}))
        calls = []

        def sudo_fake(server, command, timeout):
            calls.append(command)
            return 'UNINSTALLED=speedtest', '', 0

        def probe_fake(server, command, timeout):
            calls.append(command)
            return PROBE_EMPTY, '', 0

        with mock.patch.object(panel, '_diag_sudo_ssh', side_effect=sudo_fake), \
                mock.patch.object(panel, '_diag_ssh', side_effect=probe_fake):
            response = self.client.post(
                '/api/servers/0/diagnostics/uninstall',
                json={'app': 'speedtest'})
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertFalse(body['apps']['speedtest']['installed'])
        self.assertEqual(body['targets'], ['example.com'])
        self.assertEqual(body['speedtest'], {'download_mbps': 12.5})
        self.assertEqual(len(calls), 2, calls)
        script, probe = calls
        self.assertEqual(probe, panel.DIAG_PROBE_COMMAND)
        self.assertIn('PKG=speedtest', script)
        self.assertIn('amnezia-panel-diag-backups', script)
        self.assertIn('speedtest.removed', script)
        self.assertIn('package.tar.gz', script)
        self.assertNotIn('rm -rf', script)
        self.assertFalse(any(key[0] == 'diag-uid'
                             for key in panel._DIAG_ACTIVE))

    def test_uninstall_refuses_missing_foreign_unknown_and_busy(self):
        calls = []

        def fake(server, command, timeout):
            calls.append(command)
            return 'UNINSTALLED=speedtest', '', 0

        with mock.patch.object(
                panel, '_diag_sudo_ssh', side_effect=fake):
            invalid = self.client.post(
                '/api/servers/0/diagnostics/uninstall', json={'app': 'redis'})
        self.assertEqual(invalid.status_code, 400)
        self.assertEqual(invalid.json()['code'], 'invalid_app')

        panel.diag_store.update('diag-uid', lambda record: record.update(
            apps={'speedtest': {'installed': False, 'path': ''}}))
        with mock.patch.object(
                panel, '_diag_sudo_ssh', side_effect=fake):
            missing = self.client.post(
                '/api/servers/0/diagnostics/uninstall',
                json={'app': 'speedtest'})
        self.assertEqual(missing.status_code, 409)
        self.assertEqual(missing.json()['code'], 'not_installed')

        panel.diag_store.update('diag-uid', lambda record: record.update(
            apps={'speedtest': {'installed': True,
                                'path': '/opt/ookla/speedtest'}}))
        with mock.patch.object(
                panel, '_diag_sudo_ssh', side_effect=fake):
            foreign = self.client.post(
                '/api/servers/0/diagnostics/uninstall',
                json={'app': 'speedtest'})
        self.assertEqual(foreign.status_code, 409)
        self.assertEqual(foreign.json()['code'], 'foreign_install')

        panel.diag_store.update('diag-uid', lambda record: record.update(
            apps={'speedtest': {'installed': True,
                                'path': DEFAULT_SPEEDTEST_BIN}}))
        for kind in ('install', 'speedtest'):
            panel._DIAG_ACTIVE.add(('diag-uid', kind))
            try:
                with mock.patch.object(
                        panel, '_diag_sudo_ssh', side_effect=fake):
                    busy = self.client.post(
                        '/api/servers/0/diagnostics/uninstall',
                        json={'app': 'speedtest'})
            finally:
                panel._DIAG_ACTIVE.discard(('diag-uid', kind))
            self.assertEqual(busy.status_code, 409, kind)
            self.assertEqual(busy.json()['code'], 'busy')
        op = panel.op_create(0, 'diag_speedtest',
                             panel.DIAG_SPEEDTEST_INSTALL_TOTAL,
                             app='speedtest', server_uid='diag-uid',
                             cancel_requested=False)
        try:
            with mock.patch.object(
                    panel, '_diag_sudo_ssh', side_effect=fake):
                pending = self.client.post(
                    '/api/servers/0/diagnostics/uninstall',
                    json={'app': 'speedtest'})
        finally:
            panel._INSTALL_OPS.pop(op['id'], None)
            panel._INSTALL_ACTIVE.pop((0, 'diag_speedtest'), None)
        self.assertEqual(pending.status_code, 409)
        self.assertEqual(pending.json()['code'], 'busy')
        self.assertEqual(calls, [])

    def test_uninstall_loss_allows_mtr_with_missing_ping(self):
        panel.diag_store.update('diag-uid', lambda record: record.update(
            apps={'loss': {'installed': False, 'mtr': '/usr/bin/mtr'}},
            targets=['example.com']))
        calls = []

        def sudo_fake(server, command, timeout):
            calls.append(command)
            return 'UNINSTALLED=loss', '', 0

        def probe_fake(server, command, timeout):
            calls.append(command)
            return PROBE_EMPTY, '', 0

        with mock.patch.object(panel, '_diag_sudo_ssh', side_effect=sudo_fake), \
                mock.patch.object(panel, '_diag_ssh', side_effect=probe_fake):
            response = self.client.post(
                '/api/servers/0/diagnostics/uninstall',
                json={'app': 'loss'})
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertFalse(body['apps']['loss']['installed'])
        self.assertEqual(body['apps']['loss']['mtr'], '')
        self.assertEqual(body['targets'], ['example.com'])
        self.assertEqual(calls[-1], panel.DIAG_PROBE_COMMAND)
        script = calls[0]
        self.assertIn('mtr-tiny', script)
        self.assertIn('pkg_status mtr', script)
        self.assertIn('apt-get -s remove', script)
        self.assertNotIn('iputils-ping', script)
        self.assertNotIn('speedtest-cli', script)
        self.assertNotIn('rm -rf', script)

    def test_uninstall_error_markers_and_post_probe_failure(self):
        panel.diag_store.update('diag-uid', lambda record: record.update(
            apps={'speedtest': {'installed': True,
                                'path': DEFAULT_SPEEDTEST_BIN}}))
        cases = [
            ('__AWP_DIAG_UNINSTALL_MISSING__', '', 21,
             409, 'not_installed'),
            ('__AWP_DIAG_UNINSTALL_FOREIGN__', '', 22,
             409, 'foreign_install'),
            ('__AWP_DIAG_UNINSTALL_DEPENDENCY__', '', 25,
             409, 'dependent_packages'),
            ('__AWP_DIAG_UNINSTALL_BACKUP_FAILED__', '', 23,
             502, 'backup_failed'),
            ('', 'password=supersecret failed', 24,
             502, 'uninstall_failed'),
        ]
        for out, err, code, status, error_code in cases:
            with self.subTest(error_code=error_code):
                with mock.patch.object(
                        panel, '_diag_sudo_ssh',
                        return_value=(out, err, code)):
                    response = self.client.post(
                        '/api/servers/0/diagnostics/uninstall',
                        json={'app': 'speedtest'})
                self.assertEqual(response.status_code, status, response.text)
                self.assertEqual(response.json()['code'], error_code)
                self.assertNotIn('supersecret', response.text)
                self.assertFalse(any(key[0] == 'diag-uid'
                                     for key in panel._DIAG_ACTIVE))

        def sudo_still_there(server, command, timeout):
            return 'UNINSTALLED=speedtest', '', 0

        def probe_still_there(server, command, timeout):
            return PROBE_OUT, '', 0

        with mock.patch.object(panel, '_diag_sudo_ssh',
                               side_effect=sudo_still_there), \
                mock.patch.object(panel, '_diag_ssh',
                                  side_effect=probe_still_there):
            response = self.client.post(
                '/api/servers/0/diagnostics/uninstall',
                json={'app': 'speedtest'})
        self.assertEqual(response.status_code, 502, response.text)
        self.assertEqual(response.json()['code'], 'uninstall_failed')
        self.assertIn('still present', response.json()['error'])

    def test_uninstall_begin_reserves_install_and_app_measurements(self):
        keys = panel._diag_begin_uninstall('diag-uid', 'loss')
        self.assertTrue(keys)
        try:
            self.assertIsNone(panel._diag_begin('diag-uid', 'install'))
            self.assertIsNone(panel._diag_begin('diag-uid', 'loss'))
            self.assertIsNone(panel._diag_begin('diag-uid', 'mtr'))
            other = panel._diag_begin('diag-uid', 'speedtest')
            self.assertTrue(other)
            panel._diag_end(other)
        finally:
            for key in reversed(keys):
                panel._diag_end(key)
        keys = panel._diag_begin_uninstall('diag-uid', 'speedtest')
        self.assertTrue(keys)
        try:
            self.assertIsNone(panel._diag_begin('diag-uid', 'speedtest'))
            self.assertIsNone(panel._diag_begin('diag-uid', 'install'))
            other = panel._diag_begin('diag-uid', 'loss')
            self.assertTrue(other)
            panel._diag_end(other)
        finally:
            for key in reversed(keys):
                panel._diag_end(key)

    def test_diag_sudo_wrapper_and_measurements_use_plain_channel(self):
        ssh = RecordingSSH(
            sudo_handler=lambda command, timeout: ('sudo-ok', '', 0),
            command_handler=lambda command, timeout: ('cmd-ok', '', 0))
        script = "echo 'quoted value'\nid"
        with mock.patch.object(panel, 'get_ssh', return_value=ssh):
            self.assertEqual(
                panel._diag_sudo_ssh({'name': 'test'}, script, 33),
                ('sudo-ok', '', 0))
            self.assertEqual(
                panel._diag_ssh({'name': 'test'}, 'probe-cmd', 7),
                ('cmd-ok', '', 0))
        self.assertEqual(ssh.sudo_calls,
                         [('sh -c ' + shlex.quote(script), 33)])
        self.assertEqual(ssh.command_calls, [('probe-cmd', 7)])

    def test_ssh_manager_sudo_command_password_stdin(self):
        manager = object.__new__(SSHManager)
        manager._is_root = False
        manager.password = 'pw-test'
        manager.run_command = mock.Mock(return_value=('ok', '', 0))
        result = manager.run_sudo_command("sh -c 'echo hi'", timeout=12)
        self.assertEqual(result, ('ok', '', 0))
        manager.run_command.assert_called_once_with(
            "sudo -S -p '' sh -c 'echo hi'", timeout=12,
            stdin_input='pw-test\n')

    def test_install_loss_actual_sudo_branch_and_probe_without_sudo(self):
        def sudo_handler(command, timeout):
            if 'apt-get' in command:
                return 'packages installed', '', 0
            if 'command -v ping' in command:
                return '/usr/bin/ping\n/usr/bin/mtr', '', 0
            if 'rmdir' in command or 'find ' in command:
                return '', '', 0
            return 'ok', '', 0

        ssh = RecordingSSH(
            sudo_handler=sudo_handler,
            command_handler=lambda command, timeout: (
                (PROBE_OUT, '', 0)
                if command == panel.DIAG_PROBE_COMMAND
                else ('unexpected', '', 1)))
        with mock.patch.object(panel, 'get_ssh', return_value=ssh):
            start = self.client.post(
                '/api/servers/0/diagnostics/install/start',
                json={'app': 'loss'})
            self.assertEqual(start.status_code, 200, start.text)
            op_id = start.json()['operation_id']
            self.wait_op(op_id)
            body = self.client.get(
                f'/api/servers/0/diagnostics/install/{op_id}').json()
        self.assertEqual(body['state'], 'success', body)
        self.assertTrue(panel.diag_store.read('diag-uid')['apps']['loss']['installed'])
        self.assertGreaterEqual(len(ssh.sudo_calls), 2)
        for command, _timeout in ssh.sudo_calls:
            self.assertTrue(command.startswith("sh -c '"), command[:80])
        self.assertTrue(any('--no-remove' in command
                            for command, _timeout in ssh.sudo_calls))
        self.assertEqual([command for command, _timeout in ssh.command_calls],
                         [panel.DIAG_PROBE_COMMAND])

    def test_install_speedtest_skips_existing_valid_ookla_in_path(self):
        def sudo_handler(command, timeout):
            if 'cand="$d/speedtest"' in command:
                return 'AWP_SPEEDTEST_EXISTS=/usr/bin/speedtest\n', '', 0
            return '', '', 0

        ssh = RecordingSSH(
            sudo_handler=sudo_handler,
            command_handler=lambda command, timeout: (
                (PROBE_OUT, '', 0)
                if command == panel.DIAG_PROBE_COMMAND
                else ('unexpected', '', 1)))
        with mock.patch.object(panel, 'get_ssh', return_value=ssh):
            start = self.client.post(
                '/api/servers/0/diagnostics/install/start',
                json={'app': 'speedtest'})
            self.assertEqual(start.status_code, 200, start.text)
            op_id = start.json()['operation_id']
            self.wait_op(op_id)
            body = self.client.get(
                f'/api/servers/0/diagnostics/install/{op_id}').json()
        self.assertEqual(body['state'], 'success', body)
        self.assertTrue(panel.diag_store.read('diag-uid')['apps']['speedtest']['installed'])
        self.assertFalse(any(
            'mkdir -m 700' in command or 'curl -fsSL' in command
            or 'install -m 0755' in command
            for command, _timeout in ssh.sudo_calls))
        self.assertTrue(any(
            'existing Ookla Speedtest binary found in PATH' in line['text']
            for line in body['lines']))
        self.assertEqual([command for command, _timeout in ssh.command_calls],
                         [panel.DIAG_PROBE_COMMAND])

    def test_uninstall_actual_sudo_branch_uses_run_sudo_command(self):
        panel.diag_store.update('diag-uid', lambda record: record.update(
            apps={'speedtest': {'installed': True,
                                'path': DEFAULT_SPEEDTEST_BIN}}))
        ssh = RecordingSSH(
            sudo_handler=lambda command, timeout: (
                'UNINSTALLED=speedtest', '', 0),
            command_handler=lambda command, timeout: (
                (PROBE_EMPTY, '', 0)
                if command == panel.DIAG_PROBE_COMMAND
                else ('unexpected', '', 1)))
        with mock.patch.object(panel, 'get_ssh', return_value=ssh):
            response = self.client.post(
                '/api/servers/0/diagnostics/uninstall',
                json={'app': 'speedtest'})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(len(ssh.sudo_calls), 1)
        command, timeout = ssh.sudo_calls[0]
        self.assertTrue(command.startswith("sh -c '"))
        self.assertIn('PKG=speedtest', command)
        self.assertEqual(timeout, 180)
        self.assertEqual([item[0] for item in ssh.command_calls],
                         [panel.DIAG_PROBE_COMMAND])
        self.assertFalse(response.json()['apps']['speedtest']['installed'])


if __name__ == '__main__':
    unittest.main()
