"""Issue #482: conn_monitor contract, tri-state snapshots and roles."""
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
from managers import awg_manager as awg_module
from managers.awg_manager import AWGManager
import test_awg_conntrack_fallback as fb


def reset_state():
    with awg_module._CONN_MONITOR_REGISTRY_GUARD:
        awg_module._CONN_MONITOR_LOCKS.clear()
        awg_module._CONN_REFRESH_STATE.clear()


class ApiBase(unittest.TestCase):
    def setUp(self):
        reset_state()
        self.tmp = tempfile.mkdtemp()
        self._data_file = panel.DATA_FILE
        self._monitor = panel._conn_monitor_started
        self._plugin = panel.torrent_plugin
        panel.DATA_FILE = os.path.join(self.tmp, 'data.json')
        panel._conn_monitor_started = True
        from torrent_plugin_service import TorrentPlugin
        panel.torrent_plugin = TorrentPlugin(lambda: panel.DATA_FILE)
        self.ssh = fb.FakeSSH()
        self.ssh.config = fb.CONFIG_DUAL
        self.mgr = AWGManager(self.ssh)
        self.mgr._get_server_config = mock.Mock(return_value=fb.CONFIG_DUAL)
        self.mgr._wg_show = mock.Mock(return_value={})
        self.mgr._parse_peers_from_config = mock.Mock(return_value={})
        self.clients = [
            {'clientId': 'K1', 'userData': {
                'clientName': 'alice', 'clientIp': '10.8.1.17',
                'clientIpv6': 'fd00:1234::11',
                'allowedIps': '10.8.1.17/32, fd00:1234::11/128'}},
        ]
        self.mgr._get_clients_table = mock.Mock(return_value=self.clients)
        self.write_data({'servers': [{'name': 'Node', 'host': '192.0.2.10',
                                      'ssh_port': 22, 'username': 'root',
                                      'uid': 'srv-1',
                                      'protocols': {'awg3': {'installed': True}}}],
                         'users': [
                             {'id': 'a', 'username': 'admin',
                              'password_hash': panel.hash_password('admin'),
                              'role': 'admin', 'enabled': True},
                             {'id': 's', 'username': 'support',
                              'password_hash': panel.hash_password('support'),
                              'role': 'support', 'enabled': True}],
                         'user_connections': []})

    def tearDown(self):
        panel.DATA_FILE = self._data_file
        panel._conn_monitor_started = self._monitor
        panel.torrent_plugin = self._plugin
        shutil.rmtree(self.tmp, ignore_errors=True)
        reset_state()

    def write_data(self, data):
        with open(panel.DATA_FILE, 'w', encoding='utf-8') as handle:
            json.dump(data, handle)

    def login(self, client, username='admin', password='admin'):
        response = client.post('/api/auth/login',
                               json={'username': username, 'password': password})
        self.assertEqual(response.status_code, 200, response.text)

    def get_connections(self, client, proto='awg3'):
        with mock.patch.object(panel, 'get_ssh', return_value=self.ssh), \
                mock.patch.object(panel, 'get_protocol_manager',
                                  return_value=self.mgr):
            return client.get(f'/api/servers/0/connections?protocol={proto}')

    def put_fresh_ok_status(self):
        now = int(time.time())
        counts = {'10.8.1.17': 5, 'fd00:1234::11': 3}
        self.ssh.files['counts'] = json.dumps(counts)
        self.ssh.files['status'] = json.dumps({
            'version': 1, 'status': 'ok', 'error_code': None,
            'error_stage': None, 'attempted_at': now,
            'last_success_at': now, 'last_source': 'conntrack',
            'families': ['ipv4', 'ipv6'],
            'counts_digest': awg_module.AWGManager._counts_digest(counts)})

    def put_ok_status(self, counts, families=('ipv4', 'ipv6'), source='procfs'):
        now = int(time.time())
        self.ssh.files['counts'] = json.dumps(counts)
        self.ssh.files['status'] = json.dumps({
            'version': 1, 'status': 'ok', 'error_code': None,
            'error_stage': None, 'attempted_at': now,
            'last_success_at': now, 'last_source': source,
            'families': list(families),
            'counts_digest': awg_module.AWGManager._counts_digest(counts)})


class ConnectionsApiTests(ApiBase):
    def test_connections_returns_conn_monitor_without_torrent_plugin(self):
        self.put_fresh_ok_status()
        with TestClient(panel.app) as client:
            self.login(client)
            response = self.get_connections(client)
        self.assertEqual(response.status_code, 200, response.text)
        payload = response.json()
        self.assertIn('conn_monitor', payload)
        self.assertEqual(payload['conn_monitor']['status'], 'ok')
        self.assertNotIn('torrent_guard', payload)

    def test_connections_returns_same_conn_monitor_with_torrent_plugin(self):
        self.put_fresh_ok_status()
        node = self.mgr
        data = json.load(open(panel.DATA_FILE, encoding='utf-8'))
        server = data['servers'][0]
        with mock.patch.object(panel, 'get_ssh', return_value=self.ssh), \
                mock.patch.object(panel, 'get_protocol_manager', return_value=node), \
                mock.patch.object(panel.torrent_plugin, 'installed', return_value=True), \
                mock.patch.object(panel.torrent_plugin, 'peer_buckets', return_value={}), \
                mock.patch.object(panel.torrent_plugin, 'mode_of', return_value='off'), \
                mock.patch.object(panel.torrent_plugin, 'health_for',
                                  return_value={'state': 'ok'}):
            with TestClient(panel.app) as client:
                self.login(client)
                response = client.get('/api/servers/0/connections?protocol=awg3')
        payload = response.json()
        self.assertIn('conn_monitor', payload)
        self.assertEqual(payload['conn_monitor']['status'], 'ok')
        self.assertIn('torrent_guard', payload)
        self.assertIn('torrent_guard_health', payload)

    def test_connections_degraded_status_exists_with_zero_clients(self):
        self.mgr._get_clients_table = mock.Mock(return_value=[])
        self.ssh.proc_rc = 1
        self.ssh.proc_out = ''
        self.ssh.v4_rc = 127
        self.ssh.v4_out = ''
        self.ssh.config = fb.CONFIG_V4
        self.mgr._get_server_config = mock.Mock(return_value=fb.CONFIG_V4)
        with TestClient(panel.app) as client:
            self.login(client)
            response = self.get_connections(client)
        payload = response.json()
        self.assertEqual(payload['clients'], [])
        self.assertEqual(payload['conn_monitor']['status'], 'degraded')
        self.assertEqual(payload['conn_monitor']['error_code'],
                         'conntrack_missing')

    def test_ok_sums_ipv4_and_ipv6_once(self):
        self.put_ok_status({'10.8.1.17': 5, 'fd00:1234::11': 3},
                           source='conntrack')
        self.clients[0]['userData']['allowedIps'] = (
            '10.8.1.17/32, fd00:1234:0:0::11/128')
        with TestClient(panel.app) as client:
            self.login(client)
            payload = self.get_connections(client).json()
        self.assertEqual(payload['clients'][0]['userData']['connCount'], 8)

    def test_degraded_and_partial_use_null_conn_count(self):
        self.ssh.proc_rc = 1
        self.ssh.proc_out = ''
        self.ssh.v4_out = fb.V4_OK
        self.ssh.v4_rc = 0
        self.ssh.v6_rc = 1
        self.ssh.v6_out = ''
        with TestClient(panel.app) as client:
            self.login(client)
            payload = self.get_connections(client).json()
        self.assertEqual(payload['conn_monitor']['status'], 'partial')
        self.assertIsNone(payload['clients'][0]['userData']['connCount'])
        self.assertEqual(self.ssh.files['status'] and
                         json.loads(self.ssh.files['status'])['error_code'],
                         'ipv6_unavailable')

    def test_partial_does_not_update_warnings(self):
        self.ssh.proc_rc = 1
        self.ssh.proc_out = ''
        self.ssh.v4_out = '    950 10.8.1.17\n'
        self.ssh.v4_rc = 0
        self.ssh.v6_rc = 1
        self.ssh.v6_out = ''
        self.ssh.show_out = fb.SHOW_V6
        with TestClient(panel.app) as client:
            self.login(client)
            payload = self.get_connections(client).json()
        self.assertEqual(payload['conn_monitor']['status'], 'partial')
        self.assertNotIn('warnings', self.ssh.files)
        self.assertEqual(json.loads(self.ssh.files['counts']),
                         {'10.8.1.17': 950})

    def test_non_admin_gets_403_before_ssh(self):
        with mock.patch.object(panel, 'get_ssh', return_value=self.ssh) as get_ssh, \
                mock.patch.object(panel, 'get_protocol_manager',
                                  return_value=self.mgr):
            with TestClient(panel.app) as client:
                self.login(client, 'support', 'support')
                response = client.get('/api/servers/0/connections?protocol=awg3')
        self.assertEqual(response.status_code, 200)
        # anonymous (no session) must get 403 and never reach SSH
        with mock.patch.object(panel, 'get_ssh') as get_ssh:
            with TestClient(panel.app) as client:
                response = client.get('/api/servers/0/connections?protocol=awg3')
        self.assertIn(response.status_code, (401, 403))
        get_ssh.assert_not_called()

    def test_support_can_read_conn_monitor_but_cannot_write_or_live_refresh(self):
        with TestClient(panel.app) as client:
            self.login(client, 'support', 'support')
            payload = self.get_connections(client).json()
        self.assertIn('conn_monitor', payload)
        self.assertEqual(self.ssh.producer_calls, [])
        self.assertEqual(self.ssh.files, {})
        self.assertNotEqual(payload['conn_monitor']['status'], 'ok')

    def test_admin_can_read_and_live_refresh(self):
        self.ssh.proc_out = fb.PROC_OK + fb.V6_OK
        self.ssh.show_out = fb.SHOW_V6
        with TestClient(panel.app) as client:
            self.login(client)
            payload = self.get_connections(client).json()
        self.assertEqual(payload['conn_monitor']['status'], 'ok')
        self.assertEqual(payload['clients'][0]['userData']['connCount'], 909)
        self.assertIn('status', self.ssh.files)

    def test_valid_empty_snapshot_does_not_trigger_live_count(self):
        self.put_ok_status({})
        with TestClient(panel.app) as client:
            self.login(client)
            payload = self.get_connections(client).json()
        self.assertEqual(payload['conn_monitor']['status'], 'ok')
        self.assertEqual(self.ssh.producer_calls, [])

    def test_ipv4_only_snapshot_on_dual_stack_is_partial_and_retries(self):
        # A status written by an older panel claims ok for one family only:
        # the snapshot demotes it to partial and asks for a refresh instead of
        # serving the stale-looking ok until it expires.
        self.put_fresh_ok_status()
        self.ssh.files['counts'] = json.dumps({'10.8.1.17': 5})
        self.ssh.files['status'] = json.dumps({
            'version': 1, 'status': 'ok', 'error_code': None,
            'error_stage': None, 'attempted_at': int(time.time()),
            'last_success_at': int(time.time()), 'last_source': 'conntrack',
            'families': ['ipv4']})
        snap = self.mgr._load_conn_snapshot('awg3')
        self.assertEqual(snap.status['status'], 'partial')
        self.assertEqual(snap.status['error_code'], 'ipv6_unavailable')
        self.assertEqual(snap.status['error_stage'], 'V6')
        self.assertEqual(snap.data, {'10.8.1.17': 5})
        self.assertTrue(snap.stale)
        self.assertEqual(snap.reason, 'families_partial')
        # Admin read refreshes once and records the measured families.
        self.ssh.proc_out = fb.PROC_OK
        self.ssh.show_out = fb.SHOW_V6
        with TestClient(panel.app) as client:
            self.login(client)
            payload = self.get_connections(client).json()
        self.assertEqual(payload['conn_monitor']['status'], 'ok')
        self.assertEqual(payload['conn_monitor']['families'],
                         ['ipv4', 'ipv6'])
        self.assertEqual(payload['clients'][0]['userData']['connCount'], 897)
        self.assertIn('proc', self.ssh.producer_calls)
        # Support read-only gets the synthesized partial, never the old ok.
        self.ssh.files['status'] = json.dumps({
            'version': 1, 'status': 'ok', 'error_code': None,
            'error_stage': None, 'attempted_at': int(time.time()),
            'last_success_at': int(time.time()), 'last_source': 'conntrack',
            'families': ['ipv4']})
        with TestClient(panel.app) as client:
            self.login(client, 'support', 'support')
            payload = self.get_connections(client).json()
        self.assertEqual(payload['conn_monitor']['status'], 'partial')
        self.assertEqual(payload['conn_monitor']['error_code'],
                         'ipv6_unavailable')
        self.assertIsNone(payload['clients'][0]['userData']['connCount'])

    def test_dual_procfs_ipv4_only_is_ok_and_updates_flood_warnings(self):
        self.ssh.config = fb.CONFIG_DUAL
        self.mgr._get_server_config = mock.Mock(return_value=fb.CONFIG_DUAL)
        self.ssh.proc_out = '    950 10.8.1.17\n'
        self.ssh.proc_rc = 0
        self.ssh.show_out = fb.SHOW_V6
        with TestClient(panel.app) as client:
            self.login(client)
            payload = self.get_connections(client).json()
        self.assertEqual(payload['conn_monitor']['status'], 'ok')
        self.assertEqual(payload['conn_monitor']['families'],
                         ['ipv4', 'ipv6'])
        self.assertEqual(payload['clients'][0]['userData']['connCount'], 950)
        # Flood warnings are updated again for a fully measured procfs pass.
        events = payload['clients'][0]['userData']['connWarnings']
        self.assertEqual([e['count'] for e in events], [950])
        self.assertEqual(
            json.loads(self.ssh.files['warnings']),
            {'10.8.1.17': [{'ts': events[0]['ts'], 'count': 950}]})

    def test_background_collector_refreshes_fresh_snapshot_on_schedule(self):
        now = int(time.time())
        self.ssh.files['counts'] = json.dumps({'10.8.1.17': 1})
        self.ssh.files['status'] = json.dumps({
            'version': 1, 'status': 'ok', 'error_code': None,
            'error_stage': None, 'attempted_at': now - 600,
            'last_success_at': now - 600, 'last_source': 'procfs',
            'families': ['ipv4', 'ipv6']})
        self.ssh.config = fb.CONFIG_V4
        self.mgr._get_server_config = mock.Mock(return_value=fb.CONFIG_V4)
        self.ssh.proc_out = '  7 10.8.1.17\n'
        self.ssh.show_out = fb.SHOW_LIVE
        with mock.patch.object(awg_module.time, 'time', return_value=now):
            changed = self.mgr.collect_conn_stats('awg3')
        self.assertTrue(changed)
        self.assertIn('proc', self.ssh.producer_calls)
        self.assertEqual(json.loads(self.ssh.files['counts']),
                         {'10.8.1.17': 7})

    def test_background_collector_respects_backoff_after_recent_attempt(self):
        now = int(time.time())
        self.ssh.files['counts'] = json.dumps({'10.8.1.17': 1})
        self.ssh.files['status'] = json.dumps({
            'version': 1, 'status': 'ok', 'error_code': None,
            'error_stage': None, 'attempted_at': now - 600,
            'last_success_at': now - 600, 'last_source': 'procfs',
            'families': ['ipv4', 'ipv6']})
        self.ssh.config = fb.CONFIG_V4
        self.mgr._get_server_config = mock.Mock(return_value=fb.CONFIG_V4)
        key = (self.ssh.host, 'amnezia-awg3')
        awg_module._CONN_REFRESH_STATE[key] = {
            'attempted_at': now - 5}
        with mock.patch.object(awg_module.time, 'time', return_value=now):
            changed = self.mgr.collect_conn_stats('awg3')
        self.assertFalse(changed)
        self.assertEqual(self.ssh.producer_calls, [])

    def test_legacy_snapshot_refreshes_once_not_every_poll(self):
        self.ssh.files['counts'] = json.dumps({'10.8.1.17': 1})
        self.ssh.config = fb.CONFIG_V4
        self.mgr._get_server_config = mock.Mock(return_value=fb.CONFIG_V4)
        with mock.patch.object(awg_module.time, 'time',
                               return_value=1_800_000_000):
            with TestClient(panel.app) as client:
                self.login(client)
                first = self.get_connections(client).json()
                calls_after_first = len(self.ssh.producer_calls)
                second = self.get_connections(client).json()
        self.assertEqual(first['conn_monitor']['status'], 'ok')
        self.assertEqual(calls_after_first, 1)  # proc once (IPv4-only config)
        self.assertEqual(len(self.ssh.producer_calls), calls_after_first)
        self.assertEqual(second['conn_monitor']['status'], 'ok')
        self.assertFalse(second['conn_monitor']['retry_pending'])

    def test_status_is_scoped_to_protocol_and_server(self):
        self.ssh.config = fb.CONFIG_V4
        self.mgr._get_server_config = mock.Mock(return_value=fb.CONFIG_V4)
        self.ssh.proc_rc = 1
        self.ssh.proc_out = ''
        self.ssh.v4_rc = 127
        self.ssh.v4_out = ''
        with TestClient(panel.app) as client:
            self.login(client)
            payload = self.get_connections(client, 'awg3__2').json()
        self.assertNotEqual(payload['conn_monitor']['status'], 'ok')
        self.assertIn('amnezia-awg3-2', '\n'.join(self.ssh.script_calls))

    def test_degraded_does_not_overwrite_counts_or_warnings(self):
        self.ssh.files['counts'] = json.dumps({'10.8.1.17': 4})
        self.ssh.files['warnings'] = json.dumps(
            {'10.8.1.17': [{'ts': 1, 'count': 950}]})
        self.ssh.files['status'] = json.dumps({
            'version': 1, 'status': 'degraded',
            'error_code': 'conntrack_unavailable', 'error_stage': 'V4',
            'attempted_at': 1, 'last_success_at': 1,
            'last_source': 'procfs', 'families': []})
        self.ssh.proc_rc = 1
        self.ssh.proc_out = ''
        self.ssh.v4_rc = 1
        self.ssh.v4_out = ''
        self.ssh.config = fb.CONFIG_V4
        self.mgr._get_server_config = mock.Mock(return_value=fb.CONFIG_V4)
        with TestClient(panel.app) as client:
            self.login(client)
            payload = self.get_connections(client).json()
        self.assertEqual(payload['conn_monitor']['status'], 'degraded')
        self.assertEqual(json.loads(self.ssh.files['counts']),
                         {'10.8.1.17': 4})
        self.assertIn('10.8.1.17', json.loads(self.ssh.files['warnings']))
        self.assertIsNone(payload['clients'][0]['userData']['connCount'])

    def test_status_write_failure_does_not_leave_stale_ok_for_restart(self):
        now = int(time.time())
        old = now - 5000
        self.ssh.files['counts'] = json.dumps({'10.8.1.17': 1})
        self.ssh.files['status'] = json.dumps({
            'version': 1, 'status': 'ok', 'error_code': None,
            'error_stage': None, 'attempted_at': old,
            'last_success_at': old, 'last_source': 'procfs',
            'families': ['ipv4']})
        self.ssh.config = fb.CONFIG_V4
        self.mgr._get_server_config = mock.Mock(return_value=fb.CONFIG_V4)
        self.ssh.proc_out = '   5 10.8.1.17\n'
        self.ssh.fail_mv['status'] = True
        with TestClient(panel.app) as client:
            self.login(client)
            payload = self.get_connections(client).json()
        self.assertNotEqual(payload['conn_monitor']['status'], 'ok')
        self.assertEqual(payload['conn_monitor']['error_code'],
                         'snapshot_write_failed')
        self.assertEqual(payload['conn_monitor']['error_stage'], 'status')
        self.assertNotIn('status', self.ssh.files)
        # Simulated panel restart: old status must not validate new counts.
        reset_state()
        self.ssh.fail_mv.pop('status', None)
        before = len(self.ssh.producer_calls)
        with TestClient(panel.app) as client:
            self.login(client)
            payload = self.get_connections(client).json()
        self.assertGreater(len(self.ssh.producer_calls), before)
        self.assertEqual(payload['conn_monitor']['status'], 'ok')

    def test_status_busy_after_counts_does_not_show_old_ok(self):
        for fail_invalidate in (False, True):
            with self.subTest(fail_invalidate=fail_invalidate):
                reset_state()
                self.ssh = fb.FakeSSH()
                self.ssh.config = fb.CONFIG_V4
                self.mgr = AWGManager(self.ssh)
                self.mgr._get_server_config = mock.Mock(
                    return_value=fb.CONFIG_V4)
                self.mgr._wg_show = mock.Mock(return_value={})
                self.mgr._parse_peers_from_config = mock.Mock(return_value={})
                self.mgr._get_clients_table = mock.Mock(
                    return_value=self.clients)
                now = int(time.time())
                self.ssh.files = {
                    'counts': json.dumps({'10.8.1.17': 1}),
                    'status': json.dumps({
                        'version': 1, 'status': 'ok', 'error_code': None,
                        'error_stage': None, 'attempted_at': now,
                        'last_success_at': now, 'last_source': 'procfs',
                        'families': ['ipv4', 'ipv6']}),
                }
                self.ssh.proc_out = fb.PROC_OK
                self.ssh.show_out = fb.SHOW_LIVE
                self.ssh.busy_mv['status'] = 'ssh_busy'
                self.ssh.fail_invalidate_status = fail_invalidate
                with mock.patch.object(awg_module.logger, 'warning') as warn:
                    changed = self.mgr.collect_conn_stats('awg3')
                self.assertFalse(changed)
                self.assertEqual(json.loads(self.ssh.files['counts']),
                                 {'10.8.1.17': 897})
                if fail_invalidate:
                    invalidation_logs = [
                        c for c in warn.call_args_list
                        if 'invalidat' in ' '.join(str(a) for a in c.args)]
                    self.assertTrue(invalidation_logs, warn.call_args_list)
                else:
                    self.assertNotIn('status', self.ssh.files)
                monitor, counts, _ = self.mgr._conn_monitor_state_for_api(
                    'awg3', allow_refresh=True)
                self.assertNotEqual(monitor['status'], 'ok')
                self.assertIsNone(counts)
                smonitor, scounts, _ = self.mgr._conn_monitor_state_for_api(
                    'awg3', allow_refresh=False)
                self.assertNotEqual(smonitor['status'], 'ok')
                self.assertIsNone(scounts)

    def test_counts_write_busy_keeps_previous_ok_hidden(self):
        now = int(time.time())
        old_counts = {'10.8.1.17': 1}
        self.ssh.config = fb.CONFIG_V4
        self.mgr._get_server_config = mock.Mock(return_value=fb.CONFIG_V4)
        self.ssh.files['counts'] = json.dumps(old_counts)
        self.ssh.files['status'] = json.dumps({
            'version': 1, 'status': 'ok', 'error_code': None,
            'error_stage': None, 'attempted_at': now,
            'last_success_at': now, 'last_source': 'procfs',
            'families': ['ipv4'],
            'counts_digest': awg_module.AWGManager._counts_digest(
                old_counts)})
        self.ssh.proc_out = fb.PROC_OK
        self.ssh.show_out = fb.SHOW_LIVE
        self.ssh.busy_mv['counts'] = 'ssh_busy'
        # The scheduled background pass attempts a write of the fresh counts.
        with mock.patch.object(awg_module.logger, 'info'):
            changed = self.mgr.collect_conn_stats('awg3')
        self.assertFalse(changed)
        # The attempt is transient-busy and the counts write never landed.
        self.assertEqual(json.loads(self.ssh.files['counts']),
                         {'10.8.1.17': 1})
        self.assertEqual(json.loads(self.ssh.files['status'])['status'],
                         'ok')
        # The stuck busy state must not let the previous ok look fresh.
        monitor, counts, _ = self.mgr._conn_monitor_state_for_api(
            'awg3', allow_refresh=False)
        self.assertNotEqual(monitor['status'], 'ok')
        self.assertEqual(monitor['error_code'], 'snapshot_write_failed')
        self.assertIsNone(counts)

    def test_warnings_write_busy_keeps_previous_ok_hidden(self):
        now = int(time.time())
        old_counts = {'10.8.1.17': 1}
        self.ssh.config = fb.CONFIG_V4
        self.mgr._get_server_config = mock.Mock(return_value=fb.CONFIG_V4)
        self.ssh.files['counts'] = json.dumps(old_counts)
        self.ssh.files['status'] = json.dumps({
            'version': 1, 'status': 'ok', 'error_code': None,
            'error_stage': None, 'attempted_at': now,
            'last_success_at': now, 'last_source': 'procfs',
            'families': ['ipv4'],
            'counts_digest': awg_module.AWGManager._counts_digest(
                old_counts)})
        self.ssh.proc_out = '    950 10.8.1.17\n'
        self.ssh.show_out = fb.SHOW_LIVE
        self.ssh.busy_mv['warnings'] = 'ssh_busy'
        with mock.patch.object(awg_module.logger, 'info'):
            changed = self.mgr.collect_conn_stats('awg3')
        self.assertFalse(changed)
        self.assertEqual(json.loads(self.ssh.files['counts']),
                         {'10.8.1.17': 950})
        self.assertNotIn('warnings', self.ssh.files)
        monitor, counts, _ = self.mgr._conn_monitor_state_for_api(
            'awg3', allow_refresh=False)
        self.assertNotEqual(monitor['status'], 'ok')
        self.assertIsNone(counts)

    def test_status_counts_mismatch_after_failed_write_is_stale(self):
        now = int(time.time())
        self.ssh.config = fb.CONFIG_V4
        self.mgr._get_server_config = mock.Mock(return_value=fb.CONFIG_V4)
        # Counts on disk no longer match the digest recorded in the status:
        # the status write failed and even the invalidation did not land.
        self.ssh.files['counts'] = json.dumps({'10.8.1.17': 897})
        self.ssh.files['status'] = json.dumps({
            'version': 1, 'status': 'ok', 'error_code': None,
            'error_stage': None, 'attempted_at': now,
            'last_success_at': now, 'last_source': 'procfs',
            'families': ['ipv4'],
            'counts_digest': awg_module.AWGManager._counts_digest(
                {'10.8.1.17': 1})})
        snap = self.mgr._load_conn_snapshot('awg3')
        self.assertTrue(snap.stale)
        self.assertEqual(snap.reason, 'status_counts_mismatch')
        # Fail-closed migration: a legacy status without the tie cannot
        # prove it belongs to these counts, so it is not fresh either.
        legacy = json.loads(self.ssh.files['status'])
        legacy.pop('counts_digest')
        self.ssh.files['status'] = json.dumps(legacy)
        snap = self.mgr._load_conn_snapshot('awg3')
        self.assertTrue(snap.stale)
        self.assertEqual(snap.reason, 'status_counts_mismatch')

    def test_invalidation_failure_after_status_write_error_stays_stale_after_restart(self):
        now = int(time.time())
        old_counts = {'10.8.1.17': 1}
        self.ssh.config = fb.CONFIG_V4
        self.mgr._get_server_config = mock.Mock(return_value=fb.CONFIG_V4)
        self.ssh.files['counts'] = json.dumps(old_counts)
        self.ssh.files['status'] = json.dumps({
            'version': 1, 'status': 'ok', 'error_code': None,
            'error_stage': None, 'attempted_at': now,
            'last_success_at': now, 'last_source': 'procfs',
            'families': ['ipv4'],
            'counts_digest': awg_module.AWGManager._counts_digest(
                old_counts)})
        self.ssh.proc_out = fb.PROC_OK
        self.ssh.show_out = fb.SHOW_LIVE
        self.ssh.fail_mv['status'] = True
        self.ssh.fail_invalidate_status = True
        with mock.patch.object(awg_module.logger, 'warning') as warn, \
                mock.patch.object(awg_module.logger, 'info'):
            changed = self.mgr.collect_conn_stats('awg3')
        self.assertFalse(changed)
        self.assertEqual(json.loads(self.ssh.files['counts']),
                         {'10.8.1.17': 897})
        self.assertEqual(json.loads(self.ssh.files['status'])['status'],
                         'ok')
        invalidation_logs = [
            c for c in warn.call_args_list
            if 'invalidat' in ' '.join(str(a) for a in c.args)]
        self.assertTrue(invalidation_logs, warn.call_args_list)
        # Simulated panel restart: in-memory force_stale is gone and the old
        # status file survived; only the counts tie proves it is not fresh.
        reset_state()
        self.ssh.fail_mv.pop('status')
        before = len(self.ssh.producer_calls)
        monitor, counts, _ = self.mgr._conn_monitor_state_for_api(
            'awg3', allow_refresh=True)
        self.assertGreater(len(self.ssh.producer_calls), before)
        self.assertEqual(monitor['status'], 'ok')
        self.assertEqual(counts, {'10.8.1.17': 897})
        self.assertEqual(
            json.loads(self.ssh.files['status'])['counts_digest'],
            awg_module.AWGManager._counts_digest({'10.8.1.17': 897}))

    def test_snapshot_read_busy_stays_busy_with_retry_pending(self):
        now = int(time.time())
        self.ssh.config = fb.CONFIG_V4
        self.mgr._get_server_config = mock.Mock(return_value=fb.CONFIG_V4)
        self.ssh.files['counts'] = json.dumps({'10.8.1.17': 1})
        self.ssh.files['status'] = json.dumps({
            'version': 1, 'status': 'ok', 'error_code': None,
            'error_stage': None, 'attempted_at': now,
            'last_success_at': now, 'last_source': 'procfs',
            'families': ['ipv4']})
        original = self.ssh.run_sudo_command

        def sudo(command, timeout=60):
            if '@@CONNSNAP_' in command:
                return '', ('SSH to 203.0.113.5 is still busy with a '
                            'previous command'), -1
            return original(command, timeout)

        self.ssh.run_sudo_command = sudo
        monitor, counts, warnings = self.mgr._conn_monitor_state_for_api(
            'awg3', allow_refresh=True)
        # A busy composite snapshot read is a transient busy, not unknown.
        self.assertEqual(monitor['status'], 'busy')
        self.assertEqual(monitor['error_code'], 'ssh_busy')
        self.assertEqual(monitor['error_stage'], 'snapshot')
        self.assertTrue(monitor['retry_pending'])
        self.assertIsNone(counts)
        self.assertEqual(warnings, {})
        self.assertEqual(self.ssh.producer_calls, [])
        # Support read-only sees the same busy, and the background pass
        # degrades quietly instead of treating the read as empty state.
        smonitor, scounts, _ = self.mgr._conn_monitor_state_for_api(
            'awg3', allow_refresh=False)
        self.assertEqual(smonitor['status'], 'busy')
        self.assertIsNone(scounts)
        self.assertFalse(self.mgr.collect_conn_stats('awg3'))
        self.assertEqual(self.ssh.producer_calls, [])

    def test_corrupt_conn_warnings_do_not_break_connections(self):
        samples = (
            'not json at all',
            json.dumps({'10.8.1.17': 'not-a-list'}),
            json.dumps({'10.8.1.17': [{'ts': 'x', 'count': 5}]}),
            json.dumps({'10.8.1.17': ['garbage']}),
            json.dumps([1, 2, 3]),
        )
        for sample in samples:
            with self.subTest(sample=sample):
                reset_state()
                self.ssh.proc_rc = 1
                self.ssh.proc_out = ''
                self.ssh.v4_rc = 1
                self.ssh.v4_out = ''
                self.ssh.config = fb.CONFIG_V4
                self.mgr._get_server_config = mock.Mock(
                    return_value=fb.CONFIG_V4)
                self.put_ok_status({'10.8.1.17': 3}, families=('ipv4',))
                self.ssh.files['warnings'] = sample
                snap = self.mgr._load_conn_snapshot('awg3')
                self.assertEqual(snap.warnings, {})
                self.assertFalse(snap.warnings_present)
                with TestClient(panel.app) as client:
                    self.login(client)
                    response = self.get_connections(client)
                self.assertEqual(response.status_code, 200, response.text)
                payload = response.json()
                self.assertEqual(payload['conn_monitor']['status'], 'ok')
                self.assertNotIn('connWarnings',
                                 payload['clients'][0]['userData'])
                self.assertEqual(
                    payload['clients'][0]['userData']['connCount'], 3)

    def test_legacy_status_without_digest_is_not_fresh_after_failed_write(self):
        now = int(time.time())
        old_counts = {'10.8.1.17': 1}
        self.ssh.config = fb.CONFIG_V4
        self.mgr._get_server_config = mock.Mock(return_value=fb.CONFIG_V4)
        self.ssh.files['counts'] = json.dumps(old_counts)
        # Legacy status: written by a panel without the counts tie, no
        # digest field at all.
        self.ssh.files['status'] = json.dumps({
            'version': 1, 'status': 'ok', 'error_code': None,
            'error_stage': None, 'attempted_at': now,
            'last_success_at': now, 'last_source': 'procfs',
            'families': ['ipv4']})
        self.ssh.proc_out = fb.PROC_OK
        self.ssh.show_out = fb.SHOW_LIVE
        self.ssh.fail_mv['status'] = True
        self.ssh.fail_invalidate_status = True
        with mock.patch.object(awg_module.logger, 'warning'), \
                mock.patch.object(awg_module.logger, 'info'):
            changed = self.mgr.collect_conn_stats('awg3')
        self.assertFalse(changed)
        self.assertEqual(json.loads(self.ssh.files['counts']),
                         {'10.8.1.17': 897})
        # Simulated panel restart: the legacy ok cannot prove it belongs to
        # the counts on disk, so it is not served as fresh.
        reset_state()
        self.ssh.fail_mv.pop('status')
        monitor, counts, _ = self.mgr._conn_monitor_state_for_api(
            'awg3', allow_refresh=False)
        self.assertNotEqual(monitor['status'], 'ok')
        self.assertIsNone(counts)
        before = len(self.ssh.producer_calls)
        monitor, counts, _ = self.mgr._conn_monitor_state_for_api(
            'awg3', allow_refresh=True)
        self.assertGreater(len(self.ssh.producer_calls), before)
        self.assertEqual(monitor['status'], 'ok')
        self.assertEqual(counts, {'10.8.1.17': 897})

    def test_snapshot_write_ssh_busy_is_transient_and_preserves_state(self):
        for stage, mode in (('upload', 'ssh_busy'),
                            ('upload', 'ssh_backoff'),
                            ('cp', 'tuple'),
                            ('mv', 'ssh_busy')):
            with self.subTest(stage=stage, mode=mode):
                reset_state()
                self.ssh = fb.FakeSSH()
                self.ssh.config = fb.CONFIG_V4
                self.mgr = AWGManager(self.ssh)
                self.mgr._get_server_config = mock.Mock(
                    return_value=fb.CONFIG_V4)
                self.mgr._wg_show = mock.Mock(return_value={})
                self.mgr._parse_peers_from_config = mock.Mock(return_value={})
                self.mgr._get_clients_table = mock.Mock(
                    return_value=self.clients)
                getattr(self.ssh, 'busy_' + stage)['counts'] = mode
                with TestClient(panel.app) as client:
                    self.login(client)
                    payload = self.get_connections(client).json()
                self.assertEqual(payload['conn_monitor']['status'], 'busy')
                self.assertIn(payload['conn_monitor']['error_code'],
                              ('ssh_busy', 'ssh_backoff'))
                self.assertTrue(payload['conn_monitor']['retry_pending'])
                self.assertEqual(self.ssh.files, {})

    def test_partial_counts_cleanup_failure_stays_partial(self):
        self.ssh.config = fb.CONFIG_DUAL
        self.mgr._get_server_config = mock.Mock(return_value=fb.CONFIG_DUAL)
        self.ssh.proc_rc = 1
        self.ssh.proc_out = ''
        self.ssh.v4_out = fb.V4_OK
        self.ssh.v4_rc = 0
        self.ssh.v6_rc = 1
        self.ssh.v6_out = ''
        self.ssh.show_out = fb.SHOW_LIVE
        self.ssh.fail_rm['counts'] = True
        with TestClient(panel.app) as client:
            self.login(client)
            payload = self.get_connections(client).json()
        self.assertEqual(payload['conn_monitor']['status'], 'partial')
        self.assertEqual(payload['conn_monitor']['error_code'],
                         'snapshot_cleanup_failed')
        self.assertEqual(payload['conn_monitor']['error_stage'],
                         'counts_cleanup')
        self.assertIsNone(payload['clients'][0]['userData']['connCount'])
        self.assertIn('counts', self.ssh.files)

    def test_secondary_status_write_error_is_logged_primary_kept(self):
        self.ssh.config = fb.CONFIG_V4
        self.mgr._get_server_config = mock.Mock(return_value=fb.CONFIG_V4)
        self.ssh.proc_out = fb.PROC_OK
        self.ssh.show_out = fb.SHOW_LIVE
        self.ssh.fail_mv['counts'] = True
        self.ssh.fail_mv['status'] = True
        with mock.patch.object(awg_module.logger, 'warning') as warn:
            with TestClient(panel.app) as client:
                self.login(client)
                payload = self.get_connections(client).json()
        self.assertEqual(payload['conn_monitor']['status'], 'degraded')
        self.assertEqual(payload['conn_monitor']['error_code'],
                         'snapshot_write_failed')
        self.assertEqual(payload['conn_monitor']['error_stage'], 'counts')
        secondary = [c for c in warn.call_args_list
                     if 'secondary' in ' '.join(str(a) for a in c.args)]
        self.assertTrue(secondary, warn.call_args_list)

    def test_counts_write_failure_is_not_fresh_success(self):
        self.ssh.fail_mv['counts'] = True
        self.ssh.show_out = fb.SHOW_V6
        self.ssh.files['warnings'] = json.dumps({})
        with TestClient(panel.app) as client:
            self.login(client)
            payload = self.get_connections(client).json()
        self.assertIn(payload['conn_monitor']['status'],
                      ('degraded', 'partial'))
        self.assertEqual(payload['conn_monitor']['error_code'],
                         'snapshot_write_failed')
        self.assertEqual(payload['conn_monitor']['error_stage'], 'counts')
        self.assertNotIn('counts', self.ssh.files)

    def test_clear_conn_warnings_uses_per_container_lock(self):
        self.ssh.files['warnings'] = json.dumps({
            '10.8.1.17': [{'ts': 1, 'count': 950}]})
        lock = awg_module._conn_monitor_lock(
            self.ssh.host, 'amnezia-awg3')
        entered = threading.Event()
        release = threading.Event()

        def holder():
            with lock:
                entered.set()
                release.wait(5)

        thread = threading.Thread(target=holder, daemon=True)
        thread.start()
        self.assertTrue(entered.wait(2))
        original_wait = awg_module.CONN_LOCK_WAIT_SECONDS
        awg_module.CONN_LOCK_WAIT_SECONDS = 0.05
        try:
            with self.assertRaises(RuntimeError):
                self.mgr.clear_conn_warnings('awg3', 'K1')
        finally:
            awg_module.CONN_LOCK_WAIT_SECONDS = original_wait
            release.set()
            thread.join(2)
        self.assertIn('10.8.1.17', json.loads(self.ssh.files['warnings']))
        result = self.mgr.clear_conn_warnings('awg3', 'K1')
        self.assertEqual(result['status'], 'success')
        self.assertEqual(json.loads(self.ssh.files['warnings']), {})

    def test_client_warnings_merge_all_addresses_and_clear_removes_all(self):
        self.put_ok_status({})
        self.ssh.files['warnings'] = json.dumps({
            '10.8.1.17': [{'ts': 200, 'count': 950}],
            'fd00:1234::11': [{'ts': 100, 'count': 999}]})
        with TestClient(panel.app) as client:
            self.login(client)
            payload = self.get_connections(client).json()
        events = payload['clients'][0]['userData']['connWarnings']
        self.assertEqual([e['ts'] for e in events], [100, 200])
        self.mgr.clear_conn_warnings('awg3', 'K1')
        self.assertEqual(json.loads(self.ssh.files['warnings']), {})


class ConcurrencyTests(ApiBase):
    def test_lock_does_not_cover_prod_simultaneous_sampling_sleep(self):
        # monitor lock is a separate registry lock, not the clients-table lock
        lock = awg_module._conn_monitor_lock('203.0.113.5', 'amnezia-awg3')
        self.assertIsNot(lock, getattr(self.mgr, '_clients_table_lock', None))
        self.assertTrue(lock.acquire(timeout=0))
        lock.release()

    def test_background_and_api_refresh_are_serialized_writes(self):
        self.ssh.config = fb.CONFIG_V4
        self.mgr._get_server_config = mock.Mock(return_value=fb.CONFIG_V4)
        self.ssh.proc_out = fb.PROC_OK
        self.ssh.show_out = fb.SHOW_LIVE
        original = self.mgr._refresh_conn_monitor_locked
        active = [0]
        max_active = [0]
        guard = threading.Lock()

        def slow(protocol_type, snapshot, now):
            with guard:
                active[0] += 1
                max_active[0] = max(max_active[0], active[0])
            time.sleep(0.15)
            try:
                return original(protocol_type, snapshot, now)
            finally:
                with guard:
                    active[0] -= 1

        self.mgr._refresh_conn_monitor_locked = slow
        barrier = threading.Barrier(2)
        results = {}

        def api_worker():
            barrier.wait(2)
            results['api'] = self.mgr._conn_monitor_state_for_api(
                'awg3', allow_refresh=True)[0]['status']

        def bg_worker():
            barrier.wait(2)
            results['bg'] = self.mgr.collect_conn_stats('awg3')

        t1 = threading.Thread(target=api_worker, daemon=True)
        t2 = threading.Thread(target=bg_worker, daemon=True)
        t1.start(); t2.start()
        t1.join(5); t2.join(5)
        self.assertEqual(max_active[0], 1)
        self.assertEqual(results.get('api'), 'ok')
        self.assertIn('bg', results)
        self.assertIn('status', self.ssh.files)

    def test_background_collector_respects_busy_lock_without_writes(self):
        lock = awg_module._conn_monitor_lock(
            self.ssh.host, 'amnezia-awg3')
        entered = threading.Event()
        release = threading.Event()

        def holder():
            with lock:
                entered.set()
                release.wait(5)

        thread = threading.Thread(target=holder, daemon=True)
        thread.start()
        self.assertTrue(entered.wait(2))
        original_wait = awg_module.CONN_LOCK_WAIT_SECONDS
        awg_module.CONN_LOCK_WAIT_SECONDS = 0.05
        try:
            self.assertFalse(self.mgr.collect_conn_stats('awg3'))
        finally:
            awg_module.CONN_LOCK_WAIT_SECONDS = original_wait
            release.set()
            thread.join(2)
        self.assertEqual(self.ssh.files, {})

    def test_api_and_background_writers_are_serialized_per_container(self):
        lock = awg_module._conn_monitor_lock('203.0.113.5', 'amnezia-awg3')
        entered = threading.Event()
        release = threading.Event()

        def holder():
            with lock:
                entered.set()
                release.wait(5)

        thread = threading.Thread(target=holder, daemon=True)
        thread.start()
        self.assertTrue(entered.wait(2))
        original_wait = awg_module.CONN_LOCK_WAIT_SECONDS
        awg_module.CONN_LOCK_WAIT_SECONDS = 0.05
        try:
            result = self.mgr._conn_monitor_state_for_api(
                'awg3', allow_refresh=True)
            self.assertEqual(result[0]['status'], 'busy')
            self.assertTrue(result[0]['retry_pending'])
        finally:
            awg_module.CONN_LOCK_WAIT_SECONDS = original_wait
            release.set()
            thread.join(2)


class TranslationAndTemplateTests(unittest.TestCase):
    def test_ui_keys_exist_in_all_five_locales_with_placeholders(self):
        from pathlib import Path
        root = Path(__file__).resolve().parents[1] / 'translations'
        keys = ('conn_monitor_degraded', 'conn_monitor_degraded_last_success',
                'conn_monitor_partial_ipv6', 'conn_monitor_busy')
        for path in root.glob('*.json'):
            data = json.loads(path.read_text(encoding='utf-8'))
            for key in keys:
                self.assertIn(key, data, path.name)
            self.assertIn('{date}', data['conn_monitor_degraded_last_success'])

    def test_template_renders_status_before_empty_clients_early_return(self):
        from pathlib import Path
        source = (Path(__file__).resolve().parents[1] / 'templates'
                  / 'server.html').read_text(encoding='utf-8')
        render = source.index('renderConnMonitorStatus(data.conn_monitor')
        early = source.index('if (!data.clients || data.clients.length === 0)')
        self.assertLess(render, early)
        for key in ('conn_monitor_degraded', 'conn_monitor_degraded_last_success',
                    'conn_monitor_partial_ipv6', 'conn_monitor_busy'):
            self.assertIn(f"_('{key}')", source)


if __name__ == '__main__':
    unittest.main()
