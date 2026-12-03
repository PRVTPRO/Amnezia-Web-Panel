"""RKN scan flags/overview endpoint and the shared parser: isolated, no SSH."""
import ast
import datetime as dt
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from fastapi.responses import JSONResponse

FUNCTIONS = {'_rkn_server_index', '_rkn_ssh_run', '_rkn_run_cmd',
             '_rkn_run_with_upgrade', '_rkn_needs_upgrade',
             '_parse_rkn_scan_output', '_rkn_status_value', '_rkn_health_is_ok',
             'api_rkn_scan_flags', 'api_rkn_scans', 'api_rkn_scans_clear'}


def isolated_panel():
    path = Path(__file__).resolve().parents[1] / 'app.py'
    tree = ast.parse(path.read_text(encoding='utf-8'))
    nodes = [node for node in tree.body
             if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in FUNCTIONS]
    assert {node.name for node in nodes} == FUNCTIONS
    for node in nodes:
        node.decorator_list = []
    namespace = {
        'Request': object, 'JSONResponse': JSONResponse, 'logger': Mock(), 'get_ssh': Mock(),
        'load_data': Mock(), 'save_data': Mock(), '_check_admin': Mock(return_value=True),
        'RKN_FLAG_CACHE': {}, 'RKN_FLAG_CACHE_TTL': 900, 'RKN_SCAN_SSH_CMD': 'cmd',
        'asyncio': __import__('asyncio'), 'time': __import__('time'), 'json': json, 're': __import__('re'),
        'datetime': dt.datetime, 'timedelta': dt.timedelta, 'timezone': dt.timezone,
    }

    async def fake_fetch(server):
        return server.pop('_canned_out')

    namespace['_fetch_rkn_scan_output'] = fake_fetch
    namespace['_rkn_needs_upgrade'] = lambda response: False
    namespace['_rkn_bundled_run_cmd'] = lambda sub: 'BUNDLED ' + sub
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(path), 'exec'), namespace)
    return namespace


STATUS_ON = ('rkn_extra_block: on\n'
             '  входящие (РКН, DROP NEW):  v4=1151 сетей  v6=21 сетей\n'
             '  исходящие (VK/Max, REJECT): v4=204 сетей  v6=3 сетей\n'
             '  health: ok')
EV_TPL = '{"t": "%s", "dir": "in", "ip": "87.240.135.44", "dpt": 22, "org": "VKONTAKTE-SPB-AS (LLC VK)"}'


def canned_output(events):
    return STATUS_ON + '\n===LOG===\n' + '\n'.join(EV_TPL % t for t in events)


class ParseTests(unittest.TestCase):
    def setUp(self):
        self.panel = isolated_panel()
        self.parse = self.panel['_parse_rkn_scan_output']

    def test_not_installed_yields_unknown(self):
        out = "===LOG===\n"
        d = self.parse(out, False)
        self.assertEqual(d['agent_state'], 'unknown')
        self.assertFalse(d['flag_enabled'])
        self.assertEqual(d['total_events'], 0)

    def test_parses_status_and_aggregates(self):
        now = dt.datetime.now(dt.timezone.utc)
        fresh = now.isoformat()
        old = (now - dt.timedelta(hours=25)).isoformat()
        d = self.parse(canned_output([fresh, fresh, old]), True)
        self.assertEqual(d['agent_state'], 'on')
        self.assertEqual(d['health'], 'ok')
        self.assertTrue(d['sets_ok'])
        self.assertEqual(d['problems'], [])
        self.assertTrue(d['flag_enabled'])
        self.assertEqual(d['total_events'], 3)
        self.assertEqual(d['last_24h'], 2)
        self.assertEqual(d['by_org'][0][0], 'VKONTAKTE-SPB-AS (LLC VK)')
        self.assertEqual(d['by_dpt'][0][0], 22)
        self.assertEqual(d['by_dir'], {'in': 3})
        self.assertEqual(d['sets'], {'in4': 1151, 'in6': 21, 'out4': 204, 'out6': 3})
        self.assertEqual(len(d['recent']), 3)

    def test_sets_default_to_zero_without_counters(self):
        out = 'rkn_extra_block: on\n===LOG===\n'
        d = self.parse(out, False)
        self.assertEqual(d['sets'], {'in4': 0, 'in6': 0, 'out4': 0, 'out6': 0})
        self.assertFalse(d['sets_ok'])
        self.assertIn('lists_empty', d['problems'])

    def test_health_failed_is_reported(self):
        out = STATUS_ON.replace('health: ok', 'health: failed') + '\n===LOG===\n'
        d = self.parse(out, True)
        self.assertEqual(d['health'], 'failed')
        self.assertIn('health_failed', d['problems'])
        self.assertTrue(d['sets_ok'])

    def test_garbage_lines_are_skipped(self):
        out = STATUS_ON + '\n===LOG===\nnot json\n{"broken"\n' + EV_TPL % '2026-10-04T10:00:00+00:00'
        d = self.parse(out, False)
        self.assertEqual(d['total_events'], 1)

    def test_flags_and_last_update_are_parsed(self):
        out = (STATUS_ON + '\n'
               '  flags: block_in=on block_out=off log_in=on log_out=off\n'
               '  last_update: 2026-10-16T12:00:00Z\n'
               '  правила: iptables INPUT/OUTPUT/FORWARD — вешаются\n===LOG===\n')
        d = self.parse(out, True)
        self.assertEqual(d['flags'], {'block_in': 'on', 'block_out': 'off',
                                      'log_in': 'on', 'log_out': 'off'})
        self.assertEqual(d['last_update'], '2026-10-16T12:00:00Z')

    def test_flags_default_empty_without_status_lines(self):
        d = self.parse(STATUS_ON + '\n===LOG===\n', True)
        self.assertEqual(d['flags'], {})
        self.assertIsNone(d['last_update'])

    def test_anchored_health_is_not_firewall_health(self):
        out = ('rkn_extra_block: on\n'
               '  firewall_health: failed\n'
               '  health: ok\n'
               '  lists_health: ok\n'
               '  telemetry_health: unknown\n'
               '  docker_layer: iptables\n'
               '  docker_enforcement: ok\n'
               '  mode: docker\n'
               '  update_status: ok\n'
               '  telemetry_epoch: v5\n'
               '  входящие (РКН, DROP NEW):  v4=10 сетей  v6=2 сетей\n'
               '  исходящие (VK/Max, REJECT): v4=5 сетей  v6=1 сетей\n'
               '===LOG===\n')
        d = self.parse(out, True)
        self.assertEqual(d['health'], 'ok')
        self.assertEqual(d['firewall_health'], 'failed')
        self.assertEqual(d['lists_health'], 'ok')
        self.assertEqual(d['telemetry_health'], 'unknown')
        self.assertEqual(d['docker_layer'], 'iptables')
        self.assertEqual(d['docker_enforcement'], 'ok')
        self.assertEqual(d['mode'], 'docker')
        self.assertEqual(d['update_status'], 'ok')
        self.assertEqual(d['telemetry_epoch'], 'v5')
        self.assertEqual(d['sets'], {'in4': 10, 'in6': 2, 'out4': 5, 'out6': 1})
        self.assertIn('firewall_failed', d['problems'])

    def test_idle_health_is_parsed_but_not_ok(self):
        out = STATUS_ON.replace('health: ok', 'health: idle') + '\n===LOG===\n'
        d = self.parse(out, True)
        self.assertEqual(d['health'], 'idle')
        self.assertIn('health_idle', d['problems'])

    def test_old_status_without_new_fields_stays_compatible(self):
        d = self.parse(STATUS_ON + '\n===LOG===\n', True)
        self.assertIsNone(d['firewall_health'])
        self.assertIsNone(d['lists_health'])
        self.assertIsNone(d['docker_layer'])
        self.assertIsNone(d['telemetry_epoch'])


class FlagsEndpointTests(unittest.TestCase):
    def setUp(self):
        self.panel = isolated_panel()
        self.request = SimpleNamespace(session={'user_id': 'admin'}, headers={})
        recent = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=1)).isoformat()
        self.servers = [
            {'name': 'A', 'uid': 'node-a', 'protocols': {}, 'rknblock': {'installed': True},
             '_canned_out': canned_output([recent])},
            {'name': 'B', 'uid': 'node-b', 'protocols': {}, '_canned_out': '===LOG===\n'},
        ]
        self.panel['load_data'] = Mock(return_value={'servers': self.servers,
                                                     'users': [], 'user_connections': []})
        self.panel['RKN_FLAG_CACHE'].clear()

    def run_flags(self):
        return self.panel['asyncio'].run(
            self.panel['api_rkn_scan_flags'](self.request))

    def test_flags_returned_only_for_responding_servers(self):
        result = self.run_flags()
        self.assertIn('0', result)
        self.assertIn('1', result)
        self.assertEqual(result['0']['events24'], 1)
        self.assertEqual(result['0']['agent_state'], 'on')
        self.assertTrue(result['0']['running'])
        self.assertTrue(result['0']['healthy'])
        self.assertEqual(result['1']['agent_state'], 'unknown')
        self.assertFalse(result['1']['running'])
        self.assertFalse(result['1']['healthy'])

    def test_results_are_cached(self):
        self.run_flags()
        # Poison the canned output: a cache hit must NOT re-fetch.
        self.servers[0]['_canned_out'] = '===LOG===\n'
        result = self.run_flags()
        self.assertEqual(result['0']['events24'], 1)

    def test_installed_uses_rknblock_record_not_legacy_flag(self):
        self.servers[0]['rknblock'] = {'installed': True}
        result = self.run_flags()
        self.assertTrue(result['0']['installed'])
        self.assertTrue(result['0']['flag'])
        self.assertTrue(result['0']['running'])
        self.assertTrue(result['0']['healthy'])

    def test_forbidden_without_admin(self):
        self.panel['_check_admin'] = Mock(return_value=False)
        resp = self.run_flags()
        self.assertIsInstance(resp, JSONResponse)
        self.assertEqual(resp.status_code, 403)


if __name__ == '__main__':
    unittest.main()


class ClearEndpointTests(unittest.TestCase):
    def setUp(self):
        self.panel = isolated_panel()
        self.request = SimpleNamespace(session={'user_id': 'admin'}, headers={})
        self.ran = []
        ssh = SimpleNamespace(
            connect=lambda: None,
            disconnect=lambda: None,
            run_sudo_script=lambda cmd, timeout=60: self.ran.append(cmd) or ('', '', 0))
        self.panel['get_ssh'] = Mock(return_value=ssh)
        self.panel['load_data'] = Mock(return_value={
            'servers': [{'name': 'A', 'uid': 'node-a', 'protocols': {}}], 'users': [], 'user_connections': []})
        self.panel['RKN_FLAG_CACHE'][0] = {'ts': 1, 'data': {'events24': 5}}
        self.panel['asyncio'] = __import__('asyncio')

    def call(self):
        return self.panel['asyncio'].run(
            self.panel['api_rkn_scans_clear'](self.request, 0))

    def test_clear_truncates_remote_log_and_evicts_cache(self):
        result = self.call()
        self.assertEqual(result, {'status': 'cleared'})
        self.assertEqual(len(self.ran), 1)
        self.assertIn('"$rkn_cmd" clearscans;', self.ran[0])
        self.assertNotIn('curl', self.ran[0])
        self.assertNotIn(0, self.panel['RKN_FLAG_CACHE'])

    def test_clear_forbidden_without_admin(self):
        self.panel['_check_admin'] = Mock(return_value=False)
        resp = self.call()
        self.assertIsInstance(resp, JSONResponse)
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(self.ran, [])

    def test_clear_unknown_server(self):
        result = self.panel['asyncio'].run(
            self.panel['api_rkn_scans_clear'](self.request, 99))
        self.assertIsInstance(result, JSONResponse)
        self.assertEqual(result.status_code, 404)
