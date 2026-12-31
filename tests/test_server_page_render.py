import json
import os
import re
import shutil
import tempfile
import unittest

from fastapi.testclient import TestClient

import app as panel


def seed_servers():
    return [
        {'name': 'Paris', 'host': '198.51.100.1', 'ssh_port': 22, 'username': 'root', 'password': 'x',
         'private_key': '', 'server_info': {}, 'uid': 'entry-uid',
         'protocols': {'awg2': {'installed': True, 'port': '55424', 'awg_params': {}, 'base_protocol': 'awg2',
                                'instance': 1, 'display_name': 'AmneziaWG 2.0', 'container_name': 'amnezia-awg2',
                                'exit_link': {'exit_uid': 'exit-uid', 'exit_name': 'Berlin-1', 'transit_ip': '10.9.0.7',
                                              'exit_public_key': 'k', 'endpoint_host': '203.0.113.5',
                                              'endpoint_port': '55520', 'obfuscation': False, 'dns_via_exit': False,
                                              'linked_at': 't', 'stale': None}}}},
        {'name': 'Berlin-1', 'host': '203.0.113.5', 'ssh_port': 22, 'username': 'root', 'password': 'x',
         'private_key': '', 'server_info': {}, 'uid': 'exit-uid',
         'protocols': {'exit': {'installed': True, 'port': '55520', 'awg_params': {}, 'subnet': '10.9.0.0/24',
                                'public_key': 'EXITPUB', 'obfuscation': False, 'base_protocol': 'exit',
                                'instance': 1, 'display_name': 'Exit Node', 'container_name': 'amnezia-exit'}}},
    ]


class ServerPageRenderTests(unittest.TestCase):
    """Render the real server page through the app (a synthetic admin is seeded
    explicitly, the session comes from a real login) and make sure the
    exit-node markup, scripts and translations come out of Jinja intact."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self._data_file = panel.DATA_FILE
        panel.DATA_FILE = os.path.join(self.tmp, 'data.json')
        with open(panel.DATA_FILE, 'w', encoding='utf-8') as f:
            json.dump({'servers': seed_servers(), 'users': [{'id': 'admin-id', 'username': 'admin', 'password_hash': panel.hash_password('admin'), 'role': 'admin', 'enabled': True}], 'user_connections': []}, f)
        # keep the background SSH monitor out of the test
        self._monitor_flag = panel._conn_monitor_started
        panel._conn_monitor_started = True

    def tearDown(self):
        panel.DATA_FILE = self._data_file
        panel._conn_monitor_started = self._monitor_flag
        shutil.rmtree(self.tmp, ignore_errors=True)

    def render(self, client, path, lang='en'):
        client.cookies.set('lang', lang)
        response = client.get(path)
        self.assertEqual(response.status_code, 200, path)
        return response.text

    def test_servers_page_supplies_the_awg2_protocol_badge(self):
        with TestClient(panel.app) as client:
            login = client.post('/api/auth/login', json={'username': 'admin', 'password': 'admin'})
            self.assertEqual(login.status_code, 200, login.text)
            page = self.render(client, '/servers')
        self.assertIn('data-server-load-inline="0"', page)
        self.assertIn('/static/js/server-load.js', page)
        payload = page.split('window.SERVER_LOAD_SERVERS = ', 1)[1].split(';', 1)[0]
        server = json.loads(payload)[0]
        self.assertEqual(server['uid'], 'entry-uid')
        self.assertEqual([item['name'] for item in server['protocols']], ['AWG2'])

    def test_server_pages_render_with_exit_node_ui(self):
        with TestClient(panel.app) as client:
            login = client.post('/api/auth/login', json={'username': 'admin', 'password': 'admin'})
            self.assertEqual(login.status_code, 200, login.text)

            for sid in (0, 1):
                page = self.render(client, f'/server/{sid}')
                for marker in ('id="proto-exit"', 'id="exitLinkModal"', 'id="exitPeersModal"', 'id="exitOptions"',
                               "proto: 'exit'", 'function openExitLinkModal', 'function showExitPeers'):
                    self.assertTrue(marker in page, f'/server/{sid} lacks {marker}')
                # a missing translation renders as the raw key
                self.assertEqual(re.findall(r'>\s*exit_[a-z0-9_]+\s*<', page), [], f'/server/{sid} leaks raw keys')
                self.assertTrue('Exit node: a transit endpoint' in page, f'/server/{sid} lacks the English description')

            page = self.render(client, '/server/0', lang='ru')
            self.assertTrue('Выходная нода' in page, 'ru page lacks the Russian card text')
            i18n = json.loads(re.search(r'window\.I18N = (\{.*?\});', page).group(1))
            self.assertEqual(i18n['exit_link_saved'], 'Выходная нода привязана')
            self.assertTrue('dataset.serverUid = "entry-uid"' in page, 'own server uid not stamped on the page')

            exits = client.get('/api/exit-nodes').json()
            self.assertEqual([n['uid'] for n in exits['exit_nodes']], ['exit-uid'])

    def test_legacy_page_persists_uid_before_rendering_and_keeps_accounting(self):
        with TestClient(panel.app) as client:
            self.assertEqual(client.post('/api/auth/login', json={'username': 'admin', 'password': 'admin'}).status_code, 200)
            data = panel.load_data()
            data['servers'][0].pop('uid')  # Legacy state introduced after startup migration.
            data['servers'][0]['rknblock'] = {'installed': True, 'enabled': True}
            data['users'][0].update(traffic_used=450, traffic_total=700)
            data['user_connections'] = [{'id': 'fixture', 'user_id': data['users'][0]['id'],
                'server_id': 0, 'protocol': 'awg2', 'client_id': 'synthetic', 'last_bytes': 60}]
            panel.save_data(data)
            page = self.render(client, '/server/0')
            migrated = panel.load_data()
            uid = migrated['servers'][0]['uid']
            self.assertTrue(uid)
            self.assertIn('dataset.serverUid = ' + json.dumps(uid), page)
            self.assertIn('"installed": true', page)
            data['servers'][0]['uid'] = uid
            self.assertEqual(migrated, data)
            self.assertIn('dataset.serverUid = ' + json.dumps(uid), self.render(client, '/server/0'))
            self.assertEqual(panel.load_data(), migrated)

    def test_failed_smartroute_probe_does_not_leave_a_permanent_skeleton(self):
        """Ошибка пробы Smart Route снимает скелетон: иначе карточка «грузится»
        навсегда, а в консоли остаётся только предупреждение очереди."""
        with TestClient(panel.app) as client:
            self.assertEqual(client.post('/api/auth/login', json={'username': 'admin', 'password': 'admin'}).status_code, 200)
            page = self.render(client, '/server/0')
        self.assertIn('let probeFailed = false;', page)
        # Присваивание pending в finally учитывает ошибку пробы.
        pending_line = re.search(
            r'smartRoutePending = smartRouteStatus === null[^;]*;', page)
        self.assertIsNotNone(pending_line, 'pending is not recomputed in finally')
        self.assertIn('!probeFailed', pending_line.group(0))

    def test_page_is_rendered_with_whether_data_json_records_smart_route(self):
        """The skeleton of the Smart Route card is for a server data.json
        records as having it. The page is told so as it is rendered, and the
        flag alone decides: a record with no flag in it is no record."""
        marker = 'const SMARTROUTE_RECORDED = '
        with TestClient(panel.app) as client:
            self.assertEqual(client.post('/api/auth/login', json={'username': 'admin', 'password': 'admin'}).status_code, 200)
            self.assertIn(marker + 'false;', self.render(client, '/server/0'))
            for record, expected in (({'installed': True, 'enabled': True}, 'true'),
                                     ({'installed': False}, 'false'),
                                     ({'enabled': True}, 'false')):
                with self.subTest(record=record):
                    data = panel.load_data()
                    data['servers'][0]['smartroute'] = dict(record)
                    panel.save_data(data)
                    self.assertIn(marker + expected + ';', self.render(client, '/server/0'))

    def test_a_record_that_is_not_a_dict_is_no_record_and_no_error(self):
        """data.json is a file people edit by hand. A Smart Route or WARP
        record which is not a dict -- a bare true, a string, a list -- took
        the whole page down with a 500. It is no record."""
        with TestClient(panel.app) as client:
            self.assertEqual(client.post('/api/auth/login', json={'username': 'admin', 'password': 'admin'}).status_code, 200)
            for key in ('smartroute', 'warp'):
                for damaged in (True, 'yes', [1]):
                    with self.subTest(key=key, damaged=damaged):
                        data = panel.load_data()
                        data['servers'][0][key] = damaged
                        panel.save_data(data)
                        page = self.render(client, '/server/0')
                        self.assertIn('const SMARTROUTE_RECORDED = false;', page)
                        self.assertIn('let warpStatus = {installed: false};', page)


if __name__ == '__main__':
    unittest.main()
