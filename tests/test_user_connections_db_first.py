"""DB-first user key list: live=0 answers from data.json without SSH."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from starlette.testclient import TestClient

import app


def seed(path):
    data = {
        'servers': [{
            'uid': 'srv-1', 'name': 'srv', 'host': '198.51.100.10',
            'protocols': {'awg': {'installed': True}},
        }],
        'users': [{
            'id': 'u1', 'username': 'u1',
            'password_hash': app.hash_password('pw'),
            'role': 'user', 'enabled': True,
        }],
        'user_connections': [{
            'id': 'c1', 'user_id': 'u1', 'server_id': 0,
            'protocol': 'awg', 'client_id': 'peer1',
            'name': 'key one', 'created_at': '2026-01-01T00:00:00',
        }],
    }
    Path(path).write_text(json.dumps(data), encoding='utf-8')


class FakeSSH:
    def connect(self):
        pass

    def disconnect(self):
        pass


class FakeAWG:
    def prefetch_awg_state(self, protocol_types):
        pass

    def prefetch_awg_usage(self, protocol_types):
        return {'usage': {p: {'out': '', 'rc': 0} for p in protocol_types}}

    def get_clients_basic(self, protocol):
        return [{
            'clientId': 'peer1', 'name': 'key one',
            'userData': {
                'clientName': 'key one', 'enabled': True,
                'allowedIps': '10.8.0.2/32', 'maxSpeed': 0,
            },
        }]

    def usage_for(self, protocol, cache):
        return {}, ((cache or {}).get('usage', {}).get(protocol) or {}).get('rc')


class DBFirstConnectionsTests(unittest.TestCase):
    def _seeded(self, tmp):
        seed(Path(tmp) / 'data.json')

    def test_live_zero_uses_the_database_only(self):
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(app, 'DATA_FILE', str(Path(tmp) / 'data.json')), \
                patch.object(app, 'get_ssh',
                             side_effect=AssertionError('SSH must not run for live=0')):
            self._seeded(tmp)
            with TestClient(app.app) as client:
                login = client.post('/api/auth/login',
                                    json={'username': 'u1', 'password': 'pw', 'captcha': None})
                self.assertEqual(login.status_code, 200, login.text)
                resp = client.get('/api/users/u1/connections?live=0')
                self.assertEqual(resp.status_code, 200, resp.text)
                body = resp.json()
                self.assertTrue(body['live_pending'])
                row = body['connections'][0]
                self.assertEqual(row['name'], 'key one')
                self.assertEqual(row['server_name'], 'srv')
                self.assertNotIn('data_sent', row)
                self.assertNotIn('allowed_ips', row)
                invalid = client.get('/api/users/u1/connections?live=2')
                self.assertEqual(invalid.status_code, 400)

    def test_live_one_merges_the_light_projection(self):
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(app, 'DATA_FILE', str(Path(tmp) / 'data.json')), \
                patch.object(app, 'get_ssh', return_value=FakeSSH()), \
                patch.object(app, 'get_protocol_manager',
                             side_effect=lambda ssh, proto: FakeAWG()):
            self._seeded(tmp)
            with TestClient(app.app) as client:
                login = client.post('/api/auth/login',
                                    json={'username': 'u1', 'password': 'pw', 'captcha': None})
                self.assertEqual(login.status_code, 200, login.text)
                resp = client.get('/api/users/u1/connections?live=1')
                self.assertEqual(resp.status_code, 200, resp.text)
                body = resp.json()
                self.assertTrue(body['live_complete'])
                row = body['connections'][0]
                self.assertTrue(row['enabled'])
                self.assertEqual(row['allowed_ips'], '10.8.0.2/32')
                self.assertEqual(row['peer_name'], 'key one')


if __name__ == '__main__':
    unittest.main()


class SecretAWG(FakeAWG):
    def get_clients_basic(self, protocol):
        return [{
            'clientId': 'peer1', 'name': 'key one',
            'userData': {
                'clientName': 'key one', 'enabled': True,
                'allowedIps': '10.8.0.2/32', 'maxSpeed': 0,
                'clientPrivateKey': 'SECRET-PRIV',
                'presharedKey': 'SECRET-PSK',
                'customConfig': 'SECRET-CONFIG',
            },
        }]


class SecurityAndDegradationTests(unittest.TestCase):
    def _login(self, client):
        resp = client.post('/api/auth/login',
                           json={'username': 'u1', 'password': 'pw', 'captcha': None})
        self.assertEqual(resp.status_code, 200, resp.text)

    def test_live_one_degrades_when_ssh_fails(self):
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(app, 'DATA_FILE', str(Path(tmp) / 'data.json')), \
                patch.object(app, 'get_ssh', side_effect=RuntimeError('host down')):
            seed(Path(tmp) / 'data.json')
            with TestClient(app.app) as client:
                self._login(client)
                resp = client.get('/api/users/u1/connections?live=1')
                self.assertEqual(resp.status_code, 200, resp.text)
                body = resp.json()
                self.assertFalse(body['live_complete'])
                self.assertEqual(body['connections'][0]['name'], 'key one')

    def test_private_keys_never_reach_the_client(self):
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(app, 'DATA_FILE', str(Path(tmp) / 'data.json')), \
                patch.object(app, 'get_ssh', return_value=FakeSSH()), \
                patch.object(app, 'get_protocol_manager',
                             side_effect=lambda ssh, proto: SecretAWG()):
            seed(Path(tmp) / 'data.json')
            with TestClient(app.app) as client:
                self._login(client)
                for query in ('live=0', 'live=1'):
                    resp = client.get(f'/api/users/u1/connections?{query}')
                    self.assertEqual(resp.status_code, 200, resp.text)
                    self.assertNotIn('SECRET', resp.text)
                    self.assertNotIn('clientPrivateKey', resp.text)

    def test_missing_peer_gets_empty_usage_fields(self):
        class EmptyAWG(FakeAWG):
            def get_clients_basic(self, protocol):
                return []

            def get_clients(self, protocol):
                return []

        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(app, 'DATA_FILE', str(Path(tmp) / 'data.json')), \
                patch.object(app, 'get_ssh', return_value=FakeSSH()), \
                patch.object(app, 'get_protocol_manager',
                             side_effect=lambda ssh, proto: EmptyAWG()):
            seed(Path(tmp) / 'data.json')
            with TestClient(app.app) as client:
                self._login(client)
                resp = client.get('/api/users/u1/connections?live=1')
                self.assertEqual(resp.status_code, 200, resp.text)
                row = resp.json()['connections'][0]
                self.assertEqual(row['data_sent'], '')
                self.assertEqual(row['latest_handshake'], '')

    def test_get_clients_basic_fills_an_ipv6_only_address(self):
        from managers.awg_manager import AWGManager
        fake = type('Fake', (), {
            '_get_clients_table': lambda self, protocol: [{
                'clientId': 'peer1',
                'userData': {'clientIpv6': 'fd00::2'},
            }],
        })()
        rows = AWGManager.get_clients_basic(fake, 'awg')
        self.assertEqual(rows[0]['userData']['allowedIps'], 'fd00::2/128')
