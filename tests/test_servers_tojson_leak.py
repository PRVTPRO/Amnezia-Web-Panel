"""Регрессии: /users и /settings не должны сериализовать SSH-секреты в HTML.

Обе страницы встраивают JSON-копию списка серверов для своего JavaScript.
Полные записи содержат legacy password/private_key и конверт ssh_credentials
(ciphertext/nonce/revision), а обе страницы доступны роли support. В браузер
разрешено передавать только результат ``app.public_servers()``.
"""
import json
import os
import re
import shutil
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

import app as panel

TEMPLATES = Path(__file__).resolve().parents[1] / 'templates'

# Отличительные значения: ни одно не должно попасть в отрендеренный HTML.
PASSWORD_SENTINEL = 'LEGACY-PASSWORD-SENTINEL-7f1c'
KEY_SENTINEL = 'LEGACY-KEY-SENTINEL-4b2d'
NONCE_SENTINEL = 'ENVELOPE-NONCE-SENTINEL-902e'
CIPHERTEXT_SENTINEL = 'ENVELOPE-CIPHERTEXT-SENTINEL-31aa'
SENTINELS = (PASSWORD_SENTINEL, KEY_SENTINEL, NONCE_SENTINEL, CIPHERTEXT_SENTINEL)
FORBIDDEN_MARKERS = ('ssh_credentials', 'ciphertext', 'nonce',
                     'has_password', 'has_private_key')


def seed_servers():
    return [
        {
            'uid': 'entry-uid', 'name': 'Entry', 'host': '198.51.100.10',
            'ssh_port': 2222, 'username': 'root',
            # Поля legacy с открытыми учётными данными
            'password': PASSWORD_SENTINEL, 'private_key': KEY_SENTINEL,
            'has_password': True, 'has_private_key': True,
            'worker': 'worker-1', 'server_info': {'os': 'linux'},
            'protocols': {
                'awg2': {'installed': True, 'header_protection': 'quic',
                         'protocol_version': '2', 'port': '55424',
                         'password': PASSWORD_SENTINEL},
                'xray': {'installed': False},
            },
        },
        {
            'uid': 'exit-uid', 'name': 'Exit', 'host': '203.0.113.20',
            'ssh_port': 22, 'username': 'root', 'password': '', 'private_key': '',
            # Современный зашифрованный конверт с учётными данными
            'ssh_credentials': {
                'format': 'amnezia-ssh-v1', 'revision': 4,
                'nonce': NONCE_SENTINEL, 'ciphertext': CIPHERTEXT_SENTINEL,
                'has_password': True, 'has_private_key': False,
            },
            'protocols': {'exit': {'installed': True, 'protocol_version': '1'}},
        },
    ]


class PublicServersProjectionTests(unittest.TestCase):
    def test_whitelist_drops_legacy_and_envelope_secrets(self):
        servers = seed_servers()
        projected = panel.public_servers(servers)
        self.assertEqual(len(projected), len(servers))
        self.assertEqual([s['uid'] for s in projected], ['entry-uid', 'exit-uid'])
        first, second = projected
        self.assertEqual(first['name'], 'Entry')
        self.assertEqual(first['host'], '198.51.100.10')
        self.assertEqual(first['ssh_port'], 2222)
        self.assertEqual(first['protocols'], {
            'awg2': {'installed': True, 'header_protection': 'quic',
                     'protocol_version': '2'},
            'xray': {'installed': False, 'header_protection': None,
                     'protocol_version': None},
        })
        self.assertEqual(second['protocols'], {
            'exit': {'installed': True, 'header_protection': None,
                     'protocol_version': '1'}})

        dumped = json.dumps(projected)
        for marker in FORBIDDEN_MARKERS + SENTINELS:
            self.assertNotIn(marker, dumped)
        for key in ('username', 'worker', 'server_info', 'port', 'revision'):
            self.assertNotIn('"%s"' % key, dumped)

    def test_order_and_length_are_preserved(self):
        servers = [{'uid': 'u%d' % i, 'name': 'n%d' % i} for i in range(5)]
        projected = panel.public_servers(servers)
        self.assertEqual([s['uid'] for s in projected], ['u0', 'u1', 'u2', 'u3', 'u4'])

    def test_malformed_entries_do_not_raise(self):
        servers = [None, 'not-a-server', 42, {'uid': 'ok', 'protocols': 'broken'},
                   {'uid': 'ok2', 'protocols': {'awg': 'not-a-record'}}]
        projected = panel.public_servers(servers)
        self.assertEqual(len(projected), 5)
        self.assertEqual(projected[0], {})
        self.assertEqual(projected[1], {})
        self.assertEqual(projected[2], {})
        self.assertEqual(projected[3]['uid'], 'ok')
        self.assertEqual(projected[3]['protocols'], {})
        self.assertEqual(projected[4]['protocols'], {'awg': {}})
        self.assertEqual(panel.public_servers(None), [])


class RenderedPagesSerializationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self._data_file = panel.DATA_FILE
        panel.DATA_FILE = os.path.join(self.tmp, 'data.json')
        users = [
            {'id': 'admin-id', 'username': 'admin', 'role': 'admin', 'enabled': True,
             'password_hash': panel.hash_password('admin')},
            {'id': 'support-id', 'username': 'support', 'role': 'support', 'enabled': True,
             'password_hash': panel.hash_password('support')},
        ]
        with open(panel.DATA_FILE, 'w', encoding='utf-8') as f:
            json.dump({'servers': seed_servers(), 'users': users,
                       'user_connections': [], 'settings': {}}, f)
        # keep the background SSH monitor out of the test
        self._monitor_flag = panel._conn_monitor_started
        panel._conn_monitor_started = True

    def tearDown(self):
        panel.DATA_FILE = self._data_file
        panel._conn_monitor_started = self._monitor_flag
        shutil.rmtree(self.tmp, ignore_errors=True)

    def load(self, client):
        login = client.post('/api/auth/login',
                            json={'username': 'admin', 'password': 'admin'})
        self.assertEqual(login.status_code, 200, login.text)

    @staticmethod
    def extract(page, name):
        match = re.search(r'const %s = (.*?);\n' % name, page, re.S)
        if not match:
            raise AssertionError('%s not found in page' % name)
        return json.loads(match.group(1))

    def assert_page_is_clean(self, page, path):
        for marker in FORBIDDEN_MARKERS + SENTINELS:
            self.assertNotIn(marker, page, '%s leaks %s' % (path, marker))
        servers = self.extract(page, 'serversData')
        self.assertEqual(len(servers), 2, path)
        self.assertEqual([s['uid'] for s in servers], ['entry-uid', 'exit-uid'], path)
        entry = servers[0]
        self.assertEqual(entry['name'], 'Entry')
        self.assertEqual(entry['host'], '198.51.100.10')
        self.assertEqual(entry['ssh_port'], 2222)
        self.assertEqual(entry['protocols']['awg2'], {
            'installed': True, 'header_protection': 'quic', 'protocol_version': '2'})
        self.assertFalse(entry['protocols']['xray']['installed'])
        self.assertTrue(servers[1]['protocols']['exit']['installed'])
        labels = self.extract(page, 'protocolLabels')
        self.assertTrue(labels, path)
        self.assertEqual(len(labels), len(servers), path)

    def test_pages_hide_secrets_for_admin_and_support(self):
        for role, password in (('admin', 'admin'), ('support', 'support')):
            for path in ('/users', '/settings'):
                with self.subTest(role=role, path=path):
                    with TestClient(panel.app) as client:
                        login = client.post('/api/auth/login',
                                            json={'username': role, 'password': password})
                        self.assertEqual(login.status_code, 200, login.text)
                        response = client.get(path)
                        self.assertEqual(response.status_code, 200, path)
                        self.assert_page_is_clean(response.text, path)

    def test_templates_no_longer_serialize_full_servers(self):
        for name in ('users.html', 'settings.html'):
            source = (TEMPLATES / name).read_text(encoding='utf-8')
            self.assertNotIn('servers | tojson', source, name)
            self.assertIn('{{ servers_public | tojson }}', source, name)

