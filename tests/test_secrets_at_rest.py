"""S7: settings secrets are sealed as one envelope and never leak on disk."""
import asyncio
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest import mock

from fastapi.testclient import TestClient

import app as panel
import mail_service
import panel_front
from credential_store import CredentialError, CredentialStore, default_key_path

SETTINGS_CONTEXT = 'settings.secrets.v1'
ENVELOPE_FORMAT = 'amnezia-encrypted-state-v1'

SECRETS = {
    ('telegram', 'token'): 'TG-CANARY-6f1d2a9b4c7e',
    ('mail', 'password'): 'MAIL-CANARY-1a2b3c4d5e6f',
    ('duckdns', 'token'): 'DUCK-CANARY-9c8b7a6f5e4d',
    ('sync', 'remnawave_api_key'): 'RW-CANARY-0f1e2d3c4b5a',
    ('cheburcheck', 'api_token'): 'CB-CANARY-a1b2c3d4e5f6',
    ('ssl', 'key_text'): 'TLS-KEY-CANARY-778899aabbcc',
}


def dotted_values():
    return {section + '.' + key: value for (section, key), value in SECRETS.items()}


def payload_bytes(values=None, version=1):
    return json.dumps({'version': version,
                       'values': values or dotted_values()},
                      sort_keys=True, separators=(',', ':')).encode('utf-8')


class SettingsFixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='secrets-at-rest-')
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.path = Path(self.tmp) / 'data.json'
        self.key = Path(str(self.path) + '.credential.key')
        self.old_data_file = panel.DATA_FILE
        self.old_data_lock = panel.DATA_LOCK
        panel.DATA_FILE = str(self.path)
        panel.DATA_LOCK = asyncio.Lock()
        self.addCleanup(setattr, panel, 'DATA_FILE', self.old_data_file)
        self.addCleanup(setattr, panel, 'DATA_LOCK', self.old_data_lock)
        self.addCleanup(panel.peer_lifecycle_lock.configure, self.old_data_file)
        panel.peer_lifecycle_lock.configure(panel.DATA_FILE)

    def document(self):
        return {
            'servers': [{'uid': 'node-a', 'name': 'Node', 'host': '192.0.2.10',
                         'ssh_port': 2222, 'username': 'root',
                         'protocols': {}}],
            'users': [
                {'id': 'admin-id', 'username': 'admin', 'role': 'admin',
                 'enabled': True, 'password_hash': panel.hash_password('admin-pass')},
                {'id': 'support-id', 'username': 'support', 'role': 'support',
                 'enabled': True, 'password_hash': panel.hash_password('support-pass')},
            ],
            'user_connections': [],
            'settings': {
                'appearance': {'title': 'Panel', 'logo': 'P', 'subtitle': 'Sub'},
                'panel_access': {'ip_allowlist_enabled': True,
                                 'ip_allowlist': ['198.51.100.0/24'],
                                 'domain_only': False, 'allowed_domain': ''},
                'ssl': {'enabled': True, 'domain': 'panel.example.test',
                        'cert_path': '/tmp/cert.pem', 'key_path': '/tmp/key.pem',
                        'cert_text': 'CERT-TEXT', 'key_text': SECRETS[('ssl', 'key_text')]},
                'telegram': {'token': SECRETS[('telegram', 'token')], 'enabled': True,
                             'webapp_initdata_auth': False},
                'mail': {'enabled': True, 'host': 'smtp.example.test', 'port': 587,
                         'security': 'starttls', 'username': 'mailer',
                         'password': SECRETS[('mail', 'password')],
                         'from_email': 'panel@example.test'},
                'duckdns': {'enabled': True, 'domain': 'example.duckdns.org',
                            'token': SECRETS[('duckdns', 'token')]},
                'sync': {'remnawave_url': 'https://rw.example.test',
                         'remnawave_api_key': SECRETS[('sync', 'remnawave_api_key')],
                         'remnawave_sync': True},
                'cheburcheck': {'enabled': True,
                                'api_token': SECRETS[('cheburcheck', 'api_token')]},
            },
        }

    def write_raw(self, data):
        self.path.write_text(json.dumps(data, indent=2, ensure_ascii=False),
                             encoding='utf-8')

    def raw_json(self):
        return json.loads(self.path.read_text(encoding='utf-8'))

    def raw_bytes(self):
        return self.path.read_bytes()

    def envelope(self, values=None, version=1, context=SETTINGS_CONTEXT):
        store = CredentialStore(str(self.key))
        return store.seal_bytes(payload_bytes(values, version), context)


class SettingsMigrationTests(SettingsFixture):
    def test_settings_canary_is_sealed_on_load_and_view_is_unchanged(self):
        self.write_raw(self.document())
        data = panel.load_data()

        raw = self.raw_bytes()
        text = raw.decode('utf-8')
        for secret in SECRETS.values():
            self.assertNotIn(secret, text)
        stored = json.loads(text)
        envelope = stored['settings']['secrets']
        self.assertEqual(envelope['format'], ENVELOPE_FORMAT)
        for section, key in SECRETS:
            self.assertNotIn(key, stored['settings'].get(section, {}))

        self.assertNotIn('secrets', data['settings'])
        for (section, key), secret in SECRETS.items():
            self.assertEqual(data['settings'][section][key], secret)
        self.assertEqual(data['settings']['ssl']['enabled'], True)
        self.assertEqual(data['settings']['appearance']['title'], 'Panel')

    def test_save_data_writes_only_envelopes_and_keeps_caller_snapshot(self):
        data = self.document()
        original = copy.deepcopy(data)
        panel.save_data(data)

        text = self.raw_bytes().decode('utf-8')
        for secret in SECRETS.values():
            self.assertNotIn(secret, text)
        stored = json.loads(text)
        envelope = stored['settings']['secrets']
        self.assertEqual(envelope['format'], ENVELOPE_FORMAT)
        store = CredentialStore(str(self.key))
        opened = json.loads(store.open_bytes(envelope, SETTINGS_CONTEXT).decode())
        self.assertEqual(opened['values'], dotted_values())

        # Caller-owned snapshot keeps the plaintext application view for bots,
        # mail, DuckDNS and TLS.
        self.assertEqual(data, original)
        self.assertNotIn('secrets', data['settings'])
        for (section, key), secret in SECRETS.items():
            self.assertEqual(data['settings'][section][key], secret)

        data['settings']['telegram']['token'] = 'TG-UPDATED-CANARY'
        panel.save_data(data)
        second = self.raw_json()['settings']['secrets']
        self.assertNotEqual(second['nonce'], envelope['nonce'])
        self.assertNotIn('TG-UPDATED-CANARY', self.raw_bytes().decode('utf-8'))

    def test_save_data_accepts_raw_envelope_document_and_reencrypts(self):
        envelope = self.envelope()
        raw_doc = {
            'servers': [],
            'users': [],
            'user_connections': [],
            'settings': {
                'appearance': {'title': 'Restored'},
                'secrets': envelope,
            },
        }
        panel.save_data(raw_doc)
        stored = self.raw_json()
        self.assertEqual(stored['settings']['appearance']['title'], 'Restored')
        written = stored['settings']['secrets']
        self.assertEqual(written['format'], ENVELOPE_FORMAT)
        self.assertNotEqual(written['nonce'], envelope['nonce'])
        self.assertEqual(raw_doc['settings']['secrets'], envelope)
        for secret in SECRETS.values():
            self.assertNotIn(secret, json.dumps(stored))

        loaded = panel.load_data()
        self.assertNotIn('secrets', loaded['settings'])
        for (section, key), secret in SECRETS.items():
            self.assertEqual(loaded['settings'][section][key], secret)

    def test_mixed_envelope_and_legacy_value_fails_closed(self):
        for (section, key) in SECRETS:
            with self.subTest(section=section):
                doc = self.document()
                for other in SECRETS:
                    doc['settings'].get(other[0], {}).pop(other[1], None)
                doc['settings']['secrets'] = self.envelope()
                doc['settings'].setdefault(section, {})[key] = 'LEGACY-CONFLICT'
                self.write_raw(doc)
                before = self.raw_bytes()
                with self.assertRaises(CredentialError):
                    panel.load_data()
                self.assertEqual(self.raw_bytes(), before)

                save_doc = copy.deepcopy(doc)
                with self.assertRaises(CredentialError):
                    panel.save_data(save_doc)
                self.assertEqual(self.raw_bytes(), before)

    def test_empty_legacy_compatibility_fields_are_removed(self):
        doc = self.document()
        doc['settings']['secrets'] = self.envelope()
        for section, key in SECRETS:
            doc['settings'].setdefault(section, {})[key] = ''
        self.write_raw(doc)
        loaded = panel.load_data()
        self.assertNotIn('secrets', loaded['settings'])
        for (section, key), secret in SECRETS.items():
            self.assertEqual(loaded['settings'][section][key], secret)
        panel.save_data(loaded)
        stored = self.raw_json()
        self.assertIn('secrets', stored['settings'])
        for section, key in SECRETS:
            self.assertNotIn(key, stored['settings'].get(section, {}))


class NullSectionTests(SettingsFixture):
    def test_null_sections_with_envelope_load_and_save(self):
        doc = self.document()
        doc['settings']['secrets'] = self.envelope()
        for section, _key in SECRETS:
            doc['settings'][section] = None
        self.write_raw(doc)
        before = self.raw_bytes()
        loaded = panel.load_data()
        self.assertEqual(self.raw_bytes(), before)
        self.assertNotIn('secrets', loaded['settings'])
        for (section, key), secret in SECRETS.items():
            self.assertEqual(loaded['settings'][section][key], secret)

        raw_doc = copy.deepcopy(doc)
        panel.save_data(raw_doc)
        stored = self.raw_json()
        self.assertEqual(stored['settings']['secrets']['format'], ENVELOPE_FORMAT)
        for section, _key in SECRETS:
            self.assertIsInstance(stored['settings'][section], dict)
        self.assertIsNone(raw_doc['settings']['telegram'])
        saved = panel.load_data()
        for (section, key), secret in SECRETS.items():
            self.assertEqual(saved['settings'][section][key], secret)
        text = self.raw_bytes().decode('utf-8')
        for secret in SECRETS.values():
            self.assertNotIn(secret, text)

    def test_seal_does_not_write_unloadable_null_sections(self):
        doc = self.document()
        doc['settings'] = {
            'appearance': {'title': 'Panel', 'logo': 'P', 'subtitle': 'Sub'},
            'telegram': None,
            'mail': {'enabled': True, 'host': 'smtp.example.test',
                     'password': SECRETS[('mail', 'password')]},
            'duckdns': None,
            'sync': None,
            'cheburcheck': None,
            'ssl': None,
        }
        panel.save_data(doc)
        stored = self.raw_json()
        self.assertEqual(stored['settings']['secrets']['format'], ENVELOPE_FORMAT)
        for section in ('telegram', 'mail', 'duckdns', 'sync', 'cheburcheck', 'ssl'):
            self.assertIsInstance(stored['settings'][section], dict)
        self.assertNotIn(SECRETS[('mail', 'password')],
                         self.raw_bytes().decode('utf-8'))
        loaded = panel.load_data()
        self.assertEqual(loaded['settings']['telegram']['token'], '')
        self.assertEqual(loaded['settings']['mail']['password'],
                         SECRETS[('mail', 'password')])

    def test_non_dict_target_section_with_envelope_fails_closed(self):
        doc = self.document()
        doc['settings']['secrets'] = self.envelope()
        doc['settings']['telegram'] = ['not', 'a', 'mapping']
        self.write_raw(doc)
        before = self.raw_bytes()
        with self.assertRaises(CredentialError):
            panel.load_data()
        self.assertEqual(self.raw_bytes(), before)
        with self.assertRaises(CredentialError):
            panel.save_data(copy.deepcopy(doc))
        self.assertEqual(self.raw_bytes(), before)


class SettingsFailClosedTests(SettingsFixture):
    def migrated_raw(self):
        self.write_raw(self.document())
        panel.load_data()
        return self.raw_bytes()

    def assert_safe_error(self, error):
        text = str(error)
        for secret in SECRETS.values():
            self.assertNotIn(secret, text)
        self.assertNotIn('credential.key', text)
        self.assertNotIn(self.tmp, text)

    def test_unreadable_envelopes_fail_closed_without_rewriting(self):
        baseline = self.migrated_raw()
        stored = json.loads(baseline.decode('utf-8'))
        valid = stored['settings']['secrets']

        variants = {}
        tampered = copy.deepcopy(valid)
        value = tampered['ciphertext']
        tampered['ciphertext'] = ('A' if value[0] != 'A' else 'B') + value[1:]
        variants['tampered'] = tampered
        variants['unknown_format'] = dict(valid, format='amnezia-encrypted-state-v2')
        truncated = copy.deepcopy(valid)
        truncated['nonce'] = truncated['nonce'][:6]
        variants['truncated_nonce'] = truncated
        bad_base64 = copy.deepcopy(valid)
        bad_base64['ciphertext'] = '***not-base64***'
        variants['bad_base64'] = bad_base64
        variants['wrong_context'] = self.envelope(context='other.context.v1')
        variants['unknown_payload_version'] = self.envelope(version=2)
        bad_payload = CredentialStore(str(self.key)).seal_bytes(
            b'{"version":1,"values":{"telegram.token":1}}', SETTINGS_CONTEXT)
        variants['wrong_payload_type'] = bad_payload

        for name, envelope in variants.items():
            with self.subTest(variant=name):
                doc = copy.deepcopy(stored)
                doc['settings']['secrets'] = envelope
                raw = json.dumps(doc, indent=2).encode('utf-8')
                self.path.write_bytes(raw)
                with self.assertRaises(CredentialError) as caught:
                    panel.load_data()
                self.assert_safe_error(caught.exception)
                self.assertEqual(self.raw_bytes(), raw)

                with self.assertRaises(CredentialError) as caught:
                    panel.save_data(copy.deepcopy(doc))
                self.assert_safe_error(caught.exception)
                self.assertEqual(self.raw_bytes(), raw)

    def test_wrong_key_fails_closed_for_load_and_save(self):
        raw = self.migrated_raw()
        self.key.write_bytes(bytes(range(32)))
        with self.assertRaises(CredentialError) as caught:
            panel.load_data()
        self.assert_safe_error(caught.exception)
        self.assertEqual(self.raw_bytes(), raw)
        stored = json.loads(raw.decode('utf-8'))
        with self.assertRaises(CredentialError) as caught:
            panel.save_data(stored)
        self.assert_safe_error(caught.exception)
        self.assertEqual(self.raw_bytes(), raw)

    def test_existing_plain_document_read_is_idempotent(self):
        self.write_raw(self.document())
        first = panel.load_data()
        raw_after_first = self.raw_bytes()
        stamp = self.path.stat().st_mtime_ns
        digest = hashlib.sha256(raw_after_first).hexdigest()
        self.assertEqual(json.loads(raw_after_first)['settings']['secrets']['format'],
                         ENVELOPE_FORMAT)
        second = panel.load_data()
        third = panel.load_data()
        self.assertEqual(self.raw_bytes(), raw_after_first)
        self.assertEqual(self.path.stat().st_mtime_ns, stamp)
        self.assertEqual(hashlib.sha256(self.raw_bytes()).hexdigest(), digest)
        for loaded in (first, second, third):
            self.assertNotIn('secrets', loaded['settings'])
            for (section, key), secret in SECRETS.items():
                self.assertEqual(loaded['settings'][section][key], secret)

    def test_fresh_install_without_secrets_does_not_create_envelope(self):
        panel.save_data({'servers': [], 'users': [], 'user_connections': [], 'settings': {}})
        stored = self.raw_json()
        self.assertNotIn('secrets', stored['settings'])
        self.assertFalse(self.key.exists())


class ExternalReaderAndConsumerTests(SettingsFixture):
    def test_panel_front_and_direct_readers_keep_non_secret_structure(self):
        self.write_raw(self.document())
        with mock.patch.dict(os.environ, {'DATA_FILE': str(self.path)}):
            panel_front._ACCESS_STAMP = None
            before = copy.deepcopy(panel_front.load_access())
            panel.load_data()
            panel_front._ACCESS_STAMP = None
            after = panel_front.load_access()
        self.assertEqual(before, after)
        self.assertTrue(after['allowlist_enabled'])
        self.assertEqual(after['allowlist'], ['198.51.100.0/24'])
        self.assertEqual(after['fleet'], ['192.0.2.10'])
        self.assertTrue(after['backend_tls'])

        direct = self.raw_json()
        self.assertEqual(direct['servers'][0]['host'], '192.0.2.10')
        self.assertEqual(direct['servers'][0]['username'], 'root')
        self.assertEqual(direct['settings']['panel_access']['ip_allowlist'],
                         ['198.51.100.0/24'])
        self.assertEqual(direct['settings']['appearance']['title'], 'Panel')
        self.assertTrue(direct['settings']['ssl']['enabled'])
        self.assertEqual(direct['settings']['ssl']['domain'], 'panel.example.test')
        text = json.dumps(direct)
        for secret in SECRETS.values():
            self.assertNotIn(secret, text)

    def test_consumers_and_api_use_application_view_without_envelope(self):
        doc = self.document()
        doc['settings']['panel_access']['ip_allowlist_enabled'] = False
        self.write_raw(doc)
        old_flags = (panel._conn_monitor_started, panel._duckdns_monitor_started)
        panel._conn_monitor_started = True
        panel._duckdns_monitor_started = True
        self.addCleanup(lambda: setattr(
            panel, '_conn_monitor_started', old_flags[0]))
        self.addCleanup(lambda: setattr(
            panel, '_duckdns_monitor_started', old_flags[1]))
        data = panel.load_data()
        self.assertEqual(data['settings']['telegram']['token'],
                         SECRETS[('telegram', 'token')])
        self.assertEqual(mail_service.mail_settings(data)['password'],
                         SECRETS[('mail', 'password')])
        self.assertEqual(data['settings']['duckdns']['token'],
                         SECRETS[('duckdns', 'token')])
        self.assertEqual(data['settings']['sync']['remnawave_api_key'],
                         SECRETS[('sync', 'remnawave_api_key')])
        self.assertEqual(data['settings']['cheburcheck']['api_token'],
                         SECRETS[('cheburcheck', 'api_token')])
        self.assertEqual(data['settings']['ssl']['key_text'],
                         SECRETS[('ssl', 'key_text')])

        panel.save_data(data)
        self.assertEqual(mail_service.mail_settings(data)['password'],
                         SECRETS[('mail', 'password')])
        self.assertEqual(data['settings']['ssl']['key_text'],
                         SECRETS[('ssl', 'key_text')])

        with TestClient(panel.app) as client:
            login = client.post('/api/auth/login', json={
                'username': 'admin', 'password': 'admin-pass'})
            self.assertEqual(login.status_code, 200, login.text)
            admin_body = client.get('/api/settings')
            self.assertEqual(admin_body.status_code, 200)
            admin = admin_body.json()
            self.assertEqual(admin['telegram']['token'],
                             SECRETS[('telegram', 'token')])
            self.assertNotIn('secrets', admin)
            self.assertNotIn('api_token', admin.get('cheburcheck') or {})
            self.assertNotIn(ENVELOPE_FORMAT, admin_body.text)
            self.assertNotIn('ciphertext', admin_body.text)

            client.cookies.clear()
            support_login = client.post('/api/auth/login', json={
                'username': 'support', 'password': 'support-pass'})
            self.assertEqual(support_login.status_code, 200, support_login.text)
            support_body = client.get('/api/settings')
            self.assertEqual(support_body.status_code, 200)
            support = support_body.json()
            self.assertNotIn('secrets', support)
            self.assertEqual(support['telegram']['token'], '')
            self.assertEqual(support['mail']['password'], '')
            self.assertEqual(support['duckdns']['token'], '')
            self.assertEqual(support['sync'].get('remnawave_api_key'), '')
            self.assertEqual(support['ssl']['key_text'], '')
            self.assertNotIn('api_token', support.get('cheburcheck') or {})
            self.assertNotIn(ENVELOPE_FORMAT, support_body.text)
            for secret in SECRETS.values():
                self.assertNotIn(secret, support_body.text)
