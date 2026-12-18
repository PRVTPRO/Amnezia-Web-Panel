"""S7: WARP operational state is one fail-closed encrypted envelope."""
import copy
import hashlib
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

import warp_service as ws
from credential_store import CredentialError, CredentialStore

WARP_CONTEXT = 'srv_warp_state.v1'
ENVELOPE_FORMAT = 'amnezia-encrypted-state-v1'
CANARY_UID = 'WARP-CANARY-UID-4a5b6c7d'
CANARY_VALUE = 'WARP-CANARY-FUTURE-998877'


def legacy_state():
    return {
        'version': 1,
        'servers': {
            CANARY_UID: {
                'protocols': {'awg': {'warp': {'registered': True,
                                               'conf_hash': 'abc123'}}},
                'registers': [{'ts': 10, 'source': 'import'}],
                'future_field': {'keep': CANARY_VALUE},
            },
        },
    }


class WarpEnvelopeFixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='warp-secrets-')
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.path = os.path.join(self.tmp, 'data.json.srv_warp_state.json')
        self.key = self.path[:-len('.srv_warp_state.json')] + '.credential.key'
        self.store = ws.WarpStateStore(self.path)

    def write(self, payload):
        if isinstance(payload, bytes):
            with open(self.path, 'wb') as handle:
                handle.write(payload)
            return
        with open(self.path, 'w', encoding='utf-8') as handle:
            json.dump(payload, handle)

    def raw_bytes(self):
        with open(self.path, 'rb') as handle:
            return handle.read()

    def envelope(self, payload, context=WARP_CONTEXT):
        return CredentialStore(self.key).seal_bytes(payload, context)

    def migrated(self):
        self.write(legacy_state())
        self.store.load()
        return self.raw_bytes()


class WarpMigrationTests(WarpEnvelopeFixture):
    def test_plaintext_state_is_encrypted_atomically_on_load(self):
        self.write(legacy_state())
        state = self.store.load()
        self.assertEqual(state['version'], ws.STATE_VERSION)
        record = state['servers'][CANARY_UID]
        self.assertEqual(record['registers_ts'], [{'ts': 10, 'source': 'import'}])
        self.assertEqual(record['future_field'], {'keep': CANARY_VALUE})

        raw = self.raw_bytes()
        text = raw.decode('utf-8')
        self.assertNotIn(CANARY_UID, text)
        self.assertNotIn(CANARY_VALUE, text)
        stored = json.loads(text)
        self.assertEqual(stored['format'], ENVELOPE_FORMAT)
        self.assertNotIn('servers', stored)
        envelope = stored
        store = CredentialStore(self.key)
        decrypted = json.loads(store.open_bytes(envelope, WARP_CONTEXT).decode())
        self.assertEqual(decrypted['servers'][CANARY_UID]['future_field'],
                         {'keep': CANARY_VALUE})

    def test_encrypted_state_read_does_not_rewrite_file_or_nonce(self):
        raw = self.migrated()
        stamp = os.stat(self.path).st_mtime_ns
        digest = hashlib.sha256(raw).hexdigest()
        for _ in range(2):
            state = self.store.load()
            self.assertIn(CANARY_UID, state['servers'])
            self.assertEqual(self.raw_bytes(), raw)
            self.assertEqual(os.stat(self.path).st_mtime_ns, stamp)
            self.assertEqual(hashlib.sha256(self.raw_bytes()).hexdigest(), digest)

        first_envelope = json.loads(raw.decode('utf-8'))
        self.store.save(state)
        second_envelope = json.loads(self.raw_bytes().decode('utf-8'))
        self.assertEqual(second_envelope['format'], ENVELOPE_FORMAT)
        self.assertNotEqual(second_envelope['nonce'], first_envelope['nonce'])
        self.assertNotIn(CANARY_UID, self.raw_bytes().decode('utf-8'))

    def test_missing_file_is_empty_state_without_key_or_file(self):
        state = ws.WarpStateStore(self.path).load()
        self.assertEqual(state, {'version': 1, 'servers': {}})
        self.assertFalse(os.path.exists(self.path))
        self.assertFalse(os.path.exists(self.key))

    def test_unsupported_plaintext_version_is_read_only_and_untouched(self):
        self.write({'version': 99, 'servers': {'uid': {}}})
        before = self.raw_bytes()
        store = ws.WarpStateStore(self.path)
        state = store.load()
        self.assertEqual(state[ws.STATE_VERSION_MARKER], 99)
        with self.assertRaises(ws.WarpStateUnsupportedVersion):
            store.save(state)
        with self.assertRaises(ws.WarpStateUnsupportedVersion):
            store.mutate(lambda current: current)
        self.assertEqual(self.raw_bytes(), before)
        self.assertFalse(os.path.exists(self.key))

    def test_unsupported_encrypted_version_is_read_only_and_untouched(self):
        envelope = self.envelope(json.dumps(
            {'version': 99, 'servers': {'uid': {}}}).encode())
        raw = json.dumps(envelope).encode()
        self.write(raw)
        state = self.store.load()
        self.assertEqual(state[ws.STATE_VERSION_MARKER], 99)
        with self.assertRaises(ws.WarpStateUnsupportedVersion):
            self.store.save(state)
        self.assertEqual(self.raw_bytes(), raw)


class WarpFailClosedTests(WarpEnvelopeFixture):
    def assert_safe_error(self, error):
        text = str(error)
        self.assertNotIn(CANARY_UID, text)
        self.assertNotIn(CANARY_VALUE, text)
        self.assertNotIn('credential.key', text)
        self.assertNotIn(self.tmp, text)

    def check_rejected(self, raw):
        self.write(raw)
        before = self.raw_bytes()
        with self.assertRaises(CredentialError) as caught:
            self.store.load()
        self.assert_safe_error(caught.exception)
        self.assertEqual(self.raw_bytes(), before)
        with self.assertRaises(CredentialError) as caught:
            self.store.mutate(lambda state: ws.proto_record(state, 'uid', 'awg'))
        self.assert_safe_error(caught.exception)
        self.assertEqual(self.raw_bytes(), before)
        with self.assertRaises(CredentialError) as caught:
            self.store.save({'version': 1, 'servers': {}})
        self.assert_safe_error(caught.exception)
        self.assertEqual(self.raw_bytes(), before)
        leftovers = [name for name in os.listdir(self.tmp) if name.endswith('.tmp')]
        self.assertEqual(leftovers, [])

    def test_tampered_or_malformed_envelopes_fail_closed(self):
        baseline = self.migrated()
        valid = json.loads(baseline.decode('utf-8'))
        tampered = copy.deepcopy(valid)
        value = tampered['ciphertext']
        tampered['ciphertext'] = ('A' if value[0] != 'A' else 'B') + value[1:]
        variants = {
            'tampered': json.dumps(tampered).encode(),
            'unknown_format': json.dumps(dict(valid, format='future-state-v9')).encode(),
            'missing_ciphertext': json.dumps(
                {'format': ENVELOPE_FORMAT, 'nonce': valid['nonce']}).encode(),
            'missing_nonce': json.dumps(
                {'format': ENVELOPE_FORMAT, 'ciphertext': valid['ciphertext']}).encode(),
            'truncated_nonce': json.dumps(
                dict(valid, nonce=valid['nonce'][:4])).encode(),
            'bad_base64': json.dumps(
                dict(valid, ciphertext='***')).encode(),
            'non_dict_envelope': json.dumps(['not', 'an', 'envelope']).encode(),
        }
        for name, raw in variants.items():
            with self.subTest(variant=name):
                self.check_rejected(raw)

    def test_wrong_key_aad_and_broken_payload_fail_closed(self):
        baseline = self.migrated()
        saved_key = open(self.key, 'rb').read()
        open(self.key, 'wb').write(bytes(range(32)))
        self.store = ws.WarpStateStore(self.path)
        with self.subTest(variant='wrong_key'):
            self.check_rejected(baseline)
        open(self.key, 'wb').write(saved_key)
        self.store = ws.WarpStateStore(self.path)

        wrong_aad = self.envelope(b'{"version":1,"servers":{}}', context='other.v1')
        with self.subTest(variant='wrong_aad'):
            self.check_rejected(json.dumps(wrong_aad).encode())

        for name, payload in (
                ('broken_json', b'{not json'),
                ('json_list', b'[]'),
                ('non_utf8', b'\xff\xfe\x00'),
                ('json_string', b'"state"')):
            with self.subTest(variant=name):
                envelope = self.envelope(payload)
                self.check_rejected(json.dumps(envelope).encode())

    def test_unreadable_existing_file_never_becomes_empty_state(self):
        self.write(legacy_state())
        with mock.patch('builtins.open', side_effect=PermissionError('denied')):
            with self.assertRaises(CredentialError) as caught:
                self.store.load()
        self.assert_safe_error(caught.exception)
        self.assertTrue(os.path.exists(self.path))

    def test_corrupt_plaintext_file_fails_closed_and_is_not_overwritten(self):
        raw = b'{not json'
        self.write(raw)
        with self.assertRaises(CredentialError):
            self.store.load()
        with self.assertRaises(CredentialError):
            self.store.save({'version': 1, 'servers': {}})
        self.assertEqual(self.raw_bytes(), raw)

    def test_save_rejects_envelope_as_application_state(self):
        envelope = self.envelope(b'{"version":1,"servers":{}}')
        with self.assertRaises(CredentialError):
            self.store.save(envelope)
        self.assertFalse(os.path.exists(self.path))

    def test_skip_save_still_creates_nothing(self):
        result = self.store.mutate(lambda state: ws.SKIP_SAVE)
        self.assertIs(result, ws.SKIP_SAVE)
        self.assertFalse(os.path.exists(self.path))

    def test_mutate_saves_only_encrypted_state(self):
        self.store.mutate(lambda state: ws.proto_record(state, 'uid-1', 'awg'))
        raw = self.raw_bytes().decode('utf-8')
        self.assertIn(ENVELOPE_FORMAT, raw)
        self.assertNotIn('uid-1', raw)
        state = self.store.load()
        self.assertIn('uid-1', state['servers'])
