"""S7: backups carry only envelopes and restore validates data + key pair."""
import copy
import hashlib
import json
from pathlib import Path
from unittest import mock
import unittest
import zipfile

import app as panel
import panel_backup as backup
from credential_store import CredentialStore, default_key_path
from tests.test_panel_backup import StateFixture
from warp_service import WarpStateStore

SETTINGS_CONTEXT = 'settings.secrets.v1'
WARP_CONTEXT = 'srv_warp_state.v1'
ENVELOPE_FORMAT = 'amnezia-encrypted-state-v1'
TG_CANARY = 'BACKUP-TG-CANARY-3d4e5f6a'
MAIL_CANARY = 'BACKUP-MAIL-CANARY-7b8c9d0e'
WARP_CANARY = 'BACKUP-WARP-CANARY-f1e2d3c4'


def canary_settings():
    return {
        'appearance': {'title': 'Restored panel'},
        'telegram': {'token': TG_CANARY, 'enabled': True},
        'mail': {'password': MAIL_CANARY, 'enabled': True,
                 'host': 'smtp.example.test'},
    }


def build_archive(root, files, manifest_extra=None):
    records = []
    files = dict(files)
    if 'state/data.json' in files:
        raw = files['state/data.json']
        json.loads(raw.decode('utf-8'))
    for name, raw in sorted(files.items()):
        records.append({'path': name, 'size': len(raw),
                        'sha256': hashlib.sha256(raw).hexdigest()})
    manifest = {
        'format': backup.FORMAT, 'panel_version': 'v-test',
        'created_at': '2026-12-18T00:00:00+00:00',
        'files': records, 'absent': [],
        'source': {'data_file': '/synthetic/data.json',
                   'ssh_known_hosts_file': '/synthetic/known_hosts'},
        'counters_verified_final': False, 'remote_nodes_included': False,
        'restore': 'offline staging and independent node reconciliation only',
        'external_requirements': [],
    }
    manifest.update(manifest_extra or {})
    target = root / 'synthetic-archive.zip'
    with zipfile.ZipFile(target, 'w', zipfile.ZIP_DEFLATED) as archive:
        for name, raw in files.items():
            archive.writestr(name, raw)
        archive.writestr('manifest.json', json.dumps(manifest).encode('utf-8'))
    return target


class SecretsBackupFixture(StateFixture):
    def setUp(self):
        super().setUp()
        self.patch_data = mock.patch.object(panel, 'DATA_FILE', str(self.data))
        self.patch_data.start()
        self.addCleanup(self.patch_data.stop)
        self.warp_path = Path(str(self.data) + '.srv_warp_state.json')
        self.old_warp_store = panel.warp_state_store
        panel.warp_state_store = WarpStateStore(str(self.warp_path))
        self.addCleanup(setattr, panel, 'warp_state_store', self.old_warp_store)

    def migrate_live(self):
        data = json.loads(self.data.read_text(encoding='utf-8'))
        data['settings'] = canary_settings()
        panel.save_data(data)
        store = WarpStateStore(str(self.warp_path))

        def seed(state):
            server = state.setdefault('servers', {}).setdefault('srv-a', {})
            server['future_field'] = {'keep': WARP_CANARY}

        store.mutate(seed)
        return store


class SecretsBackupTests(SecretsBackupFixture, unittest.TestCase):
    def test_new_archive_has_only_envelopes_and_restores_with_its_key(self):
        self.migrate_live()
        archive = self.archive()
        manifest, files, _ = backup.read_archive(archive)
        raw_data = files['state/data.json']
        raw_warp = files['state/data.json.srv_warp_state.json']
        self.assertNotIn(TG_CANARY.encode(), raw_data)
        self.assertNotIn(MAIL_CANARY.encode(), raw_data)
        self.assertNotIn(WARP_CANARY.encode(), raw_warp)
        stored = json.loads(raw_data.decode('utf-8'))
        self.assertEqual(stored['settings']['secrets']['format'], ENVELOPE_FORMAT)
        self.assertNotIn('token', stored['settings']['telegram'])
        warp_stored = json.loads(raw_warp.decode('utf-8'))
        self.assertEqual(warp_stored['format'], ENVELOPE_FORMAT)
        self.assertIn('state/data.json.credential.key', files)
        for name, raw in files.items():
            self.assertNotIn(TG_CANARY.encode(), raw, name)
            self.assertNotIn(MAIL_CANARY.encode(), raw, name)
            self.assertNotIn(WARP_CANARY.encode(), raw, name)

        target = self.root / 'restored'
        result = backup.stage_restore(archive, target, backup.STAGE_CONFIRM)
        self.assertEqual(result['status'], 'staged')
        staged_data = json.loads((target / 'state/data.json').read_text())
        store = CredentialStore(default_key_path(target / 'state/data.json'))
        opened = json.loads(store.open_bytes(
            staged_data['settings']['secrets'], SETTINGS_CONTEXT).decode('utf-8'))
        self.assertEqual(opened['values']['telegram.token'], TG_CANARY)
        self.assertEqual(opened['values']['mail.password'], MAIL_CANARY)
        staged_warp = json.loads(
            (target / 'state/data.json.srv_warp_state.json').read_text())
        warp_plain = store.open_bytes(staged_warp, WARP_CONTEXT).decode('utf-8')
        self.assertIn(WARP_CANARY, warp_plain)

    def test_wrong_key_archive_rejected_before_publication(self):
        self.migrate_live()
        archive = self.archive()
        _, files, _ = backup.read_archive(archive)
        files = dict(files)
        files['state/data.json.credential.key'] = bytes(range(32))
        bad = build_archive(self.root, files)
        target = self.root / 'restored'
        before = self.data.read_bytes()
        with self.assertRaises(backup.BackupError):
            backup.stage_restore(bad, target, backup.STAGE_CONFIRM)
        self.assertFalse(target.exists())
        self.assertEqual(self.data.read_bytes(), before)
        self.assertEqual(list(self.root.glob('.panel-restore-*')), [])
        self.assertEqual(list(self.root.glob('*.restore-claim')), [])

    def test_missing_key_rejected_when_envelopes_exist(self):
        self.migrate_live()
        archive = self.archive()
        _, files, _ = backup.read_archive(archive)
        files = dict(files)
        files.pop('state/data.json.credential.key')
        bad = build_archive(self.root, files)
        target = self.root / 'restored'
        before = self.data.read_bytes()
        with self.assertRaises(backup.BackupError):
            backup.stage_restore(bad, target, backup.STAGE_CONFIRM)
        self.assertFalse(target.exists())
        self.assertEqual(self.data.read_bytes(), before)

    def test_plaintext_settings_secrets_are_refused_at_backup_creation(self):
        archive = self.archive()
        manifest, files, _ = backup.read_archive(archive)
        data = json.loads(files['state/data.json'])
        data['settings']['telegram'] = {'token': TG_CANARY}
        self.data.write_text(json.dumps(data), encoding='utf-8')
        with self.assertRaises(backup.BackupError):
            self.archive()

    def test_old_plaintext_archive_is_supported_and_migrates_after_restore(self):
        legacy = {
            'servers': [], 'users': [{'id': 'admin', 'role': 'admin',
                                      'enabled': True}],
            'user_connections': [], 'settings': canary_settings(),
        }
        raw = json.dumps(legacy).encode('utf-8')
        archive = build_archive(self.root, {'state/data.json': raw})
        target = self.root / 'legacy-restored'
        result = backup.stage_restore(archive, target, backup.STAGE_CONFIRM)
        self.assertEqual(result['status'], 'staged')

        staged_path = target / 'state/data.json'
        with mock.patch.object(panel, 'DATA_FILE', str(staged_path)):
            data = panel.load_data()
        self.assertEqual(data['settings']['telegram']['token'], TG_CANARY)
        self.assertEqual(data['settings']['mail']['password'], MAIL_CANARY)
        migrated = staged_path.read_text(encoding='utf-8')
        self.assertNotIn(TG_CANARY, migrated)
        self.assertNotIn(MAIL_CANARY, migrated)
        stored = json.loads(migrated)
        self.assertEqual(stored['settings']['secrets']['format'], ENVELOPE_FORMAT)
