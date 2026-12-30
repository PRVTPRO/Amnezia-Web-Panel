import asyncio
import json
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import app as panel


ROOT = Path(__file__).resolve().parents[1]


class UsersTableTemplateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.template = (ROOT / 'templates' / 'users.html').read_text(encoding='utf-8')
        cls.ru = json.loads((ROOT / 'translations' / 'ru.json').read_text(encoding='utf-8'))

    def test_users_page_owns_table_selection_column_picker_and_bulk_drawer(self):
        self.assertIn('usersTable', self.template)
        self.assertIn('usersSelectAll', self.template)
        self.assertIn('columnPicker', self.template)
        self.assertIn('bulkActionsDrawer', self.template)
        self.assertIn('aria-controls="bulkActionsDrawer"', self.template)
        self.assertIn('data-column-toggle="status"', self.template)
        self.assertIn('data-column-toggle="traffic_total"', self.template)
        self.assertIn('users_created_at', self.template)
        self.assertIn("apiCall('/api/users/bulk', 'POST',", self.template)
        self.assertNotIn("apiCall('/api/users/bulk', { method:", self.template)

    def test_column_picker_trigger_is_available_to_read_only_users_page(self):
        header = self.template.split('<div id="usersContainer"', 1)[0]
        self.assertIn('id="usersColumnsBtn"', header)
        self.assertEqual(header.count('id="usersColumnsBtn"'), 1)

    def test_users_template_does_not_claim_unavailable_online_history_fields(self):
        self.assertNotIn('data-column="online_history"', self.template)
        self.assertNotIn('data-column="squads"', self.template)

    def test_new_users_controls_are_localized_in_every_shipped_catalog(self):
        required = {
            'users_selected_count', 'users_columns', 'users_select_all',
            'users_bulk_actions', 'users_bulk_update', 'users_bulk_action',
            'users_bulk_danger', 'users_bulk_apply', 'users_bulk_reset_traffic',
            'users_bulk_delete', 'users_status_active', 'users_status_disabled',
            'users_first_connection', 'users_created_at', 'users_traffic_current',
            'users_traffic_total', 'users_no_change', 'users_confirm_delete',
            'users_connection_first', 'users_connection_last',
        }
        for path in (ROOT / 'translations').glob('*.json'):
            with self.subTest(locale=path.name):
                catalog = json.loads(path.read_text(encoding='utf-8'))
                self.assertTrue(required.issubset(catalog), path.name)

    def test_select_all_label_is_short_in_every_shipped_catalog(self):
        expected = {
            'en.json': 'Select',
            'fa.json': 'انتخاب',
            'fr.json': 'Sélectionner',
            'ru.json': 'Выбрать',
            'zh.json': '选择',
        }
        for filename, label in expected.items():
            with self.subTest(locale=filename):
                catalog = json.loads((ROOT / 'translations' / filename).read_text(encoding='utf-8'))
                self.assertEqual(catalog['users_select_all'], label)


class UsersApiContractTests(unittest.TestCase):
    @staticmethod
    def request():
        return SimpleNamespace(cookies={}, headers={}, session={})

    def test_user_list_exposes_status_and_uses_persisted_user_fields(self):
        data = {
            'users': [
                {'id': 'u1', 'username': 'zeta', 'role': 'user', 'enabled': True,
                 'created_at': '2026-01-02T00:00:00', 'traffic_total': 20},
                {'id': 'u2', 'username': 'alpha', 'role': 'user', 'enabled': False,
                 'created_at': '2026-01-01T00:00:00', 'traffic_total': 10},
            ],
            'user_connections': [],
        }
        with mock.patch.object(panel, '_check_admin', return_value=True), \
             mock.patch.object(panel, 'load_data', return_value=data):
            result = panel.api_list_users(self.request(), search='', page=1, size=10)

        self.assertEqual([row['id'] for row in result['users']], ['u1', 'u2'])
        self.assertEqual(result['users'][0]['status'], 'active')
        self.assertEqual(result['users'][1]['status'], 'disabled')

    def test_user_list_derives_connection_record_dates_explicitly(self):
        data = {
            'users': [{'id': 'u1', 'username': 'alice', 'role': 'user', 'enabled': True}],
            'user_connections': [
                {'id': 'c2', 'user_id': 'u1', 'created_at': '2026-01-03T00:00:00'},
                {'id': 'c1', 'user_id': 'u1', 'created_at': '2026-01-01T00:00:00'},
            ],
        }
        with mock.patch.object(panel, '_check_admin', return_value=True), \
             mock.patch.object(panel, 'load_data', return_value=data):
            result = panel.api_list_users(self.request(), search='', page=1, size=10)

        self.assertEqual(result['users'][0]['first_connection'], '2026-01-01T00:00:00')
        self.assertEqual(result['users'][0]['last_connection'], '2026-01-03T00:00:00')

    def test_bulk_update_changes_only_explicitly_requested_fields(self):
        data = {
            'users': [
                {'id': 'u1', 'username': 'alice', 'role': 'user', 'enabled': True,
                 'telegramId': '123', 'email': 'old@example.test', 'description': 'keep',
                 'traffic_limit': 0, 'traffic_reset_strategy': 'never',
                 'traffic_used': 9, 'last_reset_at': '2026-01-01T00:00:00',
                 'expiration_date': None, 'max_connections': 0},
                {'id': 'u2', 'username': 'bob', 'role': 'user', 'enabled': True,
                 'telegramId': '456', 'email': 'old2@example.test', 'description': 'keep2',
                 'traffic_limit': 0, 'traffic_reset_strategy': 'never',
                 'traffic_used': 7, 'last_reset_at': '2026-01-01T00:00:00',
                 'expiration_date': None, 'max_connections': 0},
            ],
            'user_connections': [],
        }
        saved = []
        req = panel.BulkUserRequest(
            user_ids=['u1', 'u2'],
            operation='update',
            changes={'email': 'new@example.test', 'traffic_limit_gb': 25},
        )
        with mock.patch.object(panel, '_request_user', return_value={'id': 'admin', 'role': 'admin'}), \
             mock.patch.object(panel, 'load_data', return_value=data), \
             mock.patch.object(panel, 'save_data', side_effect=lambda value: saved.append(value)), \
             mock.patch.object(panel, 'reconcile_user_state'):
            result = asyncio.run(panel.api_bulk_users(self.request(), req))

        self.assertEqual(result['updated'], 2)
        self.assertEqual([user['email'] for user in data['users']],
                         ['new@example.test', 'new@example.test'])
        self.assertEqual([user['traffic_limit'] for user in data['users']],
                         [25 * 1024**3, 25 * 1024**3])
        self.assertEqual([user['description'] for user in data['users']], ['keep', 'keep2'])
        self.assertEqual(len(saved), 1)

    def test_bulk_update_rejects_empty_or_unknown_selection_before_save(self):
        data = {'users': [{'id': 'u1', 'username': 'alice', 'role': 'user'}],
                'user_connections': []}
        req = panel.BulkUserRequest(user_ids=['missing'], operation='update', changes={})
        with mock.patch.object(panel, '_request_user', return_value={'id': 'admin', 'role': 'admin'}), \
             mock.patch.object(panel, 'load_data', return_value=data), \
             mock.patch.object(panel, 'save_data') as save:
            response = asyncio.run(panel.api_bulk_users(self.request(), req))

        self.assertEqual(response.status_code, 404)
        save.assert_not_called()

    def test_bulk_update_can_change_enabled_policy(self):
        data = {
            'users': [{'id': 'u1', 'username': 'alice', 'role': 'user', 'enabled': True}],
            'user_connections': [],
        }
        req = panel.BulkUserRequest(
            user_ids=['u1'], operation='update', changes={'enabled': False})
        with mock.patch.object(panel, '_request_user', return_value={'id': 'admin', 'role': 'admin'}), \
             mock.patch.object(panel, 'load_data', return_value=data), \
             mock.patch.object(panel, 'save_data'), \
             mock.patch.object(panel, 'reconcile_user_state') as reconcile:
            result = asyncio.run(panel.api_bulk_users(self.request(), req))

        self.assertEqual(result['updated'], 1)
        reconcile.assert_called_once()
        self.assertEqual(reconcile.call_args.kwargs['manual'], False)

    def test_bulk_reset_reconciles_access_after_clearing_quota_usage(self):
        data = {
            'users': [{'id': 'u1', 'username': 'alice', 'role': 'user', 'enabled': False,
                       'traffic_used': 25, 'traffic_limit': 25}],
            'user_connections': [],
        }
        req = panel.BulkUserRequest(user_ids=['u1'], operation='reset_traffic', changes={})
        with mock.patch.object(panel, '_request_user', return_value={'id': 'admin', 'role': 'admin'}), \
             mock.patch.object(panel, 'load_data', return_value=data), \
             mock.patch.object(panel, 'save_data'), \
             mock.patch.object(panel, 'reconcile_user_state') as reconcile:
            result = asyncio.run(panel.api_bulk_users(self.request(), req))

        self.assertEqual(result['updated'], 1)
        reconcile.assert_called_once()


if __name__ == '__main__':
    unittest.main()
