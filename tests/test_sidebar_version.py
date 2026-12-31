"""The sidebar version badge follows CURRENT_VERSION on every page."""
import json
import os
import shutil
import tempfile
import unittest

from fastapi.testclient import TestClient

import app as panel


class SidebarVersionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self._data_file = panel.DATA_FILE
        panel.DATA_FILE = os.path.join(self.tmp, 'data.json')
        with open(panel.DATA_FILE, 'w', encoding='utf-8') as f:
            json.dump({
                'servers': [],
                'users': [{
                    'id': 'admin-id', 'username': 'admin',
                    'password_hash': panel.hash_password('admin'),
                    'role': 'admin', 'enabled': True,
                }],
                'user_connections': [],
            }, f)
        # Keep the background SSH monitor out of the test.
        self._monitor_flag = panel._conn_monitor_started
        panel._conn_monitor_started = True

    def tearDown(self):
        panel.DATA_FILE = self._data_file
        panel._conn_monitor_started = self._monitor_flag
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_sidebar_shows_the_running_version(self):
        with TestClient(panel.app) as client:
            login = client.post('/api/auth/login',
                                json={'username': 'admin', 'password': 'admin'})
            self.assertEqual(login.status_code, 200, login.text)
            wanted = f'<span class="sidebar-version">{panel.CURRENT_VERSION}</span>'
            for path in ('/', '/users', '/settings'):
                page = client.get(path)
                self.assertEqual(page.status_code, 200, path)
                self.assertIn(wanted, page.text, path)
                self.assertNotIn('v1.8.25', page.text, path)


if __name__ == '__main__':
    unittest.main()
