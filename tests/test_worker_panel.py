import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from fastapi.testclient import TestClient

import app as panel
from test_worker_client import make_certificate
from worker.server import create_server


class WorkerPanelTests(unittest.TestCase):
    def setUp(self):
        self.data: dict[str, list[dict[str, Any]]] = {'servers': [{'host': 'node.test', 'name': 'Node'}]}
        self.client = TestClient(panel.app, base_url='https://panel.test')
        self.addCleanup(self.client.close)
        self.enterContext(patch.object(panel, 'get_current_user', return_value={'role': 'admin'}))

    def test_inventory_denied_to_support_and_missing_nodes_are_not_indexed(self):
        url = '/api/servers/{}/worker/containers'
        with patch.object(panel, '_check_admin', return_value={'role': 'support'}):
            self.assertEqual(self.client.get(url.format(0)).status_code, 403)
        with patch.object(panel, '_check_admin', return_value={'role': 'admin'}), patch.object(panel, 'load_data', return_value=self.data):
            self.assertEqual(self.client.get(url.format(-1)).status_code, 404)
            self.assertEqual(self.client.get(url.format(0)).status_code, 404)

    def test_settings_are_saved_only_after_health_verification_and_origin_check(self):
        url = '/api/servers/0/worker/settings'
        params = {'port': 19443, 'certificate': 'PEM', 'token': 'a' * 40}
        with (patch.object(panel, '_check_admin', return_value={'role': 'admin'}),
              patch.object(panel, 'load_data', return_value=self.data), patch.object(panel, 'save_data') as save,
              patch('managers.worker_client.WorkerClient') as worker):
            self.assertEqual(self.client.post(url, json=params).status_code, 403)
            worker.return_value.get.side_effect = ValueError('bad response')
            self.assertEqual(self.client.post(url, json=params, headers={'Origin': 'https://panel.test'}).status_code, 502)
            save.assert_not_called()
            self.assertNotIn('worker', self.data['servers'][0])
            worker.return_value.get.side_effect = None
            worker.return_value.get.return_value = {'status': 'ok'}
            result = self.client.post(url, json=params, headers={'Origin': 'https://panel.test'})
            self.assertEqual(result.status_code, 200)
            self.assertNotIn(params['token'], result.text)
            self.assertEqual(self.data['servers'][0]['worker']['port'], 19443)
            save.assert_called_once()
            worker.return_value.get.return_value = {'items': [{'name': 'container'}]}
            self.assertEqual(self.client.get('/api/servers/0/worker/containers').json(), {'items': [{'name': 'container'}]})

    def test_support_backup_cannot_export_or_install_worker_settings(self):
        self.data['servers'][0]['worker'] = {'token': 'not-for-support'}
        with (patch.object(panel, '_check_admin', return_value={'role': 'support'}),
              patch.object(panel.os.path, 'exists', return_value=True),
              patch.object(panel, 'load_data', return_value=self.data),
              patch.object(panel, 'save_data') as save):
            download = self.client.get('/api/settings/backup/download')
            self.assertEqual(download.status_code, 403)
            self.assertNotIn('not-for-support', download.text)
            restore = self.client.post('/api/settings/backup/restore', files={
                'file': ('data.json', '{"servers":[{"worker":{}}],"users":[]}', 'application/json'),
            })
            self.assertEqual(restore.status_code, 403)
            save.assert_not_called()

    def test_panel_connects_to_worker_over_https_and_reads_inventory(self):
        token = 'w' * 64
        self.data['servers'][0]['host'] = '127.0.0.1'
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            certificate, cert, key = make_certificate(path, '127.0.0.1')
            token_file = path / 'token'
            token_file.write_text(token, encoding='ascii')
            with create_server(('127.0.0.1', 0), cert, key, token_file,
                               lambda section: [{'name': 'demo'}] if section == 'containers' else []) as worker:
                thread = threading.Thread(target=worker.serve_forever, daemon=True)
                thread.start()
                try:
                    with (patch.object(panel, '_check_admin', return_value={'role': 'admin'}),
                          patch.object(panel, 'load_data', return_value=self.data), patch.object(panel, 'save_data')):
                        response = self.client.post('/api/servers/0/worker/settings', headers={'Origin': 'https://panel.test'},
                                                    json={'port': worker.server_port, 'certificate': certificate, 'token': token})
                        self.assertEqual(response.status_code, 200, response.text)
                        response = self.client.get('/api/servers/0/worker/containers')
                        self.assertEqual(response.json(), {'items': [{'name': 'demo'}]})
                finally:
                    worker.shutdown()
                    thread.join(timeout=5)
