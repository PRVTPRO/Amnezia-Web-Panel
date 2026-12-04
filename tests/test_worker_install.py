import unittest
from unittest.mock import MagicMock, patch

import paramiko
from fastapi.testclient import TestClient

import app as panel
from managers import worker_install


class WorkerDeploymentTests(unittest.TestCase):
    def test_ssh_uses_saved_host_but_https_uses_private_address(self):
        key = paramiko.RSAKey.generate(2048)

        server = {'host': 'public.example', 'ssh_port': 2222, 'username': 'root'}
        token = 'a' * 64
        ssh = MagicMock()
        ssh.client.get_transport.return_value.get_remote_server_key.return_value = key
        with (patch.object(worker_install, 'run', side_effect=[(0, ''), (0, f'AMNEZIA_WORKER_RESULT\n{token}\nCERT'), (0, '')]) as run,
              patch.object(worker_install, 'WorkerClient') as https):
            settings = worker_install.install_worker(server, 19443, '192.168.1.3', ssh_factory=lambda: ssh)
            self.assertEqual(settings['address'], '192.168.1.3')
            self.assertIn('IP:192.168.1.3', run.call_args_list[1].args[1])
            self.assertNotIn(token, repr(run.call_args_list))
            https.assert_called_once_with('192.168.1.3', settings)
            https.return_value.get.assert_called_once_with('health')
            ssh.disconnect.assert_called_once()

    def test_wrong_ssh_key_prevents_upload(self):
        ssh = MagicMock()
        ssh.client.get_transport.return_value.get_remote_server_key.return_value = paramiko.RSAKey.generate(2048)
        with patch.object(worker_install, 'run', return_value=(1, '')) as run:
            with self.assertRaises(worker_install.InstallError):
                worker_install.install_worker({'host': 'node.test', 'username': 'root'}, 19443,
                                              '192.168.1.3', ssh_factory=lambda: ssh)
            self.assertEqual(run.call_count, 1)
            ssh.disconnect.assert_called_once()


class WorkerInstallTests(unittest.TestCase):
    def test_all_typed_install_errors_have_translations(self):
        for lang, catalog in panel.TRANSLATIONS.items():
            with self.subTest(lang=lang):
                self.assertFalse(set(worker_install.InstallFailure) - catalog.keys())

    def test_install_failure_is_localized_without_exposing_raw_exception(self):
        data = {'servers': [{'host': 'node.test', 'username': 'root'}]}
        with (TestClient(panel.app, base_url='https://panel.test', raise_server_exceptions=False) as client,
              patch.object(panel, '_panel_lease') as lease,
              patch.object(panel, 'get_current_user', return_value={'role': 'admin'}),
              patch.object(panel, '_check_admin', return_value={'role': 'admin'}),
              patch.object(panel, 'load_data', return_value=data),
              patch.object(panel, 'save_data') as save,
              patch.object(worker_install, 'install_worker') as deploy):
            client.cookies.set('lang', 'ru')
            args = ('/api/servers/0/worker/install',)
            options = {'headers': {'Origin': 'https://panel.test'},
                       'json': {'port': 19443, 'bind_ip': '192.168.1.3'}}
            deploy.side_effect = worker_install.InstallError(worker_install.InstallFailure.DOCKER_BUILD)
            response = client.post(*args, **options)
            self.assertEqual(response.status_code, 502)
            self.assertIn('Не удалось собрать образ Worker', response.json()['error'])
            deploy.side_effect = worker_install.InstallError('unexpected diagnostic')
            response = client.post(*args, **options)
            self.assertEqual(response.status_code, 502)
            self.assertIn('Не удалось подтвердить установку', response.json()['error'])
            self.assertNotIn('unexpected diagnostic', response.text)
            save.assert_not_called()

    def test_only_same_origin_admin_can_install_and_only_verified_config_is_saved(self):
        data = {'servers': [{'host': 'node.test', 'username': 'root'}]}
        payload = {'port': 19443, 'bind_ip': '192.168.1.3'}
        settings = {'port': 19443, 'certificate': 'test', 'token': 'a' * 64}
        path = '/api/servers/0/worker/install'
        origin = {'Origin': 'https://panel.test'}
        client = TestClient(panel.app, base_url='https://panel.test')
        self.addCleanup(client.close)
        self.enterContext(patch.object(panel, 'get_current_user', return_value={'role': 'admin'}))
        with (patch.object(panel, '_check_admin', return_value={'role': 'support'}) as auth,
              patch.object(panel, 'load_data', return_value=data), patch.object(panel, 'save_data') as save,
              patch('managers.worker_install.install_worker', return_value=settings) as deploy):
            self.assertEqual(client.post(path, headers=origin, json=payload).status_code, 403)
            auth.return_value = {'role': 'admin'}
            self.assertEqual(client.post(path, json=payload).status_code, 403)
            self.assertEqual(client.post(path, headers=origin, json={**payload, 'bind_ip': '0.0.0.0'}).status_code, 422)
            deploy.assert_not_called()
            deploy.side_effect = worker_install.InstallError('Cannot reach Worker over HTTPS')
            self.assertEqual(client.post(path, headers=origin, json=payload).status_code, 502)
            save.assert_not_called()
            deploy.side_effect = None
            response = client.post(path, headers=origin, json=payload)
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(data['servers'][0]['worker'], settings)
            self.assertNotIn(settings['token'], response.text)
            save.assert_called_once()
            self.assertEqual(client.post(path, headers=origin, json=payload).status_code, 409)
