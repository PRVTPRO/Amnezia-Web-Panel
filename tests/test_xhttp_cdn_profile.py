"""XHTTP+TLS CDN preset, certificate preflight, and client-link round trip."""
import json
import unittest
import urllib.parse
from unittest.mock import Mock

import app as panel
from managers.xray_manager import VLESS_ENC_KEY_FILE, XrayManager


DECRYPTION = 'mlkem768x25519plus.native.600s.ServerPriv'
ENCRYPTION = 'mlkem768x25519plus.native.0rtt.ServerPub.ClientPart'


class FakeSSH:
    def __init__(self):
        self.commands = []
        self.uploads = []
        self.modes = {}

    def run_command(self, command, **kwargs):
        if 'uname -m' in command:
            return 'x86_64\n', '', 0
        return '', '', 0

    def run_sudo_script(self, script, **kwargs):
        return '', '', 0

    def run_sudo_command(self, command, **kwargs):
        self.commands.append(command)
        if command.startswith('test -s '):
            return '', '', 0
        if '/usr/bin/xray x25519' in command:
            return 'Private key: private\nPublic key: public\n', '', 0
        if '/usr/bin/xray vlessenc' in command:
            return json.dumps({'decryption': DECRYPTION, 'encryption': ENCRYPTION}), '', 0
        return '', '', 0

    def upload_file_sudo(self, content, path, mode=None):
        self.uploads.append((content, path))
        self.modes[path] = mode
        return True


def tls_config():
    return {
        'inbounds': [{
            'protocol': 'vless', 'port': 443,
            'settings': {
                'decryption': DECRYPTION,
                'clients': [{'id': 'peer-1', 'flow': 'xtls-rprx-vision'}],
            },
            'streamSettings': {
                'network': 'xhttp', 'security': 'tls',
                'xhttpSettings': {
                    'path': '/secret', 'host': 'cdn.example.com', 'mode': 'packet-up',
                    'extra': {'xPaddingObfsMode': True, 'xPaddingMethod': 'tokenish'},
                },
                'tlsSettings': {
                    'certificates': [{
                        'certificateFile': '/etc/letsencrypt/live/cdn.example.com/fullchain.pem',
                        'keyFile': '/etc/letsencrypt/live/cdn.example.com/privkey.pem',
                    }],
                },
            },
        }],
    }


class CdnInstallTests(unittest.TestCase):
    def test_install_writes_tls_obfuscation_and_encryption(self):
        ssh = FakeSSH()
        manager = XrayManager(ssh)
        manager.check_docker_installed = lambda: True
        manager.check_protocol_installed = lambda: False
        manager._uses_cdn_certificate = lambda: True

        result = manager.install_protocol(
            port=443, site_name='CDN.EXAMPLE.COM', transport='xhttp-cdn')

        self.assertEqual(result['status'], 'success')
        raw = next(content for content, path in ssh.uploads if path.endswith('/server.json'))
        config = json.loads(raw)
        inbound = config['inbounds'][0]
        stream = inbound['streamSettings']
        self.assertEqual(inbound['settings']['decryption'], DECRYPTION)
        self.assertEqual(stream['security'], 'tls')
        self.assertEqual(stream['xhttpSettings']['host'], 'cdn.example.com')
        self.assertEqual(stream['xhttpSettings']['mode'], 'packet-up')
        self.assertEqual(len(stream['xhttpSettings']['path']), 33)
        self.assertEqual(stream['tlsSettings']['certificates'][0], {
            'certificateFile': '/etc/letsencrypt/live/cdn.example.com/fullchain.pem',
            'keyFile': '/etc/letsencrypt/live/cdn.example.com/privkey.pem',
        })
        extra = stream['xhttpSettings']['extra']
        self.assertEqual(extra['headers']['User-Agent'], 'firefox')
        self.assertTrue(extra['xPaddingObfsMode'])
        self.assertEqual(extra['xPaddingMethod'], 'tokenish')
        self.assertEqual(extra['xPaddingPlacement'], 'header')
        self.assertEqual(extra['xPaddingHeader'], 'X-Trace-Token')
        self.assertEqual(extra['sessionIDPlacement'], 'cookie')
        self.assertEqual(extra['sessionIDTable'], 'Base62')
        self.assertNotEqual(extra['sessionIDTable'], 'uuid')
        self.assertEqual(extra['seqPlacement'], 'header')
        self.assertEqual(set(extra['xmux']), {
            'maxConnections', 'hMaxRequestTimes', 'hMaxReusableSecs',
        })
        key_path = f'/opt/amnezia/xray/{VLESS_ENC_KEY_FILE}'
        key_raw = next(content for content, path in ssh.uploads if path == key_path)
        self.assertEqual(json.loads(key_raw), {
            'decryption': DECRYPTION, 'encryption': ENCRYPTION,
        })
        self.assertEqual(ssh.modes[key_path], 0o600)
        run = next(cmd for cmd in ssh.commands if cmd.startswith('docker run -d'))
        self.assertIn('-v /opt/amnezia/nginx/letsencrypt:/etc/letsencrypt:ro', run)

    def test_missing_certificate_fails_before_existing_container_is_touched(self):
        ssh = Mock()
        ssh.run_sudo_command.return_value = ('', 'missing', 1)
        manager = XrayManager(ssh)
        manager.check_protocol_installed = Mock()
        manager._release_arch = Mock()
        with self.assertRaisesRegex(RuntimeError, 'requires an existing NGINX certificate'):
            manager.install_protocol(
                port=443, site_name='cdn.example.com', transport='xhttp-cdn')
        manager.check_protocol_installed.assert_not_called()
        manager._release_arch.assert_not_called()
        self.assertEqual(ssh.run_sudo_command.call_count, 1)

    def test_cdn_requires_a_valid_domain(self):
        manager = XrayManager(Mock())
        with self.assertRaises(ValueError):
            manager.install_protocol(port=443, site_name='not-a-domain', transport='xhttp-cdn')
        manager.ssh.run_sudo_command.assert_not_called()

    def test_certificate_mount_is_retained_only_for_the_cdn_tls_layout(self):
        manager = XrayManager(Mock())
        manager._get_server_json = lambda: tls_config()
        run = manager._container_run_cmd(443)
        self.assertIn('-v /opt/amnezia/nginx/letsencrypt:/etc/letsencrypt:ro', run)
        config = tls_config()
        config['inbounds'][0]['streamSettings']['security'] = 'reality'
        manager._get_server_json = lambda: config
        self.assertNotIn('/etc/letsencrypt', manager._container_run_cmd(443))


class CdnLinkTests(unittest.TestCase):
    def test_tls_link_uses_the_domain_and_round_trips_to_the_client(self):
        config = tls_config()
        manager = XrayManager(Mock())
        manager._get_server_json = lambda: config
        manager._get_clients_table = lambda: [{
            'clientId': 'peer-1', 'userData': {'clientName': 'phone'},
        }]
        manager._get_meta_json = lambda: {
            'port': 443, 'site_name': 'cdn.example.com',
            'public_key': '', 'short_id': '',
        }
        manager._read_vlessenc_pair = lambda: {
            'decryption': DECRYPTION, 'encryption': ENCRYPTION,
        }

        link = manager.get_client_config('xray', 'peer-1', '203.0.113.10', 443)
        parts = urllib.parse.urlsplit(link)
        query = dict(urllib.parse.parse_qsl(parts.query))
        self.assertEqual(parts.hostname, 'cdn.example.com')
        self.assertEqual(query['security'], 'tls')
        self.assertEqual(query['sni'], 'cdn.example.com')
        self.assertEqual(query['type'], 'xhttp')
        self.assertEqual(query['mode'], 'packet-up')
        self.assertEqual(query['flow'], 'xtls-rprx-vision')
        self.assertEqual(query['encryption'], ENCRYPTION)
        self.assertNotIn('pbk', query)
        self.assertNotIn('sid', query)

        client = panel.build_xray_client_config(link)
        outbound = client['outbounds'][0]
        user = outbound['settings']['vnext'][0]['users'][0]
        self.assertEqual(outbound['settings']['vnext'][0]['address'], 'cdn.example.com')
        self.assertEqual(user['flow'], 'xtls-rprx-vision')
        self.assertEqual(user['encryption'], ENCRYPTION)
        stream = outbound['streamSettings']
        self.assertEqual(stream['security'], 'tls')
        self.assertEqual(stream['tlsSettings']['serverName'], 'cdn.example.com')
        self.assertEqual(stream['tlsSettings']['fingerprint'], 'firefox')
        self.assertEqual(stream['xhttpSettings']['extra']['xPaddingMethod'], 'tokenish')


if __name__ == '__main__':
    unittest.main()
