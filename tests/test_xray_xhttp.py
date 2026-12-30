"""XHTTP transport preset: randomized install settings, links derived from
the live server.json, and the client-config export round trip."""
import json
import random
import unittest
import urllib.parse
from pathlib import Path
from unittest.mock import Mock

import app as panel

from managers.xray_manager import XrayManager, _client_flow, _xhttp_extra


META = {'public_key': 'PBK', 'short_id': 'SID', 'port': 443, 'site_name': 'own.example'}

XHTTP_CONFIG = {
    'inbounds': [{
        'protocol': 'vless',
        'settings': {'clients': []},
        'streamSettings': {
            'network': 'xhttp',
            'security': 'reality',
            'xhttpSettings': {
                'path': '/abc123',
                'host': 'own.example',
                'mode': 'stream-one',
                'extra': {'xPaddingBytes': '100-1000',
                          'xmux': {'maxConcurrency': '8-16'}},
            },
            'realitySettings': {'serverNames': ['own.example']},
        },
    }],
}

TCP_CONFIG = {
    'inbounds': [{
        'protocol': 'vless',
        'settings': {'clients': [{'id': 'UUID-1',
                                  'flow': 'xtls-rprx-vision'}]},
        'streamSettings': {
            'network': 'tcp',
            'security': 'reality',
            'realitySettings': {'serverNames': ['yahoo.com']},
        },
    }],
}


def make_link_manager(config):
    manager = XrayManager(Mock())
    manager._get_clients_table = lambda: [{
        'clientId': 'UUID-1',
        'userData': {'clientName': 'phone', 'enabled': True},
    }]
    manager._get_meta_json = lambda: dict(META)
    manager._get_server_json = lambda: config
    return manager


class XhttpInstallTests(unittest.TestCase):
    def _install(self, **kwargs):
        manager = XrayManager(Mock())
        manager.check_docker_installed = lambda: True
        manager.check_protocol_installed = lambda: False
        manager._config_dir = lambda: '/opt/amnezia/xray'
        def run_sudo(*args, **kwargs):
            command = str(args[0]) if args else ''
            if 'vlessenc' in command:
                return (json.dumps({
                    'decryption': 'mlkem768x25519plus.native.600s.ServerPriv',
                    'encryption': 'mlkem768x25519plus.native.0rtt.ClientPart',
                }), '', 0)
            return ('', '', 0)
        manager.ssh.run_sudo_command = run_sudo
        manager.ssh.run_command = lambda *a, **k: (
            ('x86_64\n', '', 0) if a and 'uname' in str(a[0])
            else ('', '', 0))
        uploads = []
        self.last_uploads = uploads
        manager.ssh.upload_file_sudo = lambda content, path, mode=None: uploads.append((content, path))
        manager.install_protocol(**kwargs)
        raw = next(content for content, path in uploads if path.endswith('/server.json'))
        return json.loads(raw)

    def test_xhttp_install_writes_xhttp_settings_with_random_ranges(self):
        server_json = self._install(port=8443, site_name='own.example', transport='xhttp')
        stream = server_json['inbounds'][0]['streamSettings']
        self.assertEqual(stream['network'], 'xhttp')
        settings = stream['xhttpSettings']
        self.assertTrue(settings['path'].startswith('/') and len(settings['path']) > 1)
        self.assertEqual(settings['host'], 'own.example')
        self.assertEqual(settings['mode'], 'stream-one')

        extra = settings['extra']
        low, high = extra['xPaddingBytes'].split('-')
        self.assertLess(int(low), int(high))
        low, high = extra['scStreamUpServerSecs'].split('-')
        self.assertLess(int(low), int(high))
        xmux = extra['xmux']
        for field in ('maxConnections', 'cMaxReuseTimes', 'hMaxRequestTimes',
                      'hMaxReusableSecs'):
            low, high = xmux[field].split('-')
            self.assertLessEqual(int(low), int(high), field)
        # the classic anti-DPI profile: a small band of reusable connections
        # (no fixed connection count) and no stream cap - reuse-heavy, not
        # serial. A single connection knob only: some clients reject an
        # xmux object carrying two at once, even when one is 0.
        self.assertEqual(xmux['maxConnections'], '1-2')
        self.assertEqual(set(xmux),
                         {'maxConnections', 'cMaxReuseTimes', 'hMaxRequestTimes',
                          'hMaxReusableSecs'})

        reality = stream['realitySettings']
        self.assertEqual(reality['dest'], 'own.example:443')
        self.assertEqual(reality['serverNames'], ['own.example'])
        # New XHTTP installs carry the encryption layer from the first config.
        self.assertEqual(server_json['inbounds'][0]['settings']['decryption'],
                         'mlkem768x25519plus.native.600s.ServerPriv')
        key_uploads = [(content, path) for content, path in self.last_uploads
                       if path.endswith('/xray_vlessenc.key')]
        self.assertEqual(len(key_uploads), 1)
        sidecar = json.loads(key_uploads[0][0])
        self.assertEqual(sidecar['encryption'],
                         'mlkem768x25519plus.native.0rtt.ClientPart')

    def test_xhttp_install_can_opt_out_of_vless_encryption(self):
        server_json = self._install(port=8443, site_name='own.example',
                                    transport='xhttp', vless_encryption=False)
        self.assertEqual(server_json['inbounds'][0]['settings']['decryption'], 'none')
        self.assertFalse(any(path.endswith('/xray_vlessenc.key')
                             for _, path in self.last_uploads))

    def test_tcp_install_rejects_vless_encryption(self):
        with self.assertRaisesRegex(ValueError, 'requires the XHTTP transport'):
            self._install(port=443, transport='tcp', vless_encryption=True)

    def test_tcp_install_keeps_the_legacy_preset(self):
        server_json = self._install(port=443, site_name='yahoo.com')
        stream = server_json['inbounds'][0]['streamSettings']
        self.assertEqual(stream['network'], 'tcp')
        self.assertNotIn('xhttpSettings', stream)
        self.assertEqual(stream['realitySettings']['dest'], 'yahoo.com:443')

    def test_install_form_enables_encryption_and_posts_the_choice(self):
        html = (Path(__file__).resolve().parents[1]
                / 'templates' / 'server.html').read_text(encoding='utf-8')
        self.assertIn('id="installXrayVlessEncryption" checked', html)
        self.assertIn('params.xray_vless_encryption = params.xray_transport', html)
        self.assertIn("transport === 'xhttp' ? 'block' : 'none'", html)
        request = panel.InstallProtocolRequest(
            protocol='xray', xray_transport='xhttp', xray_vless_encryption=True)
        self.assertTrue(request.xray_vless_encryption)

    def test_unknown_transport_is_rejected_before_any_ssh_work(self):
        manager = XrayManager(Mock())
        manager.check_docker_installed = lambda: True
        manager.check_protocol_installed = lambda: False
        manager._config_dir = lambda: '/opt/amnezia/xray'
        with self.assertRaises(ValueError):
            manager.install_protocol(port=443, transport='ws')

    def test_extra_bounds_shift_between_installs(self):
        random.seed(1)
        first = _xhttp_extra()
        random.seed(2)
        second = _xhttp_extra()
        self.assertNotEqual(first['xPaddingBytes'], second['xPaddingBytes'])
        for field in ('cMaxReuseTimes', 'hMaxRequestTimes', 'hMaxReusableSecs'):
            self.assertNotEqual(first['xmux'][field],
                                second['xmux'][field], field)


class XhttpLinkTests(unittest.TestCase):
    def test_link_is_derived_from_the_live_xhttp_settings(self):
        manager = make_link_manager(XHTTP_CONFIG)
        parts = urllib.parse.urlsplit(
            manager.get_client_config('xray', 'UUID-1', '203.0.113.9', 443))
        self.assertEqual(parts.scheme, 'vless')
        self.assertEqual(parts.hostname, '203.0.113.9')
        self.assertEqual(parts.port, 443)
        self.assertEqual(parts.fragment, 'phone')
        query = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
        self.assertEqual(query['type'], 'xhttp')
        self.assertNotIn('flow', query)
        self.assertEqual(query['security'], 'reality')
        self.assertEqual(query['pbk'], 'PBK')
        self.assertEqual(query['sid'], 'SID')
        self.assertEqual(query['sni'], 'own.example')
        self.assertEqual(query['path'], '/abc123')
        self.assertEqual(query['host'], 'own.example')
        # the installed mode reaches the client link verbatim
        self.assertEqual(query['mode'], 'stream-one')
        expected_extra = json.loads(json.dumps(
            XHTTP_CONFIG['inbounds'][0]['streamSettings']['xhttpSettings']['extra']))
        expected_extra['headers'] = {'User-Agent': 'firefox'}
        self.assertEqual(json.loads(query['extra']), expected_extra)
        # Building a client link must not mutate the live server settings.
        self.assertNotIn('headers', XHTTP_CONFIG['inbounds'][0]
                         ['streamSettings']['xhttpSettings']['extra'])

    def test_browser_header_profile_follows_each_link_fingerprint(self):
        for fingerprint in ('chrome', 'firefox', 'safari', 'edge'):
            with self.subTest(fingerprint=fingerprint):
                config = json.loads(json.dumps(XHTTP_CONFIG))
                manager = make_link_manager(config)
                link = manager.get_client_config(
                    'xray', 'UUID-1', '203.0.113.9', 443,
                    fingerprint=fingerprint)
                query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(link).query))
                extra = json.loads(query['extra'])
                self.assertEqual(extra['headers']['User-Agent'], fingerprint)

    def test_custom_user_agent_is_preserved(self):
        config = json.loads(json.dumps(XHTTP_CONFIG))
        extra = config['inbounds'][0]['streamSettings']['xhttpSettings']['extra']
        extra['headers'] = {'User-Agent': 'MyClient/1.0', 'X-Custom': 'kept'}
        manager = make_link_manager(config)
        link = manager.get_client_config(
            'xray', 'UUID-1', '203.0.113.9', 443, fingerprint='firefox')
        query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(link).query))
        self.assertEqual(json.loads(query['extra'])['headers'], {
            'User-Agent': 'MyClient/1.0', 'X-Custom': 'kept'})

    def test_default_profile_is_added_when_extra_was_absent(self):
        config = json.loads(json.dumps(XHTTP_CONFIG))
        del config['inbounds'][0]['streamSettings']['xhttpSettings']['extra']
        manager = make_link_manager(config)
        link = manager.get_client_config('xray', 'UUID-1', '203.0.113.9', 443)
        query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(link).query))
        self.assertEqual(json.loads(query['extra']),
                         {'headers': {'User-Agent': 'firefox'}})

    def test_missing_xhttp_host_falls_back_to_the_sni(self):
        config = json.loads(json.dumps(XHTTP_CONFIG))
        del config['inbounds'][0]['streamSettings']['xhttpSettings']['host']
        manager = make_link_manager(config)
        parts = urllib.parse.urlsplit(
            manager.get_client_config('xray', 'UUID-1', '203.0.113.9', 443))
        query = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
        self.assertEqual(query['host'], 'own.example')

    def test_legacy_tcp_link_is_unchanged(self):
        manager = make_link_manager(TCP_CONFIG)
        link = manager.get_client_config('xray', 'UUID-1', '203.0.113.9', 443)
        self.assertEqual(
            link,
            'vless://UUID-1@203.0.113.9:443?type=tcp&security=reality&pbk=PBK'
            '&sni=yahoo.com&fp=firefox&sid=SID&spx=%2F&flow=xtls-rprx-vision#phone')

    def test_hand_edited_transport_keeps_the_runtime_flow(self):
        # The runtime client entry is authoritative: if the admin hand-wired
        # a Vision flow onto another transport, the link must carry it.
        config = json.loads(json.dumps(TCP_CONFIG))
        config['inbounds'][0]['streamSettings']['network'] = 'grpc'
        config['inbounds'][0]['settings']['clients'] = [
            {'id': 'UUID-1', 'flow': 'xtls-rprx-vision'}]
        manager = make_link_manager(config)
        parts = urllib.parse.urlsplit(
            manager.get_client_config('xray', 'UUID-1', '203.0.113.9', 443))
        query = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
        self.assertEqual(query['type'], 'grpc')
        self.assertEqual(query['flow'], 'xtls-rprx-vision')


class XhttpClientFlowTests(unittest.TestCase):
    def test_add_client_flow_follows_the_installed_transport(self):
        for network, expected_flow in (('xhttp', ''), ('tcp', 'xtls-rprx-vision')):
            with self.subTest(network=network):
                manager = XrayManager(Mock())
                config = {
                    'inbounds': [{
                        'protocol': 'vless',
                        'settings': {'clients': []},
                        'streamSettings': {'network': network},
                    }],
                }
                manager._get_server_json = lambda: config
                manager._upgrade_config_for_stats = lambda *args, **kwargs: None
                manager._xray_api_add_user = lambda *args: True
                manager._write_server_json = lambda *args, **kwargs: None
                manager._get_clients_table = lambda *args, **kwargs: []
                manager._save_clients_table = lambda table: None
                manager.get_client_config = lambda *args, **kwargs: 'vless://example'

                manager.add_client('xray', 'phone', 'vpn.example.com', 443)

                self.assertEqual(
                    config['inbounds'][0]['settings']['clients'][0]['flow'],
                    expected_flow)

    def test_client_flow_helper_vision_on_tcp_and_encrypted_xhttp(self):
        # With VLESS Encryption on: Vision on any transport (the second
        # layer removes the transport restriction on Vision).
        self.assertEqual(_client_flow(
            {'network': 'xhttp', 'settings': {'decryption': 'mlkem768x25519plus.native.600s.K'}}),
            'xtls-rprx-vision')
        self.assertEqual(_client_flow({'network': 'tcp'}), 'xtls-rprx-vision')
        self.assertEqual(_client_flow(None), '')


class XhttpLinkExportTests(unittest.TestCase):
    def test_xhttp_link_round_trips_into_the_client_config(self):
        # mode 'auto' on purpose: whatever mode a link carries round-trips
        # into the client config unchanged
        extra = {'xPaddingBytes': '100-1000', 'xmux': {'maxConcurrency': '8-16'}}
        params = {
            'type': 'xhttp', 'security': 'reality',
            'pbk': 'PBK', 'sni': 'own.example', 'fp': 'chrome',
            'sid': 'SID', 'spx': '/',
            'path': '/abc123', 'host': 'own.example', 'mode': 'auto',
            'extra': json.dumps(extra, separators=(',', ':')),
        }
        link = ('vless://UUID-1@203.0.113.9:443?'
                + urllib.parse.urlencode(params) + '#phone')

        config = panel.build_xray_client_config(link)

        self.assertIsNotNone(config)
        outbound = config['outbounds'][0]
        self.assertEqual(outbound['protocol'], 'vless')
        user = outbound['settings']['vnext'][0]['users'][0]
        self.assertEqual(user['id'], 'UUID-1')
        self.assertEqual(user['flow'], '')
        stream = outbound['streamSettings']
        self.assertEqual(stream['network'], 'xhttp')
        self.assertEqual(stream['security'], 'reality')
        settings = stream['xhttpSettings']
        self.assertEqual(settings['path'], '/abc123')
        self.assertEqual(settings['host'], 'own.example')
        self.assertEqual(settings['mode'], 'auto')
        self.assertEqual(settings['extra'], extra)
        reality = stream['realitySettings']
        self.assertEqual(reality['serverName'], 'own.example')
        self.assertEqual(reality['publicKey'], 'PBK')
        self.assertEqual(reality['shortId'], 'SID')
        self.assertEqual(reality['fingerprint'], 'chrome')


if __name__ == '__main__':
    unittest.main()
