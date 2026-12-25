"""Compatibility with current ``method`` and legacy ``splithttp`` XHTTP configs."""
import copy
import unittest
import urllib.parse
from unittest.mock import Mock

import app as panel
from managers.xray_manager import XrayManager, _client_flow, _stream_transport


BASE_CONFIG = {
    'inbounds': [{
        'protocol': 'vless',
        'settings': {'clients': [], 'decryption': 'none'},
        'streamSettings': {
            'method': 'xhttp',
            'network': 'tcp',
            'security': 'reality',
            'xhttpSettings': {'path': '/current', 'host': 'cdn.example'},
            'realitySettings': {'dest': 'mask:443', 'serverNames': ['cdn.example']},
        },
    }],
}


def make_manager(config):
    manager = XrayManager(Mock())
    manager._get_server_json = lambda: config
    manager._get_clients_table = lambda: [{
        'clientId': 'peer-1', 'userData': {'clientName': 'phone'},
    }]
    manager._get_meta_json = lambda: {
        'public_key': 'PBK', 'short_id': 'SID', 'port': 443,
        'site_name': 'cdn.example',
    }
    return manager


class TransportNormalizationTests(unittest.TestCase):
    def test_method_wins_over_stale_network_and_legacy_alias_is_canonical(self):
        self.assertEqual(_stream_transport({'method': 'xhttp', 'network': 'tcp'}), 'xhttp')
        self.assertEqual(_stream_transport({'network': 'splithttp'}), 'xhttp')
        self.assertEqual(_stream_transport({}), 'tcp')

    def test_modern_xhttp_does_not_get_vision_without_encryption(self):
        inbound = copy.deepcopy(BASE_CONFIG['inbounds'][0])
        self.assertEqual(_client_flow(inbound), '')
        inbound['settings']['decryption'] = 'native.server'
        self.assertEqual(_client_flow(inbound), 'xtls-rprx-vision')

    def test_legacy_splithttp_does_not_get_vision_without_encryption(self):
        inbound = {
            'streamSettings': {'network': 'splithttp'},
            'settings': {'decryption': 'none'},
        }
        self.assertEqual(_client_flow(inbound), '')


class AliasedLinkAndStateTests(unittest.TestCase):
    def test_method_config_issues_an_xhttp_link(self):
        manager = make_manager(copy.deepcopy(BASE_CONFIG))
        link = manager.get_client_config('xray', 'peer-1', '203.0.113.9', 443)
        query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(link).query))
        self.assertEqual(query['type'], 'xhttp')
        self.assertEqual(query['path'], '/current')
        self.assertEqual(query['host'], 'cdn.example')
        self.assertNotIn('flow', query)

    def test_splithttp_settings_are_used_and_normalized_in_the_link(self):
        config = copy.deepcopy(BASE_CONFIG)
        stream = config['inbounds'][0]['streamSettings']
        del stream['method']
        stream['network'] = 'splithttp'
        stream['splithttpSettings'] = stream.pop('xhttpSettings')
        manager = make_manager(config)
        link = manager.get_client_config('xray', 'peer-1', '203.0.113.9', 443)
        query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(link).query))
        self.assertEqual(query['type'], 'xhttp')
        self.assertEqual(query['path'], '/current')
        self.assertEqual(manager.get_reality_state()['network'], 'xhttp')
        self.assertEqual(manager.get_vless_encryption_state()['transport'], 'xhttp')

    def test_splithttp_share_link_becomes_an_xhttp_client_config(self):
        link = ('vless://peer-1@203.0.113.9:443?type=splithttp&security=reality'
                '&sni=cdn.example&path=%2Fcurrent&host=cdn.example&mode=packet-up')
        config = panel.build_xray_client_config(link)
        stream = config['outbounds'][0]['streamSettings']
        self.assertEqual(stream['network'], 'xhttp')
        self.assertEqual(stream['xhttpSettings']['path'], '/current')
        self.assertEqual(stream['xhttpSettings']['mode'], 'packet-up')

    def test_encryption_toggle_accepts_the_current_method_field(self):
        config = copy.deepcopy(BASE_CONFIG)
        manager = make_manager(config)
        manager._generate_vlessenc_pair = lambda: ('native.server', 'native.client')
        manager._write_server_json = lambda *args, **kwargs: None
        state = manager.set_vless_encryption(True)
        self.assertTrue(state['enabled'])
        self.assertEqual(state['transport'], 'xhttp')
        self.assertEqual(config['inbounds'][0]['settings']['decryption'], 'native.server')

    def test_selfsteal_updates_an_existing_legacy_settings_block(self):
        config = copy.deepcopy(BASE_CONFIG)
        stream = config['inbounds'][0]['streamSettings']
        del stream['method']
        stream['network'] = 'splithttp'
        stream['splithttpSettings'] = stream.pop('xhttpSettings')
        manager = make_manager(config)
        manager._write_server_json = lambda *args, **kwargs: None
        result = manager.apply_selfsteal('new.example', 'amnezia-nginx:443')
        self.assertEqual(stream['splithttpSettings']['host'], 'new.example')
        self.assertNotIn('xhttpSettings', stream)
        self.assertEqual(result['network'], 'xhttp')


if __name__ == '__main__':
    unittest.main()
