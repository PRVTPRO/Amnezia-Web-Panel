"""Subscription files: path/token handling and the push into the NGINX
mask html root."""
import asyncio
import base64
import urllib.parse
import json
import os
import re
import shutil
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch

from fastapi.testclient import TestClient

import app as panel
from managers.nginx_manager import NginxManager


def state():
    return {
        'servers': [
            dict(uid='mask', host='198.51.100.9', name='mask-node',
                 protocols={'nginx': {}}),
            dict(uid='node', host='198.51.100.1', protocols={'xray': {'port': 443}}),
        ],
        'users': [dict(id='u1', username='alice', role='admin')],
        'user_connections': [
            dict(id='c1', user_id='u1', server_id=1,
                 protocol='xray', client_id='peer-1'),
        ],
        'settings': {},
    }


# A wg-quick config as the AWG manager hands it out, with the classic
# obfuscation knobs a client looks for to tell AmneziaWG from WireGuard.
AWG_CONF = (
    "[Interface]\n"
    "PrivateKey = cHJpdmF0ZWtleQ==\n"
    "Address = 10.8.0.2/32\n"
    "DNS = 1.1.1.1\n"
    "MTU = 1280\n"
    "Jc = 3\nJmin = 10\nJmax = 30\nS1 = 15\nS2 = 18\n"
    "H1 = 1020325451\nH2 = 3288052141\nH3 = 1766607858\nH4 = 2528465083\n"
    "[Peer]\nPublicKey = cHVibGlja2V5\nPresharedKey = cHJlc2hhcmVka2V5\n"
    "AllowedIPs = 0.0.0.0/0\nEndpoint = entry.example:55424\n")


def mixed_state():
    """A user with an xray and an AmneziaWG connection on the same server."""
    data = state()
    data['servers'][1]['protocols'] = {'xray': {'port': 443},
                                       'awg': {'port': '55424'}}
    data['user_connections'].append(
        dict(id='c2', user_id='u1', server_id=1,
             protocol='awg', client_id='peer-awg'))
    return data


def opt_in(data):
    data['settings'] = {'subscription': {
        'enabled': True, 'server_uid': 'mask', 'path': 'sub', 'include_awg': True}}
    return data


def fake_manager(broken=()):
    """Answers like both managers: a link for xray, a config for AmneziaWG.
    A connection whose client is in ``broken`` fails the way the AmneziaWG
    manager does when it cannot rebuild a client."""
    manager = Mock()

    def get_client_config(protocol, client_id, host, port, public_port=None, **kwargs):
        if client_id in broken:
            raise RuntimeError(f'Client {client_id} not found')
        if protocol.startswith('xray'):
            return f'vless://{client_id}@entry:443?type=tcp#old-private-note'
        return AWG_CONF

    manager.get_client_config = Mock(side_effect=get_client_config)
    return manager


# What the panel reads from the WARP state for an instance: a push must hand
# exactly this to the AmneziaWG manager.
WARP_CTX = {'active': True, 'client_mtu': 1280, 'dns_via_warp': True}


class SubscriptionPathTests(unittest.TestCase):
    def test_path_normalization(self):
        self.assertEqual(panel.normalize_subscription_path('/Sub/'), 'sub')
        self.assertEqual(panel.normalize_subscription_path('a/b-c'), 'a/b-c')
        self.assertEqual(panel.normalize_subscription_path(''), 'sub')
        for bad in ('..', 'a b', 'SUB$', '/x/../y'):
            with self.assertRaises(ValueError):
                panel.normalize_subscription_path(bad)

    def test_settings_defaults(self):
        self.assertEqual(panel.subscription_settings({'settings': {}}),
                         {'enabled': False, 'server_uid': None, 'path': 'sub',
                          'name': '', 'include_awg': False,
                          'update_interval_hours': 6})
        # AmneziaWG is opt-in: nothing stored means off.
        self.assertFalse(panel.subscription_settings(state())['include_awg'])

    def test_update_interval_defaults_to_six_and_accepts_zero(self):
        data = state()
        data['settings'] = {'subscription': {'update_interval_hours': 0}}
        self.assertEqual(panel.subscription_settings(data)['update_interval_hours'], 0)
        data['settings']['subscription']['update_interval_hours'] = 12
        self.assertEqual(panel.subscription_settings(data)['update_interval_hours'], 12)
        for invalid in (None, True, -1, 8761, 1.5, 'garbage'):
            with self.subTest(invalid=invalid):
                data['settings']['subscription']['update_interval_hours'] = invalid
                self.assertEqual(
                    panel.subscription_settings(data)['update_interval_hours'], 6)

    def test_nginx_server_requires_an_nginx_protocol(self):
        data = state()
        self.assertIsNotNone(panel.subscription_nginx_server(
            data, {'enabled': True, 'server_uid': 'mask'}))
        self.assertIsNone(panel.subscription_nginx_server(
            data, {'enabled': True, 'server_uid': 'node'}))
        self.assertIsNone(panel.subscription_nginx_server(
            data, {'enabled': True, 'server_uid': 'gone'}))

    def test_legacy_index_settings_migrate_to_uid(self):
        # Pre-uid settings stored a list index: subscription_settings
        # resolves it to the server uid in-memory.
        data = state()
        data['settings'] = {'subscription': {
            'enabled': True, 'server_id': 0, 'path': 'sub'}}
        self.assertEqual(panel.subscription_settings(data)['server_uid'], 'mask')
        # An out-of-range legacy index resolves to None (no crash).
        data['settings']['subscription']['server_id'] = 99
        self.assertIsNone(panel.subscription_settings(data)['server_uid'])
        # A saved uid takes precedence over any legacy index.
        data['settings']['subscription']['server_uid'] = 'mask'
        data['settings']['subscription']['server_id'] = 1
        self.assertEqual(panel.subscription_settings(data)['server_uid'], 'mask')


class UserinfoTests(unittest.TestCase):
    def test_userinfo_fields(self):
        user = {'traffic_used': 450, 'traffic_limit': 700,
                'expiration_date': '2027-01-01T00:00:00'}
        value = panel._subscription_userinfo(user)
        self.assertIn('upload=0', value)
        self.assertIn('download=450', value)
        self.assertIn('total=700', value)
        self.assertIn('expire=', value)
        # expire is a unix timestamp parsed back to the same date
        expire = int(value.split('expire=')[1])
        import datetime as dt
        self.assertEqual(dt.datetime.fromtimestamp(expire).year, 2027)

    def test_userinfo_omits_missing_fields(self):
        self.assertEqual(panel._subscription_userinfo({}), 'upload=0')
        self.assertEqual(panel._subscription_userinfo({'traffic_used': 5}),
                         'upload=0; download=5')
        # limit 0 means unlimited: no total
        self.assertEqual(
            panel._subscription_userinfo({'traffic_used': 5, 'traffic_limit': 0}),
            'upload=0; download=5')
        # unparsable expiry is skipped
        self.assertEqual(
            panel._subscription_userinfo({'traffic_used': 5,
                                          'expiration_date': 'garbage'}),
            'upload=0; download=5')

    def test_nginx_quote_escapes_config_breakers(self):
        self.assertEqual(panel._nginx_quote('say "hi"'),
                         'say ' + chr(92) + '"hi' + chr(92) + '"')
        self.assertEqual(panel._nginx_quote('a' + chr(92) + 'b'),
                         'a' + chr(92) * 2 + 'b')

    def test_config_block_carries_per_token_userinfo(self):
        entries = [('t' * 32, 'upload=0; download=450; total=700')]
        block = panel._subscription_config_block('sub', 'My VPN', entries)
        self.assertIn('location = /sub/' + 't' * 32, block)
        self.assertIn('subscription-userinfo "upload=0; download=450; total=700"',
                      block)
        self.assertIn('profile-title "My VPN"', block)
        self.assertNotIn('if ($http_user_agent', block)
        self.assertIn('location = /sub/' + 't' * 32 + '.shadowrocket', block)
        self.assertEqual(block.count('try_files $uri =404;'), 2)
        self.assertIn('try_files $uri$panel_subscription_suffix =404;', block)
        self.assertIn('add_header Cache-Control "no-store" always;', block)
        self.assertEqual(block.count('add_header Vary "User-Agent" always;'), 1)
        # Unknown tokens use the same bare 404 as ordinary unknown pages.
        generic = block.split('location /sub/ {', 1)[1]
        self.assertNotIn('add_header', generic)
        self.assertNotIn('profile-title', generic)
        # Ordinary and Shadowrocket URLs are separate exact locations.
        self.assertEqual(block.count('location = /sub/'), 2)

    def test_config_entries_cover_users_with_tokens_and_targets(self):
        data = state()
        data['users'][0]['sub_token'] = 'a' * 32
        data['users'][0]['traffic_used'] = 450
        entries = panel._subscription_config_entries(data)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0][0], 'a' * 32)
        self.assertIn('download=450', entries[0][1])
        data['users'][0]['sub_token'] = 'not-a-valid-token'
        self.assertEqual(panel._subscription_config_entries(data), [])
        data['users'][0]['sub_token'] = 'a' * 32
        # a user without xray targets is not listed even with a token
        data['user_connections'] = []
        self.assertEqual(panel._subscription_config_entries(data), [])

    def test_config_block_carries_the_selected_update_interval(self):
        entries = [('t' * 32, 'upload=0')]
        for interval in (0, 12):
            with self.subTest(interval=interval):
                block = panel._subscription_config_block(
                    'sub', 'My VPN', entries, update_interval_hours=interval)
                header = f'add_header profile-update-interval "{interval}" always;'
                self.assertEqual(block.count(header), 2)


class SubscriptionTokenTests(unittest.TestCase):
    def test_token_is_minted_once_and_replaced_when_invalid(self):
        user = {'id': 'u1'}
        token = panel.ensure_subscription_token(user)
        self.assertRegex(token, r'^[0-9a-f]{32}$')
        self.assertEqual(panel.ensure_subscription_token(user), token)
        user['sub_token'] = 'garbage'
        self.assertRegex(panel.ensure_subscription_token(user), r'^[0-9a-f]{32}$')


class SubscriptionPushTests(unittest.TestCase):
    def setUp(self):
        self.data = state()
        self.uploads = []
        self.sudo = []

    def _ssh(self):
        ssh = Mock()
        ssh.upload_file_sudo = lambda content, path, mode=None: self.uploads.append((content, path))
        ssh.run_sudo_command = lambda *a, **k: (
            self.sudo.append(a[0] if a else '') or ('', '', 0))
        ssh.run_command = lambda *a, **k: ('', '', 0)
        return ssh

    def test_push_collects_links_and_writes_the_mask_file(self):
        user = self.data['users'][0]
        link_ssh = self._ssh()
        link_manager = Mock()
        link_manager.get_client_config = Mock(
            return_value='vless://peer-1@entry:443?type=tcp')
        ssh_factory = Mock(side_effect=lambda server: (
            link_ssh if server.get('uid') == 'node' else self._ssh()))
        with patch.object(panel, 'get_ssh', ssh_factory), \
             patch.object(panel, 'get_protocol_manager', return_value=link_manager), \
             patch.object(panel, 'protocol_public_endpoint',
                          return_value=('entry.example', None)), \
             patch.object(panel, 'xray_fp_kwargs', return_value={}):
            token, links, errors, unchanged = panel.push_user_subscription(
                self.data, user,
                {'enabled': True, 'server_uid': 'mask', 'path': 'sub'},
                self.data['servers'][0])

        self.assertEqual(links, 1)
        self.assertEqual(errors, [])
        self.assertFalse(unchanged)
        content, path = self.uploads[0]
        self.assertEqual(path, f"{NginxManager.HTML_DIR}/sub/{token}")
        decoded = base64.b64decode(content).decode()
        # The fragment carries "server · instance", not the admin's private
        # connection note.
        base, _, fragment = decoded.rpartition('#')
        self.assertEqual(base, 'vless://peer-1@entry:443?type=tcp')
        self.assertEqual(urllib.parse.unquote(fragment), '198.51.100.1 · Xray')
        self.assertTrue(any('mkdir -p' in cmd for cmd in self.sudo))
        self.assertEqual(len(self.uploads), 2)
        shadow_content, shadow_path = self.uploads[1]
        self.assertEqual(shadow_path, f"{NginxManager.HTML_DIR}/sub/{token}.shadowrocket")
        self.assertEqual(base64.b64decode(shadow_content).decode(), decoded)

    def test_push_gives_shadowrocket_a_base64_http2_naive_link(self):
        user = self.data['users'][0]
        self.data['servers'][1]['protocols']['naive'] = {
            'public_host': 'public.example'}
        self.data['user_connections'].append(
            dict(id='c2', user_id='u1', server_id=1,
                 protocol='naive', client_id='peer-naive'))
        ssh = self._ssh()
        manager = Mock()

        def config(protocol, client_id, host, port, **kwargs):
            if protocol == 'naive':
                return ('naive+https://alice:p%3Aa%2Fss%40word'
                        '@entry.example:443#old-note')
            return 'vless://peer-1@entry:443?type=tcp#old-note'

        manager.get_client_config = Mock(side_effect=config)
        with patch.object(panel, 'get_ssh', return_value=ssh), \
             patch.object(panel, 'get_protocol_manager', return_value=manager), \
             patch.object(panel, 'protocol_public_endpoint',
                          return_value=('entry.example', None)), \
             patch.object(panel, 'xray_fp_kwargs', return_value={}):
            token, links, errors, unchanged = panel.push_user_subscription(
                self.data, user,
                {'enabled': True, 'server_uid': 'mask', 'path': 'sub'},
                self.data['servers'][0])

        self.assertEqual((links, errors, unchanged), (2, [], False))
        self.assertEqual(len(self.uploads), 2)
        generic = base64.b64decode(self.uploads[0][0]).decode().split('\n')
        shadowrocket = base64.b64decode(self.uploads[1][0]).decode().split('\n')
        self.assertTrue(generic[0].startswith('vless://'))
        self.assertEqual(shadowrocket[0], generic[0])
        self.assertTrue(generic[1].startswith(
            'naive+https://alice:p%3Aa%2Fss%40word@entry.example:443#'))
        generic_naive = urllib.parse.urlsplit(generic[1])
        shadow_naive = urllib.parse.urlsplit(shadowrocket[1])
        self.assertEqual(shadow_naive.scheme, 'http2')
        self.assertNotIn('@', shadow_naive.netloc)
        encoded_authority = shadow_naive.netloc
        decoded_authority = base64.b64decode(
            encoded_authority + '=' * (-len(encoded_authority) % 4)).decode()
        self.assertEqual(decoded_authority, generic_naive.netloc)
        self.assertEqual(shadow_naive.fragment, generic_naive.fragment)
        shadow_query = urllib.parse.parse_qs(shadow_naive.query)
        self.assertEqual(shadow_query['padding'], ['1'])
        self.assertEqual(shadow_query['peer'], ['entry.example'])
        self.assertEqual(shadow_query['alpn'], ['h2,http/1.1'])
        self.assertEqual(generic_naive.query, '')
        self.assertEqual(self.uploads[0][1],
                         f"{NginxManager.HTML_DIR}/sub/{token}")
        self.assertEqual(self.uploads[1][1],
                         f"{NginxManager.HTML_DIR}/sub/{token}.shadowrocket")
        naive_call = manager.get_client_config.call_args_list[1]
        self.assertEqual(naive_call.args,
                         ('naive', 'peer-naive', 'entry.example', 443))
        self.assertEqual(naive_call.kwargs['public_host'], 'public.example')

    def test_push_uses_named_server_and_instance(self):
        user = self.data['users'][0]
        self.data['servers'][1]['name'] = 'Frankfurt'
        self.data['servers'][1]['protocols']['xray']['custom_name'] = 'VLESS+XHTTP+REALITY'
        ssh = self._ssh()
        manager = Mock()
        manager.get_client_config = Mock(
            return_value='vless://peer-1@entry:443?type=tcp#old-private-note')
        with patch.object(panel, 'get_ssh', return_value=ssh),              patch.object(panel, 'get_protocol_manager', return_value=manager),              patch.object(panel, 'protocol_public_endpoint',
                          return_value=('entry.example', None)),              patch.object(panel, 'xray_fp_kwargs', return_value={}):
            panel.push_user_subscription(
                self.data, user,
                {'enabled': True, 'server_uid': 'mask', 'path': 'sub'},
                self.data['servers'][0])
        content, _ = self.uploads[0]
        base, _, fragment = base64.b64decode(content).decode().rpartition('#')
        self.assertEqual(base, 'vless://peer-1@entry:443?type=tcp')
        self.assertEqual(urllib.parse.unquote(fragment), 'Frankfurt · VLESS+XHTTP+REALITY')

    def test_push_reports_entry_failure_when_no_links_were_collected(self):
        user = self.data['users'][0]
        ssh = self._ssh()
        manager = Mock()
        manager.get_client_config = Mock(side_effect=RuntimeError('ssh down'))
        with patch.object(panel, 'get_ssh', return_value=ssh), \
             patch.object(panel, 'get_protocol_manager', return_value=manager), \
             patch.object(panel, 'protocol_public_endpoint',
                          return_value=('entry.example', None)), \
             patch.object(panel, 'xray_fp_kwargs', return_value={}):
            with self.assertRaises(RuntimeError) as ctx:
                panel.push_user_subscription(
                    self.data, user,
                    {'enabled': True, 'server_uid': 'mask', 'path': 'sub'},
                    self.data['servers'][0])
        self.assertIn('198.51.100.1', str(ctx.exception))
        self.assertEqual(self.uploads, [])

    def test_push_leaves_amneziawg_out_unless_the_admin_opted_in(self):
        user = self.data['users'][0]
        self.data = mixed_state()
        manager = fake_manager()
        with patch.object(panel, 'get_ssh', return_value=self._ssh()), \
             patch.object(panel, 'get_protocol_manager', return_value=manager), \
             patch.object(panel, 'protocol_public_endpoint',
                          return_value=('entry.example', None)), \
             patch.object(panel, 'xray_fp_kwargs', return_value={}):
            panel.push_user_subscription(
                self.data, user,
                {'enabled': True, 'server_uid': 'mask', 'path': 'sub'},
                self.data['servers'][0])

        content, _ = self.uploads[0]
        self.assertEqual(base64.b64decode(content).decode().split('\n'),
                         ['vless://peer-1@entry:443?type=tcp#'
                          '198.51.100.1%20%C2%B7%20Xray'])
        # the AmneziaWG connection was never asked for
        self.assertEqual([c.args[0] for c in manager.get_client_config.call_args_list],
                         ['xray'])

    def test_push_carries_amneziawg_beside_vless_when_opted_in(self):
        user = self.data['users'][0]
        self.data = opt_in(mixed_state())
        manager = fake_manager()
        with patch.object(panel, 'get_ssh', return_value=self._ssh()), \
             patch.object(panel, 'get_protocol_manager', return_value=manager), \
             patch.object(panel, 'protocol_public_endpoint',
                          return_value=('entry.example', None)), \
             patch.object(panel, 'xray_fp_kwargs', return_value={}), \
             patch.object(panel, 'srv_warp_ctx', return_value=WARP_CTX):
            token, links, errors, unchanged = panel.push_user_subscription(
                self.data, user, panel.subscription_settings(self.data),
                self.data['servers'][0])

        self.assertEqual((links, errors, unchanged), (2, [], False))
        content, _ = self.uploads[0]
        xray_line, awg_line = base64.b64decode(content).decode().split('\n')
        self.assertTrue(xray_line.startswith('vless://'))
        self.assertEqual(awg_line,
                         panel.amneziawg_share_link(AWG_CONF, '198.51.100.1 · AmneziaWG'))
        # the config is asked for the way the panel hands it out to a user
        xray_call, awg_call = manager.get_client_config.call_args_list
        self.assertEqual(xray_call.args, ('xray', 'peer-1', 'entry.example', 443))
        self.assertEqual(xray_call.kwargs, {'public_port': None})
        self.assertEqual(awg_call.args, ('awg', 'peer-awg', 'entry.example', '55424'))

    def test_an_amneziawg_config_follows_the_instance_warp_link(self):
        user = self.data['users'][0]
        self.data = opt_in(mixed_state())
        manager = fake_manager()
        node = self.data['servers'][1]
        with patch.object(panel, 'get_ssh', return_value=self._ssh()), \
             patch.object(panel, 'get_protocol_manager', return_value=manager), \
             patch.object(panel, 'protocol_public_endpoint',
                          return_value=('entry.example', None)), \
             patch.object(panel, 'xray_fp_kwargs', return_value={}), \
             patch.object(panel, 'srv_warp_ctx',
                          return_value=WARP_CTX) as warp_ctx:
            panel.push_user_subscription(
                self.data, user, panel.subscription_settings(self.data),
                self.data['servers'][0])

        # Without the context the manager would rebuild the config with the
        # instance MTU and an IPv6 resolver, which a WARP-exit instance
        # cannot carry.
        warp_ctx.assert_called_once_with(node, 'awg')
        xray_call, awg_call = manager.get_client_config.call_args_list
        self.assertEqual(awg_call.kwargs, {'public_port': None, 'warp_ctx': WARP_CTX})
        # an xray link has no use for it
        self.assertNotIn('warp_ctx', xray_call.kwargs)

    def test_an_instance_without_a_stored_port_is_asked_on_the_awg_default(self):
        user = self.data['users'][0]
        self.data = opt_in(mixed_state())
        del self.data['servers'][1]['protocols']['awg']['port']
        manager = fake_manager()
        with patch.object(panel, 'get_ssh', return_value=self._ssh()), \
             patch.object(panel, 'get_protocol_manager', return_value=manager), \
             patch.object(panel, 'protocol_public_endpoint',
                          return_value=('entry.example', None)), \
             patch.object(panel, 'xray_fp_kwargs', return_value={}), \
             patch.object(panel, 'srv_warp_ctx', return_value=WARP_CTX):
            panel.push_user_subscription(
                self.data, user, panel.subscription_settings(self.data),
                self.data['servers'][0])

        # the port every other client-config endpoint falls back to
        awg_call = manager.get_client_config.call_args_list[1]
        self.assertEqual(awg_call.args, ('awg', 'peer-awg', 'entry.example', 55424))

    def test_a_connection_that_cannot_be_built_keeps_the_others(self):
        user = self.data['users'][0]
        self.data = opt_in(mixed_state())
        self.data['user_connections'].append(
            dict(id='c3', user_id='u1', server_id=1,
                 protocol='xray', client_id='peer-2'))
        # the AmneziaWG peer is gone from the server
        manager = fake_manager(broken={'peer-awg'})
        with patch.object(panel, 'get_ssh', return_value=self._ssh()), \
             patch.object(panel, 'get_protocol_manager', return_value=manager), \
             patch.object(panel, 'protocol_public_endpoint',
                          return_value=('entry.example', None)), \
             patch.object(panel, 'xray_fp_kwargs', return_value={}), \
             patch.object(panel, 'srv_warp_ctx', return_value=WARP_CTX):
            token, links, errors, unchanged = panel.push_user_subscription(
                self.data, user, panel.subscription_settings(self.data),
                self.data['servers'][0])

        self.assertEqual((links, unchanged), (2, False))
        self.assertEqual(errors, ['198.51.100.1: Client peer-awg not found'])
        content, _ = self.uploads[0]
        lines = base64.b64decode(content).decode().split('\n')
        self.assertEqual(len(lines), links)
        self.assertTrue(all(line.startswith('vless://') for line in lines))

    def test_an_amneziawg_link_survives_a_broken_xray_connection(self):
        user = self.data['users'][0]
        self.data = opt_in(mixed_state())
        manager = fake_manager(broken={'peer-1'})
        with patch.object(panel, 'get_ssh', return_value=self._ssh()), \
             patch.object(panel, 'get_protocol_manager', return_value=manager), \
             patch.object(panel, 'protocol_public_endpoint',
                          return_value=('entry.example', None)), \
             patch.object(panel, 'xray_fp_kwargs', return_value={}), \
             patch.object(panel, 'srv_warp_ctx', return_value=WARP_CTX):
            token, links, errors, unchanged = panel.push_user_subscription(
                self.data, user, panel.subscription_settings(self.data),
                self.data['servers'][0])

        self.assertEqual((links, unchanged), (1, False))
        self.assertEqual(errors, ['198.51.100.1: Client peer-1 not found'])
        content, _ = self.uploads[0]
        self.assertEqual(base64.b64decode(content).decode(),
                         panel.amneziawg_share_link(AWG_CONF, '198.51.100.1 · AmneziaWG'))

    def test_an_unreachable_server_is_reported_and_the_others_are_written(self):
        user = self.data['users'][0]
        self.data['servers'].append(
            dict(uid='node2', host='198.51.100.2', protocols={'xray': {'port': 443}}))
        self.data['user_connections'].append(
            dict(id='c2', user_id='u1', server_id=2,
                 protocol='xray', client_id='peer-2'))
        manager = Mock()
        manager.get_client_config = Mock(
            return_value='vless://peer-2@entry:443?type=tcp')

        def ssh_for(server):
            if server.get('uid') == 'node':
                raise OSError('ssh down')
            return self._ssh()
        with patch.object(panel, 'get_ssh', side_effect=ssh_for), \
             patch.object(panel, 'get_protocol_manager', return_value=manager), \
             patch.object(panel, 'protocol_public_endpoint',
                          return_value=('entry.example', None)), \
             patch.object(panel, 'xray_fp_kwargs', return_value={}):
            token, links, errors, unchanged = panel.push_user_subscription(
                self.data, user,
                {'enabled': True, 'server_uid': 'mask', 'path': 'sub'},
                self.data['servers'][0])

        self.assertEqual((links, unchanged), (1, False))
        self.assertEqual(errors, ['198.51.100.1: ssh down'])
        content, _ = self.uploads[0]
        self.assertIn(b'peer-2', base64.b64decode(content))

    def test_an_amneziawg_instance_keeps_its_own_name(self):
        user = self.data['users'][0]
        self.data = opt_in(mixed_state())
        self.data['servers'][1]['name'] = 'Frankfurt'
        self.data['servers'][1]['protocols']['awg']['custom_name'] = 'AWG 3.1'
        with patch.object(panel, 'get_ssh', return_value=self._ssh()), \
             patch.object(panel, 'get_protocol_manager', return_value=fake_manager()), \
             patch.object(panel, 'protocol_public_endpoint',
                          return_value=('entry.example', None)), \
             patch.object(panel, 'xray_fp_kwargs', return_value={}), \
             patch.object(panel, 'srv_warp_ctx', return_value=WARP_CTX):
            panel.push_user_subscription(
                self.data, user, panel.subscription_settings(self.data),
                self.data['servers'][0])
        content, _ = self.uploads[0]
        awg_line = base64.b64decode(content).decode().split('\n')[1]
        self.assertEqual(awg_line, panel.amneziawg_share_link(AWG_CONF, 'Frankfurt · AWG 3.1'))


class SubscriptionConfigTests(unittest.TestCase):
    def _base_config(self):
        return NginxManager(Mock())._build_ssl_config('d.example', 443)

    def test_inject_replace_and_remove_are_idempotent(self):
        base = self._base_config()
        entries = [('t' * 32, 'upload=0')]
        injected = panel._apply_subscription_config_text(
            base, 'sub', 'My VPN', entries=entries)
        self.assertIn('location /sub/', injected)
        self.assertIn('map $http_user_agent $panel_subscription_suffix {', injected)
        self.assertIn('~*Shadowrocket ".shadowrocket";', injected)
        self.assertLess(injected.index('map $http_user_agent'),
                        injected.index('server {'))
        self.assertNotIn('if ($http_user_agent', injected)
        self.assertIn('add_header profile-title "My VPN" always;', injected)
        self.assertIn('profile-update-interval "6"', injected)
        self.assertEqual(injected.count('server_tokens off;'), 2)
        self.assertEqual(panel._apply_subscription_config_text(
            injected, 'sub', 'My VPN', entries=entries), injected)

        replaced = panel._apply_subscription_config_text(
            injected, 'sub2', panel._subscription_profile_title('Другое имя'),
            entries=entries)
        self.assertNotIn('location /sub/', replaced)
        self.assertIn('location /sub2/', replaced)
        title = 'profile-title "base64:'
        self.assertIn(title, replaced)
        import base64 as b64
        encoded = replaced.split(title, 1)[1].split('"', 1)[0]
        self.assertEqual(b64.b64decode(encoded).decode(), 'Другое имя')

        removed = panel._apply_subscription_config_text(replaced, remove=True)
        self.assertNotIn('panel subscription (managed)', removed)
        self.assertNotIn('panel subscription client map (managed)', removed)
        self.assertNotIn('$panel_subscription_suffix', removed)
        self.assertEqual(removed, base)

    def test_ordinary_url_selects_the_shadowrocket_naive_payload(self):
        token = 'a' * 32
        injected = panel._apply_subscription_config_text(
            self._base_config(), 'sub', 'My VPN',
            entries=[(token, 'upload=0')])
        ordinary = injected.split(
            f'location = /sub/{token} ' + '{', 1)[1].split('}', 1)[0]
        shadowrocket = injected.split(
            f'location = /sub/{token}.shadowrocket ' + '{', 1)[1].split('}', 1)[0]
        generic = injected.split('location /sub/ {', 1)[1]
        self.assertIn('try_files $uri$panel_subscription_suffix =404;', ordinary)
        self.assertIn('add_header Vary "User-Agent" always;', ordinary)
        self.assertIn('try_files $uri =404;', shadowrocket)
        self.assertNotIn('$panel_subscription_suffix', shadowrocket)
        self.assertNotIn('$panel_subscription_suffix', generic)
        self.assertNotIn('add_header', generic)

    def test_injection_replaces_the_update_interval(self):
        entries = [('t' * 32, 'upload=0')]
        injected = panel._apply_subscription_config_text(
            self._base_config(), 'sub', 'My VPN', entries=entries,
            update_interval_hours=0)
        self.assertEqual(injected.count('profile-update-interval "0"'), 2)
        replaced = panel._apply_subscription_config_text(
            injected, 'sub', 'My VPN', entries=entries, update_interval_hours=12)
        self.assertNotIn('profile-update-interval "0"', replaced)
        self.assertEqual(replaced.count('profile-update-interval "12"'), 2)

    def test_existing_mask_is_hardened_without_spa_fallback(self):
        legacy = self._base_config().replace(
            'server_tokens off;', 'server_tokens on;').replace(
            'try_files $uri $uri/ =404;', 'try_files $uri $uri/ /index.html;')
        hardened = panel._apply_subscription_config_text(
            legacy, 'sub', 'My VPN', entries=[('t' * 32, 'upload=0')])
        self.assertNotIn('server_tokens on;', hardened)
        self.assertNotIn('/index.html;', hardened)
        self.assertEqual(hardened.count('server_tokens off;'), 2)
        generic = hardened.split('location /sub/ {', 1)[1]
        self.assertNotIn('add_header', generic)
        self.assertIn('try_files $uri =404;', generic)

    def test_injection_targets_the_last_server_block(self):
        injected = panel._apply_subscription_config_text(
            self._base_config(), 'sub', 'My VPN')
        # The managed location must live inside the 443 server block
        # (after its location /), not after the final brace.
        self.assertLess(injected.index('location /sub/'),
                        injected.rindex('try_files $uri $uri/ =404;') + 200)
        self.assertTrue(injected.rstrip().endswith('}'))


class FakeBatch:
    """Batch contract double; wire-level behavior is tested separately."""
    def __init__(self, case):
        self.case = case
        self.changed = 0

    def stage(self, token, payload, shadowrocket_payload):
        root = f'{NginxManager.HTML_DIR}/sub'
        files = {token: payload, token + '.shadowrocket': shadowrocket_payload}
        unchanged = all(self.case.files.get(name) == content
                        for name, content in files.items())
        for name, content in files.items():
            if self.case.files.get(name) != content:
                self.case.uploads.append((content, f'{root}/{name}'))
                self.case.files[name] = content
                self.changed += 1
        return unchanged

    def commit(self, valid_tokens=None):
        removed = 0
        if valid_tokens is not None:
            for name in list(self.case.files):
                token = name.removesuffix('.shadowrocket')
                if token not in valid_tokens:
                    self.case.sudo.append(f'rm -f {NginxManager.HTML_DIR}/sub/{name}')
                    del self.case.files[name]
                    removed += 1
        changed, self.changed = self.changed, 0
        return {'changed': changed, 'removed': removed}


class QueuedSubscriptionBuildTests(unittest.TestCase):
    def setUp(self):
        self.data = opt_in(state())
        self.files, self.uploads, self.sudo = {}, [], []
        self.ssh = Mock()
        self.ssh.run_sudo_command.return_value = ('', '', 0)
        self.ssh.upload_file_sudo.side_effect = lambda content, path, mode: self.files.update(
            {Path(path).name: content})
        self.jobs = {'job': {'status': 'queued'}}
        self.req = SimpleNamespace()
        for name, value in (
                ('_SUBSCRIPTION_PUSH_JOBS', self.jobs),
                ('_subscription_monitor_settings', ''), ('_subscription_monitor_users', {}),
                ('_subscription_last_full', 0.0),
                ('_check_admin', Mock(return_value={'role': 'admin'})),
                ('_require_admin_strict', Mock(return_value={'role': 'admin'})),
                ('load_data', lambda: deepcopy(self.data)),
                ('save_data', lambda data: setattr(self, 'data', deepcopy(data))),
                ('get_ssh', Mock(return_value=self.ssh)),
                ('_open_subscription_batch', lambda *args: (self.ssh, FakeBatch(self))),
                ('_apply_subscription_config', Mock()),
                ('_subscription_mask_domain', Mock(return_value='mask.example')),
                ('_subscription_connection_link', Mock(return_value='vless://ok'))):
            patcher = patch.object(panel, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def _queued(self, source, finish_previous):
        # Complete the preceding operation exactly at lock handoff, without sleeps.
        real_lock = panel._SUBSCRIPTION_BUILD_LOCK
        lock = MagicMock()

        def acquire(*args, **kwargs):
            with patch.object(panel, '_SUBSCRIPTION_BUILD_LOCK', real_lock):
                finish_previous()
            return True

        lock.__enter__.side_effect = lock.acquire.side_effect = acquire
        with patch.object(panel, '_SUBSCRIPTION_BUILD_LOCK', lock):
            if source == 'manual':
                result = panel.api_subscription_push(self.req)
            elif source == 'background':
                panel._run_subscription_push_job('job')
                result = self.jobs['job']
            elif source == 'settings':
                result = panel.api_subscription_settings_save(self.req, panel.SubscriptionSettingsRequest(
                    enabled=True, server_uid='mask', name='Queued'))
            else:
                result = panel._subscription_monitor_pass(now=4000)
        self.assertEqual(lock.__enter__.call_count + lock.acquire.call_count, 1)
        return result

    def _check_token_handoff(self, reset):
        old, issued = 'a' * 32, 'b' * 32
        for source in ('manual', 'background', 'settings', 'monitor'):
            with self.subTest(source=source), \
                 patch.object(panel.secrets, 'token_hex', side_effect=[issued, 'c' * 32]):
                self.data = opt_in(state())
                self.files.clear()
                names_at_handoff = []
                if reset:
                    self.data['users'][0]['sub_token'] = old

                def finish_previous():
                    names_at_handoff.append(panel.subscription_settings(self.data)['name'])
                    handler = panel.api_subscription_reset if reset else panel.api_user_subscription_rebuild
                    self.assertEqual(handler(self.req, 'u1')['status'], 'success')
                    self.assertEqual(set(self.files), {issued, issued + '.shadowrocket'})

                result = self._queued(source, finish_previous)
                self.assertEqual(result['status'], 'success')
                self.assertEqual(names_at_handoff, [''])
                self.assertEqual(self.data['users'][0]['sub_token'], issued)
                self.assertEqual(set(self.files), {issued, issued + '.shadowrocket'})
                if source == 'settings':
                    self.assertEqual(panel.subscription_settings(self.data)['name'], 'Queued')

    def test_queued_full_build_keeps_first_issued_files(self):
        self._check_token_handoff(reset=False)

    def test_queued_full_build_does_not_republish_reset_token(self):
        self._check_token_handoff(reset=True)

    def test_queued_full_build_rechecks_enabled_before_remote_access(self):
        for source in ('manual', 'background', 'monitor'):
            with self.subTest(source=source):
                panel._subscription_mask_domain.reset_mock()
                panel.get_ssh.reset_mock()
                settings = self.data['settings']['subscription']
                settings['enabled'] = True
                result = self._queued(source, lambda: settings.update(enabled=False))
                panel._subscription_mask_domain.assert_not_called()
                panel.get_ssh.assert_not_called()
                if source == 'manual':
                    self.assertEqual(result.status_code, 409)
                else:
                    self.assertEqual(result['status'], 'failed' if source == 'background' else 'disabled')


class AutoPushTests(unittest.TestCase):
    def setUp(self):
        self.data = state()
        self.uploads = []
        self.saved = []
        self.sudo = []
        self.files = {}
        self.ssh = Mock()
        self.ssh.upload_file_sudo = lambda content, path, mode=None: self.uploads.append((content, path))
        self.ssh.run_sudo_command = lambda *a, **k: (
            self.sudo.append(a[0] if a else '') or ('', '', 0))
        self.ssh.run_command = lambda *a, **k: ('', '', 0)
        for target, replacement in (
                ('_open_subscription_batch', lambda *a: (self.ssh, FakeBatch(self))),
                ('_persist_subscription_results',
                 lambda results: self.saved.append(results) or len(results)),
                ('_apply_subscription_config', Mock(return_value=True))):
            patcher = patch.object(panel, target, replacement)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_auto_push_writes_file_and_caches_the_url(self):
        self.data['settings'] = {'subscription': {
            'enabled': True, 'server_uid': 'mask', 'path': 'sub'}}
        manager = Mock()
        manager.get_client_config = Mock(
            return_value='vless://peer-1@entry:443?type=tcp')
        with patch.object(panel, 'get_ssh', return_value=self.ssh),              patch.object(panel, 'get_protocol_manager', return_value=manager),              patch.object(panel, 'protocol_public_endpoint',
                          return_value=('entry.example', None)),              patch.object(panel, 'xray_fp_kwargs', return_value={}),              patch.object(panel, '_subscription_mask_domain',
                          return_value='mask.example'),              patch.object(panel, 'save_data',
                          Mock(side_effect=lambda d: self.saved.append(d))):
            panel.auto_push_subscriptions(self.data, ['u1'])

        self.assertIn('https://mask.example/sub/', self.data['users'][0]['sub_url'])
        self.assertTrue(self.saved)
        content, _ = self.uploads[0]
        self.assertIn('peer-1', base64.b64decode(content).decode())

    def test_user_rebuild_preserves_token_and_other_files(self):
        self.data['settings']['subscription'] = {'enabled': True, 'server_uid': 'mask'}
        token = 'a' * 32
        self.data['users'][0]['sub_token'] = token
        self.files['b' * 32] = 'unrelated'
        with patch.object(panel, '_require_admin_strict', return_value={'role': 'admin'}), \
             patch.object(panel, 'load_data', return_value=self.data), \
             patch.object(panel, 'get_ssh', return_value=self.ssh), \
             patch.object(panel, '_subscription_mask_domain', return_value='mask.example'), \
             patch.object(panel, '_subscription_connection_link', return_value='vless://example'):
            result = panel.api_user_subscription_rebuild(SimpleNamespace(), 'u1')
        self.assertEqual(result['url'], 'https://mask.example/sub/' + token)
        self.assertEqual(set(self.files), {'b' * 32, token, token + '.shadowrocket'})
        self.assertEqual(self.files['b' * 32], 'unrelated')
        self.assertEqual(self.saved[0][0]['original_token'], token)

    def test_auto_push_reports_partial_when_an_eligible_config_is_missing(self):
        data = opt_in(mixed_state())
        with patch.object(panel, 'get_ssh', return_value=self.ssh), \
             patch.object(panel, '_subscription_mask_domain', return_value='mask.example'), \
             patch.object(panel, '_subscription_connection_link',
                          side_effect=['vless://example', None]):
            result = panel.auto_push_subscriptions(data, ['u1'])
        self.assertEqual(result['failed_users'], [])
        self.assertEqual(result['partial_users'], ['u1'])
        self.assertEqual(base64.b64decode(self.uploads[0][0]), b'vless://example')

    def test_auto_push_skips_identical_files_and_clears_dead_urls(self):
        self.data['settings'] = {'subscription': {
            'enabled': True, 'server_uid': 'mask', 'path': 'sub'}}
        manager = Mock()
        manager.get_client_config = Mock(
            return_value='vless://peer-1@entry:443?type=tcp')
        self.data['users'][0]['sub_url'] = 'https://mask.example/sub/old'

        def cat(command, **kwargs):
            # First read: nothing there yet; later reads: the pushed content.
            if 'cat' in command and self.uploads:
                return (self.uploads[-1][0], '', 0)
            return ('', '', 0)
        self.ssh.run_sudo_command = lambda *a, **k: (
            self.sudo.append(a[0] if a else '') or cat(*a, **k))

        with patch.object(panel, 'get_ssh', return_value=self.ssh),              patch.object(panel, 'get_protocol_manager', return_value=manager),              patch.object(panel, 'protocol_public_endpoint',
                          return_value=('entry.example', None)),              patch.object(panel, 'xray_fp_kwargs', return_value={}),              patch.object(panel, '_subscription_mask_domain',
                          return_value='mask.example'),              patch.object(panel, 'save_data', Mock()):
            panel.auto_push_subscriptions(self.data, ['u1'])
            first_write = len(self.uploads)
            self.assertTrue(self.data['users'][0]['sub_url'].startswith('https://'))
            panel.auto_push_subscriptions(self.data, ['u1'])
            self.assertEqual(len(self.uploads), first_write)  # unchanged: no rewrite

            # All xray connections are gone: the cached URL must clear.
            self.data['user_connections'] = []
            panel.auto_push_subscriptions(self.data, ['u1'])
        self.assertIsNone(self.data['users'][0].get('sub_url'))


    def test_manual_push_does_not_hide_an_nginx_config_failure(self):
        self.data = opt_in(self.data)
        manager = Mock()
        manager.get_client_config.return_value = 'vless://peer-1@entry:443'
        with patch.object(panel, 'load_data', return_value=self.data), \
             patch.object(panel, 'get_ssh', return_value=self.ssh), \
             patch.object(panel, 'get_protocol_manager', return_value=manager), \
             patch.object(panel, '_subscription_mask_domain',
                          return_value='mask.example'), \
             patch.object(panel, '_apply_subscription_config',
                          side_effect=RuntimeError('nginx rejected the config')):
            with self.assertRaisesRegex(RuntimeError,
                                        'nginx rejected the config'):
                panel.push_all_subscriptions()

    def test_auto_push_is_silent_when_disabled(self):
        self.data['settings'] = {'subscription': {
            'enabled': False, 'server_uid': 'mask', 'path': 'sub'}}
        self.data['users'][0]['sub_url'] = 'https://mask.example/sub/keep'
        # Any SSH or data write attempt while disabled is a test failure.
        self.ssh.upload_file_sudo = Mock(side_effect=AssertionError('ssh write'))
        self.ssh.run_sudo_command = Mock(side_effect=AssertionError('ssh cmd'))
        self.ssh.connect = Mock(side_effect=AssertionError('ssh connect'))
        save = Mock(side_effect=AssertionError('save_data'))
        with patch.object(panel, 'get_ssh', return_value=self.ssh),              patch.object(panel, 'save_data', save):
            panel.auto_push_subscriptions(self.data, ['u1'])
        self.assertEqual(self.uploads, [])
        self.assertEqual(self.data['users'][0]['sub_url'],
                         'https://mask.example/sub/keep')

    def test_an_amneziawg_only_user_is_served_once_the_admin_opts_in(self):
        self.data = opt_in(mixed_state())
        self.data['settings']['subscription']['include_awg'] = False
        self.data['user_connections'] = [
            c for c in self.data['user_connections'] if c['protocol'] == 'awg']
        self.data['users'][0]['sub_url'] = 'https://mask.example/sub/old'
        manager = fake_manager()
        with patch.object(panel, 'get_ssh', return_value=self.ssh), \
             patch.object(panel, 'get_protocol_manager', return_value=manager), \
             patch.object(panel, 'save_data', Mock()):
            # off: nothing to serve, and the cached URL clears
            panel.auto_push_subscriptions(self.data, ['u1'])
        self.assertEqual(self.uploads, [])
        self.assertIsNone(self.data['users'][0].get('sub_url'))

        self.data['settings']['subscription']['include_awg'] = True
        with patch.object(panel, 'get_ssh', return_value=self.ssh), \
             patch.object(panel, 'get_protocol_manager', return_value=manager), \
             patch.object(panel, 'srv_warp_ctx', return_value=WARP_CTX), \
             patch.object(panel, '_subscription_mask_domain',
                          return_value='mask.example'), \
             patch.object(panel, 'save_data', Mock()):
            panel.auto_push_subscriptions(self.data, ['u1'])
        self.assertEqual(len(self.uploads), 2)
        self.assertTrue(self.data['users'][0]['sub_url']
                        .startswith('https://mask.example/sub/'))
        self.assertIn('amneziawg://', base64.b64decode(self.uploads[0][0]).decode())

    def test_turning_the_option_off_retires_the_amneziawg_only_users_file(self):
        self.data = mixed_state()
        self.data['user_connections'] = [
            c for c in self.data['user_connections'] if c['protocol'] == 'awg']
        user = self.data['users'][0]
        # a real token: the prune only removes files named like one
        token = panel.ensure_subscription_token(user)
        user['sub_url'] = f'https://mask.example/sub/{token}'
        self.files[token] = 'b2xk'
        self.files[token + '.shadowrocket'] = 'b2xk'
        self.data['settings'] = {'subscription': {
            'enabled': True, 'server_uid': 'mask', 'path': 'sub',
            'include_awg': False}}

        def ls(command, **kwargs):
            # the mask still holds the file from when the option was on
            if command.startswith('ls -1'):
                return (token + '\n', '', 0)
            return ('', '', 0)
        self.ssh.run_sudo_command = lambda *a, **k: (
            self.sudo.append(a[0] if a else '') or ls(*a, **k))
        with patch.object(panel, 'load_data', return_value=self.data), \
             patch.object(panel, 'get_ssh', return_value=self.ssh), \
             patch.object(panel, 'get_protocol_manager', return_value=fake_manager()), \
             patch.object(panel, '_subscription_mask_domain',
                          return_value='mask.example'), \
             patch.object(panel, '_apply_subscription_config', return_value=True):
            outcome = panel.push_all_subscriptions()

        self.assertEqual(outcome['pushed'], [])
        self.assertEqual(self.uploads, [])
        self.assertIsNone(user.get('sub_url'))
        self.assertTrue(any('rm -f' in cmd and token in cmd for cmd in self.sudo))

    def test_prune_removes_only_stale_generic_and_shadowrocket_files(self):
        valid = 'a' * 32
        stale = 'b' * 32
        names = [valid, valid + '.shadowrocket', stale,
                 stale + '.shadowrocket', 'index.html']

        def ls(command, **kwargs):
            if command.startswith('ls -1'):
                return ('\n'.join(names), '', 0)
            return ('', '', 0)

        self.ssh.run_sudo_command = lambda *a, **k: (
            self.sudo.append(a[0] if a else '') or ls(*a, **k))
        with patch.object(panel, 'get_ssh', return_value=self.ssh):
            panel._subscription_prune_stale_files(
                self.data, self.data['servers'][0], {'path': 'sub'}, {valid})
        removed = [cmd for cmd in self.sudo if cmd.startswith('rm -f')]
        self.assertEqual(len(removed), 2)
        self.assertTrue(any(cmd.endswith('/' + stale) for cmd in removed))
        self.assertTrue(any(cmd.endswith('/' + stale + '.shadowrocket')
                            for cmd in removed))
        self.assertFalse(any(valid in cmd for cmd in removed))

    def test_token_reset_cleanup_removes_both_representations(self):
        token = 'c' * 32
        with patch.object(panel, 'get_ssh', return_value=self.ssh):
            panel._remove_subscription_files(
                self.data['servers'][0], {'path': 'sub'}, token)
        remove = next(cmd for cmd in self.sudo if cmd.startswith('rm -f'))
        self.assertIn('/' + token + ' ', remove)
        self.assertIn('/' + token + '.shadowrocket', remove)


class SubscriptionEndpointsTests(unittest.TestCase):
    def request(self):
        return SimpleNamespace(cookies={}, headers={})

    def test_settings_save_rejects_a_server_without_nginx(self):
        with patch.object(panel, 'load_data', return_value=state()), \
             patch.object(panel, '_check_admin', lambda request: True):
            result = panel.api_subscription_settings_save(
                self.request(),
                panel.SubscriptionSettingsRequest(enabled=True, server_uid='node',
                                                  path='sub'))
        self.assertEqual(result.status_code, 400)
        self.assertIn('NGINX', json.loads(result.body)['error'])

    def test_settings_save_rejects_a_bad_path(self):
        with patch.object(panel, 'load_data', return_value=state()), \
             patch.object(panel, '_check_admin', lambda request: True):
            result = panel.api_subscription_settings_save(
                self.request(),
                panel.SubscriptionSettingsRequest(enabled=False, path='a b'))
        self.assertEqual(result.status_code, 400)

    def test_users_list_carries_the_cached_sub_url(self):
        data = state()
        data['settings'] = {'subscription': {
            'enabled': True, 'server_uid': 'mask', 'path': 'sub'}}
        data['users'][0]['sub_token'] = 'a' * 32
        data['users'][0]['sub_url'] = 'https://mask.example/sub/' + 'a' * 32
        with patch.object(panel, 'load_data', return_value=data), \
             patch.object(panel, '_check_admin', return_value={'role': 'admin'}):
            result = panel.api_list_users(self.request(), search='', page=1, size=10)
        self.assertEqual(result['users'][0]['sub_url'],
                         'https://mask.example/sub/' + 'a' * 32)
        self.assertTrue(result['users'][0]['can_rebuild_subscription'])

    def test_host_switch_hides_old_url_until_rebuild_succeeds(self):
        data = opt_in(state())
        data['servers'].append(dict(uid='new', host='198.51.100.10', protocols={'nginx': {}}))
        token = 'a' * 32
        data['users'][0].update(sub_token=token, sub_url='https://mask.example/sub/' + token)
        snapshots = [data]
        batch = Mock()
        batch.commit.return_value = {'changed': 0, 'removed': 0}
        req = panel.SubscriptionSettingsRequest(enabled=True, server_uid='new', path='sub')
        with patch.object(panel, '_check_admin', return_value={'role': 'admin'}), \
             patch.object(panel, 'load_data', side_effect=lambda: deepcopy(snapshots[-1])), \
             patch.object(panel, 'save_data', side_effect=lambda d: snapshots.append(deepcopy(d))), \
             patch.object(panel, 'get_ssh', return_value=Mock()), \
             patch.object(panel, '_open_subscription_batch', return_value=(Mock(), batch)), \
             patch.object(panel, '_apply_subscription_config'), \
             patch.object(panel, '_subscription_mask_domain', return_value='new.example'), \
             patch.object(panel, '_subscription_connection_link', side_effect=[None, 'vless://ok']):
            failed = panel.api_subscription_settings_save(self.request(), req)
            self.assertTrue(failed['errors'])
            row = panel.api_list_users(self.request())['users'][0]
            self.assertTrue(row['can_rebuild_subscription'])
            self.assertIsNone(row['sub_url'])
            self.assertIsNone(snapshots[1]['users'][0].get('sub_url'))
            retry = panel.api_subscription_settings_save(self.request(), req)
            self.assertEqual(retry['errors'], [])
            row = panel.api_list_users(self.request())['users'][0]
            self.assertEqual(row['sub_url'], 'https://new.example/sub/' + token)

    def test_in_flight_push_cannot_restore_previous_hosts_url(self):
        old = opt_in(state())
        token = 'a' * 32
        old['users'][0]['sub_token'] = token
        latest = deepcopy(old)
        latest['servers'][0]['uid'] = 'new'
        latest['settings']['subscription']['server_uid'] = 'new'
        latest['users'][0]['sub_url'] = 'https://new.example/sub/' + token
        batch = Mock()
        batch.commit.return_value = {'changed': 0, 'removed': 0}
        for push, args in ((panel.auto_push_subscriptions, (deepcopy(old),)),
                           (panel.push_all_subscriptions, ())):
            with self.subTest(push=push.__name__), \
                 patch.object(panel, 'load_data', side_effect=[deepcopy(old), deepcopy(latest)]), \
                 patch.object(panel, 'save_data') as save, \
                 patch.object(panel, 'get_ssh', return_value=Mock()), \
                 patch.object(panel, '_open_subscription_batch', return_value=(Mock(), batch)), \
                 patch.object(panel, '_apply_subscription_config'), \
                 patch.object(panel, '_subscription_mask_domain', return_value='mask.example'), \
                 patch.object(panel, '_subscription_connection_link', return_value='vless://ok'):
                result = push(*args)
                self.assertEqual(result['domain'], 'mask.example')
                save.assert_not_called()

    def test_subscription_controls_require_admin_and_eligible_connection(self):
        for role, enabled, protocol in [('support', True, 'xray'), ('admin', False, 'xray'),
                                        ('admin', True, 'awg')]:
            with self.subTest(role=role, enabled=enabled, protocol=protocol):
                data = state()
                data['settings']['subscription'] = {'enabled': enabled, 'server_uid': 'mask'}
                data['users'][0]['sub_token'] = 'a' * 32
                data['users'][0]['sub_url'] = 'https://mask.example/sub/' + 'a' * 32
                data['user_connections'][0]['protocol'] = protocol
                with patch.object(panel, 'load_data', return_value=data), \
                     patch.object(panel, '_check_admin', return_value={'role': role}), \
                     patch.object(panel, 'get_ssh') as ssh:
                    row = panel.api_list_users(self.request())['users'][0]
                self.assertIsNone(row['sub_url'])
                self.assertFalse(row['can_rebuild_subscription'])
                ssh.assert_not_called()

    def test_users_list_does_not_distribute_an_obsolete_url(self):
        data = state()
        data['settings']['subscription'] = {'enabled': True, 'server_uid': 'mask', 'path': 'new'}
        user = data['users'][0]
        user['sub_token'] = 'a' * 32
        for stale in ('https://mask.example/old/' + user['sub_token'],
                      'https://mask.example/new/' + 'b' * 32, 'not a URL'):
            user['sub_url'] = stale
            with patch.object(panel, 'load_data', return_value=data), \
                 patch.object(panel, '_check_admin', return_value={'role': 'admin'}):
                row = panel.api_list_users(self.request())['users'][0]
            self.assertTrue(row['can_rebuild_subscription'])
            self.assertIsNone(row['sub_url'])

    def test_rebuild_refuses_unauthorized_disabled_and_missing_targets(self):
        data = state()
        req = SimpleNamespace(headers={'host': 'localhost'}, client=None, base_url='http://localhost/')
        with patch.object(panel, 'load_data', return_value=data), \
             patch.object(panel, '_check_admin', return_value={'role': 'support'}) as auth, \
             patch.object(panel, '_auto_push_subscriptions_locked') as push:
            def status(uid='u1'):
                return panel.api_user_subscription_rebuild(req, uid).status_code
            self.assertEqual(status(), 403)
            auth.return_value = {'role': 'admin'}
            req.headers['origin'] = 'https://other.example'
            self.assertEqual(status(), 403)
            req.headers.pop('origin')
            self.assertEqual(status(), 409)
            data['settings']['subscription'] = {'enabled': True, 'server_uid': 'mask'}
            self.assertEqual(status('unknown'), 404)
            data['user_connections'] = []
            self.assertEqual(status(), 409)
            push.assert_not_called()

    def test_rebuild_and_reset_refuse_to_race_a_subscription_build(self):
        with panel._SUBSCRIPTION_BUILD_LOCK, \
             patch.object(panel, '_require_admin_strict', return_value={'role': 'admin'}), \
             patch.object(panel, '_check_admin', return_value={'role': 'admin'}), \
             patch.object(panel, 'load_data', return_value=opt_in(state())) as load, \
             patch.object(panel, '_remove_subscription_files') as remove, \
             patch.object(panel, 'push_user_subscription', side_effect=RuntimeError('unexpected write')):
            for handler in (panel.api_user_subscription_rebuild, panel.api_subscription_reset):
                with self.subTest(handler=handler.__name__):
                    response = handler(self.request(), 'u1')
                    self.assertEqual(response.status_code, 409)
                    self.assertEqual(json.loads(response.body)['code'], 'busy')
            load.assert_not_called()
            remove.assert_not_called()

    def test_rebuild_never_reports_stale_cache_as_success(self):
        data = state()
        data['settings']['subscription'] = {'enabled': True, 'server_uid': 'mask'}
        data['users'][0].update(sub_token='a' * 32, sub_url='https://mask.example/sub/old')
        with patch.object(panel, 'load_data', return_value=data), \
             patch.object(panel, '_require_admin_strict', return_value={'role': 'admin'}), \
             patch.object(panel, '_auto_push_subscriptions_locked') as push:
            for outcome, status in [({'status': 'error'}, 502),
                                    ({'status': 'success', 'failed_users': ['u1']}, 502),
                                    ({'status': 'success', 'domain': 'mask.example'}, 409)]:
                push.return_value = outcome
                response = panel.api_user_subscription_rebuild(self.request(), 'u1')
                self.assertEqual(response.status_code, status)
                self.assertNotIn(b'https://', response.body)
                push.assert_called_with(data, ['u1'])

    def test_server_scope_add_triggers_the_subscription_push(self):
        # Adding a connection from the server card
        # (/api/servers/{id}/connections/add) must refresh the owner's
        # subscription file just like the users-page endpoint does.
        data = state()
        data['settings'] = {'subscription': {
            'enabled': True, 'server_id': 0, 'path': 'sub'}}
        data['users'][0]['sub_url'] = 'https://mask.example/sub/tok'
        pushed = []
        manager = Mock()
        manager.add_client.return_value = {'client_id': 'peer-new',
                                           'config': 'vless://peer-new'}
        with patch.object(panel, 'load_data', return_value=data), \
             patch.object(panel, '_check_admin', lambda request: True), \
             patch.object(panel, 'get_ssh', return_value=Mock()), \
             patch.object(panel, 'get_protocol_manager', return_value=manager), \
             patch.object(panel, 'save_data', Mock()), \
             patch.object(panel, 'auto_push_subscriptions',
                          Mock(side_effect=lambda d, ids: pushed.append(list(ids)))):
            result = asyncio.run(panel.api_add_connection(
                self.request(), 1,
                panel.AddConnectionRequest(protocol='xray', name='phone',
                                           user_id='u1')))
        self.assertIn('config', result)
        self.assertEqual(pushed, [['u1']])

    def test_server_scope_add_without_a_user_does_not_push(self):
        # An unowned connection has no subscription to refresh.
        data = state()
        data['settings'] = {'subscription': {
            'enabled': True, 'server_id': 0, 'path': 'sub'}}
        pushed = []
        manager = Mock()
        manager.add_client.return_value = {'client_id': 'peer-new',
                                           'config': 'vless://peer-new'}
        with patch.object(panel, 'load_data', return_value=data), \
             patch.object(panel, '_check_admin', lambda request: True), \
             patch.object(panel, 'get_ssh', return_value=Mock()), \
             patch.object(panel, 'get_protocol_manager', return_value=manager), \
             patch.object(panel, 'save_data', Mock()), \
             patch.object(panel, 'auto_push_subscriptions',
                          Mock(side_effect=lambda d, ids: pushed.append(list(ids)))):
            asyncio.run(panel.api_add_connection(
                self.request(), 1,
                panel.AddConnectionRequest(protocol='xray', name='phone')))
        self.assertEqual(pushed, [])

    def test_adding_an_amneziawg_connection_pushes_once_the_admin_opted_in(self):
        # From the server card, and from the users page with an existing
        # client: both used to refresh the file for Xray only.
        for opted_in in (True, False):
            with self.subTest(opted_in=opted_in):
                data = state()
                data['settings'] = {'subscription': {
                    'enabled': True, 'server_uid': 'mask', 'path': 'sub',
                    'include_awg': opted_in}}
                data['servers'][1]['protocols'] = {'awg': {'port': '55424'}}
                pushed = []
                manager = Mock()
                manager.add_client.return_value = {'client_id': 'peer-new',
                                                   'config': AWG_CONF}
                manager.get_client_config.return_value = AWG_CONF
                with patch.object(panel, 'load_data', return_value=data), \
                     patch.object(panel, '_check_admin', lambda request: True), \
                     patch.object(panel, 'get_ssh', return_value=Mock()), \
                     patch.object(panel, 'get_protocol_manager', return_value=manager), \
                     patch.object(panel, 'save_data', Mock()), \
                     patch.object(panel, 'auto_push_subscriptions',
                                  Mock(side_effect=lambda d, ids: pushed.append(list(ids)))):
                    from_card = asyncio.run(panel.api_add_connection(
                        self.request(), 1,
                        panel.AddConnectionRequest(protocol='awg', name='phone',
                                                   user_id='u1')))
                    from_users = asyncio.run(panel.api_add_user_connection(
                        self.request(), 'u1',
                        panel.AddUserConnectionRequest(server_id=1, protocol='awg',
                                                       client_id='peer-awg')))
                self.assertIn('config', from_card)
                self.assertEqual(from_users.get('status'), 'success')
                self.assertEqual(pushed, [['u1'], ['u1']] if opted_in else [])

    def test_settings_save_keeps_the_amneziawg_choice(self):
        data = state()
        with patch.object(panel, 'load_data', return_value=data), \
             patch.object(panel, '_check_admin', lambda request: True), \
             patch.object(panel, 'save_data', Mock()):
            panel.api_subscription_settings_save(
                self.request(),
                panel.SubscriptionSettingsRequest(enabled=False, path='sub',
                                                  include_awg=True,
                                                  update_interval_hours=0))
        self.assertTrue(panel.subscription_settings(data)['include_awg'])
        self.assertEqual(
            panel.subscription_settings(data)['update_interval_hours'], 0)
        # a request that says nothing about it leaves it off
        data = state()
        with patch.object(panel, 'load_data', return_value=data), \
             patch.object(panel, '_check_admin', lambda request: True), \
             patch.object(panel, 'save_data', Mock()):
            panel.api_subscription_settings_save(
                self.request(), panel.SubscriptionSettingsRequest(enabled=False, path='sub'))
        self.assertFalse(panel.subscription_settings(data)['include_awg'])
        self.assertEqual(
            panel.subscription_settings(data)['update_interval_hours'], 6)

    def test_status_reports_the_amneziawg_choice(self):
        data = opt_in(state())
        with patch.object(panel, 'load_data', return_value=data), \
             patch.object(panel, '_check_admin', lambda request: True):
            self.assertTrue(panel.api_subscription_status(self.request())['include_awg'])

    def test_status_offers_an_explicit_shadowrocket_url(self):
        data = opt_in(state())
        data['users'][0]['sub_token'] = 'a' * 32
        with patch.object(panel, 'load_data', return_value=data), \
             patch.object(panel, '_check_admin', lambda request: True), \
             patch.object(panel, '_subscription_mask_domain',
                          return_value='mask.example'):
            result = panel.api_subscription_status(self.request())
        entry = result['urls'][0]
        self.assertEqual(entry['url'], 'https://mask.example/sub/' + 'a' * 32)
        self.assertEqual(entry['shadowrocket_url'],
                         entry['url'] + '.shadowrocket')

    def test_endpoints_require_admin(self):
        data = state()
        with patch.object(panel, 'load_data', return_value=data), \
             patch.object(panel, '_check_admin', lambda request: False):
            for call in (lambda: panel.api_subscription_status(self.request()),
                         lambda: panel.api_subscription_push(self.request()),
                         lambda: panel.api_subscription_settings_save(
                             self.request(),
                             panel.SubscriptionSettingsRequest()),
                         lambda: panel.api_subscription_reset(self.request(), 'u1')):
                self.assertEqual(call().status_code, 403)


class AmneziawgLinkTests(unittest.TestCase):
    """The AmneziaWG share link, in the form YPtun composes and reads:
    `amneziawg://`, then the wg-quick config in base64url without padding,
    then `#name` (ShareLinkParser.kt and ShareLinkComposer.kt in
    yanisplugg/yptun)."""

    def test_link_is_the_config_in_base64url_with_the_name_after_a_hash(self):
        link = panel.amneziawg_share_link(AWG_CONF, 'Frankfurt · AmneziaWG 3.1')
        config = AWG_CONF.strip()

        payload, hash_mark, fragment = link[len('amneziawg://'):].rpartition('#')
        self.assertEqual(hash_mark, '#')
        self.assertEqual(payload, base64.urlsafe_b64encode(
            config.encode()).decode().rstrip('='))
        self.assertNotIn('=', payload)
        self.assertNotIn('\n', link)
        self.assertNotIn('\r', link)
        self.assertEqual(urllib.parse.unquote(fragment), 'Frankfurt · AmneziaWG 3.1')
        # the client gets the whole config back, byte for byte
        padded = payload + '=' * (-len(payload) % 4)
        self.assertEqual(base64.urlsafe_b64decode(padded).decode(), config)

    def test_whitespace_around_the_config_is_dropped(self):
        self.assertEqual(panel.amneziawg_share_link(' \n' + AWG_CONF + '\n\n', 'x'),
                         panel.amneziawg_share_link(AWG_CONF, 'x'))

    def test_a_name_is_escaped_the_way_the_client_decodes_it(self):
        # YPtun takes everything after the first "#", reads "%" pairs and
        # turns a raw "+" into a space: none of these may travel raw.
        name = 'Frankfurt #2 · -50% +test'
        link = panel.amneziawg_share_link(AWG_CONF, name)
        payload, hash_mark, fragment = link[len('amneziawg://'):].partition('#')
        self.assertTrue(hash_mark)
        self.assertNotIn('#', payload)
        for raw in ('#', '+', ' ', '\n'):
            self.assertNotIn(raw, fragment)
        # "-50%" survives as itself, not as a broken "%xx" escape
        self.assertEqual(urllib.parse.unquote(fragment), name)
        # a line break would split one link into two in the subscription
        self.assertNotIn('\n', panel.amneziawg_share_link(AWG_CONF, 'two\nlines'))

    def test_targets_are_xray_only_until_the_admin_opts_in(self):
        data = mixed_state()
        data['user_connections'].extend([
            dict(id='c3', user_id='u1', server_id=1,
                 protocol='wireguard', client_id='w'),
            dict(id='c4', user_id='u1', server_id=1,
                 protocol='naive', client_id='n'),
        ])

        def carried(subscription):
            data['settings'] = {'subscription': subscription}
            return [c['protocol'] for _, conns
                    in panel._subscription_user_targets(data, data['users'][0])
                    for c in conns]

        on = {'enabled': True, 'server_uid': 'mask', 'path': 'sub',
              'include_awg': True}
        self.assertEqual(carried(on), ['xray', 'awg', 'naive'])
        # Plain WireGuard is not AmneziaWG; NaiveProxy needs no opt-in.
        on['include_awg'] = False
        self.assertEqual(carried(on), ['xray', 'naive'])
        self.assertEqual(carried({}), ['xray', 'naive'])

    def test_every_amneziawg_instance_family_is_carried_when_opted_in(self):
        families = panel.AWG_PROTOCOLS + ('awg__2', 'awg3__3')
        for protocol in families:
            with self.subTest(protocol=protocol):
                data = opt_in(mixed_state())
                data['user_connections'] = [dict(
                    id='c', user_id='u1', server_id=1,
                    protocol=protocol, client_id='p')]
                targets = panel._subscription_user_targets(data, data['users'][0])
                self.assertEqual([c['protocol'] for _, conns in targets for c in conns],
                                 [protocol])


class SubscriptionSettingsTemplateTests(unittest.TestCase):
    def test_the_option_is_offered_with_its_hint_right_below_it(self):
        source = (Path(__file__).resolve().parents[1]
                  / 'templates' / 'settings.html').read_text(encoding='utf-8')
        box = source.index('id="sub_include_awg"')
        self.assertIn('{% if subscription_settings.include_awg %}checked{% endif %}',
                      source[box:box + 200])
        label = source.index("{{ _('subscription_include_awg') }}", box)
        hint = source.index("{{ _('subscription_include_awg_hint') }}", box)
        # label first, the hint directly after, then the next setting
        self.assertLess(box, label)
        self.assertLess(label, hint)
        self.assertLess(hint, source.index('id="subName"'))
        # the option sits inside the fields that only show when enabled
        self.assertLess(source.index('id="subFields"'), box)
        # and it is what the save request sends
        self.assertIn("include_awg: document.getElementById('sub_include_awg').checked",
                      source)
        self.assertIn('Shadowrocket: ${row.shadowrocket_url}', source)
        self.assertIn('shadowrocket_url: u.shadowrocket_url', source)

    def test_the_update_interval_is_editable_and_saved(self):
        source = (Path(__file__).resolve().parents[1]
                  / 'templates' / 'settings.html').read_text(encoding='utf-8')
        field = source.index('id="subUpdateInterval"')
        self.assertIn('min="0"', source[field:field + 200])
        self.assertIn('value="{{ subscription_settings.update_interval_hours }}"',
                      source[field:field + 300])
        self.assertLess(source.index('id="subFields"'), field)
        self.assertIn("update_interval_hours: parseInt(document.getElementById('subUpdateInterval').value || '6', 10)",
                      source)


class SettingsPageRenderTests(unittest.TestCase):
    """The real /settings page: a Jinja mistake in the option would otherwise
    only show when an admin opens the page."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self._saved = (panel.DATA_FILE, panel._conn_monitor_started)
        panel.DATA_FILE = os.path.join(self.tmp, 'data.json')
        panel._conn_monitor_started = True  # keep the background SSH monitor out

    def tearDown(self):
        panel.DATA_FILE, panel._conn_monitor_started = self._saved
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _render_subscription_block(self, include_awg, update_interval_hours=6):
        data = {
            'servers': [dict(name='mask-node', host='198.51.100.9', ssh_port=22,
                             username='root', password='x', private_key='',
                             server_info={}, uid='mask', protocols={'nginx': {}})],
            'users': [dict(id='admin-id', username='admin',
                           password_hash=panel.hash_password('admin'),
                           role='admin', enabled=True)],
            'user_connections': [],
            'settings': {'subscription': {
                'enabled': True, 'server_uid': 'mask', 'path': 'sub',
                'name': 'My VPN', 'include_awg': include_awg,
                'update_interval_hours': update_interval_hours}},
        }
        with open(panel.DATA_FILE, 'w', encoding='utf-8') as f:
            json.dump(data, f)
        with TestClient(panel.app) as client:
            login = client.post('/api/auth/login',
                                json={'username': 'admin', 'password': 'admin'})
            self.assertEqual(login.status_code, 200, login.text)
            page = client.get('/settings')
        self.assertEqual(page.status_code, 200)
        html = page.text
        self.assertIn('Subscriptions (Xray / NaiveProxy / AmneziaWG)', html)
        block = html[html.index('id="subFields"'):]
        return block[:block.index('id="subServer"')]

    def test_the_option_renders_checked_only_when_it_is_on(self):
        catalogue = json.loads((Path(__file__).resolve().parents[1]
                                / 'translations' / 'en.json').read_text(encoding='utf-8'))
        for include_awg in (True, False):
            with self.subTest(include_awg=include_awg):
                block = self._render_subscription_block(include_awg)
                checkbox = next(line for line in block.split('>')
                                if 'id="sub_include_awg"' in line.split('<')[-1])
                self.assertEqual('checked' in checkbox, include_awg)
                # the label, then the hint, both translated
                label = block.index(catalogue['subscription_include_awg'])
                hint = block.index(catalogue['subscription_include_awg_hint'])
                self.assertLess(label, hint)
                self.assertNotIn('{{', block)
                self.assertNotIn('{%', block)

    def test_the_update_interval_renders_including_zero(self):
        for interval in (0, 12):
            with self.subTest(interval=interval):
                block = self._render_subscription_block(False, interval)
                field = block.index('id="subUpdateInterval"')
                self.assertIn(f'value="{interval}"', block[field:field + 200])


if __name__ == '__main__':
    unittest.main()
