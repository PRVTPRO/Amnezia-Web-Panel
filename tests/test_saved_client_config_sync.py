"""Автообновление серверных полей старых customConfig при выдаче ключа."""
import unittest
from unittest import mock

from managers.awg_manager import AWGManager, AWG_CLIENT_CONFIG_MANAGED
from managers.client_config_sync import sync_saved_client_config
from managers.wireguard_manager import WireGuardManager


OLD_CONFIG = """[Interface]
Address = 10.8.1.6/32
DNS = 192.0.2.53, 192.0.2.54
PrivateKey = CLIENTPRIV
MTU = 1360
Jc = 1
Jmin = 1
Jmax = 1
S1 = 1
S2 = 2
S3 = 3
S4 = 4
H1 = 1
H2 = 2
H3 = 3
H4 = 4
I1 = <r 2><b 0x1111>
HeaderProtectionKey = OLDHDR=
ContentPaddingAddition = 1-2
RekeyAfterTime = 1-2
RekeyTimeout = 1-1
RejectAfterTime = 1-2
KeepaliveTimeout = 1-2
MaxHandshakeAttempts = 1-2
RandomTrailers = off
DisableCookies = off

[Peer]
PublicKey = OLDSERVERPUB
PresharedKey = OLDPSK
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 192.0.2.10:55424
PersistentKeepalive = 25
"""

CURRENT_AWG_PARAMS = {
    'port': '55424',
    'junk_packet_count': '10',
    'junk_packet_min_size': '11',
    'junk_packet_max_size': '41',
    'init_packet_junk_size': '40',
    'response_packet_junk_size': '14',
    'cookie_reply_packet_junk_size': '39',
    'transport_packet_junk_size': '26',
    'init_packet_magic_header': '1',
    'response_packet_magic_header': '2',
    'underload_packet_magic_header': '3',
    'transport_packet_magic_header': '4',
    'i1': '<r 2><b 0x2222>',
    'header_protection_key': 'NEWHDR=',
    'content_padding_addition': '8-24',
    'rekey_after_time': '103-131',
    'rekey_timeout': '4-5',
    'reject_after_time': '149-165',
    'keepalive_timeout': '10-15',
    'max_handshake_attempts': '15-21',
    'random_trailers': 'on',
    'disable_cookies': 'on',
}

CURRENT_AWG_FIELDS = [
    ('Jc', '10'), ('Jmin', '11'), ('Jmax', '41'),
    ('S1', '40'), ('S2', '14'), ('S3', '39'), ('S4', '26'),
    ('H1', '1'), ('H2', '2'), ('H3', '3'), ('H4', '4'),
    ('I1', '<r 2><b 0x2222>'),
    ('HeaderProtectionKey', 'NEWHDR='),
    ('ContentPaddingAddition', '8-24'),
    ('RekeyAfterTime', '103-131'),
    ('RekeyTimeout', '4-5'),
    ('RejectAfterTime', '149-165'),
    ('KeepaliveTimeout', '10-15'),
    ('MaxHandshakeAttempts', '15-21'),
    ('RandomTrailers', 'on'),
    ('DisableCookies', 'on'),
]


class SyncFunctionTests(unittest.TestCase):
    def test_updates_server_fields_and_keeps_user_fields(self):
        out = sync_saved_client_config(
            OLD_CONFIG, endpoint='vpn.example.com:55424',
            server_pub_key='NEWSERVERPUB', psk='NEWPSK',
            awg_fields=CURRENT_AWG_FIELDS,
            awg_managed_keys=AWG_CLIENT_CONFIG_MANAGED)
        for line in (
                'Endpoint = vpn.example.com:55424',
                'PublicKey = NEWSERVERPUB', 'PresharedKey = NEWPSK',
                'I1 = <r 2><b 0x2222>', 'Jc = 10', 'HeaderProtectionKey = NEWHDR=',
                'RandomTrailers = on', 'DisableCookies = on',
                'Address = 10.8.1.6/32',
                'DNS = 192.0.2.53, 192.0.2.54',
                'PrivateKey = CLIENTPRIV', 'MTU = 1360',
                'AllowedIPs = 0.0.0.0/0, ::/0', 'PersistentKeepalive = 25'):
            self.assertIn(line, out)
        for old in ('192.0.2.10:55424', 'OLDSERVERPUB', 'OLDPSK',
                    '0x1111', 'OLDHDR=', 'Jc = 1\n'):
            self.assertNotIn(old, out)

    def test_adds_missing_server_fields_to_old_interface(self):
        old = ('[Interface]\nAddress = 10.8.1.6/32\n'
               'PrivateKey = CLIENTPRIV\n\n'
               '[Peer]\nEndpoint = 192.0.2.10:55424\n')
        out = sync_saved_client_config(
            old, awg_fields=[('I1', '<r 2><b 0x2222>'),
                             ('HeaderProtectionKey', 'NEWHDR=')],
            awg_managed_keys=AWG_CLIENT_CONFIG_MANAGED)
        self.assertIn('I1 = <r 2><b 0x2222>\n', out)
        self.assertIn('HeaderProtectionKey = NEWHDR=\n', out)
        self.assertLess(out.index('HeaderProtectionKey'), out.index('[Peer]'))
        self.assertIn('Address = 10.8.1.6/32', out)

    def test_drops_stale_managed_fields_when_instance_has_none(self):
        old = '[Interface]\nAddress = 10.8.1.1/32\nI1 = <r 2><b 0x1111>\n'
        self.assertNotIn('I1', sync_saved_client_config(
            old, awg_fields=[], awg_managed_keys=AWG_CLIENT_CONFIG_MANAGED))
        self.assertIn('I1', sync_saved_client_config(
            old, awg_fields=None, awg_managed_keys=AWG_CLIENT_CONFIG_MANAGED))

    def test_removes_stale_preshared_key_only_when_server_has_none(self):
        old = '[Peer]\nPresharedKey = OLDPSK\nEndpoint = 192.0.2.1:1\n'
        self.assertNotIn('PresharedKey', sync_saved_client_config(old, psk=''))
        self.assertIn('PresharedKey = OLDPSK',
                      sync_saved_client_config(old, psk=None))

    def test_preserves_comments_and_crlf(self):
        old = ('# top comment\r\n[Interface]\r\n'
               'Address = 10.8.1.1/32\r\nI1 = old\r\n')
        out = sync_saved_client_config(
            old, awg_fields=[('I1', 'new')],
            awg_managed_keys=AWG_CLIENT_CONFIG_MANAGED)
        self.assertIn('# top comment\r\n', out)
        self.assertIn('I1 = new\r\n', out)
        self.assertNotIn('\n', out.replace('\r\n', ''))


class ManagerAutoSyncTests(unittest.TestCase):
    def make_awg(self):
        mgr = AWGManager(mock.Mock())
        mgr._get_clients_table = lambda proto: [{
            'clientId': 'peer',
            'userData': {
                'clientPrivateKey': 'CLIENTPRIV',
                'clientIp': '10.8.1.6',
                'psk': 'NEWPSK',
                'customConfig': OLD_CONFIG,
            },
        }]
        mgr._get_awg_params_from_config = lambda proto: dict(CURRENT_AWG_PARAMS)
        mgr._get_server_public_key = lambda proto: 'NEWSERVERPUB'
        mgr._get_server_psk = lambda proto: 'SERVERPSK'
        mgr._get_dns = lambda proto, ud: '192.0.2.53'
        mgr._get_mtu = lambda proto, ud: '1360'
        return mgr

    def test_awg_get_client_config_autosyncs_old_custom_config(self):
        mgr = self.make_awg()
        out = mgr.get_client_config('awg3', 'peer', 'vpn.example.com',
                                    '55424', public_port='443')
        self.assertIn('Endpoint = vpn.example.com:443', out)
        self.assertIn('I1 = <r 2><b 0x1111>', out)
        self.assertIn('ContentPaddingAddition = 8-24', out)
        self.assertIn('PublicKey = NEWSERVERPUB', out)
        self.assertIn('PresharedKey = NEWPSK', out)
        self.assertIn('Address = 10.8.1.6/32', out)
        self.assertIn('DNS = 192.0.2.53, 192.0.2.54', out)
        self.assertIn('MTU = 1360', out)
        # The stored customConfig is not mutated by serving the synced copy.
        self.assertIn('Endpoint = 192.0.2.10:55424',
                      mgr._get_clients_table('awg3')[0]['userData']['customConfig'])

    def test_awg_export_keeps_profile_packets_and_external_port(self):
        mgr = self.make_awg()
        row = mgr._get_clients_table('awg3')[0]
        saved = OLD_CONFIG.replace('I1 = <r 2><b 0x1111>\n',
                                   'I1 = <r 2><b 0x1111>\nI2 = <r 24>\n')
        saved = saved.replace('192.0.2.10:55424', 'vpn.example.com:5056')
        row['userData']['customConfig'] = saved
        mgr._get_clients_table = lambda proto: [row]
        mgr._get_awg_params_from_config = lambda proto: {
            'port': '3479', 'junk_packet_count': '10',
        }

        out = mgr.get_client_config('awg3', 'peer', 'vpn.example.com', '3479')

        self.assertIn('I1 = <r 2><b 0x1111>\n', out)
        self.assertIn('I2 = <r 24>\n', out)
        self.assertIn('Endpoint = vpn.example.com:5056\n', out)
        self.assertIn('Jc = 10\n', out)
        self.assertIn('PublicKey = NEWSERVERPUB\n', out)
        self.assertEqual(row['userData']['customConfig'], saved)

    def test_wireguard_get_client_config_autosyncs_old_custom_config(self):
        old = ('[Interface]\nAddress = 10.8.1.6/32\n'
               'PrivateKey = CLIENTPRIV\nMTU = 1420\n\n'
               '[Peer]\nPublicKey = OLDSERVERPUB\nPresharedKey = OLDPSK\n'
               'AllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = 192.0.2.10:51820\n')
        mgr = WireGuardManager(mock.Mock())
        mgr._get_clients_table = lambda: [{
            'clientId': 'peer', 'userData': {
                'clientPrivateKey': 'CLIENTPRIV', 'clientIp': '10.8.1.6',
                'psk': 'NEWPSK', 'customConfig': old}}]
        mgr._get_server_public_key = lambda: 'NEWSERVERPUB'
        mgr._get_server_psk = lambda: 'SERVERPSK'
        out = mgr.get_client_config('peer', 'vpn.example.com', '51820',
                                    public_port='443')
        self.assertIn('Endpoint = vpn.example.com:443', out)
        self.assertIn('PublicKey = NEWSERVERPUB', out)
        self.assertIn('PresharedKey = NEWPSK', out)
        self.assertIn('Address = 10.8.1.6/32', out)
        self.assertIn('MTU = 1420', out)


if __name__ == '__main__':
    unittest.main()
