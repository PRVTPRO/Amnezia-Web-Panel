"""Native Amnezia clients must retain their address across panel toggles."""
import copy
import json
import re
import unittest
from unittest import mock

from managers.awg_manager import AWGManager
from tests.test_awg_config_cache import FakeSSH, CONFIG_PATH, CLIENTS_TABLE, SERVER_CONFIG


class NativeInteropTests(unittest.TestCase):
    def manager(self, entries, config=SERVER_CONFIG):
        ssh = FakeSSH({CONFIG_PATH: config, CLIENTS_TABLE: json.dumps(entries)})
        mgr = AWGManager(ssh)
        mgr._get_server_psk = mock.Mock(return_value='SERVER_PSK')
        return mgr, ssh

    def peers(self, ssh):
        peers = {}
        for block in ssh.files[CONFIG_PATH].split('[Peer]')[1:]:
            values = dict(re.findall(r'^([A-Za-z]+)\s*=\s*(.*?)\s*$', block, re.M))
            peers[values['PublicKey']] = {'allowed_ips': values['AllowedIPs'],
                                          'preshared_key': values.get('PresharedKey', '')}
        return peers

    def native(self, value=None, **extra):
        data = {'clientName': 'Native', 'enabled': False, **extra}
        if value is not None:
            data['allowed_ips'] = value
        return {'clientId': 'NATIVE', 'userData': data}

    def test_native_reservations_include_string_and_list_forms(self):
        for value in ('10.8.1.4/32', '10.8.1.4/32, fd42::4/128',
                      ['10.8.1.4/32', 'fd42::4/128'], ['fd42::4/128', '10.8.1.4']):
            with self.subTest(value=value):
                mgr, _ = self.manager([self.native(value)])
                self.assertEqual(mgr._get_next_ip('awg'), '10.8.1.5')

    def test_native_enable_restores_address_and_psk_sorted(self):
        config = SERVER_CONFIG.replace('10.8.1.3/32', '10.8.1.9/32')
        for value in ('10.8.1.5/32', ['fd42::5/128', '10.8.1.5/32']):
            with self.subTest(value=value):
                mgr, ssh = self.manager([self.native(value, psk='NATIVE_PSK')], config)
                mgr.toggle_client('awg', 'NATIVE', True)
                peers = self.peers(ssh)
                self.assertEqual(peers['NATIVE']['allowed_ips'], '10.8.1.5/32')
                self.assertEqual(peers['NATIVE']['preshared_key'], 'NATIVE_PSK')
                self.assertEqual(re.findall(r'AllowedIPs = (\S+)', ssh.files[CONFIG_PATH]),
                                 ['10.8.1.2/32', '10.8.1.5/32', '10.8.1.9/32'])
                self.assertTrue(json.loads(ssh.files[CLIENTS_TABLE])[0]['userData']['enabled'])

    def assert_rejected_without_mutation(self, entries, client_id='NATIVE', config=SERVER_CONFIG,
                                         error_pattern=None):
        entries = copy.deepcopy(entries)
        for entry in entries:
            # These cases exercise address validation, independently of PSK lookup.
            entry.setdefault('userData', {}).setdefault('psk', 'KNOWN_PSK')
        mgr, ssh = self.manager(entries, config)
        before = copy.deepcopy(ssh.files)
        error_pattern = error_pattern or (
            '(?i)(not found|(address|IP).*(unavailable|unknown|missing|conflict|occupied|ambiguous|determin))')
        with self.assertRaisesRegex(RuntimeError, error_pattern):
            mgr.toggle_client('awg', client_id, True)
        self.assertEqual(ssh.files, before)
        self.assertEqual(ssh.uploads, {})
        self.assertFalse(any('syncconf' in command for command in ssh.commands))

    def test_missing_native_or_unknown_address_is_not_allocated(self):
        for entries in ([self.native()], []):
            with self.subTest(entries=entries):
                self.assert_rejected_without_mutation(entries)

    def test_enable_ignores_stale_ip_of_configured_peer(self):
        config = SERVER_CONFIG.replace('10.8.1.', '10.8.55.').replace(
            '10.8.55.2/32', '10.8.55.12/32')
        other = {'clientId': 'PEER_A', 'userData': {
            'clientIp': '10.8.55.30', 'enabled': False}}
        mgr, ssh = self.manager([other, self.native('10.8.55.30/32', psk='')], config)

        mgr.toggle_client('awg', 'NATIVE', True)

        peers = self.peers(ssh)
        self.assertEqual(peers['PEER_A']['allowed_ips'], '10.8.55.12/32')
        self.assertEqual(peers['NATIVE']['allowed_ips'], '10.8.55.30/32')
        table = json.loads(ssh.files[CLIENTS_TABLE])
        self.assertEqual(table[0], other)
        self.assertTrue(table[1]['userData']['enabled'])

    def test_enable_reads_all_allowed_ips_regardless_of_key_order(self):
        other = {'clientId': 'PEER_A', 'userData': {'clientIp': '10.8.1.4'}}
        for before_key in (False, True):
            with self.subTest(before_key=before_key):
                ipv4 = 'AllowedIPs = 10.8.1.2/32 # formerly 10.8.1.4/32'
                key = 'PublicKey = PEER_A# moved'
                config = SERVER_CONFIG.replace('10.8.1.2/32', 'fd42::2/128').replace(
                    'PublicKey = PEER_A', f'{ipv4}\n{key}' if before_key else f'{key}\n{ipv4}')
                mgr, ssh = self.manager([other, self.native('10.8.1.4/32', psk='')], config)
                mgr.toggle_client('awg', 'NATIVE', True)
                self.assertIn('AllowedIPs = 10.8.1.4/32', ssh.files[CONFIG_PATH])
                self.assertEqual(sum(cmd.endswith(f' cat {CONFIG_PATH}') for cmd in ssh.commands), 2)
                self.assert_rejected_without_mutation([self.native('10.8.1.2/32')], config=config)

    def test_enable_rejects_moved_peers_ipv6_before_writes(self):
        other = {'clientId': 'PEER_A', 'userData': {'clientIp': '10.8.1.4'}}
        for saved in ('', 'fd42::4'):
            with self.subTest(saved=saved):
                config = SERVER_CONFIG.replace(
                    '10.8.1.2/32', '10.8.1.2/32, FD42:0:0:0:0:0:0:4/128 # retained')
                if not saved:
                    config = config.replace('10.8.1.1/24', '10.8.1.1/24, fd42::1/64')
                self.assert_rejected_without_mutation(
                    [other, self.native('10.8.1.4/32', clientIpv6=saved)],
                    config=config, error_pattern='IPv6.*fd42::4')

    def test_enable_rejects_only_bandwidth_rules_targeting_restored_ip(self):
        other = {'clientId': 'PEER_A', 'userData': {
            'clientIp': '10.8.1.4', 'maxSpeed': '5', 'enabled': True}}
        self.assert_rejected_without_mutation(
            [other, self.native('10.8.1.4/32')],
            error_pattern=r'(?i)10\.8\.1\.4.*(bandwidth|speed limit).*(remove|correct|update)')

        other['userData'].update(clientIp='10.8.1.2', allowedIps='10.8.1.4/32')
        mgr, ssh = self.manager([other, self.native('10.8.1.4/32', psk='')])
        mgr.toggle_client('awg', 'NATIVE', True)
        self.assertEqual(json.loads(ssh.files[CLIENTS_TABLE])[0], other)
        self.assertEqual(self.peers(ssh)['NATIVE']['allowed_ips'], '10.8.1.4/32')

    def test_enable_rejects_another_clients_ipv6_speed_limit_before_writes(self):
        other = {'clientId': 'PEER_A', 'userData': {
            'clientIp': '10.8.1.2', 'allowedIps': '10.8.1.4/32',
            'clientIpv6': 'FD42:0:0:0:0:0:0:4', 'maxSpeed': '5'}}
        config = SERVER_CONFIG.replace('10.8.1.1/24', '10.8.1.1/24, fd42::1/64')
        for saved in ('', 'fd42::4'):
            with self.subTest(saved=saved):
                self.assert_rejected_without_mutation(
                    [other, self.native('10.8.1.4/32', clientIpv6=saved)], config=config,
                    error_pattern='fd42::4.*speed limit.*correct.*clientIpv6')

    def test_enable_allows_own_ipv6_limit_and_unlimited_stale_target(self):
        other = {'clientId': 'PEER_A', 'userData': {
            'clientIp': '10.8.1.2', 'allowedIps': '10.8.1.4/32',
            'clientIpv6': 'fd42::4', 'maxSpeed': '0'}}
        target = self.native(clientIp='10.8.1.4', clientIpv6='fd42::4', maxSpeed='5', psk='')
        mgr, ssh = self.manager([other, target])
        mgr.toggle_client('awg', 'NATIVE', True)
        self.assertEqual(self.peers(ssh)['NATIVE']['allowed_ips'], '10.8.1.4/32, fd42::4/128')
        self.assertEqual(json.loads(ssh.files[CLIENTS_TABLE])[0], other)

    def test_occupied_active_or_reserved_address_is_rejected(self):
        self.assert_rejected_without_mutation([self.native('10.8.1.2/32')])
        self.assert_rejected_without_mutation([
            self.native('10.8.1.5/32'),
            {'clientId': 'OTHER', 'userData': {'allowed_ips': ['10.8.1.5/32'], 'enabled': False}},
        ])
        # A cached enabled flag is not proof that the peer is in the config.
        self.assert_rejected_without_mutation([
            self.native('10.8.1.5/32'),
            {'clientId': 'OTHER', 'userData': {'clientIp': '10.8.1.5', 'enabled': True}},
        ])

    def test_enable_keeps_reservation_without_configured_ipv4(self):
        for ipv6 in ('fd42::2/128', '64:ff9b::192.0.2.1/128'):
            with self.subTest(ipv6=ipv6):
                config = SERVER_CONFIG.replace('10.8.1.2/32', f'{ipv6} # formerly 10.8.1.2')
                self.assert_rejected_without_mutation([
                    self.native('10.8.1.5/32'),
                    {'clientId': 'PEER_A', 'userData': {'clientIp': '10.8.1.5'}},
                ], config=config, error_pattern='another reservation')

    def test_enable_ignores_dotted_ipv6_suffix_in_interface_address(self):
        config = SERVER_CONFIG.replace(
            '10.8.1.1/24', '10.8.1.1/24, 64:ff9b::10.8.1.5/128 # old 10.8.1.5')
        mgr, ssh = self.manager([self.native(['10.8.1.5/32'], psk='')], config)
        mgr.toggle_client('awg', 'NATIVE', True)
        self.assertIn('10.8.1.5/32', self.peers(ssh)['NATIVE']['allowed_ips'])

    def test_ambiguous_or_invalid_native_address_is_rejected(self):
        for value in (['10.8.1.5/32', '10.8.1.6/32'], '999.8.1.5/32', 'fd42::5/128'):
            with self.subTest(value=value):
                self.assert_rejected_without_mutation([self.native(value)])
        self.assert_rejected_without_mutation([self.native('10.8.1.5/32', clientIp='10.8.1.6')])

    def test_enable_rejects_occupied_address_with_spaced_cidr(self):
        for field in ('10.8.1.2/32', '10.8.1.1/24'):
            with self.subTest(field=field):
                config = SERVER_CONFIG.replace(field, field.replace('/', ' \t/ '))
                self.assert_rejected_without_mutation(
                    [self.native(field.split('/')[0] + '/32')], config=config,
                    error_pattern='occupied in the active server config')

    def test_enable_checks_all_interface_and_peer_addresses(self):
        for field, replacement in (
            ('Address = 10.8.1.1/24', 'Address = 10.8.1.4/24 fd42::1/64'),
            ('Address = 10.8.1.1/24', 'address = fd42::1/64\t10.8.1.4 / 24'),
            ('10.8.1.2/32', '10.8.1.2/32\nallowedips = 10.8.1.4/32'),
        ):
            with self.subTest(replacement=replacement):
                self.assert_rejected_without_mutation([
                    {'clientId': 'PEER_A', 'userData': {'clientIp': '10.8.1.4'}},
                    self.native('10.8.1.4/32'),
                ], config=SERVER_CONFIG.replace(field, replacement),
                    error_pattern='occupied in the active server config')
        config = SERVER_CONFIG.replace('10.8.1.1/24', '10.8.1.1/24 fd42::4/64')
        self.assert_rejected_without_mutation(
            [self.native('10.8.1.4/32', clientIpv6='fd42::4')],
            config=config, error_pattern='IPv6.*occupied')

    def test_enable_derives_ipv6_from_whitespace_separated_interface(self):
        config = SERVER_CONFIG.replace('10.8.1.1/24', '10.8.1.1/24 fd42::1/64')
        mgr, ssh = self.manager([self.native('10.8.1.4/32', psk='')], config)
        mgr.toggle_client('awg', 'NATIVE', True)
        self.assertEqual(self.peers(ssh)['NATIVE']['allowed_ips'], '10.8.1.4/32, fd42::4/128')

    def test_enable_parser_does_not_change_direct_creation(self):
        from tests.test_peer_write_perf import DEFAULT_CONFIG, SyntheticSSH

        config = DEFAULT_CONFIG.replace('10.8.1.1/24', '10.8.1.1/24\naddress = fd42::1/64')
        config = config.replace('10.8.1.3/32', '10.8.1.3/32, fd42::2/128')
        ssh = SyntheticSSH(table=[], config=config)
        result = AWGManager(ssh).add_client('awg', 'new', '203.0.113.9', 55424)
        self.assertEqual(ssh.files[CONFIG_PATH].count('fd42::2/128'), 1)
        self.assertEqual(self.peers(ssh)[result['client_id']]['allowed_ips'], '10.8.1.2/32')

    def test_active_conflict_after_first_allowed_ip_is_rejected(self):
        config = SERVER_CONFIG.replace('10.8.1.2/32', '10.8.1.2/32, 10.8.1.5/32')
        self.assert_rejected_without_mutation([self.native('10.8.1.5/32')], config=config)

    def test_existing_duplicate_is_not_automatically_repaired(self):
        config = SERVER_CONFIG + '\n[Peer]\nPublicKey = NATIVE\nAllowedIPs = 10.8.1.2/32\n'
        self.assert_rejected_without_mutation([self.native('10.8.1.2/32')], config=config)

    def test_enable_does_not_append_an_existing_key_with_a_stale_ip(self):
        self.assert_rejected_without_mutation([
            {'clientId': 'PEER_A', 'userData': {'clientIp': '10.8.1.4'}},
            {'clientId': 'PEER_B', 'userData': {'clientIp': '10.8.1.4'}},
        ], client_id='PEER_A', error_pattern='already present')

    def test_enable_does_not_discard_ambiguous_reservations(self):
        self.assert_rejected_without_mutation([
            self.native('10.8.1.4/32'),
            {'clientId': 'PEER_A', 'userData': {'clientIp': '10.8.1.2'}},
            {'clientId': 'PEER_A', 'userData': {'clientIp': '10.8.1.4'}},
        ], error_pattern='another reservation')
        self.assert_rejected_without_mutation([
            self.native('10.8.1.4/32'), self.native('10.8.1.5/32'),
        ], error_pattern='[Aa]mbiguous')

    def test_external_disable_enable_preserves_ip_and_peer_psk(self):
        mgr, ssh = self.manager([])
        mgr.toggle_client('awg', 'PEER_A', False)
        mgr.toggle_client('awg', 'PEER_A', True)
        peer = self.peers(ssh)['PEER_A']
        self.assertEqual(peer['allowed_ips'], '10.8.1.2/32')
        self.assertEqual(peer['preshared_key'], 'PSK_A')
        self.assertEqual(re.findall(r'AllowedIPs = (\S+)', ssh.files[CONFIG_PATH]),
                         ['10.8.1.2/32', '10.8.1.3/32'])

    def test_no_psk_round_trip_overwrites_stale_metadata(self):
        config = SERVER_CONFIG.replace('PresharedKey = PSK_A\n', '')
        for entries in ([], [{'clientId': 'PEER_A', 'userData': {'psk': 'STALE'}}]):
            with self.subTest(entries=entries):
                mgr, ssh = self.manager(entries, config)
                mgr.toggle_client('awg', 'PEER_A', False)
                data = json.loads(ssh.files[CLIENTS_TABLE])[0]['userData']
                self.assertIn('psk', data)
                self.assertEqual(data['psk'], '')
                mgr.toggle_client('awg', 'PEER_A', True)
                block = next(b for b in ssh.files[CONFIG_PATH].split('[Peer]')[1:]
                             if 'PEER_A' in b)
                self.assertNotIn('PresharedKey', block)
                mgr._get_server_psk.assert_not_called()

    def test_explicit_empty_psk_never_uses_global_fallback(self):
        for extra in ({}, {'clientPrivateKey': 'PRIVATE'}):
            with self.subTest(extra=extra):
                mgr, ssh = self.manager([self.native('10.8.1.5/32', psk='', **extra)])
                mgr.toggle_client('awg', 'NATIVE', True)
                block = next(b for b in ssh.files[CONFIG_PATH].split('[Peer]')[1:]
                             if 'NATIVE' in b)
                self.assertNotIn('PresharedKey', block)
                mgr._get_server_psk.assert_not_called()

    def test_unknown_native_psk_is_rejected_without_mutation(self):
        mgr, ssh = self.manager([self.native('10.8.1.5/32')])
        before = copy.deepcopy(ssh.files)
        with self.assertRaisesRegex(RuntimeError, 'PSK|preshared key'):
            mgr.toggle_client('awg', 'NATIVE', True)
        self.assertEqual(ssh.files, before)
        mgr._get_server_psk.assert_not_called()
        self.assertFalse(any('syncconf' in cmd or 'docker cp' in cmd
                             for cmd in ssh.commands))

    def test_repeated_disable_does_not_invent_psk(self):
        mgr, ssh = self.manager([self.native('10.8.1.5/32')])
        mgr.toggle_client('awg', 'NATIVE', False)
        self.assertNotIn('psk', json.loads(ssh.files[CLIENTS_TABLE])[0]['userData'])
        mgr._get_server_psk.assert_not_called()

    def test_panel_client_with_private_key_can_still_allocate_missing_address(self):
        mgr, ssh = self.manager([self.native(clientPrivateKey='PANEL_PRIVATE')])
        mgr.toggle_client('awg', 'NATIVE', True)
        self.assertEqual(self.peers(ssh)['NATIVE']['allowed_ips'], '10.8.1.4/32')
        self.assertEqual(self.peers(ssh)['NATIVE']['preshared_key'], 'SERVER_PSK')
        mgr._get_server_psk.assert_called_once_with('awg')


if __name__ == '__main__':
    unittest.main()
