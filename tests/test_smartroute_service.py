"""Smart Route service: orchestration between the panel data, the host-side
manager and the per-container exit-link plumbing. Fakes mirror the contracts
of AWGManager (_container_name/_resolve_config_path/_exit_apply) and of
SmartRouteManager; the service builds the latter itself, so the tests patch
smartroute_service.SmartRouteManager."""

import asyncio
import ipaddress
import re
import threading
import unittest
from unittest import mock

import smartroute_service
from managers.awg_manager import AWG_DEFAULTS
from smartroute_service import SmartRouteError, SmartRouteService, split_instances

SUBNET_DEFAULT = f"{AWG_DEFAULTS['subnet_ip']}/{AWG_DEFAULTS['subnet_cidr']}"


def make_data(installed=True):
    return {'servers': [{
        'uid': 'srv-entry',
        'name': 'host-b',
        'smartroute': {
            'installed': installed,
            'own_subnets': [],
            'dns_via_exit': False,
        },
        'protocols': {
            'awg': {'exit_link': {'exit_uid': 'EXITUID', 'smart_route': False}},
            'awg2': {'exit_link': {'exit_uid': 'EXITUID', 'smart_route': True,
                                  'dns_via_exit': False}},
            'awg3': {'exit_link': {}},
            'wg': {'exit_link': {'exit_uid': 'EXITUID'}},
        },
    }]}


class FakeAWG:
    def __init__(self):
        self.exit_applies = []
        self.dns_lines = {}   # protocol -> current DNS line (None = unset)
        self.dns_writes = []  # (protocol, dns) log

    def _container_name(self, protocol):
        return f'amnezia-{protocol}'

    def _resolve_config_path(self, protocol):
        return f'/opt/amnezia/awg/{protocol}/wg0.conf'

    def _exit_apply(self, protocol, teardown=False):
        self.exit_applies.append(protocol)

    def _read_config_key(self, protocol_type, key):
        assert key == 'DNS', key
        return self.dns_lines.get(protocol_type)

    def update_awg_settings(self, protocol_type, mtu=None, dns=None,
                            special_junk=None, dns6=None):
        self.dns_writes.append((protocol_type, dns))
        self.dns_lines[protocol_type] = dns or None
        return {'mtu': mtu, 'dns': self.dns_lines.get(protocol_type)}


class FakeSRM:
    """Records the manager calls; canned answers like a healthy server."""
    last = None

    # Class-level: the service builds a fresh manager per call, so the call
    # log must survive across instances within one test.
    calls = []
    last = None
    # What a container reports for its throw routes. Set to 0 to simulate a
    # recreated container; enable_instance() puts it back to repaired_to.
    throw_routes = 37
    repaired_to = 37
    forced_exit_routes = 0
    throw_routes_unknown = False
    # What the host says the merged/forced files contain. None simulates a
    # read error (the manager no longer reports it as 0).
    merged_v4 = 37
    forced_exit_v4 = 0
    host_status_error = None
    ensure_updater_error = None
    fail_enable = False
    ready = True
    route_failures = []
    # What the post-repair canary returns. None keeps route_failures for both
    # reads; a list applies only after enable_instance() has run.
    route_failures_after = None
    repair_count = 0
    # route_path_for_ip contract: 'direct' | 'exit' | 'unknown'; a read error
    # raises SmartRouteError. Forced-exit beats merged, an address outside
    # merged is 'unknown'. Default: everything is directly routed.
    route_paths = {}
    route_path_error = None

    def __init__(self, ssh):
        FakeSRM.last = self

    def install(self, phase='all', on_line=None):
        FakeSRM.calls.append(('install', phase))
        if on_line is not None:
            on_line(f'smartroute: {phase}: done')
        return f'{phase} done'

    def uninstall(self):
        FakeSRM.calls.append(('uninstall',))
        return 'removed'

    def run_update(self):
        FakeSRM.calls.append(('run_update',))
        return 'updated 8000 prefixes'

    migrate_state = 'unchanged'
    migrate_fail = False
    fail_status = False

    def is_installed(self):
        return True

    def migrate_timer(self):
        FakeSRM.calls.append(('migrate_timer',))
        if FakeSRM.migrate_fail:
            raise SmartRouteError('ssh_failed', 'ssh failed')
        return {'state': FakeSRM.migrate_state, 'detail': '', 'log': 'x'}

    def host_status(self):
        if FakeSRM.fail_status:
            raise SmartRouteError('ssh_failed', 'ssh failed')
        FakeSRM.calls.append(('host_status',))
        if FakeSRM.host_status_error:
            raise RuntimeError(FakeSRM.host_status_error)
        return {'installed': True, 'prefixes_v4': 8000,
                'prefixes_v6': 300, 'merged_v4': FakeSRM.merged_v4,
                'forced_exit_v4': FakeSRM.forced_exit_v4,
                'source_v4': 'ipdeny', 'updated_at': '2026-10-14T10:00:00',
                'next_update': 'in 1h', 'error': None, 'instances': ['amnezia-awg2'],
                'script_version': 10, 'aggregator_version': 4}

    def ensure_updater(self):
        FakeSRM.calls.append(('ensure_updater',))
        if FakeSRM.ensure_updater_error:
            raise RuntimeError(FakeSRM.ensure_updater_error)
        return {'state': 'unchanged'}

    def list_ready(self):
        FakeSRM.calls.append(('list_ready',))
        return FakeSRM.ready

    def route_path_for_ip(self, ip):
        """Where the host sends this address: forced-exit wins over merged."""
        FakeSRM.calls.append(('route_path_for_ip', ip))
        if FakeSRM.route_path_error:
            raise smartroute_service.SmartRouteError(
                'ssh_failed', FakeSRM.route_path_error)
        return FakeSRM.route_paths.get(ip, 'direct')

    def set_custom_routes(self, direct, forced):
        FakeSRM.calls.append(
            ('set_custom_routes', tuple(direct), tuple(forced)))

    def enable_instance(self, container, config_path, subnet_default):
        FakeSRM.calls.append(('enable_instance', container, config_path, subnet_default))
        if FakeSRM.fail_enable:
            raise smartroute_service.SmartRouteError('ssh_failed', 'ssh failed')
        FakeSRM.repair_count += 1
        FakeSRM.throw_routes = FakeSRM.repaired_to
        return 'enabled'

    def disable_instance(self, container, config_path, subnet_default):
        FakeSRM.calls.append(('disable_instance', container, config_path, subnet_default))
        return 'disabled'

    def refresh_instance(self, container, config_path, subnet_default):
        FakeSRM.calls.append(
            ('refresh_instance', container, config_path, subnet_default))

    def instance_route_check(self, container, config_path, subnet_default):
        if FakeSRM.repair_count and FakeSRM.route_failures_after is not None:
            return list(FakeSRM.route_failures_after)
        return list(FakeSRM.route_failures)

    def instance_counters(self, container, config_path, subnet_default):
        throws = None if FakeSRM.throw_routes_unknown else FakeSRM.throw_routes
        return {'via_exit': {'pkts': 13, 'bytes': 1300},
                'direct': {'pkts': 7, 'bytes': 700},
                'via_exit_out': {'pkts': 10, 'bytes': 1000},
                'direct_out': {'pkts': 5, 'bytes': 500},
                'via_exit_in': {'pkts': 3, 'bytes': 300},
                'direct_in': {'pkts': 2, 'bytes': 200},
                'throw_routes': throws,
                'forced_exit_routes': FakeSRM.forced_exit_routes}


class FakeExitManager:
    def __init__(self):
        self.info = {
            'public_key': 'EXITPUBLICKEY',
            'port': '55520',
            'subnet': '10.9.0.0/24',
            'obfuscation': True,
            'protocol_version': '3.1',
            'awg_params': {'junk_packet_count': 4,
                            'init_packet_magic_header': 1},
        }
        self.peers = []
        self.added = []
        self.removed = []

    def get_info(self):
        return dict(self.info)

    def list_peers(self):
        return [dict(peer) for peer in self.peers]

    def add_peer(self, peer_id, name, public_key):
        self.added.append((peer_id, name, public_key))
        self.peers = [peer for peer in self.peers
                       if peer.get('peer_id') != peer_id]
        peer = {'peer_id': peer_id, 'name': name,
                'public_key': public_key, 'transit_ip': '10.9.0.50'}
        self.peers.append(peer)
        result = dict(self.info)
        result.update({'transit_ip': peer['transit_ip'], 'psk': 'PEERPSK'})
        return result

    def remove_peer(self, public_key=None, peer_id=None):
        self.removed.append((public_key, peer_id))
        self.peers = [peer for peer in self.peers
                       if peer.get('peer_id') != peer_id]
        return True


class SmartRouteServiceTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        FakeSRM.calls = []
        FakeSRM.last = None
        FakeSRM.throw_routes = 37
        FakeSRM.repaired_to = 37
        FakeSRM.forced_exit_routes = 0
        FakeSRM.throw_routes_unknown = False
        FakeSRM.merged_v4 = 37
        FakeSRM.forced_exit_v4 = 0
        FakeSRM.host_status_error = None
        FakeSRM.ensure_updater_error = None
        FakeSRM.fail_enable = False
        FakeSRM.ready = True
        FakeSRM.route_failures = []
        FakeSRM.route_failures_after = None
        FakeSRM.repair_count = 0
        FakeSRM.route_paths = {}
        FakeSRM.route_path_error = None
        FakeSRM.migrate_state = 'unchanged'
        FakeSRM.migrate_fail = False
        FakeSRM.fail_status = False
        self.store = {'data': make_data()}
        self.awg = FakeAWG()
        self.dns_calls = []
        self.now = 1_700_000_000.0
        self.warp_linked = set()

        async def apply_dns(server_id, protocol, enabled):
            self.dns_calls.append((server_id, protocol, enabled))

        def load():
            return self.store['data']

        def save(data):
            self.store['data'] = data

        self.svc = SmartRouteService(
            load_data=load,
            save_data=save,
            data_lock=asyncio.Lock(),
            get_ssh=lambda server: object(),
            awg_manager_factory=lambda ssh: self.awg,
            protocol_base=lambda p: 'awg' if p.startswith('awg') else p,
            awg_protocols={'awg'},
            apply_dns_via_exit=apply_dns,
            time_fn=lambda: self.now,
            warp_active=lambda server, protocol: protocol in self.warp_linked,
        )
        patcher = mock.patch.object(smartroute_service, 'SmartRouteManager', FakeSRM)
        patcher.start()
        self.addCleanup(patcher.stop)

    def add_split(self, protocol='awg4'):
        self.store['data']['servers'][0]['protocols'][protocol] = {
            'exit_link': {'exit_uid': 'EXITUID', 'smart_route': True,
                          'dns_via_exit': False}}

    # ----- split_instances (pure) -----

    def test_split_instances_lists_only_flagged(self):
        pairs = split_instances(self.store['data'], 0)
        self.assertEqual([p for p, _ in pairs], ['awg2'])

    def test_split_instances_bad_server_id(self):
        self.assertEqual(split_instances(self.store['data'], 7), [])
        self.assertEqual(split_instances(self.store['data'], '0'), [])

    async def test_warp_exceptions_require_the_plugin_and_matching_server(self):
        with mock.patch.object(smartroute_service, 'SmartRouteWarpManager') as manager:
            with self.assertRaises(SmartRouteError) as error:
                await self.svc.set_warp_policy(
                    0, 'srv-entry', [], ['shop.example.com'], True)
            self.assertEqual(error.exception.code, 'smartroute_warp_required')
            manager.assert_not_called()
            self.assertNotIn('warp', self.store['data']['servers'][0]['smartroute'])

            self.store['data']['servers'][0]['warp'] = {'installed': True}
            with self.assertRaises(SmartRouteError) as error:
                await self.svc.set_warp_policy(0, 'another-server', [], [], False)
            self.assertEqual(error.exception.code, 'server_changed')
            manager.assert_not_called()

    async def test_clearing_warp_policy_without_warp_drops_exit_and_routes(self):
        server = self.store['data']['servers'][0]
        self.store['data']['servers'].append({
            'uid': 'exit-node-uid', 'name': 'EXIT-NODE', 'host': '203.0.113.10',
            'protocols': {'exit': {'installed': True, 'port': '55520',
                                    'subnet': '10.9.0.0/24'}},
        })
        fake_exit = FakeExitManager()
        self.svc.exit_manager_factory = lambda ssh: fake_exit
        net = '198.51.100.0/24'
        expected = ipaddress.IPv4Network(net)
        with mock.patch.object(
                smartroute_service.SmartRouteService, '_read_special_profile_meta',
                return_value={}), \
                mock.patch.object(
                    smartroute_service.SmartRouteService, '_write_special_profile'
                ), \
                mock.patch.object(
                    smartroute_service, 'generate_wg_keypair',
                    return_value=('PRIVATEKEY', 'PUBLICKEY')), \
                mock.patch.object(FakeSRM, 'direct_ipv4_prefixes', create=True,
                                   return_value=[expected]), \
                mock.patch.object(smartroute_service, 'SmartRouteWarpManager') as factory, \
                mock.patch('smartroute_warp_policy.is_public_ipv4', return_value=True):
            manager = factory.return_value
            manager.sync.return_value = {'profile': True, 'healthy': True,
                                          'active': [net]}
            manager.clear.return_value = True
            await self.svc.set_warp_policy(
                0, 'srv-entry', [net], ['shop.example.com'], True,
                exit_uid='exit-node-uid')
            self.assertEqual(server['smartroute']['warp']['exit_uid'], 'exit-node-uid')

            # Clearing every field, including the exit node, must persist even
            # when Cloudflare WARP is not installed on this server.
            result = await self.svc.set_warp_policy(
                0, 'srv-entry', [], [], True, exit_uid='')
            self.assertEqual(result['warp']['exit_uid'], '')
            self.assertEqual(result['warp']['cidrs'], [])
            self.assertEqual(result['warp']['domains'], [])
            self.assertFalse(result['warp']['collect'])
            self.assertEqual(server['smartroute']['warp']['exit_uid'], '')
            self.assertEqual(server['smartroute']['warp']['cidrs'], [])
            self.assertEqual(server['smartroute']['warp']['domains'], [])
            self.assertFalse(server['smartroute']['warp']['collect'])
            self.assertIn((None, 'smartroute:srv-entry:awg2'), fake_exit.removed)
            manager.clear.assert_called_with('awg2')

    async def test_warp_checks_collect_evidence_without_approving_a_route(self):
        server = self.store['data']['servers'][0]
        server['warp'] = {'installed': True}
        net = '198.51.100.0/24'
        expected = ipaddress.IPv4Network(net)
        with mock.patch.object(FakeSRM, 'direct_ipv4_prefixes', create=True,
                               return_value=[expected]), \
                mock.patch.object(smartroute_service, 'SmartRouteWarpManager') as factory, \
                mock.patch('smartroute_warp_policy.is_public_ipv4', return_value=True):
            manager = factory.return_value
            manager.sync.return_value = {'profile': True, 'healthy': True, 'active': []}
            manager.sample.return_value = [('shop.example.com', '198.51.100.5')]
            await self.svc.set_warp_policy(0, 'srv-entry', [], ['SHOP.example.com'], True)
            await self.svc.reconcile_warp()
            await self.svc.reconcile_warp()
            manager.sample.assert_called_once_with('awg2', ['shop.example.com'])
            self.assertEqual(server['smartroute']['warp']['cidrs'], [])
            candidates = server['smartroute']['warp']['candidates']
            self.assertEqual(candidates[0]['cidr'], net)
            self.assertEqual(candidates[0]['sites'], {'shop.example.com': '198.51.100.5'})
            self.assertTrue(all(call.args[1] == [] for call in manager.sync.call_args_list))

            manager.sync.return_value = {'profile': True, 'healthy': True, 'active': [net]}
            result = await self.svc.set_warp_policy(0, 'srv-entry', [net], [], False)
            self.assertEqual(result['warp']['cidrs'], [net])
            self.assertEqual(result['warp']['candidates'], [])
            manager.sync.assert_called_with('awg2', [net], mock.ANY, probe=False)
            self.assertEqual(result['warp']['instances']['awg2']['active'], [net])

            manager.reset_mock()
            manager.clear.return_value = False
            result = await self.svc.set_warp_policy(0, 'srv-entry', [], [], False)
            self.assertTrue(result['warp']['instances']['awg2']['cleanup_failed'])
            manager.clear.assert_called_once_with('awg2')

            manager.clear.return_value = True
            await self.svc.reconcile_warp()
            manager.sync.assert_not_called()
            self.assertEqual(manager.clear.call_count, 2)
            self.assertEqual((await self.svc.status(0))['warp']['instances'], {})

    async def test_selected_exit_node_carries_special_networks(self):
        self.store['data']['servers'].append({
            'uid': 'exit-node-uid', 'name': 'EXIT-NODE', 'host': '203.0.113.10',
            'protocols': {'exit': {'installed': True, 'port': '55520',
                                    'subnet': '10.9.0.0/24'}},
        })
        fake_exit = FakeExitManager()
        self.svc.exit_manager_factory = lambda ssh: fake_exit
        net = '198.51.100.0/24'
        expected = ipaddress.IPv4Network(net)
        with mock.patch.object(
                smartroute_service.SmartRouteService, '_read_special_profile_meta',
                return_value={}), \
                mock.patch.object(
                    smartroute_service.SmartRouteService, '_write_special_profile'
                ) as write_profile, \
                mock.patch.object(
                    smartroute_service, 'generate_wg_keypair',
                    return_value=('PRIVATEKEY', 'PUBLICKEY')), \
                mock.patch.object(FakeSRM, 'direct_ipv4_prefixes', create=True,
                                   return_value=[expected]), \
                mock.patch.object(smartroute_service, 'SmartRouteWarpManager') as factory, \
                mock.patch('smartroute_warp_policy.is_public_ipv4', return_value=True):
            manager = factory.return_value
            manager.sync.return_value = {'profile': True, 'healthy': True,
                                          'active': [net]}
            result = await self.svc.set_warp_policy(
                0, 'srv-entry', [net], [], False, exit_uid='exit-node-uid')

            self.assertEqual(result['warp']['exit_uid'], 'exit-node-uid')
            self.assertTrue(result['warp']['available'])
            self.assertEqual(result['warp']['exit_nodes'][0]['uid'],
                             'exit-node-uid')
            self.assertEqual(fake_exit.added[0][0],
                             'smartroute:srv-entry:awg2')
            self.assertEqual(fake_exit.added[0][2], 'PUBLICKEY')
            manager.sync.assert_called_once_with(
                'awg2', [net], '77.88.8.8', probe=False,
                profile_path='/opt/amnezia/awg/warp/awg2/special-exit.conf')
            profile_text = write_profile.call_args.args[3]
            self.assertIn('PrivateKey = PRIVATEKEY', profile_text)
            self.assertIn('PublicKey = EXITPUBLICKEY', profile_text)
            self.assertIn('PresharedKey = PEERPSK', profile_text)
            self.assertIn('Address = 10.9.0.50/24', profile_text)
            self.assertIn('Endpoint = 203.0.113.10:55520', profile_text)
            self.assertIn('Table = off', profile_text)
            self.assertIn('Jc = 4', profile_text)
            self.assertIn('H1 = 1', profile_text)

    async def test_selected_exit_profile_is_reused_when_peer_matches(self):
        self.store['data']['servers'].append({
            'uid': 'exit-node-uid', 'name': 'EXIT-NODE', 'host': '203.0.113.10',
            'protocols': {'exit': {'installed': True, 'port': '55520',
                                    'subnet': '10.9.0.0/24'}},
        })
        fake_exit = FakeExitManager()
        fake_exit.peers.append({'peer_id': 'smartroute:srv-entry:awg2',
                                 'public_key': 'PUBLICKEY',
                                 'transit_ip': '10.9.0.50'})
        self.svc.exit_manager_factory = lambda ssh: fake_exit
        net = '198.51.100.0/24'
        expected = ipaddress.IPv4Network(net)
        meta = {'EXITUID': 'exit-node-uid', 'EXITPUB': 'EXITPUBLICKEY',
                'ENTRYPUB': 'PUBLICKEY', 'ADDR': '10.9.0.50/24'}
        with mock.patch.object(
                smartroute_service.SmartRouteService, '_read_special_profile_meta',
                return_value=meta), \
                mock.patch.object(
                    smartroute_service.SmartRouteService, '_write_special_profile'
                ) as write_profile, \
                mock.patch.object(FakeSRM, 'direct_ipv4_prefixes', create=True,
                                   return_value=[expected]), \
                mock.patch.object(smartroute_service, 'SmartRouteWarpManager') as factory, \
                mock.patch('smartroute_warp_policy.is_public_ipv4', return_value=True):
            manager = factory.return_value
            manager.sync.return_value = {'profile': True, 'healthy': True,
                                          'active': [net]}
            await self.svc.set_warp_policy(
                0, 'srv-entry', [net], [], False, exit_uid='exit-node-uid')
            self.assertEqual(fake_exit.added, [])
            write_profile.assert_not_called()
            self.assertIsNotNone(manager.sync.call_args.kwargs.get('profile_path'))

    async def test_unknown_exit_node_is_rejected(self):
        self.store['data']['servers'][0]['warp'] = {'installed': True}
        with mock.patch.object(smartroute_service, 'SmartRouteWarpManager'):
            with self.assertRaises(SmartRouteError) as error:
                await self.svc.set_warp_policy(
                    0, 'srv-entry', [], [], False, exit_uid='missing-exit')
        self.assertEqual(error.exception.code, 'smartroute_warp_exit_not_found')

    async def test_warp_rejects_non_direct_network_and_resolver_overlap(self):
        server = self.store['data']['servers'][0]
        server['warp'] = {'installed': True}
        server['smartroute']['direct_dns'] = '192.0.2.1'
        with mock.patch.object(FakeSRM, 'direct_ipv4_prefixes', create=True,
                               return_value=[ipaddress.IPv4Network('192.0.2.0/24')]), \
                mock.patch('smartroute_warp_policy.is_public_ipv4', return_value=True):
            for cidr, code in [('203.0.113.0/24', 'smartroute_warp_not_direct'),
                               ('192.0.2.0/24', 'smartroute_warp_dns_conflict')]:
                with self.subTest(cidr=cidr), self.assertRaises(SmartRouteError) as error:
                    await self.svc.set_warp_policy(0, 'srv-entry', [cidr], [], False)
                self.assertEqual(error.exception.code, code)
        self.assertNotIn('warp', server['smartroute'])

    async def test_warp_scan_does_not_block_settings_or_publish_after_collection_is_disabled(self):
        server = self.store['data']['servers'][0]
        server['warp'] = {'installed': True}
        entered = threading.Event()
        release = threading.Event()

        def delayed_sample(protocol, domains):
            entered.set()
            if not release.wait(5):
                raise TimeoutError('settings were blocked by the scan')
            return [('shop.example.com', '198.51.100.5')]

        with mock.patch.object(FakeSRM, 'direct_ipv4_prefixes', create=True,
                               return_value=[ipaddress.IPv4Network('198.51.100.0/24')]), \
                mock.patch.object(smartroute_service, 'SmartRouteWarpManager') as factory, \
                mock.patch('smartroute_warp_policy.is_public_ipv4', return_value=True):
            manager = factory.return_value
            manager.sync.return_value = {'profile': True, 'healthy': True, 'active': []}
            manager.sample.side_effect = delayed_sample
            await self.svc.set_warp_policy(0, 'srv-entry', [], ['shop.example.com'], True)
            job = asyncio.create_task(self.svc.reconcile_warp())
            try:
                self.assertTrue(await asyncio.to_thread(entered.wait, 2))
                await asyncio.wait_for(self.svc.set_warp_policy(0, 'srv-entry', [], [], False), 2)
            finally:
                release.set()
                await job
            self.assertEqual(server['smartroute']['warp']['candidates'], [])

    # ----- install / uninstall -----

    async def test_install_marks_installed(self):
        self.store['data']['servers'][0]['smartroute']['installed'] = False
        out = await self.svc.install(0)
        self.assertEqual(out['status'], 'success')
        self.assertTrue(self.store['data']['servers'][0]['smartroute']['installed'])
        self.assertEqual(FakeSRM.calls,
                         [('install', phase)
                          for phase in SmartRouteService.INSTALL_PHASES])

    async def test_install_restores_custom_routes(self):
        settings = self.store['data']['servers'][0]['smartroute']
        settings['installed'] = False
        settings['own_subnets'] = ['10.0.0.0/8']
        settings['exit_subnets'] = ['1.1.1.1/32']
        out = await self.svc.install(0)
        self.assertEqual(out['status'], 'success')
        restored = ('set_custom_routes', ('10.0.0.0/8',), ('1.1.1.1/32',))
        self.assertIn(restored, FakeSRM.calls)
        self.assertGreater(FakeSRM.calls.index(restored),
                           FakeSRM.calls.index(('install', 'verify')))

    async def test_install_reports_every_phase_line(self):
        self.store['data']['servers'][0]['smartroute']['installed'] = False
        seen = []
        out = await self.svc.install(
            0, progress=lambda stage, line: seen.append((stage, line)))
        self.assertEqual(out['status'], 'success')
        self.assertEqual([stage for stage, _ in seen],
                         list(SmartRouteService.INSTALL_PHASES))
        self.assertIn(('download', 'smartroute: download: done'), seen)
        self.assertTrue(out['log'])

    async def test_install_failure_keeps_the_app_uninstalled(self):
        self.store['data']['servers'][0]['smartroute']['installed'] = False
        seen = []
        original = FakeSRM.install

        def flaky(self, phase='all', on_line=None):
            if phase == 'units':
                raise SmartRouteError('ssh_failed', 'ssh failed')
            return original(self, phase, on_line)

        with mock.patch.object(FakeSRM, 'install', flaky):
            with self.assertRaises(SmartRouteError):
                await self.svc.install(
                    0, progress=lambda stage, line: seen.append((stage, line)))
        self.assertFalse(self.store['data']['servers'][0]['smartroute']['installed'])
        # The phase that produced output is still reported, plus the error.
        self.assertIn(('script', 'smartroute: script: done'), seen)
        self.assertTrue(any(stage == 'units' and 'ERROR' in line
                            for stage, line in seen))

    async def test_install_bad_server(self):
        with self.assertRaises(SmartRouteError) as ctx:
            await self.svc.install(9)
        self.assertEqual(ctx.exception.code, 'server_not_found')

    # ----- identity: a long SSH call must not persist to a reordered server -----

    async def test_install_persists_by_uid_after_reorder(self):
        original = make_data()
        original['servers'][0]['smartroute']['installed'] = False
        reordered = {'servers': [
            {'uid': 'other', 'name': 'OTHER', 'protocols': {}},
            original['servers'][0],
        ]}
        calls = {'n': 0}

        def load_seq():
            calls['n'] += 1
            return original if calls['n'] == 1 else reordered

        self.svc.load_data = load_seq
        saved = {}
        self.svc.save_data = lambda data: saved.__setitem__('data', data)
        out = await self.svc.install(0)
        self.assertEqual(out['status'], 'success')
        # Persisted to the uid, not to whatever now sits at index 0.
        self.assertTrue(saved['data']['servers'][1]['smartroute']['installed'])
        self.assertNotIn('smartroute', saved['data']['servers'][0])

    async def test_install_aborts_when_server_removed_during_ssh(self):
        original = make_data()
        original['servers'][0]['smartroute']['installed'] = False
        replaced = {'servers': [{'uid': 'other', 'name': 'OTHER', 'protocols': {}}]}
        calls = {'n': 0}

        def load_seq():
            calls['n'] += 1
            return original if calls['n'] == 1 else replaced

        self.svc.load_data = load_seq
        saved = {}
        self.svc.save_data = lambda data: saved.__setitem__('data', data)
        with self.assertRaises(SmartRouteError) as ctx:
            await self.svc.install(0)
        self.assertEqual(ctx.exception.code, 'server_changed')
        self.assertNotIn('data', saved)
        self.assertNotIn('smartroute', replaced['servers'][0])

    async def test_install_aborts_when_endpoint_changes(self):
        original = make_data()
        original['servers'][0].update(host='192.0.2.1', ssh_port=22, username='root')
        original['servers'][0]['smartroute']['installed'] = False
        changed = {'servers': [dict(original['servers'][0], host='192.0.2.2')]}
        calls = {'n': 0}

        def load_seq():
            calls['n'] += 1
            return original if calls['n'] == 1 else changed

        self.svc.load_data = load_seq
        saved = {}
        self.svc.save_data = lambda data: saved.__setitem__('data', data)
        with self.assertRaises(SmartRouteError) as ctx:
            await self.svc.install(0)
        self.assertEqual(ctx.exception.code, 'server_changed')
        self.assertEqual(ctx.exception.status_code, 409)
        self.assertNotIn('data', saved)

    async def test_uninstall_rolls_back_instances_before_host_cleanup(self):
        out = await self.svc.uninstall(0)
        calls = FakeSRM.calls
        # container rollback happens before the host uninstall
        self.assertLess(calls.index(('disable_instance', 'amnezia-awg2',
                                     '/opt/amnezia/awg/awg2/wg0.conf', SUBNET_DEFAULT)),
                        calls.index(('uninstall',)))
        # link state: flag off, lost-badge on, app not installed
        link = self.store['data']['servers'][0]['protocols']['awg2']['exit_link']
        self.assertFalse(link['smart_route'])
        self.assertTrue(link['smart_route_lost'])
        self.assertFalse(self.store['data']['servers'][0]['smartroute']['installed'])
        # exit-link plumbing re-synced so traffic stays on exit0
        self.assertEqual(self.awg.exit_applies, ['awg2'])
        self.assertEqual(out['rolled_back'], ['awg2'])

    async def test_uninstall_aborts_when_container_rollback_fails(self):
        # Review hardening: proceeding after a failed rollback would delete
        # the markers/timer and strand throw routes nobody manages. Fail-stop
        # leaves the app fully intact so the uninstall can be retried.
        original = FakeSRM.disable_instance

        def flaky(self, container, config_path, subnet_default):
            if container == 'amnezia-awg2':
                raise RuntimeError('docker exec failed')
            return original(self, container, config_path, subnet_default)

        with mock.patch.object(FakeSRM, 'disable_instance', flaky):
            with self.assertRaises(SmartRouteError) as ctx:
                await self.svc.uninstall(0)
        self.assertEqual(ctx.exception.code, 'rollback_incomplete')
        self.assertEqual(ctx.exception.status_code, 409)
        # no host cleanup ran, nothing recorded as removed
        self.assertNotIn(('uninstall',), FakeSRM.calls)
        self.assertTrue(self.store['data']['servers'][0]['smartroute']['installed'])
        link = self.store['data']['servers'][0]['protocols']['awg2']['exit_link']
        self.assertFalse(link.get('smart_route_lost', False))

    async def test_uninstall_without_splits(self):
        self.store['data']['servers'][0]['protocols']['awg2']['exit_link']['smart_route'] = False
        out = await self.svc.uninstall(0)
        self.assertEqual(out['rolled_back'], [])
        self.assertEqual(self.awg.exit_applies, [])

    # ----- status / lists -----

    async def test_status_merges_host_and_data(self):
        out = await self.svc.status(0)
        self.assertTrue(out['installed'])
        self.assertEqual(out['host']['prefixes_v4'], 8000)
        self.assertEqual(out['host']['script_version'], 10)
        self.assertEqual(out['host']['aggregator_version'], 4)
        self.assertEqual(out['split_instances'], ['awg2'])
        self.assertFalse(out['dns_via_exit'])

    async def test_status_not_installed_when_flag_off(self):
        self.store['data']['servers'][0]['smartroute']['installed'] = False
        out = await self.svc.status(0)
        self.assertFalse(out['installed'])
        self.assertFalse(self.svc.is_enabled_in_data(self.store['data'], 0))
        self.assertFalse(self.svc.is_enabled_in_data(self.store['data'], 42))

    async def test_status_not_installed_skips_the_ssh_probe(self):
        self.store['data']['servers'][0]['smartroute']['installed'] = False
        with mock.patch.object(smartroute_service, 'SmartRouteManager',
                               side_effect=AssertionError('SSH probe must not run')):
            out = await self.svc.status(0)
        self.assertFalse(out['installed'])
        self.assertEqual(out['host'], {})

    async def test_set_own_subnets_validates(self):
        with self.assertRaises(SmartRouteError) as ctx:
            await self.svc.set_own_subnets(0, ['not-a-cidr'])
        self.assertEqual(ctx.exception.code, 'invalid_cidr')

    async def test_set_own_subnets_stores_and_refreshes_splits(self):
        out = await self.svc.set_own_subnets(0, ['192.168.0.0/16', '10.0.0.0/8'])
        direct = ['10.0.0.0/8', '192.168.0.0/16']
        self.assertEqual(out['own_subnets'], direct)
        self.assertEqual(out['exit_subnets'], [])
        sm = self.store['data']['servers'][0]['smartroute']
        self.assertEqual(sm['own_subnets'], direct)
        self.assertEqual(sm['exit_subnets'], [])
        self.assertIn(('set_custom_routes', tuple(direct), ()), FakeSRM.calls)
        self.assertIn(('refresh_instance', 'amnezia-awg2',
                       '/opt/amnezia/awg/awg2/wg0.conf', SUBNET_DEFAULT),
                      FakeSRM.calls)

    async def test_set_own_subnets_preserves_forced_exit_routes(self):
        out = await self.svc.set_own_subnets(
            0, ['10.0.0.0/8'], exit_cidrs=['1.1.1.1/32'])
        self.assertEqual(out['own_subnets'], ['10.0.0.0/8'])
        self.assertEqual(out['exit_subnets'], ['1.1.1.1/32'])
        sm = self.store['data']['servers'][0]['smartroute']
        self.assertEqual(sm['exit_subnets'], ['1.1.1.1/32'])
        self.assertIn(('set_custom_routes', ('10.0.0.0/8',), ('1.1.1.1/32',)),
                      FakeSRM.calls)

    async def test_set_own_subnets_rejects_conflict_before_manager_call(self):
        with self.assertRaises(SmartRouteError) as ctx:
            await self.svc.set_own_subnets(
                0, ['10.0.0.0/8'], exit_cidrs=['10.1.0.0/16'])
        self.assertEqual(ctx.exception.code, 'route_conflict')
        self.assertEqual(FakeSRM.calls, [])
        self.assertIsNone(FakeSRM.last)

    # ----- per-instance split toggle -----

    async def test_set_split_requires_app(self):
        self.store['data']['servers'][0]['smartroute']['installed'] = False
        with self.assertRaises(SmartRouteError) as ctx:
            await self.svc.set_split(0, 'awg', True)
        self.assertEqual(ctx.exception.code, 'app_not_installed')
        self.assertEqual(ctx.exception.status_code, 409)

    async def test_set_split_requires_exit_link(self):
        with self.assertRaises(SmartRouteError) as ctx:
            await self.svc.set_split(0, 'awg3', True)
        self.assertEqual(ctx.exception.code, 'not_linked')

    async def test_set_split_rejects_non_awg(self):
        with self.assertRaises(SmartRouteError) as ctx:
            await self.svc.set_split(0, 'wg', True)
        self.assertEqual(ctx.exception.code, 'protocol_not_awg')

    async def test_set_split_enable_rejects_server_dns_via_exit(self):
        self.store['data']['servers'][0]['smartroute']['dns_via_exit'] = True
        with self.assertRaises(SmartRouteError) as ctx:
            await self.svc.set_split(0, 'awg', True)
        self.assertEqual(ctx.exception.code, 'dns_via_exit_conflicts_split')
        self.assertEqual(ctx.exception.status_code, 409)
        self.assertEqual(FakeSRM.calls, [])
        self.assertEqual(self.dns_calls, [])
        self.assertEqual(self.awg.dns_writes, [])
        link = self.store['data']['servers'][0]['protocols']['awg']['exit_link']
        self.assertFalse(link['smart_route'])

    async def test_set_split_enable_requires_ready_prefix_list(self):
        FakeSRM.ready = False
        with self.assertRaises(SmartRouteError) as ctx:
            await self.svc.set_split(0, 'awg', True)
        self.assertEqual(ctx.exception.code, 'list_not_ready')
        self.assertEqual(ctx.exception.status_code, 409)
        self.assertEqual(FakeSRM.calls, [('list_ready',)])
        link = self.store['data']['servers'][0]['protocols']['awg']['exit_link']
        self.assertFalse(link['smart_route'])

    async def test_set_split_enable_rejects_link_dns_via_exit(self):
        # The server-level flag is not the only bypass: the per-link flag turns
        # on the same exit DNS mechanism for this instance.
        link = self.store['data']['servers'][0]['protocols']['awg']['exit_link']
        link['dns_via_exit'] = True
        with self.assertRaises(SmartRouteError) as ctx:
            await self.svc.set_split(0, 'awg', True)
        self.assertEqual(ctx.exception.code, 'dns_via_exit_conflicts_split')
        self.assertEqual(ctx.exception.status_code, 409)
        self.assertEqual(FakeSRM.calls, [])
        self.assertEqual(self.dns_calls, [])
        self.assertEqual(self.awg.dns_writes, [])
        self.assertFalse(link['smart_route'])

    async def test_set_split_enable_with_clean_dns_flags_does_not_touch_dns(self):
        server = self.store['data']['servers'][0]
        server['smartroute']['dns_via_exit'] = False
        for proto in ('awg', 'awg2'):
            link = server['protocols'][proto]['exit_link']
            link['smart_route'] = False
            link['dns_via_exit'] = False

        out = await self.svc.set_split(0, 'awg', True)
        self.assertTrue(out['smart_route'])
        self.assertIn(('enable_instance', 'amnezia-awg',
                       '/opt/amnezia/awg/awg/wg0.conf', SUBNET_DEFAULT),
                      FakeSRM.calls)
        self.assertEqual(self.dns_calls, [])

    async def test_set_split_disable(self):
        out = await self.svc.set_split(0, 'awg2', False)
        self.assertFalse(out['smart_route'])
        self.assertIn(('disable_instance', 'amnezia-awg2',
                       '/opt/amnezia/awg/awg2/wg0.conf', SUBNET_DEFAULT),
                      FakeSRM.calls)
        link = self.store['data']['servers'][0]['protocols']['awg2']['exit_link']
        self.assertFalse(link['smart_route'])

    async def test_set_split_rejected_when_instance_uses_full_warp(self):
        self.warp_linked.add('awg')
        with self.assertRaises(SmartRouteError) as ctx:
            await self.svc.set_split(0, 'awg', True)
        self.assertEqual(ctx.exception.code, 'smartroute_warp_already_linked')
        self.assertEqual(ctx.exception.status_code, 409)
        self.assertNotIn('enable_instance', [call[0] for call in FakeSRM.calls])

    async def test_set_split_disable_allowed_when_instance_uses_full_warp(self):
        self.warp_linked.add('awg2')
        out = await self.svc.set_split(0, 'awg2', False)
        self.assertFalse(out['smart_route'])

    async def test_set_split_idempotent(self):
        out = await self.svc.set_split(0, 'awg2', True)
        self.assertTrue(out.get('unchanged'))
        self.assertNotIn(('enable_instance', 'amnezia-awg2',
                          '/opt/amnezia/awg/awg2/wg0.conf', SUBNET_DEFAULT),
                         FakeSRM.calls)

    async def test_set_split_reenable_clears_lost_badge(self):
        self.store['data']['servers'][0]['protocols']['awg2']['exit_link']['smart_route_lost'] = True
        out = await self.svc.set_split(0, 'awg2', True)
        self.assertFalse(out.get('unchanged'))
        link = self.store['data']['servers'][0]['protocols']['awg2']['exit_link']
        self.assertFalse(link['smart_route_lost'])
        self.assertIn(('enable_instance', 'amnezia-awg2',
                       '/opt/amnezia/awg/awg2/wg0.conf', SUBNET_DEFAULT),
                      FakeSRM.calls)

    # ----- DNS choice -----

    async def test_set_dns_via_exit_rejects_active_splits(self):
        with self.assertRaises(SmartRouteError) as ctx:
            await self.svc.set_dns_via_exit(0, True)
        self.assertEqual(ctx.exception.code, 'dns_via_exit_conflicts_split')
        self.assertEqual(ctx.exception.status_code, 409)
        self.assertFalse(self.store['data']['servers'][0]['smartroute']['dns_via_exit'])
        self.assertEqual(self.dns_calls, [])

    async def test_set_dns_via_exit_conflict_does_not_apply_per_instance_dns(self):
        apply_dns = mock.AsyncMock()
        self.svc.apply_dns_via_exit = apply_dns
        link = self.store['data']['servers'][0]['protocols']['awg2']['exit_link']
        link['dns_via_exit'] = True
        with self.assertRaises(SmartRouteError) as ctx:
            await self.svc.set_dns_via_exit(0, True)
        self.assertEqual(ctx.exception.code, 'dns_via_exit_conflicts_split')
        apply_dns.assert_not_awaited()
        self.assertTrue(link['dns_via_exit'])
        self.assertFalse(self.store['data']['servers'][0]['smartroute']['dns_via_exit'])

    async def test_set_dns_via_exit_can_disable_with_active_splits(self):
        self.store['data']['servers'][0]['smartroute']['dns_via_exit'] = True
        link = self.store['data']['servers'][0]['protocols']['awg2']['exit_link']
        link['dns_via_exit'] = True
        out = await self.svc.set_dns_via_exit(0, False)
        self.assertFalse(out['dns_via_exit'])
        self.assertFalse(self.store['data']['servers'][0]['smartroute']['dns_via_exit'])
        self.assertEqual(self.dns_calls, [(0, 'awg2', False)])
        self.assertEqual(out['results'], [{'protocol': 'awg2', 'status': 'success'}])

    # ----- counters -----

    async def test_counters_disabled_without_split(self):
        out = await self.svc.counters(0, 'awg')
        self.assertEqual(out, {'enabled': False})
        self.assertEqual(FakeSRM.calls, [])

    async def test_counters_reads_acct_chain(self):
        out = await self.svc.counters(0, 'awg2')
        self.assertTrue(out['enabled'])
        self.assertEqual(out['direct'], {'pkts': 7, 'bytes': 700})
        self.assertEqual(out['via_exit_in'], {'pkts': 3, 'bytes': 300})
        self.assertEqual(out['throw_routes'], 37)
        self.assertEqual(out['forced_exit_routes'], 0)

    # ----- global pause/resume (card toggle) -----

    async def test_set_enabled_requires_installed(self):
        self.store['data']['servers'][0]['smartroute']['installed'] = False
        with self.assertRaises(SmartRouteError) as ctx:
            await self.svc.set_enabled(0, False)
        self.assertEqual(ctx.exception.code, 'app_not_installed')
        self.assertEqual(ctx.exception.status_code, 409)

    async def test_set_enabled_idempotent(self):
        out = await self.svc.set_enabled(0, True)
        self.assertTrue(out.get('unchanged'))
        self.assertNotIn(('disable_instance', 'amnezia-awg2',
                          '/opt/amnezia/awg/awg2/wg0.conf', SUBNET_DEFAULT),
                         FakeSRM.calls)

    async def test_set_enabled_pause_rolls_instances_back(self):
        out = await self.svc.set_enabled(0, False)
        self.assertFalse(out['enabled'])
        self.assertEqual(out['applied'], ['awg2'])
        self.assertIn(('disable_instance', 'amnezia-awg2',
                       '/opt/amnezia/awg/awg2/wg0.conf', SUBNET_DEFAULT),
                      FakeSRM.calls)
        # preference is kept so a resume restores it
        self.assertTrue(self.store['data']['servers'][0]['protocols']['awg2']['exit_link']['smart_route'])
        self.assertFalse(self.store['data']['servers'][0]['smartroute']['enabled'])

    async def test_set_enabled_resume_reapplies(self):
        self.store['data']['servers'][0]['smartroute']['enabled'] = False
        out = await self.svc.set_enabled(0, True)
        self.assertTrue(out['enabled'])
        self.assertIn(('enable_instance', 'amnezia-awg2',
                       '/opt/amnezia/awg/awg2/wg0.conf', SUBNET_DEFAULT),
                      FakeSRM.calls)

    async def test_set_enabled_partial_failure_aborts_without_recording(self):
        # Review hardening: a partial pause/resume must NOT be recorded as the
        # new global state - the panel would report a state at least one
        # container does not have. Fail-stop keeps the old flag (retryable).
        def flaky(self_, container, config_path, subnet_default):
            raise RuntimeError('docker exec failed')
        with mock.patch.object(FakeSRM, 'disable_instance', flaky):
            with self.assertRaises(SmartRouteError) as ctx:
                await self.svc.set_enabled(0, False)
        self.assertEqual(ctx.exception.code, 'partial_failure')
        self.assertEqual(ctx.exception.status_code, 409)
        self.assertIn('awg2', str(ctx.exception))
        # the stored flag is untouched (absent means default-enabled), so
        # retrying the pause is safe
        self.assertTrue(self.store['data']['servers'][0]['smartroute'].get('enabled', True))

    async def test_set_enabled_partial_pause_rolls_applied_instances_back(self):
        self.add_split('awg4')
        original = FakeSRM.disable_instance

        def flaky(self_, container, config_path, subnet_default):
            if container == 'amnezia-awg4':
                raise RuntimeError('docker exec failed')
            return original(self_, container, config_path, subnet_default)

        with mock.patch.object(FakeSRM, 'disable_instance', flaky):
            with self.assertRaises(SmartRouteError) as ctx:
                await self.svc.set_enabled(0, False)
        self.assertEqual(ctx.exception.code, 'partial_failure')
        self.assertEqual(ctx.exception.status_code, 409)
        self.assertIn('Rolled back', str(ctx.exception))
        # awg2 was paused, then rolled back to split in the opposite direction
        self.assertIn(('disable_instance', 'amnezia-awg2',
                       '/opt/amnezia/awg/awg2/wg0.conf', SUBNET_DEFAULT),
                      FakeSRM.calls)
        self.assertIn(('enable_instance', 'amnezia-awg2',
                       '/opt/amnezia/awg/awg2/wg0.conf', SUBNET_DEFAULT),
                      FakeSRM.calls)
        self.assertNotIn(('enable_instance', 'amnezia-awg4',
                          '/opt/amnezia/awg/awg4/wg0.conf', SUBNET_DEFAULT),
                         FakeSRM.calls)
        sm = self.store['data']['servers'][0]['smartroute']
        self.assertTrue(sm.get('enabled', True))

    async def test_set_enabled_partial_resume_rolls_applied_instances_back(self):
        self.store['data']['servers'][0]['smartroute']['enabled'] = False
        self.add_split('awg4')
        original = FakeSRM.enable_instance

        def flaky(self_, container, config_path, subnet_default):
            if container == 'amnezia-awg4':
                raise RuntimeError('docker exec failed')
            return original(self_, container, config_path, subnet_default)

        with mock.patch.object(FakeSRM, 'enable_instance', flaky):
            with self.assertRaises(SmartRouteError) as ctx:
                await self.svc.set_enabled(0, True)
        self.assertEqual(ctx.exception.code, 'partial_failure')
        # awg2 was resumed, then rolled back to "everything via the exit"
        self.assertIn(('enable_instance', 'amnezia-awg2',
                       '/opt/amnezia/awg/awg2/wg0.conf', SUBNET_DEFAULT),
                      FakeSRM.calls)
        self.assertIn(('disable_instance', 'amnezia-awg2',
                       '/opt/amnezia/awg/awg2/wg0.conf', SUBNET_DEFAULT),
                      FakeSRM.calls)
        self.assertFalse(self.store['data']['servers'][0]['smartroute']['enabled'])

    async def test_status_reports_enabled_and_dns_pair(self):
        out = await self.svc.status(0)
        self.assertTrue(out['enabled'])
        self.assertEqual(out['direct_dns'], '77.88.8.8')
        self.assertEqual(out['exit_dns'], '1.1.1.1')

    async def test_set_split_blocked_while_paused(self):
        self.store['data']['servers'][0]['smartroute']['enabled'] = False
        with self.assertRaises(SmartRouteError) as ctx:
            await self.svc.set_split(0, 'awg', True)
        self.assertEqual(ctx.exception.code, 'smartroute_paused')
        self.assertEqual(ctx.exception.status_code, 409)

    # ----- resolver pair (client-config DNS) -----

    async def test_set_split_enable_writes_direct_dns_and_remembers_prev(self):
        self.awg.dns_lines['awg'] = '172.29.172.254, 1.0.0.1'
        await self.svc.set_split(0, 'awg', True)
        self.assertIn(('awg', '77.88.8.8'), self.awg.dns_writes)
        link = self.store['data']['servers'][0]['protocols']['awg']['exit_link']
        self.assertEqual(link['smart_route_prev_dns'], '172.29.172.254, 1.0.0.1')

    async def test_set_split_disable_restores_prev_dns(self):
        link = self.store['data']['servers'][0]['protocols']['awg2']['exit_link']
        link['smart_route'] = False
        self.awg.dns_lines['awg2'] = '172.29.172.254, 1.0.0.1'
        await self.svc.set_split(0, 'awg2', True)   # remembers prev + writes direct DNS
        await self.svc.set_split(0, 'awg2', False)  # restores
        self.assertIn(('awg2', '172.29.172.254, 1.0.0.1'), self.awg.dns_writes)
        self.assertNotIn('smart_route_prev_dns', link)

    async def test_pause_and_resume_keep_direct_dns(self):
        self.awg.dns_writes.clear()
        await self.svc.set_enabled(0, False)
        await self.svc.set_enabled(0, True)
        # resume re-applies the direct resolver; pause does not restore DNS
        self.assertIn(('awg2', '77.88.8.8'), self.awg.dns_writes)
        self.assertEqual(self.awg.dns_writes, [('awg2', '77.88.8.8')])
        self.assertTrue(self.store['data']['servers'][0]['protocols']['awg2']['exit_link']['smart_route'])

    async def test_uninstall_restores_prev_dns(self):
        link = self.store['data']['servers'][0]['protocols']['awg2']['exit_link']
        link['smart_route'] = False
        self.awg.dns_lines['awg2'] = '172.29.172.254, 1.0.0.1'
        await self.svc.set_split(0, 'awg2', True)
        await self.svc.uninstall(0)
        self.assertIn(('awg2', '172.29.172.254, 1.0.0.1'), self.awg.dns_writes)

    async def test_set_dns_servers_validates(self):
        with self.assertRaises(SmartRouteError) as ctx:
            await self.svc.set_dns_servers(0, 'dns.yandex', '1.1.1.1')
        self.assertEqual(ctx.exception.code, 'invalid_dns')
        with self.assertRaises(SmartRouteError):
            await self.svc.set_dns_servers(0, '77.88.8.8', '::1')

    async def test_set_dns_servers_stores_and_applies_to_splits(self):
        out = await self.svc.set_dns_servers(0, '77.88.8.1', '9.9.9.9')
        self.assertEqual(out['direct_dns'], '77.88.8.1')
        sm = self.store['data']['servers'][0]['smartroute']
        self.assertEqual((sm['direct_dns'], sm['exit_dns']), ('77.88.8.1', '9.9.9.9'))
        self.assertEqual(self.awg.dns_writes, [('awg2', '77.88.8.1')])

    async def test_set_dns_servers_requires_installed(self):
        self.store['data']['servers'][0]['smartroute']['installed'] = False
        with self.assertRaises(SmartRouteError) as ctx:
            await self.svc.set_dns_servers(0, '77.88.8.8', '1.1.1.1')
        self.assertEqual(ctx.exception.code, 'app_not_installed')

    # ----- self-heal after container recreation -----

    async def test_reconcile_leaves_healthy_instance_alone(self):
        report = await self.svc.reconcile()
        self.assertEqual([r['protocol'] for r in report], ['awg2'])
        self.assertEqual(report[0]['throw_routes'], 37)
        self.assertEqual(report[0]['forced_exit_routes'], 0)
        self.assertEqual(report[0]['canary_failed'], [])
        self.assertNotIn('repaired', report[0])
        # read-only: nothing was re-applied
        self.assertFalse([c for c in FakeSRM.calls if c[0] == 'enable_instance'])

    async def test_reconcile_reapplies_lost_split_routes(self):
        # Simulates the host-a case: container recreated, table 200 empty, panel
        # still records the instance as split.
        FakeSRM.throw_routes = 0
        report = await self.svc.reconcile()
        self.assertTrue(report[0]['repaired'])
        self.assertEqual(report[0]['throw_routes'], 0)
        self.assertEqual(report[0]['throw_routes_after'], 37)
        self.assertIn(('enable_instance', 'amnezia-awg2',
                       '/opt/amnezia/awg/awg2/wg0.conf', SUBNET_DEFAULT),
                      FakeSRM.calls)
        link = self.store['data']['servers'][0]['protocols']['awg2']['exit_link']
        self.assertFalse(link.get('smart_route_lost'))

    async def test_reconcile_repairs_canary_failures_and_marks_lost(self):
        FakeSRM.route_failures = ['203.0.113.10/32']
        report = await self.svc.reconcile()
        entry = report[0]
        self.assertEqual(entry['throw_routes'], 37)
        self.assertEqual(entry['canary_failed'], ['203.0.113.10/32'])
        self.assertTrue(entry['repaired'])
        self.assertIn('error', entry)
        self.assertIn(('enable_instance', 'amnezia-awg2',
                       '/opt/amnezia/awg/awg2/wg0.conf', SUBNET_DEFAULT),
                      FakeSRM.calls)
        link = self.store['data']['servers'][0]['protocols']['awg2']['exit_link']
        self.assertTrue(link['smart_route_lost'])

    async def test_reconcile_marks_lost_when_reapply_restores_nothing(self):
        FakeSRM.throw_routes = 0
        FakeSRM.repaired_to = 0
        report = await self.svc.reconcile()
        self.assertTrue(report[0]['repaired'])
        self.assertIn('error', report[0])
        link = self.store['data']['servers'][0]['protocols']['awg2']['exit_link']
        self.assertTrue(link['smart_route_lost'])

    async def test_reconcile_survives_a_failing_container(self):
        FakeSRM.throw_routes = 0
        FakeSRM.fail_enable = True
        report = await self.svc.reconcile()
        self.assertIn('error', report[0])
        self.assertNotIn('repaired', report[0])
        link = self.store['data']['servers'][0]['protocols']['awg2']['exit_link']
        self.assertTrue(link['smart_route_lost'])

    async def test_reconcile_skips_paused_server(self):
        self.store['data']['servers'][0]['smartroute']['enabled'] = False
        self.assertEqual(await self.svc.reconcile(), [])
        self.assertEqual(FakeSRM.calls, [])

    async def test_reconcile_skips_uninstalled_server(self):
        self.store['data']['servers'][0]['smartroute']['installed'] = False
        self.assertEqual(await self.svc.reconcile(), [])

    async def test_reconcile_treats_a_zero_merged_list_as_not_ready(self):
        # merged_v4=0 is a real "list is empty", never healthy.
        FakeSRM.merged_v4 = 0
        link = self.store['data']['servers'][0]['protocols']['awg2']['exit_link']
        link['smart_route_lost'] = True
        report = await self.svc.reconcile()
        entry = report[0]
        self.assertIn('not ready', entry['error'])
        self.assertFalse(entry['repaired'])
        self.assertNotIn(('enable_instance', 'amnezia-awg2',
                          '/opt/amnezia/awg/awg2/wg0.conf', SUBNET_DEFAULT),
                         FakeSRM.calls)
        # unknown/unusable state must not clear the lost badge
        self.assertTrue(link['smart_route_lost'])

    async def test_reconcile_keeps_lost_when_the_host_counts_are_unreadable(self):
        FakeSRM.host_status_error = 'permission denied'
        link = self.store['data']['servers'][0]['protocols']['awg2']['exit_link']
        link['smart_route_lost'] = True
        report = await self.svc.reconcile()
        entry = report[0]
        self.assertIn('host status unreadable', entry['error'])
        self.assertNotIn('throw_routes', entry)
        self.assertNotIn(('enable_instance', 'amnezia-awg2',
                          '/opt/amnezia/awg/awg2/wg0.conf', SUBNET_DEFAULT),
                         FakeSRM.calls)
        self.assertTrue(link['smart_route_lost'])

    async def test_reconcile_does_not_read_an_unreadable_counter_as_zero(self):
        FakeSRM.throw_routes_unknown = True
        report = await self.svc.reconcile()
        entry = report[0]
        self.assertIsNone(entry['throw_routes'])
        self.assertTrue(entry['repaired'])
        self.assertIn('unreadable', entry['error'])
        self.assertIsNone(entry.get('throw_routes_after'))
        self.assertTrue(
            self.store['data']['servers'][0]['protocols']['awg2']['exit_link']['smart_route_lost'])

    async def test_reconcile_unknown_host_read_error_is_not_zero(self):
        # The manager reports a read error as None, not as 0: it must not look
        # like an empty (healthy-looking) expectation.
        FakeSRM.merged_v4 = None
        report = await self.svc.reconcile()
        entry = report[0]
        self.assertIn('merged RU prefix count is unknown', entry['error'])
        self.assertNotIn(('enable_instance', 'amnezia-awg2',
                          '/opt/amnezia/awg/awg2/wg0.conf', SUBNET_DEFAULT),
                         FakeSRM.calls)
        self.assertTrue(
            self.store['data']['servers'][0]['protocols']['awg2']['exit_link']['smart_route_lost'])

    async def test_reconcile_ensures_the_updater_at_most_once_per_15_minutes(self):
        await self.svc.reconcile()
        await self.svc.reconcile()
        ensures = [c for c in FakeSRM.calls if c[0] == 'ensure_updater']
        self.assertEqual(len(ensures), 1)

        self.now += 14 * 60
        await self.svc.reconcile()
        self.assertEqual(len([c for c in FakeSRM.calls if c[0] == 'ensure_updater']), 1)

        self.now += 2 * 60  # 16 minutes after the first check
        await self.svc.reconcile()
        self.assertEqual(len([c for c in FakeSRM.calls if c[0] == 'ensure_updater']), 2)

    async def test_reconcile_skips_updater_and_host_status_without_split_instances(self):
        self.store['data']['servers'][0]['protocols']['awg2']['exit_link']['smart_route'] = False
        self.assertEqual(await self.svc.reconcile(), [])
        self.assertEqual(FakeSRM.calls, [])
        self.assertIsNone(FakeSRM.last)

    async def test_reconcile_updater_error_degrades_but_keeps_the_park_going(self):
        self.store['data']['servers'].append({
            'uid': 'srv-two', 'name': 'SECOND',
            'smartroute': {'installed': True, 'own_subnets': [], 'dns_via_exit': False},
            'protocols': {'awg': {'exit_link': {'exit_uid': 'EXITUID', 'smart_route': True}}},
        })
        FakeSRM.ensure_updater_error = 'foreign updater'
        report = await self.svc.reconcile()
        self.assertEqual([r['protocol'] for r in report], ['awg2', 'awg'])
        for entry in report:
            self.assertIn('updater/timer migration failed', entry['error'])
            self.assertFalse(entry.get('repaired'))
        for idx, proto in ((0, 'awg2'), (1, 'awg')):
            link = self.store['data']['servers'][idx]['protocols'][proto]['exit_link']
            self.assertTrue(link['smart_route_lost'])
        # the second server was still visited (the pass did not abort)
        self.assertEqual(len([c for c in FakeSRM.calls if c[0] == 'ensure_updater']), 2)

    async def test_reconcile_survives_a_manager_that_cannot_be_built(self):
        broken = mock.AsyncMock(side_effect=ConnectionError('ssh refused'))
        with mock.patch.object(smartroute_service.SmartRouteService,
                               '_smartr', new=broken):
            report = await self.svc.reconcile()
        self.assertEqual([r['protocol'] for r in report], ['awg2'])
        self.assertIn('manager unavailable', report[0]['error'])
        self.assertTrue(
            self.store['data']['servers'][0]['protocols']['awg2']['exit_link']['smart_route_lost'])

    async def test_failed_canary_repair_backs_off_for_30_minutes(self):
        FakeSRM.route_failures = ['203.0.113.10/32']
        first = await self.svc.reconcile()
        self.assertTrue(first[0]['repaired'])
        self.assertTrue(first[0]['repair_backoff_until'])
        link = self.store['data']['servers'][0]['protocols']['awg2']['exit_link']
        self.assertTrue(link['smart_route_lost'])
        enable_calls = [c for c in FakeSRM.calls if c[0] == 'enable_instance']
        self.assertEqual(len(enable_calls), 1)

        # the next 5-minute pass must not re-apply / flush conntrack again
        self.now += 5 * 60
        second = await self.svc.reconcile()
        self.assertFalse(second[0]['repaired'])
        self.assertIn('repair postponed', second[0]['error'])
        self.assertTrue(second[0]['repair_backoff_until'])
        self.assertEqual(len([c for c in FakeSRM.calls if c[0] == 'enable_instance']), 1)
        self.assertTrue(link['smart_route_lost'])

        # after the 30-minute backoff the repair is attempted again
        self.now += 26 * 60
        third = await self.svc.reconcile()
        self.assertTrue(third[0]['repaired'])
        self.assertEqual(len([c for c in FakeSRM.calls if c[0] == 'enable_instance']), 2)

    async def test_not_covered_canary_is_not_repaired(self):
        # The address is missing from merged_v4.cidr: re-applying routes cannot
        # add it, so enable_instance must not run.
        FakeSRM.route_failures = ['not_covered:203.0.113.77']
        link = self.store['data']['servers'][0]['protocols']['awg2']['exit_link']
        report = await self.svc.reconcile()
        entry = report[0]
        self.assertEqual(entry['not_covered'], ['not_covered:203.0.113.77'])
        self.assertIn('canary not covered by merged RU list', entry['error'])
        self.assertFalse(entry['repaired'])
        self.assertFalse([c for c in FakeSRM.calls if c[0] == 'enable_instance'])
        self.assertTrue(entry['repair_backoff_until'])
        self.assertTrue(link['smart_route_lost'])

    async def test_mixed_not_covered_and_route_failures_is_not_repaired(self):
        FakeSRM.route_failures = ['203.0.113.10/32', 'not_covered:203.0.113.77']
        report = await self.svc.reconcile()
        entry = report[0]
        self.assertEqual(entry['not_covered'], ['not_covered:203.0.113.77'])
        self.assertEqual(entry['canary_failed'],
                         ['203.0.113.10/32', 'not_covered:203.0.113.77'])
        self.assertIn('canary not covered by merged RU list', entry['error'])
        self.assertFalse([c for c in FakeSRM.calls if c[0] == 'enable_instance'])
        self.assertTrue(
            self.store['data']['servers'][0]['protocols']['awg2']['exit_link']['smart_route_lost'])

    async def test_not_covered_backoff_keeps_the_next_passes_read_only(self):
        FakeSRM.route_failures = ['not_covered:203.0.113.77']
        first = await self.svc.reconcile()
        until = first[0]['repair_backoff_until']
        self.assertTrue(until)

        self.now += 5 * 60
        second = await self.svc.reconcile()
        self.assertEqual(second[0]['repair_backoff_until'], until)
        self.assertIn('canary not covered by merged RU list', second[0]['error'])
        self.assertEqual(FakeSRM.repair_count, 0)
        self.assertFalse([c for c in FakeSRM.calls if c[0] == 'enable_instance'])
        self.assertTrue(
            self.store['data']['servers'][0]['protocols']['awg2']['exit_link']['smart_route_lost'])

    async def test_healthy_canary_after_not_covered_clears_lost_and_backoff(self):
        FakeSRM.route_failures = ['not_covered:203.0.113.77']
        await self.svc.reconcile()
        link = self.store['data']['servers'][0]['protocols']['awg2']['exit_link']
        self.assertTrue(link['smart_route_lost'])
        self.assertIn((self.store['data']['servers'][0]['uid'], 'awg2'),
                      self.svc._repair_backoff)

        # the updater refreshed merged_v4.cidr: the canary is covered again
        FakeSRM.route_failures = []
        self.now += 60
        report = await self.svc.reconcile()
        self.assertFalse(link['smart_route_lost'])
        self.assertNotIn((self.store['data']['servers'][0]['uid'], 'awg2'),
                         self.svc._repair_backoff)
        self.assertNotIn('not_covered', report[0])
        self.assertEqual(FakeSRM.repair_count, 0)

    async def test_not_covered_after_a_repair_marks_lost_without_a_second_repair(self):
        # A container with no routes still needs the enable; but if the canary
        # reveals the address is not in the list afterwards, that is a list
        # defect: ok=False, backoff, and no second re-apply in the same pass.
        FakeSRM.throw_routes = 0
        FakeSRM.route_failures = []
        FakeSRM.route_failures_after = ['not_covered:203.0.113.77']
        report = await self.svc.reconcile()
        entry = report[0]
        self.assertTrue(entry['repaired'])
        self.assertEqual(entry['not_covered'], ['not_covered:203.0.113.77'])
        self.assertIn('canary not covered by merged RU list', entry['error'])
        self.assertEqual(len([c for c in FakeSRM.calls if c[0] == 'enable_instance']), 1)
        self.assertTrue(entry['repair_backoff_until'])
        self.assertTrue(
            self.store['data']['servers'][0]['protocols']['awg2']['exit_link']['smart_route_lost'])

    async def test_a_healthy_read_clears_the_repair_backoff(self):
        FakeSRM.route_failures = ['203.0.113.10/32']
        await self.svc.reconcile()
        link = self.store['data']['servers'][0]['protocols']['awg2']['exit_link']
        self.assertTrue(link['smart_route_lost'])
        self.assertIn((self.store['data']['servers'][0]['uid'], 'awg2'),
                      self.svc._repair_backoff)

        FakeSRM.route_failures = []
        self.now += 60
        await self.svc.reconcile()
        self.assertFalse(link['smart_route_lost'])
        self.assertNotIn((self.store['data']['servers'][0]['uid'], 'awg2'),
                         self.svc._repair_backoff)
        self.assertEqual(len([c for c in FakeSRM.calls if c[0] == 'enable_instance']), 1)

        # with the backoff cleared, a new degradation repairs immediately
        FakeSRM.throw_routes = 0
        self.now += 60
        await self.svc.reconcile()
        self.assertEqual(len([c for c in FakeSRM.calls if c[0] == 'enable_instance']), 2)
        self.assertFalse(link['smart_route_lost'])

    async def test_reconcile_single_server_by_id(self):
        report = await self.svc.reconcile(0)
        self.assertEqual([r['protocol'] for r in report], ['awg2'])
        with self.assertRaises(SmartRouteError) as ctx:
            await self.svc.reconcile(9)
        self.assertEqual(ctx.exception.code, 'server_not_found')


    # ----- direct resolver must be routed directly (direct_dns=1.1.1.1) -----

    async def test_set_dns_servers_rejects_exit_routed_direct(self):
        # 1.1.1.1 is outside the merged RU list and goes out of the exit: as a
        # "direct" resolver it would break every split client. Reject it before
        # anything is saved or any client config is rewritten.
        FakeSRM.route_paths = {'1.1.1.1': 'exit'}
        with self.assertRaises(SmartRouteError) as ctx:
            await self.svc.set_dns_servers(0, '1.1.1.1', '9.9.9.9')
        self.assertEqual(ctx.exception.code, 'invalid_dns')
        self.assertEqual(ctx.exception.status_code, 400)
        sm = self.store['data']['servers'][0]['smartroute']
        self.assertNotIn('direct_dns', sm)
        self.assertNotIn('exit_dns', sm)
        self.assertEqual(self.awg.dns_writes, [])
        self.assertIn(('route_path_for_ip', '1.1.1.1'), FakeSRM.calls)

    async def test_set_dns_servers_rejects_unknown_direct(self):
        FakeSRM.route_paths = {'192.0.2.55': 'unknown'}
        with self.assertRaises(SmartRouteError) as ctx:
            await self.svc.set_dns_servers(0, '192.0.2.55', '9.9.9.9')
        self.assertEqual(ctx.exception.code, 'dns_route_unknown')
        self.assertEqual(ctx.exception.status_code, 400)
        self.assertNotIn('direct_dns', self.store['data']['servers'][0]['smartroute'])
        self.assertEqual(self.awg.dns_writes, [])

    async def test_set_dns_servers_route_read_error_blocks_save(self):
        FakeSRM.route_path_error = 'permission denied: merged_v4.cidr'
        with self.assertRaises(SmartRouteError) as ctx:
            await self.svc.set_dns_servers(0, '77.88.8.1', '9.9.9.9')
        self.assertEqual(ctx.exception.code, 'dns_route_unknown')
        self.assertEqual(ctx.exception.status_code, 400)
        self.assertIn('permission denied', str(ctx.exception))
        self.assertNotIn('direct_dns', self.store['data']['servers'][0]['smartroute'])
        self.assertEqual(self.awg.dns_writes, [])

    async def test_set_dns_servers_accepts_direct_routed_resolver(self):
        FakeSRM.route_paths = {'77.88.8.1': 'direct'}
        out = await self.svc.set_dns_servers(0, '77.88.8.1', '9.9.9.9')
        self.assertEqual(out['status'], 'success')
        self.assertEqual(self.awg.dns_writes, [('awg2', '77.88.8.1')])
        self.assertIn(('route_path_for_ip', '77.88.8.1'), FakeSRM.calls)

    # ----- timer migration -----

    async def test_migrate_timer_reports_each_host(self):
        FakeSRM.migrate_state = 'migrated'
        report = await self.svc.migrate_timer()
        self.assertEqual(report[0]['server'], 'host-b')
        self.assertEqual(report[0]['state'], 'migrated')
        self.assertIn(('migrate_timer',), FakeSRM.calls)

    async def test_migrate_timer_noop_is_recorded_as_done(self):
        report = await self.svc.migrate_timer()
        self.assertEqual(report[0]['state'], 'unchanged')
        rec = self.store['data']['panel_migrations']['smartroute_timer_v1']
        self.assertNotIn('pending', rec['hosts']['srv-entry'])

    async def test_migrate_timer_failure_stays_pending(self):
        FakeSRM.migrate_state = 'failed-not-armed'
        report = await self.svc.migrate_timer()
        self.assertEqual(report[0]['state'], 'failed-not-armed')
        rec = self.store['data']['panel_migrations']['smartroute_timer_v1']
        self.assertTrue(rec['hosts']['srv-entry']['pending'])

    async def test_migrate_timer_ssh_exception_does_not_abort_the_pass(self):
        FakeSRM.migrate_fail = True
        report = await self.svc.migrate_timer()
        self.assertEqual(report[0]['state'], 'failed-exception')

    async def test_migrate_timer_skips_uninstalled_server(self):
        self.store['data']['servers'][0]['smartroute']['installed'] = False
        self.assertEqual(await self.svc.migrate_timer(), [])
        self.assertEqual(FakeSRM.calls, [])
    async def test_set_split_enable_rejects_exit_routed_resolver(self):
        FakeSRM.route_paths = {'77.88.8.8': 'exit'}
        link = self.store['data']['servers'][0]['protocols']['awg']['exit_link']
        with self.assertRaises(SmartRouteError) as ctx:
            await self.svc.set_split(0, 'awg', True)
        self.assertEqual(ctx.exception.code, 'invalid_dns')
        self.assertFalse([c for c in FakeSRM.calls if c[0] == 'enable_instance'])
        self.assertFalse(link['smart_route'])
        self.assertFalse(link.get('smart_route_lost', False))

    async def test_set_split_enable_rejects_unknown_resolver(self):
        FakeSRM.route_paths = {'77.88.8.8': 'unknown'}
        link = self.store['data']['servers'][0]['protocols']['awg']['exit_link']
        with self.assertRaises(SmartRouteError) as ctx:
            await self.svc.set_split(0, 'awg', True)
        self.assertEqual(ctx.exception.code, 'dns_route_unknown')
        self.assertFalse([c for c in FakeSRM.calls if c[0] == 'enable_instance'])
        self.assertFalse(link['smart_route'])

    async def test_set_split_enable_route_read_error_blocks_enable(self):
        FakeSRM.route_path_error = 'ssh timeout'
        link = self.store['data']['servers'][0]['protocols']['awg']['exit_link']
        with self.assertRaises(SmartRouteError) as ctx:
            await self.svc.set_split(0, 'awg', True)
        self.assertEqual(ctx.exception.code, 'dns_route_unknown')
        self.assertIn('ssh timeout', str(ctx.exception))
        self.assertFalse([c for c in FakeSRM.calls if c[0] == 'enable_instance'])
        self.assertFalse(link['smart_route'])

    async def test_set_split_dns_apply_failure_is_not_a_healthy_success(self):
        # The routes were enabled, but the client resolver was not rewritten:
        # the caller must see dns_apply_failed and the instance must be marked
        # lost instead of reporting a healthy split.
        def broken(*args, **kwargs):
            raise RuntimeError('docker exec failed')

        with mock.patch.object(self.awg, 'update_awg_settings', broken):
            with self.assertRaises(SmartRouteError) as ctx:
                await self.svc.set_split(0, 'awg', True)
        self.assertEqual(ctx.exception.code, 'dns_apply_failed')
        self.assertEqual(ctx.exception.status_code, 409)
        link = self.store['data']['servers'][0]['protocols']['awg']['exit_link']
        self.assertTrue(link['smart_route'])
        self.assertTrue(link['smart_route_lost'])

    async def test_set_split_dns_restore_failure_is_visible(self):
        link = self.store['data']['servers'][0]['protocols']['awg2']['exit_link']
        link['smart_route'] = False
        self.awg.dns_lines['awg2'] = '172.29.172.254, 1.0.0.1'
        await self.svc.set_split(0, 'awg2', True)
        self.assertIn('smart_route_prev_dns', link)

        def broken(*args, **kwargs):
            raise RuntimeError('restore failed')

        with mock.patch.object(self.awg, 'update_awg_settings', broken):
            with self.assertRaises(SmartRouteError) as ctx:
                await self.svc.set_split(0, 'awg2', False)
        self.assertEqual(ctx.exception.code, 'dns_apply_failed')
        self.assertFalse(link['smart_route'])
        self.assertTrue(link['smart_route_lost'])

    async def test_set_enabled_dns_failure_is_failed_and_rolls_back(self):
        self.store['data']['servers'][0]['smartroute']['enabled'] = False

        def broken(*args, **kwargs):
            raise RuntimeError('dns write failed')

        with mock.patch.object(self.awg, 'update_awg_settings', broken):
            with self.assertRaises(SmartRouteError) as ctx:
                await self.svc.set_enabled(0, True)
        self.assertEqual(ctx.exception.code, 'partial_failure')
        self.assertEqual(ctx.exception.status_code, 409)
        self.assertIn('awg2', str(ctx.exception))
        self.assertIn('DNS', str(ctx.exception))
        # The already-applied resume was rolled back and the flag was not saved.
        self.assertIn(('enable_instance', 'amnezia-awg2',
                       '/opt/amnezia/awg/awg2/wg0.conf', SUBNET_DEFAULT),
                      FakeSRM.calls)
        self.assertIn(('disable_instance', 'amnezia-awg2',
                       '/opt/amnezia/awg/awg2/wg0.conf', SUBNET_DEFAULT),
                      FakeSRM.calls)
        self.assertFalse(self.store['data']['servers'][0]['smartroute']['enabled'])
        link = self.store['data']['servers'][0]['protocols']['awg2']['exit_link']
        self.assertTrue(link['smart_route_lost'])

    async def test_set_dns_via_exit_partial_failure_is_reported(self):
        sm = self.store['data']['servers'][0]['smartroute']
        sm['dns_via_exit'] = True
        link = self.store['data']['servers'][0]['protocols']['awg2']['exit_link']
        link['dns_via_exit'] = True

        async def flaky(server_id, protocol, enabled):
            self.dns_calls.append((server_id, protocol, enabled))
            raise RuntimeError('dnsmasq restart failed')

        self.svc.apply_dns_via_exit = flaky
        out = await self.svc.set_dns_via_exit(0, False)
        self.assertEqual(out['status'], 'partial_failure')
        expected = [{'protocol': 'awg2', 'status': 'error',
                     'error': 'dnsmasq restart failed'}]
        self.assertEqual(out['results'], expected)
        self.assertEqual(out['failed'], expected)
        # the server-level switch itself was stored
        self.assertFalse(sm['dns_via_exit'])

    async def test_set_dns_via_exit_full_success_reports_success(self):
        sm = self.store['data']['servers'][0]['smartroute']
        sm['dns_via_exit'] = True
        link = self.store['data']['servers'][0]['protocols']['awg2']['exit_link']
        link['dns_via_exit'] = True
        out = await self.svc.set_dns_via_exit(0, False)
        self.assertEqual(out['status'], 'success')
        self.assertNotIn('failed', out)
        self.assertEqual(out['results'], [{'protocol': 'awg2', 'status': 'success'}])

    async def test_server_lock_serializes_toggle_and_pause(self):
        # A per-instance enable blocks inside its SSH call; a pause started at
        # the same moment must wait for it instead of interleaving its own
        # container calls (the stale-snapshot / pause-vs-toggle race).
        server = self.store['data']['servers'][0]
        server['protocols']['awg4'] = {
            'exit_link': {'exit_uid': 'EXITUID', 'smart_route': False,
                          'dns_via_exit': False}}
        started = threading.Event()
        release = threading.Event()
        order = []
        original = FakeSRM.enable_instance

        def slow_enable(self_, container, config_path, subnet_default):
            if container == 'amnezia-awg4':
                order.append('enable_start')
                started.set()
                release.wait(5)
                order.append('enable_end')
            return original(self_, container, config_path, subnet_default)

        with mock.patch.object(FakeSRM, 'enable_instance', slow_enable):
            first = asyncio.create_task(self.svc.set_split(0, 'awg4', True))
            for _ in range(500):
                if started.is_set():
                    break
                await asyncio.sleep(0.01)
            self.assertTrue(started.is_set())
            second = asyncio.create_task(self.svc.set_split(0, 'awg2', False))
            await asyncio.sleep(0.1)
            # The pause is still waiting on the server lock: no interleave.
            self.assertEqual(order, ['enable_start'])
            self.assertNotIn(('disable_instance', 'amnezia-awg2',
                              '/opt/amnezia/awg/awg2/wg0.conf', SUBNET_DEFAULT),
                             FakeSRM.calls)
            release.set()
            await asyncio.gather(first, second)

        self.assertEqual(order, ['enable_start', 'enable_end'])
        enables = [i for i, c in enumerate(FakeSRM.calls)
                   if c[0] == 'enable_instance' and c[1] == 'amnezia-awg4']
        disables = [i for i, c in enumerate(FakeSRM.calls)
                    if c[0] == 'disable_instance' and c[1] == 'amnezia-awg2']
        self.assertLess(enables[0], disables[0])
        link = server['protocols']['awg4']['exit_link']
        self.assertTrue(link['smart_route'])
        self.assertFalse(server['protocols']['awg2']['exit_link']['smart_route'])


    async def test_prefix_list_cache_expires(self):
        server = self.store['data']['servers'][0]
        await self.svc._prefix_list_health(server)
        FakeSRM.fail_status = True
        with mock.patch.object(smartroute_service, 'SMARTR_PREFIX_CACHE_TTL', -1):
            error, count = await self.svc._prefix_list_health(self.store['data']['servers'][0])
        self.assertIn('ssh failed', error)
        self.assertEqual(count, 0)

    async def test_migrate_timer_skips_host_without_the_script(self):
        # A record that says "installed" but a host with no updater: nothing to
        # migrate, and it must not become a permanent pending retry.
        class NoScript(FakeSRM):
            def is_installed(self):
                return False

        with mock.patch.object(smartroute_service, 'SmartRouteManager', NoScript):
            report = await self.svc.migrate_timer()
        self.assertEqual(report[0]['state'], 'not-installed')

    async def test_migrate_timer_repeat_pass_skips_finished_hosts(self):
        # A5: the first panel start finishes one host and fails the other; the
        # next start must skip the finished host and retry only the pending one.
        self.store['data']['servers'].append({
            'uid': 'srv-second', 'name': 'host-a',
            'smartroute': {'installed': True, 'own_subnets': [], 'dns_via_exit': False},
            'protocols': {}})
        self.svc.get_ssh = lambda server: server.get('uid')

        class PerHost(FakeSRM):
            attempts = {}

            def __init__(self, ssh):
                super().__init__(ssh)
                self.uid = ssh

            def migrate_timer(self):
                FakeSRM.calls.append(('migrate_timer', self.uid))
                tries = PerHost.attempts.get(self.uid, 0)
                PerHost.attempts[self.uid] = tries + 1
                if tries == 0 and self.uid == 'srv-second':
                    return {'state': 'failed-not-armed', 'detail': 'no backup',
                            'log': 'x'}
                return {'state': 'unchanged', 'detail': '', 'log': 'x'}

        with mock.patch.object(smartroute_service, 'SmartRouteManager', PerHost):
            first = await self.svc.migrate_timer()
            self.assertEqual([e['state'] for e in first],
                             ['unchanged', 'failed-not-armed'])
            self.assertEqual(FakeSRM.calls,
                             [('migrate_timer', 'srv-entry'),
                              ('migrate_timer', 'srv-second')])
            rec = self.store['data']['panel_migrations']['smartroute_timer_v1']['hosts']
            self.assertTrue(rec['srv-second']['pending'])
            FakeSRM.calls = []
            second = await self.svc.migrate_timer()
        self.assertEqual([e['uid'] for e in second], ['srv-second'])
        self.assertEqual(second[0]['state'], 'unchanged')
        # The finished host was not contacted again at all.
        self.assertEqual(FakeSRM.calls, [('migrate_timer', 'srv-second')])
        self.assertNotIn('pending', rec['srv-second'])

    async def test_migrate_timer_explicit_server_checks_finished_host(self):
        # A record that says "done" must not stop a manual repair: an explicit
        # server_id is checked even when the repeated pass would skip it.
        await self.svc.migrate_timer()
        rec = self.store['data']['panel_migrations']['smartroute_timer_v1']['hosts']
        self.assertNotIn('pending', rec['srv-entry'])
        FakeSRM.calls = []
        FakeSRM.migrate_state = 'migrated'
        report = await self.svc.migrate_timer(0)
        self.assertEqual([e['uid'] for e in report], ['srv-entry'])
        self.assertEqual(report[0]['state'], 'migrated')
        self.assertEqual(FakeSRM.calls, [('migrate_timer',)])



class StatusJsonSSH:
    """Minimal host stub whose `status.json` is the JSON we hand it."""

    def __init__(self, status_json):
        self._status_json = status_json

    def run_command(self, cmd, timeout=60):
        match = re.search(r'p="(@@SMARTR_[^"]+@@)"', cmd)
        if match:
            marker = match.group(1)
            sections = [
                ('STATUS', self._status_json, 0),
                ('NEXT', '2026-10-14 11:00:00', 0),
                ('INSTANCES', '', 0),
                ('STAMP', '0\n0', 0),
                ('COUNTS', '0\n0\n0\n0', 0),
                ('SOURCE', '', 1),
                ('INSTALLED', 'yes', 0),
            ]
            out = []
            for name, text, rc in sections:
                if text:
                    out.append(text)
                out.append(f'{marker}!{name} {rc}')
            return '\n'.join(out) + '\n', '', 0
        if 'cat /etc/smartroute/status.json' in cmd:
            return self._status_json, '', 0
        if 'systemctl list-timers' in cmd:
            return '2026-10-14 11:00:00\n', '', 0
        if 'test -f' in cmd:
            return 'yes', '', 0
        return '', '', 0


    run_sudo_command = run_command


class SmartRouteStatusContractTest(unittest.IsolatedAsyncioTestCase):
    """The service must not blow up on a valid-but-non-object status.json:
    the real manager reports it as an error instead of raising on `**status`.
    This exercises the real SmartRouteManager (FakeSRM above is canned)."""

    def _service(self, status_json):
        store = {'data': make_data()}
        return SmartRouteService(
            load_data=lambda: store['data'],
            save_data=lambda data: store.__setitem__('data', data),
            data_lock=asyncio.Lock(),
            get_ssh=lambda server: StatusJsonSSH(status_json),
            awg_manager_factory=lambda ssh: FakeAWG(),
            protocol_base=lambda p: 'awg' if p.startswith('awg') else p,
            awg_protocols={'awg'},
            apply_dns_via_exit=lambda *args: asyncio.sleep(0),
        )

    async def test_status_surfaces_non_object_status_json(self):
        for raw in ('[]', '123', '"x"', 'null'):
            with self.subTest(raw):
                out = await self._service(raw).status(0)
                self.assertEqual(out['status'], 'success')
                self.assertEqual(out['host']['error'],
                                 'status file is not a JSON object')
                self.assertEqual(out['host']['status']['error'],
                                 'status file is not a JSON object')
                self.assertEqual(out['host']['next_update'], '2026-10-14 11:00:00')


if __name__ == '__main__':
    unittest.main()
