"""Unit tests for the pure WARP logic (no SSH, no Docker).

Covers the MTU budget, DNS exception slots, the atomic state store, the
rolling registration quota and the instance state machine.
"""
import json
import os
import tempfile
import unittest
from unittest import mock

import warp_service as ws
from credential_store import CredentialError


class WarpClientMtuTests(unittest.TestCase):
    def test_cap_matches_warp0_mtu(self):
        self.assertEqual(ws.WARP_CLIENT_MTU_CAP, ws.WARP_IFACE_MTU)

    def test_cap_wins_over_large_raw(self):
        mtu, reason = ws.warp_client_mtu(1376, 60)
        self.assertEqual(mtu, 1280)
        self.assertIsNone(reason)

    def test_uplink_budget_wins_with_big_overhead(self):
        mtu, _ = ws.warp_client_mtu(1376, 280)
        self.assertEqual(mtu, 1220)
        mtu, _ = ws.warp_client_mtu(1376, 300)
        self.assertEqual(mtu, 1200)

    def test_below_floor_is_refused(self):
        mtu, reason = ws.warp_client_mtu(1376, 320)
        self.assertIsNone(mtu)
        self.assertEqual(reason, 'srv_warp_budget_mismatch')

    def test_small_raw_is_kept(self):
        mtu, _ = ws.warp_client_mtu(1210, 60)
        self.assertEqual(mtu, 1210)

    def test_warped_budget_is_respected(self):
        mtu, _ = ws.warp_client_mtu(1376, 60, warped_b=True, b_regen_mtu=1205)
        self.assertEqual(mtu, 1205)

    def test_missing_raw_still_caps(self):
        mtu, _ = ws.warp_client_mtu(None, 60)
        self.assertEqual(mtu, 1280)


class DnsTargetTests(unittest.TestCase):
    def test_public_ipv4_only(self):
        public, other, hosts = ws.parse_dns_targets(
            '1.1.1.1, 8.8.8.8, 172.29.172.254, 2606:4700::1111, dns.example')
        self.assertEqual(public, ['1.1.1.1', '8.8.8.8'])
        self.assertIn('172.29.172.254', other)
        self.assertIn('2606:4700::1111', other)
        self.assertEqual(hosts, ['dns.example'])

    def test_private_ranges_rejected(self):
        for ip in ('10.0.0.1', '192.168.1.1', '100.64.0.1', '127.0.0.1',
                   '169.254.1.1'):
            self.assertFalse(ws.is_public_ipv4(ip), ip)

    def test_rules_without_warp_dns(self):
        rules = ws.dns_rule_targets(
            '1.1.1.1, 8.8.8.8', dns_via_warp=False,
            dns_net_cidr='172.29.172.0/24')
        prefs = [r['pref'] for r in rules]
        self.assertEqual(prefs[0], ws.WARP_PREF_ENTRY_DNS_NET)
        self.assertEqual(prefs[1:], [183, 184])
        self.assertEqual(rules[1]['to'], '1.1.1.1/32')

    def test_no_rules_when_dns_via_warp(self):
        self.assertEqual(
            ws.dns_rule_targets('1.1.1.1', dns_via_warp=True), [])

    def test_too_many_public_resolvers(self):
        many = ', '.join('1.1.1.%d' % i for i in range(1, 9))
        with self.assertRaises(ws.SrvWarpError) as ctx:
            ws.dns_rule_targets(many, dns_via_warp=False)
        self.assertEqual(ctx.exception.code, 'srv_warp_dns_too_many')
        self.assertEqual(ctx.exception.http_status, 409)


class WarpStateStoreTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix='warp-state-')
        self.path = os.path.join(self.dir, 'data.json.srv_warp_state.json')

    def tearDown(self):
        for name in os.listdir(self.dir):
            os.remove(os.path.join(self.dir, name))
        os.rmdir(self.dir)

    def test_roundtrip_and_version(self):
        store = ws.WarpStateStore(self.path)
        store.mutate(lambda state: ws.proto_record(state, 'uid-1', 'awg3'))
        raw = json.load(open(self.path, encoding='utf-8'))
        self.assertEqual(raw['format'], 'amnezia-encrypted-state-v1')
        self.assertNotIn('servers', raw)
        state = store.load()
        self.assertEqual(state['version'], ws.STATE_VERSION)
        self.assertIn('uid-1', state['servers'])
        self.assertIn('awg3', state['servers']['uid-1']['protocols'])

    def test_corrupt_file_is_not_mistaken_for_empty_state(self):
        with open(self.path, 'w', encoding='utf-8') as fh:
            fh.write('{not json')
        before = open(self.path, 'rb').read()
        with self.assertRaises(CredentialError):
            ws.WarpStateStore(self.path).load()
        self.assertEqual(open(self.path, 'rb').read(), before)

    def test_no_temp_files_left(self):
        store = ws.WarpStateStore(self.path)
        store.mutate(lambda state: ws.server_record(state, 'uid'))
        leftovers = [n for n in os.listdir(self.dir) if n.endswith('.tmp')]
        self.assertEqual(leftovers, [])

    def test_ctx_uses_authoritative_budget(self):
        store = ws.WarpStateStore(self.path)

        def build(state):
            rec = ws.proto_record(state, 'uid-1', 'awg')
            rec['warp_link'] = {'active': True, 'dns_via_warp': False,
                                'server_uid': 'uid-1', 'entry_uid': 'uid-1',
                                'protocol': 'awg'}
            rec['client_mtu_warp'] = 1220
            rec['warp_egress_regen'] = {
                'uid-1:awg': {'mtu': 1205, 'done': False, 'ts': 0,
                              'subnet_cidr': '10.9.0.0/24',
                              'transit_gateway': '10.9.0.1'},
            }

        state = store.load()
        build(state)
        ctx = ws.warp_ctx_for(state, 'uid-1', 'awg')
        self.assertTrue(ctx['active'])
        self.assertEqual(ctx['client_mtu'], 1205)
        self.assertEqual(ctx['transit_cidr'], '10.9.0.0/24')
        self.assertEqual(ctx['prefix'], '/opt/amnezia/awg/warp/awg')


    def test_one_time_migration_lifts_only_legacy_records(self):
        store = ws.WarpStateStore(self.path)
        state = store.load()
        rec = ws.proto_record(state, 'uid-1', 'awg')
        rec['client_mtu_warp'] = 1220
        rec['warp_egress_regen'] = {'uid-1:awg': {'mtu': 1220}}

        self.assertEqual(ws.migrate_legacy_client_mtu(state), 2)
        self.assertEqual(rec['client_mtu_warp'], ws.WARP_CLIENT_MTU_CAP)
        self.assertEqual(rec['warp_egress_regen']['uid-1:awg']['mtu'],
                         ws.WARP_CLIENT_MTU_CAP)
        self.assertEqual(ws.migrate_legacy_client_mtu(state), 0)

        # A real 1220 budget written after the migration must stay 1220.
        rec['warp_egress_regen'] = {}
        rec['client_mtu_warp'] = 1220
        ctx = ws.warp_ctx_for(state, 'uid-1', 'awg')
        self.assertEqual(ctx['client_mtu'], 1220)


class QuotaTests(unittest.TestCase):
    NOW = 1_700_000_000

    def test_window_filters_old_entries(self):
        stamps = [{'ts': self.NOW - 10}, {'ts': self.NOW - 8 * 24 * 3600}]
        self.assertEqual(ws.register_timestamps(stamps, now=self.NOW),
                         [self.NOW - 10])

    def test_quota_is_unlimited(self):
        stamps = [{'ts': self.NOW - i} for i in range(1, 30)]
        self.assertFalse(ws.quota_exhausted(stamps, now=self.NOW))
        self.assertFalse(ws.quota_exhausted(stamps[:2], now=self.NOW))

    def test_prune_keeps_last_entries(self):
        stamps = list(range(30))
        self.assertEqual(ws.registers_prune(stamps), list(range(10, 30)))


class ClassifyStateTests(unittest.TestCase):
    def _classify(self, **kwargs):
        base = dict(installed=True, link_active=True, ssh_ok=True,
                    container_running=True, handshake_age=10, probe_ok=True,
                    probe_private=False, probe_direct=False,
                    rate_limited=False)
        base.update(kwargs)
        return ws.classify_instance_state(**base)

    def test_connected(self):
        self.assertEqual(self._classify(), ws.ST_CONNECTED)

    def test_unreachable_beats_everything(self):
        self.assertEqual(self._classify(ssh_ok=False), ws.ST_UNREACHABLE)

    def test_stopped(self):
        self.assertEqual(self._classify(container_running=False),
                         ws.ST_STOPPED)

    def test_direct_egress_is_error(self):
        self.assertEqual(self._classify(probe_direct=True), ws.ST_ERROR)

    def test_private_egress_is_error(self):
        self.assertEqual(self._classify(probe_private=True), ws.ST_ERROR)

    def test_stale_handshake_is_disconnected(self):
        self.assertEqual(self._classify(handshake_age=300),
                         ws.ST_DISCONNECTED)

    def test_unmeasured_handshake_is_connecting(self):
        # The status projection has no live probe, so a linked instance with
        # no handshake telemetry must not read as disconnected.
        self.assertEqual(self._classify(handshake_age=None),
                         ws.ST_CONNECTING)

    def test_probe_failure_is_connecting(self):
        self.assertEqual(self._classify(probe_ok=False), ws.ST_CONNECTING)

    def test_not_linked_and_rate_limited(self):
        self.assertEqual(self._classify(link_active=False),
                         ws.ST_AVAILABLE_NOT_LINKED)
        self.assertEqual(
            self._classify(link_active=False, rate_limited=True),
            ws.ST_RATE_LIMITED)

    def test_aggregate(self):
        self.assertEqual(
            ws.aggregate_state([ws.ST_CONNECTED, ws.ST_CONNECTED]),
            ws.AGG_INSTALLED)
        self.assertEqual(
            ws.aggregate_state([ws.ST_CONNECTED, ws.ST_DISCONNECTED]),
            ws.AGG_DEGRADED)
        self.assertEqual(
            ws.aggregate_state([ws.ST_NOT_INSTALLED, ws.ST_CONNECTING]),
            ws.AGG_INSTALLED)
        self.assertEqual(ws.aggregate_state([]), ws.AGG_NOT_INSTALLED)
        self.assertEqual(
            ws.aggregate_state([ws.ST_CONNECTED], remote_unreachable=True),
            ws.AGG_UNREACHABLE)


class WarpLinkStaleTests(unittest.TestCase):
    def _state(self):
        state = ws._empty_state()
        server = ws.server_record(state, 'srv-1')
        server['protocols']['awg'] = {
            'warp_link': {
                'active': True,
                'stale': None,
                'dataplane_ok': True,
                'dataplane_ok_at': 5,
                'applied_at': 4,
                'dns_via_warp': True,
            },
            'client_mtu_warp': 1280,
        }
        server['protocols']['awg2'] = {
            'warp_link': {'active': False, 'stale': None, 'dataplane_ok': True},
        }
        return state

    def test_mark_stale_touches_only_active_links(self):
        state = self._state()
        self.assertEqual(
            ws.mark_warp_links_stale(state, 'srv-1', reason='container_restart'),
            1)
        link = ws.warp_link(state['servers']['srv-1']['protocols']['awg'])
        self.assertEqual(link['stale'], 'container_restart')
        self.assertFalse(link['dataplane_ok'])
        # Остальные поля записи и неактивный линк не меняются.
        self.assertEqual(link['dataplane_ok_at'], 5)
        self.assertEqual(link['applied_at'], 4)
        self.assertTrue(link['dns_via_warp'])
        inactive = state['servers']['srv-1']['protocols']['awg2']['warp_link']
        self.assertIsNone(inactive['stale'])
        self.assertTrue(inactive['dataplane_ok'])

    def test_clear_stale_keeps_dataplane_flag(self):
        state = self._state()
        link = ws.warp_link(state['servers']['srv-1']['protocols']['awg'])
        link['stale'] = 'dataplane_down'
        link['dataplane_ok'] = False
        self.assertEqual(ws.clear_warp_links_stale(state, 'srv-1'), 1)
        self.assertIsNone(link['stale'])
        # Подтверждение выставляет только код после реальной пробы.
        self.assertFalse(link['dataplane_ok'])


class WarpStateMigrationTests(unittest.TestCase):
    """The store never loses records and never overwrites a newer file."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix='warp-migrate-')
        self.path = os.path.join(self.dir, 'state.json')

    def tearDown(self):
        for name in os.listdir(self.dir):
            os.remove(os.path.join(self.dir, name))
        os.rmdir(self.dir)

    def write(self, payload):
        with open(self.path, 'w', encoding='utf-8') as fh:
            json.dump(payload, fh)

    def raw_bytes(self):
        with open(self.path, 'rb') as fh:
            return fh.read()

    def test_legacy_registers_migrate_without_losing_records(self):
        payload = {
            'version': 1,
            'servers': {
                'uid-1': {
                    'protocols': {
                        'awg': {
                            'warp': {'registered': True, 'conf_hash': 'abc'},
                            'warp_link': {'active': True},
                            'client_mtu_warp': 1280,
                            'warp_egress_regen': {'uid-1:awg': {'mtu': 1280}},
                        },
                    },
                    'exit': {'registered': True},
                    'registers': [{'ts': 10, 'source': 'import'}],
                    'future_field': {'keep': 'me'},
                },
            },
        }
        self.write(payload)
        store = ws.WarpStateStore(self.path)
        state = store.load()
        record = state['servers']['uid-1']
        self.assertEqual(state['version'], ws.STATE_VERSION)
        self.assertEqual(record['registers_ts'],
                         [{'ts': 10, 'source': 'import'}])
        self.assertEqual(record['future_field'], {'keep': 'me'})
        self.assertTrue(record['protocols']['awg']['warp']['registered'])
        self.assertEqual(record['protocols']['awg']['client_mtu_warp'], 1280)
        self.assertEqual(record['exit'], {'registered': True})
        # The migrated file is rewritten once and stays stable afterwards.
        first = self.raw_bytes()
        store.load()
        self.assertEqual(self.raw_bytes(), first)

    def test_current_file_is_not_rewritten_on_read(self):
        self.write({'version': ws.STATE_VERSION,
                    'servers': {'uid': {'registers_ts': []}}})
        store = ws.WarpStateStore(self.path)
        state = store.load()
        first = self.raw_bytes()
        self.assertIn(b'amnezia-encrypted-state-v1', first)
        self.assertIn('uid', state['servers'])
        store.load()
        ws.WarpStateStore(self.path).load()
        self.assertEqual(self.raw_bytes(), first)

    def test_missing_file_is_not_created_by_a_read(self):
        ws.WarpStateStore(self.path).load()
        self.assertFalse(os.path.exists(self.path))

    def test_newer_version_is_read_only_and_the_file_is_untouched(self):
        self.write({'version': 99, 'servers': {'uid': {'protocols': {}}}})
        before = self.raw_bytes()
        store = ws.WarpStateStore(self.path)
        state = store.load()
        self.assertEqual(state[ws.STATE_VERSION_MARKER], 99)
        with self.assertRaises(ws.WarpStateUnsupportedVersion):
            store.mutate(lambda current: current.setdefault('servers', {}))
        with self.assertRaises(ws.WarpStateUnsupportedVersion):
            store.save(state)
        self.assertEqual(self.raw_bytes(), before)

    def test_unparsable_version_is_read_only(self):
        for value in ('2', None, True):
            with self.subTest(value=value):
                self.write({'version': value, 'servers': {}})
                before = self.raw_bytes()
                store = ws.WarpStateStore(self.path)
                state = store.load()
                self.assertIn(ws.STATE_VERSION_MARKER, state)
                with self.assertRaises(ws.WarpStateUnsupportedVersion):
                    store.save(state)
                self.assertEqual(self.raw_bytes(), before)

    def test_write_back_failure_still_returns_the_migrated_state(self):
        self.write({'version': 1, 'servers': {'uid': {'registers': [{'ts': 5}]}}})
        store = ws.WarpStateStore(self.path)
        with mock.patch.object(store, 'save', side_effect=OSError('ro')):
            state = store.load()
        self.assertEqual(state['servers']['uid']['registers_ts'], [{'ts': 5}])
        self.assertEqual(state['version'], ws.STATE_VERSION)

    def test_skip_save_does_not_create_the_file(self):
        store = ws.WarpStateStore(self.path)
        result = store.mutate(lambda state: ws.SKIP_SAVE)
        self.assertIs(result, ws.SKIP_SAVE)
        self.assertFalse(os.path.exists(self.path))


class MergedRegisterTests(unittest.TestCase):
    NOW = 1_700_000_000

    def test_legacy_and_store_entries_are_merged_and_deduplicated(self):
        server = {'warp': {'registers': [{'ts': 5}, 6]}}
        state = {'servers': {'uid': {
            'registers_ts': [{'ts': 5},
                             {'ts': 7, 'source': 'install', 'protocol': 'awg'}],
        }}}
        merged = ws.merged_registers(server, state, 'uid')
        self.assertEqual([entry['ts'] for entry in merged], [5, 6, 7])
        self.assertEqual(merged[-1]['source'], 'install')
        self.assertEqual(merged[-1]['protocol'], 'awg')

    def test_empty_registers_ts_does_not_hide_legacy_registers(self):
        server = {'warp': {'registers_ts': [],
                           'registers': [{'ts': 5}]}}
        merged = ws.merged_registers(server, {}, 'uid')
        self.assertEqual([entry['ts'] for entry in merged], [5])

    def test_malformed_entries_are_skipped_not_raised(self):
        server = {'warp': {'registers': [{'ts': 'nope'}, {'source': 'x'},
                                         None, 11]}}
        merged = ws.merged_registers(server, {}, 'uid')
        self.assertEqual([entry['ts'] for entry in merged], [11])
        self.assertEqual(merged[0]['source'], '')

    def test_merged_registers_never_exhaust_the_quota(self):
        server = {'warp': {'registers_ts': [{'ts': self.NOW - 10}]}}
        state = {'servers': {'uid': {'registers_ts': [
            {'ts': self.NOW - 20}, {'ts': self.NOW - 30}]}}}
        self.assertFalse(ws.quota_exhausted(
            ws.merged_registers(server, state, 'uid'), now=self.NOW))

    def test_old_entries_do_not_count_and_are_not_dropped_by_merge(self):
        server = {'warp': {'registers': [
            {'ts': self.NOW - 8 * 24 * 3600}, {'ts': self.NOW - 9 * 24 * 3600}]}}
        merged = ws.merged_registers(server, {}, 'uid')
        self.assertEqual(len(merged), 2)
        self.assertFalse(ws.quota_exhausted(merged, now=self.NOW))


if __name__ == '__main__':
    unittest.main()
