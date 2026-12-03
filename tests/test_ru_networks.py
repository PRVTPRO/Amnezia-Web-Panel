"""RU base aggregator: source registry, merge pipeline and offline audit."""

import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import unittest

from managers.smartroute_manager import (
    REGISTRY_SOURCES, RU_PROVIDER_ASNS, SMARTR_AGG_BIN, SMARTR_AGG_PY,
    SMARTR_AGG_TIMER_UNIT, SMARTR_SCRIPT_VERSION, SMARTR_AGG_VERSION,
    build_aggregate_py, build_aggregate_script, build_aggregate_units,
    build_aggregator_sync_script, build_install_script, coverage_ratio,
    load_asn_registry,
    parse_bgp_tools, parse_cidr_text, parse_country_resource_list,
    parse_geoip_country, parse_rdap_inetnum, parse_ripe_autnum, source_parse,
    subtract_forced, union_cidrs, validate_ru_prefixes,
)

ROOT = Path(__file__).resolve().parent.parent


def load_program(source):
    """Load the embedded aggregate program as a throwaway module."""
    td = tempfile.mkdtemp(prefix='aggmod.')
    prog = Path(td) / 'aggregate.py'
    prog.write_text(source, encoding='utf-8')
    spec = importlib.util.spec_from_file_location('smartroute_aggregate_under_test', prog)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_audit_module():
    path = ROOT / 'tools' / 'ru_base_audit.py'
    spec = importlib.util.spec_from_file_location('ru_base_audit_under_test', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class SourceParserTests(unittest.TestCase):
    def test_ripe_delegated(self):
        text = ('ripencc|RU|ipv4|5.8.0.0|65536|20100712|allocated|\n'
                'ripencc|FR|ipv4|2.0.0.0|1048576|20100712|assigned|\n'
                'ripencc|RU|ipv4|5.9.0.0|256|20100712|available|\n')
        nets = source_parse('ripe-delegated-v4', text)
        self.assertEqual([str(n) for n in nets], ['5.8.0.0/16'])

    def test_country_resource_list(self):
        text = json.dumps({'data': {'resources': {'ipv4': [
            '5.8.0.0/16', {'prefix': '77.88.0.0/18'}], 'ipv6': ['2a00::/32']}}})
        self.assertEqual([str(n) for n in source_parse('ripe-country-list', text)],
                         ['5.8.0.0/16', '77.88.0.0/18'])

    def test_cidr_lines_are_strict(self):
        self.assertEqual(
            [str(n) for n in parse_cidr_text('# c\n5.8.0.0/16\n')],
            ['5.8.0.0/16'])
        with self.assertRaises(ValueError):
            parse_cidr_text('5.8.0.0/16\n<html>oops</html>\n')
        with self.assertRaises(ValueError):
            parse_cidr_text('2a00::/32\n')

    def test_geoip_both_row_formats(self):
        text = ('start_ip,end_ip,country\n'
                '5.8.0.0,5.8.255.255,RU\n'
                '5.9.0.0/16,RU\n'
                '2.0.0.0,2.0.255.255,FR\n')
        self.assertEqual([str(n) for n in parse_geoip_country(text)],
                         ['5.8.0.0/16', '5.9.0.0/16'])
        with self.assertRaises(ValueError):
            parse_geoip_country('5.8.0.0,bad,RU\n')

    def test_ripe_autnum_only_ru(self):
        text = ('aut-num: AS64500\nas-name: TEST-AS\ndescr: Test\ndescr: RU\n'
                'country: RU\n\n'
                'aut-num: AS64501\nas-name: OTHER\ncountry: DE\n\n')
        parsed = parse_ripe_autnum(text)
        self.assertEqual(sorted(parsed), [64500])
        self.assertEqual(parsed[64500]['as_name'], 'TEST-AS')
        # Real aut-num objects have no country attribute: country=None keeps
        # every object so the curated ASN list can select descriptions.
        all_objects = parse_ripe_autnum(
            'aut-num: AS64502\nas-name: NO-COUNTRY\n\n', country=None)
        self.assertEqual(sorted(all_objects), [64502])
        self.assertEqual(all_objects[64502]['country'], '')

    def test_bgp_tools_filters_curated_asns_and_ipv4(self):
        text = ('{"CIDR":"5.8.0.0/16","ASN":49505,"Hits":10}\n'
                '{"CIDR":"2a00::/32","ASN":49505,"Hits":2}\n'
                '{"CIDR":"198.51.100.0/24","ASN":64999,"Hits":1}\n')
        nets = parse_bgp_tools(text, {49505})
        self.assertEqual([str(n) for n in nets], ['5.8.0.0/16'])

    def test_rdap_inetnum_range_and_country_filter(self):
        ru = ('{"startAddress":"95.213.144.0","endAddress":"95.213.145.255",'
              '"country":"RU"}')
        self.assertEqual([str(n) for n in parse_rdap_inetnum(ru)],
                         ['95.213.144.0/23'])
        de = ('{"startAddress":"5.8.0.0","endAddress":"5.8.3.255",'
              '"country":"DE"}')
        self.assertEqual(parse_rdap_inetnum(de), [])

    def test_unknown_kind_fails(self):
        with self.assertRaises(ValueError):
            source_parse('nope', '')


class MergePipelineTests(unittest.TestCase):
    def test_union_dedup_and_collapse(self):
        merged = union_cidrs(['10.0.0.0/24', '10.0.1.0/24'],
                             ['10.0.0.0/24', '192.0.2.0/24'])
        self.assertEqual([str(n) for n in merged],
                         ['10.0.0.0/23', '192.0.2.0/24'])

    def test_forced_exact_and_narrower(self):
        direct = [ipaddress.IPv4Network('10.0.0.0/22')]
        self.assertEqual(
            [str(n) for n in subtract_forced(
                direct, [ipaddress.IPv4Network('10.0.1.0/24')])],
            ['10.0.0.0/24', '10.0.2.0/23'])

    def test_forced_wider_and_equal(self):
        direct = [ipaddress.IPv4Network('10.0.0.0/22')]
        self.assertEqual(
            subtract_forced(direct, [ipaddress.IPv4Network('10.0.0.0/23')]),
            [ipaddress.IPv4Network('10.0.2.0/23')])
        self.assertEqual(
            subtract_forced(direct, [ipaddress.IPv4Network('10.0.0.0/22')]), [])

    def test_forced_wider_than_direct_keeps_other_direct(self):
        direct = [ipaddress.IPv4Network('10.0.0.0/22'),
                  ipaddress.IPv4Network('192.0.2.0/24')]
        kept = subtract_forced(direct, [ipaddress.IPv4Network('10.0.0.0/8')])
        self.assertEqual([str(n) for n in kept], ['192.0.2.0/24'])

    def test_coverage_ratio(self):
        old = [ipaddress.IPv4Network('10.0.0.0/23')]
        self.assertEqual(coverage_ratio(old, old), 1.0)
        self.assertAlmostEqual(
            coverage_ratio(old, [ipaddress.IPv4Network('10.0.1.0/24')]), 0.5)
        self.assertEqual(coverage_ratio([], old), 1.0)

    def test_validate_rejects_empty_wide_and_ipv6(self):
        with self.assertRaises(ValueError):
            validate_ru_prefixes([], 'src')
        with self.assertRaises(ValueError):
            validate_ru_prefixes([ipaddress.IPv4Network('10.0.0.0/7')], 'src')
        with self.assertRaises(ValueError):
            validate_ru_prefixes([ipaddress.ip_network('2a00::/32')], 'src')

    def test_registry_has_real_bgp_and_rdap_sources_and_no_autnum(self):
        kinds = {entry['kind']: entry for entry in REGISTRY_SOURCES}
        self.assertIn('bgp-tools', kinds)
        self.assertIn('rdap-inetnum', kinds)
        self.assertNotIn('ripe-autnum', kinds)
        self.assertTrue(kinds['bgp-tools']['urls'][0].endswith('table.jsonl'))
        self.assertTrue(kinds['rdap-inetnum']['urls'][0].startswith(
            'https://rdap.db.ripe.net/ip/'))

    def test_upgrade_sync_script_is_idempotent_and_guarded(self):
        script = build_aggregator_sync_script()
        self.assertIn(f'SMARTR_AGG_VERSION={SMARTR_AGG_VERSION}', script)
        self.assertIn("grep -qxF 'OnCalendar=*-*-* 23:00:00 UTC'", script)
        self.assertIn(f"grep -qxF 'SMARTR_AGG_VERSION={SMARTR_AGG_VERSION}'", script)
        self.assertIn('ls -1t "$1".bak.*', script)
        self.assertIn('bash -n', script)
        self.assertIn('python3 -m py_compile', script)
        self.assertIn('smartroute-aggregator: unchanged', script)
        self.assertIn('smartroute-aggregator: installed', script)
        self.assertIn('bak.$TS', script)
        proc = subprocess.run(['bash', '-n'], input=script, text=True,
                              capture_output=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn(f'SMARTR_SCRIPT_VERSION={SMARTR_SCRIPT_VERSION}', build_install_script('script'))

    def test_registry_includes_all_curated_asns_and_base_providers(self):
        rows = load_asn_registry()
        self.assertGreaterEqual(len(rows), 150)
        by_asn = {row['asn'] for row in rows}
        for asn in RU_PROVIDER_ASNS:
            self.assertIn(asn, by_asn)
# === PART2 ===


def spread_prefixes(count, seed=7):
    rnd = random.Random(seed)
    seen = set()
    while len(seen) < count:
        seen.add((rnd.randrange(1, 223), rnd.randrange(0, 256),
                  rnd.randrange(0, 256)))
    return ['%d.%d.%d.0/24' % item for item in sorted(seen)]


def make_root(td, prefixes, forced=(), own=()):
    root = Path(td)
    (root / 'sources').mkdir(parents=True, exist_ok=True)
    (root / 'asn.d').mkdir(parents=True, exist_ok=True)
    (root / 'sources' / 'ripe-delegated.cidr').write_text(
        '\n'.join(prefixes) + '\n', encoding='utf-8')
    (root / 'asn.d' / 'AS64500.cidr').write_text(
        '192.0.2.0/24\n198.51.100.0/24\n', encoding='utf-8')
    (root / 'own.cidr').write_text(
        ''.join(cidr + '\n' for cidr in own), encoding='utf-8')
    (root / 'exit.cidr').write_text(
        ''.join(cidr + '\n' for cidr in forced), encoding='utf-8')
    return root


class AggregateProgramTests(unittest.TestCase):
    def test_program_compiles_and_has_no_placeholders(self):
        source = build_aggregate_py()
        compile(source, 'aggregate.py', 'exec')
        self.assertNotIn('__SMARTR_DIR__', source)
        self.assertNotIn('__REGISTRY_JSON__', source)
        self.assertIn('"ripe-delegated"', source)

    def test_build_writes_atomic_sorted_unique_lists(self):
        module = load_program(build_aggregate_py())
        module.MIN_PREFIXES = 1
        with tempfile.TemporaryDirectory() as td:
            forced = '203.0.113.0/24'
            root = make_root(td, spread_prefixes(40) + ['203.0.113.0/24'],
                             forced=[forced], own=['198.18.0.0/24'])
            module.build(root)
            merged = (root / 'merged_v4.cidr').read_text().splitlines()
            forced_lines = (root / 'forced_exit_v4.cidr').read_text().splitlines()
            self.assertFalse((root / 'merged_v4.cidr.tmp').exists())
        self.assertEqual(forced_lines, [forced])
        self.assertNotIn(forced, merged)
        self.assertIn('198.18.0.0/24', merged)
        self.assertEqual(merged, sorted(set(merged),
                                       key=lambda c: (int(ipaddress.IPv4Network(c).network_address),
                                                      ipaddress.IPv4Network(c).prefixlen)))

    def test_forced_narrower_direct_keeps_remainder(self):
        module = load_program(build_aggregate_py())
        module.MIN_PREFIXES = 1
        with tempfile.TemporaryDirectory() as td:
            root = make_root(td, ['10.0.0.0/24', '10.0.1.0/24',
                                  '10.0.2.0/24', '10.0.3.0/24'],
                             forced=['10.0.1.0/24'])
            module.build(root)
            merged = {ipaddress.IPv4Network(line) for line in
                      (root / 'merged_v4.cidr').read_text().splitlines()}
        forced = ipaddress.IPv4Network('10.0.1.0/24')
        self.assertFalse(any(net.overlaps(forced) for net in merged))
        ten = [net for net in merged if net.subnet_of(ipaddress.IPv4Network('10.0.0.0/22'))]
        self.assertEqual(sum(net.num_addresses for net in ten), 3 * 256)

    def test_empty_or_partial_snapshot_fails_closed(self):
        module = load_program(build_aggregate_py())
        module.MIN_PREFIXES = 1
        with tempfile.TemporaryDirectory() as td:
            root = make_root(td, spread_prefixes(20))
            module.build(root)
            before = (root / 'merged_v4.cidr').read_text()
            (root / 'sources' / 'ripe-delegated.cidr').write_text('', encoding='utf-8')
            with self.assertRaises(SystemExit):
                module.build(root)
            self.assertEqual((root / 'merged_v4.cidr').read_text(), before)
        with tempfile.TemporaryDirectory() as td:
            root = make_root(td, spread_prefixes(20))
            (root / 'sources' / 'ripe-delegated.cidr').unlink()
            with self.assertRaisesRegex(SystemExit, 'required sources without LKG'):
                module.build(root)

    def test_invalid_and_html_payloads_are_rejected(self):
        module = load_program(build_aggregate_py())
        module.MIN_PREFIXES = 1
        with tempfile.TemporaryDirectory() as td:
            root = make_root(td, spread_prefixes(20))
            (root / 'sources' / 'ripe-delegated.cidr').write_text(
                '<html>blocked</html>\n', encoding='utf-8')
            with self.assertRaises(ValueError):
                module.build(root)
            (root / 'sources' / 'ripe-delegated.cidr').write_text(
                '2a00::/32\n', encoding='utf-8')
            with self.assertRaises(ValueError):
                module.build(root)

    def test_coverage_guard_rejects_more_than_five_percent_shrink(self):
        module = load_program(build_aggregate_py())
        module.MIN_PREFIXES = 1
        with tempfile.TemporaryDirectory() as td:
            prefixes = spread_prefixes(40)
            root = make_root(td, prefixes)
            module.build(root)
            before = (root / 'merged_v4.cidr').read_text()
            (root / 'sources' / 'ripe-delegated.cidr').write_text(
                '\n'.join(prefixes[:20]) + '\n', encoding='utf-8')
            with self.assertRaisesRegex(SystemExit, 'coverage guard'):
                module.build(root)
            self.assertEqual((root / 'merged_v4.cidr').read_text(), before)

    def test_source_failure_keeps_lkg_and_warns(self):
        module = load_program(build_aggregate_py())
        with tempfile.TemporaryDirectory() as td:
            root = make_root(td, spread_prefixes(10))
            target = root / 'sources' / 'ipverse-ru.cidr'
            target.write_text('198.18.0.0/24\n', encoding='utf-8')
            entry = next(e for e in module.REGISTRY if e['name'] == 'ipverse-ru')

            def offline(url, timeout=90):
                raise RuntimeError('network is blocked')

            module.read_url = offline
            states = {}
            self.assertFalse(module.fetch_source(entry, str(root), states))
            self.assertEqual(states['ipverse-ru']['status'], 'lkg')
            self.assertIn('network is blocked', states['ipverse-ru']['error'])
            self.assertEqual(target.read_text(encoding='utf-8'), '198.18.0.0/24\n')
            target.unlink()
            states = {}
            self.assertFalse(module.fetch_source(entry, str(root), states))
            self.assertEqual(states['ipverse-ru']['status'], 'error')
            self.assertEqual(states['ipverse-ru']['count'], 0)

    def test_shrunk_source_is_not_replaced(self):
        module = load_program(build_aggregate_py())
        with tempfile.TemporaryDirectory() as td:
            root = make_root(td, spread_prefixes(10))
            target = root / 'sources' / 'ipverse-ru.cidr'
            target.write_text('198.18.0.0/24\n198.19.0.0/24\n', encoding='utf-8')
            entry = next(e for e in module.REGISTRY if e['name'] == 'ipverse-ru')
            module.read_url = lambda url, timeout=90: b'198.18.0.0/24\n'
            states = {}
            self.assertFalse(module.fetch_source(entry, str(root), states))
            self.assertEqual(states['ipverse-ru']['status'], 'lkg')
            self.assertIn('shrank', states['ipverse-ru']['error'])
            self.assertIn('198.19.0.0/24', target.read_text(encoding='utf-8'))

    def test_failed_build_records_degraded_status(self):
        module = load_program(build_aggregate_py())
        with tempfile.TemporaryDirectory() as td:
            root = make_root(td, spread_prefixes(10))
            (root / 'sources' / 'ripe-delegated.cidr').unlink()
            with self.assertRaises(SystemExit):
                module.main(['--build', '--root', str(root)])
            status = json.loads((root / 'status.json').read_text(encoding='utf-8'))
            self.assertIn('required sources without LKG',
                          status['aggregate_error'])
            self.assertIn('last_aggregate_attempt', status)

    def test_bgp_tools_stream_feeds_source_with_provenance(self):
        module = load_program(build_aggregate_py())
        with tempfile.TemporaryDirectory() as td:
            root = make_root(td, spread_prefixes(5))
            module.iter_url_lines = lambda url, timeout: iter([
                b'{"CIDR":"5.8.0.0/16","ASN":49505,"Hits":1}\n',
                b'{"CIDR":"198.51.100.0/24","ASN":64999,"Hits":1}\n',
            ])
            entry = next(e for e in module.REGISTRY if e['name'] == 'bgp-tools')
            states = {}
            self.assertTrue(module.fetch_bgp_tools(entry, root, states))
            self.assertEqual(states['bgp-tools']['status'], 'ok')
            self.assertEqual(states['bgp-tools']['count'], 1)
            self.assertEqual((root / 'sources' / 'bgp-tools.cidr').read_text().splitlines(),
                             ['5.8.0.0/16'])

    def test_rdap_probe_writes_ru_inetnum_ranges(self):
        module = load_program(build_aggregate_py())
        with tempfile.TemporaryDirectory() as td:
            root = make_root(td, spread_prefixes(5))
            (root / 'asn.d' / 'AS64600.cidr').write_text(
                '10.0.0.0/24\n', encoding='utf-8')
            module.read_url = lambda url, timeout=90: (
                b'{"startAddress":"10.0.5.0","endAddress":"10.0.5.255",'
                b'"country":"RU"}')
            states = {}
            module.fetch_rdap(root, states)
            self.assertEqual(states['rdap-inetnum']['status'], 'ok')
            self.assertGreaterEqual(states['rdap-inetnum']['checked'], 1)
            self.assertIn('10.0.5.0/24',
                          (root / 'sources' / 'rdap-inetnum.cidr').read_text())

    def test_embedded_and_manager_parsers_agree(self):
        module = load_program(build_aggregate_py())
        samples = {
            'cidr-lines': '5.8.0.0/16\n5.9.0.0/24\n',
            'csv-country': '5.8.0.0,5.8.255.255,RU\n5.9.0.0/16,RU\n',
        }
        for kind, text in samples.items():
            with self.subTest(kind=kind):
                embedded = [str(n) for n in module.source_parse(kind, text)]
                manager = [str(n) for n in source_parse(kind, text)]
                self.assertEqual(embedded, manager)
# === PART3 ===


class NightlyTimerTests(unittest.TestCase):
    def test_nightly_timer_is_0200_msk_in_utc(self):
        timer = build_aggregate_units()['timer']
        # OnCalendar без UTC использует TZ хоста (host-a=Asia/Kolkata), что даёт
        # 20:30 MSK вместо 02:00. UTC-суффикс обязателен.
        self.assertIn('OnCalendar=*-*-* 23:00:00 UTC', timer)
        self.assertIn('Persistent=true', timer)
        self.assertIn('OnBootSec=10min', timer)
        self.assertNotIn('\nRandomizedDelaySec', timer)
        self.assertIn('Unit=smartroute-aggregate.service', timer)

    def test_hourly_apply_timer_is_kept_alongside_nightly(self):
        install = build_install_script('all')
        self.assertIn('OnCalendar=*-*-* *:15:00', install)
        self.assertIn('smartroute.timer', install)
        self.assertIn('smartroute-aggregate.timer', install)
        self.assertIn(SMARTR_AGG_TIMER_UNIT, install)
        self.assertIn('23:00:00', install)

    def test_aggregate_script_parses_and_supports_build_only(self):
        script = build_aggregate_script()
        proc = subprocess.run(['bash', '-n'], input=script, text=True,
                              capture_output=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn('--build-only', script)
        self.assertIn('SMARTR_ROOT', script)
        self.assertNotIn('touch "$DIR/own.cidr"', script)
        self.assertIn('[ -e "$DIR/own.cidr" ]', script)
        self.assertIn('"$UPDATER" --apply-only', script)
        self.assertIn('flock not found', script)
        self.assertIn(SMARTR_AGG_BIN, build_install_script('script'))

    def test_install_writes_program_units_and_compiles_it(self):
        install = build_install_script('all')
        for needle in (SMARTR_AGG_PY, SMARTR_AGG_BIN,
                       'python3 -m py_compile', 'smartroute-aggregate.timer',
                       'smartroute-aggregate.service'):
            self.assertIn(needle, install)
        compile(build_aggregate_py(), 'aggregate.py', 'exec')


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.module = load_audit_module()
        self.merged = [
            ipaddress.IPv4Network('10.0.0.0/23'),
            ipaddress.IPv4Network('10.5.0.0/24'),
        ]
        self.forced = [ipaddress.IPv4Network('203.0.113.0/24')]
        self.asns = [
            {'asn': 1, 'holder': 'Covered-A'},
            {'asn': 2, 'holder': 'Missing-B'},
            {'asn': 3, 'holder': 'Forced-C'},
        ]
        stamp = self.module.now_utc()
        self.cache = {'version': 2, 'entries': {
            '1': {'prefixes': ['10.0.0.0/24', '10.0.9.0/24'],
                  'fetched_at': stamp},
            '2': {'prefixes': ['198.51.100.0/24', '10.5.0.128/25'],
                  'fetched_at': stamp},
            '3': {'prefixes': ['203.0.113.0/24'], 'fetched_at': stamp},
        }}

    def test_every_prefix_is_classified_and_missing_is_violation(self):
        rows, violations, remediation, stats = self.module.audit(
            self.asns, dict(self.cache), self.merged, self.forced,
            offline=True, log=lambda message: None)
        self.assertEqual(stats['fetch_errors'], 0)
        self.assertEqual(stats['cache_stale'], 0)
        by_asn = {row['asn']: row for row in rows}
        self.assertEqual(by_asn[1]['covered'], 1)
        self.assertEqual(by_asn[1]['missing'], 1)
        self.assertEqual(by_asn[2]['covered'], 1)
        self.assertEqual(by_asn[2]['missing'], 1)
        self.assertEqual(by_asn[3]['forced'], 1)
        self.assertEqual(by_asn[3]['missing'], 0)
        missing = sorted(v['prefix'] for v in violations if v['type'] == 'missing')
        self.assertEqual(missing, ['10.0.9.0/24', '198.51.100.0/24'])
        self.assertEqual([str(n) for n in remediation],
                         ['10.0.9.0/24', '198.51.100.0/24'])
        self.assertEqual(by_asn[1]['action'], 'violation')
        self.assertEqual(by_asn[3]['action'], 'ok')

    def test_supernet_coverage_is_not_fake(self):
        cache = self.module.normalise_cache(
            {'9': ['10.0.0.0/24', '10.0.2.128/25']})
        rows, _, _, _ = self.module.audit(
            [{'asn': 9, 'holder': 'Half'}], cache,
            [ipaddress.IPv4Network('10.0.0.0/23')], [], offline=True,
            log=lambda message: None)
        self.assertEqual(rows[0]['covered'], 1)
        self.assertEqual(rows[0]['missing'], 1)

    def test_missing_data_is_explicit_not_silent(self):
        rows, violations, _, _ = self.module.audit(
            [{'asn': 404, 'holder': 'Gone'}], {}, self.merged, self.forced,
            offline=True, log=lambda message: None)
        self.assertEqual(rows[0]['action'], 'no_data')
        self.assertIn('cache', rows[0]['error'])
        self.assertEqual(violations[0]['type'], 'no_data')

    def test_reports_contain_all_asns_and_all_required_files(self):
        rows, violations, remediation, _ = self.module.audit(
            self.asns + [{'asn': 404, 'holder': 'Gone'}], dict(self.cache),
            self.merged, self.forced, offline=True, log=lambda message: None)
        with tempfile.TemporaryDirectory() as td:
            merged_path = Path(td) / 'merged_v4.cidr'
            forced_path = Path(td) / 'forced_exit_v4.cidr'
            asns_path = Path(td) / 'asns.json'
            merged_path.write_text(
                ''.join(str(n) + '\n' for n in self.merged), encoding='utf-8')
            forced_path.write_text(
                ''.join(str(n) + '\n' for n in self.forced), encoding='utf-8')
            asns_path.write_text(json.dumps(self.asns), encoding='utf-8')
            meta = {
                'generated_at': '2026-11-29T00:00:00Z',
                'merged': str(merged_path),
                'merged_sha256': self.module.sha256_file(merged_path),
                'merged_count': len(self.merged),
                'forced': str(forced_path),
                'forced_sha256': self.module.sha256_file(forced_path),
                'forced_count': len(self.forced),
                'asns_path': str(asns_path),
                'asns_sha256': 'x', 'asn_count': len(rows),
                'cache': 'cache.json', 'offline': True, 'fetch_errors': 0,
                'argv': ['test'],
            }
            out = Path(td) / 'out'
            result = self.module.write_reports(
                str(out), rows, violations, remediation, meta, ['log line'])
            for name in ('summary.md', 'asns.csv', 'violations.csv',
                         'remediation.cidr', 'run.log'):
                self.assertTrue((out / name).exists(), name)
            self.assertEqual(result['result'], 'FAIL')
            summary = (out / 'summary.md').read_text(encoding='utf-8')
            self.assertIn('| 404 |', summary)
            self.assertIn('Gone', summary)
            self.assertIn('missing', (out / 'violations.csv').read_text())
            self.assertIn(str(rows[0]['asn']), (out / 'asns.csv').read_text())

    def test_offline_stale_cache_is_not_zero_fetch_errors(self):
        legacy = self.module.normalise_cache(
            {'1': ['10.0.0.0/24']})  # no fetched_at -> stale
        rows, _, _, stats = self.module.audit(
            [{'asn': 1, 'holder': 'Old'}], legacy, self.merged, [], offline=True,
            log=lambda message: None)
        self.assertEqual(stats['cache_stale'], 1)
        self.assertGreaterEqual(stats['fetch_errors'], 1)
        self.assertEqual(rows[0]['source'], 'cache-stale')
        self.assertIn('fetched_at', rows[0]['error'])

    def test_fresh_cache_entry_is_not_stale(self):
        rows, _, _, stats = self.module.audit(
            [{'asn': 1, 'holder': 'Fresh'}], dict(self.cache), self.merged, [],
            offline=True, log=lambda message: None)
        self.assertEqual(stats['cache_stale'], 0)
        self.assertEqual(rows[0]['source'], 'cache')

    def test_probe_ip_is_network_plus_one_and_slash32_itself(self):
        self.assertEqual(self.module.probe_ip(
            ipaddress.IPv4Network('10.0.0.0/24')), '10.0.0.1')
        self.assertEqual(self.module.probe_ip(
            ipaddress.IPv4Network('192.0.2.7/32')), '192.0.2.7')

    def test_covered_prefix_with_kernel_exit0_is_violation(self):
        kernel = {'10.0.0.0/24': {'host-a': ['exit0']}}
        rows, violations, _, _ = self.module.audit(
            [{'asn': 1, 'holder': 'Exit'}], dict(self.cache), self.merged, [],
            offline=True, log=lambda message: None, kernel_map=kernel,
            kernel_hosts=['host-a'])
        self.assertEqual(rows[0]['covered'], 1)
        self.assertEqual(rows[0]['exit0'], 1)
        self.assertEqual(rows[0]['action'], 'violation')
        kinds = [v['type'] for v in violations]
        self.assertIn('exit0', kinds)

    def test_kernel_without_answers_is_unknown_not_ok(self):
        rows, violations, _, _ = self.module.audit(
            [{'asn': 3, 'holder': 'Forced'}], dict(self.cache), self.merged,
            self.forced, offline=True, log=lambda message: None,
            kernel_map={}, kernel_hosts=['host-a', 'host-c'])
        # forced overlap wins and is not a kernel violation
        self.assertEqual(rows[0]['forced'], 1)
        self.assertEqual(rows[0]['unknown'], 0)
        rows, violations, _, _ = self.module.audit(
            [{'asn': 1, 'holder': 'NoKernel'}], dict(self.cache), self.merged,
            [], offline=True, log=lambda message: None,
            kernel_map={}, kernel_hosts=['host-a'])
        self.assertEqual(rows[0]['unknown'], 1)
        self.assertEqual(rows[0]['action'], 'violation')
        self.assertEqual({v['type'] for v in violations}, {'missing', 'unknown'})

    def test_overlapping_prefixes_share_probe_without_losing_coverage(self):
        def fake_host(host, probes, source='10.8.1.1', timeout=900, runner=None):
            return {'containers': ['c'],
                    'results': {ip: {'eth0'} for ip in probes},
                    'errors': []}
        original = self.module.kernel_probe_host
        self.module.kernel_probe_host = fake_host
        try:
            by, meta = self.module.kernel_probe(
                ['host-a'], [ipaddress.IPv4Network('10.0.0.0/23'),
                         ipaddress.IPv4Network('10.0.0.0/24')],
                log=lambda message: None)
        finally:
            self.module.kernel_probe_host = original
        self.assertEqual(meta['errors'], [])
        self.assertEqual(by['10.0.0.0/23']['host-a'], ['eth0'])
        self.assertEqual(by['10.0.0.0/24']['host-a'], ['eth0'])

    def test_audit_refuses_to_run_without_merged_list(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(SystemExit):
                self.module.main([
                    '--offline', '--out', td,
                    '--merged', str(Path(td) / 'absent.cidr')])


