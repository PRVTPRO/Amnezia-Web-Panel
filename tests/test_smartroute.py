"""Smart Route: pure helpers, script builders and the SSH-bound manager.

FakeSSH mirrors the pattern of tests/test_status_batch.py: record commands,
serve canned answers.
"""

import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest

from managers.smartroute_manager import (
    CONTAINER_APPLY_FINAL, CONTAINER_APPLY_SCRIPT,
    CONTAINER_DISABLE_SCRIPT, CONTAINER_ENABLE_SCRIPT,
    ROUTE_CANARIES, RU_PROVIDER_ASNS, SMARTR_ACCT_CHAIN, SMARTR_ACCT_CHAIN_IN,
    SMARTR_ASN, SMARTR_ASN_DIR, SMARTR_BIN, SMARTR_DIR, SMARTR_EXIT, SMARTR_FORCED,
    SMARTR_INSTALL_PHASES, SMARTR_AGG_BIN, SMARTR_AGG_PY,
    SMARTR_AGG_SERVICE_UNIT, SMARTR_AGG_TIMER_UNIT,
    SMARTR_INSTANCES, SMARTR_MERGED, SMARTR_MIN_PREFIXES, SMARTR_OWN,
    SMARTR_SCRIPT_VERSION, SMARTR_STATUS, SMARTR_TABLE, SMARTR_V4,
    SMARTR_AGG_VERSION, SMARTR_PLUGIN_SOURCES, SMARTR_PLUGIN_CHANGELOG,
    SmartRouteManager, SmartRouteError, SOURCES_V4, SOURCES_V6,
    _ASN_PARSE_PY, _COVERAGE_PY, _ROUTE_BUILD_PY,
    build_aggregate_py, build_aggregate_script, build_aggregate_units,
    build_aggregator_sync_script,
    build_install_script, build_remove_script, build_timer_migration_script,
    build_update_script, build_route_sets, load_asn_registry, normalize_cidrs,
    parse_acct_counters, parse_cidr_text, parse_mixed_cidr_text,
    parse_country_resource_list,
    parse_geoip_country, parse_ripe_autnum, parse_ripe_delegated,
    plugin_params, REGISTRY_SOURCES,
    render_container_script, source_parse, subtract_forced, union_cidrs,
    validate_custom_routes, validate_ru_prefixes, coverage_ratio,
)


def run_embedded_python(source, *args, stdin=None):
    with tempfile.TemporaryDirectory() as td:
        prog = Path(td) / 'embedded.py'
        prog.write_text(source, encoding='utf-8')
        return subprocess.run(
            [sys.executable, str(prog), *(str(arg) for arg in args)],
            input=stdin, text=True, capture_output=True, check=False)


class FakeSSH:
    def __init__(self, updater_state='missing', updater_owner='panel'):
        self.commands = []
        self.uploads = []
        self.sudo_timeouts = []
        self.sudo_commands = []
        self.updater_state = updater_state
        self.updater_owner = updater_owner
        self.counts_text = '8000\n7000\n12\n100\n'
        self.merged_text = '\n'.join(f'{ip}/32' for ip in ROUTE_CANARIES) + '\n'
        self.forced_exit_text = ''
        self.forced_text = ''
        self._tempdir_seq = 0
        # Canned host_status sections (T009: one marked compound command).
        self.hs_status_text = ('{"prefixes_v4": 8000, "prefixes_v6": 300, '
                                 '"source_v4": "ipdeny", '
                                 '"updated_at": "2026-10-14T10:00:00", '
                                 '"error": null}')
        self.hs_status_rc = 0
        self.hs_next_text = '2026-10-14 11:00:00\n'
        self.hs_instances_text = 'amnezia-awg2\namnezia-awg3\n'
        self.hs_stamp_text = '0\n1760000000\n'
        self.hs_counts_rc = 0
        self.hs_source_text = ''
        self.hs_source_rc = 1
        self.hs_installed = True
        self.list_ready_text = '8000\n'

    def _host_status_reply(self, cmd):
        match = re.search(r'p="(@@SMARTR_[^"]+@@)"', cmd)
        if not match:
            return None
        marker = match.group(1)
        counts_body = self.counts_text if self.hs_counts_rc == 0 else ''
        sections = [
            ('STATUS', self.hs_status_text, self.hs_status_rc),
            ('NEXT', self.hs_next_text.rstrip('\n'), 0),
            ('INSTANCES', self.hs_instances_text.rstrip('\n'), 0),
            ('STAMP', self.hs_stamp_text.rstrip('\n'), 0),
            ('COUNTS', counts_body.rstrip('\n'), self.hs_counts_rc),
            ('SOURCE', self.hs_source_text, self.hs_source_rc),
            ('INSTALLED', 'yes' if self.hs_installed else '', 0),
        ]
        out = []
        for name, text, rc in sections:
            if text:
                out.append(text)
            out.append(f'{marker}!{name} {rc}')
        return '\n'.join(out) + '\n', '', 0

    def upload_file(self, content, path):
        self.uploads.append((path, content))

    def run_sudo_command(self, cmd, timeout=60):
        self.commands.append(cmd)
        self.sudo_commands.append(cmd)
        self.sudo_timeouts.append(timeout)
        reply = self._host_status_reply(cmd)
        if reply is not None:
            return reply
        if 'echo missing' in cmd and 'smartroute-update.sh' in cmd:
            return self.updater_state, '', 0
        if 'echo panel || echo foreign' in cmd:
            return self.updater_owner, '', 0
        if f'cat {SMARTR_EXIT} ' in cmd:
            return self.forced_exit_text, '', 0
        if f'cat {SMARTR_FORCED} ' in cmd:
            return self.forced_text, '', 0
        if f'cat {SMARTR_MERGED} ' in cmd:
            return self.merged_text, '', 0
        if 'for f in /etc/smartroute/ru_v4.cidr' in cmd and '[ -r "$f" ]' in cmd:
            return self.counts_text, '', 0
        if f'for f in {SMARTR_V4} {SMARTR_MERGED}' in cmd and 'best=0' in cmd:
            return self.list_ready_text, '', 0
        if f'cat {SMARTR_STATUS} ' in cmd:
            return ('{"prefixes_v4": 8000, "prefixes_v6": 300, "source_v4": "ipdeny", '
                    '"updated_at": "2026-10-14T10:00:00", "error": null}'), '', 0
        if 'iptables -t mangle -L' in cmd:
            return ('Chain SMARTR_ACCT (1 references)\n'
                    '    10     1000 RETURN  all -- * exit0 10.8.0.0/24  0.0.0.0/0\n'
                    '     5      500 RETURN  all -- * eth0 10.8.0.0/24  0.0.0.0/0\n'
                    'Chain SMARTR_ACCT_IN (1 references)\n'
                    '     3      300 RETURN  all -- exit0 * 0.0.0.0/0  10.8.0.0/24\n'
                    '     2      200 RETURN  all -- eth0 * 0.0.0.0/0  10.8.0.0/24\n'
                    '---\n37\n'), '', 0
        return '', '', 0

    def run_command(self, cmd, timeout=60):
        self.commands.append(cmd)
        if cmd == 'mktemp -d /tmp/smartroute-private.XXXXXXXXXX':
            self._tempdir_seq += 1
            return f'/tmp/smartroute-private.test{self._tempdir_seq}\n', '', 0
        if 'test -f' in cmd and 'smartroute-update.sh' in cmd:
            return 'yes', '', 0
        if 'systemctl list-timers' in cmd:
            # The command ends with `awk '{print $2, $3}'`: DATE TIME only.
            return '2026-10-14 11:00:00\n', '', 0
        if 'ls /etc/smartroute/instances' in cmd:
            return 'amnezia-awg2\namnezia-awg3\n', '', 0
        if 'iptables -t mangle -L' in cmd:
            return ('Chain SMARTR_ACCT (1 references)\n'
                    '    10     1000 RETURN  all -- * exit0 10.8.0.0/24  0.0.0.0/0\n'
                    '     5      500 RETURN  all -- * eth0  10.8.0.0/24  0.0.0.0/0\n'
                    'Chain SMARTR_ACCT_IN (1 references)\n'
                    '     3      300 RETURN  all -- exit0 * 0.0.0.0/0  10.8.0.0/24\n'
                    '     2      200 RETURN  all -- eth0 * 0.0.0.0/0  10.8.0.0/24\n'
                    '---\n37\n'), '', 0
        return '', '', 0


RIPE_SAMPLE = """\
2.0.0.0|ripencc|1288099200|1289760000|assigned|3eed4a31-b2f3-4de6-be32-4c0f67bca2c4
#
ripencc|FR|ipv4|2.0.0.0|1048576|20100712|assigned|
ripencc|RU|ipv4|83.172.0.0|131072|20130912|allocated|
ripencc|RU|ipv4|85.140.0.0|65536|20130912|available|
ripencc|RU|ipv6|2001:1b00::|32|20030912|allocated|
ripencc|RU|asn|12345|1|20030912|allocated|
ripencc|RU|ipv4|91.200.0.0|2048|20130912|assigned|
"""


class RipeParsingTests(unittest.TestCase):
    def test_ipv4_start_count_folded_to_cidrs(self):
        nets = parse_ripe_delegated(RIPE_SAMPLE, family='ipv4')
        self.assertIn('83.172.0.0/15', nets)          # 131072 = 2^17 = /15
        self.assertIn('91.200.0.0/21', nets)          # 2048 = /21
        self.assertNotIn('85.140.0.0/16', nets)       # status "available" skipped
        self.assertNotIn('2.0.0.0/12', nets)          # France skipped
        self.assertTrue(all('/' in n for n in nets))

    def test_ipv6_prefix_length_direct(self):
        nets = parse_ripe_delegated(RIPE_SAMPLE, family='ipv6')
        self.assertEqual(nets, ['2001:1b00::/32'])

    def test_country_filter(self):
        self.assertEqual(parse_ripe_delegated(RIPE_SAMPLE, country='FR'),
                         ['2.0.0.0/12'])
        self.assertEqual(parse_ripe_delegated('', family='ipv4'), [])


class NormalizeCidrsTests(unittest.TestCase):
    def test_dedupe_sort_and_comments(self):
        out = normalize_cidrs(['10.0.0.1/8', '# note', '', '9.0.0.0/8', '10.0.0.0/8'])
        self.assertEqual(out, ['9.0.0.0/8', '10.0.0.0/8'])

    def test_wrong_family_rejected(self):
        with self.assertRaises(ValueError):
            normalize_cidrs(['2001:db8::/32'], family='ipv4')

    def test_garbage_rejected(self):
        with self.assertRaises(ValueError):
            normalize_cidrs(['not-a-cidr'])


class CustomRouteValidationTests(unittest.TestCase):
    def test_collapse_and_dedupe_within_each_list(self):
        direct, forced = validate_custom_routes(
            ['10.0.0.0/9', '10.128.0.0/9', '10.0.0.0/9', '192.168.1.7/24'],
            ['172.16.0.0/12', '172.16.0.0/12', '172.31.255.255/16'])
        self.assertEqual(direct, ['10.0.0.0/8', '192.168.1.0/24'])
        self.assertEqual(forced, ['172.16.0.0/12'])

    def test_direct_exit_conflicts_include_nested_networks(self):
        cases = (
            ('10.1.0.0/16', '10.1.2.0/24'),
            ('10.1.2.0/24', '10.1.0.0/16'),
            ('10.1.2.0/24', '10.1.2.0/24'),
        )
        for direct, forced in cases:
            with self.subTest(direct=direct, forced=forced):
                with self.assertRaisesRegex(ValueError, 'конфликт'):
                    validate_custom_routes([direct], [forced])

    def test_prefixes_wider_than_eight_are_rejected(self):
        for direct, forced in ((['0.0.0.0/0'], []),
                               (['10.0.0.0/7'], []),
                               ([], ['0.0.0.0/0'])):
            with self.subTest(direct=direct, forced=forced):
                with self.assertRaisesRegex(ValueError, 'шире /8'):
                    validate_custom_routes(direct, forced)

    def test_ipv6_and_garbage_are_rejected(self):
        for bad in ('2001:db8::/32', 'not-a-cidr', '999.1.1.1/24'):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    validate_custom_routes([bad], [])
                with self.assertRaises(ValueError):
                    validate_custom_routes([], [bad])


class BuildRouteSetsTests(unittest.TestCase):
    def test_base_direct_union_is_collapsed_and_deduplicated(self):
        direct, forced = build_route_sets(
            ['10.0.0.0/8', '10.0.0.0/8'],
            ['10.0.0.0/9', '172.16.0.0/12', '172.16.0.0/12'],
            ['192.0.2.0/24', '192.0.2.0/24'])
        self.assertEqual(direct, ['10.0.0.0/8', '172.16.0.0/12'])
        self.assertEqual(forced, ['192.0.2.0/24'])

    def test_forced_exit_excludes_only_its_prefix_and_keeps_remainder(self):
        direct, forced = build_route_sets(
            ['203.0.113.0/24'],
            ['198.51.100.0/24', '203.0.113.0/24'],
            ['203.0.113.64/26'])
        self.assertEqual(direct, [
            '198.51.100.0/24', '203.0.113.0/26', '203.0.113.128/25'])
        self.assertEqual(forced, ['203.0.113.64/26'])
        self.assertFalse(any(ipaddress.ip_network(net).overlaps(
            ipaddress.ip_network('203.0.113.64/26')) for net in direct))

    def test_forced_prefix_wider_than_base_removes_it(self):
        direct, forced = build_route_sets(
            ['198.51.100.0/24'], [], ['198.51.100.0/23'])
        self.assertEqual(direct, [])
        self.assertEqual(forced, ['198.51.100.0/23'])

    def test_forced_prefix_narrower_than_base_leaves_complement(self):
        direct, forced = build_route_sets(
            ['198.51.100.0/24'], [], ['198.51.100.0/25'])
        self.assertEqual(direct, ['198.51.100.128/25'])
        self.assertEqual(forced, ['198.51.100.0/25'])


class AcctParsingTests(unittest.TestCase):
    def test_rows_mapped_by_iface_direction(self):
        text = ('Chain SMARTR_ACCT (1 references)\n'
                '    10     1000 RETURN  all -- * exit0 10.8.0.0/24  0.0.0.0/0\n'
                '     5      500 RETURN  all -- * eth0 10.8.0.0/24  0.0.0.0/0\n'
                'Chain SMARTR_ACCT_IN (1 references)\n'
                '     3      300 RETURN  all -- exit0 * 0.0.0.0/0  10.8.0.0/24\n'
                '     2      200 RETURN  all -- eth0 * 0.0.0.0/0  10.8.0.0/24\n')
        out = parse_acct_counters(text)
        # totals = egress + ingress per path
        self.assertEqual(out['via_exit'], {'pkts': 13, 'bytes': 1300})
        self.assertEqual(out['direct'], {'pkts': 7, 'bytes': 700})
        # direction split
        self.assertEqual(out['via_exit_out'], {'pkts': 10, 'bytes': 1000})
        self.assertEqual(out['via_exit_in'], {'pkts': 3, 'bytes': 300})
        self.assertEqual(out['direct_out'], {'pkts': 5, 'bytes': 500})
        self.assertEqual(out['direct_in'], {'pkts': 2, 'bytes': 200})

    def test_eth1_rows_mapped_to_direct(self):
        text = ('    5      500 RETURN  all -- * eth1 10.8.0.0/24  0.0.0.0/0\n'
                '    2      200 RETURN  all -- eth1 * 0.0.0.0/0  10.8.0.0/24\n')
        out = parse_acct_counters(text)
        self.assertEqual(out['direct_out'], {'pkts': 5, 'bytes': 500})
        self.assertEqual(out['direct_in'], {'pkts': 2, 'bytes': 200})
        self.assertEqual(out['direct'], {'pkts': 7, 'bytes': 700})

    def test_missing_chain_is_zero(self):
        out = parse_acct_counters('')
        for key in ('via_exit', 'direct', 'via_exit_out', 'direct_out',
                    'via_exit_in', 'direct_in'):
            self.assertEqual(out[key], {'pkts': 0, 'bytes': 0}, key)


class RipeHeredocRegressionTests(unittest.TestCase):
    """Bug 1 regression: the python parser embedded in the update script must
    join CIDRs with REAL newlines (escape fix) and read the delegated file
    from argv[2] - `python3 - <heredoc` would consume stdin as the program
    and parse nothing (live-found on host-b: output was a single empty line).
    The test mirrors the real ripe_parse invocation: program file + data path.
    """

    def _run_embedded_parser(self, family='ipv4'):
        import subprocess
        import sys
        import tempfile
        import os
        from managers.smartroute_manager import _RIPE_PARSE_PY
        with tempfile.TemporaryDirectory() as td:
            prog = os.path.join(td, 'ripe_parse.py')
            data = os.path.join(td, 'delegated')
            with open(prog, 'w', encoding='utf-8') as f:
                f.write(_RIPE_PARSE_PY)
            with open(data, 'w', encoding='utf-8') as f:
                f.write(RIPE_SAMPLE)
            return subprocess.run([sys.executable, prog, family, data],
                                  capture_output=True)

    def test_embedded_parser_outputs_one_cidr_per_line(self):
        proc = self._run_embedded_parser()
        self.assertEqual(proc.returncode, 0, proc.stderr.decode())
        lines = proc.stdout.decode().splitlines()
        self.assertGreater(len(lines), 1, 'RIPE output must be multi-line')
        self.assertIn('83.172.0.0/15', lines)
        self.assertIn('91.200.0.0/21', lines)

    def test_embedded_parser_ipv6(self):
        proc = self._run_embedded_parser('ipv6')
        self.assertEqual(proc.returncode, 0, proc.stderr.decode())
        self.assertIn('2001:1b00::/32', proc.stdout.decode().splitlines())

    def test_update_script_carries_working_newline_join(self):
        # the generated update script must contain print("\n".join(...))
        self.assertIn('print("\\n".join(sorted(out)))', build_update_script())

    def test_update_script_ripe_parse_uses_file_program_and_stdin_path(self):
        script = build_update_script()
        self.assertIn('python3 "$prog" "$1" /dev/stdin', script)
        self.assertNotIn('python3 - "$1" <<', script)


class EmbeddedHelperTests(unittest.TestCase):
    def test_coverage_rejects_shrink_below_threshold(self):
        with tempfile.TemporaryDirectory() as td:
            old = Path(td) / 'old.cidr'
            new = Path(td) / 'new.cidr'
            old.write_text('10.0.0.0/24\n', encoding='utf-8')
            new.write_text('10.0.0.0/25\n', encoding='utf-8')
            proc = run_embedded_python(_COVERAGE_PY, old, new, '0.95')
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertEqual(proc.stdout.strip(), '0.5000')

    def test_coverage_accepts_growth_and_empty_old_list(self):
        with tempfile.TemporaryDirectory() as td:
            old = Path(td) / 'old.cidr'
            new = Path(td) / 'new.cidr'
            old.write_text('10.0.0.0/25\n', encoding='utf-8')
            new.write_text('10.0.0.0/24\n', encoding='utf-8')
            grown = run_embedded_python(_COVERAGE_PY, old, new, '0.95')
            old.write_text('', encoding='utf-8')
            empty = run_embedded_python(_COVERAGE_PY, old, new, '0.95')
        self.assertEqual((grown.returncode, grown.stdout.strip()), (0, '1.0000'))
        self.assertEqual((empty.returncode, empty.stdout.strip()), (0, '1.0000'))

    def test_coverage_uses_old_intersection_not_larger_candidate_total(self):
        with tempfile.TemporaryDirectory() as td:
            old = Path(td) / 'old.cidr'
            new = Path(td) / 'new.cidr'
            old.write_text('10.0.0.0/24\n', encoding='utf-8')
            new.write_text('10.0.0.0/25\n192.0.2.0/24\n', encoding='utf-8')
            proc = run_embedded_python(_COVERAGE_PY, old, new, '0.95')
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertEqual(proc.stdout.strip(), '0.5000')

    def test_coverage_merges_overlapping_intervals_before_intersection(self):
        with tempfile.TemporaryDirectory() as td:
            old = Path(td) / 'old.cidr'
            new = Path(td) / 'new.cidr'
            old.write_text('10.0.0.0/25\n10.0.0.128/25\n', encoding='utf-8')
            new.write_text('10.0.0.0/26\n10.0.0.64/26\n10.0.0.128/26\n', encoding='utf-8')
            proc = run_embedded_python(_COVERAGE_PY, old, new, '0.75')
        self.assertEqual((proc.returncode, proc.stdout.strip()), (0, '0.7500'))

    def test_asn_parser_keeps_only_valid_ipv4_prefixes(self):
        payload = {'data': {'prefixes': [
            {'prefix': '203.0.113.0/24'},
            {'prefix': '2001:db8::/32'},
            {'prefix': '198.51.100.7/24'},
            {'prefix': 'garbage'},
            {'prefix': '192.0.2.0/33'},
            {'ipv4': '192.0.2.0/24'},
            'not-an-object',
            None,
        ]}}
        proc = run_embedded_python(_ASN_PARSE_PY, stdin=json.dumps(payload))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.splitlines(),
                         ['198.51.100.0/24', '203.0.113.0/24'])

    def test_asn_parser_rejects_broken_json(self):
        proc = run_embedded_python(_ASN_PARSE_PY, stdin='{"data":')
        self.assertNotEqual(proc.returncode, 0)


class RouteBuildScriptTests(unittest.TestCase):
    def _paths(self, td):
        names = ('base', 'asn', 'own', 'exit', 'merged', 'forced')
        return {name: Path(td) / f'{name}.cidr' for name in names}

    def _run(self, paths, min_prefixes=SMARTR_MIN_PREFIXES):
        return run_embedded_python(
            _ROUTE_BUILD_PY, paths['base'], paths['asn'], paths['own'],
            paths['exit'], paths['merged'], paths['forced'], min_prefixes)

    def test_builds_merged_and_forced_with_same_exclusion_rules(self):
        with tempfile.TemporaryDirectory() as td:
            paths = self._paths(td)
            base = [str(ipaddress.IPv4Network(
                (int(ipaddress.IPv4Address('10.0.0.0')) + i * 256, 32)))
                for i in range(2000)]
            asn = ['172.16.0.0/16']
            own = ['192.168.1.7/24']
            forced = ['10.0.0.0/24']
            paths['base'].write_text('\n'.join(base) + '\n', encoding='utf-8')
            paths['asn'].write_text('\n'.join(asn) + '\n', encoding='utf-8')
            paths['own'].write_text('\n'.join(own) + '\n', encoding='utf-8')
            paths['exit'].write_text('\n'.join(forced) + '\n', encoding='utf-8')
            proc = self._run(paths)
            merged = paths['merged'].read_text(encoding='utf-8').splitlines()
            got_forced = paths['forced'].read_text(encoding='utf-8').splitlines()
            leftovers = list(Path(td).glob('*.tmp'))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        expected_direct, expected_forced = build_route_sets(base, asn + own, forced)
        self.assertEqual(merged, expected_direct)
        self.assertEqual(got_forced, expected_forced)
        self.assertEqual(leftovers, [])
        self.assertIn('192.168.1.0/24', merged)
        self.assertIn('172.16.0.0/16', merged)
        self.assertFalse(any(ipaddress.ip_network(net).overlaps(
            ipaddress.ip_network('10.0.0.0/24')) for net in merged))

    def test_small_base_fails_without_replacing_outputs(self):
        with tempfile.TemporaryDirectory() as td:
            paths = self._paths(td)
            paths['base'].write_text('10.0.0.0/32\n', encoding='utf-8')
            paths['merged'].write_text('old-merged\n', encoding='utf-8')
            paths['forced'].write_text('old-forced\n', encoding='utf-8')
            proc = self._run(paths)
            merged = paths['merged'].read_text(encoding='utf-8')
            forced = paths['forced'].read_text(encoding='utf-8')
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn('base RU list is not ready', proc.stderr)
        self.assertEqual((merged, forced), ('old-merged\n', 'old-forced\n'))

    def test_forced_exit_covering_all_direct_prefixes_is_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            paths = self._paths(td)
            paths['base'].write_text('\n'.join(
                f'10.0.{i // 256}.{i % 256}/32' for i in range(1000)) + '\n',
                encoding='utf-8')
            paths['exit'].write_text('10.0.0.0/8\n', encoding='utf-8')
            paths['own'].write_text('', encoding='utf-8')
            paths['merged'].write_text('old-merged\n', encoding='utf-8')
            paths['forced'].write_text('old-forced\n', encoding='utf-8')
            proc = self._run(paths)
            merged = paths['merged'].read_text(encoding='utf-8')
            forced = paths['forced'].read_text(encoding='utf-8')
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn('merged direct list is empty', proc.stderr)
        self.assertEqual((merged, forced), ('old-merged\n', 'old-forced\n'))

    def test_missing_own_or_exit_file_fails_without_replacing_outputs(self):
        for missing in ('own', 'exit'):
            with self.subTest(missing=missing), tempfile.TemporaryDirectory() as td:
                paths = self._paths(td)
                paths['base'].write_text('\n'.join(
                    f'10.0.{i // 256}.{i % 256}/32' for i in range(1000)) + '\n',
                    encoding='utf-8')
                paths['own'].write_text('', encoding='utf-8')
                paths['exit'].write_text('', encoding='utf-8')
                paths[missing].unlink()
                paths['merged'].write_text('old-merged\n', encoding='utf-8')
                paths['forced'].write_text('old-forced\n', encoding='utf-8')
                proc = self._run(paths)
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn('required prefix list is missing', proc.stderr)
                self.assertEqual(paths['merged'].read_text(encoding='utf-8'), 'old-merged\n')
                self.assertEqual(paths['forced'].read_text(encoding='utf-8'), 'old-forced\n')

    def test_merged_direct_below_minimum_fails_without_replacing_outputs(self):
        with tempfile.TemporaryDirectory() as td:
            paths = self._paths(td)
            paths['base'].write_text('10.0.0.0/32\n10.0.0.1/32\n10.0.0.2/32\n10.0.0.3/32\n', encoding='utf-8')
            paths['own'].write_text('', encoding='utf-8')
            paths['exit'].write_text('10.0.0.0/31\n', encoding='utf-8')
            paths['merged'].write_text('old-merged\n', encoding='utf-8')
            paths['forced'].write_text('old-forced\n', encoding='utf-8')
            proc = self._run(paths, min_prefixes=3)
            merged = paths['merged'].read_text(encoding='utf-8')
            forced = paths['forced'].read_text(encoding='utf-8')
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn('merged direct list is too small', proc.stderr)
        self.assertEqual((merged, forced), ('old-merged\n', 'old-forced\n'))

    def test_manual_conflict_fails_without_partial_outputs(self):
        with tempfile.TemporaryDirectory() as td:
            paths = self._paths(td)
            paths['base'].write_text('\n'.join(
                f'10.0.{i // 256}.{i % 256}/32' for i in range(1000)) + '\n',
                encoding='utf-8')
            paths['own'].write_text('192.168.0.0/16\n', encoding='utf-8')
            paths['exit'].write_text('192.168.1.0/24\n', encoding='utf-8')
            paths['merged'].write_text('old-merged\n', encoding='utf-8')
            paths['forced'].write_text('old-forced\n', encoding='utf-8')
            proc = self._run(paths)
            merged = paths['merged'].read_text(encoding='utf-8')
            forced = paths['forced'].read_text(encoding='utf-8')
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn('manual conflict', proc.stderr)
        self.assertEqual((merged, forced), ('old-merged\n', 'old-forced\n'))


class UpdateScriptTests(unittest.TestCase):
    def setUp(self):
        self.script = build_update_script()

    def test_guard_and_sources(self):
        self.assertIn(f'MIN_PREFIXES={SMARTR_MIN_PREFIXES}', self.script)
        self.assertIn('ipdeny.com', self.script)
        self.assertIn('herrbischoff', self.script)
        self.assertIn('delegated-ripencc-latest', self.script)

    def test_updater_renders_every_curated_asn(self):
        names = {str(row['asn']) for row in load_asn_registry()}
        match = re.search(r'^ASNS="([^"]*)"$', self.script, re.M)
        self.assertIsNotNone(match)
        self.assertEqual(set(match.group(1).split()), names)
        self.assertIn(f'SMARTR_SCRIPT_VERSION={SMARTR_SCRIPT_VERSION}', self.script)

    def test_country_and_asn_sources_are_unioned_before_apply(self):
        fetch_base = self.script.split('fetch_base()', 1)[1].split('fetch_asns()', 1)[0]
        fetch_asns = self.script.split('fetch_asns()', 1)[1].split('fetch_v6()', 1)[0]
        self.assertIn('for url in $SOURCES_V4', fetch_base)
        self.assertIn('cat "$tmp" >> "$out"', fetch_base)
        self.assertIn('sort -u "$out" -o "$out"', fetch_base)
        self.assertIn('for asn in $ASNS', fetch_asns)
        self.assertIn('coverage_ok "$cache" "$tmp"', fetch_asns)
        self.assertIn('mv "$tmp" "$cache"', fetch_asns)
        self.assertIn('for cache in "$ASN_DIR"/AS*.cidr', fetch_asns)
        self.assertIn('cat "$cache" >> "$out"', fetch_asns)
        self.assertIn('sort -u "$out" -o "$out"', fetch_asns)
        self.assertLess(self.script.index('if ! fetch_base;'),
                        self.script.index('if ! apply_instances;'))
        self.assertLess(self.script.index('if ! fetch_asns;'),
                        self.script.index('if ! apply_instances;'))

    def test_source_candidates_are_created_on_destination_filesystem(self):
        self.assertIn('out=$(mktemp "$SMARTR_DIR/.ru_v4.XXXXXX")', self.script)
        self.assertIn('out=$(mktemp "$SMARTR_DIR/.asn_v4.XXXXXX")', self.script)
        self.assertIn('tmp=$(mktemp "$ASN_DIR/.AS$asn.XXXXXX")', self.script)
        self.assertIn('tmp=$(mktemp "$SMARTR_DIR/.ru_v6.XXXXXX")', self.script)
        self.assertIn('mv "$out" "$V4_FILE"', self.script)
        self.assertIn('mv "$out" "$ASN_FILE"', self.script)
        self.assertIn('mv "$tmp" "$V6_FILE"', self.script)

    def test_coverage_guard_precedes_source_replacement(self):
        base = self.script.split('fetch_base()', 1)[1].split('fetch_asns()', 1)[0]
        self.assertIn('if ! coverage_ok', base)
        self.assertLess(base.index('if ! coverage_ok'), base.index('mv "$out"'))
        asns = self.script.split('fetch_asns()', 1)[1].split('fetch_v6()', 1)[0]
        self.assertIn('coverage_ok "$cache" "$tmp"', asns)
        self.assertLess(asns.index('coverage_ok "$cache" "$tmp"'),
                        asns.index('mv "$tmp" "$cache"'))

    def test_forced_list_is_built_and_both_lists_are_pushed(self):
        self.assertIn('"$V4_FILE" "$ASN_FILE" "$OWN_FILE" "$EXIT_FILE" '
                      '"$MERGED_FILE" "$FORCED_FILE" "$MIN_PREFIXES"', self.script)
        apply_body = self.script.split('apply_lists()', 1)[1].split(
            'exec 9>"$LOCK_FILE"', 1)[0]
        self.assertIn('docker cp "$MERGED_FILE" "$c:/tmp/smartr_v4.cidr"',
                      apply_body)
        self.assertIn('docker cp "$FORCED_FILE" "$c:/tmp/smartr_exit_v4.cidr"',
                      apply_body)
        self.assertIn('if [ ! -s "$MERGED_FILE" ] || [ ! -f "$FORCED_FILE" ]',
                      apply_body)
        self.assertIn('grep -Fx "$c" >/dev/null', apply_body)
        self.assertIn('failed=1', apply_body)
        self.assertIn('return "$failed"', apply_body)

    def test_build_and_apply_only_modes_do_not_fetch(self):
        build_mode = self.script.split('--build-only)', 1)[1].split(';;', 1)[0]
        apply_mode = self.script.split('--apply-only)', 1)[1].split(';;', 1)[0]
        self.assertIn('build_merged', build_mode)
        self.assertIn('apply_lists', apply_mode)
        # Ночной/часовой apply обязан использовать уже собранную базу, а не
        # пересобирать merged и затирать результат агрегатора.
        self.assertNotIn('build_merged', apply_mode)
        self.assertNotIn('fetch_base', build_mode + apply_mode)
        apply_body = self.script.split('apply_lists()', 1)[1].split(
            'apply_instances()', 1)[0]
        self.assertIn('"$OWN_FILE" -nt "$MERGED_FILE"', apply_body)
        self.assertIn('run --build-only first', apply_body)
        self.assertIn('flock -n 9', self.script)
        self.assertNotIn('flock -w 120', self.script)
        self.assertIn('timeout 120s python3 "$prog"', self.script)
        apply_body = self.script.split('apply_lists()', 1)[1].split(
            'exec 9>"$LOCK_FILE"', 1)[0]
        self.assertIn('timeout 30s docker ps', apply_body)
        self.assertIn('timeout 60s docker cp', apply_body)
        self.assertIn('timeout 120s docker exec', apply_body)
        self.assertIn(f'SMARTR_SCRIPT_VERSION={SMARTR_SCRIPT_VERSION}', self.script)

    def test_v6_first_source_is_a_real_v6_zone(self):
        # bug 2 regression: the first v6 source must be an IPv6 list, not the
        # v4 zone (it would always yield 0 prefixes and waste a fetch)
        self.assertIn('/ipv6/', SOURCES_V6[0])
        self.assertNotEqual(SOURCES_V6[0], SOURCES_V4[0])
        self.assertTrue(all('/ipv6/' in u or 'delegated' in u for u in SOURCES_V6))

    def test_guard_applies_to_file_not_zeroing(self):
        # a failed fetch must keep the old file: no truncate/write on failure
        self.assertIn('old list kept', self.script)
        self.assertNotIn('> "$V4_FILE"', self.script)

    def test_own_subnets_merged(self):
        self.assertIn('OWN_FILE', self.script)
        self.assertIn('EXIT_FILE', self.script)
        self.assertIn('build_merged()', self.script)
        self.assertIn('MERGED_FILE', self.script)
        self.assertIn('FORCED_FILE', self.script)

    def test_asn_sources_are_unioned_with_country_lists(self):
        self.assertIn('fetch_asns()', self.script)
        match = re.search(r'^ASNS="([^"]*)"$', self.script, re.MULTILINE)
        self.assertIsNotNone(match)
        asns = match.group(1).split()
        # Курируемый список 150 хостеров (reports/ru-hosting-150/asns.json)
        # обязан включать все базовые RU_PROVIDER_ASNS и не терять ASN.
        self.assertGreaterEqual(len(asns), 150)
        self.assertEqual(len(asns), len(set(asns)))
        for asn in RU_PROVIDER_ASNS:
            self.assertIn(str(asn), asns)
        expected = {str(row['asn']) for row in load_asn_registry()}
        self.assertEqual(set(asns), expected)
        self.assertIn('announced-prefixes/data.json?resource=AS$asn', self.script)
        self.assertIn('cat "$cache" >> "$out"', self.script)
        self.assertIn(f'ASN_DIR="{SMARTR_ASN_DIR}"', self.script)

    def test_download_shrink_is_rejected(self):
        self.assertIn('coverage_ok()', self.script)
        self.assertIn('MIN_COVERAGE=0.95', self.script)
        self.assertIn('set -u -o pipefail', self.script)

    def test_lock_and_status(self):
        self.assertIn('_smartroute_flock_wait()', self.script)
        self.assertIn('flock -n 9', self.script)
        self.assertIn('while [ "$_tries" -lt 120 ]', self.script)
        self.assertIn('sleep 1', self.script)
        self.assertNotIn('flock -w 120', self.script)
        host_lock = self.script.split('exec 9>"$LOCK_FILE"', 1)[1].split(
            'mkdir -p', 1)[0]
        self.assertNotIn('flock -w', host_lock)
        self.assertIn('status.json', self.script)
        self.assertIn(f'SMARTR_SCRIPT_VERSION={SMARTR_SCRIPT_VERSION}', self.script)
        self.assertIn('--build-only', self.script)
        self.assertIn('--apply-only', self.script)
        self.assertIn('fh.write("\\n")', self.script)
        self.assertIn('write_status apply', self.script)
        proc = subprocess.run(['bash', '-n'], input=self.script, text=True,
                              capture_output=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def _run_busybox_lock(self, fail_first):
        function = self.script.split('_smartroute_flock_wait() {', 1)[1].split(
            '\n}', 1)[0]
        script = ('_smartroute_flock_wait() {' + function + '\n}\n'
                  'exec 9>"$LOCK_FILE"\n'
                  '_smartroute_flock_wait || { echo LOCK_TIMEOUT; exit 1; }\n'
                  'echo ACQUIRED\n')
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bin_dir = root / 'bin'
            bin_dir.mkdir()
            flock = bin_dir / 'flock'
            flock.write_text(
                '#!/bin/bash\n'
                'case "${1:-}" in\n'
                '  -n|-x|-u|-s) ;;\n'
                '  *) echo "flock: unrecognized option: ${1:-}" >&2; exit 2 ;;\n'
                'esac\n'
                'n=0\n'
                '[ ! -f "$FLOCK_COUNT" ] || n=$(cat "$FLOCK_COUNT")\n'
                'n=$((n + 1))\n'
                'printf \'%s\\n\' "$n" > "$FLOCK_COUNT"\n'
                '[ "$n" -gt "${FLOCK_FAIL_FIRST:-0}" ]\n',
                encoding='utf-8', newline='\n')
            flock.chmod(0o755)
            sleep = bin_dir / 'sleep'
            sleep.write_text('#!/bin/bash\nprintf \'x\\n\' >> "$SLEEP_COUNT"\n',
                             encoding='utf-8', newline='\n')
            sleep.chmod(0o755)
            count_path = root / 'flock.count'
            sleep_path = root / 'sleep.count'
            env = {
                **os.environ,
                'PATH': bin_dir.as_posix() + os.pathsep + os.environ.get('PATH', ''),
                'FLOCK_COUNT': str(count_path),
                'FLOCK_FAIL_FIRST': str(fail_first),
                'SLEEP_COUNT': str(sleep_path),
                'LOCK_FILE': str(root / 'smartroute.lock'),
            }
            proc = subprocess.run(['bash', '-s'], input=script, text=True,
                                  capture_output=True, cwd=root, env=env, check=False)
            attempts = int(count_path.read_text(encoding='utf-8').strip())
            sleeps = len(sleep_path.read_text(encoding='utf-8').splitlines()) \
                if sleep_path.exists() else 0
        return proc, attempts, sleeps

    def test_busybox_flock_acquires_after_retries(self):
        proc, attempts, sleeps = self._run_busybox_lock(fail_first=2)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(attempts, 3)
        self.assertEqual(sleeps, 2)
        self.assertIn('ACQUIRED', proc.stdout)

    def test_busybox_flock_wait_is_bounded(self):
        proc, attempts, sleeps = self._run_busybox_lock(fail_first=999)
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(attempts, 120)
        self.assertEqual(sleeps, 119)
        self.assertIn('LOCK_TIMEOUT', proc.stdout)
        self.assertNotIn('ACQUIRED', proc.stdout)

    def test_container_apply_only_touches_throws(self):
        # never a blanket table flush: default/blackhole must survive
        self.assertIn('route del throw', self.script)
        self.assertNotIn('route flush table', self.script)
        self.assertIn('docker cp', self.script)
        self.assertIn('smartr_v4.cidr', self.script)


class InstallRemoveScriptTests(unittest.TestCase):
    def test_install_writes_everything_and_enables_timer(self):
        scripts = {phase: build_install_script(phase) for phase in SMARTR_INSTALL_PHASES}
        for phase, script in scripts.items():
            self.assertIn('#!/bin/bash', script, phase)
        script = '\n'.join(scripts.values())
        for needle in ('/usr/local/sbin/smartroute-update.sh',
                       'smartroute.service', 'smartroute.timer',
                       'systemctl enable --now smartroute.timer',
                       'RandomizedDelaySec=300', 'Persistent=true'):
            self.assertIn(needle, script)
        # Regression: OnUnitActiveSec is derived from the service's last
        # activation and silently stops arming when that stamp goes stale
        # (host-a 2026-11-19: timer "active", no next run, no hourly re-apply).
        self.assertIn('OnCalendar=*-*-* ', script)
        self.assertNotIn('OnUnitActiveSec', script)
        # The install must prove the timer is armed instead of reporting success
        self.assertIn('timer is armed', script)
        self.assertIn('smartroute-update.sh', scripts['script'])  # updater payload
        # Re-installing must not make manual lists newer than the built base:
        # a bare `touch` here broke the next hourly --apply-only (freshness
        # guard), so existing files are only created when missing.
        self.assertIn(f'[ -e {SMARTR_OWN} ] || : > {SMARTR_OWN}', scripts['prepare'])
        self.assertIn(f'[ -e {SMARTR_EXIT} ] || : > {SMARTR_EXIT}', scripts['prepare'])
        self.assertNotIn(f'touch {SMARTR_OWN}', scripts['prepare'])
        # first run is background: worst-case fallback walk exceeds any SSH timeout
        self.assertIn('nohup', scripts['download'])
        self.assertIn('running in background', scripts['verify'])

    def test_every_phase_echoes_its_actions(self):
        # Each phase must emit at least one output line: the panel only moves
        # the progress bar when a phase reports something.
        for phase in SMARTR_INSTALL_PHASES:
            script = build_install_script(phase)
            self.assertGreaterEqual(script.count('echo "smartroute:'), 1, phase)
        self.assertIn('echo "smartroute: activate: timer enabled and started"',
                      build_install_script('activate'))
        self.assertIn('systemctl is-enabled --quiet smartroute.timer',
                      build_install_script('verify'))

    def test_unknown_phase_is_rejected(self):
        with self.assertRaises(SmartRouteError):
            build_install_script('nope')

    def test_remove_cleans_all(self):
        script = build_remove_script()
        for needle in ('disable --now smartroute.timer smartroute.service',
                       'rm -rf /etc/smartroute',
                       'route del throw',
                       'iptables -t mangle -D POSTROUTING',
                       'iptables -t mangle -D PREROUTING',
                       'systemctl daemon-reload'):
            self.assertIn(needle, script)
        # no blanket table flush anywhere
        self.assertNotIn('route flush table', script)
        # never touches blocker chains/ipset
        self.assertNotIn('AMNEZIA_BLOCK', script)
        self.assertNotIn('ipset', script)

    def test_remove_reports_real_container_exit_code(self):
        script = build_remove_script()
        self.assertIn('if docker exec -i "$c" bash -s', script)
        self.assertIn('rc=$?', script)
        self.assertIn('cleanup of $c failed (exit $rc)', script)
        self.assertNotIn('cleanup of $c failed (exit $?)', script)

    def test_container_scripts_never_touch_forward_output(self):
        for tpl in (CONTAINER_APPLY_SCRIPT, CONTAINER_ENABLE_SCRIPT,
                    CONTAINER_DISABLE_SCRIPT):
            for bad in ('FORWARD', 'OUTPUT', 'ipset'):
                self.assertNotIn(bad, tpl)
        self.assertIn(f'table $TABLE', CONTAINER_APPLY_SCRIPT)

    def test_enable_accounts_for_eth1_and_masqueraded_ingress(self):
        script = render_container_script(
            CONTAINER_ENABLE_SCRIPT, config_path='/opt/amnezia/awg/awg0.conf',
            subnet_default='10.8.0.0/24')
        for interface in ('exit0', 'eth0', 'eth1'):
            self.assertIn(
                f'iptables -t mangle -A $CHI -i {interface} '
                '-m conntrack --ctorigsrc "$X_SUBNET" -j RETURN',
                script)
        self.assertIn('iptables -t mangle -A $CH -s "$X_SUBNET" -o eth1 -j RETURN',
                      script)
        # Keep destination matching for non-NAT layouts as a fallback.
        self.assertIn('iptables -t mangle -A $CHI -i eth1 -d "$X_SUBNET" -j RETURN',
                      script)

    def test_conntrack_ingress_failure_aborts_enable(self):
        rules = [line for line in CONTAINER_ENABLE_SCRIPT.splitlines()
                 if '--ctorigsrc' in line]
        self.assertEqual(len(rules), 3)
        for rule in rules:
            self.assertNotIn('|| true', rule)
            self.assertIn('exit 1', rule)

    def test_render_substitutes_constants(self):
        rendered = render_container_script(
            CONTAINER_ENABLE_SCRIPT, config_path='/opt/amnezia/awg/awg0.conf',
            subnet_default='10.8.0.0/24')
        self.assertNotIn('__TABLE__', rendered)
        self.assertNotIn('__CHAIN_IN__', rendered)
        self.assertIn(str(SMARTR_TABLE), rendered)
        self.assertIn(SMARTR_ACCT_CHAIN, rendered)
        self.assertIn(SMARTR_ACCT_CHAIN_IN, rendered)
        self.assertIn('/opt/amnezia/awg/awg0.conf', rendered)

    def test_every_generated_script_resolves_placeholders_and_parses(self):
        scripts = {
            'install-all': build_install_script('all'),
            'remove-all': build_remove_script(),
            'update': build_update_script(),
            'timer-migration': build_timer_migration_script(),
        }
        scripts.update({f'install-{phase}': build_install_script(phase)
                        for phase in SMARTR_INSTALL_PHASES})
        for name, template in (
                ('apply', CONTAINER_APPLY_SCRIPT),
                ('apply-final', CONTAINER_APPLY_FINAL),
                ('enable', CONTAINER_ENABLE_SCRIPT),
                ('disable', CONTAINER_DISABLE_SCRIPT)):
            scripts[name] = render_container_script(
                template, config_path='/opt/amnezia/awg/awg0.conf',
                subnet_default='10.8.0.0/24')
        for name, script in scripts.items():
            with self.subTest(script=name):
                self.assertIsNone(re.search(r'__[A-Z_]+__', script))
                proc = subprocess.run(['bash', '-n'], input=script, text=True,
                                      capture_output=True, check=False)
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn(SMARTR_ACCT_CHAIN_IN, scripts['remove-all'])


class AggregatorStatusTests(unittest.TestCase):
    def test_host_status_exposes_source_provenance_and_lkg(self):
        ssh = FakeSSH()
        ssh.hs_source_text = json.dumps({
            'version': 1, 'fetched_at': '2026-11-29T23:00:00Z',
            'sources': {'a': {'status': 'ok'},
                        'b': {'status': 'lkg'},
                        'c': {'status': 'error'}}})
        ssh.hs_source_rc = 0

        status = SmartRouteManager(ssh).host_status()
        aggregator = status['aggregator']
        self.assertTrue(aggregator['available'])
        self.assertEqual(aggregator['sources'], 3)
        self.assertEqual((aggregator['ok'], aggregator['lkg'],
                          aggregator['failed']), (1, 1, 1))
        self.assertEqual(aggregator['fetched_at'], '2026-11-29T23:00:00Z')
        self.assertTrue(any('LKG' in reason for reason in status['degraded_reasons']))
        self.assertTrue(any('no data' in reason for reason in status['degraded_reasons']))

    def test_aggregate_error_and_source_warnings_are_degraded(self):
        ssh = FakeSSH()
        ssh.hs_status_text = json.dumps({
            'prefixes_v4': 8000, 'merged_v4': 7000,
            'base_prefixes_v4': 8000,
            'aggregate_error': 'coverage guard: new base keeps only 0.40',
            'source_warnings': ['source bgp-tools has no LKG snapshot'],
        })

        status = SmartRouteManager(ssh).host_status()
        reasons = status['degraded_reasons']
        self.assertTrue(any('coverage guard' in reason for reason in reasons))
        self.assertTrue(any('bgp-tools' in reason for reason in reasons))

    def test_host_status_survives_broken_source_status(self):
        ssh = FakeSSH()
        ssh.hs_source_text = 'not-json'
        ssh.hs_source_rc = 0

        status = SmartRouteManager(ssh).host_status()
        self.assertFalse(status['aggregator']['available'])
        self.assertIn('not valid JSON', status['aggregator']['error'])


class AggregatorRunAliasTests(unittest.TestCase):
    """The nightly unit runs the wrapper, which passes ``--run``.

    Regression: the wrapper always did `python3 aggregate.py --"$MODE"`, but
    the generated CLI only knew --fetch/--build, so every nightly run died on
    "unrecognized arguments: --run" (host-a, host-b, host-c 2026-11-29).
    """

    def test_generated_cli_accepts_run_alias(self):
        with tempfile.TemporaryDirectory() as td:
            prog = Path(td) / 'aggregate.py'
            prog.write_text(build_aggregate_py(), encoding='utf-8')
            sample = Path(td) / 'sample.cidr'
            sample.write_text('192.0.2.0/24\n', encoding='utf-8')
            proc = subprocess.run(
                [sys.executable, prog.as_posix(), '--run', '--root', td,
                 '--parse', 'cidr-lines', sample.as_posix()],
                capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertNotIn('unrecognized', proc.stderr)
        self.assertIn('192.0.2.0/24', proc.stdout)

    def test_wrapper_still_passes_the_run_mode_flag(self):
        wrapper = build_aggregate_script()
        self.assertIn('python3 "$PY" --"$MODE" --root "$DIR"', wrapper)


class ManagerFlowTests(unittest.TestCase):
    def setUp(self):
        self.ssh = FakeSSH()
        self.mgr = SmartRouteManager(self.ssh)

    def test_install_uploads_and_runs(self):
        self.mgr.install()
        paths = [p for p, _ in self.ssh.uploads]
        self.assertIn('/tmp/_smartr.sh', paths)
        self.assertIn('bash /tmp/_smartr.sh', self.ssh.commands)
        self.assertIn('rm -f /tmp/_smartr.sh', self.ssh.commands)

    def test_each_phase_is_its_own_ssh_call(self):
        self.mgr.install('prepare')
        self.mgr.install('script')
        self.assertEqual(len(self.ssh.uploads), 2)
        self.assertEqual([p for p, _ in self.ssh.uploads],
                         ['/tmp/_smartr.sh', '/tmp/_smartr.sh'])
        self.assertIn('mkdir -p', self.ssh.uploads[0][1])
        self.assertIn('SMARPBIN', self.ssh.uploads[1][1])

    def test_phase_output_reaches_the_line_callback(self):
        class EchoSSH(FakeSSH):
            def run_sudo_command(self, cmd, timeout=60):
                super().run_sudo_command(cmd, timeout)
                return 'smartroute: activate: timer enabled and started\n', '', 0

        seen = []
        SmartRouteManager(EchoSSH()).install('activate', on_line=seen.append)
        self.assertEqual(seen, ['smartroute: activate: timer enabled and started'])

    def test_install_failure_raises(self):
        class FailSSH(FakeSSH):
            def run_sudo_command(self, cmd, timeout=60):
                super().run_sudo_command(cmd, timeout)
                return 'boom', '', 1
        with self.assertRaises(SmartRouteError):
            SmartRouteManager(FailSSH()).install()

    def test_enable_marks_and_configures_container(self):
        self.mgr.enable_instance('amnezia-awg2', '/opt/amnezia/awg/awg0.conf', '10.8.0.0/24')
        # run_sudo_command prefixes sudo to the command. Both mkdir and the
        # marker redirection must be arguments to the privileged shell.
        self.assertEqual(shlex.split(self.ssh.commands[0]), [
            'bash', '-c',
            f'mkdir -p {SMARTR_INSTANCES} && echo {SMARTR_TABLE} > {SMARTR_INSTANCES}/amnezia-awg2',
        ])
        cp = next(cmd for cmd in self.ssh.sudo_commands if cmd.startswith('docker cp '))
        cp_parts = shlex.split(cp)
        self.assertEqual(cp_parts[:2], ['docker', 'cp'])
        self.assertTrue(cp_parts[2].startswith('/tmp/smartroute-private.'))
        self.assertTrue(cp_parts[2].endswith('/container.sh'))
        self.assertTrue(cp_parts[3].startswith('amnezia-awg2:/tmp/smartr-'))
        container_script = cp_parts[3].split(':', 1)[1]
        self.assertIn(f'docker exec amnezia-awg2 bash {container_script}',
                      self.ssh.sudo_commands)
        self.assertIn(f'docker exec amnezia-awg2 rm -f -- {container_script}',
                      self.ssh.sudo_commands)
        # accounting chain setup inside the container script (egress + ingress)
        uploaded = '\n'.join(c for _, c in self.ssh.uploads)
        self.assertIn(f'iptables -t mangle -A $CH -s "$X_SUBNET" -o exit0', uploaded)
        self.assertIn('iptables -t mangle -A $CHI -i exit0 -d "$X_SUBNET"', uploaded)
        self.assertIn('iptables -t mangle -A PREROUTING -j $CHI', uploaded)
        enable_tail = uploaded.split('[ "$APPLY_RC" = 0 ] || exit $APPLY_RC', 1)[1]
        self.assertNotIn('conntrack -D -s "$X_SUBNET"', enable_tail)
        self.assertIn('flush_conntrack apply', uploaded)

    def test_disable_removes_marker_and_tears_down(self):
        self.mgr.disable_instance('amnezia-awg2', '/opt/amnezia/awg/awg0.conf', '10.8.0.0/24')
        cmds = ' '.join(self.ssh.commands)
        self.assertIn(f'rm -f {SMARTR_INSTANCES}/amnezia-awg2', cmds)
        uploaded = '\n'.join(c for _, c in self.ssh.uploads)
        self.assertIn('iptables -t mangle -D POSTROUTING -j $CH', uploaded)
        self.assertIn('route del throw', uploaded)
        self.assertNotIn('route flush table', uploaded)

    def test_disable_reports_marker_removal_failure(self):
        class FailMarkerSSH(FakeSSH):
            def run_sudo_command(self, cmd, timeout=60):
                super().run_sudo_command(cmd, timeout)
                if cmd.startswith(f'rm -f {SMARTR_INSTANCES}/'):
                    return '', 'marker removal failed', 1
                return '', '', 0
        with self.assertRaisesRegex(SmartRouteError, 'marker removal failed'):
            SmartRouteManager(FailMarkerSSH()).disable_instance(
                'amnezia-awg2', '/opt/amnezia/awg/awg0.conf', '10.8.0.0/24')

    def test_own_subnets_uploaded_to_host_file(self):
        self.mgr.set_own_subnets(['192.168.0.0/16'])
        _, content = self.ssh.uploads[-1]
        self.assertIn('192.168.0.0/16', content)

    def test_own_subnets_write_is_locked_atomic_and_uses_privileged_shell(self):
        self.mgr.set_own_subnets(['192.168.0.0/16'])
        parts = shlex.split(self.ssh.sudo_commands[-1])
        self.assertEqual(parts[:2], ['bash', '-c'])
        self.assertIn('exec 9>/run/smartroute.lock', parts[2])
        self.assertIn(f'mktemp "{SMARTR_DIR}/.own.XXXXXX"', parts[2])
        self.assertIn(f'mv -f "$TMP" {SMARTR_OWN}', parts[2])

    def test_host_status(self):
        status = self.mgr.host_status()
        self.assertTrue(status['installed'])
        self.assertEqual(status['status']['prefixes_v4'], 8000)
        self.assertEqual(status['prefixes_v4'], 8000)
        self.assertEqual(status['prefixes_v6'], 300)
        self.assertEqual(status['base_prefixes_v4'], 8000)
        self.assertEqual(status['merged_v4'], 7000)
        self.assertEqual(status['forced_exit_v4'], 12)
        self.assertFalse(status['counts_error'])
        self.assertTrue(status['base_ready'])
        self.assertEqual(status['updated_at'], '2026-10-14T10:00:00')
        self.assertEqual(status['next_update'], status['next_run'])
        self.assertTrue(status['timer_armed'])
        self.assertIn('last_trigger', status)
        self.assertEqual(status['instances'], ['amnezia-awg2', 'amnezia-awg3'])

    def test_host_status_prefers_aggregate_timestamp_over_legacy_updated_at(self):
        ssh = FakeSSH()
        ssh.hs_status_text = (
            '{"prefixes_v4": 8000, "prefixes_v6": 300, '
            '"updated_at": "2026-11-29T17:19:05", '
            '"last_aggregate_at": "2026-12-19T11:24:56Z", "error": null}')
        status = SmartRouteManager(ssh).host_status()
        self.assertEqual(status['updated_at'], '2026-12-19T11:24:56Z')
        self.assertEqual(status['status']['updated_at'], '2026-12-19T11:24:56Z')

    def test_host_status_falls_back_when_aggregate_timestamp_is_empty(self):
        ssh = FakeSSH()
        ssh.hs_status_text = (
            '{"prefixes_v4": 8000, "prefixes_v6": 300, '
            '"updated_at": "2026-11-29T17:19:05", '
            '"last_aggregate_at": "  ", "error": null}')
        status = SmartRouteManager(ssh).host_status()
        self.assertEqual(status['updated_at'], '2026-11-29T17:19:05')

    def test_host_status_reports_unarmed_timer(self):
        # An "active" timer with no next elapse (host-a 2026-11-19) must not look
        # healthy: the panel shows green otherwise while nothing re-applies.
        ssh = FakeSSH()
        ssh.hs_next_text = ''

        status = SmartRouteManager(ssh).host_status()
        self.assertFalse(status['timer_armed'])
        self.assertEqual(status['next_run'], '')

    def test_host_status_uses_active_merged_readiness_when_present(self):
        ssh = FakeSSH()
        ssh.counts_text = '999\n5000\n0\n100\n'
        status = SmartRouteManager(ssh).host_status()
        self.assertTrue(status['base_ready'])
        self.assertNotIn('base RU list is not ready', status['degraded_reasons'])

        ssh = FakeSSH()
        ssh.counts_text = '8000\n999\n0\n100\n'
        status = SmartRouteManager(ssh).host_status()
        self.assertFalse(status['base_ready'])
        self.assertIn('base RU list is not ready', status['degraded_reasons'])

    def test_host_status_falls_back_to_base_when_merged_absent(self):
        ssh = FakeSSH()
        ssh.counts_text = '8000\nERROR\n0\nERROR\n'
        status = SmartRouteManager(ssh).host_status()
        self.assertEqual(status['base_prefixes_v4'], 8000)
        self.assertIsNone(status['merged_v4'])
        self.assertFalse(status['counts_error'])
        self.assertTrue(status['base_ready'])
        self.assertNotIn('prefix list counts are unavailable',
                         status['degraded_reasons'])
        self.assertNotIn('base RU list is not ready', status['degraded_reasons'])

    def test_host_status_unarmed_timer_is_stale(self):
        # "Active" but no next elapse: exactly the host-a case, the card must warn.
        ssh = FakeSSH()
        ssh.counts_text = '1000\n1000\n0\n100\n'
        status = SmartRouteManager(ssh).host_status()
        self.assertTrue(status['base_ready'])
        self.assertNotIn('base RU list is not ready', status['degraded_reasons'])

    def test_list_ready_accepts_merged_list_without_legacy_base(self):
        ssh = FakeSSH()
        ssh.list_ready_text = '12084\n'
        mgr = SmartRouteManager(ssh)
        self.assertTrue(mgr.list_ready())
        command = ssh.sudo_commands[-1]
        self.assertIn(SMARTR_V4, command)
        self.assertIn(SMARTR_MERGED, command)

    def test_list_ready_rejects_small_list(self):
        ssh = FakeSSH()
        ssh.list_ready_text = '999\n'
        self.assertFalse(SmartRouteManager(ssh).list_ready())

    def test_host_status_count_read_error_is_unknown_not_zero(self):
        ssh = FakeSSH()
        ssh.hs_counts_rc = 1

        status = SmartRouteManager(ssh).host_status()
        self.assertTrue(status['counts_error'])
        self.assertIsNone(status['base_prefixes_v4'])
        self.assertIsNone(status['merged_v4'])
        self.assertIsNone(status['forced_exit_v4'])
        self.assertFalse(status['base_ready'])
        self.assertIn('prefix list counts are unavailable', status['degraded_reasons'])

    def test_root_only_reads_use_privileged_commands(self):
        root_paths = (SMARTR_STATUS, SMARTR_V4, SMARTR_MERGED,
                      SMARTR_FORCED, SMARTR_ASN, SMARTR_EXIT)

        class RootOnlySSH(FakeSSH):
            def run_command(self, cmd, timeout=60):
                if (any(path in cmd for path in root_paths)
                        and any(op in cmd for op in ('cat ', 'wc ', 'grep '))):
                    raise AssertionError(f'unprivileged root-only read: {cmd}')
                return super().run_command(cmd, timeout)

        ssh = RootOnlySSH(updater_state='outdated', updater_owner='panel')
        mgr = SmartRouteManager(ssh)
        before = len(ssh.commands)
        mgr.host_status()
        # T009: host_status — ровно один вызов, и он привилегированный:
        # root-only чтения (cat/wc) не должны уходить непривилегированно.
        host_calls = ssh.commands[before:]
        self.assertEqual(len(host_calls), 1, host_calls)
        self.assertIn(host_calls[0], ssh.sudo_commands)
        self.assertIn('systemctl list-timers', host_calls[0])
        self.assertTrue(mgr.list_ready())
        mgr.instance_route_check('amnezia-awg2', '/opt/amnezia/awg/awg0.conf',
                                 '10.8.0.0/24')
        mgr.route_path_for_ip(ROUTE_CANARIES[0])
        mgr.ensure_updater()
        for path in root_paths:
            self.assertTrue(any(path in cmd for cmd in ssh.sudo_commands), path)
        self.assertTrue(any('echo panel || echo foreign' in cmd
                            for cmd in ssh.sudo_commands))
        timer_reads = [cmd for cmd in ssh.commands if 'systemctl list-timers' in cmd]
        self.assertTrue(timer_reads)
        # list-timers теперь внутри того же sudo-compound, что и root-чтения.
        self.assertTrue(all(cmd in ssh.sudo_commands for cmd in timer_reads))

    def test_counters_report_zero_throws_without_failing(self):
        # `grep -c` exits 1 on zero matches; a container recreated under a live
        # split has zero throw routes. The probe must read 0 and stay exit-0,
        # otherwise the self-heal never sees the state it has to repair.
        class ZeroSSH(FakeSSH):
            def run_sudo_command(self, cmd, timeout=60):
                self.commands.append(cmd)
                if 'grep -c' in cmd:
                    return '---\n0\n', '', 0
                return '---\n0\n', '', 0

        mgr = SmartRouteManager(ZeroSSH())
        out = mgr.instance_counters('amnezia-awg3-9',
                                    '/opt/amnezia/awg/awg0.conf', '10.8.0.0/24')
        self.assertEqual(out['throw_routes'], 0)
        self.assertIn('grep -c "^throw" || true', ' '.join(mgr.ssh.commands))

    def test_counters_read(self):
        out = self.mgr.instance_counters('amnezia-awg2', '/opt/amnezia/awg/awg0.conf', '10.8.0.0/24')
        # totals (egress 10/1000 + ingress 3/300) and direction split
        self.assertEqual(out['via_exit'], {'pkts': 13, 'bytes': 1300})
        self.assertEqual(out['direct'], {'pkts': 7, 'bytes': 700})
        self.assertEqual(out['via_exit_in'], {'pkts': 3, 'bytes': 300})
        self.assertEqual(out['direct_out'], {'pkts': 5, 'bytes': 500})
        self.assertEqual(out['throw_routes'], 37)

    def test_disable_keeps_marker_when_container_cleanup_fails(self):
        # Retryable state (review hardening): the marker must survive a
        # failed container cleanup — while it exists the hourly update keeps
        # refreshing the still-applied routes and a retry stays possible.
        class FailSSH(FakeSSH):
            def run_sudo_command(self, cmd, timeout=60):
                super().run_sudo_command(cmd, timeout)
                if 'docker exec' in cmd:
                    return 'boom', '', 1
                return '', '', 0

        ssh = FailSSH()
        with self.assertRaises(SmartRouteError):
            SmartRouteManager(ssh).disable_instance(
                'amnezia-awg2', '/opt/amnezia/awg/awg0.conf', '10.8.0.0/24')
        cmds = ' '.join(ssh.commands)
        self.assertNotIn(f'rm -f {SMARTR_INSTANCES}/amnezia-awg2', cmds)


class PrivateStagingTests(unittest.TestCase):
    def test_container_runs_use_unique_private_host_and_container_paths(self):
        ssh = FakeSSH()
        mgr = SmartRouteManager(ssh)
        mgr._container_run('amnezia-awg2', 'echo first\n')
        mgr._container_run('amnezia-awg2', 'echo second\n')

        uploads = [path for path, _ in ssh.uploads]
        copies = [shlex.split(cmd) for cmd in ssh.sudo_commands
                  if cmd.startswith('docker cp ')]
        executions = [cmd for cmd in ssh.sudo_commands
                      if cmd.startswith('docker exec amnezia-awg2 bash /tmp/smartr-')]
        container_cleanups = [cmd for cmd in ssh.sudo_commands
                              if cmd.startswith('docker exec amnezia-awg2 rm -f -- ')]
        host_cleanups = [cmd for cmd in ssh.commands
                         if cmd.startswith('rm -rf -- /tmp/smartroute-private.')]
        self.assertEqual(len(set(uploads)), 2)
        self.assertEqual(len(copies), 2)
        self.assertEqual(len(set(executions)), 2)
        self.assertEqual(len(set(container_cleanups)), 2)
        self.assertEqual(len(set(host_cleanups)), 2)
        for index, (host_path, parts) in enumerate(zip(uploads, copies)):
            self.assertTrue(host_path.startswith('/tmp/smartroute-private.'))
            self.assertTrue(host_path.endswith('/container.sh'))
            self.assertEqual(parts[2], host_path)
            container_path = parts[3].split(':', 1)[1]
            self.assertTrue(container_path.startswith('/tmp/smartr-'))
            self.assertEqual(executions[index],
                             f'docker exec amnezia-awg2 bash {container_path}')
            self.assertEqual(container_cleanups[index],
                             f'docker exec amnezia-awg2 rm -f -- {container_path}')
            self.assertEqual(host_cleanups[index],
                             f'rm -rf -- {host_path.rsplit("/", 1)[0]}')
        self.assertNotIn('/tmp/_smartr_c.sh', ' '.join(ssh.commands))

    def test_container_exec_failure_cleans_only_its_own_paths(self):
        class FailExecSSH(FakeSSH):
            def run_sudo_command(self, cmd, timeout=60):
                super().run_sudo_command(cmd, timeout)
                if cmd.startswith('docker exec amnezia-awg2 bash /tmp/smartr-'):
                    return '', 'container exec failed', 1
                return '', '', 0

        ssh = FailExecSSH()
        with self.assertRaisesRegex(SmartRouteError, 'container exec failed'):
            SmartRouteManager(ssh)._container_run('amnezia-awg2', 'echo fail\n')
        host_path = ssh.uploads[0][0]
        host_dir = host_path.rsplit('/', 1)[0]
        copy = shlex.split(next(cmd for cmd in ssh.sudo_commands
                                if cmd.startswith('docker cp ')))
        container_path = copy[3].split(':', 1)[1]
        self.assertIn(f'rm -rf -- {host_dir}', ssh.commands)
        self.assertIn(f'docker exec amnezia-awg2 rm -f -- {container_path}',
                      ssh.sudo_commands)
        foreign = '/tmp/smartroute-private.concurrent/container.sh'
        self.assertFalse(any(foreign in cmd for cmd in ssh.commands))
        self.assertFalse(any('/tmp/_smartr_c.sh' in cmd for cmd in ssh.commands))

    def test_private_tempdir_response_is_validated_before_upload(self):
        class BadTempSSH(FakeSSH):
            def run_command(self, cmd, timeout=60):
                if cmd.startswith('mktemp -d /tmp/smartroute-private.'):
                    self.commands.append(cmd)
                    return '/tmp/not-private\n', '', 0
                return super().run_command(cmd, timeout)

        ssh = BadTempSSH()
        with self.assertRaisesRegex(SmartRouteError, 'private remote staging'):
            SmartRouteManager(ssh)._container_run('amnezia-awg2', 'echo nope\n')
        self.assertEqual(ssh.uploads, [])

    def test_custom_routes_use_unique_staging_for_each_call(self):
        ssh = FakeSSH()
        mgr = SmartRouteManager(ssh)
        mgr.set_custom_routes(['192.0.2.0/24'], ['198.51.100.0/24'])
        mgr.set_custom_routes(['203.0.113.0/24'], ['198.51.100.0/25'])

        paths = [path for path, _ in ssh.uploads]
        self.assertEqual(len(paths), 4)
        self.assertEqual(len(set(paths)), 4)
        self.assertEqual([Path(path).name for path in paths],
                         ['own.cidr', 'exit.cidr', 'own.cidr', 'exit.cidr'])
        directories = [path.rsplit('/', 1)[0] for path in paths]
        self.assertEqual(len(set(directories)), 2)
        for directory in set(directories):
            self.assertTrue(directory.startswith('/tmp/smartroute-private.'))
            self.assertIn(f'rm -rf -- {directory}', ssh.commands)
        self.assertNotIn('/tmp/_smartr_own.cidr', ' '.join(ssh.commands))
        self.assertNotIn('/tmp/_smartr_exit.cidr', ' '.join(ssh.commands))


class UpdaterEnsureTests(unittest.TestCase):
    def test_current_updater_is_not_rewritten_but_timer_is_migrated(self):
        ssh = FakeSSH(updater_state='current')
        result = SmartRouteManager(ssh).ensure_updater()
        self.assertEqual(result['state'], 'unchanged')
        self.assertEqual(result['timer']['state'], 'unknown')
        self.assertEqual(result['aggregator']['state'], 'unknown')
        self.assertEqual([path for path, _ in ssh.uploads],
                         ['/tmp/_smartr.sh', '/tmp/_smartr.sh'])
        self.assertFalse(any('bash -n' in cmd for cmd in ssh.commands))

    def test_outdated_panel_updater_is_atomic_locked_checked_and_fully_run(self):
        ssh = FakeSSH(updater_state='outdated', updater_owner='panel')
        result = SmartRouteManager(ssh).ensure_updater()
        self.assertEqual(result['state'], 'migrated')
        self.assertEqual(result['timer']['state'], 'unknown')
        self.assertEqual(result['aggregator']['state'], 'unknown')
        self.assertEqual([path for path, _ in ssh.uploads],
                         ['/tmp/_smartr_update.sh', '/tmp/_smartr.sh',
                          '/tmp/_smartr.sh'])
        self.assertIn(f'SMARTR_SCRIPT_VERSION={SMARTR_SCRIPT_VERSION}', ssh.uploads[0][1])
        sudo = [cmd for cmd in ssh.commands if 'bash -n' in cmd]
        self.assertEqual(len(sudo), 1)
        command = sudo[0]
        parts = shlex.split(command)
        self.assertEqual(parts[:2], ['bash', '-c'])
        script = parts[2]
        self.assertIn('exec 9>/run/smartroute.lock', script)
        self.assertIn('_smartroute_flock_wait()', script)
        self.assertIn('flock -n 9', script)
        self.assertNotIn('flock -w', script)
        self.assertIn(f'mktemp "$(dirname {SMARTR_BIN})/.smartroute-update.XXXXXX"', script)
        self.assertIn(f'cp -a {SMARTR_BIN} {SMARTR_BIN}.bak.$TS', script)
        self.assertIn('bash -n "$TMP"', script)
        self.assertIn(f'mv -f "$TMP" {SMARTR_BIN}', script)
        self.assertIn(
            f'if [ -x {SMARTR_AGG_BIN} ]; then {SMARTR_BIN} --apply-only; '
            f'else {SMARTR_BIN}; fi', script)
        self.assertLess(script.index('bash -n'), script.index('cp -a'))
        self.assertLess(script.index('cp -a'), script.index('mv -f'))
        self.assertLess(script.index('flock -u 9'), script.rindex(SMARTR_BIN))
        self.assertEqual(ssh.sudo_timeouts[ssh.sudo_commands.index(command)], 1800)
        self.assertIn('rm -f /tmp/_smartr_update.sh', ssh.commands)

    def test_all_host_lock_commands_use_portable_wait(self):
        ssh = FakeSSH(updater_state='current')
        mgr = SmartRouteManager(ssh)
        mgr.set_custom_routes([], [])
        mgr.set_own_subnets([])
        mgr._push_merged_list('amnezia-awg2')
        commands = [cmd for cmd in ssh.sudo_commands
                    if '/run/smartroute.lock' in cmd]
        self.assertEqual(len(commands), 3)
        for command in commands:
            self.assertIn('_smartroute_flock_wait()', command)
            self.assertIn('flock -n 9', command)
            self.assertNotIn('flock -w', command)

    def test_updater_read_error_or_unknown_state_fails_closed(self):
        class BrokenReadSSH(FakeSSH):
            def run_sudo_command(self, cmd, timeout=60):
                if 'echo missing' in cmd and 'smartroute-update.sh' in cmd:
                    self.commands.append(cmd)
                    return '', 'read failed', 1
                return super().run_sudo_command(cmd, timeout)

        ssh = BrokenReadSSH(updater_state='missing')
        with self.assertRaisesRegex(SmartRouteError, 'read failed'):
            SmartRouteManager(ssh).ensure_updater()
        self.assertEqual(ssh.uploads, [])
        self.assertFalse(any('bash -n' in cmd for cmd in ssh.commands))

        ssh = FakeSSH(updater_state='mystery')
        with self.assertRaisesRegex(SmartRouteError, 'unknown updater state'):
            SmartRouteManager(ssh).ensure_updater()
        self.assertEqual(ssh.uploads, [])

    def test_foreign_outdated_updater_is_never_overwritten(self):
        ssh = FakeSSH(updater_state='outdated', updater_owner='foreign')
        with self.assertRaisesRegex(SmartRouteError, 'foreign'):
            SmartRouteManager(ssh).ensure_updater()
        self.assertEqual(ssh.uploads, [])
        self.assertFalse(any('bash -n' in cmd for cmd in ssh.commands))

    def test_run_update_uses_extended_timeout_after_ensure(self):
        ssh = FakeSSH(updater_state='current')
        SmartRouteManager(ssh).run_update()
        index = ssh.sudo_commands.index(SMARTR_BIN)
        self.assertEqual(ssh.sudo_timeouts[index], 1800)
        self.assertIn('/tmp/_smartr.sh', [path for path, _ in ssh.uploads])

    def test_failed_updater_install_is_reported(self):
        class FailSSH(FakeSSH):
            def run_sudo_command(self, cmd, timeout=60):
                response = super().run_sudo_command(cmd, timeout)
                if 'bash -n' in cmd:
                    return '', 'install failed', 1
                return response
        with self.assertRaisesRegex(SmartRouteError, 'install failed'):
            SmartRouteManager(FailSSH(updater_state='outdated')).ensure_updater()


class ApplyOnlyBehaviorTests(unittest.TestCase):
    """Behavioral: prepared pair -> rc=0, docker actions, status on failure."""

    def _render(self, script):
        return (script.replace(SMARTR_DIR, 'smartroute')
                .replace('/run/smartroute.lock', './smartroute.lock'))

    def _render_sync(self, root):
        (root / 'systemd').mkdir(exist_ok=True)
        return (build_aggregator_sync_script()
                .replace(SMARTR_DIR, 'smartroute')
                .replace(SMARTR_AGG_BIN, 'bin/agg.sh')
                .replace(SMARTR_AGG_PY, 'smartroute/aggregate.py')
                .replace(SMARTR_AGG_TIMER_UNIT, 'systemd/agg.timer')
                .replace(SMARTR_AGG_SERVICE_UNIT, 'systemd/agg.service')
                .replace('/run/smartroute.lock', './smartroute.lock'))

    def _run(self, script, args, root, env):
        proc = subprocess.run(['bash', '-s', '--', *args],
                              input=script.encode('utf-8'), capture_output=True,
                              cwd=root, env=env)
        proc.stdout = proc.stdout.decode('utf-8', 'replace')
        proc.stderr = proc.stderr.decode('utf-8', 'replace')
        return proc

    def _stubs(self, root, exec_rc=0):
        bin_dir = root / 'bin'
        bin_dir.mkdir()
        (bin_dir / 'flock').write_text('#!/bin/bash\nexit 0\n',
                                       encoding='utf-8', newline='\n')
        (bin_dir / 'timeout').write_text('#!/bin/bash\nshift\nexec "$@"\n',
                                         encoding='utf-8', newline='\n')
        (bin_dir / 'python3').write_text(
            '#!/bin/bash\nexec "' + Path(sys.executable).as_posix() + '" "$@"\n',
            encoding='utf-8', newline='\n')
        (bin_dir / 'docker').write_text(
            '#!/bin/bash\necho "$*" >> docker.calls\n'
            'case "$1" in\n'
            '  ps) echo amnezia-awg2 ;;\n'
            '  cp) exit 0 ;;\n'
            '  exec) cat >/dev/null; exit "${EXEC_RC:-0}" ;;\n'
            'esac\n', encoding='utf-8', newline='\n')
        (bin_dir / 'systemctl').write_text(
            '#!/bin/bash\necho "$*" >> systemctl.calls\n'
            'if [ "$1" = list-timers ]; then echo "x y"; fi\n'
            'exit 0\n', encoding='utf-8', newline='\n')
        for name in ('flock', 'timeout', 'docker', 'python3', 'systemctl'):
            (bin_dir / name).chmod(0o755)
        return {**os.environ, 'PATH': bin_dir.as_posix() + os.pathsep
                + os.environ.get('PATH', ''), 'EXEC_RC': str(exec_rc)}

    def _prepare(self, root):
        directory = root / 'smartroute'
        (directory / 'instances').mkdir(parents=True)
        (directory / 'merged_v4.cidr').write_text('10.0.0.0/8\n', encoding='utf-8')
        (directory / 'forced_exit_v4.cidr').write_text('', encoding='utf-8')
        (directory / 'own.cidr').write_text('', encoding='utf-8')
        (directory / 'exit.cidr').write_text('', encoding='utf-8')
        (directory / 'instances' / 'amnezia-awg2').write_text('200\n', encoding='utf-8')
        (directory / 'status.json').write_text('{"error": null}', encoding='utf-8')
        old = 1000000000
        for name in ('own.cidr', 'exit.cidr'):
            os.utime(directory / name, (old, old))
        return directory

    def test_prepared_pair_applies_without_rebuilding_merged(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            directory = self._prepare(root)
            merged_before = (directory / 'merged_v4.cidr').read_text()
            own_mtime = (directory / 'own.cidr').stat().st_mtime
            script = self._render(build_update_script())
            proc = self._run(script, ['--apply-only'], root, self._stubs(root))
            calls = (root / 'docker.calls').read_text() if (root / 'docker.calls').exists() else ''
            merged_after = (directory / 'merged_v4.cidr').read_text()
            own_after = (directory / 'own.cidr').stat().st_mtime
            status = json.loads((directory / 'status.json').read_text())
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn('cp smartroute/merged_v4.cidr amnezia-awg2:/tmp/smartr_v4.cidr', calls)
        self.assertIn('exec -i amnezia-awg2 bash -s', calls)
        self.assertEqual(merged_after, merged_before)
        self.assertEqual(own_after, own_mtime)
        self.assertIsNone(status.get('error'))

    def test_build_then_apply_only_passes_guard(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            directory = self._prepare(root)
            (directory / 'ru_v4.cidr').write_text('10.0.0.0/8\n', encoding='utf-8')
            (directory / 'asn_v4.cidr').write_text('', encoding='utf-8')
            (directory / 'merged_v4.cidr').unlink()
            script = self._render(build_update_script()).replace(
                'MIN_PREFIXES=1000', 'MIN_PREFIXES=1')
            env = self._stubs(root)
            build = self._run(script, ['--build-only'], root, env)
            merged_after_build = (directory / 'merged_v4.cidr').read_text()
            apply = self._run(script, ['--apply-only'], root, env)
            calls = (root / 'docker.calls').read_text() if (root / 'docker.calls').exists() else ''
            status = json.loads((directory / 'status.json').read_text())
        self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
        self.assertEqual(apply.returncode, 0, apply.stdout + apply.stderr)
        self.assertEqual(merged_after_build, '10.0.0.0/8\n')
        self.assertIn('cp smartroute/merged_v4.cidr', calls)
        self.assertIn('exec -i amnezia-awg2 bash -s', calls)
        self.assertIsNone(status.get('error'))

    def test_sync_keeps_manual_mtimes_then_apply_passes(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            directory = self._prepare(root)
            old = 1000000000
            before = {name: (directory / name).stat().st_mtime
                      for name in ('own.cidr', 'exit.cidr')}
            env = self._stubs(root)
            sync = self._run(self._render_sync(root), [], root, env)
            # Upgrade path (NEED=yes) runs the same create-if-missing block:
            # keep the panel marker but present an older wrapper version.
            wrapper = root / 'bin' / 'agg.sh'
            wrapper.write_text(wrapper.read_text(encoding='utf-8').replace(
                'SMARTR_AGG_VERSION=', 'SMARTR_AGG_VERSION=0 #'), encoding='utf-8',
                newline='\n')
            upgrade = self._run(self._render_sync(root), [], root, env)
            after = {name: (directory / name).stat().st_mtime
                     for name in ('own.cidr', 'exit.cidr')}
            updater = self._render(build_update_script())
            apply = self._run(updater, ['--apply-only'], root, env)
            calls = (root / 'docker.calls').read_text() if (root / 'docker.calls').exists() else ''
            status = json.loads((directory / 'status.json').read_text())
        self.assertEqual(sync.returncode, 0, sync.stdout + sync.stderr)
        self.assertIn('smartroute-aggregator: installed', sync.stdout)
        self.assertEqual(upgrade.returncode, 0, upgrade.stdout + upgrade.stderr)
        self.assertIn('smartroute-aggregator: installed', upgrade.stdout)
        self.assertEqual(before, after)
        self.assertEqual(after['own.cidr'], old)
        self.assertEqual(after['exit.cidr'], old)
        self.assertEqual(apply.returncode, 0, apply.stdout + apply.stderr)
        self.assertIn('cp smartroute/merged_v4.cidr', calls)
        self.assertIn('exec -i amnezia-awg2 bash -s', calls)
        self.assertIsNone(status.get('error'))

    def test_guard_blocks_only_really_stale_manual_lists(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            directory = self._prepare(root)
            future = 2000000000
            os.utime(directory / 'own.cidr', (future, future))
            script = self._render(build_update_script())
            proc = self._run(script, ['--apply-only'], root, self._stubs(root))
            calls = (root / 'docker.calls').read_text() if (root / 'docker.calls').exists() else ''
            status = json.loads((directory / 'status.json').read_text())
        self.assertEqual(proc.returncode, 1)
        self.assertIn('run --build-only first', proc.stdout + proc.stderr)
        self.assertEqual(calls, '')
        self.assertTrue(status.get('error'))

    def test_apply_failure_writes_status_error(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            directory = self._prepare(root)
            script = self._render(build_update_script())
            proc = self._run(script, ['--apply-only'], root,
                             self._stubs(root, exec_rc=1))
            raw = (directory / 'status.json').read_bytes()
            status = json.loads(raw.decode('utf-8'))
            calls = (root / 'docker.calls').read_text()
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(status.get('error'), 'apply-only failed')
        self.assertTrue(raw.endswith(b'\n'))
        self.assertIn('cp ', calls)
        self.assertIn('exec ', calls)

    def test_apply_success_writes_newline_and_clears_stale_error(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            directory = self._prepare(root)
            (directory / 'status.json').write_text(
                '{"error": "apply-only failed", "prefixes_v4": 0, '
                '"updated_at": "2026-12-21T20:11:03"}', encoding='utf-8')
            script = self._render(build_update_script())
            proc = self._run(script, ['--apply-only'], root, self._stubs(root))
            raw = (directory / 'status.json').read_bytes()
            status = json.loads(raw.decode('utf-8'))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(raw.endswith(b'\n'))
        self.assertIsNone(status.get('error'))
        self.assertEqual(status.get('prefixes_v4'), 1)
        self.assertEqual(status.get('merged_v4'), 1)
        # apply-only не скачивает список, поэтому дату обновления списка не трогает
        self.assertEqual(status.get('updated_at'), '2026-12-21T20:11:03')


class AggregatorSyncBehaviorTests(unittest.TestCase):
    def _render(self, root):
        return (build_aggregator_sync_script()
                .replace(SMARTR_DIR, 'smartroute')
                .replace(SMARTR_AGG_BIN, 'bin/agg.sh')
                .replace(SMARTR_AGG_PY, 'smartroute/aggregate.py')
                .replace(SMARTR_AGG_TIMER_UNIT, 'systemd/agg.timer')
                .replace(SMARTR_AGG_SERVICE_UNIT, 'systemd/agg.service')
                .replace('/run/smartroute.lock', './smartroute.lock'))

    def _run(self, script, root, env):
        proc = subprocess.run(['bash', '-s'], input=script.encode('utf-8'),
                              capture_output=True, cwd=root, env=env)
        proc.stdout = proc.stdout.decode('utf-8', 'replace')
        proc.stderr = proc.stderr.decode('utf-8', 'replace')
        return proc

    def _env(self, root):
        bin_dir = root / 'bin'
        bin_dir.mkdir()
        (bin_dir / 'flock').write_text('#!/bin/bash\nexit 0\n',
                                       encoding='utf-8', newline='\n')
        (bin_dir / 'systemctl').write_text(
            '#!/bin/bash\necho "$*" >> systemctl.calls\n'
            'if [ "$1" = list-timers ]; then echo "x y"; fi\n'
            'exit 0\n', encoding='utf-8', newline='\n')
        (bin_dir / 'python3').write_text(
            '#!/bin/bash\nexec "' + Path(sys.executable).as_posix() + '" "$@"\n',
            encoding='utf-8', newline='\n')
        for name in ('flock', 'systemctl', 'python3'):
            (bin_dir / name).chmod(0o755)
        (root / 'systemd').mkdir()
        (root / 'smartroute').mkdir()
        return {**os.environ, 'PATH': bin_dir.as_posix() + os.pathsep
                + os.environ.get('PATH', '')}

    def test_second_sync_is_unchanged_without_backup_or_restart(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            script = self._render(root)
            env = self._env(root)
            first = self._run(script, root, env)
            first_calls = (root / 'systemctl.calls').read_text()
            first_backups = list(root.rglob('*.bak.*'))
            second = self._run(script, root, env)
            second_calls = (root / 'systemctl.calls').read_text()
            second_backups = list(root.rglob('*.bak.*'))
            wrapper = (root / 'bin' / 'agg.sh').read_text()
            timer = (root / 'systemd' / 'agg.timer').read_text()
        self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
        self.assertIn(f'SMARTR_AGG_VERSION={SMARTR_AGG_VERSION}', wrapper)
        self.assertIn('OnCalendar=*-*-* 23:00:00 UTC', timer)
        self.assertEqual(second.returncode, 0, second.stdout + second.stderr)
        self.assertIn('smartroute-aggregator: unchanged', second.stdout)
        self.assertEqual(second_calls, first_calls)
        self.assertEqual(len(second_backups), len(first_backups))
        self.assertEqual(len(first_backups), 0)


class MergedListPushTests(unittest.TestCase):
    def test_push_builds_and_copies_both_lists_under_one_host_lock(self):
        ssh = FakeSSH(updater_state='current')
        SmartRouteManager(ssh)._push_merged_list('amnezia-awg2')
        command = next(cmd for cmd in ssh.commands if '--build-only' in cmd)
        parts = shlex.split(command)
        self.assertEqual(parts[:2], ['bash', '-c'])
        script = parts[2]
        self.assertIn('exec 9>/run/smartroute.lock', script)
        self.assertIn(f'[ -x {SMARTR_AGG_BIN} ]', script)
        self.assertIn(f'timeout 150s {SMARTR_AGG_BIN} --build-only', script)
        self.assertIn(f'timeout 150s {SMARTR_BIN} --build-only', script)
        # The aggregate build must run first; the legacy one is only the
        # fallback for hosts without the aggregator.
        self.assertLess(script.index(f'{SMARTR_AGG_BIN} --build-only'),
                        script.index(f'{SMARTR_BIN} --build-only'))
        self.assertIn(f'timeout 60s docker cp {SMARTR_MERGED} amnezia-awg2:/tmp/smartr_v4.cidr', script)
        self.assertIn(f'docker cp {SMARTR_FORCED} amnezia-awg2:/tmp/smartr_exit_v4.cidr', script)
        self.assertLess(script.index('--build-only'), script.index('exec 9>/run/smartroute.lock'))
        self.assertLess(script.index('--build-only'), script.index('smartr_v4.cidr'))
        self.assertLess(script.index('smartr_v4.cidr'), script.index('smartr_exit_v4.cidr'))
        self.assertEqual(ssh.sudo_timeouts[ssh.sudo_commands.index(command)], 180)

    def test_forced_copy_failure_aborts_before_container_apply(self):
        class FailForcedSSH(FakeSSH):
            def run_sudo_command(self, cmd, timeout=60):
                response = super().run_sudo_command(cmd, timeout)
                if f'docker cp {SMARTR_FORCED} ' in cmd:
                    return '', 'forced copy failed', 1
                return response
        ssh = FailForcedSSH(updater_state='current')
        with self.assertRaisesRegex(SmartRouteError, 'forced copy failed'):
            SmartRouteManager(ssh).enable_instance(
                'amnezia-awg2', '/opt/amnezia/awg/awg0.conf', '10.8.0.0/24')
        # Enable не доходит до exec, но его rollback выполняет disable.
        execs = [cmd for cmd in ssh.commands
                 if cmd.startswith('docker exec amnezia-awg2 bash /tmp/smartr-')]
        self.assertEqual(len(execs), 1)
        self.assertIn('smartroute: split off', ssh.uploads[-1][1])
        self.assertTrue(any(f'rm -f {SMARTR_INSTANCES}/amnezia-awg2' in cmd
                            for cmd in ssh.commands))


    def test_enable_apply_failure_rolls_back_and_preserves_original_error(self):
        class FailEnableSSH(FakeSSH):
            def run_sudo_command(self, cmd, timeout=60):
                response = super().run_sudo_command(cmd, timeout)
                if (cmd.startswith('docker exec amnezia-awg2 bash /tmp/smartr-')
                        and self.uploads
                        and 'smartroute: accounting on for' in self.uploads[-1][1]):
                    return '', 'enable exploded', 1
                return response

        ssh = FailEnableSSH(updater_state='current')
        with self.assertRaisesRegex(SmartRouteError, 'enable exploded'):
            SmartRouteManager(ssh).enable_instance(
                'amnezia-awg2', '/opt/amnezia/awg/awg0.conf', '10.8.0.0/24')
        self.assertIn('smartroute: split off', ssh.uploads[-1][1])
        self.assertTrue(any(f'rm -f {SMARTR_INSTANCES}/amnezia-awg2' in cmd
                            for cmd in ssh.commands))


class RoutePathForIpTests(unittest.TestCase):
    def test_forced_exit_wins_over_merged(self):
        ssh = FakeSSH()
        ssh.merged_text = '192.0.2.0/24\n'
        ssh.forced_text = '192.0.2.128/25\n'
        self.assertEqual(SmartRouteManager(ssh).route_path_for_ip('192.0.2.200'),
                         'exit')

    def test_merged_only_is_direct(self):
        ssh = FakeSSH()
        ssh.merged_text = '192.0.2.0/24\n'
        ssh.forced_text = '198.51.100.0/24\n'
        self.assertEqual(SmartRouteManager(ssh).route_path_for_ip('192.0.2.1'),
                         'direct')

    def test_uncovered_ip_is_unknown(self):
        ssh = FakeSSH()
        ssh.merged_text = '192.0.2.0/24\n'
        ssh.forced_text = '198.51.100.0/24\n'
        self.assertEqual(SmartRouteManager(ssh).route_path_for_ip('203.0.113.1'),
                         'unknown')

    def test_read_error_from_either_list_raises(self):
        for path, label in ((SMARTR_MERGED, 'merged'),
                            (SMARTR_FORCED, 'forced-exit')):
            with self.subTest(path=path):
                class ReadErrorSSH(FakeSSH):
                    def run_sudo_command(self, cmd, timeout=60):
                        super().run_sudo_command(cmd, timeout)
                        if f'cat {path} ' in cmd:
                            return '', 'permission denied', 1
                        return '', '', 0

                with self.assertRaisesRegex(SmartRouteError,
                                            f'failed to read {label} prefix list'):
                    SmartRouteManager(ReadErrorSSH()).route_path_for_ip('192.0.2.1')

    def test_malformed_list_or_ip_raises(self):
        ssh = FakeSSH()
        ssh.merged_text = '192.0.2.0/24\nnot-a-cidr\n'
        with self.assertRaisesRegex(SmartRouteError, 'failed to parse merged prefix list'):
            SmartRouteManager(ssh).route_path_for_ip('192.0.2.1')

        ssh = FakeSSH()
        ssh.forced_text = 'not-a-cidr\n'
        with self.assertRaisesRegex(SmartRouteError,
                                    'failed to parse forced-exit prefix list'):
            SmartRouteManager(ssh).route_path_for_ip('192.0.2.1')

        ssh = FakeSSH()
        with self.assertRaisesRegex(SmartRouteError, 'failed to parse IP address'):
            SmartRouteManager(ssh).route_path_for_ip('not-an-ip')
        self.assertEqual(ssh.sudo_commands, [])


class InstanceRouteCheckTests(unittest.TestCase):
    def test_canary_explicitly_covered_by_forced_exit_is_excluded(self):
        ssh = FakeSSH(updater_state='current')
        forced_ip = ROUTE_CANARIES[0]
        forced_net = ipaddress.ip_network(f'{forced_ip}/32')
        ssh.forced_exit_text = f'# expert list\nnot-a-cidr\n{forced_net}\n'
        result = SmartRouteManager(ssh).instance_route_check(
            'amnezia-awg2', '/opt/amnezia/awg/awg0.conf', '10.8.0.0/24')
        self.assertEqual(result, [])
        script = ssh.uploads[-1][1]
        self.assertNotIn(f'ip -4 route get {forced_ip} ', script)
        for canary in ROUTE_CANARIES[1:]:
            self.assertIn(f'ip -4 route get {canary} ', script)

    def test_all_canaries_in_forced_exit_skip_container_probe(self):
        ssh = FakeSSH(updater_state='current')
        ssh.forced_exit_text = '\n'.join(f'{ip}/32' for ip in ROUTE_CANARIES)
        result = SmartRouteManager(ssh).instance_route_check(
            'amnezia-awg2', '/opt/amnezia/awg/awg0.conf', '10.8.0.0/24')
        self.assertEqual(result, [])
        self.assertEqual(ssh.uploads, [])

    def test_canary_outside_merged_list_returns_not_covered_without_probe(self):
        ssh = FakeSSH(updater_state='current')
        ssh.merged_text = '192.0.2.0/24\n'
        result = SmartRouteManager(ssh).instance_route_check(
            'amnezia-awg2', '/opt/amnezia/awg/awg0.conf', '10.8.0.0/24')
        self.assertEqual(result, [f'not_covered:{ip}' for ip in ROUTE_CANARIES])
        self.assertEqual(ssh.uploads, [])

    def test_mixed_coverage_returns_labels_and_route_failures_separately(self):
        covered = ROUTE_CANARIES[1]

        class RouteFailSSH(FakeSSH):
            def run_sudo_command(self, cmd, timeout=60):
                response = super().run_sudo_command(cmd, timeout)
                if 'docker exec' in cmd:
                    return f'{covered}:via exit0\n', '', 0
                return response

        ssh = RouteFailSSH(updater_state='current')
        ssh.merged_text = f'{covered}/32\n'
        result = SmartRouteManager(ssh).instance_route_check(
            'amnezia-awg2', '/opt/amnezia/awg/awg0.conf', '10.8.0.0/24')
        expected = [f'not_covered:{ip}' for ip in ROUTE_CANARIES if ip != covered]
        expected.append(f'{covered}:via exit0')
        self.assertEqual(result, expected)
        script = ssh.uploads[-1][1]
        self.assertIn(f'ip -4 route get {covered} ', script)
        for ip in ROUTE_CANARIES:
            if ip != covered:
                self.assertNotIn(f'ip -4 route get {ip} ', script)

    def test_missing_forced_or_merged_list_fails_closed(self):
        class MissingListSSH(FakeSSH):
            def run_sudo_command(self, cmd, timeout=60):
                if f'cat {SMARTR_EXIT} ' in cmd or f'cat {SMARTR_MERGED} ' in cmd:
                    self.commands.append(cmd)
                    return '', 'missing prefix list', 1
                return super().run_sudo_command(cmd, timeout)

        for missing in (SMARTR_EXIT, SMARTR_MERGED):
            with self.subTest(missing=missing):
                ssh = MissingListSSH(updater_state='current')
                with self.assertRaisesRegex(SmartRouteError, 'failed to read'):
                    SmartRouteManager(ssh).instance_route_check(
                        'amnezia-awg2', '/opt/amnezia/awg/awg0.conf', '10.8.0.0/24')
                self.assertEqual(ssh.uploads, [])


class ApplyHardeningTests(unittest.TestCase):
    """Regression tests for partial route-application failures (review feedback)."""

    def test_apply_snapshots_routes_before_delete(self):
        # last-known-good snapshot must exist BEFORE the del batch runs,
        # otherwise a restore has nothing to fall back to
        self.assertIn('/tmp/smartr_lkg.cidr', CONTAINER_APPLY_SCRIPT)
        self.assertLess(CONTAINER_APPLY_SCRIPT.index('smartr_lkg.cidr'),
                        CONTAINER_APPLY_SCRIPT.index('smartr_del.batch'))

    def test_apply_snapshots_both_route_kinds_before_any_batch(self):
        first_batch = CONTAINER_APPLY_SCRIPT.index('ip -4 -batch /tmp/smartr_add.batch')
        self.assertLess(CONTAINER_APPLY_SCRIPT.index('/tmp/smartr_lkg.cidr'),
                        first_batch)
        self.assertLess(CONTAINER_APPLY_SCRIPT.index('/tmp/smartr_lkg_exit.cidr'),
                        first_batch)
        self.assertIn('if ! throw_routes > /tmp/smartr_lkg.cidr', CONTAINER_APPLY_SCRIPT)
        self.assertIn('if ! exit_routes > /tmp/smartr_lkg_exit.cidr', CONTAINER_APPLY_SCRIPT)
        self.assertEqual(CONTAINER_APPLY_SCRIPT.count('p=p "/32"'), 2)

    def test_apply_replaces_new_routes_before_deleting_stale_routes(self):
        script = CONTAINER_APPLY_SCRIPT
        self.assertLess(script.index('ip -4 -batch /tmp/smartr_add.batch'),
                        script.index('ip -4 -batch /tmp/smartr_del.batch'))
        self.assertLess(script.index('route replace throw'),
                        script.index('route del throw'))
        self.assertIn('if [ "$APPLY_RC" = 0 ]; then', script)
        guard_at = script.index('if [ "$APPLY_RC" = 0 ]; then')
        stale_delete_at = script.index('ip -4 -batch /tmp/smartr_del.batch')
        verify_at = script.index('GOT=$(ip -4 route show table $TABLE')
        self.assertLess(guard_at, stale_delete_at)
        self.assertLess(stale_delete_at, verify_at)
        self.assertIn('route replace "$1" dev', script)
        self.assertIn('route del "$1" dev', script)

    def test_apply_empty_direct_list_keeps_routes_and_fails(self):
        script = CONTAINER_APPLY_SCRIPT
        empty_guard = script.index('if [ ! -s "$DIRECT" ]; then')
        self.assertIn('existing routes kept', script[empty_guard:])
        self.assertIn('exit 1', script[empty_guard:])
        self.assertLess(empty_guard, script.index('smartr_add.batch'))
        self.assertIn('prefix list has no valid CIDRs; existing routes kept', script)

    def test_apply_is_locked_and_preserves_default_and_blackhole(self):
        script = CONTAINER_APPLY_SCRIPT
        self.assertIn('exec 9>/tmp/smartroute.apply.lock', script)
        self.assertIn('_smartroute_flock_wait()', script)
        self.assertIn('flock -n 9', script)
        self.assertIn('while [ "$_tries" -lt 60 ]', script)
        self.assertNotIn('flock -w', script)
        self.assertIn("trap 'flock -u 9 2>/dev/null || true' EXIT", script)
        self.assertIn('_smartroute_flock_wait()', CONTAINER_ENABLE_SCRIPT)
        self.assertNotIn('flock -w', CONTAINER_ENABLE_SCRIPT)
        self.assertIn('$1!="default"', script)
        self.assertNotIn('route del default', script)
        self.assertNotIn('route del blackhole', script)
        for bad in ('route flush table', 'FORWARD', 'OUTPUT', 'ipset'):
            self.assertNotIn(bad, script)

    def test_apply_flushes_conntrack_only_for_changed_prefixes(self):
        script = CONTAINER_APPLY_SCRIPT
        self.assertIn('smartr_changed.cidr', script)
        self.assertIn('comm -23 /tmp/smartr_lkg.cidr /tmp/smartr_want.cidr',
                      script)
        self.assertIn('comm -13 /tmp/smartr_lkg.cidr /tmp/smartr_want.cidr',
                      script)
        self.assertIn('conntrack -D -d "$prefix"', script)
        self.assertIn('conntrack -D -s "$X_SUBNET"', script)
        self.assertIn('flush_conntrack restore', script)
        self.assertIn('[ ! -s /tmp/smartr_lkg.cidr ] && [ ! -s /tmp/smartr_lkg_exit.cidr ]', script)

    def test_apply_rejects_missing_forced_and_too_small_direct_before_batch(self):
        script = CONTAINER_APPLY_SCRIPT
        self.assertIn('MIN_PREFIXES=__MIN_PREFIXES__', script)
        self.assertIn('if [ ! -f "$FORCED" ]', script)
        self.assertIn('if [ "$WANT" -lt "$MIN_PREFIXES" ]', script)
        self.assertLess(script.index('if [ "$WANT" -lt "$MIN_PREFIXES" ]'),
                        script.index('ip -4 -batch /tmp/smartr_add.batch'))

    def test_apply_add_errors_are_not_swallowed(self):
        # the old script masked add failures with `|| true`, leaving the
        # kernel in a half-applied state; the verdict must drive a restore
        self.assertNotIn('smartr_add.batch 2>&1 || true', CONTAINER_APPLY_SCRIPT)
        self.assertIn('restoring last-known-good', CONTAINER_APPLY_SCRIPT)
        self.assertIn('restore incomplete', CONTAINER_APPLY_SCRIPT)

    def test_apply_verdict_reaches_the_caller(self):
        # standalone apply must exit non-zero (2 = restored, 1 = unknown)
        # so docker exec reports failure and callers never record success
        self.assertTrue(CONTAINER_APPLY_FINAL.rstrip().endswith('exit $APPLY_RC'))
        self.assertIn('exit $APPLY_RC', CONTAINER_ENABLE_SCRIPT)

    def test_update_script_checks_apply_result(self):
        script = build_update_script()
        self.assertIn('retrying on the next update', script)

    def test_remove_script_aborts_on_container_cleanup_failure(self):
        # host cleanup must not mask a failed container cleanup: markers
        # and timer stay so the next uninstall can retry
        script = build_remove_script()
        self.assertIn('CLEANUP_FAILED=1', script)
        self.assertIn('markers kept, retry uninstall', script)
        self.assertLess(script.index('markers kept, retry uninstall'),
                        script.index('rm -rf /etc/smartroute'))

    def test_enable_guards_on_apply_failure(self):
        # accounting chains must not be configured when the route apply
        # failed - the guard exits before the iptables part
        self.assertLess(CONTAINER_ENABLE_SCRIPT.index('[ "$APPLY_RC" = 0 ] || exit $APPLY_RC'),
                        CONTAINER_ENABLE_SCRIPT.index('iptables -t mangle -N $CH'))

    def test_disable_shares_apply_lock_and_sets_flag_only_after_verification(self):
        script = CONTAINER_DISABLE_SCRIPT
        self.assertIn('exec 9>/tmp/smartroute.apply.lock', script)
        self.assertIn('_smartroute_flock_wait()', script)
        self.assertIn('flock -n 9', script)
        self.assertIn('while [ "$_tries" -lt 60 ]', script)
        self.assertNotIn('flock -w', script)
        self.assertIn("trap 'flock -u 9 2>/dev/null || true' EXIT", script)
        self.assertLess(script.index('THROWS_LEFT='), script.index(': > /tmp/smartroute.disabled'))
        self.assertLess(script.index(': > /tmp/smartroute.disabled'), script.index('split off'))
        self.assertIn('rm -f /tmp/smartroute.disabled', CONTAINER_ENABLE_SCRIPT.split(
            '[ "$APPLY_RC" = 0 ] || exit $APPLY_RC', 1)[0])

    def test_disable_script_post_checks_cleanup(self):
        # leftover throw routes or still-attached accounting chains must make
        # the disable exit non-zero so docker exec reports the failure
        self.assertIn('disable incomplete', CONTAINER_DISABLE_SCRIPT)
        self.assertIn('exit 1', CONTAINER_DISABLE_SCRIPT)
        incomplete_at = CONTAINER_DISABLE_SCRIPT.index('disable incomplete')
        self.assertLess(incomplete_at,
                        CONTAINER_DISABLE_SCRIPT.index('exit 1', incomplete_at))

    def test_disable_deletes_forced_exit_and_checks_both_remainders(self):
        script = CONTAINER_DISABLE_SCRIPT
        self.assertIn('smartr_del_exit.batch', script)
        self.assertIn('EXIT_IF=__EXIT_IF__', script)
        self.assertIn("route del \"$1\" dev '$EXIT_IF' table", script)
        self.assertIn('THROWS_LEFT=$(ip -4 route show table $TABLE', script)
        self.assertIn('EXIT_LEFT=$(ip -4 route show table $TABLE', script)
        self.assertIn('throws=$THROWS_LEFT forced_exit=$EXIT_LEFT', script)
        self.assertIn('$1!="default"', script)
        self.assertNotIn('route del default', script)
        self.assertNotIn('route del blackhole', script)

    def test_disable_probe_failures_do_not_report_success(self):
        script = CONTAINER_DISABLE_SCRIPT
        self.assertIn('set -u -o pipefail', script)
        self.assertIn('if ! THROWS_LEFT=$(ip -4 route show table $TABLE', script)
        self.assertIn('if ! EXIT_LEFT=$(ip -4 route show table $TABLE', script)
        self.assertIn('if ! POSTROUTING_RULES=$(iptables -t mangle -S POSTROUTING',
                      script)
        self.assertIn('if ! PREROUTING_RULES=$(iptables -t mangle -S PREROUTING',
                      script)

    def test_disable_script_stays_within_throws_and_mangle(self):
        for bad in ('FORWARD', 'OUTPUT', 'ipset', 'route flush table'):
            self.assertNotIn(bad, CONTAINER_DISABLE_SCRIPT)


class ContainerScriptHarness:
    """Execute rendered container scripts against deterministic ip stubs."""

    def __init__(self, td, *, routes=(), direct='1.1.1.1/32\n',
                 forced='198.51.100.7/32\n'):
        self.root = Path(td)
        self.bin = self.root / 'bin'
        self.bin.mkdir()
        self.state = self.root / 'routes.state'
        self.set_routes(routes)
        (self.root / 'awg.conf').write_text('Address = 10.8.0.0/24\n', encoding='utf-8')
        if direct is not None:
            (self.root / 'smartr_v4.cidr').write_text(direct, encoding='utf-8')
        if forced is not None:
            (self.root / 'smartr_exit_v4.cidr').write_text(forced, encoding='utf-8')
        self.env = os.environ.copy()
        self.env['PATH'] = self.bin.as_posix() + os.pathsep + self.env.get('PATH', '')
        self.env['IP_STATE'] = 'routes.state'
        self.env['CONNTRACK_LOG'] = 'conntrack.log'
        self.env['FLOCK_LOG'] = 'flock.log'
        self.env['FLOCK_COUNT'] = 'flock.count'
        self.env['FLOCK_FAIL_FIRST'] = '0'
        self.env['SLEEP_LOG'] = 'sleep.log'
        self._executable('ip', r'''
set -u
if [ "$1" = "-4" ] && [ "$2" = "route" ] && [ "$3" = "show" ]; then
  while read -r kind prefix iface; do
    case "$kind" in
      default) printf 'default dev %s\n' "$iface" ;;
      blackhole) printf 'blackhole %s\n' "$prefix" ;;
      throw) printf 'throw %s\n' "${prefix%/32}" ;;
      forced) printf '%s dev %s\n' "${prefix%/32}" "$iface" ;;
    esac
  done < "$IP_STATE"
  exit 0
fi
if [ "$1" = "-4" ] && [ "$2" = "-batch" ]; then
  while read -r action op kind prefix rest; do
    if [ "$kind" = throw ]; then
      route_prefix=$prefix; norm=$route_prefix; entry="throw $norm"
    elif [ "$prefix" = dev ]; then
      route_prefix=$kind; norm=$route_prefix; entry="forced $norm exit0"
    else
      continue
    fi
    [ "${norm#*/}" != "$norm" ] || norm="$norm/32"
    if [ "$kind" = throw ]; then entry="throw $norm"; else entry="forced $norm exit0"; fi
    if [ "$op" = replace ] && [ "${IP_FAIL_ADD:-}" = "$route_prefix" ]; then
      echo "stub add failure: $route_prefix" >&2; exit 1
    fi
    grep -v -F -x "$entry" "$IP_STATE" > "$IP_STATE.tmp" || true
    if [ "$op" = replace ]; then printf '%s\n' "$entry" >> "$IP_STATE.tmp"; fi
    mv "$IP_STATE.tmp" "$IP_STATE"
  done < "$3"
  exit 0
fi
exit 2
''')
        self._executable('conntrack', 'printf \'%s\\n\' "$*" >> "$CONNTRACK_LOG"\n')
        self._executable('iptables', r'''
if [ "${IPTABLES_FAIL_OP:-}" = "$3" ]; then exit 1; fi
if [ "$1" = "-t" ] && [ "$2" = "mangle" ] && [ "$3" = "-S" ]; then
  [ "${IPTABLES_FAIL_CHAIN:-}" != "$4" ] || exit 1
  printf -- '-P %s ACCEPT\n' "$4"
fi
exit 0
''')
        # Model BusyBox flock: only -n/-x/-u/-s are accepted. The retry loop
        # must never pass -w, and a configured number of initial -n calls fail.
        self._executable('flock', r'''
set -u
case "${1:-}" in
  -n|-x|-u|-s) ;;
  *) echo "flock: unrecognized option: ${1:-}" >&2; exit 2 ;;
esac
printf '%s\n' "$*" >> "$FLOCK_LOG"
if [ "$1" = "-n" ]; then
  n=0
  [ ! -f "$FLOCK_COUNT" ] || n=$(cat "$FLOCK_COUNT")
  n=$((n + 1))
  printf '%s\n' "$n" > "$FLOCK_COUNT"
  if [ "$n" -le "${FLOCK_FAIL_FIRST:-0}" ]; then exit 1; fi
fi
exit 0
''')
        self._executable('sleep', 'printf \'%s\\n\' "$*" >> "$SLEEP_LOG"\n')

    def _executable(self, name, body):
        path = self.bin / name
        path.write_text('#!/bin/bash\n' + body, encoding='utf-8', newline='\n')
        path.chmod(0o755)

    def set_routes(self, routes):
        self.state.write_text('\n'.join(routes) + ('\n' if routes else ''), encoding='utf-8')

    def routes(self):
        return self.state.read_text(encoding='utf-8').splitlines()

    def render(self, template, min_prefixes=1):
        return render_container_script(
            template, config_path='awg.conf', subnet_default='10.8.0.0/24',
            min_prefixes=min_prefixes).replace('/tmp/', './')

    def run(self, script, **env):
        child_env = {**self.env, **env}
        return subprocess.run(['bash', '-s'], input=script, text=True,
                              capture_output=True, cwd=self.root, env=child_env,
                              check=False)

    def conntrack_calls(self):
        path = self.root / 'conntrack.log'
        return path.read_text(encoding='utf-8').splitlines() if path.exists() else []

    def flock_calls(self):
        path = self.root / 'flock.log'
        return path.read_text(encoding='utf-8').splitlines() if path.exists() else []

    def flock_attempts(self):
        path = self.root / 'flock.count'
        return int(path.read_text(encoding='utf-8').strip()) if path.exists() else 0

    def sleep_calls(self):
        path = self.root / 'sleep.log'
        return path.read_text(encoding='utf-8').splitlines() if path.exists() else []


class ContainerFlockExecutionTests(unittest.TestCase):
    BASE_ROUTES = ('default 0.0.0.0/0 exit0', 'blackhole 198.51.100.0/24')
    ACTIVE_ROUTES = BASE_ROUTES + ('throw 1.1.1.1/32', 'forced 198.51.100.7/32 exit0')

    def test_success_releases_lock_for_apply_enable_and_disable(self):
        for template in (CONTAINER_APPLY_FINAL, CONTAINER_ENABLE_SCRIPT,
                         CONTAINER_DISABLE_SCRIPT):
            with self.subTest(template=template.__class__.__name__), \
                    tempfile.TemporaryDirectory() as td:
                h = ContainerScriptHarness(td, routes=self.ACTIVE_ROUTES)
                proc = h.run(h.render(template))
                calls = h.flock_calls()
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn('-n 9', calls)
            self.assertEqual(calls[-1], '-u 9')

    def test_timeout_is_bounded_and_does_not_change_routes(self):
        for template in (CONTAINER_APPLY_FINAL, CONTAINER_DISABLE_SCRIPT):
            with self.subTest(template=template.__class__.__name__), \
                    tempfile.TemporaryDirectory() as td:
                h = ContainerScriptHarness(td, routes=self.ACTIVE_ROUTES)
                before = h.routes()
                proc = h.run(h.render(template), FLOCK_FAIL_FIRST='999')
                after = h.routes()
                attempts = h.flock_attempts()
                sleeps = len(h.sleep_calls())
                calls = h.flock_calls()
                add_exists = (h.root / 'smartr_add.batch').exists()
                del_exists = (h.root / 'smartr_del.batch').exists()
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            self.assertEqual(attempts, 60)
            self.assertEqual(sleeps, 59)
            self.assertEqual(after, before)
            self.assertFalse(add_exists)
            self.assertFalse(del_exists)
            self.assertNotIn('-u 9', calls)


class ContainerApplyExecutionTests(unittest.TestCase):
    BASE_ROUTES = ('default 0.0.0.0/0 exit0', 'blackhole 198.51.100.0/24')

    def test_iproute2_host_routes_without_prefixlen_match_slash32_files(self):
        with tempfile.TemporaryDirectory() as td:
            h = ContainerScriptHarness(td, routes=self.BASE_ROUTES + (
                'throw 1.1.1.1/32', 'forced 198.51.100.7/32 exit0'))
            proc = h.run(h.render(CONTAINER_APPLY_FINAL))
            routes = h.routes()
            stale = (h.root / 'smartr_del.batch').read_text(encoding='utf-8')
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn('1 direct and 1 forced-exit routes', proc.stdout)
        self.assertNotIn('mismatch', proc.stdout)
        self.assertNotIn('restoring', proc.stdout)
        self.assertEqual(stale, '')
        self.assertIn('throw 1.1.1.1/32', routes)
        self.assertIn('forced 198.51.100.7/32 exit0', routes)
        self.assertIn('default 0.0.0.0/0 exit0', routes)
        self.assertIn('blackhole 198.51.100.0/24', routes)

    def test_missing_forced_file_fails_before_any_route_batch(self):
        with tempfile.TemporaryDirectory() as td:
            h = ContainerScriptHarness(td, routes=self.BASE_ROUTES, forced=None)
            before = h.routes()
            proc = h.run(h.render(CONTAINER_APPLY_FINAL))
            after = h.routes()
            add_exists = (h.root / 'smartr_add.batch').exists()
        self.assertEqual(proc.returncode, 1)
        self.assertIn('forced-exit prefix list is missing', proc.stdout)
        self.assertEqual(after, before)
        self.assertFalse(add_exists)

    def test_empty_existing_forced_file_is_valid(self):
        with tempfile.TemporaryDirectory() as td:
            h = ContainerScriptHarness(td, routes=self.BASE_ROUTES + (
                'throw 1.1.1.1/32',), forced='')
            proc = h.run(h.render(CONTAINER_APPLY_FINAL))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn('1 direct and 0 forced-exit routes', proc.stdout)

    def test_direct_below_minimum_fails_before_any_route_batch(self):
        with tempfile.TemporaryDirectory() as td:
            h = ContainerScriptHarness(td, routes=self.BASE_ROUTES, forced='')
            before = h.routes()
            proc = h.run(h.render(CONTAINER_APPLY_FINAL, min_prefixes=2))
            after = h.routes()
            add_exists = (h.root / 'smartr_add.batch').exists()
        self.assertEqual(proc.returncode, 1)
        self.assertIn('below minimum 2', proc.stdout)
        self.assertEqual(after, before)
        self.assertFalse(add_exists)


class ContainerConntrackExecutionTests(unittest.TestCase):
    BASE_ROUTES = ('default 0.0.0.0/0 exit0', 'blackhole 198.51.100.0/24')

    def test_initial_apply_with_empty_lkg_flushes_all_source_flows(self):
        with tempfile.TemporaryDirectory() as td:
            h = ContainerScriptHarness(td, routes=self.BASE_ROUTES,
                                       direct='203.0.113.0/24\n', forced='')
            proc = h.run(h.render(CONTAINER_APPLY_FINAL))
            calls = h.conntrack_calls()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(calls, ['-D -s 10.8.0.0/24'])

    def test_nonempty_lkg_apply_flushes_only_changed_destinations(self):
        with tempfile.TemporaryDirectory() as td:
            h = ContainerScriptHarness(td, routes=self.BASE_ROUTES + (
                'throw 192.0.2.0/24',), direct='203.0.113.0/24\n', forced='')
            proc = h.run(h.render(CONTAINER_APPLY_FINAL))
            calls = h.conntrack_calls()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(calls, ['-D -d 192.0.2.0/24', '-D -d 203.0.113.0/24'])
        self.assertFalse(any(call.startswith('-D -s ') for call in calls))

    def test_large_nonempty_lkg_diff_never_escalates_to_full_flush(self):
        old = [f'throw 10.0.0.{i}/32' for i in range(101)]
        new = '\n'.join(f'10.0.1.{i}/32' for i in range(101)) + '\n'
        with tempfile.TemporaryDirectory() as td:
            h = ContainerScriptHarness(td, routes=self.BASE_ROUTES + tuple(old),
                                       direct=new, forced='')
            proc = h.run(h.render(CONTAINER_APPLY_FINAL))
            calls = h.conntrack_calls()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(len(calls), 202)
        self.assertFalse(any(call.startswith('-D -s ') for call in calls))

    def test_restore_flushes_flows_even_when_lkg_was_empty(self):
        with tempfile.TemporaryDirectory() as td:
            h = ContainerScriptHarness(td, routes=self.BASE_ROUTES,
                                       direct='203.0.113.0/24\n', forced='')
            proc = h.run(h.render(CONTAINER_APPLY_FINAL),
                         IP_FAIL_ADD='203.0.113.0/24')
            calls = h.conntrack_calls()
            routes = h.routes()
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        self.assertIn('restored 0 direct', proc.stdout)
        self.assertEqual(calls, ['-D -s 10.8.0.0/24'])
        self.assertEqual(routes, list(self.BASE_ROUTES))

    def test_successful_restore_of_nonempty_lkg_also_flushes_source_flows(self):
        with tempfile.TemporaryDirectory() as td:
            h = ContainerScriptHarness(td, routes=self.BASE_ROUTES + (
                'throw 192.0.2.0/24',), direct='203.0.113.0/24\n', forced='')
            proc = h.run(h.render(CONTAINER_APPLY_FINAL),
                         IP_FAIL_ADD='203.0.113.0/24')
            calls = h.conntrack_calls()
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        self.assertIn('restored 1 direct', proc.stdout)
        self.assertEqual(calls, ['-D -s 10.8.0.0/24'])


class ContainerDisableRaceExecutionTests(unittest.TestCase):
    BASE_ROUTES = ('default 0.0.0.0/0 exit0', 'blackhole 198.51.100.0/24')
    ACTIVE_ROUTES = BASE_ROUTES + ('throw 1.1.1.1/32', 'forced 198.51.100.7/32 exit0')

    def test_disable_flag_blocks_apply_and_enable_prelude_clears_it(self):
        with tempfile.TemporaryDirectory() as td:
            h = ContainerScriptHarness(td, routes=self.ACTIVE_ROUTES)
            disabled = h.run(h.render(CONTAINER_DISABLE_SCRIPT))
            flag_exists = (h.root / 'smartroute.disabled').exists()
            refused = h.run(h.render(CONTAINER_APPLY_FINAL))
            enabled = h.run(h.render(CONTAINER_ENABLE_SCRIPT))
            routes = h.routes()
            flag_after_enable = (h.root / 'smartroute.disabled').exists()
        self.assertEqual(disabled.returncode, 0, disabled.stdout + disabled.stderr)
        self.assertTrue(flag_exists)
        self.assertEqual(refused.returncode, 1)
        self.assertIn('split is disabled; apply refused', refused.stdout)
        self.assertEqual(enabled.returncode, 0, enabled.stdout + enabled.stderr)
        self.assertFalse(flag_after_enable)
        self.assertIn('throw 1.1.1.1/32', routes)
        self.assertIn('forced 198.51.100.7/32 exit0', routes)

    def test_accounting_failure_aborts_enable_and_disable_can_clean_partial_apply(self):
        with tempfile.TemporaryDirectory() as td:
            h = ContainerScriptHarness(td, routes=self.BASE_ROUTES)
            enabled = h.run(h.render(CONTAINER_ENABLE_SCRIPT), IPTABLES_FAIL_OP='-F')
            disabled = h.run(h.render(CONTAINER_DISABLE_SCRIPT))
            routes = h.routes()
        self.assertNotEqual(enabled.returncode, 0)
        self.assertNotIn('accounting on', enabled.stdout)
        self.assertEqual(disabled.returncode, 0, disabled.stdout + disabled.stderr)
        self.assertEqual(routes, list(self.BASE_ROUTES))

    def test_failed_disable_leaves_no_flag_and_later_apply_can_restore(self):
        with tempfile.TemporaryDirectory() as td:
            h = ContainerScriptHarness(td, routes=self.ACTIVE_ROUTES)
            disabled = h.run(h.render(CONTAINER_DISABLE_SCRIPT),
                             IPTABLES_FAIL_CHAIN='PREROUTING')
            flag_exists = (h.root / 'smartroute.disabled').exists()
            applied = h.run(h.render(CONTAINER_APPLY_FINAL))
            routes = h.routes()
        self.assertEqual(disabled.returncode, 1, disabled.stdout + disabled.stderr)
        self.assertIn('failed to verify ingress accounting cleanup', disabled.stdout)
        self.assertFalse(flag_exists)
        self.assertEqual(applied.returncode, 0, applied.stdout + applied.stderr)
        self.assertIn('throw 1.1.1.1/32', routes)
        self.assertIn('forced 198.51.100.7/32 exit0', routes)


class AsnCacheExecutionTests(unittest.TestCase):
    def test_shrunken_or_failed_asn_keeps_own_cache_despite_other_asn_growth(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cache_dir = root / 'smartroute' / 'asn.d'
            cache_dir.mkdir(parents=True)
            (cache_dir / 'AS100.cidr').write_text('10.0.0.0/24\n', encoding='utf-8')
            (cache_dir / 'AS200.cidr').write_text('198.51.100.0/24\n', encoding='utf-8')
            (cache_dir / 'AS300.cidr').write_text('203.0.113.0/24\n', encoding='utf-8')
            (root / 'as100.json').write_text(json.dumps({'data': {'prefixes': [
                {'prefix': '10.0.0.0/25'}]}}), encoding='utf-8')
            (root / 'as200.json').write_text(json.dumps({'data': {'prefixes': [
                {'prefix': '198.51.100.0/23'}]}}), encoding='utf-8')
            bin_dir = root / 'bin'
            bin_dir.mkdir()
            curl = bin_dir / 'curl'
            curl.write_text('#!/bin/bash\ncase "$*" in\n'
                            '  *resource=AS100*) cat as100.json ;;\n'
                            '  *resource=AS200*) cat as200.json ;;\n'
                            '  *) exit 22 ;;\nesac\n', encoding='utf-8', newline='\n')
            curl.chmod(0o755)
            python = bin_dir / 'python3'
            python.write_text('#!/bin/bash\nexec "' + Path(sys.executable).as_posix() +
                              '" "$@"\n', encoding='utf-8', newline='\n')
            python.chmod(0o755)
            generated = build_update_script()
            coverage = 'coverage_ok()' + generated.split('coverage_ok()', 1)[1].split(
                'fetch_base()', 1)[0]
            fetch = 'fetch_asns()' + generated.split('fetch_asns()', 1)[1].split(
                'fetch_v6()', 1)[0]
            script = ('set -u -o pipefail\nSMARTR_DIR=smartroute\n'
                      'ASN_DIR="$SMARTR_DIR/asn.d"\nASN_FILE="$SMARTR_DIR/asn_v4.cidr"\n'
                      'MIN_COVERAGE=0.95\nASNS="100 200 300"\n'
                      'log() { echo "$1"; }\n' + coverage + fetch + '\nfetch_asns\n')
            env = {**os.environ, 'PATH': bin_dir.as_posix() + os.pathsep + os.environ.get('PATH', '')}
            proc = subprocess.run(['bash', '-s'], input=script, text=True,
                                  capture_output=True, cwd=root, env=env, check=False)
            as100 = (cache_dir / 'AS100.cidr').read_text(encoding='utf-8')
            as200 = (cache_dir / 'AS200.cidr').read_text(encoding='utf-8')
            as300 = (cache_dir / 'AS300.cidr').read_text(encoding='utf-8')
            merged = (root / 'smartroute' / 'asn_v4.cidr').read_text(encoding='utf-8').splitlines()
            leftovers = list(cache_dir.glob('.AS*'))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(as100, '10.0.0.0/24\n')
        self.assertEqual(as200, '198.51.100.0/23\n')
        self.assertEqual(as300, '203.0.113.0/24\n')
        self.assertEqual(merged, ['10.0.0.0/24', '198.51.100.0/23', '203.0.113.0/24'])
        self.assertEqual(leftovers, [])


class CustomRoutesTransactionTests(unittest.TestCase):
    def _transaction(self, td, direct, forced_exit):
        ssh = FakeSSH()
        SmartRouteManager(ssh).set_custom_routes(direct, forced_exit)
        command = next(cmd for cmd in ssh.commands if cmd.startswith('bash -c '))
        script = shlex.split(command)[2]
        script = (script.replace(SMARTR_DIR, 'smartroute')
                  .replace('/run/smartroute.lock', './smartroute.lock'))
        for path, content in ssh.uploads:
            name = 'upload-own' if path.endswith('/own.cidr') else 'upload-exit'
            local_path = f'./{name}'
            script = script.replace(path, local_path)
            (Path(td) / name).write_text(content, encoding='utf-8')
        return script

    def _env_with_flock(self, td, extra_bin=False):
        bin_dir = Path(td) / 'bin'
        bin_dir.mkdir(exist_ok=True)
        flock = bin_dir / 'flock'
        flock.write_text('#!/bin/bash\nexit 0\n', encoding='utf-8', newline='\n')
        flock.chmod(0o755)
        return {**os.environ, 'PATH': bin_dir.as_posix() + os.pathsep + os.environ.get('PATH', '')}

    def test_custom_routes_are_atomically_replaced_with_timestamped_backups(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            directory = root / 'smartroute'
            directory.mkdir()
            (directory / 'own.cidr').write_text('10.0.0.0/8\n', encoding='utf-8')
            (directory / 'exit.cidr').write_text('172.16.0.0/12\n', encoding='utf-8')
            script = self._transaction(td, ['192.0.2.0/24'], ['198.51.100.0/24'])
            proc = subprocess.run(['bash', '-c', script], cwd=root,
                                  env=self._env_with_flock(td), text=True,
                                  capture_output=True, check=False)
            own = (directory / 'own.cidr').read_text(encoding='utf-8')
            forced = (directory / 'exit.cidr').read_text(encoding='utf-8')
            backups = list(directory.glob('own.cidr.bak.*')) + list(directory.glob('exit.cidr.bak.*'))
            stages = list(directory.glob('.own.*')) + list(directory.glob('.exit.*'))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual((own, forced), ('192.0.2.0/24\n', '198.51.100.0/24\n'))
        self.assertEqual(len(backups), 2)
        self.assertEqual(stages, [])

    def test_second_atomic_move_failure_rolls_back_first_file(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            directory = root / 'smartroute'
            directory.mkdir()
            (directory / 'own.cidr').write_text('10.0.0.0/8\n', encoding='utf-8')
            (directory / 'exit.cidr').write_text('172.16.0.0/12\n', encoding='utf-8')
            script = self._transaction(td, ['192.0.2.0/24'], ['198.51.100.0/24'])
            env = self._env_with_flock(td)
            mv = root / 'bin' / 'mv'
            mv.write_text('#!/bin/bash\nif [ "${!#}" = "smartroute/exit.cidr" ]; then exit 1; fi\n'
                          f'exec {shlex.quote(shutil.which("mv"))} "$@"\n', encoding='utf-8', newline='\n')
            mv.chmod(0o755)
            proc = subprocess.run(['bash', '-c', script], cwd=root, env=env,
                                  text=True, capture_output=True, check=False)
            own = (directory / 'own.cidr').read_text(encoding='utf-8')
            forced = (directory / 'exit.cidr').read_text(encoding='utf-8')
            stages = list(directory.glob('.own.*')) + list(directory.glob('.exit.*'))
        self.assertEqual(proc.returncode, 1)
        self.assertEqual((own, forced), ('10.0.0.0/8\n', '172.16.0.0/12\n'))
        self.assertEqual(stages, [])


class RemoveScriptExecutionTests(unittest.TestCase):
    def _setup(self, td):
        root = Path(td)
        markers = root / 'smartroute' / 'instances'
        markers.mkdir(parents=True)
        (markers / 'c1').write_text('200\n', encoding='utf-8')
        bin_dir = root / 'bin'
        bin_dir.mkdir()
        docker = bin_dir / 'docker'
        docker.write_text('#!/bin/bash\nif [ "$1" = ps ]; then\n'
                          '  [ "${DOCKER_PS_FAIL:-0}" != 1 ] || exit 1\n'
                          '  printf "%s\\n" "${DOCKER_NAMES:-c1}"\n'
                          'elif [ "$1" = exec ]; then\n'
                          '  cat >/dev/null; exit "${DOCKER_EXEC_RC:-0}"\n'
                          'fi\nexit 0\n', encoding='utf-8', newline='\n')
        docker.chmod(0o755)
        systemctl = bin_dir / 'systemctl'
        systemctl.write_text('#!/bin/bash\nexit 0\n', encoding='utf-8', newline='\n')
        systemctl.chmod(0o755)
        script = (build_remove_script().replace(SMARTR_DIR, 'smartroute')
                  .replace('/etc/systemd/system/', ''))
        env = {**os.environ, 'PATH': bin_dir.as_posix() + os.pathsep + os.environ.get('PATH', '')}
        return root, markers, script, env

    def test_docker_ps_error_keeps_markers_and_files(self):
        with tempfile.TemporaryDirectory() as td:
            root, markers, script, env = self._setup(td)
            proc = subprocess.run(['bash', '-s'], input=script, text=True,
                                  capture_output=True, cwd=root,
                                  env={**env, 'DOCKER_PS_FAIL': '1'}, check=False)
            marker_exists = (markers / 'c1').exists()
            directory_exists = (root / 'smartroute').exists()
        self.assertEqual(proc.returncode, 1)
        self.assertIn('docker ps failed', proc.stdout)
        self.assertIn('markers kept, retry uninstall', proc.stdout)
        self.assertTrue(marker_exists)
        self.assertTrue(directory_exists)

    def test_docker_exec_real_exit_code_is_preserved_and_cleanup_stops(self):
        with tempfile.TemporaryDirectory() as td:
            root, markers, script, env = self._setup(td)
            proc = subprocess.run(['bash', '-s'], input=script, text=True,
                                  capture_output=True, cwd=root,
                                  env={**env, 'DOCKER_EXEC_RC': '7'}, check=False)
            marker_exists = (markers / 'c1').exists()
        self.assertEqual(proc.returncode, 1)
        self.assertIn('cleanup of c1 failed (exit 7)', proc.stdout)
        self.assertTrue(marker_exists)

    def test_absent_container_is_skipped(self):
        with tempfile.TemporaryDirectory() as td:
            root, markers, script, env = self._setup(td)
            proc = subprocess.run(['bash', '-s'], input=script, text=True,
                                  capture_output=True, cwd=root,
                                  env={**env, 'DOCKER_NAMES': 'other'}, check=False)
            marker_exists = (markers / 'c1').exists()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn('smartroute: removed', proc.stdout)
        self.assertFalse(marker_exists)


class UpdaterTransactionTests(unittest.TestCase):
    def _transaction(self, td):
        ssh = FakeSSH(updater_state='outdated', updater_owner='panel')
        SmartRouteManager(ssh).ensure_updater()
        command = next(cmd for cmd in ssh.commands if 'bash -n' in cmd)
        script = shlex.split(command)[2]
        script = (script.replace(SMARTR_BIN, './smartroute-update.sh')
                  .replace(SMARTR_DIR, 'smartroute')
                  .replace('/run/smartroute.lock', './smartroute.lock')
                  .replace('/tmp/_smartr_update.sh', './upload-update'))
        root = Path(td)
        (root / 'smartroute').mkdir()
        (root / 'smartroute-update.sh').write_text('#!/bin/bash\necho old\n', encoding='utf-8')
        (root / 'smartroute-update.sh').chmod(0o755)
        bin_dir = root / 'bin'
        bin_dir.mkdir()
        flock = bin_dir / 'flock'
        flock.write_text('#!/bin/bash\nexit 0\n', encoding='utf-8', newline='\n')
        flock.chmod(0o755)
        env = {**os.environ, 'PATH': bin_dir.as_posix() + os.pathsep + os.environ.get('PATH', '')}
        return root, script, env

    def test_updater_is_syntax_checked_backed_up_atomically_moved_and_run(self):
        with tempfile.TemporaryDirectory() as td:
            root, script, env = self._transaction(td)
            (root / 'upload-update').write_text('#!/bin/bash\necho updated\n', encoding='utf-8')
            proc = subprocess.run(['bash', '-c', script], cwd=root, env=env,
                                  text=True, capture_output=True, check=False)
            installed = (root / 'smartroute-update.sh').read_text(encoding='utf-8')
            backups = list(root.glob('smartroute-update.sh.bak.*'))
            backup_text = backups[0].read_text(encoding='utf-8') if backups else ''
            stages = list(root.glob('.smartroute-update.*'))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn('updated', proc.stdout)
        self.assertEqual(installed, '#!/bin/bash\necho updated\n')
        self.assertEqual(len(backups), 1)
        self.assertEqual(backup_text, '#!/bin/bash\necho old\n')
        self.assertEqual(stages, [])

    def test_invalid_candidate_never_replaces_or_runs_updater(self):
        with tempfile.TemporaryDirectory() as td:
            root, script, env = self._transaction(td)
            (root / 'upload-update').write_text('if then\n', encoding='utf-8')
            proc = subprocess.run(['bash', '-c', script], cwd=root, env=env,
                                  text=True, capture_output=True, check=False)
            installed = (root / 'smartroute-update.sh').read_text(encoding='utf-8')
            backups = list(root.glob('smartroute-update.sh.bak.*'))
            stages = list(root.glob('.smartroute-update.*'))
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(installed, '#!/bin/bash\necho old\n')
        self.assertEqual(backups, [])
        self.assertEqual(stages, [])


class MixedCidrAndPluginParamsTests(unittest.TestCase):
    def test_mixed_parser_keeps_ipv4_and_skips_ipv6(self):
        nets = parse_mixed_cidr_text(
            '192.0.2.0/24\n2001:db8::/32\n# comment\n'
            '198.51.100.0/24\n203.0.113.0/24, 198.18.0.0/15\n')
        self.assertEqual([str(n) for n in nets],
                         ['192.0.2.0/24', '198.51.100.0/24',
                          '203.0.113.0/24'])

    def test_mixed_parser_rejects_garbage_and_bad_prefix(self):
        for text in ('<html>error</html>', '192.0.2.0/33', 'not-a-cidr'):
            with self.subTest(text=text):
                with self.assertRaises(ValueError):
                    parse_mixed_cidr_text(text)

    def test_registry_has_optional_mixed_sources(self):
        by_name = {entry['name']: entry for entry in REGISTRY_SOURCES}
        expected = {
            'mihomo-ru-direct': (
                'Davoyan/mihomo-rule-sets/main/ip-for-ru/lists/ips-for-ru.lst'),
            'roscomvpn-geoip-direct': (
                'hydraponique/roscomvpn-geoip/release/text/direct.txt'),
        }
        for name, url_part in expected.items():
            with self.subTest(name=name):
                entry = by_name[name]
                self.assertFalse(entry['required'])
                self.assertEqual(entry['kind'], 'cidr-lines-mixed')
                self.assertIn(url_part, entry['urls'][0])

    def test_source_parse_dispatch_for_mixed_kind(self):
        nets = source_parse('cidr-lines-mixed',
                            '2001:db8::/32\n192.0.2.0/24\n')
        self.assertEqual([str(n) for n in nets], ['192.0.2.0/24'])

    def test_embedded_aggregator_parses_mixed_kind(self):
        with tempfile.TemporaryDirectory() as td:
            prog = Path(td) / 'aggregate.py'
            prog.write_text(build_aggregate_py(), encoding='utf-8')
            sample = Path(td) / 'mixed.lst'
            sample.write_text('2001:db8::/32\n192.0.2.0/24\n',
                              encoding='utf-8')
            proc = subprocess.run(
                [sys.executable, prog.as_posix(), '--parse',
                 'cidr-lines-mixed', sample.as_posix()],
                capture_output=True, text=True, check=False)
            garbage = Path(td) / 'garbage.txt'
            garbage.write_text('<html>not a list</html>\n', encoding='utf-8')
            bad = subprocess.run(
                [sys.executable, prog.as_posix(), '--parse',
                 'cidr-lines-mixed', garbage.as_posix()],
                capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn('192.0.2.0/24', proc.stdout)
        self.assertNotIn('2001:db8', proc.stdout)
        self.assertNotEqual(bad.returncode, 0)

    def test_plugin_params_expose_versions_sources_and_history(self):
        params = plugin_params()
        self.assertEqual(params['version'], SMARTR_SCRIPT_VERSION)
        self.assertEqual(params['version'], 11)
        self.assertEqual(params['aggregator_version'], SMARTR_AGG_VERSION)
        self.assertEqual(params['aggregator_version'], 5)
        names = [row['name'] for row in params['sources']]
        for name in ('Davoyan/mihomo-rule-sets',
                     'hydraponique/roscomvpn-geoip',
                     'kyoresuas/ru-direct', 'tolkonepiu/ru-ipranges',
                     'hydraponique/countrydb', 'sapics/ip-location-db',
                     'ipverse/country-ip-blocks',
                     'herrbischoff/country-ip-blocks', 'RIPE NCC', 'ipdeny.com',
                     'bgp.tools'):
            self.assertIn(name, names)
        self.assertEqual(len(params['sources']), len(SMARTR_PLUGIN_SOURCES))
        history = params['changelog']
        self.assertEqual(history[0]['version'], 11)
        self.assertEqual(history[0]['aggregator_version'], 5)
        self.assertEqual(len(history), len(SMARTR_PLUGIN_CHANGELOG))
        self.assertIn('smartroute_changelog_11_1', history[0]['changes'])
        for row in params['sources']:
            self.assertTrue(row['note_key'].startswith('smartroute_source_'))
            self.assertTrue(row['url'].startswith('https://'))

    def test_aggregate_payload_contains_new_sources_and_version(self):
        payload = build_aggregate_py()
        self.assertIn('AGG_VERSION = 5', payload)
        self.assertIn('mihomo-ru-direct', payload)
        self.assertIn('roscomvpn-geoip-direct', payload)
        self.assertIn('cidr-lines-mixed', payload)


if __name__ == '__main__':
    unittest.main()
