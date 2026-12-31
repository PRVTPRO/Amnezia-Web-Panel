"""Selective IPv4 WARP layer for Smart Route: validation, script builders
and the SSH-bound manager. No network or root access is required.

Fixture addresess come only from documentation ranges so the tests never
name a real host; the fake SSH serves canned container output.
"""

import ipaddress
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile
import unittest

from managers import smartroute_warp as sw


DOC_NET_A = '192.0.2.0/24'
DOC_NET_B = '198.51.100.0/24'
DOC_NET_C = '203.0.113.0/24'
FIXTURE_DNS = '198.51.100.53'
FIXTURE_AWG_SUBNET = '10.8.0.1/24'


def inspect_text(**overrides):
    values = {
        'PROFILE': '1',
        'WADDR': '172.16.0.2/32',
        'EXIT_CONF': '1',
        'EXIT_IF': 'up',
        'THROWS': '5',
        'SMART_RULE': '1',
        'SMART_DISABLED': '0',
        'FULL_WARP': '0',
        'SUBNET': FIXTURE_AWG_SUBNET,
        'BACKEND': 'kernel',
        'IF': 'down',
    }
    values.update(overrides)
    return ''.join(f'SRWARP_{key}={value}\n' for key, value in values.items())


def script_of(command):
    """Extract the container script from the recorded docker exec command."""
    parts = shlex.split(command)
    if (len(parts) != 7 or parts[:2] != ['docker', 'exec']
            or parts[2] != '-i' or parts[4:6] != ['bash', '-c']):
        raise AssertionError(f'not a container script command: {command!r}')
    return parts[6]


def script_kind(script):
    for line in script.splitlines():
        if not line.strip():
            continue
        if line.startswith('# smartroute-warp: '):
            return line.split(': ', 1)[1]
        break
    return ''


def wanted_cidrs(script):
    start = "<<'__SRWARP_WANT__'\n"
    block = script.split(start, 1)[1].split('__SRWARP_WANT__\n', 1)[0]
    return [line.strip() for line in block.splitlines() if line.strip()]


def sample_domains(script):
    start = "<<'__SRWARP_DOMAINS__'\n"
    block = script.split(start, 1)[1].split('__SRWARP_DOMAINS__\n', 1)[0]
    return [line.strip() for line in block.splitlines() if line.strip()]


class FakeSSH:
    def __init__(self):
        self.commands = []
        self.timeouts = []
        self.inspect_text = inspect_text()
        self.inspect_rc = 0
        self.apply_text = (
            'SRWARP_OK=1\n'
            'SRWARP_EGRESS=203.0.113.7\n'
            'SRWARP_REUSED=1\n'
            'SRWARP_ROUTES=1\n'
        )
        self.apply_rc = 0
        self.clear_text = 'SRWARP_CLEARED=1\n'
        self.clear_rc = 0
        self.sample_text = ''
        self.sample_rc = 0
        self.raise_on_command = False
        self.raise_kinds = set()

    def run_sudo_command(self, command, timeout=60):
        self.commands.append(command)
        self.timeouts.append(timeout)
        script = script_of(command)
        kind = script_kind(script)
        if self.raise_on_command or kind in self.raise_kinds:
            raise RuntimeError('ssh transport down')
        if kind == 'inspect':
            return self.inspect_text, '', self.inspect_rc
        if kind == 'apply':
            return self.apply_text, '', self.apply_rc
        if kind == 'clear':
            return self.clear_text, '', self.clear_rc
        if kind == 'sample':
            return self.sample_text, '', self.sample_rc
        return '', '', 0

    def scripts(self, kind=None):
        result = []
        for command in self.commands:
            script = script_of(command)
            if kind is None or script_kind(script) == kind:
                result.append(script)
        return result


class FakeAWG:
    def __init__(self, ssh, container='amnezia-awg',
                 config_path='/opt/amnezia/awg/awg0.conf',
                 resolve_config=True):
        self.ssh = ssh
        self.container = container
        self.config_path = config_path
        if resolve_config:
            self._resolve_config_path = self._resolve

    def _resolve(self, protocol):
        return self.config_path

    def _config_path(self, protocol):
        return self.config_path

    def _container_name(self, protocol):
        return self.container


class PureValidationTests(unittest.TestCase):
    def test_constants_and_owned_names(self):
        self.assertEqual(sw.SRWARP_IF, 'srwarp0')
        self.assertEqual(sw.SRWARP_TABLE, 211)
        self.assertEqual(sw.SRWARP_PROBE_TABLE, 212)
        self.assertEqual(sw.SRWARP_LOCK, '/tmp/smartroute-warp.lock')
        self.assertEqual(sw.SRWARP_PROFILE_MARKER,
                         '/tmp/smartroute-warp.conf.sha256')
        self.assertEqual(sw.SRWARP_EXIT_IF, 'exit0')
        self.assertEqual(sw.SRWARP_EXIT_CONF, '/opt/amnezia/awg/exit/exit0.conf')
        self.assertEqual(sw.SRWARP_PREF_FIRST, 201)
        self.assertEqual(sw.SRWARP_PREF_LAST, 209)
        self.assertIn('awg_legacy', sw.SRWARP_SUPPORTED_PROTOCOLS)

    def test_cidrs_are_collapsed_and_direct_dns_is_carved_out(self):
        self.assertEqual(
            sw.normalize_warp_cidrs([DOC_NET_A, '192.0.2.0/25', '  ',
                                     '# comment']),
            [DOC_NET_A])
        carved = sw.normalize_warp_cidrs(['198.51.100.0/30'],
                                         '198.51.100.1')
        self.assertEqual(carved, ['198.51.100.0/32', '198.51.100.2/31'])
        dns = ipaddress.ip_address('198.51.100.1')
        for cidr in carved:
            self.assertNotIn(dns, ipaddress.ip_network(cidr))
        broad = sw.normalize_warp_cidrs([DOC_NET_B], FIXTURE_DNS)
        dns = ipaddress.ip_address(FIXTURE_DNS)
        self.assertTrue(broad)
        self.assertFalse(any(dns in ipaddress.ip_network(cidr)
                             for cidr in broad))

    def test_cidrs_reject_ipv6_wide_local_and_special_networks(self):
        for bad in ('2001:db8::/32', '203.0.113.0/7', '0.0.0.0/0',
                    '10.0.0.0/8', '127.0.0.0/8', '169.254.0.0/16',
                    '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10',
                    '192.0.0.0/24', '198.18.0.0/15', '224.0.0.0/4',
                    '240.0.0.0/4', 'not-a-cidr'):
            with self.subTest(cidr=bad):
                with self.assertRaises(ValueError):
                    sw.normalize_warp_cidrs([bad])
        with self.assertRaises(ValueError):
            sw.normalize_warp_cidrs([DOC_NET_A], 'not-an-ip')

    def test_domain_normalization_is_defense_in_depth(self):
        self.assertEqual(sw.normalize_domain(' Shop.Example.COM. '),
                         'shop.example.com')
        self.assertEqual(sw.normalize_domain('one.example.'),
                         'one.example')
        for bad in ('', 'localhost', 'single', 'https://one.example/',
                    'one.example/path', 'one.example:443', 'user@one.example',
                    'one.example?x=1', 'one.example#frag', 'a_b.example',
                    'one..example', 'one.123',
                    'one._bad.example', 'one.local', 'one.internal',
                    'one.invalid', 'one.arpa', 'one.example;rm -rf /',
                    'one .example', 'one.example\nsecond.example',
                    'täst.example', '192.0.2.1'):
            with self.subTest(domain=bad):
                self.assertEqual(sw.normalize_domain(bad), '')

    def test_domain_list_is_deduplicated_and_bounded(self):
        domains = ['ONE.example', 'one.example.', 'two.example',
                   'bad;id', 'three.example', 'four.example', 'five.example',
                   'six.example', 'seven.example', 'eight.example',
                   'nine.example']
        clean = sw.normalize_domains(domains)
        self.assertEqual(clean[:4], ['one.example', 'two.example',
                                     'three.example', 'four.example'])
        self.assertEqual(len(clean), sw.SRWARP_SAMPLE_MAX_DOMAINS)
        self.assertNotIn('bad;id', clean)
        self.assertNotIn('nine.example', clean)

    def test_public_ipv4_filter(self):
        for good in ('192.0.2.1', '198.51.100.5', '203.0.113.7'):
            self.assertTrue(sw.is_public_ipv4(good), good)
        for bad in ('0.0.0.0', '10.0.0.1', '100.64.0.1', '127.0.0.1',
                    '169.254.1.1', '172.16.0.1', '192.0.0.1',
                    '192.168.1.1', '198.18.0.1', '224.0.0.1',
                    '240.0.0.1', '255.255.255.255', '2001:db8::1', '',
                    'not-an-ip'):
            self.assertFalse(sw.is_public_ipv4(bad), bad)

    def test_protocol_validation(self):
        self.assertTrue(sw._protocol_supported('awg'))
        self.assertTrue(sw._protocol_supported('awg2'))
        self.assertTrue(sw._protocol_supported('awg3'))
        self.assertTrue(sw._protocol_supported('awg_legacy'))
        self.assertTrue(sw._protocol_supported('awg__2'))
        self.assertFalse(sw._protocol_supported('xray'))
        self.assertFalse(sw._protocol_supported('../awg'))
        self.assertFalse(sw._protocol_supported('awg/bad'))
        for bad in ('xray', '../awg'):
            with self.assertRaises(ValueError):
                sw.build_inspect_script(bad)


class InspectScriptTests(unittest.TestCase):
    def test_inspect_is_read_only_and_checks_live_state(self):
        script = sw.build_inspect_script('awg')
        proc = subprocess.run(['bash', '-n'], input=script, text=True,
                              capture_output=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn('/opt/amnezia/awg/warp/awg/warp0.conf', script)
        self.assertIn('/opt/amnezia/awg/exit/exit0.conf', script)
        self.assertIn('[ -f "$EXIT_CONF" ]', script)
        self.assertIn('_link_is_up "$EXIT_IF"', script)
        self.assertIn('table 200', script)
        self.assertIn('$1=="throw"', script)
        self.assertIn("'^200:.*lookup 200'", script)
        self.assertIn('/tmp/smartroute.disabled', script)
        self.assertIn('FULL_MARKER', script)
        self.assertIn('table 210', script)
        self.assertIn('Table[[:space:]]*=[[:space:]]*off', script)
        self.assertIn('AllowedIPs[[:space:]]*=[[:space:]]*0\\.0\\.0\\.0/0',
                      script)
        self.assertIn('DNS[[:space:]]*=', script)
        self.assertNotRegex(script, r'ip -6')
        self.assertNotIn('iptables', script)
        self.assertNotRegex(script, r'\btouch\b|\brm\b|\btee\b')
        self.assertNotRegex(
            script, r'ip(?: -4)? (?:link|route|rule) (?:add|del|replace|flush|set)')

    def test_inspect_accepts_a_special_exit_profile(self):
        path = sw.special_exit_profile_path('awg3')
        self.assertEqual(path, '/opt/amnezia/awg/warp/awg3/special-exit.conf')
        script = sw.build_inspect_script('awg3', profile_path=path)
        self.assertIn('WCONF=' + shlex.quote(path), script)
        self.assertNotIn('/warp0.conf', script)
        proc = subprocess.run(['bash', '-n'], input=script, text=True,
                              capture_output=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_inspect_legacy_uses_wg0_paths(self):
        script = sw.build_inspect_script(
            'awg_legacy', '/opt/amnezia/awg/wg0.conf', 'wg0')
        self.assertIn('/opt/amnezia/awg/warp/awg_legacy/warp0.conf', script)
        self.assertIn('CLIENT_IF=wg0', script)
        proc = subprocess.run(['bash', '-n'], input=script, text=True,
                              capture_output=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_inspect_rejects_unsafe_arguments(self):
        with self.assertRaises(ValueError):
            sw.build_inspect_script('awg', '/opt/../awg0.conf', 'awg0')
        with self.assertRaises(ValueError):
            sw.build_inspect_script('awg', '/opt/awg0.conf', 'bad;iface')

    def test_parse_inspect_output(self):
        parsed = sw.parse_inspect_output(inspect_text())
        self.assertTrue(parsed['profile'])
        self.assertEqual(parsed['waddr'], '172.16.0.2/32')
        self.assertTrue(parsed['exit_conf'])
        self.assertTrue(parsed['exit_if_up'])
        self.assertEqual(parsed['throws'], 5)
        self.assertTrue(parsed['smart_rule'])
        self.assertFalse(parsed['smart_disabled'])
        self.assertFalse(parsed['full_warp'])
        self.assertEqual(parsed['backend'], 'kernel')
        self.assertFalse(parsed['iface_up'])

        broken = sw.parse_inspect_output(inspect_text(PROFILE='0'))
        self.assertFalse(broken['profile'])
        invalid_addr = sw.parse_inspect_output(
            inspect_text(WADDR='0.0.0.0/0'))
        self.assertFalse(invalid_addr['profile'])
        self.assertEqual(invalid_addr['waddr'], '')
        no_backend = sw.parse_inspect_output(
            inspect_text(BACKEND='', EXIT_IF='down', IF='up'))
        self.assertEqual(no_backend['backend'], 'down')
        self.assertFalse(no_backend['exit_if_up'])
        self.assertTrue(no_backend['iface_up'])


class ClearScriptTests(unittest.TestCase):
    def test_clear_script_is_scoped_to_own_layer(self):
        script = sw.build_clear_script()
        proc = subprocess.run(['bash', '-n'], input=script, text=True,
                              capture_output=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn('exec 9>/tmp/smartroute-warp.lock', script)
        self.assertIn('TABLE=211', script)
        self.assertIn('PROBE_TABLE=212', script)
        self.assertIn('_del_table_rules "$TABLE"', script)
        self.assertIn('_del_table_rules "$PROBE_TABLE"', script)
        self.assertIn('_own_ipt delete', script)
        self.assertIn('_own_ipt_left', script)
        self.assertIn('--comment "$ALIAS"', script)
        self.assertIn('ip -4 route flush table "$TABLE"', script)
        self.assertIn('ip -4 route flush table "$PROBE_TABLE"', script)
        self.assertIn('ip link del "$IF"', script)
        self.assertIn('iptables -w -t "$table" -S "$chain"', script)
        self.assertNotIn('_del_own_ipt', script)
        self.assertNotIn('--line-numbers', script)
        self.assertNotIn('sort -rn', script)
        self.assertNotIn('_del_ipt_rules_by_iface', script)
        self.assertNotIn('warp0.conf', script)
        self.assertNotIn('/opt/amnezia/awg/warp', script)
        self.assertNotIn('table 200', script)
        self.assertNotIn('ip -6', script)
        self.assertNotRegex(script, r'iptables(?! -w)[^\n]*-[FX]\b')
        self.assertNotRegex(script, r'ip -4 rule add|ip -4 route add')
        self.assertIn('_derive_ctx', script)
        self.assertIn('_verify_clean', script)
        self.assertIn('fail interface_left', script)
        self.assertIn('fail rule_left', script)
        self.assertIn('fail route_left', script)
        self.assertIn('fail iptables_left', script)
        self.assertLess(script.index('_verify_clean'), script.index(
            'echo "SRWARP_CLEARED=1"'))
        self.assertIn('conntrack -D -s "$SUBNET" -d "$pfx"', script)

    def test_clear_script_rejects_unsafe_context(self):
        with self.assertRaises(ValueError):
            sw.build_clear_script(client_iface='bad;iface')
        with self.assertRaises(ValueError):
            sw.build_clear_script(subnet='not-a-subnet')

    def test_clear_rejects_unsafe_interface(self):
        with self.assertRaises(ValueError):
            sw.build_clear_script('bad;iface')

    def test_remove_profile_is_one_locked_transaction(self):
        script = sw.build_clear_script(remove_profile=True, protocol='awg')
        self.assertIn('exec 9>/tmp/smartroute-warp.lock', script)
        self.assertIn('rm -rf -- /opt/amnezia/awg/warp/awg', script)
        self.assertIn('rm -f -- /opt/amnezia/awg/warp-link-awg', script)
        self.assertLess(script.index('flock -n 9'), script.index('rm -rf --'))
        self.assertLess(script.index('_verify_clean'), script.index('rm -rf --'))
        with self.assertRaises(ValueError):
            sw.build_clear_script(remove_profile=True, protocol='')
        with self.assertRaises(ValueError):
            sw.build_clear_script(remove_profile=True, protocol='../awg')

    def test_iptables_cleanup_is_exact_and_comment_tagged(self):
        script = sw.build_clear_script()
        self.assertIn('--comment (\\"?)$ALIAS(\\"?)([[:space:]]|$)', script)
        self.assertIn('iptables -w -t "$table" -S "$chain"', script)
        self.assertIn('-m comment --comment "$ALIAS"', script)
        self.assertIn('iptables -w -t mangle -D FORWARD -o "$IF"', script)
        self.assertIn('_delete_tagged_ipt filter FORWARD', script)
        self.assertIn('--comment (\\"?)$ALIAS(\\"?)([[:space:]]|$)', script)
        self.assertIn('line=${line//', script)
        self.assertNotIn('_del_ipt_line', script)
        self.assertNotIn('--line-numbers', script)


class ApplyScriptTests(unittest.TestCase):
    def _script(self, **kwargs):
        params = {
            'protocol': 'awg',
            'config_path': '/opt/amnezia/awg/awg0.conf',
            'client_iface': 'awg0',
            'subnet': FIXTURE_AWG_SUBNET,
            'cidrs': [DOC_NET_B],
            'backend': 'kernel',
        }
        params.update(kwargs)
        return sw.build_apply_script(**params)

    def test_apply_script_syntax_and_placeholders(self):
        for protocol, path, iface, backend in (
                ('awg', '/opt/amnezia/awg/awg0.conf', 'awg0', 'kernel'),
                ('awg2', '/opt/amnezia/awg/awg0.conf', 'awg0', 'userspace'),
                ('awg3', '/opt/amnezia/awg/awg0.conf', 'awg0', 'down'),
                ('awg_legacy', '/opt/amnezia/awg/wg0.conf', 'wg0', 'kernel')):
            with self.subTest(protocol=protocol):
                script = self._script(
                    protocol=protocol, config_path=path, client_iface=iface,
                    backend=backend)
                placeholders = set(re.findall(r'__[A-Z0-9_]+__', script))
                self.assertEqual(placeholders, {'__SRWARP_WANT__'})
                proc = subprocess.run(['bash', '-n'], input=script, text=True,
                                      capture_output=True, check=False)
                self.assertEqual(proc.returncode, 0,
                                 proc.stdout + proc.stderr)
        empty = self._script(cidrs=[])
        proc = subprocess.run(['bash', '-n'], input=empty, text=True,
                              capture_output=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_apply_accepts_a_special_exit_profile(self):
        path = sw.special_exit_profile_path('awg3')
        script = self._script(protocol='awg3', profile_path=path)
        self.assertIn('WCONF=' + shlex.quote(path), script)
        self.assertNotIn('/warp0.conf', script)
        proc = subprocess.run(['bash', '-n'], input=script, text=True,
                              capture_output=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_apply_rejects_unsafe_or_invalid_arguments(self):
        with self.assertRaises(ValueError):
            self._script(client_iface='bad;iface')
        with self.assertRaises(ValueError):
            self._script(config_path='/opt/../awg0.conf')
        with self.assertRaises(ValueError):
            self._script(subnet='not-a-subnet')
        with self.assertRaises(ValueError):
            self._script(cidrs=['10.0.0.0/8'])
        with self.assertRaises(ValueError):
            self._script(cidrs=['2001:db8::/32'])
        # Unknown backend falls back to the safe auto-detection path.
        script = self._script(backend='weird')
        self.assertIn('BACKEND=down', script)

    def test_lock_and_prereq_checks_precede_changes(self):
        script = self._script()
        self.assertIn('exec 9>/tmp/smartroute-warp.lock', script)
        self.assertIn('flock -n 9', script)
        self.assertLess(script.index('exec 9>/tmp/smartroute-warp.lock'),
                        script.index('TOUCHED=1'))
        self.assertIn('[ -f "$EXIT_CONF" ] || fail exit_link_missing', script)
        self.assertNotIn('exit_link_down', script)
        self.assertNotIn('_link_is_up', script)
        self.assertIn('table 200', script)
        self.assertIn('$1=="throw"', script)
        self.assertIn("'^200:.*lookup 200'", script)
        self.assertIn('/tmp/smartroute.disabled', script)
        self.assertIn('FULL_MARKER', script)
        self.assertIn('warp0', script)
        self.assertIn('table 210', script)
        self.assertGreaterEqual(len(re.findall(r'\n\s*check_prereqs\n', script)), 2)
        rule_add = script.index(
            'ip -4 rule add pref "$P211" from "$SUBNET" iif "$CLIENT_IF" '
            'lookup "$TABLE"')
        self.assertIn('  check_prereqs\n  ip -4 rule add pref "$P211"',
                      script)
        self.assertIn('_clear_layer >/dev/null 2>&1 || true', script)

    def test_client_and_probe_routing_are_separate(self):
        script = self._script()
        self.assertIn(
            'ip -4 rule add pref "$P211" from "$SUBNET" iif "$CLIENT_IF" '
            'lookup "$TABLE"', script)
        self.assertIn(
            'ip -4 rule add pref "$P212" oif "$IF" lookup "$PROBE_TABLE"',
            script)
        self.assertIn(
            'ip -4 route replace default dev "$IF" metric 100 '
            'table "$PROBE_TABLE"', script)
        self.assertNotRegex(
            script, r'route (?:add|replace) (?:default|blackhole).*table "\$TABLE"')
        self.assertNotIn('lookup "$TABLE" oif', script)
        self.assertIn('_pick_pref', script)
        # The free slot is chosen inside 201..209, never below Smart Route's 200.
        self.assertIn('[ "$1" -ge 201 ] && [ "$1" -le 209 ]', script)
        self.assertIn('for p in 209 208 201 202 203 204 205 206 207; do', script)
        self.assertIn('iif "$CLIENT_IF"', script)
        for line in script.splitlines():
            if 'rule add' in line and 'from "$SUBNET"' in line:
                self.assertIn('iif "$CLIENT_IF"', line)
                self.assertIn('lookup "$TABLE"', line)

    def test_table_211_has_only_specific_routes_and_no_default_or_blackhole(self):
        script = self._script(cidrs=[DOC_NET_B, DOC_NET_C])
        self.assertEqual(wanted_cidrs(script), [DOC_NET_B, DOC_NET_C])
        self.assertIn(
            'print "route replace "$1" dev "ifc" table "tbl}', script)
        self.assertIn('$1=="default" || $1=="blackhole" || $1=="unreachable" '
                      '|| $1=="prohibit"', script)
        self.assertIn('ip -4 route flush table "$TABLE"', script)
        self.assertIn('BAD_AFTER', script)
        self.assertNotRegex(
            script, r'route replace (?:default|blackhole)[^\n]*table "\$TABLE"')

    def test_direct_dns_is_excluded_even_inside_broad_prefix(self):
        script = self._script(cidrs=[DOC_NET_B], backend='kernel')
        script = sw.build_apply_script(
            'awg', '/opt/amnezia/awg/awg0.conf', 'awg0', FIXTURE_AWG_SUBNET,
            [DOC_NET_B], backend='kernel')
        # Manager validation carves the resolver out before the script is built;
        # the generator itself only sees the resulting list.
        expected = sw.normalize_warp_cidrs([DOC_NET_B], FIXTURE_DNS)
        script = sw.build_apply_script(
            'awg', '/opt/amnezia/awg/awg0.conf', 'awg0', FIXTURE_AWG_SUBNET,
            expected, backend='kernel')
        self.assertEqual(wanted_cidrs(script), expected)
        dns = ipaddress.ip_address(FIXTURE_DNS)
        self.assertFalse(any(dns in ipaddress.ip_network(cidr)
                             for cidr in wanted_cidrs(script)))
        self.assertNotIn(FIXTURE_DNS + '/32', script)

    def test_nat_mss_and_rp_filter_are_scoped_to_srwarp0(self):
        script = self._script()
        self.assertIn(
            'sysctl -w "net.ipv4.conf.${IF}.rp_filter=2"', script)
        self.assertIn(
            'sysctl -w "net.ipv4.conf.${IF}.ignore_routes_with_linkdown=1"',
            script)
        self.assertNotIn('conf.all.ignore_routes_with_linkdown', script)
        self.assertNotIn('conf.default.ignore_routes_with_linkdown', script)
        self.assertIn('iptables -w -t "$tbl" -C "$@"', script)
        self.assertIn(
            'x_ipt_add filter FORWARD -i "$CLIENT_IF" -o "$IF" -s "$SUBNET" '
            '-m comment --comment "$ALIAS" -j ACCEPT', script)
        self.assertIn(
            'x_ipt_add nat POSTROUTING -s "$SUBNET" -o "$IF" '
            '-m comment --comment "$ALIAS" -j MASQUERADE', script)
        self.assertIn(
            'x_ipt_add mangle FORWARD -o "$IF" -p tcp --tcp-flags SYN,RST SYN '
            '-m comment --comment "$ALIAS" -j TCPMSS --clamp-mss-to-pmtu',
            script)
        self.assertIn(
            'x_ipt_add mangle FORWARD -i "$IF" -p tcp --tcp-flags SYN,RST SYN '
            '-m comment --comment "$ALIAS" -j TCPMSS --clamp-mss-to-pmtu',
            script)
        for line in script.splitlines():
            if 'x_ipt_add' in line and not line.startswith('x_ipt_add()'):
                self.assertIn('"$IF"', line)

    def test_script_never_touches_200_main_ipv6_dns_or_full_warp(self):
        script = self._script()
        self.assertNotIn('ip -6', script)
        self.assertNotIn('resolv.conf', script)
        self.assertNotRegex(script, r'route (?:add|replace|del|flush) [^\n]*table 200')
        self.assertNotRegex(script, r'rule (?:add|del) (?:pref )?200\b')
        self.assertNotRegex(script, r'ip link (?:add|del|set) [^\n]*warp0\b')
        self.assertNotRegex(script, r'ip -4 route (?:add|replace|del|flush) '
                                    r'[^\n]*table main')
        self.assertIn('if ip link show warp0 >/dev/null 2>&1 \\\n', script)
        self.assertNotIn('[ -f "$FULL_MARKER" ] || ip link show warp0', script)
        self.assertNotIn('table 200 >', script)
        self.assertNotIn('touch', script)
        self.assertNotRegex(script, r'cp "\$WCONF"')
        self.assertIn('WORK=$(mktemp -d /tmp/smartroute-warp-apply.XXXXXX)',
                      script)
        self.assertIn('$WORK/stripped.conf', script)
        self.assertIn('umask 077', script)
        self.assertNotIn('/opt/amnezia/awg/warp/awg/warp0.conf.tmp', script)

    def test_profile_strip_has_safe_fallback_without_copying_key(self):
        script = self._script()
        strip = script.split('strip_conf() {', 1)[1].split('\nset_conf() {', 1)[0]
        self.assertIn('"$q" strip "$WCONF" > "$out_file"', strip)
        self.assertIn('awk', strip)
        self.assertIn('address|dns|mtu|table|', strip)
        self.assertIn('[ -s "$out_file" ]', strip)
        self.assertNotIn('/opt/amnezia/awg/warp/awg', strip)
        self.assertIn('"$w" setconf "$IF" "$WORK/stripped.conf"', script)
        self.assertIn('strip_conf "$WORK/stripped.conf" || return 1', script)

    def test_reuse_does_not_recreate_working_interface(self):
        script = self._script()
        lkg = script.index('_sr_routes > "$WORK/lkg.cidr"')
        reused = script.index('IF_REUSED=0')
        apply_part = script[reused:]
        link_del = reused + apply_part.index(
            'ip link del "$IF" 2>/dev/null || true')
        self.assertLess(lkg, reused)
        self.assertLess(lkg, link_del)
        branch = script.split('if [ "$IF_REUSED" = 1 ]; then', 1)[1].split(
            '\nelse\n', 1)[0]
        self.assertIn('ip link set dev "$IF" mtu', branch)
        self.assertIn('set_conf || fail setconf_failed', branch)
        self.assertNotIn('ip link del', branch)
        self.assertNotIn('ip link add', branch)
        self.assertIn('if [ -z "$CONF_HASH" ] || [ ! -s "$PMARK" ] '
                      '|| [ "$REGISTERED" != "$CONF_HASH" ]; then', branch)
        self.assertLess(branch.index('$REGISTERED'), branch.index('set_conf'))
        recreate = script.split('if [ "$IF_REUSED" = 1 ]; then', 1)[1].split(
            '\nelse\n', 1)[1].split('\nfi\n', 1)[0]
        self.assertIn('ip link del "$IF"', recreate)
        self.assertIn('create_wg_iface', recreate)
        self.assertIn('ip -4 addr add "$WADDR" dev "$IF"', recreate)
        self.assertIn('set_conf || fail setconf_failed', recreate)
        self.assertIn('sha256sum "$WCONF"', script)
        self.assertIn('PMARK=/tmp/smartroute-warp.conf.sha256', script)
        self.assertNotIn('/opt/amnezia/awg/warp/awg/warp0.conf.sha256', script)
        self.assertIn('printf \'%s\\n%s %s\\n\' "$CONF_HASH" "$CLIENT_IF" '
                      '"$SUBNET" > "$WORK/profile.sha256"', script)
        self.assertIn('mv "$WORK/profile.sha256" "$PMARK"', script)
        # The hash is computed before the reuse branch; new interfaces always
        # register the profile, an unchanged live one skips setconf.
        self.assertLess(script.index('CONF_HASH=$(sha256sum "$WCONF"'),
                        script.index('if [ "$IF_REUSED" = 1 ]; then'))

    def test_conntrack_is_flushed_only_for_changed_prefixes(self):
        script = self._script()
        self.assertIn(
            'cat "$WORK/lkg.cidr" "$WORK/want.cidr" 2>/dev/null '
            '| LC_ALL=C sort -u > "$WORK/changed.cidr"', script)
        self.assertIn(
            'comm -23 "$WORK/lkg.cidr" "$WORK/want.cidr" '
            '> "$WORK/changed.cidr"', script)
        self.assertIn(
            'comm -13 "$WORK/lkg.cidr" "$WORK/want.cidr" '
            '>> "$WORK/changed.cidr"', script)
        self.assertIn('conntrack -D -s "$SUBNET" -d "$pfx"', script)
        self.assertNotIn('conntrack -F', script)
        self.assertNotRegex(script, r'conntrack -D -d')
        self.assertIn('if command -v conntrack', script)
        self.assertIn('SRWARP_WARN=conntrack_missing', script)
        # On an activation failure the previous routes' flows are dropped too.
        cleanup = script.split('cleanup() {', 1)[1].split('\ntrap cleanup EXIT',
                                                             1)[0]
        self.assertIn('"$WORK/lkg.cidr"', cleanup)
        self.assertIn('conntrack -D -s "$SUBNET" -d "$pfx"', cleanup)

    def test_egress_probe_is_bound_to_srwarp0_and_validated(self):
        script = self._script()
        probe_line = next(line for line in script.splitlines()
                          if 'R=$(curl -q -4 -fsS' in line)
        self.assertIn('--noproxy', probe_line)
        self.assertIn('--interface "$IF"', probe_line)
        self.assertIn('[ "$rc" -eq 0 ] && is_public_v4 "$R"', script)
        self.assertIn('fail egress_probe_failed', script)
        self.assertIn('SRWARP_EGRESS=$EGRESS', script)


class SampleScriptTests(unittest.TestCase):
    def test_sample_script_syntax_and_guards(self):
        script = sw.build_sample_script(['one.example', 'two.example'])
        proc = subprocess.run(['bash', '-n'], input=script, text=True,
                              capture_output=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(sample_domains(script), ['one.example', 'two.example'])
        self.assertIn('if ! ip link show "$IF" >/dev/null 2>&1; then exit 0; fi',
                      script)
        self.assertIn('default dev $IF', script)
        self.assertIn('lookup $PROBE_TABLE', script)
        self.assertIn('oif $IF', script)
        self.assertNotRegex(script, r'ip -6')
        self.assertNotIn('iptables', script)
        self.assertNotIn('sysctl', script)
        self.assertNotRegex(
            script, r'ip(?: -4)? (?:link|route|rule) (?:add|del|replace|flush|set)')

    def test_sample_script_direct_and_warp_checks(self):
        script = sw.build_sample_script(['one.example'])
        self.assertIn('resolve_a()', script)
        self.assertIn('command -v getent', script)
        self.assertIn('getent ahostsv4', script)
        self.assertIn('command -v dig', script)
        self.assertIn('dig +short +time=2 +tries=1 A', script)
        self.assertIn('command -v nslookup', script)
        self.assertIn('[ -z "$out" ] && command -v dig', script)
        self.assertIn('[ -z "$out" ] && command -v nslookup', script)
        self.assertIn('head -n 2', script)
        self.assertIn('--resolve "$d:443:$ip"', script)
        self.assertIn("--proto '=https'", script)
        self.assertIn('--max-redirs 0', script)
        self.assertIn("--noproxy '*'", script)
        self.assertIn('--interface "$IF"', script)
        self.assertIn('DINFO=$(curl -q -4 -sS', script)
        self.assertIn("%{http_code} %{time_appconnect}", script)
        self.assertIn('DCODE=${DINFO%% *}', script)
        self.assertIn('DAPPCONN=${DINFO##* }', script)
        self.assertIn('DAPPCONN" | grep -Eq \'^0(\\.0+)?$\' || continue', script)
        self.assertNotIn('DCODE=$(curl', script)
        self.assertIn('WCODE=$(curl -q -4 -sS', script)
        self.assertIn('case "$DRC" in 6|7|28|35|52|55|56', script)
        self.assertIn('WRC=$?', script)
        self.assertIn('if [ "$WRC" -eq 0 ]; then', script)
        self.assertIn('case "$WCODE" in 2[0-9][0-9])', script)
        self.assertIn('DEADLINE=$(( $(date +%s) + 45 ))', script)
        self.assertIn('is_public_v4 "$ip" || continue', script)
        self.assertIn('printf \'SAMPLE %s %s\\n\' "$d" "$ip"', script)
        direct = script.split('DINFO=$(curl', 1)[1].split('DRC=$?', 1)[0]
        self.assertNotIn('--interface', direct)
        warp = script.split('WCODE=$(curl', 1)[1].split('WRC=$?', 1)[0]
        self.assertIn('--interface "$IF"', warp)
        self.assertIn('--resolve "$d:443:$ip"', warp)
        self.assertIn('if [ "$WRC" -eq 0 ]; then',
                      script.split('WCODE=$(curl', 1)[1])

    def test_sample_script_heredoc_has_delimiter_at_column_zero(self):
        for domains in ([], ['one.example'], ['one.example', 'two.example']):
            with self.subTest(domains=domains):
                script = sw.build_sample_script(domains)
                self.assertRegex(script, r"\n__SRWARP_DOMAINS__\n$")
                self.assertEqual(sample_domains(script),
                                 sw.normalize_domains(domains))

    def test_sample_script_drops_injection_and_non_public_domains(self):
        script = sw.build_sample_script([
            'ONE.Example.com', 'bad.example.com;touch /tmp/x',
            'https://two.example/', 'three.example', 'three.example',
            'four.local'])
        domains = sample_domains(script)
        self.assertEqual(domains, ['one.example.com', 'three.example'])
        for dangerous in (';touch', 'https://', 'four.local', 'bad.example.com;'):
            self.assertNotIn(dangerous, domains)

    def test_sample_script_exits_before_curl_without_srwarp0(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bin_dir = root / 'bin'
            bin_dir.mkdir()
            curl_log = root / 'curl.log'
            ip = bin_dir / 'ip'
            ip.write_text('#!/bin/bash\nexit 1\n', encoding='utf-8',
                          newline='\n')
            ip.chmod(0o755)
            curl = bin_dir / 'curl'
            curl.write_text(
                '#!/bin/bash\nprintf "%s\\n" "$*" >> "$CURL_LOG"\nexit 7\n',
                encoding='utf-8', newline='\n')
            curl.chmod(0o755)
            env = {
                **os.environ,
                'PATH': bin_dir.as_posix() + os.pathsep + os.environ.get(
                    'PATH', ''),
                'CURL_LOG': str(curl_log),
            }
            proc = subprocess.run(
                ['bash', '-s'],
                input=sw.build_sample_script(['one.example']),
                text=True, capture_output=True, cwd=root, env=env, check=False)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertEqual(proc.stdout, '')
            self.assertFalse(curl_log.exists())

    def test_parse_sample_output_filters_everything_untrusted(self):
        allowed = ['one.example', 'two.example']
        text = '\n'.join([
            'noise',
            'SAMPLE one.example 203.0.113.7',
            'SAMPLE one.example 203.0.113.7',
            'SAMPLE one.example 203.0.113.8',
            'SAMPLE one.example 203.0.113.9',
            'SAMPLE one.example 10.0.0.1',
            'SAMPLE two.example 198.51.100.9',
            'SAMPLE unlisted.example 203.0.113.10',
            'SAMPLE UPPER.example 203.0.113.11',
            'SAMPLE one.example 203.0.113.1 extra',
            'SAMPLE one.example 192.168.1.1',
        ])
        self.assertEqual(sw.parse_sample_output(text, allowed), [
            ('one.example', '203.0.113.7'),
            ('one.example', '203.0.113.8'),
            ('two.example', '198.51.100.9'),
        ])


class ManagerFakeSSHTests(unittest.TestCase):
    def _manager(self, **awg_kwargs):
        ssh = FakeSSH()
        awg = FakeAWG(ssh, **awg_kwargs)
        return sw.SmartRouteWarpManager(awg), ssh

    def test_sync_healthy_applies_cidrs_and_direct_dns_exclusion(self):
        manager, ssh = self._manager()
        result = manager.sync('awg', [DOC_NET_B], FIXTURE_DNS)
        expected = sw.normalize_warp_cidrs([DOC_NET_B], FIXTURE_DNS)
        self.assertEqual(result, {
            'profile': True,
            'healthy': True,
            'active': expected,
        })
        kinds = [script_kind(script_of(cmd)) for cmd in ssh.commands]
        self.assertEqual(kinds, ['inspect', 'apply'])
        self.assertEqual(ssh.timeouts[0], 45)
        self.assertEqual(ssh.timeouts[1], 120)
        apply_script = ssh.scripts('apply')[0]
        self.assertEqual(wanted_cidrs(apply_script), expected)
        self.assertIn('bash -c', ssh.commands[0])
        self.assertNotIn(' sh -c ', ssh.commands[0])
        dns = ipaddress.ip_address(FIXTURE_DNS)
        self.assertFalse(any(dns in ipaddress.ip_network(cidr)
                             for cidr in expected))
        self.assertIn('CLIENT_IF=awg0', apply_script)
        self.assertIn('SUBNET=10.8.0.0/24', apply_script)
        self.assertIn('iif "$CLIENT_IF"', apply_script)
        self.assertIn('from "$SUBNET"', apply_script)
        self.assertIn('oif "$IF"', apply_script)

    def test_sync_legacy_protocol_uses_wg0_context(self):
        manager, ssh = self._manager(
            container='amnezia-awg-legacy',
            config_path='/opt/amnezia/awg/wg0.conf')
        result = manager.sync('awg_legacy', [DOC_NET_A], '')
        self.assertTrue(result['healthy'])
        self.assertTrue(result['profile'])
        self.assertEqual(result['active'], [DOC_NET_A])
        apply_script = ssh.scripts('apply')[0]
        self.assertIn('CLIENT_IF=wg0', apply_script)
        self.assertIn('from "$SUBNET" iif "$CLIENT_IF"', apply_script)
        self.assertIn('/opt/amnezia/awg/warp/awg_legacy/warp0.conf',
                      apply_script)
        command = ssh.commands[0]
        self.assertIn('docker exec -i amnezia-awg-legacy', command)

    def test_sync_empty_cidrs_without_probe_clears_own_layer(self):
        manager, ssh = self._manager()
        result = manager.sync('awg', [], FIXTURE_DNS, probe=False)
        self.assertEqual(result, {
            'profile': True, 'healthy': False, 'active': []})
        kinds = [script_kind(script_of(cmd)) for cmd in ssh.commands]
        self.assertEqual(kinds, ['inspect', 'clear'])
        self.assertNotIn('apply', kinds)

    def test_sync_empty_cidrs_with_probe_keeps_probe_layer(self):
        manager, ssh = self._manager()
        result = manager.sync('awg', [], FIXTURE_DNS, probe=True)
        self.assertEqual(result, {
            'profile': True, 'healthy': True, 'active': []})
        kinds = [script_kind(script_of(cmd)) for cmd in ssh.commands]
        self.assertEqual(kinds, ['inspect', 'apply'])
        apply_script = ssh.scripts('apply')[0]
        self.assertEqual(wanted_cidrs(apply_script), [])
        self.assertIn('_del_table_rules "$TABLE"', apply_script)

    def test_sync_missing_or_invalid_state_tears_down_only_own_layer(self):
        cases = [
            ('inspect-fails', None, 1, False),
            ('no-profile', {'PROFILE': '0'}, 0, False),
            ('no-exit-conf', {'EXIT_CONF': '0'}, 0, True),
            ('no-throws', {'THROWS': '0'}, 0, True),
            ('no-smart-rule', {'SMART_RULE': '0'}, 0, True),
            ('smart-disabled', {'SMART_DISABLED': '1'}, 0, True),
            ('full-warp', {'FULL_WARP': '1'}, 0, True),
            ('bad-subnet', {'SUBNET': 'not-a-subnet'}, 0, True),
            ('backend-down', {'BACKEND': 'down'}, 0, True),
        ]
        for name, override, rc, profile in cases:
            with self.subTest(case=name):
                manager, ssh = self._manager()
                if override is not None:
                    ssh.inspect_text = inspect_text(**override)
                ssh.inspect_rc = rc
                result = manager.sync('awg', [DOC_NET_B], FIXTURE_DNS)
                self.assertEqual(result, {
                    'profile': profile, 'healthy': False, 'active': []})
                kinds = [script_kind(script_of(cmd))
                         for cmd in ssh.commands]
                self.assertNotIn('apply', kinds)
                self.assertIn('clear', kinds)
                clear_script = ssh.scripts('clear')[0]
                self.assertIn('TABLE=211', clear_script)
                self.assertIn('PROBE_TABLE=212', clear_script)
                self.assertNotIn('warp0.conf', clear_script)
                self.assertIn('_verify_clean', clear_script)

    def test_sync_keeps_warp_when_exit_link_is_down_but_smart_route_alive(self):
        manager, ssh = self._manager()
        ssh.inspect_text = inspect_text(EXIT_IF='down', EXIT_CONF='1',
                                        THROWS='7', SMART_RULE='1')
        result = manager.sync('awg', [DOC_NET_B], FIXTURE_DNS)
        expected = sw.normalize_warp_cidrs([DOC_NET_B], FIXTURE_DNS)
        self.assertEqual(result, {
            'profile': True,
            'healthy': True,
            'active': expected,
        })
        kinds = [script_kind(script_of(cmd)) for cmd in ssh.commands]
        self.assertEqual(kinds, ['inspect', 'apply'])
        apply_script = ssh.scripts('apply')[0]
        self.assertNotIn('exit_link_down', apply_script)
        self.assertIn('[ -f "$EXIT_CONF" ] || fail exit_link_missing',
                      apply_script)
        self.assertIn('ignore_routes_with_linkdown=1', apply_script)

    def test_sync_apply_failures_clear_layer_and_never_report_healthy(self):
        cases = [
            ('rc', {'apply_rc': 1, 'apply_text': ''}),
            ('missing-ok', {'apply_text': 'SRWARP_EGRESS=203.0.113.7\n'}),
            ('bad-egress', {'apply_text':
                            'SRWARP_OK=1\nSRWARP_EGRESS=10.0.0.1\n'}),
            ('empty-egress', {'apply_text': 'SRWARP_OK=1\n'}),
            ('exception', {'raise_kinds': {'apply'}}),
            ('exception-on-clear', {'raise_kinds': {'apply', 'clear'}}),
        ]
        for name, override in cases:
            with self.subTest(case=name):
                manager, ssh = self._manager()
                for key, value in override.items():
                    setattr(ssh, key, value)
                result = manager.sync('awg', [DOC_NET_B], FIXTURE_DNS)
                expected = {'profile': True, 'healthy': False, 'active': []}
                if name == 'exception-on-clear':
                    expected['cleanup_failed'] = True
                self.assertEqual(result, expected)
                kinds = [script_kind(script_of(cmd))
                         for cmd in ssh.commands]
                self.assertIn('apply', kinds)
                self.assertIn('clear', kinds)
                self.assertGreater(kinds.index('clear'),
                                   kinds.index('apply'))

    def test_sync_inspect_transport_exception_is_not_healthy(self):
        manager, ssh = self._manager()
        ssh.raise_kinds = {'inspect', 'clear'}
        result = manager.sync('awg', [DOC_NET_B], FIXTURE_DNS)
        self.assertEqual(result, {
            'profile': False, 'healthy': False, 'active': [],
            'cleanup_failed': True})
        self.assertEqual([script_kind(script_of(cmd))
                          for cmd in ssh.commands], ['inspect', 'clear'])

    def test_sync_invalid_cidrs_clears_without_reaching_server(self):
        manager, ssh = self._manager()
        result = manager.sync('awg', ['10.0.0.0/8'], FIXTURE_DNS)
        self.assertEqual(result, {
            'profile': False, 'healthy': False, 'active': []})
        kinds = [script_kind(script_of(cmd)) for cmd in ssh.commands]
        self.assertEqual(kinds, ['clear'])

    def test_sync_unsupported_protocol_is_a_noop(self):
        manager, ssh = self._manager()
        self.assertEqual(manager.sync('xray', [DOC_NET_B], ''),
                         {'profile': False, 'healthy': False, 'active': []})
        self.assertEqual(ssh.commands, [])

    def test_sync_uses_config_path_fallback_when_resolver_is_absent(self):
        manager, ssh = self._manager(resolve_config=False)
        result = manager.sync('awg', [DOC_NET_B], '')
        self.assertTrue(result['healthy'])
        self.assertIn('CLIENT_IF=awg0', ssh.scripts('apply')[0])

    def test_remove_profile_and_clear_use_the_same_resolved_legacy_interface(self):
        class LegacyAWG(FakeAWG):
            def _resolve_config_path(self, protocol):
                return '/opt/amnezia/awg/wg0.conf'

            def _config_path(self, protocol):
                return '/opt/amnezia/awg/awg0.conf'

        ssh = FakeSSH()
        manager = sw.SmartRouteWarpManager(LegacyAWG(ssh, resolve_config=False))
        self.assertTrue(manager.sync('awg_legacy', [DOC_NET_A], '')['healthy'])
        self.assertIn('CLIENT_IF=wg0', ssh.scripts('apply')[0])
        self.assertTrue(manager.remove_profile('awg_legacy'))
        clear = ssh.scripts('clear')[-1]
        self.assertIn('CLIENT_IF=wg0', clear)
        self.assertIn('rm -rf -- /opt/amnezia/awg/warp/awg_legacy', clear)
        self.assertIn("sed -n '2p' \"$PMARK\"", clear)

    def test_clear_works_without_profile_or_exit_config(self):
        ssh = FakeSSH()

        class BareAWG:
            def __init__(self):
                self.ssh = ssh

            def _container_name(self, protocol):
                return 'amnezia-awg'

            def _config_path(self, protocol):
                raise AssertionError('clear must not require config path')

        manager = sw.SmartRouteWarpManager(BareAWG())
        self.assertTrue(manager.clear('awg'))
        self.assertTrue(manager.clear('awg'))
        scripts = ssh.scripts('clear')
        self.assertEqual(len(scripts), 2)
        for script in scripts:
            self.assertIn('ip link del "$IF"', script)
            self.assertIn('exec 9>/tmp/smartroute-warp.lock', script)
            self.assertIn('_derive_ctx', script)
            self.assertIn('_verify_clean', script)
            self.assertIn('CLIENT_IF=', script)
            self.assertNotIn('warp0.conf', script)
        ssh.clear_rc = 1
        self.assertFalse(manager.clear('awg'))
        ssh.clear_rc = 0
        ssh.clear_text = ''
        self.assertFalse(manager.clear('awg'))
        ssh.clear_text = 'SRWARP_CLEARED=1\n'
        ssh.raise_on_command = True
        self.assertFalse(manager.clear('awg'))
        self.assertFalse(manager.clear('xray'))

    def test_sample_runs_read_only_script_and_filters_output(self):
        manager, ssh = self._manager()
        ssh.sample_text = (
            'SAMPLE one.example 203.0.113.7\n'
            'SAMPLE one.example 10.0.0.1\n'
            'SAMPLE two.example 198.51.100.9\n'
            'SAMPLE unlisted.example 203.0.113.8\n'
        )
        result = manager.sample('awg', ['ONE.Example.', 'one.example',
                                        'two.example'])
        self.assertEqual(result, [
            ('one.example', '203.0.113.7'),
            ('two.example', '198.51.100.9'),
        ])
        kinds = [script_kind(script_of(cmd)) for cmd in ssh.commands]
        self.assertEqual(kinds, ['sample'])
        script = ssh.scripts('sample')[0]
        self.assertEqual(sample_domains(script),
                         ['one.example', 'two.example'])
        self.assertNotIn('iptables', script)
        self.assertNotIn('route replace', script)

    def test_sample_noop_cases_return_empty_without_mutations(self):
        manager, ssh = self._manager()
        self.assertEqual(manager.sample('awg', []), [])
        self.assertEqual(manager.sample('awg', ['bad;id']), [])
        self.assertEqual(ssh.commands, [])
        self.assertEqual(manager.sample('xray', ['one.example']), [])
        self.assertEqual(ssh.commands, [])
        ssh.sample_rc = 1
        self.assertEqual(manager.sample('awg', ['one.example']), [])
        ssh.sample_rc = 0
        ssh.sample_text = 'SAMPLE one.example 192.168.1.1\n'
        self.assertEqual(manager.sample('awg', ['one.example']), [])
        ssh.raise_on_command = True
        self.assertEqual(manager.sample('awg', ['one.example']), [])


if __name__ == '__main__':
    unittest.main()
