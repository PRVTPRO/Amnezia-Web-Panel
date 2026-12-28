"""Xray egress through Cloudflare WARP (issue #398, v1).

An Xray instance has no warp0: its core egresses through a WireGuard
outbound built from the instance's own identity. These tests pin the
configuration work, the commands the panel issues on the server, the job
transitions of the runtime, what a backup does to the key, and the HTTP
surface. Everything runs against fake SSH transports; the core itself was
checked by hand (see the PR), not here.
"""

import asyncio
import ast
import base64
import concurrent.futures
import copy
import hashlib
import io
import json
import os
import re
import shlex
import shutil
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import warp_service as ws
from warp_runtime import WARP_CONSUMER_BASES, WarpRuntime, _xray_link

ROOT = Path(__file__).resolve().parents[1]
LOCALES = ('en', 'ru', 'fr', 'fa', 'zh')

PRIVATE_KEY = base64.b64encode(bytes(range(33, 65))).decode()
PEER_KEY = 'bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo='
DEVICE_ID = '1e5d7e68-1234-4abc-9def-0123456789ab'
EGRESS = '104.28.1.2'

# What wgcf 2.2.22 leaves in the instance's warp directory, byte for byte:
# the profile is its template with the values filled in, and account.toml is
# what go-toml makes of the account, keys sorted and every value in single
# quotes, because that is how it writes a string that needs no escaping.
ACCOUNT = ("access_token = 'tok'\n"
           "device_id = '%s'\n"
           "license_key = ''\n"
           "private_key = '%s'\n" % (DEVICE_ID, PRIVATE_KEY))
RAW_PROFILE = ('[Interface]\n'
               'PrivateKey = %s\n'
               'Address = 172.16.0.2/32\n'
               'Address = 2606:4700:110:8a36:df92:102a:9602:fa18/128\n'
               'DNS = 1.1.1.1, 1.0.0.1, 2606:4700:4700::1111, 2606:4700:4700::1001\n'
               'MTU = 1280\n'
               '[Peer]\n'
               'PublicKey = %s\n'
               'AllowedIPs = 0.0.0.0/0\n'
               'AllowedIPs = ::/0\n'
               'Endpoint = engage.cloudflareclient.com:2408\n' % (PRIVATE_KEY, PEER_KEY))
# The client id of the registration -- three bytes in base64, as Cloudflare
# hands it out -- and the file the panel keeps it in: the device it belongs
# to, then the id. A third line says that zeros were refused for the device
# and it sends the id's bytes; without it the device sends zeros.
CLIENT_ID = base64.b64encode(bytes([1, 165, 214])).decode()
CLIENT_FILE = '%s\n%s\n' % (DEVICE_ID, CLIENT_ID)
REQUIRED_FILE = CLIENT_FILE + 'required\n'

CONFIG_PATH = '/opt/amnezia/xray/server.json'
WARP_DIR = '/opt/amnezia/xray/warp'
CLIENT_PATH = WARP_DIR + '/client_id'
# What the panel writes for an identity: nothing in the reserved field,
# which is zeros -- as any WireGuard device sends. The bytes of the
# registration go in for a device that gets through only with them.
OUTBOUND = ws.warp_outbound(ws.sanitize_warp_profile(RAW_PROFILE), ACCOUNT)
BYTES_OUTBOUND = ws.warp_outbound(ws.sanitize_warp_profile(RAW_PROFILE), ACCOUNT, CLIENT_ID)


def identity_files():
    """The identity directory as a link with zeros leaves it: no client id
    was ever asked of Cloudflare."""
    return {WARP_DIR + '/account.toml': ACCOUNT,
            WARP_DIR + '/warp0.conf': ws.sanitize_warp_profile(RAW_PROFILE)}


def plain_config():
    """The shape the panel writes for an instance: an API rule first, the
    freedom outbound the core takes by default."""
    return {
        'log': {'loglevel': 'warning'},
        'stats': {},
        'api': {'services': ['StatsService'], 'tag': 'api'},
        'inbounds': [
            {'port': 8443, 'protocol': 'vless', 'tag': 'proxy', 'settings': {}},
            {'listen': '127.0.0.1', 'port': 10085, 'protocol': 'dokodemo-door',
             'settings': {'address': '127.0.0.1'}, 'tag': 'api'},
        ],
        'outbounds': [{'protocol': 'freedom', 'tag': 'direct'}],
        'routing': {'rules': [{'type': 'field', 'inboundTag': ['api'],
                               'outboundTag': 'api'}]},
    }


def bound_config(key=PRIVATE_KEY):
    config = plain_config()
    outbound = copy.deepcopy(OUTBOUND)
    outbound['settings']['secretKey'] = key
    return ws.apply_warp_binding(config, outbound)


def block_rule(port='25'):
    """A block rule of the operator's, by the port it blocks."""
    return {'type': 'field', 'inboundTag': ['proxy'], 'port': port,
            'outboundTag': 'block'}


def marked(rule):
    """The panel's copy of a block rule: the rule, with the panel's mark on."""
    return dict(copy.deepcopy(rule), **{ws.WARP_COPY_MARK: True})


def rule_tags(config):
    return [rule.get('outboundTag') for rule in config['routing']['rules']]


def config_with_a_block_rule_below():
    """An instance whose operator wrote a block rule below a direct one:
    what the panel's copy is made for."""
    config = plain_config()
    config['outbounds'].append({'protocol': 'blackhole', 'tag': 'block'})
    config['routing']['rules'] += [
        {'type': 'field', 'inboundTag': ['proxy'], 'ip': ['geoip:private'],
         'outboundTag': 'direct'},
        block_rule(),
    ]
    return config


def the_operator_s(config, port):
    """The operator's own rule of that port in a bound configuration: the one
    below the tunnel's rules, never the copy ahead of them."""
    return [rule for rule in config['routing']['rules']
            if rule.get('port') == port][-1]


def live_secret(config):
    for outbound in config.get('outbounds') or []:
        if ws.is_warp_outbound(outbound):
            return (outbound.get('settings') or {}).get('secretKey')
    return None


def run_coro(coro):
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()


class FakeHost:
    """One server: the Xray container's config directory, mounted from the
    host at the same path (``host_identity`` False: a container that keeps
    its own copy, with nothing of the identity on the host), a Cloudflare
    that answers for the keys in ``alive``, and a record of every privileged
    command and script."""

    machine = 'x86_64'

    def __init__(self):
        self.files = {CONFIG_PATH: json.dumps(plain_config())}
        self.commands = []
        self.scripts = []
        self.script_timeouts = []
        self.writes = []
        self.log = []                 # every server-side event, in order
        self.alive = set()
        self.wgcf_present = False
        self.register_code = 0
        self.container_state = (True, True)
        self.probe_trace = None      # fixed answer of the live probe
        self.proof_log = ''          # extra lines of the proof core's log
        self.script_failure = None   # what a script gets instead of running
        self.fail_unbind_write = False
        self.host_identity = True
        self.fail_host_rm = False
        self.client_id = CLIENT_ID    # what Cloudflare tells about the account
        self.api_status = 200         # the status it answers with
        self.bytes_alive = False      # a network that only answers the
                                      # bytes of the registration, never zeros
        self.bytes_refused = False    # one that answers zeros and not them

    # -- transport ------------------------------------------------------------
    def run_sudo_command(self, command, timeout=60):
        self.commands.append(command)
        self.log.append(('command', command))
        exec_match = re.match(r'docker exec (?:-i )?(\S+) (.*)$', command, re.S)
        if exec_match and not self.container_state[1]:
            return '', 'Error response from daemon: container is not running', 1
        body = command
        if exec_match:
            words = shlex.split(exec_match.group(2))
            body = words[2] if words[:2] == ['sh', '-c'] else exec_match.group(2)
        inside = bool(exec_match)
        if body.startswith('cat '):
            return self._read(shlex.split(body)[1], inside)
        if body.startswith('curl -s -m '):
            return self._probe(body)
        if 'api.cloudflareclient.com/v0a1922/reg/' in body:
            mode = next((name for name in ('required', 'zeros')
                         if '[ "%s" != ask ]' % name in body), 'ask')
            return self._client_id(mode)
        return self._shell(body, inside)

    def run_sudo_script(self, script, timeout=120):
        self.scripts.append(script)
        self.log.append(('script', script))
        self.script_timeouts.append(timeout)
        if self.script_failure:
            return self.script_failure
        heredoc = re.search(r"<<'([A-Z_]+)'\n(.*)\n\1\n?$", script, re.S)
        if heredoc:
            payload = heredoc.group(2)
            if script.startswith('docker run '):
                return self._prove(payload)
            target = re.search(r'cat > (\S+)', script).group(1)
            self.files[target] = payload + '\n'
            return '', '', 0
        return '', '', 0

    def docker_container_state(self, name):
        return self.container_state

    # -- the server ------------------------------------------------------------
    def _read(self, path, inside=False):
        if not inside and not self.host_identity and path.startswith(WARP_DIR):
            return '', 'cat: %s: No such file or directory' % path, 1
        text = self.files.get(path)
        return (text, '', 0) if text is not None else ('', 'No such file', 1)

    def _shell(self, script, inside=False):
        if script == 'command -v wgcf':
            return ('/usr/local/bin/wgcf\n', '', 0) if self.wgcf_present else ('', '', 1)
        if script == 'uname -m':
            return self.machine + '\n', '', 0
        if script.startswith('test '):
            code = 0
            for part in re.split(r' && ', script):
                flag, path = shlex.split(part)[1:]
                present = path in self.files
                if flag == '-f' and not present:
                    code = 1
                if flag == '-s' and not (self.files.get(path) or '').strip():
                    code = 1
            return '', '', code
        if script.startswith('mkdir -p '):
            self.files.setdefault(re.split(r' && ', script)[0].split()[2], '')
            return '', '', 0
        if script.startswith('curl -fsSL'):
            self.wgcf_present = True           # the wgcf download
            return '', '', 0
        if script.startswith('rm -rf '):
            target = shlex.split(script)[2]
            if not inside and not self.host_identity:
                return '', '', 0        # nothing of the identity on the host
            if not inside and self.fail_host_rm:
                return '', "rm: cannot remove '%s': Permission denied" % target, 1
            for path in [p for p in self.files if p == target or p.startswith(target + '/')]:
                del self.files[path]
            return '', '', 0
        if 'wgcf register' in script:
            if self.register_code:
                return '', 'TLS handshake failed', self.register_code
            self.files[WARP_DIR + '/account.toml'] = ACCOUNT
            return '', '', 0
        if 'wgcf generate' in script:
            self.files[WARP_DIR + '/warp0.conf'] = RAW_PROFILE
            return '', '', 0
        if script.startswith('sha256sum '):
            target = shlex.split(script)[1]
            if target == '/usr/local/bin/wgcf':
                from warp_runtime import WGCF_SHA256
                digest = WGCF_SHA256['amd64']
            else:
                digest = hashlib.sha256(self.files.get(target, '').encode()).hexdigest()
            return '%s  %s\n' % (digest, target), '', 0
        return '', '', 0

    def _client_id(self, mode='ask'):
        """What the client id script answers in the container. ``ask``: the
        file first, when it is the account's, then Cloudflare, whose answer
        is kept. The other two modes say what the device sends."""
        self.files.setdefault(WARP_DIR, '')
        kept = (self.files.get(CLIENT_PATH) or '').split('\n')
        client = kept[1] if len(kept) >= 2 and kept[0] == DEVICE_ID else ''
        if mode != 'ask':
            if not client:
                return 'no client id is kept for this account\n', '', 0
            self.files[CLIENT_PATH] = REQUIRED_FILE if mode == 'required' else CLIENT_FILE
            return 'device=%s\nclient_id=%s\n' % (DEVICE_ID, client), '', 0
        if client:
            return 'device=%s\nclient_id=%s\n' % (DEVICE_ID, client), '', 0
        if 'access_token' not in (self.files.get(WARP_DIR + '/account.toml') or ''):
            return 'account.toml has no token or no device id\n', '', 0
        if not self.client_id:
            return 'Cloudflare told no client id (http %s)\n' % self.api_status, '', 0
        self.files[CLIENT_PATH] = '%s\n%s\n' % (DEVICE_ID, self.client_id)
        return 'device=%s\nclient_id=%s\n' % (DEVICE_ID, self.client_id), '', 0

    def _trace(self, key, reserved=None):
        """What a device gets back on this network: an answer for a key in
        ``alive``, unless the network goes by the bytes it sends alone."""
        if self.bytes_alive:
            alive = bool(reserved)
        elif self.bytes_refused:
            alive = not reserved
        else:
            alive = key in self.alive
        return 'fl=123f\nh=1.1.1.1\nip=%s\nts=1.0\nwarp=on\n' % EGRESS if alive else ''

    def _probe(self, curl):
        if self.probe_trace is not None:
            trace = self.probe_trace
            return (trace, '', 0) if trace else ('', '', 28)
        config = json.loads(self.files.get(CONFIG_PATH) or '{}')
        live = [item for item in config.get('outbounds') or [] if ws.is_warp_outbound(item)]
        reserved = (live[0].get('settings') or {}).get('reserved') if live else None
        trace = self._trace(live_secret(config), reserved)
        return (trace, '', 0) if trace else ('', '', 28)

    def _prove(self, payload):
        """What the proof script prints, between its marker lines: the trace
        through the tunnel, the facts about the container, the core's log."""
        config = json.loads(payload)
        outbound = [item for item in config['outbounds'] if ws.is_warp_outbound(item)][0]
        reserved = outbound['settings'].get('reserved')
        trace = self._trace(outbound['settings']['secretKey'], reserved)
        log = ('Xray 26.11.9 started\n'
               '2026/12/03 19:51:02.094037 [Debug] Routine: handshake worker 16 - started\n'
               '2026/12/03 19:51:02.234090 [Debug] peer(bmXO...fgyo) - Sending handshake initiation\n'
               + ('2026/12/03 19:51:03.000001 [Debug] peer(bmXO...fgyo) - Received handshake response\n'
                  if trace else
                  '2026/12/03 19:51:07.234090 [Debug] peer(bmXO...fgyo) - Handshake did not complete '
                  'after 5 seconds, retrying (try 2)\n')
               + self.proof_log)
        return ('__WARP_TRACE__\n%s\n__WARP_FACTS__\n'
                'curl=%s\ncore=running\n'
                'endpoint=162.159.192.1 162.159.193.1 \n'
                'resolv=127.0.0.11 \n'
                'direct=warp=off colo=ARN loc=SE \n'
                'dial=162.159.192.1:2408 \n'
                '__WARP_CORE__\n%s__WARP_END__\n'
                % (trace, '0' if trace else '28', log)), '', 0

    def written_configs(self):
        return self.writes


class FakeAwg:
    """Answers for the AmneziaWG manager the runtime still asks about."""
    def __init__(self, ssh):
        self.ssh = ssh
        self.writes = []

    def _container_name(self, protocol):
        return 'amnezia-%s' % protocol

    def _write_start_script(self, protocol_type=None, config_path=None, warp_ctx=None):
        self.writes.append((protocol_type, warp_ctx))

    def _upload_start_script(self, protocol_type=None, warp_ctx=None):
        self.writes.append((protocol_type, warp_ctx))


class _FakeLock:
    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False


# --- pure configuration work --------------------------------------------------

class WarpOutboundTests(unittest.TestCase):
    def test_outbound_is_built_from_the_identity(self):
        outbound = ws.warp_outbound(ws.sanitize_warp_profile(RAW_PROFILE), ACCOUNT)
        self.assertEqual(outbound['tag'], 'warp-out')
        self.assertEqual(outbound['protocol'], 'wireguard')
        settings = outbound['settings']
        self.assertEqual(settings['secretKey'], PRIVATE_KEY)
        # IPv4 only, one address with a host prefix
        self.assertEqual(settings['address'], ['172.16.0.2/32'])
        self.assertEqual(settings['peers'], [{
            'publicKey': PEER_KEY,
            'endpoint': 'engage.cloudflareclient.com:2408',
            'keepAlive': 25,
        }])
        # nothing in the reserved field: zeros, as any WireGuard device sends
        self.assertNotIn('reserved', settings)
        self.assertTrue(settings['noKernelTun'])
        self.assertEqual(settings['mtu'], 1280)
        # a name with A and AAAA records, on an IPv4 host
        self.assertEqual(outbound['streamSettings'], {'sockopt': {'domainStrategy': 'UseIPv4'}})

    def test_the_bytes_of_the_registration_go_in_for_a_device_that_needs_them(self):
        # Only where zeros are refused; one server had a tunnel that crawled
        # with the bytes and ran without them.
        self.assertEqual(BYTES_OUTBOUND['settings']['reserved'], [1, 165, 214])
        without = copy.deepcopy(BYTES_OUTBOUND)
        del without['settings']['reserved']
        self.assertEqual(without, OUTBOUND)

    def test_reserved_comes_from_the_client_id_and_from_nothing_else(self):
        # The first servers had bytes taken from the device id -- a UUID, and
        # not the client id -- and no handshake was ever answered.
        self.assertEqual(ws.warp_reserved(CLIENT_ID), [1, 165, 214])
        self.assertEqual(ws.warp_reserved(' %s\n' % CLIENT_ID), [1, 165, 214])
        # padded, as some tools write it, and in the other alphabet
        self.assertEqual(ws.warp_reserved(CLIENT_ID + '=='), [1, 165, 214])
        self.assertEqual(ws.warp_reserved('Aa_W'), [1, 175, 214])
        # not known: zeros, which the kernel implementation and wgcf's own
        # users send
        for unknown in ('', None, '  '):
            self.assertEqual(ws.warp_reserved(unknown), [0, 0, 0])
        for broken in ('zz', CLIENT_ID + CLIENT_ID, 'AaXW!', 'not base64 at all'):
            with self.subTest(client_id=broken):
                with self.assertRaises(ws.SrvWarpError) as ctx:
                    ws.warp_reserved(broken)
                self.assertEqual(ctx.exception.code, 'srv_warp_profile_invalid')

    def test_the_identity_exactly_as_wgcf_leaves_it(self):
        # Pinned to the quoting go-toml uses, so that tidying the fixture
        # into double quotes cannot hide what failed on the first servers.
        self.assertNotIn('"', ACCOUNT)
        self.assertEqual(ws.warp_outbound(ws.sanitize_warp_profile(RAW_PROFILE), ACCOUNT),
                         OUTBOUND)

    def test_defaults_and_the_port_of_a_bare_endpoint(self):
        profile = ws.sanitize_warp_profile(RAW_PROFILE.replace(':2408', ''))
        outbound = ws.warp_outbound(profile, ACCOUNT)
        self.assertEqual(outbound['settings']['peers'][0]['endpoint'],
                         'engage.cloudflareclient.com:2408')
        # the sanitizer strips wgcf's keepalive: the outbound decides
        self.assertEqual(outbound['settings']['peers'][0]['keepAlive'], 25)
        self.assertEqual(outbound['settings']['mtu'], 1280)

    def test_half_an_identity_is_refused(self):
        good = ws.sanitize_warp_profile(RAW_PROFILE)
        for broken in (
            good.replace(PRIVATE_KEY, PRIVATE_KEY[:40]),
            good.replace(PEER_KEY, 'not-a-key'),
            good.replace('Address = 172.16.0.2', 'Address = nothing'),
            good.replace('Endpoint = engage.cloudflareclient.com:2408', ''),
        ):
            with self.subTest(broken=broken[:40]):
                with self.assertRaises(ws.SrvWarpError) as ctx:
                    ws.warp_outbound(broken, ACCOUNT, CLIENT_ID)
                self.assertEqual(ctx.exception.code, 'srv_warp_profile_invalid')
        # an account that names no device: not the one the profile was issued to
        for account in ('device_id = "zz"', "license_key = ''\n", ''):
            with self.subTest(account=account):
                with self.assertRaises(ws.SrvWarpError) as ctx:
                    ws.warp_outbound(good, account, CLIENT_ID)
                self.assertEqual(ctx.exception.code, 'srv_warp_profile_invalid')

    def test_keys_in_hex_and_a_preshared_key_pass_through(self):
        hex_key = PRIVATE_KEY[:-2] and base64.b64decode(PRIVATE_KEY).hex()
        profile = RAW_PROFILE.replace(PRIVATE_KEY, hex_key) \
            .replace('AllowedIPs = 0.0.0.0/0', 'PresharedKey = %s\nAllowedIPs = 0.0.0.0/0' % PEER_KEY)
        outbound = ws.warp_outbound(ws.sanitize_warp_profile(profile), ACCOUNT, CLIENT_ID)
        self.assertEqual(outbound['settings']['secretKey'], hex_key)
        self.assertEqual(outbound['settings']['peers'][0]['preSharedKey'], PEER_KEY)


class WarpBindingTests(unittest.TestCase):
    def test_tunnel_goes_first_and_every_inbound_is_pinned_to_it(self):
        config = plain_config()
        config['outbounds'].append({'protocol': 'blackhole', 'tag': 'block'})
        config['routing']['rules'] += [
            {'type': 'field', 'ip': ['geoip:private'], 'outboundTag': 'block'},
            {'type': 'field', 'domain': ['geoip:cn'], 'outboundTag': 'direct'},
        ]
        ws.apply_warp_binding(config, OUTBOUND)
        self.assertEqual([item.get('tag') for item in config['outbounds']],
                         ['warp-out', 'direct', 'block'])
        tags = [rule.get('outboundTag') for rule in config['routing']['rules']]
        self.assertEqual(tags, ['api', 'block', 'warp-out', 'warp-out', 'direct'])
        tunnel_rules = config['routing']['rules'][2:4]
        self.assertEqual(tunnel_rules[0]['inboundTag'], ['warp-probe'])
        self.assertEqual(tunnel_rules[1]['inboundTag'], ['proxy'])
        # the loopback proxy the panel sends its one request through
        probe = [item for item in config['inbounds'] if item['tag'] == 'warp-probe'][0]
        self.assertEqual((probe['listen'], probe['port'], probe['protocol']),
                         ('127.0.0.1', 10809, 'http'))

    def test_a_rule_that_could_bypass_the_tunnel_is_cut_off(self):
        # A balancer has no outboundTag to recognise as a block rule: the
        # tunnel must come before it, or client traffic could leave direct.
        config = plain_config()
        config['routing']['rules'].append(
            {'type': 'field', 'inboundTag': ['proxy'], 'balancerTag': 'b'})
        ws.apply_warp_binding(config, OUTBOUND)
        tags = [rule.get('outboundTag') or 'balancer' for rule in config['routing']['rules']]
        self.assertEqual(tags, ['api', 'warp-out', 'warp-out', 'balancer'])
        # A block rule further down goes ahead of the tunnel as a copy --
        # below, it was never reached for client traffic -- and stays where
        # it was written: the tunnel taken out, the routing is as it was.
        config = plain_config()
        config['outbounds'].append({'protocol': 'blackhole', 'tag': 'block'})
        config['routing']['rules'] += [
            {'type': 'field', 'inboundTag': ['proxy'], 'outboundTag': 'direct'},
            {'type': 'field', 'inboundTag': ['proxy'], 'network': 'udp', 'port': '443',
             'outboundTag': 'block'},
        ]
        before = copy.deepcopy(config)
        ws.apply_warp_binding(config, OUTBOUND)
        tags = [rule.get('outboundTag') for rule in config['routing']['rules']]
        self.assertEqual(tags, ['api', 'block', 'warp-out', 'warp-out', 'direct', 'block'])
        # the operator's own rule with the panel's mark on it, and the rule
        # itself where it was written
        self.assertEqual(config['routing']['rules'][1], marked(before['routing']['rules'][2]))
        self.assertEqual(config['routing']['rules'][5], before['routing']['rules'][2])
        ws.remove_warp_binding(config)
        self.assertEqual(config, before)

    def test_every_block_rule_is_in_charge_and_no_rule_of_the_operator_moves(self):
        # Only the block rules that opened the list used to stay in charge.
        # A block written below a rule of any other kind, or one for some of
        # the inbounds only, was bypassed for client traffic just the same.
        # Moving them ahead fixed that and lost the operator's order: a
        # private destination on port 25 that went direct went block.
        config = plain_config()
        config['outbounds'].append({'protocol': 'blackhole', 'tag': 'block'})
        config['inbounds'].append({'port': 8444, 'protocol': 'vless', 'tag': 'other'})
        config['routing']['rules'] += [
            {'type': 'field', 'inboundTag': ['proxy'], 'domain': ['geosite:category-ads'],
             'outboundTag': 'block'},
            {'type': 'field', 'inboundTag': ['proxy'], 'ip': ['geoip:private'],
             'outboundTag': 'direct'},
            {'type': 'field', 'inboundTag': ['proxy', 'other'], 'network': 'udp',
             'port': '443', 'outboundTag': 'block'},
            {'type': 'field', 'ip': ['geoip:cn'], 'outboundTag': 'direct'},
            {'type': 'field', 'network': 'tcp,udp', 'port': '25', 'outboundTag': 'block'},
            {'type': 'field', 'inboundTag': ['other'], 'ip': ['geoip:private'],
             'outboundTag': 'direct'},
        ]
        before = copy.deepcopy(config)
        once = ws.apply_warp_binding(copy.deepcopy(config), OUTBOUND)
        rules = once['routing']['rules']
        self.assertEqual([rule.get('outboundTag') for rule in rules],
                         ['api', 'block', 'block', 'block', 'warp-out', 'warp-out',
                          'direct', 'block', 'direct', 'block', 'direct'])
        # Ahead of the tunnel: a marked copy of each block rule written
        # below a rule of another kind, in the order they were written,
        # each whole.
        self.assertEqual(rules[2:4],
                         [marked(before['routing']['rules'][i]) for i in (3, 5)])
        # The operator's rules stay where they were written, every one.
        self.assertEqual(rules[1], before['routing']['rules'][1])
        self.assertEqual(rules[6:], before['routing']['rules'][2:])
        # both inbounds are carried, the probe goes first
        self.assertEqual(rules[4]['inboundTag'], ['warp-probe'])
        self.assertEqual(rules[5]['inboundTag'], ['proxy', 'other'])
        # binding what is bound copies nothing again
        self.assertEqual(ws.apply_warp_binding(copy.deepcopy(once), OUTBOUND), once)
        # Taken out, the tunnel takes its copies along: the configuration is
        # what it was, to the last field.
        ws.remove_warp_binding(once)
        self.assertEqual(once, before)

    def test_a_block_rule_the_operator_wrote_twice_is_theirs_twice(self):
        # The same block rule opening the list and written again below it.
        # Binding makes a copy of the one below, a third one ahead of the
        # tunnel; taking the operator's own for it would lose them a rule.
        # Unbinding takes a copy out, whichever of the two equal ones ahead
        # of the tunnel is called that, and the routing is back as it was.
        rule = {'type': 'field', 'inboundTag': ['proxy'], 'port': '25',
                'outboundTag': 'block'}
        config = plain_config()
        config['outbounds'].append({'protocol': 'blackhole', 'tag': 'block'})
        config['routing']['rules'] += [
            copy.deepcopy(rule),
            {'type': 'field', 'inboundTag': ['proxy'], 'outboundTag': 'direct'},
            copy.deepcopy(rule),
        ]
        before = copy.deepcopy(config)
        once = ws.apply_warp_binding(copy.deepcopy(config), OUTBOUND)
        self.assertEqual([item.get('outboundTag') for item in once['routing']['rules']],
                         ['api', 'block', 'block', 'warp-out', 'warp-out', 'direct', 'block'])
        # the operator's two, exactly where they were written
        self.assertEqual(once['routing']['rules'][1], before['routing']['rules'][1])
        self.assertEqual(once['routing']['rules'][6], before['routing']['rules'][3])
        self.assertEqual(ws.apply_warp_binding(copy.deepcopy(once), OUTBOUND), once)
        ws.remove_warp_binding(once)
        self.assertEqual(once, before)

    def test_a_tunnel_of_the_operator_s_own_is_no_binding_of_the_panel_s(self):
        # A rule of the operator's own sending traffic into a tunnel leaves
        # no copies in the configuration, and the block rule they wrote
        # twice is theirs twice. Taken out, that rule goes alone. The
        # panel's binding in its place makes a copy, as for any other
        # configuration, and nothing of the operator's goes with it.
        rule = {'type': 'field', 'inboundTag': ['proxy'], 'port': '25',
                'outboundTag': 'block'}
        config = plain_config()
        config['outbounds'].append({'protocol': 'blackhole', 'tag': 'block'})
        config['routing']['rules'] += [
            copy.deepcopy(rule),
            {'type': 'field', 'inboundTag': ['proxy'], 'outboundTag': 'direct'},
            copy.deepcopy(rule),
            {'type': 'field', 'inboundTag': ['proxy'], 'outboundTag': 'warp-out'},
        ]
        self.assertFalse(ws.config_warp_managed(config))
        own = copy.deepcopy(config)
        self.assertTrue(ws.remove_warp_binding(own))
        self.assertEqual(own['routing']['rules'], config['routing']['rules'][:4])
        # bound by the panel: a third of the rule ahead of the tunnel
        before = copy.deepcopy(config)
        once = ws.apply_warp_binding(copy.deepcopy(config), OUTBOUND)
        self.assertEqual([item.get('outboundTag') for item in once['routing']['rules']],
                         ['api', 'block', 'block', 'warp-out', 'warp-out', 'direct', 'block'])
        self.assertEqual(ws.apply_warp_binding(copy.deepcopy(once), OUTBOUND), once)
        ws.remove_warp_binding(once)
        expected = copy.deepcopy(before)
        del expected['routing']['rules'][4]
        self.assertEqual(once, expected)

    def test_a_block_rule_for_an_inbound_that_is_not_there_breaks_nothing(self):
        # A rule for an inbound the configuration does not have matches
        # nothing, so the tunnel need not copy it. Opening the list, it must
        # not hide the copies made for the rules below it either.
        config = plain_config()
        config['outbounds'].append({'protocol': 'blackhole', 'tag': 'block'})
        config['routing']['rules'] += [
            {'type': 'field', 'inboundTag': ['ghost'], 'port': '25', 'outboundTag': 'block'},
            {'type': 'field', 'inboundTag': ['proxy'], 'outboundTag': 'direct'},
            {'type': 'field', 'inboundTag': ['proxy'], 'port': '25', 'outboundTag': 'block'},
        ]
        before = copy.deepcopy(config)
        once = ws.apply_warp_binding(copy.deepcopy(config), OUTBOUND)
        self.assertEqual([item.get('outboundTag') for item in once['routing']['rules']],
                         ['api', 'block', 'block', 'warp-out', 'warp-out', 'direct', 'block'])
        self.assertEqual(once['routing']['rules'][2], marked(before['routing']['rules'][3]))
        self.assertEqual(ws.apply_warp_binding(copy.deepcopy(once), OUTBOUND), once)
        ws.remove_warp_binding(once)
        self.assertEqual(once, before)

    def test_what_was_never_bound_keeps_its_repeated_rules(self):
        # Two equal block rules in a configuration the panel never bound are
        # the operator's, both of them: there are no copies of the panel's.
        rule = {'type': 'field', 'inboundTag': ['proxy'], 'port': '25',
                'outboundTag': 'block'}
        config = plain_config()
        config['outbounds'].append({'protocol': 'blackhole', 'tag': 'block'})
        config['routing']['rules'] += [copy.deepcopy(rule), copy.deepcopy(rule)]
        before = copy.deepcopy(config)
        self.assertFalse(ws.remove_warp_binding(config))
        self.assertEqual(config, before)

    # The report on #451: a copy was told from a rule of the operator's by
    # being equal to one written below, and that broke as soon as they
    # changed that rule while the instance was linked.

    def test_a_block_rule_edited_while_linked_leaves_no_copy_of_the_old_one(self):
        linked = ws.apply_warp_binding(config_with_a_block_rule_below(), OUTBOUND)
        the_operator_s(linked, '25')['port'] = '26'      # in the config editor, on a save
        again = ws.apply_warp_binding(linked, OUTBOUND)
        self.assertEqual(rule_tags(again),
                         ['api', 'block', 'warp-out', 'warp-out', 'direct', 'block'])
        self.assertEqual(again['routing']['rules'][1]['port'], '26')
        self.assertEqual(ws.apply_warp_binding(copy.deepcopy(again), OUTBOUND), again)
        ws.remove_warp_binding(again)
        written = config_with_a_block_rule_below()
        written['routing']['rules'][2]['port'] = '26'
        self.assertEqual(again, written)

    def test_the_same_edit_by_hand_leaves_no_copy_either(self):
        linked = ws.apply_warp_binding(config_with_a_block_rule_below(), OUTBOUND)
        the_operator_s(linked, '25')['port'] = '26'      # on the server, with no save
        ws.remove_warp_binding(linked)
        written = config_with_a_block_rule_below()
        written['routing']['rules'][2]['port'] = '26'
        self.assertEqual(linked, written)

    def test_a_block_rule_deleted_while_linked_takes_its_copy_along(self):
        for saved_again in (False, True):
            with self.subTest(saved_again=saved_again):
                linked = ws.apply_warp_binding(config_with_a_block_rule_below(), OUTBOUND)
                linked['routing']['rules'].remove(the_operator_s(linked, '25'))
                if saved_again:
                    linked = ws.apply_warp_binding(linked, OUTBOUND)
                    self.assertEqual(rule_tags(linked), ['api', 'warp-out', 'warp-out', 'direct'])
                ws.remove_warp_binding(linked)
                written = config_with_a_block_rule_below()
                del written['routing']['rules'][2]
                self.assertEqual(linked, written)

    def test_the_same_rule_twice_with_the_one_below_edited_while_linked(self):
        config = config_with_a_block_rule_below()
        config['routing']['rules'].insert(1, block_rule())   # theirs, opening the list
        linked = ws.apply_warp_binding(config, OUTBOUND)
        self.assertEqual(rule_tags(linked),
                         ['api', 'block', 'block', 'warp-out', 'warp-out', 'direct', 'block'])
        the_operator_s(linked, '25')['port'] = '26'
        again = ws.apply_warp_binding(linked, OUTBOUND)
        self.assertEqual(rule_tags(again),
                         ['api', 'block', 'block', 'warp-out', 'warp-out', 'direct', 'block'])
        ws.remove_warp_binding(again)
        written = config_with_a_block_rule_below()
        written['routing']['rules'].insert(1, block_rule())
        written['routing']['rules'][3]['port'] = '26'
        self.assertEqual(again, written)

    def test_a_copy_is_marked_as_the_panel_s_and_no_rule_of_the_operator_s_is(self):
        # The mark is a field of the panel's own: the core reads the fields
        # it knows and no others, and the mark says whose rule it is however
        # the rule it was made from changes afterwards.
        written = config_with_a_block_rule_below()
        linked = ws.apply_warp_binding(copy.deepcopy(written), OUTBOUND)
        made = linked['routing']['rules'][1]
        self.assertEqual(made, marked(written['routing']['rules'][2]))
        self.assertEqual({key: value for key, value in made.items() if key != ws.WARP_COPY_MARK},
                         written['routing']['rules'][2])
        # the operator's own rule, exactly as written
        self.assertEqual(linked['routing']['rules'][5], written['routing']['rules'][2])
        self.assertEqual([rule.get(ws.WARP_COPY_MARK) for rule in linked['routing']['rules']
                          if rule.get(ws.WARP_COPY_MARK)], [True])

    def test_copies_made_before_the_mark_existed_are_taken_for_the_panel_s(self):
        # A binding made by a panel that did not mark its copies yet. Taken
        # out, the copies go with it as they did; bound again, they are made
        # anew, marked, and none is left twice.
        legacy = ws.apply_warp_binding(config_with_a_block_rule_below(), OUTBOUND)
        for rule in legacy['routing']['rules']:
            rule.pop(ws.WARP_COPY_MARK, None)
        again = ws.apply_warp_binding(copy.deepcopy(legacy), OUTBOUND)
        self.assertEqual(rule_tags(again),
                         ['api', 'block', 'warp-out', 'warp-out', 'direct', 'block'])
        self.assertEqual(again['routing']['rules'][1], marked(block_rule()))
        ws.remove_warp_binding(legacy)
        self.assertEqual(legacy, config_with_a_block_rule_below())

    def test_a_rule_the_operator_keeps_with_the_mark_below_the_tunnel_is_theirs(self):
        # Copied by hand off the panel's copy and kept below the tunnel's
        # rules: the panel makes a copy of it as of any block rule of theirs,
        # and takes nothing of theirs out with its own.
        written = config_with_a_block_rule_below()
        written['routing']['rules'][2] = marked(block_rule())
        linked = ws.apply_warp_binding(copy.deepcopy(written), OUTBOUND)
        self.assertEqual(rule_tags(linked),
                         ['api', 'block', 'warp-out', 'warp-out', 'direct', 'block'])
        ws.remove_warp_binding(linked)
        self.assertEqual(linked, written)

    def test_binding_is_idempotent_and_leaves_no_trace_when_removed(self):
        config = plain_config()
        before = copy.deepcopy(config)
        once = ws.apply_warp_binding(copy.deepcopy(config), OUTBOUND)
        twice = ws.apply_warp_binding(copy.deepcopy(once), OUTBOUND)
        self.assertEqual(once, twice)
        self.assertEqual(once['outbounds'][0], OUTBOUND)
        self.assertTrue(ws.config_warp_bound(once))
        self.assertFalse(ws.config_warp_bound(config))
        self.assertTrue(ws.remove_warp_binding(once))
        self.assertEqual(once, before)
        self.assertFalse(ws.remove_warp_binding(once))

    def test_an_edited_tunnel_is_replaced_by_the_identity(self):
        config = bound_config(key='AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=')
        ws.apply_warp_binding(config, OUTBOUND)
        self.assertEqual(live_secret(config), PRIVATE_KEY)
        self.assertEqual(len([o for o in config['outbounds'] if ws.is_warp_outbound(o)]), 1)

    def test_whose_tunnel_a_configuration_carries(self):
        self.assertFalse(ws.config_warp_managed(plain_config()))
        self.assertTrue(ws.config_warp_managed(bound_config()))
        self.assertFalse(ws.config_warp_managed(None))
        # The outbound under the panel's tag and a rule of the operator's own
        # sending traffic into it: bound, and none of the panel's.
        own = plain_config()
        own['outbounds'].insert(0, copy.deepcopy(OUTBOUND))
        own['routing']['rules'].append(
            {'type': 'field', 'inboundTag': ['proxy'], 'outboundTag': 'warp-out'})
        self.assertTrue(ws.config_warp_bound(own))
        self.assertFalse(ws.config_warp_managed(own))
        # the probe gone from the inbounds, its rule left behind
        edited = bound_config()
        edited['inbounds'] = [item for item in edited['inbounds']
                              if item['tag'] != 'warp-probe']
        self.assertTrue(ws.config_warp_managed(edited))

    def test_throwaway_and_trace_verdict(self):
        key = ws.warp_throwaway_key()
        self.assertEqual(len(base64.b64decode(key)), 32)
        self.assertEqual(ws.warp_probe_verdict('ip=%s\nwarp=on\n' % EGRESS), (True, EGRESS))
        self.assertEqual(ws.warp_probe_verdict('warp=plus\nip=1.2.3.4'), (True, '1.2.3.4'))
        self.assertEqual(ws.warp_probe_verdict('warp=off\nip=1.2.3.4'), (False, '1.2.3.4'))
        self.assertEqual(ws.warp_probe_verdict('<html>301</html>'), (False, ''))
        self.assertEqual(ws.warp_probe_verdict(''), (False, ''))


# --- the manager: what reaches the server ---------------------------------------

class XrayManagerWarpTests(unittest.TestCase):
    def setUp(self):
        from managers.xray_manager import XrayManager
        self.host = FakeHost()
        self.manager = XrayManager(self.host, 'xray')
        self.addCleanup(mock.patch.stopall)
        patcher = mock.patch.object(
            XrayManager, '_write_server_json',
            lambda mgr, data, restart=True, **_: self._write(mgr, data, restart))
        patcher.start()
        self.writes = []

    def _write(self, mgr, data, restart):
        if self.host.fail_unbind_write and not ws.config_warp_bound(data):
            raise RuntimeError('Xray did not come back')
        self.writes.append((copy.deepcopy(data), restart))
        self.host.log.append(('write', data))
        self.host.files[CONFIG_PATH] = json.dumps(data)

    def with_identity(self, alive=True):
        self.host.files.update(identity_files())
        if alive:
            self.host.alive.add(PRIVATE_KEY)

    def test_identity_lives_in_the_config_directory_of_the_instance(self):
        from managers.xray_manager import XrayManager
        self.assertEqual(self.manager.warp_dir(), '/opt/amnezia/xray/warp')
        self.assertEqual(XrayManager(self.host, 'xray__3').warp_dir(), '/opt/amnezia/xray-3/warp')

    def test_identity_is_read_inside_the_container_first(self):
        self.with_identity()
        account, profile = self.manager.warp_identity()
        self.assertEqual(account, ACCOUNT.strip())
        self.assertIn('PrivateKey = %s' % PRIVATE_KEY, profile)
        # where the registration wrote it, and only file names on the way
        self.assertEqual(self.host.commands, [
            'docker exec amnezia-xray cat %s/account.toml' % WARP_DIR,
            'docker exec amnezia-xray cat %s/warp0.conf' % WARP_DIR])
        self.assertNotIn(PRIVATE_KEY, ' '.join(self.host.commands))
        self.assertTrue(self.manager.warp_has_identity())

    def test_identity_of_a_stopped_container_is_read_on_the_host(self):
        self.with_identity()
        self.host.container_state = (True, False)
        self.assertEqual(self.manager.warp_identity(),
                         (ACCOUNT.strip(), ws.sanitize_warp_profile(RAW_PROFILE).strip()))
        self.assertEqual(self.host.commands, [
            'docker exec amnezia-xray cat %s/account.toml' % WARP_DIR,
            'cat %s/account.toml' % WARP_DIR,
            'docker exec amnezia-xray cat %s/warp0.conf' % WARP_DIR,
            'cat %s/warp0.conf' % WARP_DIR])

    def test_identity_of_a_container_that_keeps_its_own_copy(self):
        # The first server this was tried on refused the link as an unreadable
        # profile: the registration had written the identity inside the
        # container, and the panel looked for it on the host only.
        self.with_identity()
        self.host.host_identity = False
        account, profile = self.manager.warp_identity()
        self.assertEqual(account, ACCOUNT.strip())
        self.assertIn('PrivateKey = %s' % PRIVATE_KEY, profile)
        self.assertTrue(self.manager.warp_has_identity())
        self.assertEqual(self.manager.warp_outbound(), OUTBOUND)
        self.assertFalse([c for c in self.host.commands if c.startswith('cat ')])

    def test_missing_identity_is_empty_and_the_log_says_why(self):
        with self.assertLogs('managers.xray_manager', level='WARNING') as logs:
            self.assertEqual(self.manager.warp_identity(), ('', ''))
        self.assertEqual(len(logs.output), 2)
        self.assertIn('xray: account.toml cannot be read: No such file', logs.output[0])
        # a file the container has not got is not looked for on the host
        self.assertEqual(self.host.commands, [
            'docker exec amnezia-xray cat %s/account.toml' % WARP_DIR,
            'docker exec amnezia-xray cat %s/warp0.conf' % WARP_DIR])
        self.assertFalse(self.manager.warp_has_identity())

    def test_unusable_identity_logs_which_half_not_what_is_in_it(self):
        self.host.files[WARP_DIR + '/warp0.conf'] = ws.sanitize_warp_profile(RAW_PROFILE)
        with self.assertLogs('managers.xray_manager', level='WARNING') as logs:
            with self.assertRaises(ws.SrvWarpError) as ctx:
                self.manager.warp_outbound()
        self.assertEqual(ctx.exception.code, 'srv_warp_profile_invalid')
        self.assertIn('account.toml missing, warp0.conf read', logs.output[-1])
        self.assertNotIn(PRIVATE_KEY, ' '.join(logs.output))

    def test_forgetting_the_identity_removes_it_on_the_host_and_inside(self):
        self.with_identity()
        self.host.commands.clear()
        self.manager.warp_forget_identity()
        self.assertEqual(self.host.commands, [
            'rm -rf %s' % WARP_DIR, 'docker exec amnezia-xray rm -rf %s' % WARP_DIR])
        self.assertNotIn(WARP_DIR + '/account.toml', self.host.files)

    def test_forgetting_the_identity_needs_one_of_the_two_places(self):
        # refused on the host, gone from the container: enough
        self.with_identity()
        self.host.fail_host_rm = True
        self.manager.warp_forget_identity()
        self.assertNotIn(WARP_DIR + '/account.toml', self.host.files)
        # refused on the host and no container to remove it in
        self.with_identity()
        self.host.container_state = (True, False)
        with self.assertRaises(RuntimeError) as ctx:
            self.manager.warp_forget_identity()
        self.assertIn('Permission denied', str(ctx.exception))

    # The client id of the registration. A device sends zeros, as any
    # WireGuard device does, unless zeros were refused for it once and the
    # id's bytes carried; only a proof that zeros were refused asks
    # Cloudflare for the id, which wgcf keeps nowhere.
    def test_nothing_is_asked_and_zeros_are_sent_while_they_carry(self):
        self.with_identity()
        self.assertEqual(self.manager.warp_outbound(), OUTBOUND)
        self.assertNotIn('reserved', self.manager.warp_outbound()['settings'])
        self.assertEqual(self.lookups(), [])

    def test_a_client_id_kept_by_an_earlier_build_does_not_change_what_is_sent(self):
        # The build before this one wrote the id down as soon as a link asked
        # for it, and sent its bytes. One server's tunnel crawled with them.
        self.with_identity()
        self.host.files[CLIENT_PATH] = CLIENT_FILE
        self.assertEqual(self.manager.warp_outbound(), OUTBOUND)
        self.assertEqual(self.lookups(), [])

    def test_the_bytes_are_sent_once_zeros_were_refused_for_the_device(self):
        self.with_identity()
        self.host.files[CLIENT_PATH] = REQUIRED_FILE
        self.assertEqual(self.manager.warp_outbound(), BYTES_OUTBOUND)
        self.assertEqual(self.lookups(), [])

    def test_the_client_id_of_another_account_is_not_sent(self):
        # A profile imported over an earlier identity, or an account put
        # back by hand: the client id on disk belongs to nobody.
        self.with_identity()
        self.host.files[CLIENT_PATH] = '00000000-0000-4000-8000-000000000000\n%s\nrequired\n' % CLIENT_ID
        self.assertEqual(self.manager.warp_outbound(), OUTBOUND)

    def test_cloudflare_is_asked_once_and_only_by_whoever_needs_the_id(self):
        self.with_identity()
        self.assertEqual(self.manager.warp_client_id(), CLIENT_ID)
        (lookup,) = self.lookups()
        # wgcf's own request to read a device back; the id comes from the file
        self.assertIn('https://api.cloudflareclient.com/v0a1922/reg/$id', lookup)
        # the token goes from the file into the request, never onto a command line
        self.assertNotIn('Bearer tok', lookup)
        self.assertNotIn("'tok'", lookup)
        self.assertEqual(self.host.files[CLIENT_PATH], CLIENT_FILE)
        # told of is not needed: the device still sends zeros
        self.assertEqual(self.manager.warp_outbound(), OUTBOUND)
        self.assertEqual(self.manager.warp_client_id(), CLIENT_ID)
        self.assertEqual(len(self.lookups()), 1)

    def test_no_client_id_means_zeros_and_the_log_says_what_cloudflare_answered(self):
        self.with_identity()
        self.host.client_id, self.host.api_status = '', 403
        with self.assertLogs('managers.xray_manager', level='WARNING') as logs:
            self.assertEqual(self.manager.warp_client_id(), '')
        self.assertIn('no client id: Cloudflare told no client id (http 403)', logs.output[0])
        self.assertNotIn(CLIENT_PATH, self.host.files)
        self.assertEqual(self.manager.warp_outbound(), OUTBOUND)
        self.assertEqual(len(self.lookups()), 1)

    def test_a_container_that_keeps_its_own_copy_is_asked_in_too(self):
        self.with_identity()
        self.host.host_identity = False
        self.assertEqual(self.manager.warp_client_id(), CLIENT_ID)
        self.assertEqual(self.manager.warp_outbound(), OUTBOUND)
        self.assertTrue(all(c.startswith('docker exec amnezia-xray ') for c in self.host.commands))

    def lookups(self):
        """The requests made of Cloudflare for the client id (the modes that
        say what the device sends carry the same script, and ask nothing)."""
        return [c for c in self.host.commands if '[ "ask" != ask ]' in c]

    def test_what_the_device_sends_is_kept_with_the_identity(self):
        self.with_identity()
        self.host.files[CLIENT_PATH] = CLIENT_FILE
        self.assertTrue(self.manager.warp_sends(True))
        self.assertEqual(self.host.files[CLIENT_PATH], REQUIRED_FILE)
        self.assertEqual(self.manager.warp_outbound(), BYTES_OUTBOUND)
        self.assertTrue(self.manager.warp_sends(False))
        self.assertEqual(self.host.files[CLIENT_PATH], CLIENT_FILE)
        self.assertEqual(self.manager.warp_outbound(), OUTBOUND)

    def test_nothing_can_be_sent_of_a_client_id_nobody_kept(self):
        self.with_identity()
        with self.assertLogs('managers.xray_manager', level='WARNING') as logs:
            self.assertFalse(self.manager.warp_sends(True))
        self.assertIn('the client id did not change: no client id is kept', logs.output[0])
        self.assertNotIn(CLIENT_PATH, self.host.files)

    def test_stale_means_the_configuration_no_longer_matches_the_identity(self):
        self.assertFalse(self.manager.warp_bound())
        self.host.files.pop(CONFIG_PATH, None)
        with self.assertRaises(RuntimeError):
            self.manager.warp_stale()
        self.host.files[CONFIG_PATH] = json.dumps(bound_config())
        self.assertEqual(self.manager.warp_stale(), (True, True))    # no identity at all
        self.with_identity()
        self.assertEqual(self.manager.warp_stale(), (True, False))
        self.host.files[CONFIG_PATH] = json.dumps(bound_config(key=ws.warp_throwaway_key()))
        self.assertEqual(self.manager.warp_stale(), (True, True))    # a restored backup

    def test_bind_puts_the_tunnel_into_the_live_configuration(self):
        self.with_identity()
        self.manager.warp_bind()
        ((written, restart),) = self.writes
        self.assertTrue(restart)
        self.assertEqual(written['outbounds'][0], OUTBOUND)
        self.assertEqual(live_secret(written), PRIVATE_KEY)
        self.assertTrue(self.manager.warp_bound())

    def test_unbind_reports_nothing_to_do_without_writing(self):
        self.assertFalse(self.manager.warp_unbind())
        self.assertEqual(self.writes, [])

    def test_unbind_gives_the_original_back(self):
        self.host.files[CONFIG_PATH] = json.dumps(bound_config())
        self.assertTrue(self.manager.warp_unbind())
        ((written, restart),) = self.writes
        self.assertTrue(restart)
        self.assertEqual(written, plain_config())

    def test_keep_bound_reinstates_a_tunnel_an_editor_dropped(self):
        self.with_identity()
        edited = plain_config()
        self.manager.warp_keep_bound(edited)
        self.assertEqual(edited['outbounds'][0], OUTBOUND)
        self.assertEqual(self.writes, [])

    def test_live_probe_goes_through_the_loopback_proxy(self):
        self.host.files[CONFIG_PATH] = json.dumps(bound_config())
        self.assertEqual(self.manager.warp_probe(), {'ok': False, 'ip': '', 'detail': 'no answer (curl exit 28)'})
        self.with_identity()
        probe = self.manager.warp_probe()
        self.assertEqual((probe['ok'], probe['ip']), (True, EGRESS))
        self.assertEqual(self.host.commands[-1],
                         "docker exec amnezia-xray sh -c 'curl -s -m 12 -x http://127.0.0.1:10809 https://1.1.1.1/cdn-cgi/trace'")

    def test_probe_detail_never_carries_the_address(self):
        detail = self.manager._probe_detail('ip=1.2.3.4\nwarp=off\n', '', 0)
        self.assertEqual(detail, 'warp=off')

    def test_identity_proof_runs_a_core_beside_the_live_one_and_keeps_the_key_off_the_command_line(self):
        self.host.alive.add(PRIVATE_KEY)
        proof = self.manager.warp_prove_identity(OUTBOUND)
        self.assertEqual((proof['ok'], proof['ip']), (True, EGRESS))
        self.assertIn('Received handshake response', proof['detail'])
        (script,) = self.host.scripts
        self.assertEqual(self.host.commands, [])
        # on the instance's own network stack, from the instance's own image
        self.assertTrue(script.startswith(
            'docker run --rm -i --network container:amnezia-xray --entrypoint="" '
            'amneziavpn/amnezia-xray sh -c \''), script[:110])
        self.assertIn("<<'__WARP_PROBE_CONFIG__'", script)
        head, _, body = script.partition("<<'__WARP_PROBE_CONFIG__'\n")
        # the key travels in the heredoc the SFTP upload carries, nowhere else
        self.assertNotIn(PRIVATE_KEY, head)
        self.assertIn(json.dumps(OUTBOUND), body)
        self.assertNotIn(PRIVATE_KEY, self.host.commands and ' '.join(self.host.commands))
        # one outbound and nothing else in the probe: no inbound but the loopback proxy
        probe_config = json.loads([line for line in body.splitlines() if line.startswith('{')][0])
        self.assertEqual([item['tag'] for item in probe_config['inbounds']], ['warp-probe'])
        self.assertEqual([item['tag'] for item in probe_config['outbounds']], ['warp-out'])
        # the same loopback as the live core: not the same port
        self.assertEqual(probe_config['inbounds'][0]['port'], 10810)
        self.assertEqual(ws.WARP_PROBE_PORT, 10809)
        self.assertIn('-x http://127.0.0.1:10810 ', script)
        # a handshake nobody answers says nothing below debug
        self.assertEqual(probe_config['log'], {'loglevel': 'debug', 'access': 'none'})
        # attempts x (bounded attempt + a second), and room for the core to start
        self.assertEqual(self.host.script_timeouts, [8 * 7 + 30])

    def sent_by_the_proofs(self):
        """The warp outbound each proof script ran, in order."""
        return [json.loads([line for line in script.partition("<<'__WARP_PROBE_CONFIG__'\n")[2]
                            .splitlines() if line.startswith('{')][0])['outbounds'][0]
                for script in self.host.scripts]

    def test_identity_proof_refusal_says_what_it_found(self):
        # refused with zeros and with the bytes of the registration: both
        # attempts are named, each with what the next step depends on
        self.with_identity(alive=False)
        proof = self.manager.warp_prove_identity(OUTBOUND, timeout=3)
        self.assertFalse(proof['ok'])
        self.assertEqual(len(self.host.scripts), 2)
        first, _, second = proof['detail'].partition(' | reserved=')
        self.assertTrue(first.startswith(
            'reserved=[0, 0, 0] curl=28 core=running endpoint=162.159.192.1 162.159.193.1'),
            proof['detail'])
        self.assertIn('dial=162.159.192.1:2408', first)
        self.assertIn('direct=warp=off', first)
        self.assertIn('Handshake did not complete after 5 seconds', first)
        self.assertTrue(second.startswith('[1, 165, 214] curl=28 core=running'), second)
        # zeros first, as the device sends them; then the registration's bytes
        self.assertEqual([item['settings'].get('reserved') for item in self.sent_by_the_proofs()],
                         [None, [1, 165, 214]])
        self.assertEqual(len(self.lookups()), 1)
        # refused both ways: nothing was changed in what the device sends
        self.assertEqual(self.host.files[CLIENT_PATH], CLIENT_FILE)
        self.assertEqual(self.manager.warp_outbound(), OUTBOUND)
        # the lines that say nothing, and the stamps before those that do
        self.assertNotIn('Routine:', proof['detail'])
        self.assertNotIn('2026/12/03', proof['detail'])
        self.assertNotIn(PRIVATE_KEY, proof['detail'])

    def test_a_refusal_has_no_second_attempt_without_a_client_id_to_send(self):
        self.with_identity(alive=False)
        self.host.client_id = ''
        self.assertFalse(self.manager.warp_prove_identity(OUTBOUND, timeout=2)['ok'])
        self.assertEqual(len(self.host.scripts), 1)
        self.assertNotIn(CLIENT_PATH, self.host.files)

    def test_the_registration_bytes_are_sent_where_zeros_are_refused(self):
        # A network that leaves a device sending zeros unanswered and answers
        # one sending the bytes of its registration: from then on the device
        # sends those, and the log says so once.
        self.with_identity()
        self.host.bytes_alive = True
        with self.assertLogs('managers.xray_manager', level='WARNING') as logs:
            proof = self.manager.warp_prove_identity(OUTBOUND, timeout=2)
        self.assertEqual((proof['ok'], proof['ip']), (True, EGRESS))
        self.assertEqual(len(self.host.scripts), 2)
        self.assertEqual(self.host.files[CLIENT_PATH], REQUIRED_FILE)
        self.assertEqual(self.manager.warp_outbound(), BYTES_OUTBOUND)
        self.assertIn('zeros were refused; it sends the bytes of its registration', logs.output[0])

    def test_zeros_are_back_where_the_bytes_are_refused(self):
        # The other way round: a device marked as needing its bytes, on a
        # network that answers zeros and not them.
        self.with_identity()
        self.host.files[CLIENT_PATH] = REQUIRED_FILE
        self.host.bytes_refused = True
        proof = self.manager.warp_prove_identity(self.manager.warp_outbound(), timeout=2)
        self.assertEqual((proof['ok'], proof['ip']), (True, EGRESS))
        self.assertEqual([item['settings'].get('reserved') for item in self.sent_by_the_proofs()],
                         [[1, 165, 214], None])
        self.assertEqual(self.host.files[CLIENT_PATH], CLIENT_FILE)
        self.assertEqual(self.manager.warp_outbound(), OUTBOUND)
        # nothing was asked of Cloudflare: the file already had the id
        self.assertEqual(self.lookups(), [])

    def test_identity_proof_keeps_the_facts_whatever_the_core_logged(self):
        self.host.alive.add(PRIVATE_KEY)
        self.host.proof_log = ''.join(
            '[Debug] line %d\n' % at for at in range(400))
        proof = self.manager.warp_prove_identity(OUTBOUND)
        facts, _, core = proof['detail'].partition(' | ')
        self.assertTrue(facts.startswith('reserved=[0, 0, 0] curl=0 '), proof['detail'])
        self.assertIn('direct=warp=off', facts)
        self.assertLessEqual(len(core), 1000)
        self.assertIn('line 399', core)

    def test_identity_proof_that_never_ran_says_why(self):
        self.host.script_failure = ('', 'sudo: a password is required', 1)
        proof = self.manager.warp_prove_identity(OUTBOUND)
        self.assertEqual((proof['ok'], proof['detail']), (False, 'sudo: a password is required'))
        # nothing ran: a second attempt would run into the same thing
        self.assertEqual(len(self.host.scripts), 1)

    def test_proof_output_is_split_by_its_markers(self):
        split = self.manager._proof_sections
        self.assertEqual(
            split('__WARP_TRACE__\nwarp=on\n__WARP_FACTS__\ncurl=0\n'
                  '__WARP_CORE__\nlog\n__WARP_END__\n'),
            {'trace': 'warp=on', 'facts': 'curl=0', 'core': 'log', 'end': ''})
        self.assertEqual(split(''), {})
        self.assertEqual(split('the container would not start'), {})

    def test_restore_puts_a_configuration_back_once(self):
        before = self.manager.live_config()
        self.host.files[CONFIG_PATH] = json.dumps(bound_config())
        self.assertTrue(self.manager.warp_restore(before))
        self.assertEqual(json.loads(self.host.files[CONFIG_PATH]), before)
        # already live: no restart for nothing
        self.assertFalse(self.manager.warp_restore(before))
        self.assertEqual(len(self.writes), 1)
        # what the caller holds is its own copy of the live configuration
        held = self.manager.live_config()
        held['outbounds'].clear()
        self.assertEqual(len(self.manager.live_config()['outbounds']), 1)

    @unittest.skipUnless(shutil.which('bash'), 'bash not available')
    def test_identity_proof_script_is_valid_bash(self):
        script = self.manager._WARP_IDENTITY_PROBE.replace('__CONTAINER__', 'c') \
            .replace('__IMAGE__', 'img').replace('__TRIES__', '8').replace('__CURL__', '6') \
            .replace('__PORT__', '10810').replace('__URL__', 'url').replace('__HOST__', 'host') \
            .replace('__LINES__', '30').replace('__CONFIG__\n', '{}\n')
        for left in ('__CONTAINER__', '__IMAGE__', '__TRIES__', '__CURL__', '__PORT__',
                     '__URL__', '__HOST__', '__LINES__', '__CONFIG__'):
            self.assertNotIn(left, script)
        with tempfile.NamedTemporaryFile('w', suffix='.sh', delete=False) as handle:
            handle.write(script)
        self.addCleanup(os.remove, handle.name)
        result = __import__('subprocess').run(['bash', '-n', handle.name], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    @unittest.skipUnless(shutil.which('bash'), 'bash not available')
    def test_client_id_script_runs_under_a_shell_as_wgcf_would_ask(self):
        """The client id script as the container runs it, in each of its
        modes, with a curl that answers like Cloudflare and tells on what it
        was asked."""
        import subprocess
        from managers.xray_manager import XrayManager
        tmp = tempfile.mkdtemp().replace('\\', '/')
        self.addCleanup(shutil.rmtree, tmp, True)
        warp, capture = tmp + '/warp', tmp + '/capture'
        stdin = tmp + '/stdin'
        os.mkdir(warp)
        account, kept = warp + '/account.toml', warp + '/client_id'
        answer_file = tmp + '/device.json'

        def harness(mode):
            return '''set -eu
umask 077
curl() {
  cat > "$STDIN"
  printf '%s\\n' "$@" > "$CAPTURE"
  out=""
  while [ $# -gt 0 ]; do case "$1" in -o) out="$2"; shift;; esac; shift; done
  printf '%s' "$ANSWER" > "$out"
  printf '%s' "$STATUS"
}
__SCRIPT__
'''.replace('__SCRIPT__', XrayManager._WARP_CLIENT_ID
            .replace('__DIR__', shlex.quote(warp))
            .replace('__MODE__', mode)
            .replace('/tmp/.warp-device.json', answer_file))

        def prepare(account_text=ACCOUNT, kept_text=None):
            """The identity directory before the script runs: account.toml
            as given, a client id file only when given, nothing asked yet."""
            for path in (kept, capture, answer_file, kept + '.new'):
                if os.path.exists(path):
                    os.remove(path)
            with open(account, 'w', newline='\n') as handle:
                handle.write(account_text)
            if kept_text is not None:
                with open(kept, 'w', newline='\n') as handle:
                    handle.write(kept_text)

        def run(answer, status='200', mode='ask'):
            """The script once, in ``mode``, against an identity as it stands."""
            for path in (capture, answer_file, stdin):
                if os.path.exists(path):
                    os.remove(path)
            env = dict(os.environ, CAPTURE=capture, ANSWER=answer, STATUS=status,
                       STDIN=stdin)
            result = subprocess.run(['bash', '-c', harness(mode)], capture_output=True,
                                    text=True, env=env, timeout=60)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(os.path.exists(answer_file))      # nothing of the answer stays
            self.assertFalse(os.path.exists(kept + '.new'))    # nor half a new file
            self.assertNotIn('tok\n', result.stdout)            # nor the token
            return result.stdout

        def asked():
            if not os.path.exists(capture):
                return []
            with open(capture, encoding='utf-8') as handle:
                return handle.read().rstrip('\n').split('\n')

        def fed():
            """What curl was read on its stdin; None when it was not asked."""
            if not os.path.exists(stdin):
                return None
            with open(stdin, encoding='utf-8') as handle:
                return handle.read()

        def kept_text():
            with open(kept, encoding='utf-8') as handle:
                return handle.read()

        told = 'device=%s\nclient_id=%s\n' % (DEVICE_ID, CLIENT_ID)
        # ``ask``: wgcf's request to read a device back, headers and all
        for spacing in ('', ' '):
            answer = '{"id":"%s","token":"other","config":{"client_id":%s"%s", "peers":[]}}' \
                % (DEVICE_ID, spacing, CLIENT_ID)
            with self.subTest(spacing=spacing or 'none'):
                prepare()
                self.assertEqual(run(answer), told)
                self.assertEqual(asked(), [
                    '-s', '-m', '20', '--http1.1', '--tlsv1.2', '--tls-max', '1.2',
                    '-o', answer_file, '-w', '%{http_code}',
                    # a config read on stdin carries the one header that
                    # must not be the argument of a process
                    '-K', '-',
                    '-H', 'User-Agent: okhttp/3.12.1',
                    '-H', 'CF-Client-Version: a-6.3-1922',
                    'https://api.cloudflareclient.com/v0a1922/reg/' + DEVICE_ID])
                self.assertEqual(fed(), 'header = "Authorization: Bearer tok"\n')
                self.assertNotIn('tok', ' '.join(asked()))
                self.assertEqual(kept_text(), CLIENT_FILE)
                if os.name != 'nt':                   # kept to the account's owner
                    self.assertEqual(oct(os.stat(kept).st_mode & 0o777), '0o600')
                # kept: the next lookup reads the file and asks nothing
                self.assertEqual(run(''), told)
                self.assertEqual(asked(), [])
                # a file that says the device needs its bytes is left as it is
                prepare(kept_text=REQUIRED_FILE)
                self.assertEqual(run(''), told)
                self.assertEqual(kept_text(), REQUIRED_FILE)
        # the file names another device: asked again, and replaced
        prepare(kept_text='00000000-0000-4000-8000-000000000000\nAAAA\n')
        self.assertEqual(run('{"config":{"client_id":"%s"}}' % CLIENT_ID), told)
        self.assertNotEqual(asked(), [])
        self.assertEqual(kept_text(), CLIENT_FILE)
        # Cloudflare refuses the token, or has nothing to say: no file, and
        # the status is what the log gets
        prepare()
        self.assertEqual(run('', '403'), 'Cloudflare told no client id (http 403)\n')
        self.assertFalse(os.path.exists(kept))
        prepare()
        self.assertEqual(run('{"config":{"client_id":""}}'),
                         'Cloudflare told no client id (http 200)\n')
        self.assertFalse(os.path.exists(kept))
        # no token, no device: nothing is asked
        prepare("license_key = ''\n")
        self.assertEqual(run(''), 'account.toml has no token or no device id\n')
        self.assertEqual(asked(), [])
        # ``required`` and ``zeros``: what the device sends from now on, from
        # the file, with no request to Cloudflare
        prepare(kept_text=CLIENT_FILE)
        self.assertEqual(run('', mode='required'), told)
        self.assertEqual(kept_text(), REQUIRED_FILE)
        if os.name != 'nt':
            self.assertEqual(oct(os.stat(kept).st_mode & 0o777), '0o600')
        self.assertEqual(run('', mode='zeros'), told)
        self.assertEqual(kept_text(), CLIENT_FILE)
        self.assertEqual(asked(), [])
        # nothing to say it with: no file, or one of another account
        prepare()
        self.assertEqual(run('', mode='required'), 'no client id is kept for this account\n')
        self.assertFalse(os.path.exists(kept))
        self.assertEqual(asked(), [])
        prepare(kept_text='00000000-0000-4000-8000-000000000000\n%s\n' % CLIENT_ID)
        self.assertEqual(run('', mode='required'), 'no client id is kept for this account\n')
        self.assertEqual(kept_text(), '00000000-0000-4000-8000-000000000000\n%s\n' % CLIENT_ID)
        self.assertEqual(asked(), [])


# --- the runtime: jobs on an Xray instance --------------------------------------

def xray_runtime(test):
    """A runtime whose server has one Xray and one AmneziaWG instance."""
    host = FakeHost()
    awg = FakeAwg(host)
    tmp = tempfile.mkdtemp()
    test.addCleanup(shutil.rmtree, tmp, True)
    data = {'servers': [{'uid': 'srv-1', 'name': 'x',
                         'protocols': {'xray': {'installed': True},
                                       'awg': {'installed': True}}}]}
    store = ws.WarpStateStore(os.path.join(tmp, 'state.json'))
    runtime = WarpRuntime(
        load_data=lambda: copy.deepcopy(data),
        save_data=lambda current: None,
        data_lock=_FakeLock(),
        get_ssh=lambda server: host,
        awg_manager_factory=lambda ssh: awg,
        state_store=store,
        job_end=lambda uid, job_id: None,
        xray_manager_factory=lambda ssh, protocol: _manager(host, protocol),
    )
    return host, awg, runtime


def _write_config(mgr, data, restart=True, **_):
    host = mgr.ssh
    if host.fail_unbind_write and not ws.config_warp_bound(data):
        raise RuntimeError('Xray did not come back')
    host.writes.append(copy.deepcopy(data))
    host.log.append(('write', data))
    host.files[mgr._config_path()] = json.dumps(data)


def _manager(host, protocol):
    from managers.xray_manager import XrayManager
    manager = XrayManager(host, protocol)
    manager._write_server_json = lambda data, restart=True, **kw: _write_config(manager, data, restart)
    return manager


class XrayRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.host, self.awg, self.runtime = xray_runtime(self)
        self.store = self.runtime.state_store
        # The acquisition path requires a proved identity; the fake host has
        # no dataplane of its own, so the probe is stubbed here. The link
        # path proves the tunnel through warp_prove_identity as before.
        import warp_runtime as warp_module
        proof = mock.patch.object(
            warp_module.WarpRuntime, '_profile_proof',
            lambda self, manager, protocol, timeout=None: ws.now_ts())
        proof.start()
        self.addCleanup(proof.stop)

    def record(self, protocol='xray'):
        return ws.proto_record(self.store.load(), 'srv-1', protocol)

    def with_identity(self, alive=True):
        self.host.files.update(identity_files())
        if alive:
            self.host.alive.add(PRIVATE_KEY)

    def live(self):
        return json.loads(self.host.files[CONFIG_PATH])

    def events(self):
        """Every server-side event in order, by kind and text."""
        return [(kind, text if isinstance(text, str) else 'config')
                for kind, text in self.host.log]

    def lookups(self):
        """The requests made of Cloudflare for the client id (the modes that
        say what the device sends carry the same script, and ask nothing)."""
        return [c for c in self.host.commands if '[ "ask" != ask ]' in c]

    def test_xray_instances_are_targets_and_their_manager_serves_one(self):
        server = {'protocols': {'xray': {}, 'xray__2': {}, 'awg': {}, 'awg_legacy': {}}}
        self.assertEqual(WARP_CONSUMER_BASES, ('awg', 'awg2', 'awg3', 'xray', 'naive'))
        self.assertEqual(self.runtime._consumer_protocols(server), ['xray', 'xray__2', 'awg'])
        self.assertEqual(self.runtime._targets(server, None), ['xray', 'xray__2', 'awg'])
        self.assertEqual(self.runtime._targets(server, 'xray__2'), ['xray__2'])
        with self.assertRaises(ws.SrvWarpError) as ctx:
            self.runtime._targets(server, 'awg_legacy')
        self.assertEqual(ctx.exception.code, 'srv_warp_protocol_unsupported')
        manager = _manager(self.host, 'xray__2')
        self.assertEqual(self.runtime._dir(manager, 'xray__2'), '/opt/amnezia/xray-2/warp')
        from warp_runtime import _warp_dir
        self.assertEqual(self.runtime._dir(self.awg, 'awg'), _warp_dir('awg'))
        bare = WarpRuntime(load_data=lambda: {}, save_data=lambda d: None, data_lock=_FakeLock(),
                           get_ssh=lambda s: None, awg_manager_factory=lambda ssh: self.awg,
                           state_store=self.store)
        with self.assertRaises(ws.SrvWarpError) as ctx:
            run_coro(bare._manager(server, 'xray'))
        self.assertEqual(ctx.exception.code, 'srv_warp_protocol_unsupported')

    def test_jobs_that_move_amneziawg_routing_refuse_xray(self):
        for name in ('switch_egress', 'set_dns', 'reissue'):
            with self.subTest(job=name):
                with self.assertRaises(ws.SrvWarpError) as ctx:
                    self.runtime._require_awg('xray')
                self.assertEqual(ctx.exception.code, 'srv_warp_protocol_unsupported')
                self.runtime._require_awg('awg')

    def test_container_check_accepts_a_manager_that_serves_one_instance(self):
        class One:
            ssh = None

            def check_container_running(self):     # no protocol argument
                return True
        self.assertTrue(self.runtime._container_running(One(), 'xray'))
        One.check_container_running = lambda self: False
        self.assertFalse(self.runtime._container_running(One(), 'xray'))

    # -- install ---------------------------------------------------------------
    def test_install_registers_inside_the_instance_directory(self):
        run_coro(self.runtime.install(0, 'srv-1', 'xray'))
        self.assertIn(WARP_DIR + '/account.toml', self.host.files)
        self.assertIn('PrivateKey = %s' % PRIVATE_KEY,
                      self.host.files[WARP_DIR + '/warp0.conf'])
        self.assertNotIn('DNS', self.host.files[WARP_DIR + '/warp0.conf'])
        self.assertIn("docker exec -i amnezia-xray sh -c 'mkdir -p %s && chmod 700 %s'"
                      % (WARP_DIR, WARP_DIR), self.host.commands)
        register = [c for c in self.host.commands if 'wgcf register' in c]
        self.assertEqual(len(register), 1)
        self.assertIn('cd %s &&' % WARP_DIR, register[0])
        # no start script for an Xray instance, and the configuration is
        # untouched until the operator links WARP
        self.assertEqual(self.awg.writes, [])
        self.assertEqual(self.host.writes, [])
        self.assertEqual(self.live(), plain_config())
        self.assertTrue(self.record()['warp']['registered'])
        self.assertEqual(self.record()['warp']['conf_hash'],
                         hashlib.sha256(self.host.files[WARP_DIR + '/warp0.conf'].encode()).hexdigest())

    def test_install_skips_a_stopped_container(self):
        self.host.container_state = (True, False)
        with self.assertLogs('warp_runtime', level='INFO') as logs:
            with self.assertRaises(ws.SrvWarpError) as ctx:
                run_coro(self.runtime.install(0, 'srv-1', 'xray'))
        self.assertEqual(ctx.exception.code, 'srv_warp_no_targets')
        self.assertTrue(any('container_stopped' in line
                            for line in logs.output))
        self.assertNotIn(WARP_DIR + '/account.toml', self.host.files)

    # -- link ------------------------------------------------------------------
    def test_link_proves_the_identity_before_the_live_configuration_changes(self):
        self.with_identity()
        run_coro(self.runtime.link(0, 'srv-1', 'xray'))
        # proof (a script), then the configuration (a write), then the live probe
        kinds = [kind for kind, _ in self.events()]
        self.assertLess(kinds.index('script'), kinds.index('write'))
        self.assertEqual(kinds[-1], 'command')
        self.assertTrue(self.events()[-1][1].startswith(
            "docker exec amnezia-xray sh -c 'curl -s -m 12 -x http://127.0.0.1:10809 "))
        (written,) = self.host.writes
        self.assertEqual(written['outbounds'][0], OUTBOUND)
        self.assertEqual([rule.get('outboundTag') for rule in written['routing']['rules']],
                         ['api', 'warp-out', 'warp-out'])
        # no registration: the identity was there
        self.assertNotIn('wgcf register', ' '.join(self.host.commands))
        record = self.record()
        link = record['warp_link']
        self.assertTrue(link['active'])
        self.assertTrue(link['dataplane_ok'])
        self.assertEqual(link['egress_ip'], EGRESS)
        self.assertTrue(link['dns_via_warp'])
        self.assertEqual((link['protocol'], link['server_uid']), ('xray', 'srv-1'))
        self.assertTrue(record['warp']['registered'])
        self.assertFalse(record['warp']['needs_rebind'])
        self.assertEqual(record['warp']['repair_state']['state'], 'ok')
        self.assertNotIn('client_mtu_warp', link)

    def test_link_registers_when_the_instance_has_no_identity(self):
        self.host.alive.add(PRIVATE_KEY)
        run_coro(self.runtime.link(0, 'srv-1', 'xray'))
        self.assertIn(WARP_DIR + '/account.toml', self.host.files)
        self.assertTrue(self.record()['warp_link']['active'])
        self.assertEqual(self.record()['warp']['registered'], True)

    def test_link_refuses_a_dead_identity_and_changes_nothing_live(self):
        self.with_identity(alive=False)
        run_coro(self.runtime.link(0, 'srv-1', 'xray'))
        self.assertEqual(self.host.writes, [])
        self.assertEqual(self.live(), plain_config())
        record = self.record()
        self.assertIsNone(ws.warp_link(record))
        self.assertFalse(record['warp']['needs_rebind'])
        self.assertEqual(record['warp']['repair_state'],
                         {'state': 'error', 'last_error': 'srv_warp_handshake_failed',
                          'queue_reason': None})

    def test_link_is_refused_while_the_instance_already_egresses_through_warp(self):
        self.with_identity()
        run_coro(self.runtime.link(0, 'srv-1', 'xray'))
        writes, scripts = len(self.host.writes), len(self.host.scripts)
        run_coro(self.runtime.link(0, 'srv-1', 'xray'))
        self.assertEqual((len(self.host.writes), len(self.host.scripts)), (writes, scripts))

    def test_link_rolls_back_when_the_live_core_carries_nothing(self):
        self.with_identity()
        self.host.probe_trace = ''            # the proof says yes, the live core says no
        run_coro(self.runtime.link(0, 'srv-1', 'xray'))
        self.assertEqual(len(self.host.writes), 2)
        self.assertEqual(self.live(), plain_config())
        record = self.record()
        self.assertIsNone(ws.warp_link(record))
        self.assertFalse(record['warp']['needs_rebind'])
        self.assertEqual(record['warp']['repair_state']['last_error'], 'srv_warp_link_failed')

    def test_link_marks_needs_rebind_when_the_configuration_cannot_be_taken_back(self):
        self.with_identity()
        self.host.probe_trace = ''
        self.host.fail_unbind_write = True
        run_coro(self.runtime.link(0, 'srv-1', 'xray'))
        self.assertTrue(ws.config_warp_bound(self.live()))
        record = self.record()
        self.assertTrue(record['warp']['needs_rebind'])
        self.assertIsNone(ws.warp_link(record))
        # why the link failed matters less than the instance being cut off
        self.assertEqual(record['warp']['repair_state']['last_error'], 'srv_warp_needs_rebind')

    # A link that comes to nothing leaves on the card what the configuration
    # is left carrying.
    def test_a_link_tried_again_after_a_stop_still_finds_the_instance_cut_off(self):
        # The panel stopped after the configuration changed and before the
        # link was recorded, under the build that left no note of it. Tried
        # again, there is nothing to prove and nothing to write; and when the
        # live core carries nothing the instance is as cut off as before.
        # The record used to clear it here.
        self.with_identity()
        self.host.files[CONFIG_PATH] = json.dumps(bound_config())
        def mark(state):
            ws.proto_record(state, 'srv-1', 'xray')['warp']['registered'] = True
        self.store.mutate(mark)
        self.host.probe_trace = ''
        run_coro(self.runtime.link(0, 'srv-1', 'xray'))
        self.assertEqual((self.host.writes, self.host.scripts), ([], []))
        self.assertTrue(ws.config_warp_bound(self.live()))
        record = self.record()
        self.assertIsNone(ws.warp_link(record))
        self.assertTrue(record['warp']['needs_rebind'])
        self.assertEqual(record['warp']['repair_state']['last_error'], 'srv_warp_needs_rebind')
        # what a cut-off instance asks for: repair brings it back linked
        self.host.probe_trace = None
        run_coro(self.runtime.repair(0, 'srv-1', 'xray'))
        self.assertTrue(ws.warp_link(self.record())['active'])
        self.assertFalse(self.record()['warp']['needs_rebind'])

    def test_a_stop_right_after_the_configuration_changed_finds_the_instance_marked(self):
        # The note goes down right before the configuration changes, so a
        # panel that stops anywhere after it leaves the card saying the
        # instance is cut off, with repair to adopt the tunnel.
        self.with_identity()
        made = self.runtime.xray_manager_factory
        def stopped(ssh, protocol):
            manager = made(ssh, protocol)
            def stop(*_, **__):
                raise KeyboardInterrupt('the panel stopped here')
            manager.warp_probe = stop
            return manager
        self.runtime.xray_manager_factory = stopped
        with self.assertRaises(KeyboardInterrupt):
            run_coro(self.runtime.link(0, 'srv-1', 'xray'))
        self.assertTrue(ws.config_warp_bound(self.live()))
        record = self.record()
        self.assertIsNone(ws.warp_link(record))
        self.assertTrue(record['warp']['needs_rebind'])
        self.assertEqual(record['warp']['repair_state'],
                         {'state': 'error', 'last_error': 'srv_warp_needs_rebind',
                          'queue_reason': None})

    def test_a_refused_link_leaves_a_cut_off_instance_cut_off(self):
        self.restored()
        run_coro(self.runtime.link(0, 'srv-1', 'xray'))
        self.assertEqual(self.host.writes, [])
        record = self.record()
        self.assertTrue(record['warp']['needs_rebind'])
        self.assertIsNone(ws.warp_link(record))
        self.assertEqual(record['warp']['repair_state']['last_error'], 'srv_warp_needs_rebind')

    def test_a_link_taken_back_leaves_a_cut_off_instance_cut_off(self):
        self.restored()
        self.host.alive.add(PRIVATE_KEY)
        self.host.probe_trace = ''      # proven and written, and the live core says no
        run_coro(self.runtime.link(0, 'srv-1', 'xray'))
        self.assertEqual(len(self.host.writes), 2)
        self.assertEqual(live_secret(self.live()), ws.warp_throwaway_key())
        record = self.record()
        self.assertTrue(record['warp']['needs_rebind'])
        self.assertIsNone(ws.warp_link(record))
        self.assertEqual(record['warp']['repair_state']['last_error'], 'srv_warp_needs_rebind')

    # A tunnel the operator wired in by hand shares the outbound's tag with
    # the panel's. What happens to it when a link is refused, fails and is
    # undone, or was never made: nothing.
    OWN_KEY = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='

    def own_tunnel(self):
        own = bound_config(key=self.OWN_KEY)
        self.host.files[CONFIG_PATH] = json.dumps(own)
        return own

    def hand_made_tunnel(self):
        """A tunnel the operator wired in by hand: the outbound under the
        panel's tag and a rule of their own sending one inbound through it,
        with nothing of the panel's in it."""
        own = plain_config()
        outbound = copy.deepcopy(OUTBOUND)
        outbound['settings']['secretKey'] = self.OWN_KEY
        own['outbounds'].insert(0, outbound)
        own['routing']['rules'].append(
            {'type': 'field', 'inboundTag': ['proxy'], 'outboundTag': 'warp-out'})
        self.host.files[CONFIG_PATH] = json.dumps(own)
        return own

    def test_a_refused_link_leaves_a_tunnel_of_the_instance_s_own_alone(self):
        own = self.own_tunnel()
        self.with_identity(alive=False)
        run_coro(self.runtime.link(0, 'srv-1', 'xray'))
        self.assertEqual(self.host.writes, [])
        self.assertEqual(self.live(), own)
        record = self.record()
        self.assertIsNone(ws.warp_link(record))
        self.assertFalse(record['warp']['needs_rebind'])
        self.assertEqual(record['warp']['repair_state']['last_error'],
                         'srv_warp_handshake_failed')

    def test_a_link_that_fails_live_puts_the_previous_configuration_back(self):
        own = self.own_tunnel()
        self.with_identity()
        self.host.probe_trace = ''        # proven and bound, and the live core says no
        run_coro(self.runtime.link(0, 'srv-1', 'xray'))
        self.assertEqual(len(self.host.writes), 2)
        self.assertEqual(self.live(), own)
        record = self.record()
        self.assertIsNone(ws.warp_link(record))
        self.assertFalse(record['warp']['needs_rebind'])
        self.assertEqual(record['warp']['repair_state']['last_error'], 'srv_warp_link_failed')

    def test_a_link_that_holds_replaces_the_tunnel_of_the_instance_s_own(self):
        # The tag is the panel's once the operator links: from then on the
        # tunnel is the one the panel registered and can vouch for.
        self.own_tunnel()
        self.with_identity()
        run_coro(self.runtime.link(0, 'srv-1', 'xray'))
        self.assertEqual(live_secret(self.live()), PRIVATE_KEY)
        self.assertTrue(ws.warp_link(self.record())['active'])

    def test_unlink_of_an_instance_the_panel_never_linked_changes_nothing(self):
        own = self.own_tunnel()
        self.with_identity()
        run_coro(self.runtime.unlink(0, 'srv-1', 'xray'))
        self.assertEqual((self.host.writes, self.host.commands), ([], []))
        self.assertEqual(self.live(), own)

    def test_link_works_for_a_container_that_keeps_its_own_copy(self):
        # What the first server made of the link: "WARP operation failed"
        # with nothing to go on, because the identity was looked for on the
        # host and the container had it to itself.
        self.with_identity()
        self.host.host_identity = False
        run_coro(self.runtime.link(0, 'srv-1', 'xray'))
        record = self.record()
        self.assertTrue(ws.warp_link(record)['active'])
        self.assertEqual(record['warp']['repair_state']['state'], 'ok')
        self.assertEqual(live_secret(self.live()), PRIVATE_KEY)

    def test_link_names_an_identity_that_cannot_be_read(self):
        # Both files are there, one of them empty: the link has nothing to
        # build its tunnel from, and the card has to say that and not
        # "repair failed".
        self.host.files[WARP_DIR + '/account.toml'] = ''
        self.host.files[WARP_DIR + '/warp0.conf'] = ws.sanitize_warp_profile(RAW_PROFILE)
        with self.assertLogs('managers.xray_manager', level='WARNING') as logs:
            run_coro(self.runtime.link(0, 'srv-1', 'xray'))
        self.assertEqual(self.host.writes, [])
        self.assertEqual(self.record()['warp']['repair_state'],
                         {'state': 'error', 'last_error': 'srv_warp_profile_invalid',
                          'queue_reason': None})
        self.assertTrue(any('account.toml cannot be read: empty; empty' in line
                            for line in logs.output), logs.output)

    # The bytes of the registration: sent only where zeros are refused, and
    # asked of Cloudflare only then. One server's tunnel crawled with them
    # and ran without.
    def test_a_link_asks_cloudflare_nothing_while_zeros_carry(self):
        self.with_identity()
        run_coro(self.runtime.link(0, 'srv-1', 'xray'))
        self.assertEqual(self.lookups(), [])
        self.assertNotIn(CLIENT_PATH, self.host.files)
        (written,) = self.host.writes
        self.assertEqual(written['outbounds'][0], OUTBOUND)
        self.assertNotIn('reserved', self.live()['outbounds'][0]['settings'])
        self.assertTrue(self.record()['warp_link']['active'])

    def test_a_link_on_a_network_that_refuses_zeros_sends_the_registration_bytes(self):
        self.with_identity()
        self.host.bytes_alive = True
        run_coro(self.runtime.link(0, 'srv-1', 'xray'))
        self.assertEqual(len(self.host.scripts), 2)
        self.assertEqual(len(self.lookups()), 1)
        self.assertEqual(self.host.files[CLIENT_PATH], REQUIRED_FILE)
        (written,) = self.host.writes
        self.assertEqual(written['outbounds'][0], BYTES_OUTBOUND)
        record = self.record()
        self.assertTrue(ws.warp_link(record)['active'])
        self.assertEqual(record['warp']['repair_state']['state'], 'ok')
        # and the status agrees with the configuration from then on
        self.assertEqual(_manager(self.host, 'xray').warp_stale(), (True, False))

    def test_a_link_refused_both_ways_changes_nothing(self):
        self.with_identity(alive=False)
        run_coro(self.runtime.link(0, 'srv-1', 'xray'))
        self.assertEqual((self.host.writes, len(self.host.scripts)), ([], 2))
        self.assertEqual(self.host.files[CLIENT_PATH], CLIENT_FILE)
        self.assertEqual(self.record()['warp']['repair_state'],
                         {'state': 'error', 'last_error': 'srv_warp_handshake_failed',
                          'queue_reason': None})

    def test_a_tunnel_an_operator_freed_of_the_bytes_by_hand_is_left_alone(self):
        # Linked by the build that sent the registration's bytes, with its
        # file beside the identity; the operator took the field out of the
        # configuration by hand and the tunnel ran. That is now what the
        # panel would have written: nothing to repair, no restart.
        self.with_identity()
        self.host.files[CLIENT_PATH] = CLIENT_FILE
        self.host.files[CONFIG_PATH] = json.dumps(bound_config())
        def mark(state):
            rec = ws.proto_record(state, 'srv-1', 'xray')
            rec['warp']['registered'] = True
            rec['warp_link'] = _xray_link('srv-1', 'xray', EGRESS)
        self.store.mutate(mark)
        run_coro(self.runtime.repair(0, 'srv-1', 'xray'))
        self.assertEqual((self.host.writes, self.host.scripts), ([], []))
        self.assertEqual(self.lookups(), [])

    def test_a_registered_instance_that_is_not_linked_asks_nothing(self):
        self.with_identity()
        self.host.commands.clear()
        run_coro(self.runtime.repair(0, 'srv-1', 'xray'))
        self.assertEqual(self.lookups(), [])

    def test_a_link_refuses_a_foreign_active_identity_before_writing(self):
        self.with_identity()
        digest = self.runtime._identity_digest(_manager(self.host, 'xray'),
                                               'xray')
        self.assertTrue(digest)

        def seed(state):
            record = ws.proto_record(state, 'other-uid', 'xray')
            record['warp']['conf_hash'] = digest
            record['warp_link'] = {'active': True}
        self.store.mutate(seed)

        with self.assertLogs('warp_runtime', level='WARNING') as logs:
            run_coro(self.runtime.link(0, 'srv-1', 'xray'))
        self.assertTrue(any('srv_warp_identity_in_use' in line
                            for line in logs.output), logs.output)
        self.assertEqual(self.host.writes, [])
        self.assertIsNone(ws.warp_link(self.record()))

    def test_link_refuses_a_stopped_container(self):
        self.with_identity()
        self.host.container_state = (True, False)
        run_coro(self.runtime.link(0, 'srv-1', 'xray'))
        self.assertEqual((self.host.writes, self.host.scripts), ([], []))
        self.assertEqual(self.record()['warp']['repair_state']['last_error'], 'srv_warp_link_failed')

    # -- unlink ----------------------------------------------------------------
    def link(self):
        self.with_identity()
        run_coro(self.runtime.link(0, 'srv-1', 'xray'))
        self.assertTrue(ws.warp_link(self.record()))

    def test_unlink_takes_the_configuration_back_before_the_record(self):
        self.link()
        self.host.commands.clear()
        run_coro(self.runtime.unlink(0, 'srv-1', 'xray'))
        self.assertEqual(self.live(), plain_config())
        self.assertIsNone(ws.warp_link(self.record()))
        self.assertFalse(self.record()['warp']['needs_rebind'])
        # still registered: unlinking is not uninstalling
        self.assertTrue(self.record()['warp']['registered'])
        self.assertIn(WARP_DIR + '/account.toml', self.host.files)

    def test_unlink_of_a_dead_tunnel_that_is_already_gone_writes_nothing(self):
        def mark(state):
            rec = ws.proto_record(state, 'srv-1', 'xray')
            rec['warp']['needs_rebind'] = True
        self.store.mutate(mark)
        run_coro(self.runtime.unlink(0, 'srv-1', 'xray'))
        self.assertEqual(self.host.writes, [])
        self.assertFalse(self.record()['warp']['needs_rebind'])

    def test_unlink_that_cannot_be_applied_keeps_the_record_honest(self):
        self.link()
        self.host.fail_unbind_write = True
        with self.assertLogs('warp_runtime', level='WARNING'):
            run_coro(self.runtime.unlink(0, 'srv-1', 'xray'))
        # the core still egresses through the tunnel: the record must say so
        self.assertTrue(ws.warp_link(self.record()))

    # -- uninstall -------------------------------------------------------------
    def test_uninstall_removes_the_identity_without_a_running_container(self):
        self.with_identity()
        self.host.container_state = (True, False)
        run_coro(self.runtime.uninstall(0, 'srv-1', 'xray'))
        self.assertNotIn(WARP_DIR + '/account.toml', self.host.files)
        # the configuration is looked at first, on the host for a container
        # that is stopped: direct, so there is no tunnel to take out
        self.assertEqual(self.host.commands, [
            'docker exec amnezia-xray cat %s' % CONFIG_PATH, 'cat %s' % CONFIG_PATH,
            'rm -rf %s' % WARP_DIR, 'docker exec amnezia-xray rm -rf %s' % WARP_DIR])
        record = self.record()
        self.assertFalse(record['warp']['registered'])
        self.assertIsNone(ws.warp_link(record))
        self.assertFalse(record['warp']['needs_rebind'])
        self.assertEqual((self.awg.writes, self.host.writes), ([], []))

    def test_uninstall_removes_the_identity_of_a_container_that_keeps_its_own_copy(self):
        self.with_identity()
        self.host.host_identity = False
        run_coro(self.runtime.uninstall(0, 'srv-1', 'xray'))
        self.assertNotIn(WARP_DIR + '/account.toml', self.host.files)
        self.assertFalse(self.record()['warp']['registered'])

    def test_uninstall_takes_a_live_link_back_first(self):
        self.link()
        self.host.commands.clear()
        run_coro(self.runtime.uninstall(0, 'srv-1', 'xray'))
        self.assertEqual(self.live(), plain_config())
        self.assertNotIn(WARP_DIR + '/account.toml', self.host.files)
        self.assertFalse(self.record()['warp']['registered'])

    # Deleting WARP has to take the panel's tunnel out of the configuration
    # before the identity goes: an instance left inside it is cut off, and
    # nothing on the card would say so.
    def restored(self):
        """What a restore leaves an instance whose backup carried the tunnel:
        the tunnel with a key that belongs to nobody, no identity, no link --
        only the flag."""
        self.host.files[CONFIG_PATH] = json.dumps(bound_config(key=ws.warp_throwaway_key()))
        def mark(state):
            ws.proto_record(state, 'srv-1', 'xray')['warp']['needs_rebind'] = True
        self.store.mutate(mark)

    def test_uninstall_takes_the_tunnel_out_of_an_instance_a_restore_cut_off(self):
        self.restored()
        run_coro(self.runtime.uninstall(0, 'srv-1', 'xray'))
        self.assertEqual(self.live(), plain_config())
        record = self.record()
        self.assertFalse(record['warp']['needs_rebind'])
        self.assertIsNone(ws.warp_link(record))
        self.assertFalse(record['warp']['registered'])

    def test_uninstall_that_cannot_take_the_tunnel_out_keeps_what_it_knew(self):
        # The identity too: the instance is still cut off, and a later unlink
        # or repair has something to take out or bind.
        self.with_identity()
        self.restored()
        self.host.fail_unbind_write = True
        with self.assertLogs('warp_runtime', level='ERROR') as logs:
            run_coro(self.runtime.uninstall(0, 'srv-1', 'xray'))
        self.assertIn('the tunnel stayed in the configuration of xray', logs.output[0])
        self.assertTrue(ws.config_warp_bound(self.live()))
        self.assertTrue(self.record()['warp']['needs_rebind'])
        self.assertIn(WARP_DIR + '/account.toml', self.host.files)

    def test_uninstall_that_cannot_unlink_keeps_the_link_recorded(self):
        self.link()
        self.host.fail_unbind_write = True
        with self.assertLogs('warp_runtime', level='ERROR'):
            run_coro(self.runtime.uninstall(0, 'srv-1', 'xray'))
        self.assertTrue(ws.config_warp_bound(self.live()))
        record = self.record()
        self.assertTrue(ws.warp_link(record)['active'])
        self.assertTrue(record['warp']['registered'])
        self.assertIn(WARP_DIR + '/account.toml', self.host.files)

    def test_uninstall_takes_the_panel_s_binding_out_even_with_no_record(self):
        # A link interrupted after the configuration changed, under the build
        # that left no note of it, or a state file lost: the marks its binding
        # leaves say whose tunnel it is.
        self.host.files[CONFIG_PATH] = json.dumps(bound_config())
        run_coro(self.runtime.uninstall(0, 'srv-1', 'xray'))
        self.assertEqual(self.live(), plain_config())

    def test_uninstall_leaves_a_tunnel_of_the_instance_s_own_alone(self):
        own = self.hand_made_tunnel()
        self.with_identity()
        run_coro(self.runtime.uninstall(0, 'srv-1', 'xray'))
        self.assertEqual(self.live(), own)
        self.assertEqual(self.host.writes, [])

    def test_uninstall_of_a_gone_instance_clears_its_cut_off_record(self):
        # Deleted as a protocol while cut off: nothing is left to take the
        # tunnel out of, and the record must not stay behind as a phantom.
        def mark(state):
            ws.proto_record(state, 'srv-1', 'xray__2')['warp']['needs_rebind'] = True
        self.store.mutate(mark)
        run_coro(self.runtime.uninstall(0, 'srv-1'))
        self.assertFalse(ws.proto_record(
            self.store.load(), 'srv-1', 'xray__2')['warp']['needs_rebind'])
        self.assertEqual(self.host.writes, [])

    # -- repair ----------------------------------------------------------------
    def test_repair_adopts_a_bound_configuration_of_a_registered_instance(self):
        # Registered, unlinked, and then a configuration that still carries
        # the tunnel found its way into server.json (an older file put back
        # by hand): the live outbound is the identity's, so there is nothing
        # to prove again and nothing to write, only the record to set right.
        self.with_identity()
        self.host.files[CONFIG_PATH] = json.dumps(bound_config())
        def mark(state):
            ws.proto_record(state, 'srv-1', 'xray')['warp']['registered'] = True
        self.store.mutate(mark)
        scripts = len(self.host.scripts)
        run_coro(self.runtime.repair(0, 'srv-1', 'xray'))
        self.assertEqual(len(self.host.scripts), scripts)
        self.assertEqual(self.host.writes, [])
        record = self.record()
        self.assertTrue(ws.warp_link(record)['active'])
        self.assertTrue(record['warp']['registered'])
        self.assertEqual(record['warp']['repair_state']['state'], 'ok')

    def test_repair_binds_again_after_a_restore(self):
        # what create_backup + restore leave behind: the tunnel with a key
        # that belongs to nobody, no identity, the record saying so
        self.host.files[CONFIG_PATH] = json.dumps(bound_config(key=ws.warp_throwaway_key()))
        self.host.alive.add(PRIVATE_KEY)
        def mark(state):
            rec = ws.proto_record(state, 'srv-1', 'xray')
            rec['warp']['needs_rebind'] = True
            rec['warp']['registered'] = False
            rec['warp_link'] = None
        self.store.mutate(mark)
        run_coro(self.runtime.repair(0, 'srv-1', 'xray'))
        self.assertEqual(live_secret(self.live()), PRIVATE_KEY)
        self.assertIn(WARP_DIR + '/account.toml', self.host.files)
        record = self.record()
        self.assertFalse(record['warp']['needs_rebind'])
        self.assertTrue(ws.warp_link(record)['active'])
        self.assertEqual(record['warp']['repair_state']['state'], 'ok')

    def test_repair_clears_a_needs_rebind_whose_tunnel_is_already_gone(self):
        def mark(state):
            rec = ws.proto_record(state, 'srv-1', 'xray')
            rec['warp']['needs_rebind'] = True
        self.store.mutate(mark)
        run_coro(self.runtime.repair(0, 'srv-1', 'xray'))
        self.assertFalse(self.record()['warp']['needs_rebind'])
        self.assertNotIn('wgcf register', ' '.join(self.host.commands))

    def test_repair_records_its_failure_and_withdraws_the_link_s_confirmation(self):
        self.link()
        self.host.probe_trace = ''
        run_coro(self.runtime.repair(0, 'srv-1', 'xray'))
        record = self.record()
        self.assertEqual(record['warp']['repair_state'],
                         {'state': 'error', 'last_error': 'srv_warp_link_failed',
                          'queue_reason': None})
        self.assertEqual(ws.warp_link(record)['stale'], ws.STALE_DATAPLANE_DOWN)
        self.assertFalse(ws.warp_link(record)['dataplane_ok'])

    def test_repair_undoes_a_live_bind_when_the_record_is_refused(self):
        self.with_identity()

        def seed(state):
            record = ws.proto_record(state, 'srv-1', 'xray')
            record['warp']['registered'] = True
            record['warp_link'] = {'active': True}
        self.store.mutate(seed)

        real = self.store.mutate

        def guarded(fn):
            trial = copy.deepcopy(self.store.load())
            fn(trial)
            record = ((trial.get('servers') or {}).get('srv-1') or {}) \
                .get('protocols', {}).get('xray') or {}
            link = ws.warp_link(record)
            if link and link.get('dataplane_ok'):
                raise ws.WarpIdentityInUse()
            return real(fn)

        self.store.mutate = guarded
        run_coro(self.runtime.repair(0, 'srv-1', 'xray'))

        record = self.record()
        self.assertIsNone(ws.warp_link(record))
        self.assertEqual(record['warp']['repair_state']['last_error'],
                         'srv_warp_identity_in_use')

    def test_unreadable_live_config_is_unknown_not_inactive(self):
        self.with_identity()
        self.host.files.pop(CONFIG_PATH, None)
        manager = _manager(self.host, 'xray')
        with self.assertRaises(RuntimeError):
            manager.warp_stale()
        self.assertEqual(
            self.runtime._donor_live_state('other-uid', 'xray', manager),
            'unknown')

    def test_repair_of_a_registered_instance_that_is_not_linked_costs_nothing(self):
        self.with_identity()
        self.host.commands.clear()
        run_coro(self.runtime.repair(0, 'srv-1', 'xray'))
        self.assertEqual((self.host.writes, self.host.scripts), ([], []))
        self.assertNotIn('wgcf register', ' '.join(self.host.commands))
        self.assertIsNone(ws.warp_link(self.record()))


# --- backups -------------------------------------------------------------------

class BackupWarpKeyTests(unittest.TestCase):
    class _Ssh:
        def __init__(self):
            self.scripts = []

        def run_sudo_script(self, script, timeout=120):
            self.scripts.append(script)
            return '/opt/amnezia/backups/xray/xray-20260101T000000Z.tar.gz\n', '', 0

    def backup_script(self):
        from managers.backup_manager import BackupManager
        ssh = self._Ssh()
        result = BackupManager(ssh).create_backup('xray', 'amnezia-xray')
        self.assertEqual(result['status'], 'success')
        return ssh.scripts[0]

    def test_the_key_is_scrubbed_between_the_identity_removal_and_the_archive(self):
        script = self.backup_script()
        scrub = script.index('scrub_file() {')
        self.assertLess(script.index('"$root"/opt/amnezia/xray*/warp'), scrub)
        self.assertLess(scrub, script.index('tar -C "$work_dir"'))
        # the throwaway the panel hands over is a valid key
        throwaway = re.search(r"^warp_throwaway=(\S+)$", script, re.M).group(1)
        self.assertEqual(throwaway, ws.warp_throwaway_key())
        self.assertIn('grep -q \'"warp-out"\' "$f" || continue', script)
        # fail closed: a surviving key is no backup
        self.assertIn('WARP: the private key survived the backup scrub', script)
        self.assertNotIn('\x01', script)
        self.assertNotIn('\x02', script)

    @unittest.skipUnless(shutil.which('bash'), 'bash not available')
    def test_scrub_section_under_bash(self):
        import subprocess
        import pathlib
        script = self.backup_script()
        start = script.index('# The WARP tunnel')
        section = script[start:script.index('for c in ', start)]
        # The live identity is read from the absolute path the staged copy
        # came from; relocate that one path for the local run.
        section = section.replace('account="$(dirname "', 'account="$LIVE$(dirname "')
        # Windows answers to python3 with a store shortcut and nothing else:
        # the interpreter running these tests stands in, for the test only.
        shim = 'python3() { python "$@"; }\n' if os.name == 'nt' else ''
        key = PRIVATE_KEY
        own = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='
        config = {'outbounds': [bound_config()['outbounds'][0],
                                {'tag': 'mine', 'protocol': 'wireguard',
                                 'settings': {'secretKey': own}}]}
        config['outbounds'][0]['settings']['secretKey'] = key

        def staged(tmp, account, text=json.dumps(config, indent=2)):
            for sub in ('host', 'container'):
                path = pathlib.Path(tmp) / sub / 'opt/amnezia/xray/server.json'
                path.parent.mkdir(parents=True)
                path.write_text(text, encoding='utf-8')
            if account is not None:
                live = pathlib.Path(tmp) / 'live/opt/amnezia/xray/warp/account.toml'
                live.parent.mkdir(parents=True)
                live.write_text(account, encoding='utf-8')

        def keys(tmp):
            """The WireGuard keys of both staged copies, in file order, with
            no sibling left behind."""
            found = []
            for sub in ('host', 'container'):
                path = pathlib.Path(tmp) / sub / 'opt/amnezia/xray/server.json'
                outbounds = json.loads(path.read_text(encoding='utf-8'))['outbounds']
                found.append([item['settings']['secretKey'] for item in outbounds])
                self.assertFalse(pathlib.Path(str(path) + '.awp-scrub').exists())
            return found

        def run(tmp, path=None):
            return subprocess.run(
                ['bash', '-c', 'set -eu\numask 077\n' + ('' if path else shim)
                 + 'warp_throwaway="$1"\nwork_dir="$2"\nLIVE="$3"\n' + section,
                 'scrub', ws.warp_throwaway_key(), tmp, tmp + '/live'],
                capture_output=True, text=True, timeout=60,
                env=dict(os.environ, PATH=path) if path else None)

        both = [[ws.warp_throwaway_key(), own]] * 2

        # The identity as wgcf writes it, single quotes and all, and as a
        # hand-written file may have it: with either only the WARP key goes.
        # Reading the double-quoted form alone took the key of the instance's
        # own WireGuard outbound along with it.
        for account in ("private_key = '%s'\n" % key, 'private_key = "%s"\n' % key):
            with self.subTest(account=account[:16]), tempfile.TemporaryDirectory() as tmp:
                staged(tmp, account)
                self.assertEqual(run(tmp).returncode, 0)
                self.assertEqual(keys(tmp), both)

        with tempfile.TemporaryDirectory() as tmp:
            staged(tmp, "private_key = 's|d \\1 &x'\n")   # unparsable: as good as gone
            self.assertEqual(run(tmp).returncode, 0)
            self.assertEqual(keys(tmp), both)

        # The identity gone: the outbound is found by its tag, wherever in it
        # the tag is written and however the file is laid out, and the keys
        # of the operator's own outbounds stay theirs. This used to scrub
        # every WireGuard key of the configuration.
        tunnel = {'protocol': 'wireguard', 'settings': {'secretKey': key}, 'tag': 'warp-out'}
        mixed = {'outbounds': [config['outbounds'][1], tunnel,
                               {'tag': 'mine2', 'protocol': 'wireguard',
                                'settings': {'secretKey': own}}]}
        with tempfile.TemporaryDirectory() as tmp:
            staged(tmp, None, json.dumps(mixed, separators=(',', ':')))
            self.assertEqual(run(tmp).returncode, 0)
            self.assertEqual(keys(tmp), [[own, ws.warp_throwaway_key(), own]] * 2)

        # Nothing to parse it with: no backup, and no key touched at all.
        with tempfile.TemporaryDirectory() as tmp:
            staged(tmp, None)
            bin_dir = pathlib.Path(tmp) / 'bin'
            bin_dir.mkdir()
            (bin_dir / 'python3').write_text('#!/bin/sh\nexit 127\n', encoding='utf-8',
                                             newline='\n')
            os.chmod(bin_dir / 'python3', 0o755)    # a command only with the bit
            proc = run(tmp, str(bin_dir) + os.pathsep + os.environ.get('PATH', ''))
            self.assertNotEqual(proc.returncode, 0)
            self.assertEqual(keys(tmp), [[key, own]] * 2)

    def test_restore_reports_a_tunnel_in_the_archive(self):
        from managers.backup_manager import BackupManager

        def archive(members, name):
            path = os.path.join(self.tmp, name)
            with tarfile.open(path, 'w:gz') as tar:
                for name, text in members.items():
                    data = text.encode('utf-8')
                    info = tarfile.TarInfo(name)
                    info.size = len(data)
                    tar.addfile(info, io.BytesIO(data))
            return path

        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        info = json.dumps({'backup_format': 'amnezia-web-panel-protocol-v1',
                           'protocol': 'xray'})
        bound = archive({'backup-info.json': info,
                         'host/opt/amnezia/xray/server.json': json.dumps(bound_config())},
                        'bound.tar.gz')
        plain = archive({'backup-info.json': info,
                         'container/opt/amnezia/xray/server.json': json.dumps(plain_config())},
                        'plain.tar.gz')
        second = archive({'backup-info.json': info,
                          'host/opt/amnezia/xray-2/server.json': json.dumps(bound_config())},
                         'second.tar.gz')
        broken = archive({'backup-info.json': info,
                          'host/opt/amnezia/xray/server.json': '{not json'},
                         'broken.tar.gz')
        # the container copy alone, as a stopped container's backup has it
        container_only = archive({'backup-info.json': info,
                                  'container/opt/amnezia/xray-3/server.json': json.dumps(bound_config())},
                                 'container-only.tar.gz')
        self.assertTrue(BackupManager._archive_warp_bound(bound))
        self.assertTrue(BackupManager._archive_warp_bound(second))
        self.assertTrue(BackupManager._archive_warp_bound(container_only))
        self.assertFalse(BackupManager._archive_warp_bound(plain))
        self.assertFalse(BackupManager._archive_warp_bound(broken))

    def test_restore_backup_hands_the_flag_to_the_caller(self):
        from managers.backup_manager import BackupManager
        path = os.path.join(tempfile.mkdtemp(), 'x.tar.gz')
        self.addCleanup(shutil.rmtree, os.path.dirname(path), True)
        with open(path, 'wb'):
            pass
        manager = BackupManager(mock.Mock())
        with mock.patch.object(manager, '_fetch_remote_archive', return_value=(path, None)), \
             mock.patch.object(BackupManager, 'inspect_archive',
                               return_value={'status': 'success',
                                             'info': {'protocol': 'xray'}}), \
             mock.patch.object(BackupManager, '_archive_warp_bound', return_value=True), \
             mock.patch.object(manager.ssh, 'run_sudo_script', return_value=('', '', 0)):
            result = manager.restore_backup('xray', 'amnezia-xray', 'x-1.tar.gz')
            self.assertTrue(result['warp_outbound'])
        with mock.patch.object(manager, '_fetch_remote_archive', return_value=(path, None)), \
             mock.patch.object(BackupManager, 'inspect_archive',
                               return_value={'status': 'success',
                                             'info': {'protocol': 'awg'}}), \
             mock.patch.object(manager.ssh, 'run_sudo_script', return_value=('', '', 0)):
            result = manager.restore_backup('awg', 'amnezia-awg', 'awg-1.tar.gz')
            self.assertNotIn('warp_outbound', result)


# --- HTTP surface --------------------------------------------------------------

class XrayWarpApiTests(unittest.TestCase):
    def setUp(self):
        import app as panel
        from fastapi.testclient import TestClient
        self.panel = panel
        self.tmp = tempfile.mkdtemp()
        self._data_file = panel.DATA_FILE
        self._store = panel.warp_state_store
        self._runtime_store = panel.warp_runtime.state_store
        self._monitor = panel._conn_monitor_started
        panel.DATA_FILE = os.path.join(self.tmp, 'data.json')
        panel.warp_state_store = ws.WarpStateStore(os.path.join(self.tmp, 'state.json'))
        panel.warp_runtime.state_store = panel.warp_state_store
        panel._conn_monitor_started = True
        with open(panel.DATA_FILE, 'w', encoding='utf-8') as handle:
            json.dump({'servers': [{
                'name': 'Xray box', 'host': '198.51.100.10', 'ssh_port': 22,
                'username': 'root', 'password': 'x', 'private_key': '',
                'server_info': {}, 'uid': 'srv-uid',
                'protocols': {'xray': {'installed': True},
                              'awg': {'installed': True}}}],
                'users': [{'id': 'admin-id', 'username': 'admin',
                           'password_hash': panel.hash_password('admin'),
                           'role': 'admin', 'enabled': True}],
                'user_connections': []}, handle)
        self.client = TestClient(panel.app)
        self.client.__enter__()
        self.addCleanup(self.client.__exit__, None, None, None)
        login = self.client.post('/api/auth/login', json={'username': 'admin', 'password': 'admin'})
        self.assertEqual(login.status_code, 200, login.text)

    def tearDown(self):
        self.panel.DATA_FILE = self._data_file
        self.panel.warp_state_store = self._store
        self.panel.warp_runtime.state_store = self._runtime_store
        self.panel._conn_monitor_started = self._monitor
        shutil.rmtree(self.tmp, ignore_errors=True)

    def record(self):
        return ws.proto_record(self.panel.warp_state_store.load(), 'srv-uid', 'xray')

    def status(self):
        response = self.client.get('/api/servers/0/warp/status?server_uid=srv-uid')
        self.assertEqual(response.status_code, 200, response.text)
        return {item['protocol']: item for item in response.json()['instances']}

    def test_status_lists_xray_instances_with_the_rebind_flag_and_egress(self):
        instances = self.status()
        self.assertEqual(sorted(instances), ['awg', 'xray'])
        self.assertEqual(instances['xray']['state'], 'not_installed')
        self.assertFalse(instances['xray']['needs_rebind'])
        self.assertEqual(instances['xray']['egress_ip'], '')

        def mark(state):
            rec = ws.proto_record(state, 'srv-uid', 'xray')
            rec['warp']['registered'] = True
            rec['warp_link'] = {'active': True, 'dataplane_ok': True, 'dns_via_warp': True,
                                'egress_ip': EGRESS}
        self.panel.warp_state_store.mutate(mark)
        xray = self.status()['xray']
        self.assertEqual(xray['state'], 'connected')
        self.assertEqual(xray['egress_ip'], EGRESS)
        self.assertTrue(xray['dns_via_warp'])
        self.assertFalse(xray['client_mtu'])

        self.panel._warp_note_restored({'uid': 'srv-uid'}, 'xray', True)
        xray = self.status()['xray']
        self.assertEqual(xray['state'], 'error')
        self.assertTrue(xray['needs_rebind'])
        self.assertFalse(xray['link_active'])
        self.assertFalse(xray['registered'])
        self.assertEqual(xray['last_error'], 'srv_warp_needs_rebind')
        # the card keeps its buttons: the instance is cut off, not absent
        self.assertEqual(self.client.get('/api/servers/0/warp/status?server_uid=srv-uid').json()['aggregate'], 'degraded')

    def restore(self, warp_outbound=False):
        """The restore endpoint, the server answering as little as it can."""
        with mock.patch.object(self.panel, 'get_ssh', return_value=mock.Mock()), \
             mock.patch.object(self.panel, 'BackupManager') as manager, \
             mock.patch.object(self.panel.exit_link_svc, 'reconcile_after_restore',
                               mock.AsyncMock(return_value={})):
            result = {'status': 'success', 'protocol': 'xray', 'filename': 'x-1.tar.gz'}
            if warp_outbound:
                result['warp_outbound'] = True
            manager.return_value.restore_backup.return_value = result
            response = self.client.post('/api/servers/0/backups/restore',
                                        json={'protocol': 'xray', 'filename': 'x-1.tar.gz'})
        self.assertEqual(response.status_code, 200, response.text)

    def linked(self):
        def mark(state):
            rec = ws.proto_record(state, 'srv-uid', 'xray')
            rec['warp'].update(registered=True, needs_rebind=False, repair_state={
                'state': 'ok', 'last_error': None, 'queue_reason': None})
            rec['warp_link'] = {'active': True, 'dataplane_ok': True}
            rec['client_mtu_warp'] = 1280
        self.panel.warp_state_store.mutate(mark)

    def test_named_protocol_accepts_xray_and_no_other_newcomer(self):
        server = self.panel.load_data()['servers'][0]
        self.assertEqual(self.panel._warp_named_protocol(type('R', (), {'protocol': 'xray__2'})(), server), 'xray__2')
        self.assertEqual(self.panel._warp_named_protocol(type('R', (), {'protocol': ''})(), server), 'xray')
        with self.assertRaises(self.panel.SrvWarpError) as ctx:
            self.panel._warp_named_protocol(type('R', (), {'protocol': 'wireguard'})(), server)
        self.assertEqual(ctx.exception.code, 'srv_warp_protocol_unsupported')
        self.assertEqual(self.panel._warp_consumer_protocols(server), ['xray', 'awg'])

    def test_restored_backup_marks_the_instance_needs_rebind(self):
        ssh = mock.Mock()
        with mock.patch.object(self.panel, 'get_ssh', return_value=ssh), \
             mock.patch.object(self.panel, 'BackupManager') as manager, \
             mock.patch.object(self.panel.exit_link_svc, 'reconcile_after_restore',
                               mock.AsyncMock(return_value={})):
            manager.return_value.restore_backup.return_value = {
                'status': 'success', 'protocol': 'xray', 'filename': 'x-1.tar.gz',
                'warp_outbound': True}
            response = self.client.post('/api/servers/0/backups/restore',
                                        json={'protocol': 'xray', 'filename': 'x-1.tar.gz'})
        self.assertEqual(response.status_code, 200, response.text)
        ssh.disconnect.assert_called()
        record = self.record()
        self.assertTrue(record['warp']['needs_rebind'])
        self.assertIsNone(ws.warp_link(record))
        self.assertEqual(record['warp']['repair_state']['last_error'], 'srv_warp_needs_rebind')

    # The archive owns the configuration directory and never carries the
    # identity: whatever configuration it holds, the link and the registration
    # the panel remembered are gone with it.
    def test_restored_direct_backup_takes_the_link_off_the_record(self):
        # Linked and registered, and then an older direct configuration put
        # back: the identity went with the directory and client traffic is on
        # the server's own address, where the card still said Connected.
        self.linked()
        self.assertEqual(self.status()['xray']['state'], 'connected')
        self.restore()
        record = self.record()
        self.assertIsNone(ws.warp_link(record))
        self.assertFalse(record['warp']['registered'])
        self.assertFalse(record['warp']['needs_rebind'])
        self.assertIsNone(record['warp']['repair_state'])
        self.assertIsNone(record['client_mtu_warp'])
        self.assertEqual(self.status()['xray']['state'], 'not_installed')

    def test_restored_direct_backup_clears_the_cut_off_flag_and_its_error(self):
        self.panel._warp_note_restored({'uid': 'srv-uid'}, 'xray', True)
        self.restore()
        record = self.record()
        self.assertFalse(record['warp']['needs_rebind'])
        self.assertIsNone(record['warp']['repair_state'])
        self.assertEqual(self.status()['xray']['state'], 'not_installed')

    def test_restored_direct_backup_clears_the_reason_a_failed_link_left(self):
        # A link that came to nothing leaves its reason on the record, and
        # that alone: no link, no registration, no cut-off flag. The restore
        # left it alone, and the card went on naming a tunnel that was gone
        # with the configuration directory.
        def mark(state):
            ws.proto_record(state, 'srv-uid', 'xray')['warp'].update(
                registered=False, needs_rebind=False, repair_state={
                    'state': 'error', 'last_error': 'srv_warp_link_failed',
                    'queue_reason': None})
        self.panel.warp_state_store.mutate(mark)
        self.assertEqual(self.status()['xray']['last_error'], 'srv_warp_link_failed')
        self.restore()
        record = self.record()
        self.assertIsNone(record['warp']['repair_state'])
        self.assertFalse(record['warp']['needs_rebind'])
        self.assertEqual(self.status()['xray']['last_error'], '')
        self.assertEqual(self.status()['xray']['state'], 'not_installed')

    def test_restored_direct_backup_writes_nothing_for_an_instance_warp_never_touched(self):
        self.restore()
        self.assertFalse(os.path.exists(os.path.join(self.tmp, 'state.json')))
        self.assertFalse(self.record()['warp'].get('needs_rebind'))

    def test_restored_tunnel_over_a_link_leaves_no_link_behind(self):
        self.linked()
        self.restore(warp_outbound=True)
        record = self.record()
        self.assertIsNone(ws.warp_link(record))
        self.assertFalse(record['warp']['registered'])
        self.assertTrue(record['warp']['needs_rebind'])
        self.assertEqual(record['warp']['repair_state']['last_error'], 'srv_warp_needs_rebind')
        self.assertEqual(self.status()['xray']['state'], 'error')

    def test_config_editor_no_longer_reasserts_a_tunnel_the_restore_removed(self):
        # With the link left on record, every save through the editor put the
        # tunnel back into the configuration the operator had just restored.
        from managers.xray_manager import XrayManager
        self.linked()
        self.restore()
        kept = []
        with mock.patch.object(self.panel, 'get_ssh', return_value=mock.Mock()), \
             mock.patch.object(XrayManager, 'warp_keep_bound',
                               lambda mgr, config: kept.append('tunnel')), \
             mock.patch.object(XrayManager, '_save_server_json',
                               lambda mgr, data: kept.append('saved')):
            response = self.client.post('/api/servers/0/server_config/save?server_uid=srv-uid',
                                        json={'protocol': 'xray', 'config': json.dumps(plain_config())})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(kept, ['saved'])

    def test_deleting_the_instance_takes_its_identity_along(self):
        ssh = mock.Mock()
        ssh.run_sudo_command.return_value = ('', '', 0)
        self.panel._drop_warp_instance_state('srv-uid', 'xray__2', ssh=ssh)
        # on the host, and inside a container that keeps its own copy
        self.assertEqual([call.args[0] for call in ssh.run_sudo_command.call_args_list],
                         ['rm -rf /opt/amnezia/xray-2/warp',
                          'docker exec amnezia-xray-2 rm -rf /opt/amnezia/xray-2/warp'])
        # nothing recorded: nothing to write either
        self.assertFalse(os.path.exists(os.path.join(self.tmp, 'state.json')))
        # an AmneziaWG instance has its identity inside its container
        ssh.reset_mock()
        self.panel._drop_warp_instance_state('srv-uid', 'awg', ssh=ssh)
        self.assertEqual(ssh.run_sudo_command.call_count, 0)

    def test_deleting_the_instance_survives_a_refused_removal(self):
        ssh = mock.Mock()
        ssh.run_sudo_command.return_value = ('', 'Permission denied', 1)
        with self.assertLogs('app', level='ERROR') as logs:
            self.panel._drop_warp_instance_state('srv-uid', 'xray', ssh=ssh)
        self.assertIn('Failed to remove the WARP identity of xray', logs.output[0])

    def test_config_editor_keeps_an_xray_instance_editable_and_reasserts_the_tunnel(self):
        from managers.xray_manager import XrayManager
        def mark(state):
            rec = ws.proto_record(state, 'srv-uid', 'xray')
            rec['warp']['registered'] = True
            rec['warp_link'] = {'active': True}
        self.panel.warp_state_store.mutate(mark)
        edited = plain_config()
        kept = []
        with mock.patch.object(self.panel, 'get_ssh', return_value=mock.Mock()), \
             mock.patch.object(XrayManager, 'warp_keep_bound',
                               lambda mgr, config: kept.append(copy.deepcopy(config))), \
             mock.patch.object(XrayManager, '_save_server_json',
                               lambda mgr, data: kept.append('saved')):
            response = self.client.post('/api/servers/0/server_config/save?server_uid=srv-uid',
                                        json={'protocol': 'xray', 'config': json.dumps(edited)})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(kept, [edited, 'saved'])

    def test_config_editor_stays_locked_for_a_linked_amneziawg_instance(self):
        def mark(state):
            rec = ws.proto_record(state, 'srv-uid', 'awg')
            rec['warp']['registered'] = True
            rec['warp_link'] = {'active': True}
        self.panel.warp_state_store.mutate(mark)
        response = self.client.post('/api/servers/0/server_config/save?server_uid=srv-uid',
                                    json={'protocol': 'awg', 'config': '[Interface]\n'})
        self.assertEqual(response.status_code, 409, response.text)
        self.assertEqual(response.json().get('code'), 'srv_warp_settings_locked')


# --- what the page can say about a refusal ---------------------------------------

class WarpRefusalsAreNamedTests(unittest.TestCase):
    """A refusal reaches the operator as a code: the API answer carries one
    to the popup, a failed job leaves one on the card, and the page turns it
    into a sentence through ``WARP_ERROR_KEYS``. A code missing there reads
    "WARP operation failed" over "repair failed", whatever happened: the
    first server this feature went to answered exactly that."""

    # Raised before anything is recorded (the instance is not the one the
    # record names, the DNS list is too long, the settings are locked) or
    # swallowed by the job itself (an unlink the core refused).
    NEVER_ON_THE_CARD = {
        'srv_warp_identity_mismatch', 'srv_warp_dns_too_many',
        'srv_warp_settings_locked', 'srv_warp_unlink_failed',
    }

    @classmethod
    def setUpClass(cls):
        cls.raised = {}
        for name in ('warp_service.py', 'warp_runtime.py', 'app.py'):
            tree = ast.parse((ROOT / name).read_text(encoding='utf-8'))
            for node in ast.walk(tree):
                if not (isinstance(node, ast.Call) and node.args):
                    continue
                func = getattr(node.func, 'id', getattr(node.func, 'attr', ''))
                code = node.args[0]
                if func == 'SrvWarpError' and isinstance(code, ast.Constant) \
                        and str(code.value).startswith('srv_warp_'):
                    cls.raised.setdefault(code.value, set()).add(name)
        page = (ROOT / 'templates' / 'server.html').read_text(encoding='utf-8')
        block = re.search(r'const WARP_ERROR_KEYS = \{(.*?)\n    \};', page, re.S)
        assert block, 'WARP_ERROR_KEYS is gone from the server page'
        cls.named = dict(re.findall(r"([a-z_0-9]+):\s*'([a-z_0-9]+)'", block.group(1)))

    def test_every_code_a_job_can_leave_on_the_card_has_a_sentence(self):
        # Nothing new joins the ones the page has never named.
        self.assertEqual(set(self.raised) - set(self.named), self.NEVER_ON_THE_CARD)

    def test_every_sentence_of_the_map_exists_in_every_locale(self):
        for lang in LOCALES:
            data = json.loads(
                (ROOT / 'translations' / ('%s.json' % lang)).read_text(encoding='utf-8'))
            for key in self.named.values():
                with self.subTest(locale=lang, key=key):
                    self.assertTrue(data.get(key))


if __name__ == '__main__':
    unittest.main()
