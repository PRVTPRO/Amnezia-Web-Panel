"""Cascade acquisition of a WARP profile: existing -> sibling -> local
registration -> registration through a gateway.

Each scenario runs on a fake SSH and a fake manager: real
Cloudflare, Docker and SSH are not called. It verifies path order, quotas,
one-identity-per-link guards and transactional profile writes.
"""

import asyncio
import copy
import hashlib
import os
import shutil
import tempfile
import threading
import time
import unittest
from unittest import mock

import warp_runtime as warp_module
import warp_service as ws
from warp_runtime import WarpRuntime

PROFILE = (
    "[Interface]\nPrivateKey = PRIVATE-KEY\nAddress = 172.16.0.2/32\n"
    "DNS = 1.1.1.1\nMTU = 1280\nTable = auto\n\n[Peer]\n"
    "PublicKey = PUBLIC-KEY\nAllowedIPs = 0.0.0.0/0, ::/0\n"
    "Endpoint = engage.cloudflareclient.com:2408\n")
ACCOUNT = "private_key = 'ACCOUNT-SECRET'\ndevice_id = 'device'\n"
CONTAINERS = {'amnezia-awg3': 'awg3', 'amnezia-awg2': 'awg2',
              'amnezia-awg': 'awg', 'amnezia-xray': 'xray'}
PROFILE_HASH = hashlib.sha256((PROFILE.rstrip('\n') + '\n').encode()).hexdigest()
SANITIZED_HASH = hashlib.sha256(
    (ws.sanitize_warp_profile(PROFILE).rstrip('\n') + '\n').encode()).hexdigest()


def run_coro(coro):
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    import concurrent.futures
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()


class World:
    def __init__(self):
        self.data = {'servers': []}
        self.files = {}
        self.running = {}
        self.dataplane = {}
        self.unknown = set()
        self.api = {}
        self.register_fail = set()
        self.registers = []
        self.commands = []
        self.scripts = []
        self.proof = {}
        self.proof_failures = {}
        self.proof_calls = {}
        self.session = {}
        self.temp_files = {}
        self.profile_seq = 0

    def next_profile(self):
        """A distinct WARP profile per new registration, like Cloudflare."""
        self.profile_seq += 1
        return PROFILE.replace(
            'PrivateKey = PRIVATE-KEY',
            'PrivateKey = PRIVATE-KEY-%d' % self.profile_seq)

    def add_server(self, uid, protocols, name=None):
        self.data['servers'].append({
            'uid': uid, 'name': name or uid,
            'protocols': {proto: {'installed': True} for proto in protocols},
        })
        for proto in protocols:
            self.running.setdefault((uid, proto), True)

    def put_identity(self, uid, proto, profile=PROFILE, account=ACCOUNT):
        self.files[(uid, proto, 'account.toml')] = account
        self.files[(uid, proto, 'warp0.conf')] = profile

    def has_identity(self, uid, proto):
        return bool(self.files.get((uid, proto, 'account.toml'))
                    and self.files.get((uid, proto, 'warp0.conf')))


class FakeSSH:
    def __init__(self, world, uid):
        self.world = world
        self.uid = uid
        self.run_sudo_command = self._command
        self.run_sudo_script = self._script

    def _protocol(self, command):
        for container, proto in CONTAINERS.items():
            if container in command:
                return proto
        return 'awg'

    def _command(self, command, timeout=60):
        self.world.commands.append((self.uid, command))
        proto = self._protocol(command)
        key = (self.uid, proto)
        if 'command -v wgcf' in command:
            return '/usr/local/bin/wgcf\n', '', 0
        if 'mktemp -d /tmp/warp-gateway.' in command:
            return '/tmp/warp-gateway.test\n', '', 0
        if 'warp-gateway' in command and 'wgcf register' in command:
            if self.world.api.get(self.uid, True) is False:
                return '', 'TLS handshake timeout', 1
            if key in self.world.register_fail:
                return '', 'unexpected wgcf failure', 1
            self.world.temp_files[(self.uid, 'account.toml')] = ACCOUNT
            self.world.registers.append(key)
            return '', '', 0
        if 'warp-gateway' in command and 'wgcf generate' in command:
            if not self.world.temp_files.get((self.uid, 'account.toml')):
                return '', 'no account', 1
            self.world.temp_files[(self.uid, 'warp0.conf')] = self.world.next_profile()
            return '', '', 0
        if 'warp-gateway' in command and 'rm -rf' in command:
            for temp_key in [k for k in self.world.temp_files
                             if k[0] == self.uid]:
                self.world.temp_files.pop(temp_key, None)
            return '', '', 0
        if 'uname -m' in command:
            return 'x86_64\n', '', 0
        if 'curl -fsSL' in command:
            return '', '', 0
        if 'rm -f ' in command:
            name = ('account.toml' if 'account.toml' in command else
                    'warp0.conf' if 'warp0.conf' in command else
                    'client_id' if 'client_id' in command else '')
            if name:
                self.world.files.pop((self.uid, proto, name), None)
            return '', '', 0
        if 'test -s' in command:
            return '', '', 0 if self.world.has_identity(*key) else 1
        if 'test -f' in command:
            if 'account.toml' in command:
                name = 'account.toml'
            elif 'warp0.conf' in command:
                name = 'warp0.conf'
            elif 'client_id' in command:
                name = 'client_id'
            else:
                name = 'warp0.conf'
            present = bool(self.world.files.get((self.uid, proto, name)))
            return '', '', 0 if present else 1
        if 'wgcf register' in command:
            if self.world.api.get(self.uid, True) is False:
                return '', 'TLS handshake timeout', 1
            if key in self.world.register_fail:
                return '', 'unexpected wgcf failure', 1
            if not self.world.files.get((self.uid, proto, 'account.toml')):
                self.world.files[(self.uid, proto, 'account.toml')] = ACCOUNT
                self.world.registers.append((self.uid, proto))
            return '', '', 0
        if 'wgcf generate' in command:
            if not self.world.files.get((self.uid, proto, 'account.toml')):
                return '', 'no account', 1
            self.world.files[(self.uid, proto, 'warp0.conf')] = self.world.next_profile()
            return '', '', 0
        if 'cat ' in command and 'account.toml' in command:
            if 'warp-gateway' in command:
                text = self.world.temp_files.get((self.uid, 'account.toml'), '')
            else:
                text = self.world.files.get((self.uid, proto, 'account.toml'), '')
            return text, '', 0 if text else 1
        if 'cat ' in command and 'warp0.conf' in command:
            if 'warp-gateway' in command:
                text = self.world.temp_files.get((self.uid, 'warp0.conf'), '')
            else:
                text = self.world.files.get((self.uid, proto, 'warp0.conf'), '')
            return text, '', 0 if text else 1
        if 'cat ' in command and 'client_id' in command:
            text = self.world.files.get((self.uid, proto, 'client_id'), '')
            return text, '', 0 if text else 1
        if 'sha256sum' in command:
            text = self.world.files.get((self.uid, proto, 'warp0.conf'), '')
            return '%s  /x/warp0.conf\n' % hashlib.sha256(
                text.encode()).hexdigest(), '', 0
        if 'WARP_IF=' in command:
            if key in self.world.unknown:
                return '', 'probe unavailable', 0
            up = self.world.dataplane.get(key, False)
            facts = ('WARP_IF=%s\nWARP_ROUTE=%s\nWARP_RULE=%s\nWARP_MARKER=%s\n'
                     % ('up' if up else 'down', 'ok' if up else 'missing',
                        'ok' if up else 'missing', 'ok' if up else 'missing'))
            return facts, '', 0
        if 'api.cloudflareclient.com' in command:
            reach = self.world.api.get(self.uid, True)
            if reach is None:
                return '', 'curl: not found', 127
            return ('200' if reach else '000'), '', 0
        return '', '', 0

    def _script(self, script, timeout=120):
        self.world.scripts.append((self.uid, script))
        proto = self._protocol(script)
        if 'warp0.conf' in script:
            self.world.files[(self.uid, proto, 'warp0.conf')] = self._payload(
                script, 'warp0.conf')
        elif 'account.toml' in script:
            self.world.files[(self.uid, proto, 'account.toml')] = self._payload(
                script, 'account.toml')
        return '', '', 0

    @staticmethod
    def _payload(script, name):
        lines = script.splitlines()
        marker = None
        start = None
        for index, line in enumerate(lines):
            if marker is None and "<<'" in line:
                marker = line.split("<<'", 1)[1].split("'", 1)[0]
                start = index + 1
                continue
            if marker is not None and line == marker:
                return '\n'.join(lines[start:index]) + '\n'
        return ''

    def docker_container_state(self, name):
        proto = CONTAINERS.get(name, name)
        return (True, self.world.running.get((self.uid, proto), True))


class FakeManager:
    def __init__(self, ssh, protocol=None):
        self.ssh = ssh
        self.protocol = protocol
        self.writes = []
        self.uploads = []

    def _container_name(self, protocol=None):
        proto = protocol or self.protocol or 'awg3'
        if proto.split('__', 1)[0] == 'xray':
            return 'amnezia-xray'
        for container, value in CONTAINERS.items():
            if value == proto:
                return container
        return 'amnezia-awg3'

    def _config_path(self, protocol=None):
        return '/opt/amnezia/awg/awg0.conf'

    def warp_dir(self):
        return '/opt/amnezia/xray/warp'

    def _write_start_script(self, protocol=None, config_path=None, warp_ctx=None):
        self.writes.append(protocol)

    def _upload_start_script(self, protocol=None, warp_ctx=None):
        self.uploads.append(protocol)

    def _read_config_key_live(self, protocol, key):
        return 1500

    def _get_clients_table(self):
        return []


class _Lock:
    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False


class CascadeTests(unittest.TestCase):
    def setUp(self):
        self.world = World()
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.store = ws.WarpStateStore(os.path.join(self.tmp, 'state.json'))
        self.runtime = WarpRuntime(
            load_data=lambda: copy.deepcopy(self.world.data),
            save_data=lambda data: setattr(self.world, 'data', copy.deepcopy(data)),
            data_lock=_Lock(),
            get_ssh=lambda server: FakeSSH(self.world, server['uid']),
            awg_manager_factory=lambda ssh: FakeManager(ssh),
            state_store=self.store,
            job_end=lambda uid, job: None,
        )
        proof = mock.patch.object(
            warp_module.WarpRuntime, '_profile_proof', self._proof)
        proof.start()
        self.addCleanup(proof.stop)

    def _proof(self, manager, protocol, timeout=None):
        key = (manager.ssh.uid, protocol)
        call = self.world.proof_calls.get(key, 0)
        self.world.proof_calls[key] = call + 1
        if call < self.world.proof_failures.get(key, 0):
            return None
        return self.world.proof.get(key, ws.now_ts())

    def install(self, protocol=None, server=0, uid='srv-a'):
        return run_coro(self.runtime.install(
            server, uid, protocol=protocol, job_id='job'))

    def load(self):
        return self.store.load()

    def record(self, protocol='awg3', uid='srv-a'):
        return ws.proto_record(self.load(), uid, protocol)

    def registrations(self, uid='srv-a'):
        return (self.load().get('servers') or {}).get(uid, {}) \
            .get('registers_ts') or []

    def seed_quota(self, uid, count=3, source='install'):
        now = ws.now_ts()

        def seed(state):
            record = ws.server_record(state, uid)
            record['registers_ts'] = [
                {'ts': now - index, 'source': source, 'protocol': 'awg3',
                 'attempt_id': 'seed-%s-%d' % (uid, index)}
                for index in range(count)]
        self.store.mutate(seed)

    # -- existing --------------------------------------------------------------
    def test_existing_profile_is_reused_without_registration(self):
        self.world.add_server('srv-a', ['awg3'])
        self.world.put_identity('srv-a', 'awg3')
        self.install('awg3')
        self.assertEqual(self.world.registers, [])
        self.assertTrue(self.record()['warp']['registered'])

    def test_a_dead_existing_profile_falls_through_to_a_sibling(self):
        self.world.add_server('srv-a', ['awg3', 'awg2'])
        self.world.put_identity('srv-a', 'awg3')
        self.world.put_identity('srv-a', 'awg2')
        self.world.proof_failures[('srv-a', 'awg3')] = 1
        self.install('awg3')
        self.assertEqual(self.world.registers, [])
        self.assertTrue(self.record('awg3')['warp']['registered'])
        self.assertEqual(self.record('awg3')['warp']['profile_origin']
                         ['kind'], 'sibling')

    # -- sibling ---------------------------------------------------------------
    def test_sibling_copy_does_not_register(self):
        self.world.add_server('srv-a', ['awg3', 'awg2'])
        self.world.put_identity('srv-a', 'awg2')
        self.install('awg3')
        self.assertEqual(self.world.registers, [])
        origin = self.record('awg3')['warp']['profile_origin']
        self.assertEqual(origin['kind'], 'sibling')
        self.assertEqual(origin['source_protocol'], 'awg2')

    def test_host_install_spends_one_registration_for_two_targets(self):
        self.world.add_server('srv-a', ['awg3', 'awg2'])
        self.install()
        self.assertEqual(len(self.world.registers), 1)
        kinds = {self.record(proto)['warp']['profile_origin']['kind']
                 for proto in ('awg3', 'awg2')}
        self.assertEqual(kinds, {'local', 'sibling'})
        self.assertTrue(self.record('awg2')['warp']['registered'])

    def test_an_incomplete_sibling_is_skipped(self):
        self.world.add_server('srv-a', ['awg3', 'awg2'])
        self.world.files[('srv-a', 'awg2', 'account.toml')] = ACCOUNT
        self.install('awg3')
        self.assertEqual(len(self.world.registers), 1)

    # -- a stored profile on another server is never borrowed ------------------
    def test_a_stored_remote_profile_is_never_copied(self):
        self.world.add_server('srv-a', ['awg3'])
        self.world.add_server('srv-b', ['awg3'])
        self.world.put_identity('srv-b', 'awg3')
        self.install('awg3')
        # The target registers its own account instead of taking the other
        # server's ready profile.
        self.assertEqual(self.world.registers, [('srv-a', 'awg3')])
        origin = self.record()['warp']['profile_origin']
        self.assertEqual(origin['kind'], 'local')
        self.assertTrue(self.record()['warp']['registered'])

    def test_an_active_remote_source_is_skipped(self):
        self.world.add_server('srv-a', ['awg3'])
        self.world.add_server('srv-b', ['awg3'])
        self.world.put_identity('srv-b', 'awg3')

        def link(state):
            ws.proto_record(state, 'srv-b', 'awg3')['warp_link'] = {
                'active': True}
        self.store.mutate(link)
        self.install('awg3')
        # No donor: the target registers for itself.
        self.assertEqual(len(self.world.registers), 1)
        self.assertEqual(self.world.registers[0][0], 'srv-a')

    def test_remote_identity_active_on_a_third_server_is_skipped(self):
        for uid in ('srv-a', 'srv-b', 'srv-c'):
            self.world.add_server(uid, ['awg3'])
        self.world.put_identity('srv-b', 'awg3')

        def link(state):
            record = ws.proto_record(state, 'srv-c', 'awg3')
            record['warp']['conf_hash'] = SANITIZED_HASH
            record['warp_link'] = {'active': True}
        self.store.mutate(link)
        self.install('awg3')
        self.assertEqual(len(self.world.registers), 1)

    def test_a_failed_local_proof_does_not_borrow_a_remote_profile(self):
        self.world.add_server('srv-a', ['awg3'])
        self.world.add_server('srv-b', ['awg3'])
        self.world.put_identity('srv-b', 'awg3')
        self.world.proof_failures[('srv-a', 'awg3')] = 1
        with self.assertRaises(ws.SrvWarpError) as ctx:
            self.install('awg3')
        # The freshly registered account is kept for a retry on the target;
        # the other server's stored profile is not borrowed as a fallback.
        self.assertEqual(ctx.exception.code, 'srv_warp_handshake_failed')
        self.assertEqual(self.world.registers, [('srv-a', 'awg3')])
        self.assertFalse(self.record()['warp']['registered'])

    # -- local and gateway -----------------------------------------------------
    def test_local_registration_charges_the_target(self):
        self.world.add_server('srv-a', ['awg3'])
        self.install('awg3')
        self.assertEqual(self.world.registers, [('srv-a', 'awg3')])
        registers = self.registrations()
        self.assertEqual(registers[0]['source'], 'install')
        self.assertEqual(registers[0]['status'], 'registered')

    def test_a_seeded_target_registers_itself_without_borrowing(self):
        self.world.add_server('srv-a', ['awg3'])
        self.world.add_server('srv-b', ['awg3'])
        self.world.put_identity('srv-b', 'awg3')
        self.seed_quota('srv-a')
        self.install('awg3')
        self.assertEqual(self.world.registers, [('srv-a', 'awg3')])
        self.assertTrue(self.record()['warp']['registered'])
        self.assertEqual(self.record()['warp']['profile_origin']['kind'],
                         'local')

    def test_a_blocked_target_registers_through_a_gateway(self):
        self.world.add_server('srv-a', ['awg3'])
        self.world.add_server('srv-b', ['awg3'])
        self.world.api['srv-a'] = False
        self.install('awg3')
        self.assertEqual(self.world.registers, [('srv-b', 'awg3')])
        self.assertEqual(self.record('awg3', 'srv-a')['warp']
                         ['profile_origin']['kind'], 'gateway')
        registers = self.registrations('srv-b')
        self.assertEqual(registers[0]['source'], 'gateway')
        self.assertEqual(registers[0]['source_uid'], 'srv-b')
        self.assertEqual(registers[0]['target_uid'], 'srv-a')
        self.assertEqual(self.registrations('srv-a'), [])

    def test_a_gateway_with_seeded_registrations_is_used_first(self):
        self.world.add_server('srv-a', ['awg3'])
        self.world.add_server('srv-b', ['awg3'])
        self.world.add_server('srv-c', ['awg3'])
        self.world.api['srv-a'] = False
        self.seed_quota('srv-b')
        self.install('awg3')
        self.assertEqual(self.world.registers, [('srv-b', 'awg3')])

    def test_a_chosen_gateway_is_used_for_a_new_registration(self):
        self.world.add_server('srv-a', ['awg3'])
        self.world.add_server('srv-b', ['awg3'])
        self.world.add_server('srv-c', ['awg3'])
        self.world.api['srv-a'] = False
        run_coro(self.runtime.install(0, 'srv-a', protocol='awg3', job_id='job',
                                      gateway_uid='srv-c'))
        self.assertEqual(self.world.registers, [('srv-c', 'awg3')])
        origin = self.record('awg3', 'srv-a')['warp']['profile_origin']
        self.assertEqual(origin['kind'], 'gateway')
        self.assertEqual(origin['source_uid'], 'srv-c')

    def test_a_chosen_gateway_that_cannot_register_fails_clearly(self):
        self.world.add_server('srv-a', ['awg3'])
        self.world.add_server('srv-b', ['awg3'])
        self.world.api['srv-a'] = False
        self.world.api['srv-b'] = False
        with self.assertRaises(ws.SrvWarpError) as ctx:
            run_coro(self.runtime.install(0, 'srv-a', protocol='awg3',
                                          job_id='job', gateway_uid='srv-b'))
        self.assertEqual(ctx.exception.code, 'srv_warp_gateway_unavailable')
        self.assertEqual(self.world.registers, [])

    def test_gateway_registration_uses_temp_dir_and_keeps_donor_identity(self):
        self.world.add_server('srv-a', ['awg3'])
        self.world.add_server('srv-b', ['awg3'])
        donor_account = "private_key = 'DONOR-SECRET'\ndevice_id = 'donor'\n"
        self.world.put_identity('srv-b', 'awg3', account=donor_account)
        self.world.api['srv-a'] = False
        run_coro(self.runtime.install(0, 'srv-a', protocol='awg3',
                                      job_id='job', gateway_uid='srv-b'))
        self.assertEqual(self.world.registers, [('srv-b', 'awg3')])
        origin = self.record('awg3', 'srv-a')['warp']['profile_origin']
        self.assertEqual(origin['kind'], 'gateway')
        # The donor instance identity is untouched and the temp files are gone.
        self.assertEqual(self.world.files[('srv-b', 'awg3', 'account.toml')],
                         donor_account)
        self.assertEqual(self.world.temp_files, {})
        self.assertTrue(self.record('awg3', 'srv-a')['warp']['registered'])

    def test_seeded_registrations_do_not_block_local_registration(self):
        self.world.add_server('srv-a', ['awg3'])
        self.world.add_server('srv-b', ['awg3'])

        def seed(state):
            for uid in ('srv-a', 'srv-b'):
                record = ws.server_record(state, uid)
                record['registers_ts'] = [
                    {'ts': ws.now_ts() - index, 'source': 'install',
                     'protocol': 'awg3', 'attempt_id': 'q-%s-%d' % (uid, index)}
                    for index in range(3)]
        self.store.mutate(seed)
        self.install('awg3')
        self.assertEqual(self.world.registers, [('srv-a', 'awg3')])
        self.assertTrue(self.record()['warp']['registered'])

    def test_verify_gateway_registers_and_proves_temporary_tunnel_on_target(self):
        self.world.add_server('srv-a', ['awg3'])
        self.world.add_server('srv-b', ['awg3'])
        self.world.api['srv-a'] = False
        result = run_coro(self.runtime.verify_gateway(
            0, 'srv-a', 'srv-b', protocol='awg3'))
        self.assertEqual(result['status'], 'success')
        self.assertEqual(result['protocol'], 'awg3')
        self.assertEqual(result['gateway_uid'], 'srv-b')
        self.assertEqual(self.world.registers, [('srv-b', 'awg3')])
        record = self.record('awg3', 'srv-a')
        self.assertTrue(record['warp']['registered'])
        self.assertEqual(record['warp']['profile_origin']['kind'], 'gateway')
        # The following install reuses the proved profile: no second account.
        self.install('awg3')
        self.assertEqual(self.world.registers, [('srv-b', 'awg3')])
        self.assertTrue(self.record('awg3', 'srv-a')['warp']['registered'])

    def test_verify_gateway_reports_connection_error_when_gateway_is_blocked(self):
        self.world.add_server('srv-a', ['awg3'])
        self.world.add_server('srv-b', ['awg3'])
        self.world.api['srv-a'] = False
        self.world.api['srv-b'] = False
        with self.assertRaises(ws.SrvWarpError) as ctx:
            run_coro(self.runtime.verify_gateway(
                0, 'srv-a', 'srv-b', protocol='awg3'))
        self.assertEqual(ctx.exception.code, 'srv_warp_gateway_connect_failed')
        self.assertEqual(self.world.registers, [])
        self.assertFalse(self.record('awg3', 'srv-a')['warp']['registered'])

    def test_verify_gateway_reports_connection_error_when_proof_fails(self):
        self.world.add_server('srv-a', ['awg3'])
        self.world.add_server('srv-b', ['awg3'])
        self.world.api['srv-a'] = False
        self.world.proof_failures[('srv-a', 'awg3')] = 2
        with self.assertRaises(ws.SrvWarpError) as ctx:
            run_coro(self.runtime.verify_gateway(
                0, 'srv-a', 'srv-b', protocol='awg3'))
        self.assertEqual(ctx.exception.code, 'srv_warp_gateway_connect_failed')
        self.assertFalse(self.record('awg3', 'srv-a')['warp']['registered'])

    def test_a_created_account_without_a_handshake_stops_the_cascade(self):
        self.world.add_server('srv-a', ['awg3'])
        self.world.add_server('srv-b', ['awg3'])
        self.world.proof_failures[('srv-a', 'awg3')] = 5
        with self.assertRaises(ws.SrvWarpError) as ctx:
            self.install('awg3')
        self.assertEqual(ctx.exception.code, 'srv_warp_handshake_failed')
        # One account was created on the target; the gateway path is not
        # tried because the dataplane proved nothing and another account
        # would only burn a quota.
        self.assertEqual(self.world.registers, [('srv-a', 'awg3')])

    # -- partial host install --------------------------------------------------
    def test_one_stopped_target_does_not_cancel_the_others(self):
        self.world.add_server('srv-a', ['awg3', 'awg2'])
        self.world.running[('srv-a', 'awg3')] = False
        summary = self.install()
        self.assertEqual([item['protocol'] for item in summary['succeeded']],
                         ['awg2'])
        self.assertEqual(summary['skipped'][0]['reason'], 'container_stopped')

    def test_every_target_stopped_is_no_targets(self):
        self.world.add_server('srv-a', ['awg3'])
        self.world.running[('srv-a', 'awg3')] = False
        with self.assertRaises(ws.SrvWarpError) as ctx:
            self.install('awg3')
        self.assertEqual(ctx.exception.code, 'srv_warp_no_targets')
        self.assertEqual(self.world.registers, [])

    def test_retry_reuses_the_profile_and_spends_nothing(self):
        self.world.add_server('srv-a', ['awg3'])
        self.install('awg3')
        self.install('awg3')
        self.assertEqual(len(self.world.registers), 1)
        registers = self.registrations()
        self.assertEqual(len(registers), 1)

    # -- identity guard --------------------------------------------------------
    def test_one_identity_cannot_be_active_on_two_servers(self):
        for uid in ('srv-a', 'srv-b'):
            self.world.add_server(uid, ['awg3'])

        def first(state):
            record = ws.proto_record(state, 'srv-a', 'awg3')
            record['warp']['conf_hash'] = PROFILE_HASH
            record['warp_link'] = {'active': True}
        self.store.mutate(first)

        second = ws.proto_record(self.load(), 'srv-b', 'awg3')
        self.assertIsNotNone(ws.find_active_identity_conflict(
            self.load(), PROFILE_HASH, 'srv-b'))
        self.assertEqual(second['warp']['registered'], False)

        def activate(state):
            record = ws.proto_record(state, 'srv-b', 'awg3')
            record['warp']['conf_hash'] = PROFILE_HASH
            record['warp_link'] = {'active': True}
        with self.assertRaises(ws.WarpIdentityInUse):
            self.store.mutate(activate)

    def test_two_instances_of_one_server_cannot_share_one_active_identity(self):
        self.world.add_server('srv-a', ['awg3', 'awg2'])
        self.world.put_identity('srv-a', 'awg3')

        def first(state):
            record = ws.proto_record(state, 'srv-a', 'awg3')
            record['warp']['conf_hash'] = SANITIZED_HASH
            record['warp_link'] = {'active': True}
        self.store.mutate(first)
        self.assertIsNotNone(ws.find_active_identity_conflict(
            self.load(), SANITIZED_HASH, 'srv-a', 'awg2'))

        def second(state):
            record = ws.proto_record(state, 'srv-a', 'awg2')
            record['warp']['conf_hash'] = SANITIZED_HASH
            record['warp_link'] = {'active': True}
        with self.assertRaises(ws.WarpIdentityInUse):
            self.store.mutate(second)
        self.assertIsNone(ws.warp_link(self.record('awg2', 'srv-a')))

    def test_second_warp_exit_on_one_server_registers_its_own_account(self):
        self.world.add_server('srv-a', ['awg3', 'awg2'])
        self.world.put_identity('srv-a', 'awg3')
        self.world.put_identity('srv-a', 'awg2')

        def seed(state):
            for proto in ('awg3', 'awg2'):
                record = ws.proto_record(state, 'srv-a', proto)
                record['warp']['registered'] = True
                record['warp']['conf_hash'] = SANITIZED_HASH
            ws.proto_record(state, 'srv-a', 'awg3')['warp_link'] = {'active': True}
        self.store.mutate(seed)

        async def up(self, manager, protocol, attempts=5, delay=2.0):
            return {'up': True, 'facts': {}, 'detail': ''}

        with mock.patch.object(type(self.runtime), '_wait_warp_dataplane', up):
            run_coro(self.runtime.link(0, 'srv-a', 'awg2', job_id='job'))

        self.assertEqual(self.world.registers, [('srv-a', 'awg2')])
        first = self.record('awg3', 'srv-a')
        second = self.record('awg2', 'srv-a')
        self.assertIsNotNone(ws.warp_link(first))
        self.assertIsNotNone(ws.warp_link(second))
        self.assertNotEqual(first['warp']['conf_hash'],
                            second['warp']['conf_hash'])
        self.assertEqual(second['warp']['profile_origin']['kind'], 'local')
        self.assertEqual(self.world.files[('srv-a', 'awg3', 'warp0.conf')],
                         PROFILE)

    def test_second_warp_exit_registers_through_a_gateway_when_local_is_blocked(self):
        self.world.add_server('srv-a', ['awg3', 'awg2'])
        self.world.add_server('srv-b', ['awg3'])
        self.world.put_identity('srv-a', 'awg3')
        self.world.put_identity('srv-a', 'awg2')
        self.world.api['srv-a'] = False

        def seed(state):
            for proto in ('awg3', 'awg2'):
                record = ws.proto_record(state, 'srv-a', proto)
                record['warp']['registered'] = True
                record['warp']['conf_hash'] = SANITIZED_HASH
            ws.proto_record(state, 'srv-a', 'awg3')['warp_link'] = {'active': True}
        self.store.mutate(seed)

        async def up(self, manager, protocol, attempts=5, delay=2.0):
            return {'up': True, 'facts': {}, 'detail': ''}

        with mock.patch.object(type(self.runtime), '_wait_warp_dataplane', up):
            run_coro(self.runtime.link(0, 'srv-a', 'awg2', job_id='job'))

        self.assertEqual(self.world.registers, [('srv-b', 'awg3')])
        first = self.record('awg3', 'srv-a')
        second = self.record('awg2', 'srv-a')
        self.assertIsNotNone(ws.warp_link(first))
        self.assertIsNotNone(ws.warp_link(second))
        self.assertNotEqual(first['warp']['conf_hash'],
                            second['warp']['conf_hash'])
        self.assertEqual(second['warp']['profile_origin']['kind'], 'gateway')
        self.assertEqual(second['warp']['profile_origin']['source_uid'],
                         'srv-b')

    # -- quota reservation -----------------------------------------------------
    def test_pending_reservations_do_not_exhaust_the_quota(self):
        self.world.add_server('srv-a', ['awg3'])
        now = ws.now_ts()

        def seed(state):
            record = ws.server_record(state, 'srv-a')
            record['registers_ts'] = [
                {'ts': now - index, 'source': 'gateway',
                 'protocol': 'awg3', 'status': 'pending',
                 'attempt_id': 'x%d' % index}
                for index in range(3)]
        self.store.mutate(seed)
        self.assertFalse(ws.quota_exhausted(
            ws.merged_registers(self.world.data['servers'][0],
                                self.load(), 'srv-a')))

    def test_two_threads_do_not_register_the_same_uid_twice(self):
        self.world.add_server('srv-a', ['awg3'])
        results = []

        def run():
            try:
                self.runtime._register_and_write_conf(
                    FakeManager(FakeSSH(self.world, 'srv-a')), 'awg3',
                    'srv-a', 'install')
                results.append('ok')
            except ws.SrvWarpError as exc:
                results.append(exc.code)

        first = threading.Thread(target=run)
        second = threading.Thread(target=run)
        first.start()
        second.start()
        first.join(5)
        second.join(5)
        self.assertEqual(results.count('ok'), 2)
        self.assertEqual(len(self.world.registers), 1)
        self.assertEqual(len(self.registrations()), 1)

    # -- secrets ---------------------------------------------------------------
    def test_the_private_key_never_reaches_a_command_line(self):
        self.world.add_server('srv-a', ['awg3'])
        self.world.put_identity('srv-a', 'awg2')
        self.install('awg3')
        joined = '\n'.join(command for _uid, command in self.world.commands)
        self.assertNotIn('PRIVATE-KEY', joined)
        self.assertNotIn('ACCOUNT-SECRET', joined)
        state_text = open(self.store.path, encoding='utf-8').read()
        self.assertNotIn('PRIVATE-KEY', state_text)
        self.assertNotIn('ACCOUNT-SECRET', state_text)

    # -- source probe ----------------------------------------------------------
    def test_probe_reports_an_active_profile_as_in_use(self):
        self.world.add_server('srv-a', ['awg3'])
        self.world.add_server('srv-b', ['awg3'])
        self.world.put_identity('srv-b', 'awg3')

        def link(state):
            ws.proto_record(state, 'srv-b', 'awg3')['warp_link'] = {
                'active': True}
        self.store.mutate(link)
        rows = run_coro(self.runtime.probe_sources(0, 'srv-a'))
        self.assertEqual(rows[0]['status'], 'in_use')

    def test_probe_ignores_seeded_registrations_for_a_gateway(self):
        self.world.add_server('srv-a', ['awg3'])
        self.world.add_server('srv-b', ['awg3'])
        self.seed_quota('srv-b')
        rows = run_coro(self.runtime.probe_sources(0, 'srv-a'))
        self.assertEqual(rows[0]['status'], 'can_register')

    def test_gateway_probe_finds_empty_instance_beside_an_active_warp(self):
        self.world.add_server('srv-a', ['awg3'])
        self.world.add_server('srv-b', ['awg3', 'awg2'])
        self.world.put_identity('srv-b', 'awg3')

        def link(state):
            ws.proto_record(state, 'srv-b', 'awg3')['warp_link'] = {'active': True}
        self.store.mutate(link)
        rows = run_coro(self.runtime.probe_registration_gateways(0, 'srv-a'))
        self.assertEqual(rows[0]['status'], 'can_register')
        self.assertEqual(rows[0]['protocol'], 'awg2')

    def test_gateway_probe_offers_a_server_despite_its_stored_profile(self):
        self.world.add_server('srv-a', ['awg3'])
        self.world.add_server('srv-b', ['awg3'])
        self.world.put_identity('srv-b', 'awg3')
        rows = run_coro(self.runtime.probe_registration_gateways(0, 'srv-a'))
        # The donor's own profile does not disqualify it: registration for
        # the target happens in a temporary directory, not in that instance.
        self.assertEqual(rows[0]['status'], 'can_register')
        self.assertEqual(rows[0]['protocol'], 'awg3')

    def test_gateway_probe_marks_blocked_empty_instance(self):
        self.world.add_server('srv-a', ['awg3'])
        self.world.add_server('srv-b', ['awg3'])
        self.world.api['srv-b'] = False
        rows = run_coro(self.runtime.probe_registration_gateways(0, 'srv-a'))
        self.assertEqual(rows[0]['status'], 'blocked')

    def test_an_unreadable_donor_state_is_not_treated_as_inactive(self):
        self.world.add_server('srv-a', ['awg3'])
        self.world.add_server('srv-b', ['awg3'])
        self.world.put_identity('srv-b', 'awg3')
        self.world.unknown.add(('srv-b', 'awg3'))
        self.install('awg3')
        self.assertEqual(self.world.registers, [('srv-a', 'awg3')])

    def test_a_foreign_active_link_without_a_hash_blocks_the_link(self):
        self.world.add_server('srv-a', ['awg3'])
        self.world.add_server('srv-b', ['awg3'])
        self.world.put_identity('srv-a', 'awg3')
        self.world.put_identity('srv-b', 'awg3')

        def link(state):
            record = ws.proto_record(state, 'srv-b', 'awg3')
            record['warp_link'] = {'active': True}  # legacy: no conf_hash
        self.store.mutate(link)
        with self.assertLogs('warp_runtime', level='WARNING') as logs:
            run_coro(self.runtime.link(0, 'srv-a', 'awg3'))
        self.assertTrue(any('srv_warp_identity_in_use' in line
                            for line in logs.output), logs.output)
        self.assertIsNone(ws.warp_link(self.record('awg3')))

    def test_discovery_is_limited_to_sixteen_servers(self):
        self.world.add_server('srv-a', ['awg3'])
        for index in range(18):
            self.world.add_server('srv-%02d' % index, ['awg3'])
        rows = run_coro(self.runtime._discover_remote('srv-a'))
        self.assertEqual(len([row for row in rows if row.get('uid')]), 16)
        self.assertEqual(rows[-1]['status'], 'source_limit')

    def test_awg_repair_refuses_a_second_active_identity(self):
        self.world.add_server('srv-a', ['awg3'])
        self.world.add_server('srv-b', ['awg3'])
        self.world.put_identity('srv-a', 'awg3')
        self.world.put_identity('srv-b', 'awg3')

        def seed(state):
            for uid in ('srv-a', 'srv-b'):
                record = ws.proto_record(state, uid, 'awg3')
                record['warp']['registered'] = True
                record['warp']['conf_hash'] = SANITIZED_HASH
                record['warp_link'] = {'active': True}
        with mock.patch.object(ws, '_new_identity_conflicts',
                               lambda before, after: {}):
            self.store.mutate(seed)

        with self.assertLogs('warp_runtime', level='WARNING') as logs:
            run_coro(self.runtime.repair(0, 'srv-a', 'awg3'))
        self.assertTrue(any('srv_warp_identity_in_use' in line
                            for line in logs.output), logs.output)
        self.assertEqual(
            self.record('awg3')['warp']['repair_state']['last_error'],
            'srv_warp_identity_in_use')

    def test_an_unknown_gateway_outcome_stops_the_cascade(self):
        self.world.add_server('srv-a', ['awg3'])
        self.world.add_server('srv-b', ['awg3'])
        self.world.add_server('srv-c', ['awg3'])
        self.world.api['srv-a'] = False
        self.world.register_fail.add(('srv-b', 'awg3'))
        with self.assertRaises(ws.SrvWarpError) as ctx:
            self.install('awg3')
        self.assertEqual(ctx.exception.code, 'srv_warp_register_failed')
        # No second gateway is tried after an outcome that may have created
        # an account.
        self.assertEqual(self.world.registers, [])

    def test_xray_gateway_sidecar_has_three_fields(self):
        self.world.add_server('gw', ['xray'])
        self.world.files[('gw', 'xray', 'account.toml')] = ACCOUNT
        self.world.files[('gw', 'xray', 'client_id')] = 'raw-client-id\n'
        manager = FakeManager(FakeSSH(self.world, 'gw'), 'xray')
        manager.warp_client_id = lambda: 'raw-client-id'
        sidecar = self.runtime._ask_client_id(manager, 'xray')
        self.assertEqual(sidecar, 'device\nraw-client-id\nrequired\n')

    def test_awg_repair_persists_the_hash_before_the_dataplane_rises(self):
        self.world.add_server('srv-a', ['awg3'])
        self.world.put_identity('srv-a', 'awg3')

        def seed(state):
            record = ws.proto_record(state, 'srv-a', 'awg3')
            record['warp']['registered'] = True
            record['warp']['conf_hash'] = 'stale-nonempty'
            record['warp_link'] = {'active': True}
        self.store.mutate(seed)
        seen = {}

        def upload(manager, protocol=None, warp_ctx=None):
            record = ws.proto_record(self.store.load(), 'srv-a', 'awg3')
            seen['hash'] = record['warp'].get('conf_hash')
            seen['calls'] = seen.get('calls', 0) + 1

        with mock.patch.object(FakeManager, '_upload_start_script', upload):
            run_coro(self.runtime.repair(0, 'srv-a', 'awg3'))
        self.assertEqual(seen.get('calls'), 1)
        self.assertEqual(seen.get('hash'), SANITIZED_HASH)
        self.assertEqual(self.record('awg3')['warp']['conf_hash'],
                         SANITIZED_HASH)

    def test_seeded_quota_does_not_force_the_gateway_path(self):
        self.world.add_server('srv-a', ['awg3'])
        self.world.add_server('srv-b', ['awg3'])
        self.seed_quota('srv-a')
        self.install('awg3')
        # Seeded registration history is audit data only now: the local
        # registration proceeds and spends exactly one new registration.
        self.assertEqual(self.world.registers, [('srv-a', 'awg3')])
        self.assertTrue(self.record()['warp']['registered'])
        self.assertEqual(self.record()['warp']['profile_origin']['kind'],
                         'local')

    def test_probe_budget_reaches_every_ssh_call(self):
        self.world.add_server('srv-a', ['awg3'])
        self.world.add_server('srv-b', ['awg3'])
        server = self.world.data['servers'][1]
        seen = []

        def bundle(m, p, uid='', timeout=60, deadline=None):
            seen.append(timeout)
            return None

        def api(m, p, timeout=25):
            seen.append(timeout)
            return True

        self.runtime._read_identity_bundle = bundle
        self.runtime._registration_api_reachable = api
        self.runtime._quota_gate = lambda uid: False
        run_coro(self.runtime._probe_source_row(server, ['awg3'], 7))
        self.assertTrue(seen)
        self.assertTrue(all(1 <= value <= 7 for value in seen), seen)

    def test_probe_stops_at_its_absolute_deadline(self):
        self.world.add_server('srv-a', ['awg3'])
        self.world.add_server('srv-b', ['awg3', 'awg2', 'awg', 'xray'])
        server = self.world.data['servers'][1]
        calls = {'n': 0}

        def slow_conf(manager, protocol, timeout=60, deadline=None):
            calls['n'] += 1
            time.sleep(0.3)
            return False
        self.runtime._conf_present = slow_conf
        self.runtime.xray_manager_factory = (
            lambda ssh, protocol: FakeManager(ssh, protocol))
        started = time.monotonic()
        row = run_coro(self.runtime._probe_source_row(
            server, ['awg3', 'awg2', 'awg', 'xray'], 1))
        elapsed = time.monotonic() - started
        self.assertEqual(row['status'], 'deadline')
        # One already-started SSH call may finish past the deadline; the probe
        # must not start a fifth one and must stop soon after.
        self.assertLessEqual(calls['n'], 4)
        self.assertLess(elapsed, 2.5, elapsed)

    def test_deadline_after_bundle_reading_is_reported_as_deadline(self):
        self.world.add_server('srv-a', ['awg3'])
        self.world.add_server('srv-b', ['awg3'])
        server = self.world.data['servers'][1]

        def slow_bundle(manager, protocol, uid='', timeout=60, deadline=None):
            time.sleep(1.1)
            return {'account': 'a', 'profile': 'p', 'conf_hash': 'h',
                    'client_id': '', 'source_uid': '', 'source_protocol': ''}
        self.runtime._read_identity_bundle = slow_bundle
        self.runtime._strict_container_state = lambda manager, proto: True
        row = run_coro(self.runtime._probe_source_row(server, ['awg3'], 1))
        # The donor check has no time left: the answer is deadline, not in_use.
        self.assertEqual(row['status'], 'deadline')

    def test_a_registered_gateway_without_files_is_not_a_candidate(self):
        self.world.add_server('srv-a', ['awg3'])
        self.world.add_server('srv-b', ['awg3'])

        def seed(state):
            record = ws.proto_record(state, 'srv-b', 'awg3')
            record['warp']['registered'] = True
            record['warp']['conf_hash'] = 'old-hash'
        self.store.mutate(seed)
        rows = run_coro(self.runtime.probe_sources(0, 'srv-a'))
        self.assertEqual(rows[0]['status'], 'in_use')
        self.assertEqual(rows[0]['reason'], 'registered')

    def test_a_gateway_with_a_stale_link_is_not_a_candidate(self):
        self.world.add_server('srv-a', ['awg3'])
        self.world.add_server('srv-b', ['awg3'])

        def seed(state):
            record = ws.proto_record(state, 'srv-b', 'awg3')
            record['warp_link'] = {'active': True, 'stale': 'dataplane_down'}
        self.store.mutate(seed)
        rows = run_coro(self.runtime.probe_sources(0, 'srv-a'))
        self.assertEqual(rows[0]['status'], 'in_use')
        self.assertEqual(rows[0]['reason'], 'in_use')

    def test_a_registered_gateway_lends_only_its_connection(self):
        self.world.add_server('srv-a', ['awg3'])
        self.world.add_server('srv-b', ['awg3'])
        self.world.add_server('srv-c', ['awg3'])
        self.world.api['srv-a'] = False

        def seed(state):
            record = ws.proto_record(state, 'srv-b', 'awg3')
            record['warp']['registered'] = True
            record['warp']['conf_hash'] = 'old-hash'
        self.store.mutate(seed)
        self.install('awg3')
        # Registration happens in a temp directory on srv-b for the target;
        # srv-b's own registered identity record is left intact.
        self.assertEqual(self.world.registers, [('srv-b', 'awg3')])
        untouched = self.record('awg3', 'srv-b')
        self.assertTrue(untouched['warp']['registered'])
        self.assertEqual(untouched['warp']['conf_hash'], 'old-hash')
        self.assertIsNone(ws.warp_link(untouched))

    def test_a_gateway_with_an_orphan_account_registers_in_temp_dir(self):
        self.world.add_server('srv-a', ['awg3'])
        self.world.add_server('srv-b', ['awg3'])
        self.world.add_server('srv-c', ['awg3'])
        self.world.api['srv-a'] = False
        self.world.files[('srv-b', 'awg3', 'account.toml')] = ACCOUNT
        rows = run_coro(self.runtime.probe_sources(0, 'srv-a'))
        self.assertEqual(rows[0]['status'], 'in_use')
        self.assertEqual(rows[0]['reason'], 'not_empty')
        self.install('awg3')
        self.assertEqual(self.world.registers, [('srv-b', 'awg3')])
        self.assertEqual(self.world.files[('srv-b', 'awg3', 'account.toml')],
                         ACCOUNT)

    def test_snapshot_read_error_stops_before_any_write(self):
        self.world.add_server('srv-a', ['awg3'])
        self.world.put_identity('srv-a', 'awg3')
        manager = FakeManager(FakeSSH(self.world, 'srv-a'))
        original = self.runtime._sh

        def flaky(manager, protocol, script, timeout=60):
            if 'cat ' in script and 'account.toml' in script:
                return '', 'permission denied', 1
            return original(manager, protocol, script, timeout)
        self.runtime._sh = flaky
        with self.assertRaises(RuntimeError):
            self.runtime._snapshot_target(manager, 'awg3')
        self.assertEqual(self.world.scripts, [])

    def test_a_remote_candidate_whose_hash_changed_is_skipped(self):
        self.world.add_server('srv-a', ['awg3'])
        self.world.add_server('srv-b', ['awg3'])
        self.world.put_identity('srv-b', 'awg3')
        original = self.runtime._read_identity_bundle
        reads = {'n': 0}

        def changed(manager, protocol, uid='', timeout=60, deadline=None):
            bundle = original(manager, protocol, uid, timeout, deadline)
            if manager.ssh.uid == 'srv-b' and bundle:
                reads['n'] += 1
                if reads['n'] > 1:
                    bundle = dict(bundle, conf_hash='changed-hash')
            return bundle
        self.runtime._read_identity_bundle = changed
        self.install('awg3')
        self.assertEqual(self.world.registers, [('srv-a', 'awg3')])
        self.assertEqual(self.record()['warp']['profile_origin']['kind'],
                         'local')

    def test_snapshot_test_f_error_is_not_absence(self):
        self.world.add_server('srv-a', ['awg3'])
        self.world.put_identity('srv-a', 'awg3')
        manager = FakeManager(FakeSSH(self.world, 'srv-a'))
        original = self.runtime._sh

        def flaky(manager, protocol, script, timeout=60):
            if 'test -f' in script:
                return '', 'transport error', -1
            return original(manager, protocol, script, timeout)
        self.runtime._sh = flaky
        with self.assertRaises(RuntimeError):
            self.runtime._snapshot_target(manager, 'awg3')

    def test_account_presence_error_is_not_an_empty_gateway(self):
        self.world.add_server('srv-a', ['awg3'])
        self.world.add_server('srv-b', ['awg3'])
        manager = FakeManager(FakeSSH(self.world, 'srv-b'))
        original = self.runtime._sh

        def flaky(manager, protocol, script, timeout=60):
            if 'test -f' in script and 'account.toml' in script:
                return '', 'transport error', -1
            return original(manager, protocol, script, timeout)
        self.runtime._sh = flaky
        with self.assertRaises(RuntimeError):
            self.runtime._account_present(manager, 'awg3')
        rows = run_coro(self.runtime.probe_sources(0, 'srv-a'))
        self.assertNotEqual(rows[0]['status'], 'can_register')

    def test_account_check_uses_the_probe_budget(self):
        self.world.add_server('srv-a', ['awg3'])
        self.world.add_server('srv-b', ['awg3'])
        server = self.world.data['servers'][1]
        seen = []

        def account(manager, protocol, timeout=60):
            seen.append(timeout)
            return False
        self.runtime._account_present = account
        self.runtime._read_identity_bundle = lambda *a, **k: None
        self.runtime._registration_api_reachable = (
            lambda manager, protocol, timeout=25: True)
        self.runtime._quota_gate = lambda uid: False
        run_coro(self.runtime._probe_source_row(server, ['awg3'], 7))
        self.assertTrue(seen)
        self.assertTrue(all(1 <= value <= 7 for value in seen), seen)

    def test_registration_stops_when_the_first_account_check_errors(self):
        self.world.add_server('srv-a', ['awg3'])
        manager = FakeManager(FakeSSH(self.world, 'srv-a'))
        reserve = mock.MagicMock()
        self.runtime._reserve_attempt = reserve
        self.runtime._account_present = mock.MagicMock(
            side_effect=RuntimeError('transport error'))
        with self.assertRaises(RuntimeError):
            self.runtime._register_and_write_conf(
                manager, 'awg3', 'srv-a', 'install')
        reserve.assert_not_called()
        self.assertNotIn('wgcf register',
                         '\n'.join(c for _u, c in self.world.commands))

    def test_registration_stops_when_the_lock_recheck_errors(self):
        self.world.add_server('srv-a', ['awg3'])
        manager = FakeManager(FakeSSH(self.world, 'srv-a'))
        reserve = mock.MagicMock()
        self.runtime._reserve_attempt = reserve
        answers = iter([False, RuntimeError('transport error')])

        def account(manager, protocol, timeout=60):
            value = next(answers)
            if isinstance(value, Exception):
                raise value
            return value
        self.runtime._account_present = account
        with self.assertRaises(RuntimeError):
            self.runtime._register_and_write_conf(
                manager, 'awg3', 'srv-a', 'install')
        reserve.assert_not_called()
        self.assertNotIn('wgcf register',
                         '\n'.join(c for _u, c in self.world.commands))

    def test_conf_present_errors_are_not_absence(self):
        self.world.add_server('srv-a', ['awg3'])
        manager = FakeManager(FakeSSH(self.world, 'srv-a'))
        self.runtime._sh = lambda *a, **k: ('', 'docker error', -1)
        with self.assertRaises(RuntimeError):
            self.runtime._conf_present(manager, 'awg3')

    def test_has_profile_errors_are_not_absence(self):
        self.world.add_server('srv-a', ['awg3'])
        manager = FakeManager(FakeSSH(self.world, 'srv-a'))
        self.runtime._sh = lambda *a, **k: ('', 'docker error', -1)
        with self.assertRaises(RuntimeError):
            self.runtime._has_profile(manager, 'awg3')

    def test_stage_map_is_monotonic_and_covers_the_cascade(self):
        import app as panel
        steps = panel.WARP_INSTALL_STAGES
        self.assertEqual(list(steps.values()),
                         sorted(steps.values()))
        self.assertEqual(len(steps), len(set(steps.values())))
        self.assertEqual(panel.WARP_INSTALL_TOTAL, max(steps.values()))
        for stage in ('reuse', 'sibling', 'gateway', 'handshake'):
            self.assertIn(stage, steps)
        self.assertEqual(panel.WARP_IMPORT_STAGES,
                         {'start': 1, 'source': 2, 'profile': 3,
                          'handshake': 4, 'startsh': 5, 'done': 6})


if __name__ == '__main__':
    unittest.main()
