"""Тесты импорта WARP-профиля с другого сервера (фича для SNI-фильтрованных хостов)."""

import asyncio
import json
import os
import shutil
import tempfile
import time
import unittest
from unittest import mock

from fastapi.testclient import TestClient

import app as panel
import warp_service as ws
from warp_service import WarpStateStore


def server_record(uid, name, protocols):
    return {
        'name': name,
        'host': '198.51.100.%d' % (10 + len(uid)),
        'ssh_port': 22,
        'username': 'root',
        'password': 'x',
        'private_key': '',
        'server_info': {},
        'uid': uid,
        'protocols': protocols,
    }


class WarpImportApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self._data_file = panel.DATA_FILE
        self._state_store = panel.warp_state_store
        self._runtime_store = panel.warp_runtime.state_store
        self._monitor_flag = panel._conn_monitor_started

        panel.DATA_FILE = os.path.join(self.tmp, 'data.json')
        panel.warp_state_store = WarpStateStore(
            os.path.join(self.tmp, 'data.json.srv_warp_state.json'))
        panel.warp_runtime.state_store = panel.warp_state_store
        panel._conn_monitor_started = True
        panel._WARP_JOBS.clear()

        self.write_data()
        self.client = TestClient(panel.app)
        self.client.__enter__()
        self.addCleanup(self.client.__exit__, None, None, None)
        login = self.client.post('/api/auth/login',
                                 json={'username': 'admin', 'password': 'admin'})
        self.assertEqual(login.status_code, 200, login.text)

    def tearDown(self):
        panel.DATA_FILE = self._data_file
        panel.warp_state_store = self._state_store
        panel.warp_runtime.state_store = self._runtime_store
        panel._conn_monitor_started = self._monitor_flag
        panel._WARP_JOBS.clear()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write_data(self):
        target = server_record('target-uid', 'Blocked host',
                               {'awg3': {'installed': True,
                                         'base_protocol': 'awg3',
                                         'port': '55424'}})
        source = server_record('source-uid', 'Open host',
                               {'awg3': {'installed': True,
                                         'base_protocol': 'awg3',
                                         'port': '55424'}})
        with open(panel.DATA_FILE, 'w', encoding='utf-8') as handle:
            json.dump({
                'servers': [target, source],
                'users': [{'id': 'admin-id', 'username': 'admin',
                           'password_hash': panel.hash_password('admin'),
                           'role': 'admin', 'enabled': True}],
                'user_connections': [],
            }, handle)

    def post(self, body):
        return self.client.post('/api/servers/0/warp/import', json=body)

    def wait_op(self, op_id):
        for _ in range(300):
            op = panel._INSTALL_OPS.get(op_id) or {}
            if op.get('state') != 'running':
                return op
            time.sleep(0.01)
        self.fail('import operation did not finish')

    # ----- guards ----------------------------------------------------------

    def test_active_source_is_reported_as_an_operation_error(self):
        self.write_data()

        async def refuse(*args, **kwargs):
            raise panel.SrvWarpError('srv_warp_source_in_use', 409)
        with mock.patch.object(panel.warp_runtime, 'import_profile', refuse):
            response = self.post({'server_uid': 'target-uid',
                                  'source_server_uid': 'source-uid',
                                  'accept_tos': True})
            self.assertEqual(response.status_code, 200, response.text)
            op = self.wait_op(response.json()['operation_id'])
        self.assertEqual(op['state'], 'error')
        self.assertEqual(op['error']['code'], 'srv_warp_source_in_use')

    def test_import_from_self_is_rejected(self):
        response = self.post({'server_uid': 'target-uid',
                              'source_server_uid': 'target-uid',
                              'accept_tos': True})
        self.assertEqual(response.status_code, 409, response.text)
        self.assertEqual(response.json()['code'], 'srv_warp_source_is_self')

    def test_import_without_source_is_rejected(self):
        response = self.post({'server_uid': 'target-uid',
                              'accept_tos': True})
        self.assertEqual(response.status_code, 409, response.text)
        self.assertEqual(response.json()['code'], 'srv_warp_source_required')

    def test_import_with_unknown_source_is_rejected(self):
        response = self.post({'server_uid': 'target-uid',
                              'source_server_uid': 'nope-uid',
                              'accept_tos': True})
        self.assertEqual(response.status_code, 409, response.text)
        self.assertEqual(response.json()['code'], 'srv_warp_source_not_found')

    def test_import_rejects_unsupported_source_protocol(self):
        # wireguard is a real protocol the WARP consumer set does not include.
        response = self.post({'server_uid': 'target-uid',
                              'source_server_uid': 'source-uid',
                              'source_protocol': 'wireguard',
                              'accept_tos': True})
        self.assertEqual(response.status_code, 409, response.text)
        self.assertEqual(response.json()['code'],
                         'srv_warp_protocol_unsupported')

    def test_import_requires_tos(self):
        response = self.post({'server_uid': 'target-uid',
                              'source_server_uid': 'source-uid'})
        self.assertEqual(response.status_code, 409, response.text)
        self.assertEqual(response.json()['code'], 'srv_warp_tos_required')

    # ----- source capability check -----------------------------------------

    def test_sources_endpoint_returns_probe_rows(self):
        async def fake_probe(server_id, uid, source_protocol=None):
            return [{'uid': 'source-uid', 'name': 'Open host', 'host': 'x',
                     'protocols': ['awg3'], 'status': 'ready',
                     'protocol': 'awg3'}]

        with mock.patch.object(panel.warp_runtime, 'probe_sources', fake_probe):
            response = self.client.post('/api/servers/0/warp/import/sources',
                                        json={'server_uid': 'target-uid'})

        self.assertEqual(response.status_code, 200, response.text)
        rows = response.json()['sources']
        self.assertEqual([row['status'] for row in rows], ['ready'])

    def test_sources_endpoint_rejects_an_unknown_uid(self):
        async def fake_probe(server_id, uid, source_protocol=None):
            self.fail('the probe must not run for an unknown server')

        with mock.patch.object(panel.warp_runtime, 'probe_sources', fake_probe):
            response = self.client.post('/api/servers/0/warp/import/sources',
                                        json={'server_uid': 'nope-uid'})

        self.assertEqual(response.status_code, 409, response.text)
        self.assertEqual(response.json()['code'], 'srv_warp_identity_mismatch')

    # ----- happy path ------------------------------------------------------

    def test_import_records_after_a_handshake(self):
        """The profile is recorded only once a live handshake succeeded."""
        result = {'protocol': 'awg3', 'handshake': True,
                  'conf_hash': 'abc123', 'source': 'source-uid'}
        seen = {}

        async def fake_import(server_id, uid, source_uid, protocol=None,
                              source_protocol=None, job_id=None,
                              progress=None):
            seen['args'] = (server_id, uid, source_uid, protocol,
                            source_protocol)
            if progress:
                progress('start', 'starting')
                progress('done', 'done')

        with mock.patch.object(panel.warp_runtime, 'import_profile',
                               fake_import):
            response = self.post({'server_uid': 'target-uid',
                                  'source_server_uid': 'source-uid',
                                  'protocol': 'awg3',
                                  'accept_tos': True})
            self.assertIn(response.status_code, (200, 202), response.text)
            op = self.wait_op(response.json()['operation_id'])

        self.assertEqual(op['state'], 'success', op)
        self.assertEqual(seen['args'][1], 'target-uid')
        self.assertEqual(seen['args'][2], 'source-uid')
        self.assertEqual(seen['args'][3], 'awg3')

    def test_import_failure_reports_its_own_code(self):
        async def failing(server_id, uid, source_uid, protocol=None,
                          source_protocol=None, job_id=None, progress=None):
            raise panel.SrvWarpError('srv_warp_handshake_failed', 502)

        with mock.patch.object(panel.warp_runtime, 'import_profile', failing):
            response = self.post({'server_uid': 'target-uid',
                                  'source_server_uid': 'source-uid',
                                  'accept_tos': True})
            self.assertIn(response.status_code, (200, 202), response.text)
            op = self.wait_op(response.json()['operation_id'])

        self.assertEqual(op['state'], 'error')
        self.assertEqual(op['error']['code'], 'srv_warp_handshake_failed')


class WarpImportSecretsTests(unittest.TestCase):
    """A private key must never reach a logged shell command or the state file."""

    def test_private_key_never_passes_through_docker_exec(self):
        runtime = panel.warp_runtime
        written = []

        class FakeSSH:
            def __init__(self):
                self.commands = []
                self.scripts = []

            def run_sudo_command(self, command, timeout=60):
                self.commands.append(command)
                if 'command -v wgcf' in command:
                    return '/usr/local/bin/wgcf\n', '', 0
                if 'sha256sum' in command:
                    return 'deadbeef  /opt/amnezia/awg/warp/awg3/warp0.conf\n', '', 0
                return '', '', 0

            def run_sudo_script(self, script, timeout=120):
                self.scripts.append(script)
                written.append(script)
                return '', '', 0

        class FakeManager:
            ssh = FakeSSH()

            def _container_name(self, protocol):
                return 'amnezia-awg3'

            def _config_path(self, protocol):
                return '/opt/amnezia/awg/awg0.conf'

        account = "private_key = 'SECRET-ACCOUNT-KEY'\ndevice_id = 'x'\n"
        profile = ("[Interface]\nPrivateKey = SECRET-PRIVATE-KEY\n"
                   "Address = 172.16.0.2\n[Peer]\nPublicKey = PUB\n"
                   "AllowedIPs = 0.0.0.0/0\n"
                   "Endpoint = engage.cloudflareclient.com:2408\n")

        manager = FakeManager()
        runtime._write_imported_profile(manager, 'awg3', account, profile)

        joined_commands = '\n'.join(manager.ssh.commands)
        self.assertNotIn('SECRET-ACCOUNT-KEY', joined_commands)
        self.assertNotIn('SECRET-PRIVATE-KEY', joined_commands)
        # The secrets travel through the SFTP-backed script path only.
        joined_scripts = '\n'.join(manager.ssh.scripts)
        self.assertIn('SECRET-PRIVATE-KEY', joined_scripts)
        self.assertTrue(any('chmod 600' in s or 'chmod 700' in s
                            for s in manager.ssh.scripts + manager.ssh.commands))

    def test_root_write_stages_the_script_instead_of_the_command_line(self):
        runtime = panel.warp_runtime

        class FakeSSH:
            def __init__(self):
                self.commands = []
                self.uploads = []

            def _make_private_temp_dir(self):
                return '/tmp/amnezia-private.ABCDEFGHIJ'

            def upload_file(self, content, remote_path):
                self.uploads.append((content, remote_path))
                return True

            def run_sudo_command(self, command, timeout=60):
                self.commands.append(command)
                return '', '', 0

            def run_command(self, command, timeout=60):
                self.commands.append(command)
                return '', '', 0

        class FakeManager:
            ssh = FakeSSH()

            def _container_name(self, protocol):
                return 'amnezia-awg3'

        profile = ("[Interface]\nPrivateKey = ROOT-PRIVATE-KEY\n"
                   "Address = 172.16.0.2\n[Peer]\nPublicKey = PUB\n"
                   "Endpoint = engage.cloudflareclient.com:2408\n")
        manager = FakeManager()
        runtime._write_warp_profile(manager, 'awg3', profile)

        joined = '\n'.join(manager.ssh.commands)
        self.assertNotIn('ROOT-PRIVATE-KEY', joined)
        self.assertTrue(any('ROOT-PRIVATE-KEY' in content
                            for content, _path in manager.ssh.uploads))
        self.assertTrue(any(path.endswith('/script.sh')
                            for _content, path in manager.ssh.uploads))
        self.assertTrue(any('bash ' in command and 'script.sh' in command
                            for command in manager.ssh.commands))


class WarpSourceProbeTests(unittest.TestCase):
    """Which servers can donate a profile, and why the others cannot."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self._data_file = panel.DATA_FILE
        panel.DATA_FILE = os.path.join(self.tmp, 'data.json')
        self.addCleanup(self._restore)
        self.runtime = panel.warp_runtime

    def _restore(self):
        panel.DATA_FILE = self._data_file
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write_data(self, servers):
        with open(panel.DATA_FILE, 'w', encoding='utf-8') as handle:
            json.dump({'servers': servers, 'users': [], 'user_connections': []},
                      handle)

    def install(self, *, running=True, profile=False, api=True):
        """Point the runtime at one fake host with the given capability."""

        profile_body = (
            "[Interface]\nPrivateKey = a==\nAddress = 172.16.0.2/32\n"
            "DNS = 1.1.1.1\nMTU = 1280\n\n[Peer]\nPublicKey = b==\n"
            "AllowedIPs = 0.0.0.0/0, ::/0\n"
            "Endpoint = engage.cloudflareclient.com:2408\n")

        class FakeSSH:
            def run_sudo_command(self, command, timeout=60):
                if 'test -s' in command or 'test -f' in command:
                    return '', '', 0 if profile else 1
                if 'cat ' in command and 'account.toml' in command:
                    return ('account = "body"\n' if profile else '',
                            '', 0 if profile else 1)
                if 'cat ' in command and 'warp0.conf' in command:
                    return (profile_body if profile else ''), '', 0
                if 'WARP_IF=' in command:
                    return ('WARP_IF=down\nWARP_ROUTE=missing\n'
                            'WARP_RULE=missing\nWARP_MARKER=missing\n'), '', 0
                if 'api.cloudflareclient.com' in command:
                    if api is None:
                        return '', 'curl: not found', 127
                    return ('200' if api else '000'), '', 0
                return '', '', 0

            def run_sudo_script(self, script, timeout=120):
                return '', '', 0

        class FakeManager:
            def _container_name(self, protocol):
                return 'amnezia-awg3'

        ssh = FakeSSH()
        manager = FakeManager()
        manager.ssh = ssh
        for name, value in (('get_ssh', lambda server: ssh),
                            ('awg_manager_factory', lambda conn: manager),
                            ('_container_running', lambda m, p: running)):
            patcher = mock.patch.object(self.runtime, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def probe(self, servers):
        self.write_data(servers)
        return asyncio.run(self.runtime.probe_sources(0, 'target-uid'))

    def test_a_stored_profile_marks_the_source_ready(self):
        self.install(profile=True)
        rows = self.probe([server_record('target-uid', 'Blocked', {'awg3': {}}),
                           server_record('source-uid', 'Open', {'awg3': {}})])
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['status'], 'ready')
        self.assertEqual(rows[0]['protocol'], 'awg3')

    def test_reachable_api_means_the_source_can_register(self):
        self.install(profile=False, api=True)
        rows = self.probe([server_record('target-uid', 'Blocked', {'awg3': {}}),
                           server_record('source-uid', 'Open', {'awg3': {}})])
        self.assertEqual(rows[0]['status'], 'can_register')

    def test_a_blocked_api_is_reported_as_blocked(self):
        self.install(profile=False, api=False)
        rows = self.probe([server_record('target-uid', 'Blocked', {'awg3': {}}),
                           server_record('source-uid', 'Blocked too', {'awg3': {}})])
        self.assertEqual(rows[0]['status'], 'blocked')

    def test_an_unprobeable_source_is_reported_as_unknown(self):
        self.install(profile=False, api=None)
        rows = self.probe([server_record('target-uid', 'Blocked', {'awg3': {}}),
                           server_record('source-uid', 'Odd', {'awg3': {}})])
        self.assertEqual(rows[0]['status'], 'unknown')

    def test_a_stopped_instance_is_reported_not_usable(self):
        self.install(running=False)
        rows = self.probe([server_record('target-uid', 'Blocked', {'awg3': {}}),
                           server_record('source-uid', 'Stopped', {'awg3': {}})])
        self.assertEqual(rows[0]['status'], 'no_instance')

    def test_an_ssh_failure_is_reported_as_unreachable(self):
        def boom(server):
            raise RuntimeError('ssh handshake failed')

        patcher = mock.patch.object(self.runtime, 'get_ssh', boom)
        patcher.start()
        self.addCleanup(patcher.stop)
        rows = self.probe([server_record('target-uid', 'Blocked', {'awg3': {}}),
                           server_record('source-uid', 'Dead', {'awg3': {}})])
        self.assertEqual(rows[0]['status'], 'unreachable')

    def test_the_target_itself_is_never_offered(self):
        self.install(profile=True)
        rows = self.probe([server_record('target-uid', 'Blocked', {'awg3': {}})])
        self.assertEqual(rows, [])


class WarpRegisterFailureClassTests(unittest.TestCase):
    """A provider TLS/SNI block must be reported as such, not as a generic failure."""

    def make_manager(self, probe_status):
        class FakeSSH:
            def run_sudo_command(self, command, timeout=60):
                if 'command -v wgcf' in command:
                    return '/usr/local/bin/wgcf\n', '', 0
                if 'api.cloudflareclient.com' in command:
                    return probe_status, '', 0
                if 'test -f' in command:
                    return '', '', 1
                if 'wgcf register' in command:
                    return '', 'TLS handshake failed', 1
                return '', '', 0

            def run_sudo_script(self, script, timeout=120):
                return '', '', 0

        class FakeManager:
            ssh = FakeSSH()

            def _container_name(self, protocol):
                return 'amnezia-awg3'

        return FakeManager()

    def test_a_blocked_api_raises_the_dedicated_code(self):
        manager = self.make_manager('000')
        with self.assertRaises(panel.SrvWarpError) as ctx:
            panel.warp_runtime._register_and_write_conf(
                manager, 'awg3', 'source-uid')
        self.assertEqual(ctx.exception.code,
                         'srv_warp_register_api_unreachable')

    def test_any_other_register_failure_keeps_the_generic_code(self):
        manager = self.make_manager('200')
        with self.assertRaises(panel.SrvWarpError) as ctx:
            panel.warp_runtime._register_and_write_conf(
                manager, 'awg3', 'source-uid')
        self.assertEqual(ctx.exception.code, 'srv_warp_register_failed')


class WarpImportStageMapTests(unittest.TestCase):
    """The import flow has its own stage sequence, registered in the engine."""

    def test_import_stages_are_monotonic_unique_and_registered(self):
        stages = panel.WARP_IMPORT_STAGES
        keys = list(stages)
        values = [stages[key] for key in keys]
        self.assertEqual(len(keys), len(values))
        self.assertEqual(values, sorted(values))
        self.assertEqual(len(values), len(set(values)))
        self.assertEqual(values[0], 1)
        self.assertTrue(all(isinstance(value, int) and not isinstance(value, bool)
                            for value in values))
        # Exact import-only sequence: 'source' and 'handshake' are real
        # boundaries, not aliases of the install stages.
        self.assertEqual(stages, {
            'start': 1, 'source': 2, 'profile': 3, 'handshake': 4,
            'startsh': 5, 'done': 6,
        })
        self.assertIs(panel.FLOW_STAGES['warp_import'], stages)
        self.assertEqual(panel.FLOW_STAGES['warp_import'], stages)
        self.assertEqual(panel.FLOW_TOTALS['warp_import'], max(values))


class WarpImportHandshakeCleanupTests(unittest.TestCase):
    """A dead handshake must leave no profile the install path could adopt."""

    def test_failed_handshake_removes_profile_without_registering(self):
        runtime = panel.warp_runtime
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        store = WarpStateStore(os.path.join(tmp, 'warp_state.json'))
        old_store = runtime.state_store
        runtime.state_store = store
        self.addCleanup(setattr, runtime, 'state_store', old_store)

        data = {'servers': [
            server_record('target-uid', 'Blocked', {'awg3': {}}),
            server_record('source-uid', 'Open', {'awg3': {}}),
        ]}
        manager = mock.MagicMock()
        restore = mock.MagicMock(return_value=True)
        snapshot = {'account.toml': 'OLD-ACC', 'warp0.conf': 'OLD-PROFILE',
                    'client_id': ''}
        patches = (
            ('load_data', lambda: data),
            ('get_ssh', lambda server: object()),
            ('awg_manager_factory', lambda ssh: manager),
            ('_container_running', lambda m, p: True),
            ('_source_profile',
             lambda m, p, reuse=True, uid=None, source='import_source',
             allow_register=False,
             timeout=60, deadline=None: ('ACC', 'PROFILE')),
            ('_write_imported_profile', lambda m, p, a, pf, client='': 'deadbeef'),
            ('_profile_proof', lambda m, p: None),
            ('_donor_live_state', lambda uid, p, m: 'inactive'),
            ('_read_warp_file', lambda m, p, name: snapshot.get(name, '')),
            ('_snapshot_target', lambda m, p: dict(snapshot)),
            ('_restore_target', restore),
            ('job_end', mock.MagicMock()),
        )
        for name, replacement in patches:
            patcher = mock.patch.object(runtime, name, replacement)
            patcher.start()
            self.addCleanup(patcher.stop)

        with self.assertRaises(panel.SrvWarpError) as ctx:
            asyncio.run(runtime.import_profile(
                0, 'target-uid', 'source-uid', protocol='awg3'))

        self.assertEqual(ctx.exception.code, 'srv_warp_handshake_failed')
        # The old identity is put back byte for byte instead of being deleted.
        restore.assert_called_once_with(manager, 'awg3', snapshot)
        server_state = (store.load().get('servers') or {}).get('target-uid') or {}
        rec = (server_state.get('protocols') or {}).get('awg3') or {}
        self.assertFalse((rec.get('warp') or {}).get('registered', False))
        self.assertIsNone((rec.get('warp') or {}).get('conf_hash'))


class WarpImportAccountingTests(unittest.TestCase):
    """A plain copy spends no registration quota on the target."""

    def _runtime_with_store(self):
        runtime = panel.warp_runtime
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        store = WarpStateStore(os.path.join(tmp, 'warp_state.json'))
        old_store = runtime.state_store
        runtime.state_store = store
        self.addCleanup(setattr, runtime, 'state_store', old_store)
        return runtime, store

    def _patch(self, runtime, data, **replacements):
        base = {
            'load_data': lambda: data,
            'get_ssh': lambda server: object(),
            'awg_manager_factory': lambda ssh: mock.MagicMock(),
            '_container_running': lambda m, p: True,
            '_write_imported_profile': lambda m, p, a, pf, client='': 'deadbeef',
            '_snapshot_target': lambda m, p: {
                'account.toml': None, 'warp0.conf': None, 'client_id': None},
            '_donor_live_state': lambda uid, p, m: 'inactive',
            '_read_warp_file': lambda m, p, name: '',
            'job_end': mock.MagicMock(),
        }
        base.update(replacements)
        for name, replacement in base.items():
            patcher = mock.patch.object(runtime, name, replacement)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_successful_import_records_no_quota_and_keeps_installed(self):
        runtime, store = self._runtime_with_store()
        data = {'servers': [
            server_record('target-uid', 'Blocked', {'awg3': {}}),
            server_record('source-uid', 'Open', {'awg3': {}}),
        ]}
        self._patch(
            runtime, data,
            _source_profile=lambda m, p, reuse=True, uid=None,
            source='import_source', allow_register=False,
             timeout=60, deadline=None: ('ACC', 'PROFILE'),
            _profile_proof=lambda m, p: 12345,
        )
        asyncio.run(runtime.import_profile(
            0, 'target-uid', 'source-uid', protocol='awg3'))

        registers = (store.load()['servers']['target-uid']
                     .get('registers_ts') or [])
        # A copy creates no Cloudflare account: only a real registration is
        # charged, and it stays on the server that ran wgcf.
        self.assertEqual(registers, [])
        warp = data['servers'][0]['warp']
        self.assertTrue(warp['installed'])
        self.assertNotIn('registers_ts', warp)
        rec = (store.load()['servers']['target-uid']['protocols']['awg3'])
        self.assertTrue(rec['warp']['registered'])
        self.assertEqual(rec['warp']['profile_origin']['kind'], 'import')
        self.assertEqual(rec['warp']['profile_origin']['source_uid'],
                         'source-uid')

    def test_source_quota_is_not_disguised_as_a_register_failure(self):
        runtime, _store = self._runtime_with_store()
        data = {'servers': [
            server_record('target-uid', 'Blocked', {'awg3': {}}),
            server_record('source-uid', 'Open', {'awg3': {}}),
        ]}

        def quota(m, p, reuse=True, uid=None, source='import_source',
                  allow_register=False):
            raise panel.SrvWarpError('srv_warp_quota_exhausted', 409)

        self._patch(runtime, data, _source_profile=quota)
        with self.assertRaises(panel.SrvWarpError) as ctx:
            asyncio.run(runtime.import_profile(
                0, 'target-uid', 'source-uid', protocol='awg3'))
        self.assertEqual(ctx.exception.code, 'srv_warp_quota_exhausted')


class WarpImportActiveTargetTests(unittest.TestCase):
    """A manual import must not rewrite the identity of a linked target."""

    def test_import_of_a_linked_target_is_refused_before_any_write(self):
        runtime = panel.warp_runtime
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        store = WarpStateStore(os.path.join(tmp, 'warp_state.json'))
        old_store = runtime.state_store
        runtime.state_store = store
        self.addCleanup(setattr, runtime, 'state_store', old_store)

        def seed(state):
            record = panel.proto_record(state, 'target-uid', 'awg3')
            record['warp_link'] = {'active': True}
        store.mutate(seed)

        data = {'servers': [
            server_record('target-uid', 'Blocked', {'awg3': {}}),
            server_record('source-uid', 'Open', {'awg3': {}}),
        ]}
        write = mock.MagicMock(return_value='deadbeef')
        patches = (
            ('load_data', lambda: data),
            ('get_ssh', lambda server: object()),
            ('awg_manager_factory', lambda ssh: mock.MagicMock()),
            ('_container_running', lambda m, p: True),
            ('_donor_live_state', lambda uid, p, m: 'inactive'),
            ('_source_profile',
             lambda m, p, reuse=True, uid=None, source='import_source',
             allow_register=False,
             timeout=60, deadline=None: ('ACC', 'PROFILE')),
            ('_read_warp_file', lambda m, p, name: ''),
            ('_write_imported_profile', write),
            ('job_end', mock.MagicMock()),
        )
        for name, replacement in patches:
            patcher = mock.patch.object(runtime, name, replacement)
            patcher.start()
            self.addCleanup(patcher.stop)

        with self.assertRaises(panel.SrvWarpError) as ctx:
            asyncio.run(runtime.import_profile(
                0, 'target-uid', 'source-uid', protocol='awg3'))
        self.assertEqual(ctx.exception.code,
                         'srv_warp_registered_unlink_first')
        write.assert_not_called()


class WarpImportIdentityGuardTests(unittest.TestCase):
    """The manual import follows the same one-identity rule as the cascade."""

    def setUp(self):
        self.runtime = panel.warp_runtime
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.store = WarpStateStore(os.path.join(self.tmp, 'warp_state.json'))
        self.old_store = self.runtime.state_store
        self.runtime.state_store = self.store
        self.addCleanup(setattr, self.runtime, 'state_store', self.old_store)
        self.data = {'servers': [
            server_record('target-uid', 'Blocked', {'awg3': {}}),
            server_record('source-uid', 'Open', {'awg3': {}}),
        ]}
        self.write = mock.MagicMock(return_value='deadbeef')
        patches = (
            ('load_data', lambda: self.data),
            ('get_ssh', lambda server: object()),
            ('awg_manager_factory', lambda ssh: mock.MagicMock()),
            ('_container_running', lambda m, p: True),
            ('_source_profile',
             lambda m, p, reuse=True, uid=None, source='import_source',
             allow_register=False, timeout=60, deadline=None: ('ACC',
                                                              'PROFILE')),
            ('_read_warp_file', lambda m, p, name, timeout=60: ''),
            ('_snapshot_target', lambda m, p: {
                'account.toml': None, 'warp0.conf': None, 'client_id': None}),
            ('_write_imported_profile', self.write),
            ('_profile_proof', lambda m, p: 1),
            ('job_end', mock.MagicMock()),
        )
        for name, replacement in patches:
            patcher = mock.patch.object(self.runtime, name, replacement)
            patcher.start()
            self.addCleanup(patcher.stop)

    def digest(self):
        return self.runtime._identity_hash('PROFILE')

    def test_active_identity_on_a_third_server_refuses_the_import(self):
        def seed(state):
            record = panel.proto_record(state, 'other-uid', 'awg3')
            record['warp']['conf_hash'] = self.digest()
            record['warp_link'] = {'active': True}
        self.store.mutate(seed)
        patcher = mock.patch.object(
            self.runtime, '_donor_live_state',
            lambda uid, p, m, timeout=60, deadline=None: 'inactive')
        patcher.start()
        self.addCleanup(patcher.stop)
        with self.assertRaises(panel.SrvWarpError) as ctx:
            asyncio.run(self.runtime.import_profile(
                0, 'target-uid', 'source-uid', protocol='awg3'))
        self.assertEqual(ctx.exception.code, 'srv_warp_identity_in_use')
        self.write.assert_not_called()

    def test_donor_linked_between_the_checks_refuses_the_import(self):
        calls = {'n': 0}

        def live(uid, p, m, timeout=60, deadline=None):
            calls['n'] += 1
            return 'inactive' if calls['n'] == 1 else 'active'
        patcher = mock.patch.object(self.runtime, '_donor_live_state', live)
        patcher.start()
        self.addCleanup(patcher.stop)
        with self.assertRaises(panel.SrvWarpError) as ctx:
            asyncio.run(self.runtime.import_profile(
                0, 'target-uid', 'source-uid', protocol='awg3'))
        self.assertEqual(ctx.exception.code, 'srv_warp_source_in_use')
        self.write.assert_not_called()


if __name__ == '__main__':
    unittest.main()
