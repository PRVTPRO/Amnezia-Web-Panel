"""Server-side batch peer actions for AWG family instances.

Synthetic data only: temporary DATA_FILE, an in-memory fake SSH/container and
made-up peer keys. No real host, peer or credential is used.
"""
import base64
import hashlib
import json
import os
import re
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import httpx

import app as panel


KEY_A = base64.b64encode(b'\x01' * 32).decode()
KEY_B = base64.b64encode(b'\x02' * 32).decode()
KEY_C = base64.b64encode(b'\x03' * 32).decode()
KEY_D = base64.b64encode(b'\x04' * 32).decode()
KEY_EXT = base64.b64encode(b'\x05' * 32).decode()
KEY_EXT2 = base64.b64encode(b'\x06' * 32).decode()
PRIVATE_A = 'SYNTHETIC-PRIVATE-KEY-NEVER-LEAK'
PRIVATE_C = 'SYNTHETIC-PRIVATE-KEY-C'
PSK_A = 'SYNTHETIC-PSK-A'
PSK_B = 'SYNTHETIC-PSK-B'
PSK_C = 'SYNTHETIC-PSK-C'
PSK_EXT = 'SYNTHETIC-PSK-EXT'
SERVER_PRIVATE = 'SYNTHETIC-SERVER-PRIVATE'
TABLE_PATH = '/opt/amnezia/awg/clientsTable'


def config_path(protocol):
    base = str(protocol or 'awg').split('__', 1)[0]
    return '/opt/amnezia/awg/wg0.conf' if base == 'awg_legacy' else '/opt/amnezia/awg/awg0.conf'


def peer_keys(text):
    return set(re.findall(r'^\s*PublicKey\s*=\s*(\S+)', text or '', re.MULTILINE))


def server_config(extra_peers='', interface=''):
    return f"""[Interface]
PrivateKey = {SERVER_PRIVATE}
Address = 10.8.1.1/24
ListenPort = 55424
Jc = 3
Jmin = 10
Jmax = 30
S1 = 15
S2 = 18
H1 = 1020325451
H2 = 3288052141
H3 = 1770004689
H4 = 2528465083
{interface}
[Peer]
PublicKey = {KEY_A}
PresharedKey = {PSK_A}
AllowedIPs = 10.8.1.2/32

[Peer]
PublicKey = {KEY_B}
PresharedKey = {PSK_B}
AllowedIPs = 10.8.1.3/32

[Peer]
PublicKey = {KEY_EXT}
PresharedKey = {PSK_EXT}
AllowedIPs = 10.8.1.9/32
{extra_peers}"""


def table_rows():
    return [
        {'clientId': KEY_A, 'userData': {
            'clientName': 'test A', 'clientPrivateKey': PRIVATE_A,
            'clientIp': '10.8.1.2', 'psk': PSK_A, 'enabled': True}},
        {'clientId': KEY_B, 'userData': {
            'clientName': 'test B', 'clientPrivateKey': 'synthetic-private-b',
            'clientIp': '10.8.1.3', 'psk': PSK_B, 'enabled': True}},
        {'clientId': KEY_C, 'userData': {
            'clientName': 'test C', 'clientPrivateKey': PRIVATE_C,
            'clientIp': '10.8.1.4', 'psk': PSK_C, 'enabled': False}},
        {'clientId': KEY_EXT2, 'userData': {
            'clientName': 'test disabled reservation',
            'clientPrivateKey': 'synthetic-private-ext2',
            'clientIp': '10.8.1.8', 'psk': 'synthetic-psk-ext2', 'enabled': False}},
    ]


class FakeAWGSSH:
    """In-memory AWG container: files, live peers and exact counters."""

    def __init__(self, files, protocol='awg'):
        self.host = '192.0.2.10'
        self.files = dict(files)
        self.uploads = {}
        self.commands = []
        self.events = []
        self.backups = []
        self.config_path = config_path(protocol)
        self.live_peers = peer_keys(self.files.get(self.config_path, ''))
        self.initial_live_peers = set(self.live_peers)
        self.transfer = {}
        self.fault = None
        self.snapshot_fault = None
        self.stale_live = False
        self.running = True
        self.connected = 0
        self.disconnected = 0
        self.syncconf_calls = 0
        self.config_write_calls = 0
        self.config_backup_calls = 0
        self.table_write_calls = 0
        self.live_show_calls = 0
        self.tc_calls = 0
        self.snapshot_calls = 0
        self.sha_reads = 0

    def connect(self):
        self.connected += 1

    def disconnect(self):
        self.disconnected += 1

    def docker_container_state(self, name):
        return (True, self.running)

    def upload_file(self, content, remote_path):
        self.uploads[remote_path] = content
        self.events.append(('upload', remote_path))

    def run_command(self, command, timeout=60):
        self.commands.append(('run', command))
        self.events.append(('run', command))
        if command.startswith('mktemp -d /tmp/amnezia-clients.'):
            return '/tmp/amnezia-clients.fixture\n', '', 0
        if command.startswith('mktemp -d /tmp/amnezia-private.'):
            return '/tmp/amnezia-private.fixture\n', '', 0
        return '', '', 0

    def run_sudo_command(self, command, timeout=60):
        self.commands.append(('sudo', command))
        self.events.append(('sudo', command))
        if 'syncconf' in command:
            self.syncconf_calls += 1
        if self.fault is not None:
            outcome = self.fault(command)
            if outcome is not None:
                return outcome

        if '/proc/sys/kernel/random/boot_id' in command:
            self.snapshot_calls += 1
            if self.snapshot_fault is not None:
                if isinstance(self.snapshot_fault, BaseException):
                    raise self.snapshot_fault
                return '', 'synthetic snapshot failure', self.snapshot_fault
            header = ('COUNTERS_V1\n' + 'a' * 64 +
                      ' 2026-10-01T00:00:00Z 123\n' +
                      '12345678-1234-1234-1234-123456789abc\n10\nno-socket')
            rows = '\n'.join(
                f'{key}\t{rx}\t{tx}'
                for key, (rx, tx) in self.transfer.items())
            return header + '\nTRANSFER\n' + rows + '\nEND', '', 0

        if ('sha256sum' in command and 'mv -f --' in command
                and 'clientsTable' not in command):
            stage_match = re.search(r'mv -f -- (\S+) (\S+)', command)
            backup_match = re.search(r'cp -- (\S+) (\S+)', command)
            expected_match = re.search(
                r'\[ "\$CURRENT" = "([0-9a-f]{64})" \]', command)
            if not stage_match or not backup_match or not expected_match:
                return '', 'bad commit script', 1
            stage = stage_match.group(1).strip("'")
            config = stage_match.group(2).strip("'")
            backup = backup_match.group(2).strip("'")
            expected = expected_match.group(1)
            if stage not in self.files:
                return '', 'missing stage', 1
            current = self.files.get(config, '')
            if hashlib.sha256(current.encode('utf-8')).hexdigest() != expected:
                self.files.pop(stage, None)
                return '', 'external change', 4
            if backup in self.files:
                return '', 'backup exists', 6
            self.files[backup] = current
            self.backups.append((backup, current))
            self.config_backup_calls += 1
            self.files[config] = self.files.pop(stage)
            self.config_write_calls += 1
            return '', '', 0

        if re.match(r'docker exec -i \S+ sha256sum \S+$', command):
            self.sha_reads += 1
            path = command.split()[-1]
            if path in self.files:
                digest = hashlib.sha256(
                    self.files[path].encode('utf-8')).hexdigest()
                return f'{digest}  {path}', '', 0
            return '', 'No such file or directory', 1

        match = re.search(r'for p in (.+?); do', command)
        if match:
            for path in match.group(1).split():
                if path in self.files:
                    return path + '\n', '', 0
            return '', '', 1

        match = re.match(r'docker exec -i \S+ cp (\S+) (\S+)$', command)
        if match:
            source, target = match.groups()
            if source in self.files:
                self.files[target] = self.files[source]
                self.config_backup_calls += 1
                return '', '', 0
            return '', 'missing', 1

        if 'mv -f --' in command and 'clientsTable' in command:
            for source, target in re.findall(r'cp -p -- (\S+) (\S+)', command):
                source, target = source.strip("'"), target.strip("'")
                if source in self.files:
                    self.files[target] = self.files[source]
            for source, target in re.findall(r'mv -f -- (\S+) (\S+)', command):
                source, target = source.strip("'"), target.strip("'")
                if source in self.files:
                    self.files[target] = self.files.pop(source)
            self.table_write_calls += 1
            return '', '', 0

        match = re.search(r'docker cp (?:-- )?(\S+) (\S+?):(\S+)', command)
        if match:
            host_path, _container, target = match.groups()
            if host_path not in self.uploads:
                return '', 'missing upload', 1
            self.files[target] = self.uploads[host_path]
            if target == self.config_path:
                self.config_write_calls += 1
            if 'bash /tmp/_amnz_tc.sh' in command:
                self.tc_calls += 1
            return '', '', 0

        match = re.match(r'docker exec -i \S+ cat (\S+?)(?: 2>/dev/null)?$', command)
        if match:
            path = match.group(1)
            if path in self.files:
                return self.files[path], '', 0
            return '', 'No such file or directory', 1

        if 'syncconf' in command:
            if not self.stale_live:
                self.live_peers = peer_keys(self.files.get(self.config_path, ''))
            return '', '', 0

        if re.search(r'docker exec -i \S+ \S*wg show \S+', command):
            self.live_show_calls += 1
            return '\n'.join(sorted(self.live_peers)), '', 0

        return '', '', 0


class BatchBase(unittest.IsolatedAsyncioTestCase):
    PROTOCOL = 'awg'

    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self._old_data_file = panel.DATA_FILE
        self.data_file = os.path.join(self.tmp.name, 'data.json')
        panel.DATA_FILE = self.data_file
        panel.peer_lifecycle_lock.configure(self.data_file)
        self.addCleanup(setattr, panel, 'DATA_FILE', self._old_data_file)
        self.addCleanup(panel.peer_lifecycle_lock.configure, self._old_data_file)
        self.admin_patch = mock.patch.object(
            panel, '_check_admin', return_value={'id': 'admin-id', 'role': 'admin'})
        self.admin_patch.start()
        self.addCleanup(self.admin_patch.stop)
        self.request = SimpleNamespace(cookies={}, headers={})

    def base_data(self, connections=None, users=None, protocols=None):
        return {
            'servers': [{
                'uid': 'node-a', 'name': 'test node', 'host': '192.0.2.10',
                'ssh_port': 22, 'username': 'root',
                'protocols': protocols or {self.PROTOCOL: {}},
            }],
            'users': users if users is not None else [
                {'id': 'u1', 'username': 'test', 'enabled': True,
                 'traffic_used': 100, 'traffic_total': 100}],
            'user_connections': connections if connections is not None else [],
        }

    def write_data(self, data):
        Path(self.data_file).write_text(json.dumps(data), encoding='utf-8')

    def read_data(self):
        return json.loads(Path(self.data_file).read_text(encoding='utf-8'))

    def install_ssh(self, ssh):
        patcher = mock.patch.object(panel, 'get_ssh', return_value=ssh)
        patcher.start()
        self.addCleanup(patcher.stop)

    def make_ssh(self, table=None, config=None, protocol=None):
        protocol = protocol or self.PROTOCOL
        files = {
            config_path(protocol): server_config() if config is None else config,
            TABLE_PATH: json.dumps(table_rows() if table is None else table, indent=2),
        }
        return FakeAWGSSH(files, protocol)

    @staticmethod
    def body(result):
        return json.loads(result.body) if hasattr(result, 'body') else result

    @staticmethod
    def status(result):
        return getattr(result, 'status_code', 200)

    async def post(self, body, server_id=0):
        req = panel.BatchConnectionActionRequest(**body)
        return await panel.api_batch_connection_actions(self.request, server_id, req)


class BatchValidationTests(BatchBase):
    async def test_unregistered_or_malformed_instance_is_rejected_before_ssh(self):
        self.write_data(self.base_data(protocols={'awg': {}, 'awg__invalid': {}}))
        with mock.patch.object(panel, 'get_ssh') as get_ssh:
            for protocol in ('awg__2', 'awg__invalid'):
                result = await self.post({'protocol': protocol, 'action': 'disable',
                                          'client_ids': [KEY_A, KEY_B]})
                self.assertEqual(self.status(result), 404)
                self.assertEqual(self.body(result)['code'], 'protocol_not_found')
            get_ssh.assert_not_called()

    async def test_unsupported_protocol_is_rejected_before_ssh(self):
        self.write_data(self.base_data(protocols={'xray': {}}))
        with mock.patch.object(panel, 'get_ssh',
                                side_effect=AssertionError('SSH forbidden')):
            for protocol in ('xray', 'wireguard', 'telemt', 'socks5'):
                with self.subTest(protocol=protocol):
                    result = await self.post({
                        'protocol': protocol, 'action': 'disable',
                        'client_ids': [KEY_A, KEY_B],
                    })
                    self.assertEqual(self.status(result), 400)
                    payload = self.body(result)
                    self.assertEqual(payload['code'], 'peer_batch_unsupported')

    async def test_invalid_payloads_are_rejected_before_ssh(self):
        self.write_data(self.base_data())
        with mock.patch.object(panel, 'get_ssh',
                                side_effect=AssertionError('SSH forbidden')):
            cases = [
                {'protocol': 'awg', 'action': 'rename', 'client_ids': [KEY_A]},
                {'protocol': 'awg', 'action': 'disable', 'client_ids': []},
                {'protocol': 'awg', 'action': 'disable',
                 'client_ids': [f'peer-{i}' for i in range(26)]},
                {'protocol': 'awg', 'action': 'disable',
                 'client_ids': [KEY_A, KEY_A]},
                {'protocol': 'awg', 'action': 'disable', 'client_ids': ['']},
            ]
            for body in cases:
                with self.subTest(body=body):
                    result = await self.post(body)
                    self.assertEqual(self.status(result), 400, self.body(result))

    async def test_non_admin_is_forbidden(self):
        self.write_data(self.base_data())
        with mock.patch.object(panel, '_check_admin', return_value=None), \
             mock.patch.object(panel, 'get_ssh',
                               side_effect=AssertionError('SSH forbidden')):
            result = await self.post({
                'protocol': 'awg', 'action': 'disable', 'client_ids': [KEY_A]})
        self.assertEqual(self.status(result), 403)

    async def test_results_follow_request_order_and_report_unknown_peers(self):
        self.write_data(self.base_data())
        ssh = self.make_ssh()
        self.install_ssh(ssh)
        result = await self.post({
            'protocol': 'awg', 'action': 'disable',
            'client_ids': [KEY_B, 'missing-peer', KEY_A],
        })
        self.assertEqual(self.status(result), 200)
        payload = self.body(result)
        self.assertEqual([item['client_id'] for item in payload['results']],
                         [KEY_B, 'missing-peer', KEY_A])
        self.assertEqual([item['status'] for item in payload['results']],
                         ['success', 'failed', 'success'])
        self.assertEqual(payload['results'][1]['code'], 'client_not_found')


class BatchDisableEnableTests(BatchBase):
    async def test_disable_uses_one_config_and_table_transaction(self):
        async def scenario():
            data = self.base_data()
            self.write_data(data)
            ssh = self.make_ssh()
            self.install_ssh(ssh)
            result = await self.post({
                'protocol': 'awg', 'action': 'disable',
                'client_ids': [KEY_A, KEY_B],
            })
            return result, ssh
        result, ssh = await scenario()
        self.assertEqual(self.status(result), 200)
        payload = self.body(result)
        self.assertEqual([(i['client_id'], i['status']) for i in payload['results']],
                         [(KEY_A, 'success'), (KEY_B, 'success')])
        self.assertEqual(ssh.config_backup_calls, 1)
        self.assertEqual(ssh.config_write_calls, 1)
        self.assertEqual(ssh.syncconf_calls, 1)
        self.assertEqual(ssh.live_show_calls, 1)
        self.assertEqual(ssh.table_write_calls, 1)
        self.assertEqual(ssh.tc_calls, 0)
        cat_config = [c for _, c in ssh.commands
                       if c == f'docker exec -i amnezia-awg cat {config_path("awg")}']
        self.assertEqual(len(cat_config), 2)  # one fresh read + one read-back
        staging = [e for e in ssh.events if e[0] == 'run'
                    and e[1].startswith('umask 077 && mkdir -m 700 -- /tmp/amnezia-peer-batch.')]
        self.assertEqual(len(staging), 1)
        self.assertIn('chmod 700 --', staging[0][1])
        self.assertIn('chmod 600 --', staging[0][1])
        staging_index = ssh.events.index(staging[0])
        host_file = next(p for p in ssh.uploads
                          if p.startswith('/tmp/amnezia-peer-batch.') and p.endswith('/config'))
        upload_index = ssh.events.index(('upload', host_file))
        self.assertLess(staging_index, upload_index)
        host_dir = host_file[:-len('/config')]
        self.assertTrue(any(e[0] == 'run'
                             and e[1] == f'rm -rf -- {host_dir}' for e in ssh.events))
        self.assertEqual(len(ssh.backups), 1)
        backup_path, backup_content = ssh.backups[0]
        self.assertIn('.bak.', backup_path)
        self.assertEqual(backup_content, server_config())
        commit_cmds = [c for _, c in ssh.commands
                        if 'sha256sum' in c and 'mv -f --' in c
                        and 'clientsTable' not in c]
        self.assertEqual(len(commit_cmds), 1)
        self.assertIn('test ! -e ', commit_cmds[0])
        self.assertIn('mv -f -- ', commit_cmds[0])
        self.assertFalse(any(c.startswith('docker cp ')
                             and ':' + config_path('awg') in c
                             for _, c in ssh.commands))
        config = ssh.files[config_path('awg')]
        self.assertNotIn(KEY_A, peer_keys(config))
        self.assertNotIn(KEY_B, peer_keys(config))
        self.assertIn(KEY_EXT, peer_keys(config))
        self.assertIn(f'[Peer]\nPublicKey = {KEY_EXT}\nPresharedKey = {PSK_EXT}\n'
                      f'AllowedIPs = 10.8.1.9/32', config)
        table = json.loads(ssh.files[TABLE_PATH])
        rows = {row['clientId']: row for row in table}
        self.assertFalse(rows[KEY_A]['userData']['enabled'])
        self.assertFalse(rows[KEY_B]['userData']['enabled'])
        self.assertEqual(rows[KEY_A]['userData']['clientPrivateKey'], PRIVATE_A)
        self.assertFalse(rows[KEY_C]['userData']['enabled'])
        self.assertIn(KEY_EXT2, rows)
        self.assertNotIn(KEY_EXT, rows)  # external config peer was not invented in the table
        body_text = json.dumps(payload)
        for secret in (PRIVATE_A, PSK_A, SERVER_PRIVATE):
            self.assertNotIn(secret, body_text)
        for _, command in ssh.commands:
            for secret in (PRIVATE_A, PSK_A, SERVER_PRIVATE):
                self.assertNotIn(secret, command)

    async def test_enable_inserts_exact_block_and_preserves_reservations(self):
        async def scenario():
            self.write_data(self.base_data())
            ssh = self.make_ssh()
            self.install_ssh(ssh)
            result = await self.post({
                'protocol': 'awg', 'action': 'enable', 'client_ids': [KEY_C],
            })
            return result, ssh
        result, ssh = await scenario()
        self.assertEqual(self.status(result), 200)
        payload = self.body(result)
        self.assertEqual(payload['results'],
                         [{'client_id': KEY_C, 'status': 'success'}])
        self.assertEqual(ssh.config_backup_calls, 1)
        self.assertEqual(ssh.config_write_calls, 1)
        self.assertEqual(ssh.syncconf_calls, 1)
        self.assertEqual(ssh.live_show_calls, 1)
        self.assertEqual(ssh.table_write_calls, 1)
        config = ssh.files[config_path('awg')]
        self.assertIn(KEY_C, peer_keys(config))
        self.assertIn(f'[Peer]\nPublicKey = {KEY_C}\nPresharedKey = {PSK_C}\n'
                      f'AllowedIPs = 10.8.1.4/32', config)
        self.assertIn(KEY_EXT, peer_keys(config))
        self.assertIn(f'PublicKey = {KEY_EXT}', config)
        table = json.loads(ssh.files[TABLE_PATH])
        rows = {row['clientId']: row for row in table}
        self.assertTrue(rows[KEY_C]['userData']['enabled'])
        self.assertEqual(rows[KEY_C]['userData']['allowedIps'], '10.8.1.4/32')
        self.assertEqual(rows[KEY_EXT2]['userData']['clientIp'], '10.8.1.8')
        self.assertFalse(rows[KEY_EXT2]['userData']['enabled'])

    async def test_enable_present_peer_is_preserved_and_live_checked(self):
        base = server_config()
        old_a = (f'[Peer]\nPublicKey = {KEY_A}\nPresharedKey = {PSK_A}\n'
                 f'AllowedIPs = 10.8.1.2/32')
        new_a = (old_a + '\nEndpoint = 192.0.2.55:51820\nPersistentKeepalive = 25')
        self.assertIn(old_a, base)
        config = base.replace(old_a, new_a)
        table = table_rows()
        table[0]['userData']['enabled'] = False
        table[0]['userData']['customMeta'] = 'keep-me'
        self.write_data(self.base_data())
        ssh = self.make_ssh(table=table, config=config)
        self.install_ssh(ssh)
        result = await self.post({
            'protocol': 'awg', 'action': 'enable', 'client_ids': [KEY_A],
        })
        self.assertEqual(self.body(result)['results'],
                         [{'client_id': KEY_A, 'status': 'success'}])
        self.assertEqual(ssh.config_write_calls, 0)
        self.assertEqual(ssh.config_backup_calls, 0)
        self.assertEqual(ssh.syncconf_calls, 0)
        self.assertEqual(ssh.live_show_calls, 1)
        self.assertEqual(ssh.table_write_calls, 1)
        self.assertEqual(ssh.files[config_path('awg')], config)
        self.assertIn(f'Endpoint = 192.0.2.55:51820',
                      ssh.files[config_path('awg')])
        self.assertIn('PersistentKeepalive = 25',
                      ssh.files[config_path('awg')])
        row = next(r for r in json.loads(ssh.files[TABLE_PATH])
                   if r['clientId'] == KEY_A)['userData']
        self.assertTrue(row['enabled'])
        self.assertEqual(row['customMeta'], 'keep-me')
        self.assertEqual(row['clientIp'], '10.8.1.2')
        self.assertEqual(row['psk'], PSK_A)

    async def test_enable_present_block_with_missing_live_peer_is_uncertain(self):
        table = table_rows()
        table[0]['userData']['enabled'] = False
        self.write_data(self.base_data())
        ssh = self.make_ssh(table=table)
        ssh.live_peers.discard(KEY_A)
        self.install_ssh(ssh)
        result = await self.post({
            'protocol': 'awg', 'action': 'enable', 'client_ids': [KEY_A],
        })
        item = self.body(result)['results'][0]
        self.assertEqual(item['status'], 'uncertain')
        self.assertEqual(item['code'], 'verification_failed')
        self.assertEqual(ssh.config_write_calls, 0)
        row = next(r for r in json.loads(ssh.files[TABLE_PATH])
                   if r['clientId'] == KEY_A)['userData']
        self.assertFalse(row['enabled'])

    async def test_enable_duplicate_blocks_is_refused_without_merge(self):
        duplicate = (f'\n[Peer]\nPublicKey = {KEY_A}\n'
                      f'PresharedKey = {PSK_A}\nAllowedIPs = 10.8.1.20/32\n')
        table = table_rows()
        table[0]['userData']['enabled'] = False
        self.write_data(self.base_data())
        ssh = self.make_ssh(table=table, config=server_config(extra_peers=duplicate))
        self.install_ssh(ssh)
        result = await self.post({
            'protocol': 'awg', 'action': 'enable', 'client_ids': [KEY_A],
        })
        item = self.body(result)['results'][0]
        self.assertEqual(item['status'], 'failed')
        self.assertEqual(item['code'], 'duplicate_peer_blocks')
        self.assertEqual(ssh.config_write_calls, 0)
        self.assertEqual(ssh.syncconf_calls, 0)
        self.assertEqual(ssh.table_write_calls, 0)
        config = ssh.files[config_path('awg')]
        self.assertEqual(config.count(f'PublicKey = {KEY_A}\n'), 2)

    async def test_enable_block_table_mismatch_is_refused(self):
        table = table_rows()
        table[0]['userData']['enabled'] = False
        table[0]['userData']['clientIp'] = '10.8.1.7'
        self.write_data(self.base_data())
        ssh = self.make_ssh(table=table)
        self.install_ssh(ssh)
        result = await self.post({
            'protocol': 'awg', 'action': 'enable', 'client_ids': [KEY_A],
        })
        item = self.body(result)['results'][0]
        self.assertEqual(item['status'], 'failed')
        self.assertEqual(item['code'], 'peer_state_mismatch')
        self.assertEqual(ssh.config_write_calls, 0)
        self.assertEqual(ssh.table_write_calls, 0)

    async def test_disable_ipv6_only_peer_preserves_allowed_ips_and_psk(self):
        key_v6 = base64.b64encode(b'\x08' * 32).decode()
        v6_block = (
            f'\n[Peer]\nPublicKey = {key_v6}\nPresharedKey = SYNTHETIC-PSK-V6\n'
            f'AllowedIPs = fd42:8:1::5/128\n')
        table = table_rows() + [{
            'clientId': key_v6, 'userData': {
                'clientName': 'test v6 only',
                'clientPrivateKey': 'synthetic-private-v6',
                'clientIpv6': 'fd42:8:1::5',
                'psk': 'SYNTHETIC-PSK-V6', 'enabled': True}}]
        self.write_data(self.base_data())
        ssh = self.make_ssh(table=table, config=server_config(extra_peers=v6_block))
        self.install_ssh(ssh)
        result = await self.post({
            'protocol': 'awg', 'action': 'disable', 'client_ids': [key_v6],
        })
        self.assertEqual(self.body(result)['results'],
                         [{'client_id': key_v6, 'status': 'success'}])
        self.assertEqual(ssh.config_write_calls, 1)
        self.assertEqual(ssh.syncconf_calls, 1)
        self.assertEqual(ssh.table_write_calls, 1)
        config = ssh.files[config_path('awg')]
        self.assertNotIn(key_v6, peer_keys(config))
        self.assertIn(KEY_EXT, peer_keys(config))
        row = next(r for r in json.loads(ssh.files[TABLE_PATH])
                   if r['clientId'] == key_v6)['userData']
        self.assertFalse(row['enabled'])
        self.assertEqual(row['allowedIps'], 'fd42:8:1::5/128')
        self.assertEqual(row['psk'], 'SYNTHETIC-PSK-V6')
        self.assertEqual(row['clientIpv6'], 'fd42:8:1::5')

    async def test_disable_incomplete_peer_block_is_not_progressed(self):
        key_inc = base64.b64encode(b'\x09' * 32).decode()
        inc_block = (
            f'\n[Peer]\nPublicKey = {key_inc}\nPresharedKey = SYNTHETIC-PSK-INC\n')
        table = table_rows() + [{
            'clientId': key_inc, 'userData': {
                'clientName': 'test incomplete',
                'clientPrivateKey': 'synthetic-private-inc',
                'psk': 'SYNTHETIC-PSK-INC', 'enabled': True}}]
        original = server_config(extra_peers=inc_block)
        self.write_data(self.base_data())
        ssh = self.make_ssh(table=table, config=original)
        self.install_ssh(ssh)
        result = await self.post({
            'protocol': 'awg', 'action': 'disable', 'client_ids': [key_inc],
        })
        item = self.body(result)['results'][0]
        self.assertEqual(item['status'], 'failed')
        self.assertEqual(item['code'], 'peer_block_incomplete')
        self.assertEqual(ssh.config_write_calls, 0)
        self.assertEqual(ssh.syncconf_calls, 0)
        self.assertEqual(ssh.table_write_calls, 0)
        self.assertEqual(ssh.files[config_path('awg')], original)

    async def test_enable_ignores_stale_ips_for_new_and_existing_blocks(self):
        table = table_rows()
        # A uses .2 in the config, not C's .4 or B's .3 from stale metadata.
        table[0]['userData'].update(clientIp='10.8.1.4', allowedIps='10.8.1.3/32')
        self.write_data(self.base_data())
        ssh = self.make_ssh(table=table)
        self.install_ssh(ssh)
        result = await self.post({
            'protocol': 'awg', 'action': 'enable', 'client_ids': [KEY_C, KEY_B],
        })
        self.assertEqual(self.body(result)['results'], [
            {'client_id': KEY_C, 'status': 'success'},
            {'client_id': KEY_B, 'status': 'success'},
        ])
        config = ssh.files[config_path('awg')]
        self.assertIn(f'PublicKey = {KEY_C}\nPresharedKey = {PSK_C}\nAllowedIPs = 10.8.1.4/32', config)
        self.assertEqual(config.count(f'PublicKey = {KEY_B}'), 1)
        self.assertEqual(ssh.syncconf_calls, 1)

    async def test_enable_reads_all_allowed_ips_with_inline_comments(self):
        table = table_rows()
        table[0]['userData']['clientIp'] = '10.8.1.4'
        config = server_config().replace('10.8.1.2/32', 'fd42::2/128').replace(
            f'[Peer]\nPublicKey = {KEY_A}',
            f'[Peer] # moved\nAllowedIPs = 10.8.1.2/32 # was 10.8.1.4/32\nPublicKey = {KEY_A}# A')
        self.write_data(self.base_data())
        ssh = self.make_ssh(table=table, config=config)
        self.install_ssh(ssh)
        result = await self.post({'protocol': 'awg', 'action': 'enable', 'client_ids': [KEY_C]})
        self.assertEqual(self.body(result)['results'][0]['status'], 'success')
        self.assertIn(KEY_C, ssh.live_peers)

    async def test_enable_keeps_reservation_for_ipv6_only_peer_with_dotted_suffix(self):
        self.write_data(self.base_data())
        table = table_rows()
        table[0]['userData']['clientIp'] = '10.8.1.4'
        config = server_config().replace('10.8.1.2/32', '64:ff9b::192.0.2.1/128 # was 10.8.1.2')
        ssh = self.make_ssh(table=table, config=config)
        self.install_ssh(ssh)
        before = ssh.files.copy()
        result = await self.post({'protocol': 'awg', 'action': 'enable', 'client_ids': [KEY_C]})
        item = self.body(result)['results'][0]
        self.assertEqual(item['status'], 'failed')
        self.assertEqual(item['code'], 'address_conflict')
        self.assertIn('another reservation', item['error'])
        self.assertEqual(ssh.files, before)
        self.assertFalse(ssh.uploads)
        self.assertEqual(ssh.syncconf_calls, 0)

    async def test_enable_rejects_moved_peers_ipv6_before_writes(self):
        self.write_data(self.base_data())
        for saved in ('', 'fd42::4'):
            with self.subTest(saved=saved):
                table = table_rows()
                table[0]['userData']['clientIp'] = '10.8.1.4'
                table[2]['userData']['clientIpv6'] = saved
                config = server_config().replace(
                    '10.8.1.2/32', '10.8.1.2/32\nAllowedIPs = FD42:0:0:0:0:0:0:4/128 # retained')
                if not saved:
                    config = config.replace('10.8.1.1/24', '10.8.1.1/24, fd42::1/64')
                ssh = self.make_ssh(table=table, config=config)
                self.install_ssh(ssh)
                before = ssh.files.copy()
                result = await self.post({'protocol': 'awg', 'action': 'enable', 'client_ids': [KEY_C]})
                item = self.body(result)['results'][0]
                self.assertEqual(item['status'], 'failed')
                self.assertEqual(item['code'], 'address_conflict')
                self.assertRegex(item['error'], 'IPv6.*fd42::4')
                self.assertEqual(ssh.files, before)
                self.assertFalse(ssh.uploads)
                self.assertEqual(ssh.syncconf_calls, 0)

    async def test_enable_rejects_canonical_ipv6_collision_between_inserts(self):
        table = table_rows()
        table[2]['userData']['clientIpv6'] = 'fd42::4'
        table[3]['userData']['clientIpv6'] = 'FD42:0:0:0:0:0:0:4'
        self.write_data(self.base_data())
        ssh = self.make_ssh(table=table)
        self.install_ssh(ssh)
        result = await self.post({'protocol': 'awg', 'action': 'enable', 'client_ids': [KEY_C, KEY_EXT2]})
        first, second = self.body(result)['results']
        self.assertEqual(first['status'], 'success')
        self.assertEqual(second['status'], 'failed')
        self.assertEqual(second['code'], 'address_conflict')
        self.assertIn(KEY_C, ssh.live_peers)
        self.assertNotIn(KEY_EXT2, ssh.live_peers)
        self.assertEqual(json.loads(ssh.files[TABLE_PATH])[3], table[3])

    async def test_enable_rejects_only_bandwidth_rules_targeting_restored_ip(self):
        self.write_data(self.base_data())
        for target, ip in ((KEY_C, '10.8.1.4'), (KEY_B, '10.8.1.3')):
            with self.subTest(ip=ip):
                table = table_rows()
                table[0]['userData'].update(clientIp=ip, maxSpeed='5', allowedIps='10.8.1.8/32')
                ssh = self.make_ssh(table=table)
                self.install_ssh(ssh)
                result = await self.post({
                    'protocol': 'awg', 'action': 'enable', 'client_ids': [target, KEY_EXT2],
                })
                first, second = self.body(result)['results']
                self.assertEqual(first['status'], 'failed')
                self.assertIn(ip, first['error'])
                self.assertRegex(first['error'], '(?i)(bandwidth|speed limit).*(remove|correct|update)')
                self.assertEqual(second['status'], 'success')
                self.assertNotIn(KEY_C, ssh.live_peers)
                self.assertIn(KEY_EXT2, ssh.live_peers)
                self.assertEqual(json.loads(ssh.files[TABLE_PATH])[:3], table[:3])
                self.assertEqual(ssh.tc_calls, 0)

    async def test_enable_rejects_only_another_clients_ipv6_speed_limit(self):
        self.write_data(self.base_data())
        for saved in ('', 'fd42::4'):
            with self.subTest(saved=saved):
                table = table_rows()
                table[0]['userData'].update(allowedIps='10.8.1.4/32', maxSpeed='5',
                                            clientIpv6='FD42:0:0:0:0:0:0:4')
                table[2]['userData']['clientIpv6'] = saved
                table[3]['userData'].update(clientIpv6='fd42::8', maxSpeed='3')
                config = server_config().replace('10.8.1.1/24', '10.8.1.1/24, fd42::1/64')
                ssh = self.make_ssh(table=table, config=config)
                self.install_ssh(ssh)
                result = await self.post({
                    'protocol': 'awg', 'action': 'enable', 'client_ids': [KEY_C, KEY_EXT2],
                })
                first, second = self.body(result)['results']
                self.assertEqual(first['status'], 'failed')
                self.assertEqual(first['code'], 'address_conflict')
                self.assertRegex(first['error'], 'fd42::4.*speed limit.*correct.*clientIpv6')
                self.assertEqual(second['status'], 'success')
                self.assertNotIn(KEY_C, ssh.live_peers)
                self.assertIn(KEY_EXT2, ssh.live_peers)
                self.assertEqual(json.loads(ssh.files[TABLE_PATH])[:3], table[:3])
                self.assertEqual(ssh.tc_calls, 0)

    async def test_enable_rejects_occupied_address_with_spaced_cidr(self):
        self.write_data(self.base_data())
        config = server_config().replace('10.8.1.2/32', '10.8.1.2/32, 10.8.1.4 /32')
        ssh = self.make_ssh(config=config)
        self.install_ssh(ssh)
        before = ssh.files.copy()
        result = await self.post({'protocol': 'awg', 'action': 'enable', 'client_ids': [KEY_C]})
        item = self.body(result)['results'][0]
        self.assertEqual(item['status'], 'failed')
        self.assertEqual(item['code'], 'address_conflict')
        self.assertIn('active server config', item['error'])
        self.assertEqual(ssh.files, before)
        self.assertFalse(ssh.uploads)
        self.assertEqual(ssh.syncconf_calls, 0)

    async def test_enable_checks_all_interface_and_peer_addresses(self):
        self.write_data(self.base_data())
        for field, replacement in (
            ('10.8.1.1/24', '10.8.1.4/24 fd42::1/64'),
            ('10.8.1.1/24', '10.8.1.1/24 fd42::4/64'),
            ('10.8.1.2/32', '10.8.1.2/32\nallowedips = 10.8.1.4/32'),
            ('10.8.1.2/32', '10.8.1.2/32\nALLOWEDIPS = fd42::4/128'),
        ):
            with self.subTest(replacement=replacement):
                table = table_rows()
                table[0]['userData']['clientIp'] = '10.8.1.4'
                table[2]['userData']['clientIpv6'] = 'fd42::4'
                ssh = self.make_ssh(table=table, config=server_config().replace(field, replacement))
                self.install_ssh(ssh)
                before = ssh.files.copy()
                result = await self.post({'protocol': 'awg', 'action': 'enable', 'client_ids': [KEY_C]})
                item = self.body(result)['results'][0]
                self.assertEqual(item['status'], 'failed')
                self.assertEqual(item['code'], 'address_conflict')
                self.assertEqual(ssh.files, before)
                self.assertFalse(ssh.uploads)
                self.assertEqual(ssh.syncconf_calls, 0)

    async def test_enable_rejects_address_reservations_and_active_conflicts_individually(self):
        async def scenario():
            table = table_rows()
            table[2]['userData']['clientIp'] = '10.8.1.2'  # active KEY_A address
            self.write_data(self.base_data())
            ssh = self.make_ssh(table=table)
            self.install_ssh(ssh)
            result = await self.post({
                'protocol': 'awg', 'action': 'enable',
                'client_ids': [KEY_C, KEY_EXT2],
            })
            return result, ssh
        result, ssh = await scenario()
        self.assertEqual(self.status(result), 200)
        payload = self.body(result)
        self.assertEqual([(i['client_id'], i['status'], i.get('code'))
                          for i in payload['results']],
                         [(KEY_C, 'failed', 'address_conflict'),
                          (KEY_EXT2, 'success', None)])
        config = ssh.files[config_path('awg')]
        self.assertNotIn(KEY_C, peer_keys(config))
        self.assertIn(KEY_EXT2, peer_keys(config))
        self.assertEqual(ssh.config_write_calls, 1)
        self.assertEqual(ssh.syncconf_calls, 1)

    async def test_enable_preserves_reservations_in_duplicate_rows(self):
        table = table_rows()
        table[0]['userData']['clientIp'] = '10.8.1.4'  # stale; A uses .2
        table.append({'clientId': KEY_EXT2, 'userData': {'clientIp': '10.8.1.4'}})
        self.write_data(self.base_data())
        ssh = self.make_ssh(table=table)
        self.install_ssh(ssh)
        before = ssh.files.copy()
        result = await self.post({'protocol': 'awg', 'action': 'enable', 'client_ids': [KEY_C]})
        item = self.body(result)['results'][0]
        self.assertEqual(item['status'], 'failed')
        self.assertEqual(item['code'], 'address_conflict')
        self.assertEqual(ssh.files, before)
        self.assertEqual(ssh.syncconf_calls, 0)

    async def test_enable_rejects_other_table_reservation_and_ambiguous_ip(self):
        async def scenario():
            table = table_rows()
            table[2]['userData']['clientIp'] = '10.8.1.8'  # KEY_EXT2 reservation
            table[3]['userData'].update(
                clientIp='10.8.1.7', allowedIps='10.8.1.8/32')
            self.write_data(self.base_data())
            ssh = self.make_ssh(table=table)
            self.install_ssh(ssh)
            result = await self.post({
                'protocol': 'awg', 'action': 'enable',
                'client_ids': [KEY_C, KEY_EXT2],
            })
            return result, ssh
        result, ssh = await scenario()
        payload = self.body(result)
        self.assertEqual(payload['results'][0]['status'], 'failed')
        self.assertEqual(payload['results'][0]['code'], 'address_conflict')
        self.assertEqual(payload['results'][1]['status'], 'failed')
        self.assertEqual(payload['results'][1]['code'], 'address_ambiguous')
        self.assertEqual(ssh.config_write_calls, 0)
        self.assertEqual(ssh.syncconf_calls, 0)
        self.assertEqual(ssh.table_write_calls, 0)

    async def test_enable_allocates_unique_free_ips_and_reads_server_psk_once(self):
        key_f = base64.b64encode(b'\x07' * 32).decode()
        table = table_rows() + [
            {'clientId': KEY_D, 'userData': {
                'clientName': 'legacy D', 'clientPrivateKey': 'synthetic-private-d',
                'enabled': False}},
            {'clientId': key_f, 'userData': {
                'clientName': 'legacy F', 'clientPrivateKey': 'synthetic-private-f',
                'enabled': False}},
        ]
        self.write_data(self.base_data())
        ssh = self.make_ssh(table=table)
        ssh.files['/opt/amnezia/awg/wireguard_psk.key'] = 'SYNTHETIC-SERVER-PSK'
        self.install_ssh(ssh)
        result = await self.post({
            'protocol': 'awg', 'action': 'enable',
            'client_ids': [KEY_D, key_f],
        })
        payload = self.body(result)
        self.assertEqual([(i['client_id'], i['status']) for i in payload['results']],
                         [(KEY_D, 'success'), (key_f, 'success')])
        rows = {row['clientId']: row['userData']
                for row in json.loads(ssh.files[TABLE_PATH])}
        self.assertEqual(rows[KEY_D]['clientIp'], '10.8.1.5')
        self.assertEqual(rows[key_f]['clientIp'], '10.8.1.6')
        self.assertEqual(rows[KEY_D]['psk'], 'SYNTHETIC-SERVER-PSK')
        self.assertEqual(rows[key_f]['psk'], 'SYNTHETIC-SERVER-PSK')
        self.assertTrue(rows[KEY_D]['enabled'])
        self.assertTrue(rows[key_f]['enabled'])
        psk_reads = [c for _, c in ssh.commands
                      if c == 'docker exec -i amnezia-awg cat /opt/amnezia/awg/wireguard_psk.key']
        self.assertEqual(len(psk_reads), 1)
        self.assertEqual(ssh.config_write_calls, 1)
        self.assertEqual(ssh.syncconf_calls, 1)
        self.assertEqual(ssh.table_write_calls, 1)
        config = ssh.files[config_path('awg')]
        self.assertIn(KEY_D, peer_keys(config))
        self.assertIn(key_f, peer_keys(config))
        self.assertIn(KEY_EXT, peer_keys(config))

    async def test_disable_external_config_peer_creates_disabled_reservation(self):
        self.write_data(self.base_data())
        ssh = self.make_ssh()
        self.install_ssh(ssh)
        result = await self.post({
            'protocol': 'awg', 'action': 'disable', 'client_ids': [KEY_EXT],
        })
        self.assertEqual(self.body(result)['results'],
                         [{'client_id': KEY_EXT, 'status': 'success'}])
        self.assertEqual(ssh.config_write_calls, 1)
        self.assertEqual(ssh.syncconf_calls, 1)
        self.assertEqual(ssh.table_write_calls, 1)
        self.assertNotIn(KEY_EXT, peer_keys(ssh.files[config_path('awg')]))
        rows = {row['clientId']: row['userData']
                for row in json.loads(ssh.files[TABLE_PATH])}
        self.assertFalse(rows[KEY_EXT]['enabled'])
        self.assertTrue(rows[KEY_EXT]['externalClient'])
        self.assertEqual(rows[KEY_EXT]['clientIp'], '10.8.1.9')
        self.assertEqual(rows[KEY_EXT]['psk'], PSK_EXT)

    async def test_disable_table_only_peer_does_not_write_config_or_sync(self):
        table = table_rows()
        table[3]['userData']['enabled'] = True  # KEY_EXT2 absent from config
        self.write_data(self.base_data())
        ssh = self.make_ssh(table=table)
        self.install_ssh(ssh)
        result = await self.post({
            'protocol': 'awg', 'action': 'disable', 'client_ids': [KEY_EXT2],
        })
        self.assertEqual(self.body(result)['results'],
                         [{'client_id': KEY_EXT2, 'status': 'success'}])
        self.assertEqual(ssh.config_write_calls, 0)
        self.assertEqual(ssh.syncconf_calls, 0)
        self.assertEqual(ssh.live_show_calls, 1)
        self.assertEqual(ssh.table_write_calls, 1)
        rows = {row['clientId']: row['userData']
                for row in json.loads(ssh.files[TABLE_PATH])}
        self.assertFalse(rows[KEY_EXT2]['enabled'])

    async def test_config_commit_failure_is_uncertain_and_aborts_before_sync(self):
        self.write_data(self.base_data())
        ssh = self.make_ssh()
        ssh.fault = lambda command: (
            ('', 'synthetic stage failure', 1)
            if ('sha256sum' in command and 'mv -f --' in command
                and 'clientsTable' not in command)
            else None)
        self.install_ssh(ssh)
        result = await self.post({
            'protocol': 'awg', 'action': 'disable',
            'client_ids': [KEY_A, KEY_B],
        })
        payload = self.body(result)
        self.assertEqual(
            [(i['status'], i.get('code')) for i in payload['results']],
            [('uncertain', 'config_write_failed'),
             ('uncertain', 'config_write_failed')])
        self.assertEqual(ssh.config_write_calls, 0)
        self.assertEqual(ssh.config_backup_calls, 0)
        self.assertEqual(ssh.syncconf_calls, 0)
        self.assertEqual(ssh.table_write_calls, 0)
        self.assertEqual(peer_keys(ssh.files[config_path('awg')]),
                         {KEY_A, KEY_B, KEY_EXT})

    async def test_external_config_change_after_read_is_not_overwritten(self):
        self.write_data(self.base_data())
        ssh = self.make_ssh()
        def fault(command):
            if command.startswith('docker cp /tmp/amnezia-peer-batch.'):
                ssh.files[ssh.config_path] += '\n# external change\n'
            return None
        ssh.fault = fault
        self.install_ssh(ssh)
        result = await self.post({
            'protocol': 'awg', 'action': 'disable',
            'client_ids': [KEY_A, KEY_B],
        })
        item = self.body(result)['results'][0]
        self.assertEqual(item['status'], 'uncertain')
        self.assertEqual(item['code'], 'config_changed_externally')
        self.assertIn('# external change', ssh.files[config_path('awg')])
        self.assertEqual(peer_keys(ssh.files[config_path('awg')]),
                         {KEY_A, KEY_B, KEY_EXT})
        self.assertEqual(ssh.config_write_calls, 0)
        self.assertEqual(ssh.config_backup_calls, 0)
        self.assertEqual(ssh.syncconf_calls, 0)
        self.assertEqual(ssh.table_write_calls, 0)

    async def test_exact_peer_block_match_does_not_remove_substring_key(self):
        async def scenario():
            extra = (f'\n[Peer]\nPublicKey = {KEY_A[:-1]}X\n'
                     f'PresharedKey = {KEY_A}\nAllowedIPs = 10.8.1.20/32\n')
            self.write_data(self.base_data())
            ssh = self.make_ssh(config=server_config(extra_peers=extra))
            self.install_ssh(ssh)
            result = await self.post({
                'protocol': 'awg', 'action': 'disable', 'client_ids': [KEY_A],
            })
            return result, ssh
        result, ssh = await scenario()
        self.assertEqual(self.body(result)['results'][0]['status'], 'success')
        config = ssh.files[config_path('awg')]
        self.assertIn(f'PublicKey = {KEY_A[:-1]}X', config)
        self.assertIn(f'PresharedKey = {KEY_A}', config)
        self.assertNotIn(f'PublicKey = {KEY_A}\n', config)

    async def test_each_awg_protocol_and_instance_uses_its_own_container(self):
        async def scenario():
            expected = {
                'awg': 'amnezia-awg',
                'awg2': 'amnezia-awg2',
                'awg3': 'amnezia-awg3',
                'awg_legacy': 'amnezia-awg-legacy',
                'awg__2': 'amnezia-awg-2',
                'awg3__3': 'amnezia-awg3-3',
            }
            self.write_data(self.base_data(protocols=dict.fromkeys(expected, {})))
            seen = {}
            for protocol, container in expected.items():
                with self.subTest(protocol=protocol):
                    ssh = self.make_ssh(protocol=protocol)
                    with mock.patch.object(panel, 'get_ssh', return_value=ssh):
                        result = await self.post({
                            'protocol': protocol, 'action': 'disable',
                            'client_ids': [KEY_A],
                        })
                    self.assertEqual(self.status(result), 200, self.body(result))
                    self.assertEqual(self.body(result)['results'][0]['status'], 'success')
                    write_cmd = next(c for _, c in ssh.commands
                                     if c.startswith('docker cp '))
                    self.assertIn(container + ':', write_cmd)
                    seen[protocol] = container
            return seen
        seen = await scenario()
        self.assertEqual(len(seen), 6)


class BatchDeleteAccountingTests(BatchBase):
    @staticmethod
    def link(cid, conn_id=None):
        return {
            'id': conn_id or f'link-{cid[:6]}',
            'user_id': 'u1', 'server_id': 0, 'protocol': 'awg',
            'client_id': cid, 'name': 'test link', 'last_bytes': 5,
        }

    async def test_delete_linked_peer_commits_final_usage_and_tombstone(self):
        self.write_data(self.base_data(connections=[self.link(KEY_A)]))
        ssh = self.make_ssh()
        ssh.transfer = {KEY_A: (30, 40), KEY_B: (1, 1)}
        self.install_ssh(ssh)
        result = await self.post({
            'protocol': 'awg', 'action': 'delete',
            'client_ids': [KEY_B, KEY_A],
        })
        self.assertEqual(self.status(result), 200)
        payload = self.body(result)
        self.assertEqual([(i['client_id'], i['status']) for i in payload['results']],
                         [(KEY_B, 'success'), (KEY_A, 'success')])
        self.assertFalse(payload['results'][0]['finalized'])
        linked = payload['results'][1]
        self.assertTrue(linked['finalized'])
        self.assertEqual(linked['accounting']['mode'], 'delete_finalized')
        self.assertEqual(linked['accounting']['observed_bytes'], 70)
        self.assertEqual(linked['accounting']['committed_delta'], 65)
        self.assertEqual(linked['accounting']['counters_verified_final'], False)
        self.assertEqual(ssh.snapshot_calls, 1)
        self.assertEqual(ssh.config_backup_calls, 1)
        self.assertEqual(ssh.config_write_calls, 1)
        self.assertEqual(ssh.syncconf_calls, 1)
        self.assertEqual(ssh.live_show_calls, 1)
        self.assertEqual(ssh.table_write_calls, 1)
        config = ssh.files[config_path('awg')]
        self.assertEqual(peer_keys(config), {KEY_EXT})
        table = json.loads(ssh.files[TABLE_PATH])
        self.assertEqual({row['clientId'] for row in table}, {KEY_C, KEY_EXT2})
        stored = self.read_data()
        self.assertEqual(stored['users'][0]['traffic_total'], 165)
        self.assertEqual(stored['users'][0]['traffic_used'], 165)
        self.assertEqual(stored['user_connections'], [])
        self.assertEqual(len(stored['accounting_recoveries']), 1)
        tombstone = stored['accounting_recoveries'][0]
        self.assertEqual(tombstone['operation'], 'delete_finalized')
        self.assertEqual(tombstone['observed_bytes'], 70)
        self.assertEqual(tombstone['committed_delta'], 65)
        self.assertFalse(tombstone['counters_verified_final'])
        recovery_dir = Path(self.data_file + '.recovery')
        self.assertEqual(len(list(recovery_dir.glob('*.json'))), 1)

    async def test_unlinked_delete_never_reads_counters_or_writes_accounting(self):
        self.write_data(self.base_data(connections=[]))
        ssh = self.make_ssh()
        self.install_ssh(ssh)
        result = await self.post({
            'protocol': 'awg', 'action': 'delete', 'client_ids': [KEY_B],
        })
        payload = self.body(result)
        self.assertEqual(payload['results'],
                         [{'client_id': KEY_B, 'status': 'success',
                           'finalized': False}])
        self.assertEqual(ssh.snapshot_calls, 0)
        self.assertEqual(ssh.config_write_calls, 1)
        self.assertNotIn('accounting_recoveries', self.read_data())
        self.assertIn(KEY_A, peer_keys(ssh.files[config_path('awg')]))

    async def test_unverifiable_linked_peer_is_excluded_but_other_peers_delete(self):
        self.write_data(self.base_data(connections=[self.link(KEY_A), self.link(KEY_B)]))
        ssh = self.make_ssh()
        ssh.transfer = {KEY_A: (10, 15)}  # KEY_B has no live counter
        self.install_ssh(ssh)
        result = await self.post({
            'protocol': 'awg', 'action': 'delete',
            'client_ids': [KEY_B, KEY_A],
        })
        payload = self.body(result)
        self.assertEqual(payload['results'][0]['client_id'], KEY_B)
        self.assertEqual(payload['results'][0]['status'], 'failed')
        self.assertEqual(payload['results'][0]['code'], 'final_counter_read_failed')
        self.assertTrue(payload['results'][0]['can_force'])
        self.assertEqual(payload['results'][1]['status'], 'success')
        self.assertTrue(payload['results'][1]['finalized'])
        self.assertEqual(ssh.snapshot_calls, 1)
        config = ssh.files[config_path('awg')]
        self.assertIn(KEY_B, peer_keys(config))
        self.assertNotIn(KEY_A, peer_keys(config))
        table = json.loads(ssh.files[TABLE_PATH])
        self.assertIn(KEY_B, {row['clientId'] for row in table})
        stored = self.read_data()
        self.assertEqual(len(stored['user_connections']), 1)
        self.assertEqual(stored['user_connections'][0]['client_id'], KEY_B)
        self.assertEqual(stored['users'][0]['traffic_total'], 120)
        self.assertEqual(len(stored['accounting_recoveries']), 1)

    async def test_failed_counter_snapshot_excludes_active_linked_peers(self):
        self.write_data(self.base_data(connections=[self.link(KEY_A), self.link(KEY_B)]))
        ssh = self.make_ssh()
        ssh.snapshot_fault = 1
        self.install_ssh(ssh)
        result = await self.post({
            'protocol': 'awg', 'action': 'delete',
            'client_ids': [KEY_A, KEY_B],
        })
        payload = self.body(result)
        self.assertEqual(
            [(i['status'], i.get('code'), i.get('can_force'))
             for i in payload['results']],
            [('failed', 'final_counter_read_failed', True),
             ('failed', 'final_counter_read_failed', True)])
        self.assertEqual(ssh.snapshot_calls, 1)
        self.assertEqual(ssh.config_write_calls, 0)
        self.assertEqual(ssh.table_write_calls, 0)
        self.assertEqual(len(peer_keys(ssh.files[config_path('awg')])), 3)
        self.assertEqual(len(self.read_data()['user_connections']), 2)

    async def test_disabled_linked_peer_without_snapshot_requires_force(self):
        self.write_data(self.base_data(connections=[self.link(KEY_C)]))
        ssh = self.make_ssh()
        ssh.snapshot_fault = 1
        self.install_ssh(ssh)
        result = await self.post({
            'protocol': 'awg', 'action': 'delete', 'client_ids': [KEY_C],
        })
        item = self.body(result)['results'][0]
        self.assertEqual(item['status'], 'failed')
        self.assertEqual(item['code'], 'final_counter_read_failed')
        self.assertTrue(item['can_force'])
        self.assertEqual(ssh.snapshot_calls, 1)
        self.assertEqual(ssh.config_write_calls, 0)
        self.assertEqual(ssh.table_write_calls, 0)
        self.assertEqual(len(self.read_data()['user_connections']), 1)

    async def test_disabled_linked_peer_with_clean_snapshot_is_quiescent(self):
        self.write_data(self.base_data(connections=[self.link(KEY_C)]))
        ssh = self.make_ssh()
        ssh.transfer = {}
        self.install_ssh(ssh)
        result = await self.post({
            'protocol': 'awg', 'action': 'delete', 'client_ids': [KEY_C],
        })
        item = self.body(result)['results'][0]
        self.assertEqual(item['status'], 'success')
        self.assertTrue(item['finalized'])
        self.assertEqual(item['accounting']['mode'], 'delete_unverified')
        self.assertIsNone(item['accounting']['observed_bytes'])
        self.assertTrue(item['accounting']['quiescent'])
        self.assertEqual(ssh.snapshot_calls, 1)
        stored = self.read_data()
        self.assertEqual(stored['user_connections'], [])
        self.assertEqual(stored['users'][0]['traffic_total'], 100)

    async def test_disabled_row_does_not_make_present_config_peer_quiescent(self):
        table = table_rows()
        table[0]['userData']['enabled'] = False
        self.write_data(self.base_data(connections=[self.link(KEY_A)]))
        ssh = self.make_ssh(table=table)
        ssh.transfer = {}
        self.install_ssh(ssh)
        result = await self.post({
            'protocol': 'awg', 'action': 'delete', 'client_ids': [KEY_A],
        })
        item = self.body(result)['results'][0]
        self.assertEqual(item['status'], 'failed')
        self.assertEqual(item['code'], 'final_counter_read_failed')
        self.assertTrue(item['can_force'])
        self.assertEqual(ssh.config_write_calls, 0)
        self.assertEqual(ssh.table_write_calls, 0)

    async def test_live_counter_prevents_disabled_row_from_being_quiescent(self):
        table = table_rows()
        table[2]['userData']['enabled'] = False  # KEY_C, absent from config
        self.write_data(self.base_data(connections=[self.link(KEY_C)]))
        ssh = self.make_ssh(table=table)
        ssh.files[config_path('awg')]  # config has KEY_A/KEY_B/KEY_EXT only
        ssh.live_peers.add(KEY_C)
        ssh.transfer = {KEY_C: (5, 7)}
        self.install_ssh(ssh)
        result = await self.post({
            'protocol': 'awg', 'action': 'delete',
            'client_ids': [KEY_C, KEY_B],
        })
        payload = self.body(result)
        self.assertEqual([(i['client_id'], i['status']) for i in payload['results']],
                         [(KEY_C, 'success'), (KEY_B, 'success')])
        item = payload['results'][0]
        self.assertTrue(item['finalized'])
        self.assertEqual(item['accounting']['observed_bytes'], 12)
        self.assertFalse(item['accounting']['quiescent'])
        self.assertEqual(item['accounting']['committed_delta'], 7)
        self.assertEqual(self.read_data()['users'][0]['traffic_total'], 107)

    async def test_multiple_connections_for_one_peer_are_rejected_as_ambiguous(self):
        users = [
            {'id': 'u1', 'username': 'test1', 'enabled': True,
             'traffic_used': 0, 'traffic_total': 0},
            {'id': 'u2', 'username': 'test2', 'enabled': True,
             'traffic_used': 0, 'traffic_total': 0},
        ]
        conns = [self.link(KEY_A, 'link-a1'),
                 dict(self.link(KEY_A, 'link-a2'), user_id='u2')]
        self.write_data(self.base_data(connections=conns, users=users))
        ssh = self.make_ssh()
        self.install_ssh(ssh)
        result = await self.post({
            'protocol': 'awg', 'action': 'delete', 'client_ids': [KEY_A],
        })
        item = self.body(result)['results'][0]
        self.assertEqual(item['status'], 'failed')
        self.assertEqual(item['code'], 'ambiguous_ownership')
        self.assertEqual(ssh.snapshot_calls, 0)
        self.assertEqual(ssh.config_write_calls, 0)
        self.assertEqual(ssh.table_write_calls, 0)
        self.assertIn(KEY_A, peer_keys(ssh.files[config_path('awg')]))
        stored = self.read_data()
        self.assertEqual(len(stored['user_connections']), 2)

    async def test_ownership_change_before_commit_is_not_finalized(self):
        self.write_data(self.base_data(connections=[self.link(KEY_A)]))
        ssh = self.make_ssh()
        ssh.transfer = {KEY_A: (5, 5)}
        def fault(command):
            if 'syncconf' in command:
                current = json.loads(Path(self.data_file).read_text(encoding='utf-8'))
                current['user_connections'][0]['user_id'] = 'u2'
                Path(self.data_file).write_text(json.dumps(current), encoding='utf-8')
            return None
        ssh.fault = fault
        self.install_ssh(ssh)
        result = await self.post({
            'protocol': 'awg', 'action': 'delete', 'client_ids': [KEY_A],
        })
        item = self.body(result)['results'][0]
        self.assertEqual(item['status'], 'uncertain')
        self.assertEqual(item['code'], 'ownership_changed')
        self.assertNotIn(KEY_A, peer_keys(ssh.files[config_path('awg')]))
        stored = self.read_data()
        self.assertEqual(len(stored['user_connections']), 1)
        self.assertEqual(stored['user_connections'][0]['user_id'], 'u2')
        self.assertEqual(stored['users'][0]['traffic_total'], 100)

    async def test_absent_linked_peer_finalizes_accounting_without_remote_writes(self):
        orphan = self.link(KEY_D)
        self.write_data(self.base_data(connections=[orphan]))
        ssh = self.make_ssh()
        self.install_ssh(ssh)
        result = await self.post({
            'protocol': 'awg', 'action': 'delete', 'client_ids': [KEY_D],
        })
        item = self.body(result)['results'][0]
        self.assertEqual(item['status'], 'success')
        self.assertTrue(item['finalized'])
        self.assertEqual(item['accounting']['mode'], 'delete_unverified')
        self.assertEqual(ssh.config_write_calls, 0)
        self.assertEqual(ssh.table_write_calls, 0)
        self.assertEqual(ssh.snapshot_calls, 1)
        stored = self.read_data()
        self.assertEqual(stored['user_connections'], [])
        self.assertEqual(stored['users'][0]['traffic_total'], 100)

    async def test_tc_is_applied_only_when_bwlimit_rules_change(self):
        for cid, expected_tc in ((KEY_B, 0), (KEY_A, 1)):
            with self.subTest(cid=cid):
                table = table_rows()
                table[0]['userData']['maxSpeed'] = 25
                self.write_data(self.base_data(connections=[]))
                ssh = self.make_ssh(table=table)
                self.install_ssh(ssh)
                result = await self.post({
                    'protocol': 'awg', 'action': 'delete', 'client_ids': [cid],
                })
                self.assertEqual(self.status(result), 200, self.body(result))
                self.assertEqual(self.body(result)['results'][0]['status'], 'success')
                self.assertEqual(ssh.table_write_calls, 1)
                self.assertEqual(ssh.tc_calls, expected_tc)

    async def test_stale_live_peers_prevent_false_success_and_table_flip(self):
        self.write_data(self.base_data(connections=[]))
        ssh = self.make_ssh()
        ssh.stale_live = True
        self.install_ssh(ssh)
        result = await self.post({
            'protocol': 'awg', 'action': 'disable', 'client_ids': [KEY_A],
        })
        item = self.body(result)['results'][0]
        self.assertEqual(item['status'], 'uncertain')
        self.assertEqual(item['code'], 'verification_failed')
        self.assertEqual(ssh.table_write_calls, 0)
        table = json.loads(ssh.files[TABLE_PATH])
        rows = {row['clientId']: row for row in table}
        self.assertTrue(rows[KEY_A]['userData']['enabled'])

    async def test_syncconf_failure_returns_uncertain_without_table_flip(self):
        self.write_data(self.base_data(connections=[]))
        ssh = self.make_ssh()
        ssh.fault = lambda command: (
            ('', 'synthetic failure', 1) if 'syncconf' in command else None)
        self.install_ssh(ssh)
        result = await self.post({
            'protocol': 'awg', 'action': 'disable', 'client_ids': [KEY_A, KEY_B],
        })
        payload = self.body(result)
        self.assertEqual(
            [(i['status'], i.get('code')) for i in payload['results']],
            [('uncertain', 'syncconf_failed'), ('uncertain', 'syncconf_failed')])
        self.assertEqual(ssh.syncconf_calls, 1)
        self.assertEqual(ssh.table_write_calls, 0)
        table = json.loads(ssh.files[TABLE_PATH])
        rows = {row['clientId']: row for row in table}
        self.assertTrue(rows[KEY_A]['userData']['enabled'])
        self.assertTrue(rows[KEY_B]['userData']['enabled'])


class BatchLifecycleTests(BatchBase):
    async def test_busy_lifecycle_keeps_original_http_code_and_retry_after(self):
        import asyncio
        self.write_data(self.base_data())
        ssh = self.make_ssh()
        self.install_ssh(ssh)
        lock = panel.peer_lifecycle_lock._mutation_locks.setdefault(
            asyncio.get_running_loop(), asyncio.Lock())
        await lock.acquire()
        try:
            with mock.patch.object(panel.peer_lifecycle_lock,
                                   'QUEUE_WAIT_SECONDS', 0.01):
                transport = httpx.ASGITransport(app=panel.app)
                async with httpx.AsyncClient(
                        transport=transport, base_url='http://testserver') as client:
                    response = await client.post(
                        '/api/servers/0/connections/batch',
                        json={'protocol': 'awg', 'action': 'disable',
                              'client_ids': [KEY_A, KEY_B]})
        finally:
            lock.release()
        self.assertEqual(response.status_code, 503, response.text)
        self.assertEqual(response.json()['code'], 'peer_lifecycle_busy')
        self.assertEqual(response.headers.get('retry-after'), '10')
        self.assertEqual(ssh.connected, 0)

    async def test_uncertain_fence_keeps_original_http_code(self):
        self.write_data(self.base_data())
        ssh = self.make_ssh()
        self.install_ssh(ssh)
        Path(self.data_file + '.lifecycle-uncertain.json').write_text(
            json.dumps({'version': 1, 'reason': 'synthetic'}), encoding='utf-8')
        transport = httpx.ASGITransport(app=panel.app)
        async with httpx.AsyncClient(
                transport=transport, base_url='http://testserver') as client:
            response = await client.post(
                '/api/servers/0/connections/batch',
                json={'protocol': 'awg', 'action': 'disable',
                      'client_ids': [KEY_A, KEY_B]})
        self.assertEqual(response.status_code, 503, response.text)
        self.assertEqual(response.json()['code'], 'peer_lifecycle_uncertain')
        self.assertEqual(ssh.connected, 0)

    async def test_lost_reply_during_syncconf_fences_and_never_claims_success(self):
        self.write_data(self.base_data())
        ssh = self.make_ssh()
        def fault(command):
            if 'syncconf' in command:
                raise TimeoutError('synthetic lost reply')
            return None
        ssh.fault = fault
        self.install_ssh(ssh)
        transport = httpx.ASGITransport(app=panel.app)
        async with httpx.AsyncClient(
                transport=transport, base_url='http://testserver') as client:
            response = await client.post(
                '/api/servers/0/connections/batch',
                json={'protocol': 'awg', 'action': 'disable',
                      'client_ids': [KEY_A, KEY_B]})
        self.assertEqual(response.status_code, 503, response.text)
        self.assertEqual(response.json()['code'], 'peer_lifecycle_uncertain')
        self.assertTrue(Path(
            self.data_file + '.lifecycle-uncertain.json').exists())
        self.assertEqual(ssh.syncconf_calls, 1)
        self.assertEqual(ssh.table_write_calls, 0)
        table = json.loads(ssh.files[TABLE_PATH])
        rows = {row['clientId']: row for row in table}
        self.assertTrue(rows[KEY_A]['userData']['enabled'])
        self.assertTrue(rows[KEY_B]['userData']['enabled'])
        self.assertNotIn('success', response.text)

    async def test_route_contract_validation_and_unsupported_without_ssh(self):
        self.write_data(self.base_data(protocols={'xray': {}}))
        with mock.patch.object(panel, 'get_ssh',
                                side_effect=AssertionError('SSH forbidden')):
            transport = httpx.ASGITransport(app=panel.app)
            async with httpx.AsyncClient(
                    transport=transport, base_url='http://testserver') as client:
                unsupported = await client.post(
                    '/api/servers/0/connections/batch',
                    json={'protocol': 'xray', 'action': 'delete',
                          'client_ids': [KEY_A]})
                too_many = await client.post(
                    '/api/servers/0/connections/batch',
                    json={'protocol': 'awg', 'action': 'delete',
                          'client_ids': [f'peer-{i}' for i in range(26)]})
                duplicate = await client.post(
                    '/api/servers/0/connections/batch',
                    json={'protocol': 'awg', 'action': 'delete',
                          'client_ids': [KEY_A, KEY_A]})
        self.assertEqual(unsupported.status_code, 400)
        self.assertEqual(unsupported.json()['code'], 'peer_batch_unsupported')
        self.assertEqual(too_many.status_code, 400)
        self.assertEqual(duplicate.status_code, 400)
