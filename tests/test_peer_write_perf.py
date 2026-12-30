"""Synthetic SSH round-trip, freshness and safety checks for AWG peer writes.
"""
import copy
import json
import re
import shlex
import unittest
import uuid

from managers.awg_manager import AWGManager, generate_wg_keypair
from managers.clients_table import save_clients_table


CONFIG_PATH = '/opt/amnezia/awg/awg0.conf'
TABLE_PATH = '/opt/amnezia/awg/clientsTable'
BWLIMITS_PATH = '/opt/amnezia/awg/bwlimits'
EXISTING = 'PEER_EXISTING_SYNTHETIC'
DEFAULT_CONFIG = (
    '[Interface]\n'
    'PrivateKey = synthetic-server-private\n'
    'Address = 10.8.1.1/24\n'
    'ListenPort = 55424\n'
    'DNS = 1.1.1.1\n'
    'MTU = 1376\n\n'
    '[Peer]\n'
    f'PublicKey = {EXISTING}\n'
    'PresharedKey = synthetic-existing-psk\n'
    'AllowedIPs = 10.8.1.3/32\n\n'
)


def existing_row(max_speed=5, enabled=True):
    data = {
        'clientName': 'test', 'clientPrivateKey': 'synthetic-existing-private',
        'clientIp': '10.8.1.3', 'psk': 'synthetic-existing-psk',
        'enabled': enabled,
    }
    if max_speed:
        data['maxSpeed'] = max_speed
    return {'clientId': EXISTING, 'userData': data}


def default_table(max_speed=5):
    return [existing_row(max_speed=max_speed)]


class SyntheticSSH:
    """In-memory container with the subset of commands used by peer writes."""

    def __init__(self, table=None, table_text=None, config=DEFAULT_CONFIG):
        self.host = 'example.test'
        self._awg_batch = None
        self.running = True
        self.calls = []
        self.uploads = {}
        self.upload_modes = []
        self.virtual_modes = {}
        self.files = {CONFIG_PATH: config}
        if table_text is not None:
            self.files[TABLE_PATH] = table_text
        else:
            self.files[TABLE_PATH] = json.dumps(
                default_table() if table is None else table, indent=2)
        self.table_reads = 0
        self.tc_calls = 0
        self.syncconf_calls = 0
        self.staging_counter = 0
        self.created_staging = set()
        self.created_staging_all = []
        self.removed_paths = []
        self.fail_syncconf = False
        self.fail_tc = False
        self.fail_upload = False
        self.fail_setup = None
        self.fail_setup_prints_directory = False
        self.fail_commit = None

    def run_command(self, command, timeout=60, _retried=False, stdin_input=None):
        self.calls.append(command)
        return self._dispatch(command)

    def run_sudo_command(self, command, timeout=60):
        self.calls.append(command)
        return self._dispatch(command)

    def upload_file(self, content, remote_path):
        self.calls.append('SFTP upload ' + remote_path)
        if self.fail_upload:
            raise TimeoutError('synthetic upload timeout')
        self.upload_modes.append((remote_path, self.virtual_modes.get(remote_path)))
        self.uploads[remote_path] = content

    def docker_container_state(self, name):
        return (True, self.running)

    def _dispatch(self, cmd):
        container = 'amnezia-awg'
        prefix = 'docker exec -i ' + container + ' '
        if cmd.startswith("docker exec -i " + container + " sh -c 'for p in "):
            return CONFIG_PATH + '\n', '', 0
        if cmd.startswith(prefix + 'cat ' + CONFIG_PATH):
            return self.files.get(CONFIG_PATH, ''), '', 0
        if cmd.startswith(prefix + 'cat ' + TABLE_PATH):
            self.table_reads += 1
            return self.files.get(TABLE_PATH, ''), '', 0
        if cmd.startswith(prefix + 'cat /opt/amnezia/awg/wireguard_server_public_key.key'):
            return 'SYNTHETIC_SERVER_PUBLIC_KEY=', '', 0
        if cmd.startswith(prefix + 'cat /opt/amnezia/awg/wireguard_psk.key'):
            return 'SYNTHETIC_SERVER_PSK=', '', 0
        if cmd.startswith(prefix + 'cat ' + BWLIMITS_PATH):
            if BWLIMITS_PATH in self.files:
                return self.files[BWLIMITS_PATH], '', 0
            return '', 'No such file or directory', 1
        if 'syncconf' in cmd:
            if self.fail_syncconf:
                return '', 'synthetic syncconf failure', 1
            self.syncconf_calls += 1
            return '', '', 0
        if (cmd.startswith(prefix + 'awg show ') or
                cmd.startswith('docker exec ' + container + ' awg show ') or
                cmd.startswith(prefix + 'wg show ') or
                cmd.startswith('docker exec ' + container + ' wg show ')):
            return self.files.get(CONFIG_PATH, ''), '', 0
        if cmd.startswith(prefix + 'cp '):
            return '', '', 0
        # Previous implementation (kept so the same measurement script can
        # also run against a baseline tree): chmod inside command substitution.
        if cmd.startswith('chmod 600 -- "$('):
            match = re.search(r"mkdir -m 700 -- '?([^'&\s]+)'?", cmd)
            if not match:
                return '', 'synthetic malformed setup', 1
            directory = match.group(1)
            self.virtual_modes[directory] = 0o700
            self.virtual_modes[directory + '/clientsTable'] = 0o600
            return '', '', 0
        if cmd.startswith('rm -rf -- /tmp/amnezia-clients.'):
            path = cmd.split('-- ', 1)[1].strip()
            self.removed_paths.append(path)
            self.created_staging.discard(path)
            for key in list(self.virtual_modes):
                if key == path or key.startswith(path + '/'):
                    self.virtual_modes.pop(key, None)
            return '', '', 0
        if cmd.startswith('mktemp -d /tmp/amnezia-clients.'):
            if self.fail_setup is not None:
                code, err = self.fail_setup
                if self.fail_setup_prints_directory:
                    self.staging_counter += 1
                    directory = '/tmp/amnezia-clients.synthetic' + str(self.staging_counter)
                    self.created_staging.add(directory)
                    self.created_staging_all.append(directory)
                    return directory + '\n', err, code
                return '', err, code
            self.staging_counter += 1
            directory = '/tmp/amnezia-clients.synthetic' + str(self.staging_counter)
            self.created_staging.add(directory)
            self.created_staging_all.append(directory)
            self.virtual_modes[directory] = 0o700
            if 'clientsTable' in cmd:
                self.virtual_modes[directory + '/clientsTable'] = 0o600
            return directory + '\n', '', 0
        if cmd.startswith('chmod 600 -- /tmp/amnezia-clients.'):
            path = cmd.split('-- ', 1)[1].strip()
            self.virtual_modes[path] = 0o600
            return '', '', 0
        if cmd.startswith(prefix + 'rm -f -- '):
            path = shlex.split(cmd)[-1]
            self.files.pop(path, None)
            return '', '', 0
        if cmd.startswith('rm -f /tmp/'):
            return '', '', 0
        if 'sh -c' in cmd and 'set -eu' in cmd:
            if self.fail_commit is not None:
                code, err = self.fail_commit
                return '', err, code
            script = shlex.split(cmd)[-1]
            for source, target in re.findall(r'cp -p -- (\S+) (\S+)', script):
                source = source.strip("'")
                target = target.strip("'")
                if source in self.files:
                    self.files[target] = self.files[source]
            for source, target in re.findall(r'mv -f -- (\S+) (\S+)', script):
                source = source.strip("'")
                target = target.strip("'")
                if source in self.files:
                    self.files[target] = self.files.pop(source)
            return '', '', 0
        if cmd.startswith('docker cp '):
            tokens = shlex.split(cmd)
            if len(tokens) >= 4:
                if tokens[2] == '--':
                    source, target = tokens[3], tokens[4]
                else:
                    source, target = tokens[2], tokens[3]
                if ':' in target:
                    destination = target.split(':', 1)[1]
                    if source in self.uploads:
                        self.files[destination] = self.uploads[source]
            if '/tmp/_amnz_tc.sh' in cmd and 'bash /tmp/_amnz_tc.sh' in cmd:
                self.tc_calls += 1
                if self.fail_tc:
                    return '', 'synthetic tc failure', 1
            return '', '', 0
        return '', '', 0

    def table(self):
        return json.loads(self.files[TABLE_PATH])

    def table_json(self):
        return self.files[TABLE_PATH]


class ClientsTableSaveTests(unittest.TestCase):
    def test_staging_is_0600_before_upload_and_success_uses_five_calls(self):
        ssh = SyntheticSSH()
        old = ssh.table()
        updated = copy.deepcopy(old)
        updated[0]['userData']['clientName'] = 'renamed'
        save_clients_table(ssh, 'amnezia-awg', TABLE_PATH, updated)

        self.assertEqual(len(ssh.calls), 5)
        setup = ssh.calls[0]
        self.assertTrue(setup.startswith('mktemp -d /tmp/amnezia-clients.'))
        self.assertIn('umask 077', setup)
        self.assertIn(': > "$d/clientsTable"', setup)
        self.assertNotIn('chmod 600 -- "$(', setup)
        staging = [mode for path, mode in ssh.upload_modes
                   if path.endswith('/clientsTable')]
        self.assertEqual(staging, [0o600])
        self.assertEqual(ssh.table(), updated)
        self.assertEqual(
            json.loads(ssh.files[TABLE_PATH + '.panel-backup']), old)
        self.assertEqual(
            [path for path in ssh.files if '.clientsTable.' in path], [])
        self.assertEqual(ssh.virtual_modes, {})
        self.assertNotIn('synthetic-existing-private', '\n'.join(ssh.calls))
        self.assertNotIn('synthetic-existing-psk', '\n'.join(ssh.calls))

    def test_setup_failure_aborts_before_upload_without_leaking_stderr(self):
        ssh = SyntheticSSH()
        ssh.fail_setup = (1, 'synthetic private stderr marker')
        with self.assertRaises(RuntimeError) as ctx:
            save_clients_table(ssh, 'amnezia-awg', TABLE_PATH, [])
        message = str(ctx.exception)
        self.assertIn('exit 1', message)
        self.assertNotIn('synthetic private stderr marker', message)
        self.assertFalse([c for c in ssh.calls if c.startswith('SFTP upload')])
        self.assertEqual(len(ssh.table()), 1)
        self.assertEqual(ssh.removed_paths, [])

    def test_setup_failure_after_mkdir_cleans_only_its_own_directory(self):
        ssh = SyntheticSSH()
        ssh.fail_setup = (1, 'synthetic touch failure')
        ssh.fail_setup_prints_directory = True
        own = '/tmp/amnezia-clients.synthetic1'
        with self.assertRaises(RuntimeError) as ctx:
            save_clients_table(ssh, 'amnezia-awg', TABLE_PATH, [])
        self.assertEqual(ssh.removed_paths, [own])
        self.assertEqual(ssh.created_staging_all, [own])
        self.assertEqual(ssh.created_staging, set())
        self.assertNotIn('synthetic touch failure', str(ctx.exception))
        self.assertFalse([c for c in ssh.calls if c.startswith('SFTP upload')])

    def test_commit_failure_keeps_live_table_and_reports_code(self):
        ssh = SyntheticSSH()
        before = ssh.table_json()
        ssh.fail_commit = (37, 'synthetic commit stderr')
        with self.assertRaises(RuntimeError) as ctx:
            save_clients_table(ssh, 'amnezia-awg', TABLE_PATH, [])
        message = str(ctx.exception)
        self.assertIn('Could not confirm clientsTable commit', message)
        self.assertIn('exit 37', message)
        self.assertNotIn('synthetic commit stderr', message)
        self.assertEqual(ssh.table_json(), before)

    def test_uncertain_ssh_result_is_explicit_in_error(self):
        ssh = SyntheticSSH()
        before = ssh.table_json()
        ssh.fail_commit = (-1, 'remote exit status was not received')
        with self.assertRaises(RuntimeError) as ctx:
            save_clients_table(ssh, 'amnezia-awg', TABLE_PATH, [])
        message = str(ctx.exception)
        self.assertIn('Could not confirm clientsTable commit', message)
        self.assertIn('SSH result unknown', message)
        self.assertIn('exit -1', message)
        self.assertNotIn('remote exit status was not received', message)
        self.assertEqual(ssh.table_json(), before)
        self.assertNotIn('synthetic-existing-private', '\n'.join(ssh.calls))


class AwgPeerWriteTests(unittest.TestCase):
    def prepare(self, ssh, op_id=None):
        manager = AWGManager(ssh)
        private, public = generate_wg_keypair()
        op_id = op_id or str(uuid.uuid4())
        result = manager.prepare_client(
            'awg', op_id, 'test', private, public, '203.0.113.9', '55424')
        return manager, result, private, public

    def test_prepare_reuses_local_table_for_reservations_and_skips_tc_when_unlimited(self):
        ssh = SyntheticSSH(table=[])
        manager, result, _, public = self.prepare(ssh)
        self.assertEqual(result['client_id'], public)
        self.assertEqual(ssh.table_reads, 1)
        self.assertEqual(ssh.tc_calls, 0)
        self.assertFalse([c for c in ssh.calls if '_amnz_bwlimits' in c])
        row = next(c for c in ssh.table() if c['clientId'] == public)
        self.assertFalse(row['userData']['enabled'])
        self.assertEqual(row['userData']['clientIp'], '10.8.1.2')

    def test_prepare_keeps_tc_when_active_limits_exist(self):
        ssh = SyntheticSSH(table=default_table(max_speed=5))
        self.prepare(ssh)
        self.assertEqual(ssh.table_reads, 1)
        self.assertEqual(ssh.tc_calls, 1)

    def test_prepare_then_toggle_enable_reads_fresh_table_each_mutation(self):
        ssh = SyntheticSSH(table=[])
        manager, prepared, _, public = self.prepare(ssh)
        self.assertFalse(manager.peer_is_active('awg', public))
        manager.toggle_client('awg', public, True)
        self.assertEqual(ssh.table_reads, 2)
        self.assertEqual(ssh.tc_calls, 0)
        self.assertEqual(ssh.syncconf_calls, 1)
        row = next(c for c in ssh.table() if c['clientId'] == public)
        self.assertTrue(row['userData']['enabled'])
        self.assertIn(public, ssh.files[CONFIG_PATH])

    def test_external_table_change_between_mutations_is_preserved(self):
        ssh = SyntheticSSH(table=[])
        _, _, _, public = self.prepare(ssh)
        external = ssh.table()
        external.append({'clientId': 'PEER_EXTERNAL_SYNTHETIC', 'userData': {
            'clientName': 'test-external', 'clientPrivateKey': 'synthetic-external-private',
            'clientIp': '10.8.1.9', 'psk': 'synthetic-external-psk', 'enabled': True}})
        ssh.files[TABLE_PATH] = json.dumps(external, indent=2)
        AWGManager(ssh).toggle_client('awg', public, True)
        ids = {row['clientId'] for row in ssh.table()}
        self.assertEqual(ids, {public, 'PEER_EXTERNAL_SYNTHETIC'})
        self.assertEqual(ssh.table_reads, 2)

    def test_add_client_reads_table_once_and_skips_tc_when_unlimited(self):
        ssh = SyntheticSSH(table=[])
        manager = AWGManager(ssh)
        result = manager.add_client(
            'awg', 'test', '203.0.113.9', 55424, public_port=55424)
        self.assertTrue(result['client_id'])
        self.assertEqual(ssh.table_reads, 1)
        self.assertEqual(ssh.tc_calls, 0)
        self.assertEqual(ssh.syncconf_calls, 1)
        self.assertIn(result['client_id'], ssh.files[CONFIG_PATH])
        self.assertLessEqual(len(ssh.calls), 15)

    def test_add_client_keeps_tc_when_active_limits_exist(self):
        ssh = SyntheticSSH(table=default_table(max_speed=5))
        manager = AWGManager(ssh)
        result = manager.add_client(
            'awg', 'test', '203.0.113.9', 55424, public_port=55424)
        self.assertTrue(result['client_id'])
        self.assertEqual(ssh.table_reads, 1)
        self.assertEqual(ssh.tc_calls, 1)
        self.assertEqual(ssh.syncconf_calls, 1)
        self.assertIn('10.8.1.3 - 5', ssh.files[BWLIMITS_PATH])

    def test_add_client_syncconf_failure_does_not_save_table(self):
        ssh = SyntheticSSH(table=[])
        ssh.fail_syncconf = True
        before = ssh.table_json()
        with self.assertRaisesRegex(RuntimeError, 'syncconf failed.*exit 1'):
            AWGManager(ssh).add_client(
                'awg', 'test', '203.0.113.9', 55424, public_port=55424)
        self.assertEqual(ssh.table_json(), before)
        self.assertEqual(ssh.tc_calls, 0)

    def test_save_config_without_active_limits_skips_tc(self):
        ssh = SyntheticSSH(table=default_table(max_speed=0))
        manager = AWGManager(ssh)
        calls = []
        original = manager._save_clients_table

        def recording(*args, **kwargs):
            calls.append((args, kwargs))
            return original(*args, **kwargs)

        manager._save_clients_table = recording
        config = ('[Interface]\nAddress = 10.8.1.2/32\n'
                  'DNS = 1.1.1.1\nMTU = 1376\n')
        result = manager.save_client_config('awg', EXISTING, config)
        self.assertEqual(result, {'status': 'success'})
        self.assertEqual(len(calls), 1)
        self.assertIs(calls[0][1].get('apply_bw_limits'), False)
        self.assertEqual(ssh.table_reads, 1)
        self.assertEqual(ssh.tc_calls, 0)

    def test_save_config_with_active_limits_reapplies_tc(self):
        ssh = SyntheticSSH(table=default_table(max_speed=5))
        manager = AWGManager(ssh)
        result = manager.save_client_config(
            'awg', EXISTING, '[Interface]\nAddress = 10.8.1.3/32\nMTU = 1376\n')
        self.assertEqual(result, {'status': 'success'})
        self.assertEqual(ssh.table_reads, 1)
        self.assertEqual(ssh.tc_calls, 1)
        self.assertIn('10.8.1.3 - 5', ssh.files[BWLIMITS_PATH])

    def test_rename_without_speed_change_skips_tc_but_speed_change_applies(self):
        ssh = SyntheticSSH()
        manager = AWGManager(ssh)
        first = manager.rename_client('awg', EXISTING, 'test-renamed')
        self.assertEqual(first['status'], 'success')
        self.assertFalse(first['limits_applied'])
        self.assertEqual(ssh.tc_calls, 0)
        second = manager.rename_client(
            'awg', EXISTING, 'test-renamed', max_speed=30)
        self.assertEqual(second['status'], 'success')
        self.assertTrue(second['limits_applied'])
        self.assertEqual(ssh.tc_calls, 1)

    def test_set_speed_limit_retry_with_same_value_reapplies_tc(self):
        ssh = SyntheticSSH(table=default_table(max_speed=0))
        ssh.fail_tc = True
        manager = AWGManager(ssh)
        with self.assertRaisesRegex(RuntimeError, 'Speed limit was not applied'):
            manager.set_speed_limit('awg', EXISTING, 20)
        self.assertEqual(ssh.tc_calls, 1)
        self.assertEqual(ssh.table()[0]['userData']['maxSpeed'], 20)
        ssh.fail_tc = False
        result = AWGManager(ssh).set_speed_limit('awg', EXISTING, 20)
        self.assertEqual(result, {'status': 'success', 'max_speed': 20.0})
        self.assertEqual(ssh.tc_calls, 2)
        self.assertEqual(ssh.table()[0]['userData']['maxSpeed'], 20)

    def test_legacy_dict_table_keeps_keys_and_skips_unchanged_tc(self):
        legacy = {
            'PEER_LEGACY_SYNTHETIC': {
                'clientName': 'test-legacy', 'clientPrivateKey': 'synthetic-legacy-private',
                'clientIp': '10.8.1.2', 'psk': 'synthetic-legacy-psk',
                'enabled': True, 'maxSpeed': 10,
            },
        }
        ssh = SyntheticSSH(table_text=json.dumps(legacy))
        manager = AWGManager(ssh)
        result = manager.rename_client('awg', 'PEER_LEGACY_SYNTHETIC', 'test-new')
        self.assertEqual(result['status'], 'success')
        self.assertEqual(ssh.tc_calls, 0)
        saved = ssh.table()
        self.assertIsInstance(saved, list)
        self.assertEqual(saved[0]['clientId'], 'PEER_LEGACY_SYNTHETIC')
        self.assertEqual(saved[0]['userData']['clientPrivateKey'],
                         'synthetic-legacy-private')
        self.assertEqual(saved[0]['userData']['maxSpeed'], 10)
        self.assertEqual(saved[0]['userData']['clientName'], 'test-new')

    def test_enable_restoring_missing_ip_applies_changed_tc_rules(self):
        table = [{
            'clientId': 'PEER_RESTORE_SYNTHETIC',
            'userData': {
                'clientName': 'test-restore', 'clientPrivateKey': 'synthetic-restore-private',
                'psk': 'synthetic-restore-psk', 'enabled': False, 'maxSpeed': 20,
            },
        }]
        ssh = SyntheticSSH(table=table)
        manager = AWGManager(ssh)
        manager.toggle_client('awg', 'PEER_RESTORE_SYNTHETIC', True)
        self.assertEqual(ssh.tc_calls, 1)
        self.assertEqual(ssh.syncconf_calls, 1)
        row = ssh.table()[0]
        self.assertTrue(row['userData']['enabled'])
        self.assertEqual(row['userData']['clientIp'], '10.8.1.2')
        self.assertIn('10.8.1.2 - 20', ssh.files[BWLIMITS_PATH])

    def test_failed_syncconf_keeps_table_and_next_write_reads_remote(self):
        table = [{
            'clientId': 'PEER_SYNC_SYNTHETIC',
            'userData': {
                'clientName': 'test-sync', 'clientPrivateKey': 'synthetic-sync-private',
                'clientIp': '10.8.1.2', 'psk': 'synthetic-sync-psk',
                'enabled': True, 'maxSpeed': 20,
            },
        }]
        ssh = SyntheticSSH(
            table=table,
            config=DEFAULT_CONFIG.replace('10.8.1.3/32', '10.8.1.2/32'))
        before = ssh.table_json()
        ssh.fail_syncconf = True
        manager = AWGManager(ssh)
        with self.assertRaisesRegex(RuntimeError, 'syncconf failed'):
            manager.toggle_client('awg', 'PEER_SYNC_SYNTHETIC', False)
        self.assertEqual(ssh.table_json(), before)
        self.assertEqual(ssh.tc_calls, 0)
        ssh.fail_syncconf = False
        result = AWGManager(ssh).rename_client(
            'awg', 'PEER_SYNC_SYNTHETIC', 'test-sync-renamed')
        self.assertEqual(result['status'], 'success')
        self.assertEqual(ssh.table_reads, 2)


def measure_peer_operations():
    """Call counts for synthetic creation/edit flows (used in reports)."""
    results = {}

    def record(name, ssh, run):
        run()
        results[name] = {
            'calls': len(ssh.calls),
            'table_reads': ssh.table_reads,
            'tc_applies': ssh.tc_calls,
            'syncconf': ssh.syncconf_calls,
        }

    def prepare_toggle(table):
        ssh = SyntheticSSH(table=table)
        manager = AWGManager(ssh)
        private, public = generate_wg_keypair()
        op_id = str(uuid.uuid4())
        manager.prepare_client('awg', op_id, 'test', private, public,
                                '203.0.113.9', '55424')
        manager.toggle_client('awg', public, True)
        return ssh

    for label, table in (
            ('add_client_unlimited', []),
            ('add_client_active_limits', default_table(max_speed=5))):
        ssh = SyntheticSSH(table=table)
        record(label, ssh, lambda ssh=ssh: AWGManager(ssh).add_client(
            'awg', 'test', '203.0.113.9', 55424, public_port=55424))

    prepare_ssh = prepare_toggle([])
    results['prepare_toggle_create_unlimited'] = {
        'calls': len(prepare_ssh.calls), 'table_reads': prepare_ssh.table_reads,
        'tc_applies': prepare_ssh.tc_calls, 'syncconf': prepare_ssh.syncconf_calls}
    prepare_limited = prepare_toggle(default_table(max_speed=5))
    results['prepare_toggle_active_limits'] = {
        'calls': len(prepare_limited.calls), 'table_reads': prepare_limited.table_reads,
        'tc_applies': prepare_limited.tc_calls, 'syncconf': prepare_limited.syncconf_calls}

    for label, table in (
            ('save_config_unlimited', default_table(max_speed=0)),
            ('save_config_active_limits', default_table(max_speed=5))):
        ssh = SyntheticSSH(table=table)
        record(label, ssh, lambda ssh=ssh: AWGManager(ssh).save_client_config(
            'awg', EXISTING, '[Interface]\nAddress = 10.8.1.2/32\nMTU = 1376\n'))

    for label, kwargs in (
            ('rename_no_speed', {}),
            ('rename_speed', {'max_speed': 30})):
        ssh = SyntheticSSH()
        record(label, ssh, lambda ssh=ssh, kw=kwargs: AWGManager(ssh).rename_client(
            'awg', EXISTING, 'test-renamed', **kw))

    return results


if __name__ == '__main__':
    unittest.main()
