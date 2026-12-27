"""Cloudflare WARP egress through NaiveProxy's sing-box core."""

import base64
import copy
import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import warp_service as ws
from managers import singbox_warp
from managers.naive_manager import NaiveManager
from managers.backup_manager import BackupManager
from warp_runtime import WARP_CONSUMER_BASES, WarpRuntime


PRIVATE_KEY = base64.b64encode(bytes(range(33, 65))).decode()
PEER_KEY = 'bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo='
DEVICE_ID = '1e5d7e68-1234-4abc-9def-0123456789ab'
ACCOUNT = ("access_token = 'token'\n"
           f"device_id = '{DEVICE_ID}'\n"
           f"private_key = '{PRIVATE_KEY}'\n")
PROFILE = ('[Interface]\n'
           f'PrivateKey = {PRIVATE_KEY}\n'
           'Address = 172.16.0.2/32\n'
           'MTU = 1280\n'
           '[Peer]\n'
           f'PublicKey = {PEER_KEY}\n'
           'AllowedIPs = 0.0.0.0/0\n'
           'Endpoint = engage.cloudflareclient.com:2408\n')
COMMON = ws.warp_outbound(ws.sanitize_warp_profile(PROFILE), ACCOUNT)
OUTBOUND = singbox_warp.warp_outbound(COMMON)


def state():
    return {
        'version': 1,
        'domain': 'vpn.example.com',
        'email': 'admin@example.com',
        'port': 443,
        'bootstrap_password': 'bootstrap-secret',
        'stats_direction_version': 2,
        'clients': {},
    }


def plain_config():
    return NaiveManager(FakeSSH())._build_singbox_config(state())


def bound_config():
    return singbox_warp.apply_warp_binding(
        plain_config(), copy.deepcopy(OUTBOUND))


class FakeSSH:
    host = 'server.example'

    def __init__(self, files=None):
        self.files = dict(files or {})
        self.commands = []
        self.scripts = []

    def run_sudo_command(self, command, timeout=None):
        self.commands.append(command)
        if command.startswith('docker exec') and ' cat ' in command:
            return '', 'not mounted', 1
        if command.startswith('cat '):
            path = command.split('cat ', 1)[1].split(' ', 1)[0].strip("'\"")
            if path in self.files:
                return self.files[path], '', 0
            return '', 'No such file', 1
        if 'StatsService/QueryStats' in command:
            return json.dumps({'stat': []}), '', 0
        return '', '', 0

    def run_sudo_script(self, script, timeout=None):
        self.scripts.append(script)
        return '', '', 0

    def upload_file_sudo(self, content, path, mode=None):
        self.files[path] = content

    def docker_container_state(self, name):
        return True, True

    def docker_ps_invalidate(self):
        pass


class SingboxOutboundTests(unittest.TestCase):
    def test_identity_becomes_a_native_wireguard_endpoint(self):
        self.assertEqual(OUTBOUND, {
            'type': 'wireguard',
            'tag': 'warp-out',
            'address': ['172.16.0.2/32'],
            'private_key': PRIVATE_KEY,
            'peers': [{
                'address': 'engage.cloudflareclient.com',
                'port': 2408,
                'public_key': PEER_KEY,
                'allowed_ips': ['0.0.0.0/0'],
                'persistent_keepalive_interval': 25,
            }],
            'mtu': 1280,
            'domain_resolver': {
                'server': 'warp-endpoint-dns',
                'strategy': 'ipv4_only',
            },
        })
        self.assertNotIn('settings', OUTBOUND)
        self.assertNotIn('streamSettings', OUTBOUND)
        self.assertNotIn('server', OUTBOUND)

    def test_registration_reserved_bytes_are_preserved(self):
        client_id = base64.b64encode(bytes([1, 165, 214])).decode()
        common = ws.warp_outbound(
            ws.sanitize_warp_profile(PROFILE), ACCOUNT, client_id)
        endpoint = singbox_warp.warp_outbound(common)
        self.assertEqual(endpoint['peers'][0]['reserved'], [1, 165, 214])

    def test_singbox_binary_and_curl_are_in_the_core_image(self):
        manager = NaiveManager(FakeSSH())
        manager._build_core_image()
        dockerfile = manager.ssh.files[manager.DOCKERFILE_PATH]
        self.assertIn('ca-certificates curl nftables', dockerfile)


class SingboxBindingTests(unittest.TestCase):
    def test_binding_is_fail_closed_and_preserves_reject_rules(self):
        config = plain_config()
        direct = {'inbound': ['naive-in'], 'ip_is_private': True,
                  'action': 'route', 'outbound': 'direct'}
        reject = {'inbound': ['naive-in'], 'port': [25], 'action': 'reject'}
        config['route'] = {'rules': [direct, reject]}
        original = copy.deepcopy(config)

        singbox_warp.apply_warp_binding(config, copy.deepcopy(OUTBOUND))
        self.assertEqual(config['endpoints'][0], OUTBOUND)
        self.assertFalse(any(ws.is_warp_outbound(item)
                             for item in config['outbounds']))
        self.assertEqual(config['inbounds'][-1], {
            'type': 'http', 'tag': 'warp-probe', 'listen': '127.0.0.1',
            'listen_port': 10809, 'users': [],
        })
        rules = config['route']['rules']
        self.assertIs(rules[0], reject)
        naive_rule = next(rule for rule in rules
                          if rule.get('inbound') == ['naive-in']
                          and rule.get('outbound') == 'warp-out')
        self.assertLess(rules.index(naive_rule), rules.index(direct))
        # The original reject remains behind too, so unbind restores the exact
        # operator configuration rather than a reconstructed approximation.
        self.assertEqual(rules[-1], reject)

        singbox_warp.remove_warp_binding(config)
        self.assertEqual(config, original)

    def test_client_dns_uses_warp_without_an_endpoint_resolution_loop(self):
        config = plain_config()
        original_dns = {
            'servers': [{'type': 'local', 'tag': 'operator-dns'}],
            'rules': [{'domain': ['internal.example'], 'action': 'route',
                       'server': 'operator-dns'}],
        }
        config['dns'] = copy.deepcopy(original_dns)
        singbox_warp.apply_warp_binding(config, copy.deepcopy(OUTBOUND))
        self.assertEqual(config['dns']['servers'][0], {
            'type': 'https', 'tag': 'warp-dns', 'server': '1.1.1.1',
            'server_port': 443, 'path': '/dns-query', 'detour': 'warp-out',
        })
        self.assertEqual(config['dns']['servers'][1], {
            'type': 'local', 'tag': 'warp-endpoint-dns',
        })
        self.assertEqual(config['endpoints'][0]['domain_resolver'], {
            'server': 'warp-endpoint-dns', 'strategy': 'ipv4_only',
        })
        self.assertEqual(config['dns']['rules'][0], {
            'action': 'route', 'server': 'warp-dns',
        })
        singbox_warp.remove_warp_binding(config)
        self.assertEqual(config['dns'], original_dns)

    def test_repeated_binding_is_idempotent(self):
        config = plain_config()
        config['route'] = {'rules': [
            {'port': [25], 'action': 'reject'},
            {'ip_is_private': True, 'action': 'route', 'outbound': 'direct'},
            {'inbound': ['naive-in'], 'port': [587], 'action': 'reject'},
        ]}
        singbox_warp.apply_warp_binding(config, copy.deepcopy(OUTBOUND))
        once = copy.deepcopy(config)
        singbox_warp.apply_warp_binding(config, copy.deepcopy(OUTBOUND))
        self.assertEqual(config, once)
        singbox_warp.remove_warp_binding(config)
        self.assertEqual(config['route']['rules'], [
            {'port': [25], 'action': 'reject'},
            {'ip_is_private': True, 'action': 'route', 'outbound': 'direct'},
            {'inbound': ['naive-in'], 'port': [587], 'action': 'reject'},
        ])

    def test_unbind_without_a_binding_changes_nothing(self):
        config = plain_config()
        before = copy.deepcopy(config)
        self.assertFalse(singbox_warp.remove_warp_binding(config))
        # An absent route key may be initialized, but no user-facing field is
        # otherwise rewritten.
        self.assertEqual(config.get('inbounds'), before['inbounds'])
        self.assertEqual(config.get('outbounds'), before['outbounds'])


class NaiveManagerWarpTests(unittest.TestCase):
    def test_manager_builds_outbound_from_private_identity_files(self):
        manager = NaiveManager(FakeSSH({
            f'{NaiveManager.BASE_DIR}/warp/account.toml': ACCOUNT,
            f'{NaiveManager.BASE_DIR}/warp/warp0.conf': PROFILE,
        }))
        self.assertEqual(manager.warp_outbound(), OUTBOUND)

    def test_bind_writes_singbox_schema_and_unbind_restores_direct(self):
        original = plain_config()
        ssh = FakeSSH({
            NaiveManager.CONFIG_PATH: json.dumps(original),
            f'{NaiveManager.BASE_DIR}/warp/account.toml': ACCOUNT,
            f'{NaiveManager.BASE_DIR}/warp/warp0.conf': PROFILE,
        })
        manager = NaiveManager(ssh)
        writes = []

        def write(config, restart=True):
            writes.append(copy.deepcopy(config))
            ssh.files[NaiveManager.CONFIG_PATH] = json.dumps(config)

        with mock.patch.object(manager, '_write_server_json', side_effect=write):
            manager.warp_bind()
            self.assertTrue(ws.config_warp_bound(writes[-1]))
            self.assertEqual(writes[-1]['endpoints'][0]['type'], 'wireguard')
            self.assertFalse(any(ws.is_warp_outbound(item)
                                 for item in writes[-1]['outbounds']))
            manager.warp_unbind()
            self.assertEqual(writes[-1], original)

    def test_user_state_regeneration_keeps_live_warp(self):
        ssh = FakeSSH({
            NaiveManager.CONFIG_PATH: json.dumps(bound_config()),
            NaiveManager.STATE_PATH: json.dumps(state()),
        })
        manager = NaiveManager(ssh)
        with mock.patch.object(manager, '_validate_core_config'), \
                mock.patch.object(manager, '_restart_core'):
            manager._apply_state(state(), restart=True)
        config = json.loads(ssh.files[NaiveManager.CONFIG_PATH])
        self.assertTrue(ws.config_warp_managed(config))
        self.assertEqual(config['endpoints'][0], OUTBOUND)
        self.assertTrue(any(rule.get('outbound') == 'warp-out'
                            for rule in config['route']['rules']))

    def test_advanced_editor_cannot_silently_drop_warp(self):
        live = bound_config()
        candidate = plain_config()
        candidate['log']['level'] = 'info'
        ssh = FakeSSH({
            NaiveManager.CONFIG_PATH: json.dumps(live),
            NaiveManager.STATE_PATH: json.dumps(state()),
            f'{NaiveManager.BASE_DIR}/warp/account.toml': ACCOUNT,
            f'{NaiveManager.BASE_DIR}/warp/warp0.conf': PROFILE,
        })
        manager = NaiveManager(ssh)
        with mock.patch.object(manager, '_validate_core_config'), \
                mock.patch.object(manager, '_restart_core'):
            manager.save_server_config(config_text=json.dumps(candidate))
        saved = json.loads(ssh.files[NaiveManager.CONFIG_PATH])
        self.assertTrue(ws.config_warp_managed(saved))
        self.assertEqual(saved['log']['level'], 'info')

    def test_failed_identity_proof_does_not_touch_live_config(self):
        manager = NaiveManager(FakeSSH({
            NaiveManager.CONFIG_PATH: json.dumps(plain_config())}))
        with mock.patch.object(manager, '_prove', return_value={
                'ok': False, 'ip': '', 'ran': True, 'detail': 'no handshake'}), \
                mock.patch.object(manager, 'warp_client_id', return_value=''), \
                mock.patch.object(manager, '_write_server_json') as write:
            proof = manager.warp_prove_identity(copy.deepcopy(OUTBOUND))
        self.assertFalse(proof['ok'])
        write.assert_not_called()

    def test_identity_fallback_updates_reserved_bytes_inside_the_peer(self):
        manager = NaiveManager(FakeSSH())
        endpoint = copy.deepcopy(OUTBOUND)
        endpoint['peers'][0]['reserved'] = [1, 165, 214]
        other, required = manager._other_bytes(endpoint)
        self.assertFalse(required)
        self.assertNotIn('reserved', other['peers'][0])
        self.assertEqual(endpoint['peers'][0]['reserved'], [1, 165, 214])

        client_id = base64.b64encode(bytes([1, 165, 214])).decode()
        manager.warp_client_id = mock.Mock(return_value=client_id)
        other, required = manager._other_bytes(OUTBOUND)
        self.assertTrue(required)
        self.assertEqual(other['peers'][0]['reserved'], [1, 165, 214])

    def test_throwaway_proof_uses_singbox_and_private_heredoc(self):
        ssh = FakeSSH()
        manager = NaiveManager(ssh)
        proof = manager._prove(copy.deepcopy(OUTBOUND), timeout=1)
        self.assertFalse(proof['ok'])
        self.assertFalse(proof['ran'])
        script = ssh.scripts[0]
        self.assertIn('/usr/local/bin/sing-box run', script)
        self.assertIn('--network container:amnezia-naive', script)
        self.assertIn("<<'__WARP_PROBE_CONFIG__'", script)
        self.assertIn('warp-probe', script)
        self.assertNotIn('private_key=', script.split('<<', 1)[0])

    def test_core_container_mounts_identity_directory_at_the_host_path(self):
        manager = NaiveManager(FakeSSH())
        manager._start_containers(443)
        core = next(command for command in manager.ssh.commands
                    if 'docker run -d' in command
                    and '--name amnezia-naive ' in command)
        self.assertIn('-v /opt/amnezia/naive:/opt/amnezia/naive ', core)


class NaiveBackupTests(unittest.TestCase):
    def test_restore_detection_reads_naive_config(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'naive.tar.gz'
            payload = json.dumps(bound_config()).encode()
            with tarfile.open(path, 'w:gz') as archive:
                info = tarfile.TarInfo('host/opt/amnezia/naive/config.json')
                info.size = len(payload)
                archive.addfile(info, io.BytesIO(payload))
            self.assertTrue(BackupManager._archive_warp_bound(str(path)))


class RuntimeIntegrationTests(unittest.TestCase):
    def test_naive_is_a_warp_consumer(self):
        self.assertIn('naive', WARP_CONSUMER_BASES)

    def test_runtime_uses_the_core_manager_factory_for_naive(self):
        sentinel = object()
        runtime = WarpRuntime(
            load_data=lambda: {}, save_data=lambda data: None,
            data_lock=None, get_ssh=lambda server: object(),
            awg_manager_factory=lambda ssh: None, state_store=None,
            xray_manager_factory=lambda ssh, protocol: sentinel)
        import asyncio
        manager = asyncio.run(runtime._manager(
            {'protocols': {'naive': {}}}, 'naive'))
        self.assertIs(manager, sentinel)


if __name__ == '__main__':
    unittest.main()
