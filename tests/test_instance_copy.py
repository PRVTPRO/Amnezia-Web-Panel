"""Copy one AmneziaWG instance between servers.

Covers the pure helpers, archive patching, the rollback contract and the
panel-side merge into data.json. SSH is always faked: these tests must not
touch a real host.
"""
import asyncio
import io
import json
import os
import re
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

from managers.instance_copy import (
    CopyCancelled,
    InstanceCopier,
    InstanceCopyError,
    container_name,
    next_instance,
    parse_forwarded_ports,
    parse_listen_port,
    parse_used_ports,
    patch_listen_port,
    pick_port,
)

SERVER_CONFIG = """[Interface]
PrivateKey = abc=
Address = 10.8.1.1/24
ListenPort = 55424
MTU = 1330

[Peer]
PublicKey = peer1=
PresharedKey = psk1=
AllowedIPs = 10.8.1.2/32

[Peer]
PublicKey = peer2=
AllowedIPs = 10.8.1.3/32
"""

# The repository data.json is a fixture with a single server; the worker needs
# a target server to exist, so the tests supply their own panel state instead of
# depending on whatever data.json happens to contain (CI has one server).
COPY_PANEL_DATA = {
    'servers': [
        {'name': 'SRC', 'host': '192.0.2.1'},
        {'name': 'DST', 'host': '192.0.2.2'},
    ],
    'user_connections': [],
}


class FakeSSH:
    """Records sudo commands and answers with a scripted handler."""

    username = 'root'

    def __init__(self, handler=None):
        self.commands = []
        self.handler = handler or (lambda command: ('', '', 0))
        self.client = None

    def _make_private_temp_dir(self):
        return '/tmp/amnezia-private.test'

    def run_sudo_command(self, command, timeout=60):
        self.commands.append(command)
        return self.handler(command)

    def run_sudo_script(self, script, timeout=120):
        self.commands.append(script)
        return self.handler(script)

    def run_command(self, command, timeout=60):
        self.commands.append(command)
        return self.handler(command)

    def ensure_connected(self):
        return None

    def connect(self):
        return None

    def disconnect(self):
        return None


class CopyHelperTests(unittest.TestCase):
    def test_next_instance_starts_at_one_and_skips_used(self):
        self.assertEqual(next_instance({}, 'awg3'), 1)
        self.assertEqual(next_instance({'awg3': {}, 'awg3__2': {}}, 'awg3'), 3)
        self.assertEqual(next_instance({'awg2': {}, 'awg3__4': {}}, 'awg3'), 1)

    def test_container_name_follows_the_panel_convention(self):
        self.assertEqual(container_name('awg3', 1), 'amnezia-awg3')
        self.assertEqual(container_name('awg3', 6), 'amnezia-awg3-6')
        self.assertEqual(container_name('awg2', 2), 'amnezia-awg2-2')
        with self.assertRaises(InstanceCopyError):
            container_name('xray', 1)

    def test_parse_listen_port(self):
        self.assertEqual(parse_listen_port(SERVER_CONFIG), 55424)
        self.assertIsNone(parse_listen_port('ListenPort = nope'))

    def test_patch_listen_port_rewrites_only_the_port(self):
        patched = patch_listen_port(SERVER_CONFIG, 6000)
        self.assertIn('ListenPort = 6000', patched)
        self.assertNotIn('ListenPort = 55424', patched)
        # Everything else stays byte-identical: peers, keys, MTU.
        self.assertEqual(patched.replace('ListenPort = 6000', 'ListenPort = 55424'),
                         SERVER_CONFIG)

    def test_patch_listen_port_refuses_ambiguous_config(self):
        with self.assertRaises(InstanceCopyError) as caught:
            patch_listen_port('ListenPort = 1\nListenPort = 2\n', 3)
        self.assertEqual(caught.exception.code, 'config_invalid')

    def test_pick_port_prefers_the_source_port(self):
        self.assertEqual(pick_port(55424, {55551}), 55424)

    def test_pick_port_moves_up_when_busy(self):
        self.assertEqual(pick_port(55424, {55424, 55425}), 55426)

    def test_pick_port_wraps_when_the_tail_is_used(self):
        used = set(range(55424, 65536))
        self.assertEqual(pick_port(55424, used), 1024)

    def test_parse_used_ports_reads_ss_and_docker_ps_output(self):
        ss_output = (
            "State Recv-Q Send-Q Local Address:Port Peer Address:Port\n"
            "UNCONN 0 0 0.0.0.0:55424 0.0.0.0:*\n"
            "UNCONN 0 0 [::]:55551 [::]:*\n"
        )
        docker_ps = "0.0.0.0:50808->50808/udp, :::50808->50808/udp\n"
        ports = parse_used_ports(ss_output, docker_ps)
        self.assertIn(55424, ports)
        self.assertIn(55551, ports)
        self.assertIn(50808, ports)
        self.assertNotIn(0, ports)
        self.assertNotIn(150000, ports)

    def test_parse_forwarded_ports_reads_udp_nat_rules(self):
        """A NAT rule claims its external port without a host socket."""
        prerouting = (
            "-P PREROUTING ACCEPT\n"
            "-A PREROUTING -p udp -m udp --dport 60002 -m comment --comment amnezia-pf:x"
            " -j DNAT --to-destination 10.8.0.2:51820\n"
            "-A PREROUTING -p tcp -m tcp --dport 443 -j REDIRECT --to-ports 8443\n"
        )
        docker = (
            "-A DOCKER -d 192.0.2.10/32 -p udp --dport 51821"
            " -j DNAT --to-destination 172.17.0.3:51821\n"
        )
        ports = parse_forwarded_ports(prerouting, docker)
        # The panel-forward external port and the Docker publication are
        # claimed; the internal to-destination port is a container port, not a
        # host claim, and the TCP rule is out of scope (a copy is UDP-only).
        self.assertEqual(ports, {60002, 51821})
        self.assertNotIn(443, ports)
        self.assertNotIn(51820, ports)

    def test_parse_forwarded_ports_expands_ranges_and_ignores_tcp(self):
        nat = (
            "-A PREROUTING -p udp -m udp --dport 60000:60003 -j DNAT"
            " --to-destination 10.8.0.2:6000\n"
            "-A PREROUTING -p tcp -m tcp --dport 60000:60003 -j REDIRECT --to-ports 8443\n"
        )
        ports = parse_forwarded_ports(nat)
        self.assertEqual(ports, set(range(60000, 60004)))

    def test_port_override_rewrites_only_the_port_mapping(self):
        from managers.awg_manager import AWGManager
        info = {
            'HostConfig': {
                'RestartPolicy': {'Name': 'always'},
                'Privileged': True,
                'CapAdd': ['NET_ADMIN'],
                'Sysctls': {'net.ipv4.conf.all.src_valid_mark': '1'},
                'PortBindings': {'55424/udp': [{'HostIp': '0.0.0.0',
                                                'HostPort': '55424'}]},
            },
            'Config': {'Image': 'amnezia-awg3',
                       'Entrypoint': ['dumb-init', '/opt/amnezia/start.sh'],
                       'Cmd': [], 'Env': []},
        }
        command = AWGManager._run_cmd_from_inspect(info, 'amnezia-awg3-2',
                                                   'amnezia-awg3', port_override=6000)
        self.assertIn('-p 0.0.0.0:6000:6000/udp', command)
        self.assertNotIn('55424', command)
        self.assertIn('--name amnezia-awg3-2', command)
        self.assertIn('--privileged', command)
        self.assertIn('--restart always', command)


class CopyArchiveTests(unittest.TestCase):
    def make_archive(self, path, config=SERVER_CONFIG, extra=()):
        with tarfile.open(path, 'w') as archive:
            data = config.encode('utf-8')
            info = tarfile.TarInfo('awg/awg0.conf')
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
            for name, body in extra:
                blob = body.encode('utf-8')
                member = tarfile.TarInfo(name)
                member.size = len(blob)
                archive.addfile(member, io.BytesIO(blob))

    def test_patch_archive_rewrites_listen_port_in_place(self):
        copier = InstanceCopier(FakeSSH(), FakeSSH())
        with tempfile.TemporaryDirectory() as tmp:
            archive_path = os.path.join(tmp, 'state.tar')
            self.make_archive(archive_path, extra=[('start.sh', '#!/bin/bash\n')])
            copier._patch_archive(archive_path, 6000, tmp)
            with tarfile.open(archive_path, 'r:') as archive:
                names = archive.getnames()
                self.assertIn('awg/awg0.conf', names)
                self.assertIn('start.sh', names)
                config = archive.extractfile('awg/awg0.conf').read().decode('utf-8')
            self.assertIn('ListenPort = 6000', config)
            self.assertEqual(config.count('[Peer]'), 2)


    def test_plan_refuses_a_container_that_already_exists(self):
        inspect_json = json.dumps([{
            'State': {'Running': True},
            'Config': {'Image': 'amnezia-awg3'},
            'HostConfig': {},
        }])

        def handler(command):
            if 'grep -c' in command:
                return ('2', '', 0)
            if 'docker exec' in command and 'cat' in command:
                return (SERVER_CONFIG, '', 0)
            if 'docker inspect' in command:
                return (inspect_json, '', 0)
            return ('', '', 0)

        copier = InstanceCopier(FakeSSH(handler), FakeSSH(handler))
        with self.assertRaises(InstanceCopyError) as caught:
            copier.plan('awg3', 'amnezia-awg3', {})
        self.assertEqual(caught.exception.code, 'name_taken')


    def test_plan_warns_when_the_image_does_not_fit(self):
        inspect_json = json.dumps([{
            'State': {'Running': True},
            'Config': {'Image': 'amnezia-awg3'},
            'HostConfig': {},
        }])

        def source_handler(command):
            if 'docker inspect --type container' in command:
                return (inspect_json, '', 0)
            if 'docker exec' in command and 'cat' in command:
                return (SERVER_CONFIG, '', 0)
            if 'grep -c' in command:
                return ('2', '', 0)
            if '{{.Size}}' in command:
                return ('536870912', '', 0)  # 512 MB uncompressed
            return ('', '', 0)

        def target_handler(command):
            if 'docker inspect --type container' in command:
                return ('', '', 1)
            if 'docker image inspect' in command:
                return ('', '', 1)
            if 'df -Pm' in command:
                return ('overlay 10000 9000 100 10% /var/lib/docker\n', '', 0)
            return ('', '', 0)

        copier = InstanceCopier(FakeSSH(source_handler), FakeSSH(target_handler))
        plan = copier.plan('awg3', 'amnezia-awg3', {})
        self.assertIn('image_transfer', plan['warnings'])
        self.assertIn('disk_low', plan['warnings'])
        self.assertEqual(plan['disk_free_mb'], 100)

    def test_plan_warns_when_the_port_is_forwarded_on_the_target(self):
        """A NAT rule claims the port without a socket: ss/docker ps miss it."""
        inspect_json = json.dumps([{
            'State': {'Running': True},
            'Config': {'Image': 'amnezia-awg3'},
            'HostConfig': {},
        }])

        def source_handler(command):
            if 'docker inspect --type container' in command:
                return (inspect_json, '', 0)
            if 'docker exec' in command and 'cat' in command:
                return (SERVER_CONFIG, '', 0)
            if 'grep -c' in command:
                return ('2', '', 0)
            return ('', '', 0)

        def target_handler(command):
            if 'iptables' in command:
                return (
                    "-A PREROUTING -p udp -m udp --dport 55424 -m comment"
                    " --comment amnezia-pf:x -j DNAT"
                    " --to-destination 10.8.0.2:51820\n",
                    '', 0)
            return ('', '', 0)

        copier = InstanceCopier(FakeSSH(source_handler), FakeSSH(target_handler))
        plan = copier.plan('awg3', 'amnezia-awg3', {})
        # The port choice itself is unchanged (compatibility): only a warning
        # is added, and it must reach the caller through the plan.
        self.assertEqual(plan['port'], 55424)
        self.assertEqual(plan['source_port'], 55424)
        self.assertIn('endpoint_conflict', plan['warnings'])
        self.assertTrue(any('iptables' in command
                            for command in copier.target_ssh.commands))

    def test_plan_has_no_endpoint_conflict_without_nat_rules(self):
        """Fail-open: a host without iptables reports no forwards."""
        inspect_json = json.dumps([{
            'State': {'Running': True},
            'Config': {'Image': 'amnezia-awg3'},
            'HostConfig': {},
        }])

        def source_handler(command):
            if 'docker inspect --type container' in command:
                return (inspect_json, '', 0)
            if 'docker exec' in command and 'cat' in command:
                return (SERVER_CONFIG, '', 0)
            if 'grep -c' in command:
                return ('2', '', 0)
            return ('', '', 0)

        def target_handler(command):
            if 'docker inspect --type container' in command:
                return ('', '', 1)
            if 'docker image inspect' in command:
                return ('', '', 0)
            return ('', '', 0)

        copier = InstanceCopier(FakeSSH(source_handler), FakeSSH(target_handler))
        plan = copier.plan('awg3', 'amnezia-awg3', {})
        self.assertNotIn('endpoint_conflict', plan['warnings'])
        self.assertEqual(plan['port'], 55424)

    def test_inspect_container_is_limited_to_containers(self):
        """An image with the same name must not look like a container."""
        ssh = FakeSSH()
        copier = InstanceCopier(ssh, ssh)
        copier.inspect_container(ssh, 'amnezia-awg3')
        self.assertTrue(any('--type container' in command for command in ssh.commands),
                        ssh.commands)


class CopyStagingTests(unittest.TestCase):
    """The panel can run on the source host: local staging must not collide."""

    def test_image_staging_never_reuses_the_remote_temp_name(self):
        copier = InstanceCopier(FakeSSH(), FakeSSH())
        seen = {}
        copier._sudo = lambda ssh, command, timeout=120: ('', '', 0)
        copier._sftp_get = lambda ssh, remote, local: seen.update(remote=remote, local=local)
        copier._sftp_put = lambda ssh, local, remote: None

        copier._ensure_image({'image': 'img', 'image_present': False},
                             lambda stage, text: None)

        self.assertTrue(seen)
        self.assertNotEqual(seen['remote'], seen['local'])
        self.assertFalse(os.path.exists(os.path.dirname(seen['local'])))

    def test_tools_staging_never_reuses_the_remote_temp_name(self):
        copier = InstanceCopier(FakeSSH(), FakeSSH())
        seen = {}
        copier._sudo = lambda ssh, command, timeout=120: ('', '', 0)
        copier._sftp_get = lambda ssh, remote, local: seen.update(remote=remote, local=local)
        copier._sftp_put = lambda ssh, local, remote: None

        copier._copy_tools({'source_container': 'src', 'target_container': 'dst'})

        self.assertTrue(seen)
        self.assertNotEqual(seen['remote'], seen['local'])
        self.assertFalse(os.path.exists(os.path.dirname(seen['local'])))

    def test_image_present_skips_the_transfer(self):
        copier = InstanceCopier(FakeSSH(), FakeSSH())
        commands = []
        copier._sudo = lambda ssh, command, timeout=120: (
            commands.append(command) or ('', '', 0))
        copier._sftp_get = lambda *args: self.fail('no transfer expected')
        copier._sftp_put = lambda *args: self.fail('no transfer expected')

        copier._ensure_image({'image': 'img', 'image_present': True},
                             lambda stage, text: None)

        self.assertEqual(commands, [])


class CopyRollbackTests(unittest.TestCase):
    def plan(self):
        return {
            'base': 'awg3',
            'source_key': 'awg3',
            'source_container': 'amnezia-awg3',
            'source_port': 55424,
            'target_index': 6,
            'target_key': 'awg3__6',
            'target_container': 'amnezia-awg3-6',
            'port': 6000,
            'peers': 2,
            'image': 'amnezia-awg3',
            'image_present': True,
        }

    def test_failure_removes_the_container_created_by_this_operation(self):
        target = FakeSSH()
        copier = InstanceCopier(FakeSSH(), target)
        copier._export_state = lambda plan, path, check=None: Path(path).write_bytes(b'x')
        copier._patch_archive = lambda path, port, workdir: None
        copier._ensure_image = lambda plan, log, check=None: None
        copier._create_container = lambda plan: None

        def explode(plan, path):
            raise InstanceCopyError('upload_failed', 'boom')

        copier._push_state = lambda plan, path, check=None: explode(plan, path)
        with self.assertRaises(InstanceCopyError):
            copier.execute(self.plan(), lambda stage, text: None)

        self.assertTrue(any('docker rm -f' in command and 'amnezia-awg3-6' in command
                            for command in target.commands),
                        target.commands)

    def test_cancel_before_any_side_effect_creates_nothing(self):
        target = FakeSSH()
        copier = InstanceCopier(FakeSSH(), target)

        def explode(plan, path):
            raise AssertionError('export must not run after a cancel request')

        copier._export_state = explode
        with self.assertRaises(CopyCancelled):
            copier.execute(self.plan(), lambda stage, text: None,
                           lambda: True)
        self.assertFalse(any('docker run' in command for command in target.commands))

    def test_verify_installs_missing_awg_tools_once(self):
        states = [(False, False, 2), (True, True, 2)]

        def tunnel_state(plan):
            return states.pop(0) if states else (True, True, 2)

        target = FakeSSH()
        copier = InstanceCopier(FakeSSH(), target)
        copier._tunnel_state = tunnel_state
        calls = []
        copier._copy_tools = lambda plan: calls.append('tools')
        copier._sudo = lambda ssh, command, timeout=120: (
            ('', '', 0) if 'docker restart' in command else ('', '', 0))

        logs = []
        with patch('managers.instance_copy.time.sleep', lambda seconds: None):
            copier._verify(self.plan(), lambda stage, text: logs.append(stage), lambda: False)

        self.assertEqual(calls, ['tools'])
        self.assertEqual([stage for stage in logs if stage == 'tools'], ['tools'])

    def test_verify_reports_a_peer_mismatch(self):
        target = FakeSSH()
        copier = InstanceCopier(FakeSSH(), target)
        copier._tunnel_state = lambda plan: (True, True, 1)
        copier._sudo = lambda ssh, command, timeout=120: ('', '', 0)
        with patch('managers.instance_copy.time.sleep', lambda seconds: None):
            with self.assertRaises(InstanceCopyError) as caught:
                copier._verify(self.plan(), lambda stage, text: None, lambda: False)
        self.assertEqual(caught.exception.code, 'peer_mismatch')

    def test_state_is_applied_by_a_restart_after_the_upload(self):
        """docker run -d starts the container; only a restart loads the copy."""
        copier = InstanceCopier(FakeSSH(), FakeSSH())
        order = []

        def export(plan, path, check=None):
            Path(path).write_bytes(b'x')
            order.append('export')

        copier._export_state = export
        copier._patch_archive = lambda path, port, workdir: order.append('patch')
        copier._ensure_image = lambda plan, log, check=None: order.append('image')
        copier._create_container = lambda plan: order.append('create')
        copier._push_state = lambda plan, path, check=None: order.append('push')
        copier._restart_container = lambda plan: order.append('restart')
        copier._verify = lambda plan, log, check: order.append('verify')

        copier.execute(self.plan(), lambda stage, text: None)

        self.assertEqual(order, ['export', 'patch', 'image', 'create', 'push',
                                 'restart', 'verify'])

    def test_zero_peers_is_a_valid_count(self):
        """`grep -c` prints 0 and exits 1 on a fresh instance without peers."""
        ssh = FakeSSH(lambda command: ('0', '', 1))
        copier = InstanceCopier(ssh, ssh)
        self.assertEqual(copier.count_peers(ssh, 'amnezia-awg3'), 0)

    def test_listening_port_is_read_from_the_interface(self):
        def handler(command):
            if 'awg show' in command:
                return ('interface: awg0\n  listening port: 6000\n', '', 0)
            if 'grep -c' in command:
                return ('2', '', 0)
            if 'ss -lun' in command:
                return ('0', '', 1)
            return ('', '', 0)

        copier = InstanceCopier(FakeSSH(handler), FakeSSH(handler))
        interface_up, listening, peers = copier._tunnel_state(self.plan())
        self.assertTrue(interface_up)
        self.assertTrue(listening)
        self.assertEqual(peers, 2)

    def test_export_hands_the_archive_to_the_ssh_user(self):
        """A non-root sudo account must be able to read the exported tar."""
        source = FakeSSH()
        source.username = 'deploy'
        copier = InstanceCopier(source, FakeSSH())
        commands = []
        copier._sudo = lambda ssh, command, timeout=120: (
            commands.append(command) or ('', '', 0))
        copier._sftp_get = lambda ssh, remote, local: Path(local).write_bytes(b'x')

        with tempfile.TemporaryDirectory() as tmp:
            copier._export_state(
                {'source_container': 'amnezia-awg3'}, os.path.join(tmp, 'state.tar'))

        self.assertTrue(any('chown' in command and 'deploy' in command
                            for command in commands), commands)
        self.assertTrue(any(command.startswith('rm -rf ')
                            for command in commands), commands)

    def test_export_excludes_exit_peer_key_and_state(self):
        source = FakeSSH()
        copier = InstanceCopier(source, FakeSSH())
        commands = []
        copier._sudo = lambda ssh, command, timeout=120: (
            commands.append(command) or ('', '', 0))
        copier._sftp_get = lambda ssh, remote, local: Path(local).write_bytes(b'x')
        with tempfile.TemporaryDirectory() as tmp:
            copier._export_state(
                {'source_container': 'amnezia-awg3'}, os.path.join(tmp, 'state.tar'))
        self.assertTrue(any('--exclude' in command and 'awg/exit' in command
                            for command in commands), commands)


class PanelMergeTests(unittest.TestCase):
    def setUp(self):
        import app
        self.app = app
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.data_path = os.path.join(self.tmp.name, 'data.json')
        source = {
            'name': 'host-a',
            'host': '192.0.2.10',
            'protocols': {
                'awg3': {
                    'base_protocol': 'awg3',
                    'container_name': 'amnezia-awg3',
                    'instance': 1,
                    'port': '51820',
                    'awg_params': {'port': '51820', 'junk_packet_count': '2',
                                   'i1': '<r 2><b 0xDEADBEEF>'},
                    'public_host': 'old.example.org',
                    'public_port': '443',
                    'display_name': 'AmneziaWG 3.1',
                },
            },
        }
        target = {'name': 'host-b', 'host': '192.0.2.20', 'protocols': {}}
        connections = [
            {'id': 'c1', 'user_id': 'u1', 'server_id': 0, 'protocol': 'awg3',
             'client_id': 'key1=', 'name': 'phone', 'created_at': '2026-01-01T00:00:00',
             'last_bytes': 123, 'last_rx_bytes': 100, 'last_tx_bytes': 23},
            {'id': 'c2', 'user_id': 'u2', 'server_id': 0, 'protocol': 'awg3',
             'client_id': 'key2=', 'name': 'laptop', 'created_at': '2026-01-02T00:00:00',
             'last_bytes': 456, 'last_rx_bytes': 400, 'last_tx_bytes': 56},
            {'id': 'c3', 'user_id': 'u1', 'server_id': 0, 'protocol': 'awg2',
             'client_id': 'other=', 'name': 'other', 'created_at': '2026-01-03T00:00:00'},
        ]
        Path(self.data_path).write_text(json.dumps({
            'servers': [source, target],
            'users': [],
            'user_connections': connections,
        }), encoding='utf-8')
        self.patch = patch.object(app, 'DATA_FILE', self.data_path)
        self.patch.start()
        self.addCleanup(self.patch.stop)

    def plan(self):
        return {'target_key': 'awg3__2', 'target_container': 'amnezia-awg3-2',
                'target_index': 2, 'port': 6000, 'base': 'awg3'}

    def test_apply_copies_the_protocol_and_zeroes_traffic(self):
        copied = self.app._instance_copy_apply(self.plan(), 0, 1, 'awg3')
        self.assertEqual(copied, 2)

        data = json.loads(Path(self.data_path).read_text(encoding='utf-8'))
        entry = data['servers'][1]['protocols']['awg3__2']
        self.assertEqual(entry['container_name'], 'amnezia-awg3-2')
        self.assertEqual(entry['instance'], 2)
        self.assertEqual(entry['port'], '6000')
        self.assertEqual(entry['awg_params']['port'], '6000')
        self.assertEqual(entry['awg_params']['junk_packet_count'], '2')
        # The masking packet travels with the record: a copy must not fall back
        # to the install-time default after I1 was edited (see
        # tests/test_awg_i1_persist.py for the write-back itself).
        self.assertEqual(entry['awg_params']['i1'], '<r 2><b 0xDEADBEEF>')
        self.assertEqual(entry['public_host'], 'old.example.org')
        self.assertEqual(entry['public_port'], '443')
        self.assertEqual(entry['display_name'], 'AmneziaWG 3.1 #2')

        new_connections = [c for c in data['user_connections']
                           if c['server_id'] == 1 and c['protocol'] == 'awg3__2']
        self.assertEqual(len(new_connections), 2)
        self.assertEqual({c['client_id'] for c in new_connections}, {'key1=', 'key2='})
        self.assertEqual({c['user_id'] for c in new_connections}, {'u1', 'u2'})
        for connection in new_connections:
            self.assertEqual(connection['last_bytes'], 0)
            self.assertEqual(connection['last_rx_bytes'], 0)
            self.assertEqual(connection['last_tx_bytes'], 0)
            self.assertTrue(connection['accounting_unowned'])
            self.assertNotIn(connection['id'], ('c1', 'c2'))

    def test_apply_strips_exit_link_and_keeps_unset_public_address_absent(self):
        data = json.loads(Path(self.data_path).read_text(encoding='utf-8'))
        source_entry = data['servers'][0]['protocols']['awg3']
        source_entry.pop('public_host', None)
        source_entry.pop('public_port', None)
        source_entry['exit_link'] = {
            'exit_uid': 'exit-a', 'exit_name': 'host-c', 'transit_ip': '10.9.0.2',
            'psk': 'old-source-psk', 'smart_route': True,
        }
        Path(self.data_path).write_text(json.dumps(data), encoding='utf-8')

        self.app._instance_copy_apply(self.plan(), 0, 1, 'awg3')

        data = json.loads(Path(self.data_path).read_text(encoding='utf-8'))
        entry = data['servers'][1]['protocols']['awg3__2']
        self.assertNotIn('exit_link', entry)
        self.assertNotIn('public_host', entry)
        self.assertNotIn('public_port', entry)

    def test_restore_smart_route_prev_dns_only(self):
        data = json.loads(Path(self.data_path).read_text(encoding='utf-8'))
        data['servers'][1]['protocols']['awg3__2'] = {
            'exit_link': {'exit_uid': 'exit-a', 'smart_route': True},
        }
        Path(self.data_path).write_text(json.dumps(data), encoding='utf-8')
        source_link = {
            'exit_uid': 'exit-a', 'transit_ip': '10.9.0.99', 'psk': 'old',
            'smart_route_lost': True, 'smart_route_prev_dns': '192.0.2.53',
        }
        self.assertTrue(self.app._instance_copy_restore_smart_route_prev_dns(
            source_link, 1, 'awg3__2'))
        data = json.loads(Path(self.data_path).read_text(encoding='utf-8'))
        link = data['servers'][1]['protocols']['awg3__2']['exit_link']
        self.assertEqual(link['smart_route_prev_dns'], '192.0.2.53')
        self.assertEqual(link['exit_uid'], 'exit-a')
        self.assertNotIn('psk', link)
        self.assertNotIn('smart_route_lost', link)

    def test_public_forward_is_applied_for_copied_public_port(self):
        self.app._instance_copy_apply(self.plan(), 0, 1, 'awg3')
        with patch.object(self.app, '_apply_public_port_forward',
                          return_value='forward warning') as forward:
            warning = self.app._instance_copy_apply_public_forward(
                'target-ssh', 1, 'awg3__2')
        self.assertEqual(warning, 'forward warning')
        args = forward.call_args.args
        self.assertEqual(args[0], 'target-ssh')
        self.assertEqual(args[1]['name'], 'host-b')
        self.assertEqual(args[2:], ('awg3__2', '443', '6000'))

    def test_public_forward_is_not_called_without_a_custom_public_port(self):
        data = json.loads(Path(self.data_path).read_text(encoding='utf-8'))
        data['servers'][1]['protocols']['awg3__2'] = {
            'installed': True, 'port': '6000', 'public_host': 'old.example.org',
        }
        Path(self.data_path).write_text(json.dumps(data), encoding='utf-8')
        with patch.object(self.app, '_apply_public_port_forward') as forward:
            self.assertEqual(self.app._instance_copy_apply_public_forward(
                'target-ssh', 1, 'awg3__2'), '')
        forward.assert_not_called()

    def test_apply_refuses_a_taken_instance_name(self):
        data = json.loads(Path(self.data_path).read_text(encoding='utf-8'))
        data['servers'][1]['protocols']['awg3__2'] = {'container_name': 'x'}
        Path(self.data_path).write_text(json.dumps(data), encoding='utf-8')
        with self.assertRaises(InstanceCopyError) as caught:
            self.app._instance_copy_apply(self.plan(), 0, 1, 'awg3')
        self.assertEqual(caught.exception.code, 'name_taken')

    def test_rollback_removes_the_instance_and_its_connections(self):
        self.app._instance_copy_apply(self.plan(), 0, 1, 'awg3')
        self.app._instance_copy_rollback_panel(self.plan(), 1)
        data = json.loads(Path(self.data_path).read_text(encoding='utf-8'))
        self.assertNotIn('awg3__2', data['servers'][1]['protocols'])
        self.assertFalse([c for c in data['user_connections']
                          if c['server_id'] == 1 and c['protocol'] == 'awg3__2'])
        # The source bindings and the awg2 binding are untouched.
        self.assertEqual(len(data['user_connections']), 3)

    def test_rollback_keeps_an_instance_it_did_not_create(self):
        """A concurrent install took the key first: do not delete its work."""
        self.app._instance_copy_apply(self.plan(), 0, 1, 'awg3')
        data = json.loads(Path(self.data_path).read_text(encoding='utf-8'))
        data['servers'][1]['protocols']['awg3__2']['container_name'] = 'amnezia-awg3-9'
        Path(self.data_path).write_text(json.dumps(data), encoding='utf-8')

        self.app._instance_copy_rollback_panel(self.plan(), 1)

        data = json.loads(Path(self.data_path).read_text(encoding='utf-8'))
        self.assertIn('awg3__2', data['servers'][1]['protocols'])
        self.assertEqual(len(data['user_connections']), 5)


class CopyEndpointTests(unittest.IsolatedAsyncioTestCase):
    """The HTTP layer: the start handler must create a journal entry, not blow up."""

    def setUp(self):
        import app
        self.app = app
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.patches = [
            patch.object(app, '_check_admin', return_value=True),
            patch.object(app, '_instance_copy_store_path',
                         return_value=os.path.join(self.tmp.name, 'ops.json')),
            patch.object(app, 'load_data', return_value=COPY_PANEL_DATA),
            patch.object(app, '_instance_copy_source',
                         return_value=({'name': 'SRC'}, {}, 'amnezia-awg3')),
            patch.object(app, '_run_instance_copy', new=self._worker),
        ]
        for patcher in self.patches:
            patcher.start()
            self.addCleanup(patcher.stop)
        app._inst_copy_ops.clear()
        app._inst_copy_active['op_id'] = None
        app._inst_copy_loaded['done'] = False
        self.addCleanup(app._inst_copy_ops.clear)
        self.addCleanup(lambda: app._inst_copy_active.__setitem__('op_id', None))
        self.addCleanup(lambda: app._inst_copy_loaded.__setitem__('done', False))

    async def _worker(self, op_id):
        return None

    async def test_start_creates_an_operation_and_rejects_a_second_one(self):
        request = self.app.InstanceCopyRequest(protocol='awg3', target_server_id=1)
        first = await self.app.api_instance_copy_start(object(), 0, request)
        self.assertIn('operation_id', first)
        op_id = first['operation_id']
        self.assertEqual(self.app._inst_copy_active['op_id'], op_id)
        self.assertIn(op_id, self.app._inst_copy_ops)
        self.assertTrue(os.path.exists(os.path.join(self.tmp.name, 'ops.json')))

        second = await self.app.api_instance_copy_start(object(), 0, request)
        self.assertEqual(getattr(second, 'status_code', None), 409)
        await asyncio.sleep(0)

    async def test_start_refuses_the_same_server(self):
        request = self.app.InstanceCopyRequest(protocol='awg3', target_server_id=0)
        response = await self.app.api_instance_copy_start(object(), 0, request)
        self.assertEqual(getattr(response, 'status_code', None), 400)

    async def test_status_returns_lines_after_the_offset_and_cancel_flags_it(self):
        op_id = 'op-under-test'
        self.app._inst_copy_ops[op_id] = {
            'id': op_id, 'state': 'running', 'step': 2, 'total': 8, 'percent': 25,
            'lines': [{'ts': 't1', 'stage': 'a', 'text': 'one'},
                      {'ts': 't2', 'stage': 'b', 'text': 'two'}],
            'cancel_requested': False, 'result': None, 'error': None,
        }
        status = await self.app.api_instance_copy_status(object(), 0, op_id, 1)
        self.assertEqual(status['next_offset'], 2)
        self.assertEqual([line['text'] for line in status['lines']], ['two'])

        cancelled = await self.app.api_instance_copy_cancel(object(), 0, op_id)
        self.assertEqual(cancelled['status'], 'cancelling')
        self.assertTrue(self.app._inst_copy_ops[op_id]['cancel_requested'])


class CopyWorkerTests(unittest.IsolatedAsyncioTestCase):
    """_run_instance_copy: state transitions, rollback and cancel handling."""

    class FakeSSH:
        def connect(self):
            return None

        def disconnect(self):
            return None

    class FakeCopier:
        behaviour = 'ok'
        destroyed = []

        def __init__(self, source_ssh, target_ssh):
            pass

        def plan(self, protocol, container, protocols):
            return {'target_key': 'awg3__2', 'target_container': 'amnezia-awg3-2',
                    'target_index': 2, 'port': 6000, 'peers': 3, 'base': 'awg3'}

        def execute(self, plan, log, should_cancel):
            log('done', 'fake')
            if self.behaviour == 'cancel':
                raise CopyCancelled()
            if self.behaviour == 'error':
                raise InstanceCopyError('start_failed', 'boom')
            return {'container': plan['target_container'], 'port': plan['port'],
                    'peers': plan['peers']}

        def destroy(self, plan):
            self.destroyed.append(plan['target_container'])

    def setUp(self):
        import app
        self.app = app
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.FakeCopier.destroyed = []
        self.patches = [
            patch.object(app, '_instance_copy_store_path',
                         return_value=os.path.join(self.tmp.name, 'ops.json')),
            patch.object(app, 'load_data', return_value=COPY_PANEL_DATA),
            patch.object(app, '_instance_copy_source',
                         return_value=({'name': 'SRC'}, {}, 'amnezia-awg3')),
            patch.object(app, 'get_ssh', side_effect=lambda server: self.FakeSSH()),
            patch.object(app, 'InstanceCopier', new=self.FakeCopier),
            patch.object(app, '_instance_copy_apply', return_value=2),
            patch.object(app, 'save_data'),
        ]
        for patcher in self.patches:
            patcher.start()
            self.addCleanup(patcher.stop)
        app._inst_copy_ops.clear()
        app._inst_copy_active['op_id'] = None
        self.addCleanup(app._inst_copy_ops.clear)

    async def run_worker(self):
        op_id = 'op-1'
        self.app._inst_copy_ops[op_id] = {
            'id': op_id, 'source_server_id': 0, 'target_server_id': 1,
            'protocol': 'awg3', 'state': 'running', 'lines': [], 'result': None,
            'error': None, 'cancel_requested': False, 'step': 0, 'total': 8,
            'percent': 0,
        }
        self.app._inst_copy_active['op_id'] = op_id
        await self.app._run_instance_copy(op_id)
        return self.app._inst_copy_ops[op_id]

    async def test_success_writes_the_panel_and_frees_the_slot(self):
        op = await self.run_worker()
        self.assertEqual(op['state'], 'success')
        self.assertEqual(op['percent'], 100)
        self.assertEqual(op['result']['connections'], 2)
        self.assertIsNone(self.app._inst_copy_active['op_id'])

    async def test_cancel_is_reported_as_cancelled(self):
        self.FakeCopier.behaviour = 'cancel'
        try:
            op = await self.run_worker()
        finally:
            self.FakeCopier.behaviour = 'ok'
        self.assertEqual(op['state'], 'cancelled')
        self.assertEqual(op['error'], None)

    async def test_instance_copy_error_is_reported_with_code(self):
        self.FakeCopier.behaviour = 'error'
        try:
            op = await self.run_worker()
        finally:
            self.FakeCopier.behaviour = 'ok'
        self.assertEqual(op['state'], 'failed')
        self.assertEqual(op['error']['code'], 'start_failed')

    async def test_panel_write_failure_removes_the_container(self):
        with patch.object(self.app, '_instance_copy_apply',
                          side_effect=InstanceCopyError('state_busy', 'cannot save')), \
                patch.object(self.app, '_instance_copy_rollback_panel') as rollback:
            op = await self.run_worker()
        self.assertEqual(op['state'], 'failed')
        self.assertEqual(self.FakeCopier.destroyed, ['amnezia-awg3-2'])
        rollback.assert_called_once()

    async def test_copy_relinks_exit_as_a_new_independent_peer(self):
        source_entry = {'exit_link': {
            'exit_uid': 'exit-a', 'exit_name': 'Exit A',
            'dns_via_exit': False, 'smart_route': True,
        }}
        panel_data = {'servers': [
            {'name': 'SRC', 'host': '192.0.2.1'},
            {'name': 'DST', 'host': '192.0.2.2',
             'smartroute': {'installed': True, 'enabled': True}},
        ], 'user_connections': []}
        link = AsyncMock(return_value={'status': 'success', 'warnings': []})
        split = AsyncMock(return_value={'status': 'success', 'smart_route': True})
        with patch.object(self.app, 'load_data', return_value=panel_data), \
                patch.object(self.app, '_instance_copy_source',
                          return_value=({'name': 'SRC'}, source_entry, 'amnezia-awg3')), \
                patch.object(self.app.exit_link_svc, 'link', new=link), \
                patch.object(self.app.smartroute_svc, 'set_split', new=split):
            op = await self.run_worker()
        self.assertEqual(op['state'], 'success')
        link.assert_awaited_once_with(
            1, 'awg3__2', 'exit-a', dns_via_exit=False)
        split.assert_awaited_once_with(1, 'awg3__2', True)
        self.assertEqual(op['result']['exit_link'], {
            'status': 'linked', 'exit_uid': 'exit-a', 'exit_name': 'Exit A',
            'warnings': [],
        })
        self.assertEqual(op['result']['smart_route'], {'status': 'enabled'})
        self.assertTrue(any('exit link restored: Exit A' in line['text']
                            for line in op['lines']), op['lines'])

    async def test_smart_route_is_not_enabled_on_target_without_it(self):
        source_entry = {'exit_link': {
            'exit_uid': 'exit-a', 'exit_name': 'Exit A',
            'dns_via_exit': False, 'smart_route': True,
        }}
        link = AsyncMock(return_value={'status': 'success', 'warnings': []})
        split = AsyncMock()
        with patch.object(self.app, '_instance_copy_source',
                          return_value=({'name': 'SRC'}, source_entry, 'amnezia-awg3')), \
                patch.object(self.app.exit_link_svc, 'link', new=link), \
                patch.object(self.app.smartroute_svc, 'set_split', new=split):
            op = await self.run_worker()
        self.assertEqual(op['state'], 'success')
        self.assertEqual(op['result']['exit_link']['status'], 'linked')
        self.assertEqual(op['result']['smart_route']['status'], 'skipped')
        self.assertIn('not installed', op['result']['smart_route']['warning'])
        split.assert_not_awaited()
        self.assertTrue(any('Smart Route warning:' in line['text']
                            for line in op['lines']), op['lines'])

    async def test_smart_route_failure_does_not_mark_the_exit_link_failed(self):
        source_entry = {'exit_link': {
            'exit_uid': 'exit-a', 'exit_name': 'Exit A',
            'dns_via_exit': False, 'smart_route': True,
        }}
        panel_data = {'servers': [
            {'name': 'SRC', 'host': '192.0.2.1'},
            {'name': 'DST', 'host': '192.0.2.2',
             'smartroute': {'installed': True, 'enabled': True}},
        ], 'user_connections': []}
        link = AsyncMock(return_value={'status': 'success', 'warnings': []})
        split = AsyncMock(side_effect=RuntimeError('list not ready'))
        with patch.object(self.app, 'load_data', return_value=panel_data), \
                patch.object(self.app, '_instance_copy_source',
                          return_value=({'name': 'SRC'}, source_entry, 'amnezia-awg3')), \
                patch.object(self.app.exit_link_svc, 'link', new=link), \
                patch.object(self.app.smartroute_svc, 'set_split', new=split), \
                patch.object(self.app, '_instance_copy_disable_failover') as disable:
            op = await self.run_worker()
        self.assertEqual(op['state'], 'success')
        self.assertEqual(op['result']['exit_link']['status'], 'linked')
        self.assertEqual(op['result']['smart_route']['status'], 'failed')
        self.assertIn('list not ready', op['result']['smart_route']['error'])
        disable.assert_not_called()

    async def test_exit_relink_failure_keeps_the_copy_and_reports_warning(self):
        source_entry = {'exit_link': {
            'exit_uid': 'exit-a', 'exit_name': 'Exit A', 'dns_via_exit': False,
        }}
        link = AsyncMock(side_effect=RuntimeError('No handshake from the exit node'))
        with patch.object(self.app, '_instance_copy_source',
                          return_value=({'name': 'SRC'}, source_entry, 'amnezia-awg3')), \
                patch.object(self.app.exit_link_svc, 'link', new=link), \
                patch.object(self.app, '_instance_copy_disable_failover',
                             return_value=True) as disable:
            op = await self.run_worker()
        self.assertEqual(op['state'], 'success')
        self.assertEqual(op['result']['exit_link']['status'], 'failed')
        self.assertEqual(op['result']['exit_link']['exit_name'], 'Exit A')
        self.assertIn('No handshake', op['result']['exit_link']['error'])
        disable.assert_called_once_with(1, 'awg3__2')
        self.assertTrue(any('exit link relink failed' in line['text']
                            for line in op['lines']), op['lines'])

    async def test_missing_target_server_is_reported_with_a_code(self):
        """A server removed after start must not crash the worker."""
        with patch.object(self.app, 'load_data',
                          return_value={'servers': [{'name': 'SRC', 'host': 'src'}]}):
            op = await self.run_worker()
        self.assertEqual(op['state'], 'failed')
        self.assertEqual(op['error']['code'], 'server_not_found')


class CopyAccountingOwnershipTests(unittest.TestCase):
    """A copied peer blocks instance removal only once it carries traffic."""

    @staticmethod
    def row(**extra):
        row = {'id': 'c', 'user_id': 'u', 'server_id': 1, 'protocol': 'awg3',
               'client_id': 'k', 'accounting_unowned': True, 'last_bytes': 0}
        row.update(extra)
        return row

    def test_zero_traffic_copy_does_not_block_removal(self):
        from peer_accounting import ownership_rows
        data = {'servers': [{}, {}], 'user_connections': [self.row()]}
        self.assertEqual(ownership_rows(data, server_id=1, protocol='awg3'), [])

    def test_copy_with_usage_is_ownership_again(self):
        from peer_accounting import ownership_rows
        for extra in ({'last_bytes': 500},
                      {'traffic_counter_epoch': 'epoch'},
                      {'traffic_accounting_gap': {'reason': 'epoch_changed'}}):
            data = {'servers': [{}, {}], 'user_connections': [self.row(**extra)]}
            self.assertEqual(
                len(ownership_rows(data, server_id=1, protocol='awg3')), 1, extra)

    def test_regular_connection_is_never_skipped(self):
        from peer_accounting import ownership_rows
        data = {'servers': [{}, {}], 'user_connections': [
            {'id': 'c', 'user_id': 'u', 'server_id': 1, 'protocol': 'awg3',
             'client_id': 'k', 'last_bytes': 0}]}
        self.assertEqual(len(ownership_rows(data, server_id=1, protocol='awg3')), 1)


class CopyTranslationTests(unittest.TestCase):
    ROOT = Path(__file__).resolve().parents[1]

    def test_every_copy_key_used_in_the_template_exists_in_all_locales(self):
        source = (self.ROOT / 'templates' / 'server.html').read_text(encoding='utf-8')
        used = set(re.findall(r"copy_instance_[a-z_]+", source))
        self.assertTrue(used, 'the template uses no copy_instance_* keys')
        for lang in ('en', 'ru', 'fr', 'zh', 'fa'):
            data = json.loads((self.ROOT / 'translations' / ('%s.json' % lang))
                              .read_text(encoding='utf-8'))
            missing = sorted(key for key in used if key not in data)
            self.assertEqual(missing, [], '%s misses %s' % (lang, missing))


if __name__ == '__main__':
    unittest.main()