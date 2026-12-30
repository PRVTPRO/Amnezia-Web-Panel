import json
import unittest
from pathlib import Path
from unittest.mock import call, patch

from managers.backup_manager import BackupManager
from managers.naive_manager import NaiveManager


class FakeSSH:
    host = 'server.example'

    def __init__(self, files=None, stats=None):
        self.files = dict(files or {})
        self.stats = stats
        self.commands = []
        self.scripts = []

    def run_command(self, cmd, timeout=None):
        self.commands.append(cmd)
        if 'docker --version' in cmd:
            return 'Docker version 28.0.0', '', 0
        if 'systemctl is-active' in cmd:
            return 'active', '', 0
        return '', '', 0

    def run_sudo_command(self, cmd, timeout=None):
        self.commands.append(cmd)
        if cmd.startswith('cat '):
            path = cmd.split('cat ', 1)[1].split(' ', 1)[0].strip("'\"")
            if path in self.files:
                return self.files[path], '', 0
            return '', '', 1
        if 'StatsService/QueryStats' in cmd:
            if self.stats is None:
                return '', 'stats unavailable', 1
            if isinstance(self.stats, Exception):
                raise self.stats
            return json.dumps({'stat': self.stats}), '', 0
        return '', '', 0

    def run_sudo_script(self, script, timeout=None):
        self.scripts.append(script)
        return 'restore_success', '', 0

    def upload_file_sudo(self, content, path, mode=None):
        self.files[path] = content
        return True

    def docker_container_state(self, name):
        return True, True

    def docker_ps_invalidate(self):
        pass


def stat(user, direction, value):
    return {'name': f'user>>>{user}>>>traffic>>>{direction}', 'value': value}


def state_with_client(**overrides):
    client = {
        'name': 'Alice / mobile',
        'password': 'p:a/ss@word',
        'enabled': True,
        'quota': None,
        'creationDate': '2026-12-26T00:00:00+00:00',
        'dataReceivedBytes': 0,
        'dataSentBytes': 0,
        'rawReceivedBytes': 0,
        'rawSentBytes': 0,
    }
    client.update(overrides)
    return {
        'version': 1,
        'domain': 'vpn.example.com',
        'email': 'admin@example.com',
        'port': 443,
        'bootstrap_password': 'not-a-client-secret',
        'clients': {'alice': client},
    }


class GeneratedConfigTests(unittest.TestCase):
    def test_images_are_pinned(self):
        self.assertEqual(
            NaiveManager.IMAGE_NAME,
            'amnezia-naive-sing-box:v1.14.11-with-v2ray-api')
        self.assertEqual(NaiveManager.CADDY_IMAGE_NAME, 'caddy:2.11.9-alpine')
        self.assertEqual(NaiveManager.GRPCURL_IMAGE_NAME, 'ghcr.io/fullstorydev/grpcurl:v1.9.4')

    def test_core_image_build_enables_v2ray_stats_api(self):
        manager = NaiveManager(FakeSSH())
        manager._build_core_image()
        dockerfile = manager.ssh.files[NaiveManager.DOCKERFILE_PATH]
        self.assertIn('SING_BOX_VERSION=v1.14.11', dockerfile)
        self.assertIn('FROM golang:1.26.12-alpine', dockerfile)
        self.assertIn('GOPROXY=https://goproxy.io,direct', dockerfile)
        self.assertIn(
            'TAGS="with_gvisor,with_wireguard,with_v2ray_api"', dockerfile)
        self.assertIn('go build -v -trimpath -p 2', dockerfile)
        self.assertIn('release/LDFLAGS', dockerfile)
        self.assertNotIn('DEFAULT_BUILD_TAGS_OTHERS', dockerfile)
        command = manager.ssh.commands[-1]
        self.assertIn(
            'docker build --pull -t '
            'amnezia-naive-sing-box:v1.14.11-with-v2ray-api '
            '/opt/amnezia/naive/build', command)
        self.assertNotIn('--progress', command,
                         'legacy Docker must accept the production build command')
        self.assertIn('> /opt/amnezia/naive/build/build.log 2>&1', command)
        self.assertIn('tail -n 160 /opt/amnezia/naive/build/build.log', command)

    def test_core_build_error_contains_stdout_and_saved_log_path(self):
        class BuildFailureSSH(FakeSSH):
            def run_sudo_command(self, cmd, timeout=None):
                self.commands.append(cmd)
                if cmd.startswith('docker build '):
                    return 'go build: module download timed out', '', 1
                return super().run_sudo_command(cmd, timeout=timeout)

        manager = NaiveManager(BuildFailureSSH())
        with self.assertRaises(RuntimeError) as raised:
            manager._build_core_image()
        message = str(raised.exception)
        self.assertIn('go build: module download timed out', message)
        self.assertIn('Full build log: /opt/amnezia/naive/build/build.log', message)

    def test_caddy_routes_only_connect_to_h2c_core(self):
        manager = NaiveManager(FakeSSH())
        config = manager._build_caddyfile('vpn.example.com', 'admin@example.com', 8443)
        self.assertIn('protocols h1 h2', config)
        self.assertNotIn('h3', config)
        self.assertIn('@naive method CONNECT', config)
        self.assertIn('reverse_proxy @naive h2c://127.0.0.1:8080', config)
        self.assertIn('flush_interval -1', config)
        self.assertIn('root * /srv', config)
        self.assertIn('https://vpn.example.com:8443{uri}', config)
        self.assertIn(':443 {', config)
        self.assertIn('handle @naive {', config)
        self.assertIn('reverse_proxy h2c://127.0.0.1:8080', config)
        self.assertIn('handle {\n        respond 404\n    }', config)
        self.assertEqual(
            config.count(
                'header_up Proxy-Authorization {http.request.header.Proxy-Authorization}'),
            2)
        self.assertEqual(config.count('header_up -Via'), 2)
        self.assertEqual(config.count('header_down -Via'), 2)

    def test_port_usage_reports_running_core_and_real_clients(self):
        state = state_with_client()
        manager = NaiveManager(FakeSSH(files={
            NaiveManager.STATE_PATH: json.dumps(state)}))
        with patch.object(manager, 'check_container_running', return_value=True), \
                patch.object(manager, '_query_stats') as query_stats:
            self.assertEqual(manager.get_port_usage(), {'running': True, 'clients': 1})
        query_stats.assert_not_called()

    def test_bootstrap_user_is_not_counted_or_visible(self):
        manager = NaiveManager(FakeSSH())
        state = manager._default_state('vpn.example.com', 'admin@example.com')
        config = manager._build_singbox_config(state)
        self.assertEqual(config['inbounds'][0]['users'][0]['username'], 'panel-bootstrap')
        self.assertEqual(config['experimental']['v2ray_api']['stats']['users'], [])
        ssh = FakeSSH(files={NaiveManager.STATE_PATH: json.dumps(state)})
        manager = NaiveManager(ssh)
        with patch.object(manager, '_query_stats', return_value={}):
            self.assertEqual(manager.get_clients(), [])

    def test_disabled_user_keeps_password_but_leaves_core(self):
        manager = NaiveManager(FakeSSH())
        state = state_with_client(enabled=False)
        config = manager._build_singbox_config(state)
        self.assertNotIn('alice', json.dumps(config['inbounds'][0]['users']))
        self.assertEqual(state['clients']['alice']['password'], 'p:a/ss@word')

    def test_stats_proto_has_no_reflection_dependency(self):
        manager = NaiveManager(FakeSSH())
        manager._query_stats()
        command = manager.ssh.commands[-1]
        self.assertIn('docker run --rm --user root', command)
        self.assertIn('-import-path /proto -proto stats.proto', command)
        self.assertNotIn('-proto /proto/stats.proto', command)
        self.assertIn('v2ray.core.app.stats.command.StatsService/QueryStats', command)
        self.assertNotIn('reflection', command)

    def test_install_validates_caddy_before_starting_containers(self):
        manager = NaiveManager(FakeSSH())
        events = []
        with patch.object(manager, '_validate_caddyfile',
                          side_effect=lambda: events.append('validate')), \
                patch('managers.naive_manager.AWGManager') as awg_manager, \
                patch.object(manager, '_build_core_image',
                             side_effect=lambda: events.append('build')), \
                patch.object(manager, '_apply_state',
                             side_effect=lambda state, restart=True: events.append('apply')), \
                patch.object(manager, '_start_containers',
                             side_effect=lambda port, ingress_ip=None: events.append('start')):
            awg_manager.return_value.setup_host_tuning.side_effect = \
                lambda: events.append('tune')
            manager.install_protocol(
                domain='vpn.example.com', email='admin@example.com', port=443)
        self.assertEqual(events, ['validate', 'tune', 'build', 'apply', 'start'])
        awg_manager.assert_called_once_with(manager.ssh)
        awg_manager.return_value.setup_host_tuning.assert_called_once_with()
        pulls = [cmd for cmd in manager.ssh.commands if cmd.startswith('docker pull ')]
        self.assertEqual(len(pulls), 2)
        self.assertFalse(any(NaiveManager.IMAGE_NAME in cmd for cmd in pulls))

    def test_core_build_failure_prevents_config_validation(self):
        manager = NaiveManager(FakeSSH())
        with patch.object(manager, '_validate_caddyfile'), \
                patch.object(manager, '_build_core_image',
                             side_effect=RuntimeError('build failed')), \
                patch.object(manager, '_apply_state') as apply, \
                patch.object(manager, '_start_containers') as start:
            with self.assertRaisesRegex(RuntimeError, 'build failed'):
                manager.install_protocol(
                    domain='vpn.example.com', email='admin@example.com', port=443)
        apply.assert_not_called()
        start.assert_not_called()


class ContainerLifecycleTests(unittest.TestCase):
    def test_start_binds_both_public_ports_to_the_ingress_ip(self):
        manager = NaiveManager(FakeSSH())
        manager._start_containers(8443, ingress_ip='192.0.2.10')
        core = next(command for command in manager.ssh.commands
                    if 'docker run -d' in command
                    and '--name amnezia-naive ' in command)
        self.assertIn('-p 192.0.2.10:80:80/tcp', core)
        self.assertIn('-p 192.0.2.10:8443:443/tcp', core)

        plain = NaiveManager(FakeSSH())
        plain._start_containers(443)
        core = next(command for command in plain.ssh.commands
                    if 'docker run -d' in command
                    and '--name amnezia-naive ' in command)
        self.assertIn('-p 80:80/tcp -p 443:443/tcp', core)

    def test_install_forwards_the_ingress_ip(self):
        manager = NaiveManager(FakeSSH())
        with patch.object(manager, '_validate_caddyfile'), \
                patch.object(manager, '_build_core_image'), \
                patch.object(manager, '_apply_state'), \
                patch.object(manager, '_start_containers') as start:
            manager.install_protocol(
                domain='vpn.example.com', email='admin@example.com', port=443,
                ingress_ip='192.0.2.10')
        start.assert_called_once_with(443, ingress_ip='192.0.2.10')

    def test_recreate_collects_stats_and_uses_the_saved_port(self):
        state = state_with_client()
        state['port'] = 8443
        manager = NaiveManager(FakeSSH(files={
            NaiveManager.STATE_PATH: json.dumps(state)}))
        with patch.object(manager, '_collect_stats') as collect, \
                patch.object(manager, '_start_containers') as start:
            result = manager.recreate_container(ingress_ip='192.0.2.10')
        self.assertEqual(result, {'port': 8443})
        collect.assert_called_once()
        start.assert_called_once_with(8443, ingress_ip='192.0.2.10')

    def test_failed_bound_recreate_restores_both_containers(self):
        manager = NaiveManager(FakeSSH(files={
            NaiveManager.STATE_PATH: json.dumps(state_with_client())}))
        with patch.object(manager, '_collect_stats'), \
                patch.object(manager, '_start_containers',
                             side_effect=[RuntimeError('bind failed'), None]) as start:
            with self.assertRaisesRegex(RuntimeError, 'restored without the binding'):
                manager.recreate_container(ingress_ip='192.0.2.10')
        self.assertEqual(start.call_args_list, [
            call(443, ingress_ip='192.0.2.10'),
            call(443),
        ])

    def test_recreate_reports_a_failed_rollback(self):
        manager = NaiveManager(FakeSSH(files={
            NaiveManager.STATE_PATH: json.dumps(state_with_client())}))
        with patch.object(manager, '_collect_stats'), \
                patch.object(manager, '_start_containers',
                             side_effect=[RuntimeError('bind failed'),
                                          RuntimeError('disk full')]):
            with self.assertRaisesRegex(RuntimeError, 'unbound restore also failed'):
                manager.recreate_container(ingress_ip='192.0.2.10')


class ServerConfigTests(unittest.TestCase):
    def test_failed_save_restores_config_and_restarts_both_containers(self):
        old_config = '{"inbounds":[{"type":"naive","tag":"old"}]}'
        ssh = FakeSSH(files={
            NaiveManager.STATE_PATH: json.dumps(state_with_client()),
            NaiveManager.CONFIG_PATH: old_config,
        })
        manager = NaiveManager(ssh)
        candidate = {'inbounds': [{'type': 'naive', 'tag': 'new'}]}
        with patch.object(manager, '_validate_core_config'), \
                patch.object(manager, '_restart_core', side_effect=RuntimeError('restart failed')):
            with self.assertRaisesRegex(RuntimeError, 'restart failed'):
                manager.save_server_config(config_text=json.dumps(candidate))
        self.assertEqual(ssh.files[NaiveManager.CONFIG_PATH], old_config)
        self.assertEqual(ssh.commands[-2:], [
            'docker restart amnezia-naive || true',
            'docker restart amnezia-naive-caddy || true',
        ])


class ClientTests(unittest.TestCase):
    def manager(self, state=None, stats=None):
        ssh = FakeSSH(
            files={NaiveManager.STATE_PATH: json.dumps(state or state_with_client())},
            stats=stats,
        )
        return NaiveManager(ssh)

    def test_link_percent_encodes_credentials_and_fragment(self):
        manager = self.manager()
        link = manager.get_client_config(client_id='alice', server_host='ignored.example')
        self.assertEqual(
            link,
            'naive+https://alice:p%3Aa%2Fss%40word@vpn.example.com:443#Alice%20%2F%20mobile')

    def test_domain_and_public_port_override_ssh_endpoint(self):
        manager = self.manager()
        link = manager.get_client_config(
            client_id='alice', server_host='10.0.0.2', port=443, public_port=8443)
        self.assertIn('@vpn.example.com:8443#', link)

    def test_explicit_public_host_overrides_tls_domain(self):
        manager = self.manager()
        link = manager.get_client_config(
            client_id='alice', server_host='10.0.0.2', port=443,
            public_host='entry.example.net', public_port=8443)
        self.assertIn('@entry.example.net:8443#', link)

    def test_add_client_generates_credentials_and_quota(self):
        manager = self.manager(state_with_client())
        with patch.object(manager, '_apply_state') as apply:
            result = manager.add_client(name='Bob phone', naive_quota='1073741824')
        state = apply.call_args.args[0]
        self.assertIn('Bob_phone', state['clients'])
        self.assertEqual(state['clients']['Bob_phone']['quota'], 1073741824)
        self.assertTrue(result['config'].startswith('naive+https://Bob_phone:'))

    def test_duplicate_names_get_distinct_credentials_and_ids(self):
        manager = self.manager()
        first = manager.add_client(name='iPhone', secret='first-secret')
        second = manager.add_client(name='iPhone', secret='second-secret')
        third = manager.add_client(name='iPhone', secret='third-secret')
        state = json.loads(manager.ssh.files[NaiveManager.STATE_PATH])
        self.assertEqual(first['client_id'], 'iPhone')
        self.assertEqual(second['client_id'], 'iPhone_1')
        self.assertEqual(third['client_id'], 'iPhone_2')
        self.assertEqual(state['clients']['iPhone']['password'], 'first-secret')
        self.assertEqual(state['clients']['iPhone_1']['password'], 'second-secret')
        self.assertEqual(state['clients']['iPhone_2']['password'], 'third-secret')
        self.assertEqual(len({first['config'], second['config'], third['config']}), 3)

    def test_reject_negative_quota(self):
        manager = self.manager()
        with self.assertRaises(ValueError):
            manager.add_client(name='Bob', naive_quota=-1)

    def test_disable_then_enable_preserves_link_password(self):
        manager = self.manager()
        states = []
        with patch.object(manager, '_apply_state', side_effect=lambda state, restart=True: states.append(state)):
            manager.toggle_client(client_id='alice', enable=False)
            self.assertFalse(states[-1]['clients']['alice']['enabled'])
            manager.toggle_client(client_id='alice', enable=True)
        self.assertTrue(states[-1]['clients']['alice']['enabled'])
        self.assertEqual(states[-1]['clients']['alice']['password'], 'p:a/ss@word')

    def test_quota_is_persistent_and_editable(self):
        manager = self.manager(state_with_client(quota=100))
        with patch.object(manager, '_apply_state') as apply:
            manager.edit_client(client_id='alice', new_params={'naive_quota': ''})
        self.assertIsNone(apply.call_args.args[0]['clients']['alice']['quota'])

    def test_cannot_enable_exhausted_quota(self):
        manager = self.manager(state_with_client(
            quota=100, dataReceivedBytes=60, dataSentBytes=40))
        with self.assertRaisesRegex(RuntimeError, 'quota is exhausted'):
            manager.toggle_client(client_id='alice', enable=True)


class UsageTests(unittest.TestCase):
    def manager(self, client_overrides=None, stats=None):
        state = state_with_client(**(client_overrides or {}))
        ssh = FakeSSH(files={NaiveManager.STATE_PATH: json.dumps(state)}, stats=stats)
        return NaiveManager(ssh), state

    def test_string_int64_counters_are_accumulated(self):
        manager, _ = self.manager(stats=[
            stat('alice', 'downlink', '100'), stat('alice', 'uplink', '25')])
        clients = manager.get_clients()
        data = clients[0]['userData']
        self.assertEqual(data['dataReceivedBytes'], 25)
        self.assertEqual(data['dataSentBytes'], 100)
        self.assertTrue(data['traffic_valid'])

    def test_second_poll_adds_only_delta(self):
        manager, _ = self.manager(stats=[
            stat('alice', 'downlink', 100), stat('alice', 'uplink', 25)])
        manager.get_clients()
        manager.ssh.stats = [stat('alice', 'downlink', 160), stat('alice', 'uplink', 35)]
        data = manager.get_clients()[0]['userData']
        self.assertEqual(data['dataReceivedBytes'], 35)
        self.assertEqual(data['dataSentBytes'], 160)

    def test_core_restart_does_not_reset_total(self):
        manager, _ = self.manager(client_overrides={
            'dataReceivedBytes': 500,
            'dataSentBytes': 200,
            'rawReceivedBytes': 400,
            'rawSentBytes': 150,
        }, stats=[stat('alice', 'downlink', 20), stat('alice', 'uplink', 5)])
        data = manager.get_clients()[0]['userData']
        self.assertEqual(data['dataReceivedBytes'], 205)
        self.assertEqual(data['dataSentBytes'], 520)
        saved = json.loads(manager.ssh.files[NaiveManager.STATE_PATH])
        self.assertEqual(saved['stats_direction_version'], 2)
        # The one-time migration must not swap the totals again on the next poll.
        data = manager.get_clients()[0]['userData']
        self.assertEqual(data['dataReceivedBytes'], 205)
        self.assertEqual(data['dataSentBytes'], 520)

    def test_stats_failure_retains_totals_and_marks_sample_invalid(self):
        manager, _ = self.manager(client_overrides={
            'dataReceivedBytes': 500, 'dataSentBytes': 200}, stats=None)
        data = manager.get_clients()[0]['userData']
        self.assertEqual(data['dataReceivedBytes'], 500)
        self.assertEqual(data['dataSentBytes'], 200)
        self.assertFalse(data['traffic_valid'])

    def test_disabled_users_final_delta_is_collected_before_restart(self):
        manager, _ = self.manager(client_overrides={
            'enabled': False,
            'dataReceivedBytes': 100,
            'dataSentBytes': 50,
            'rawReceivedBytes': 80,
            'rawSentBytes': 40,
        }, stats=[stat('alice', 'downlink', 95), stat('alice', 'uplink', 45)])
        # A stopped Caddy must not suppress the final read from a live core.
        with patch.object(manager, 'check_container_running', return_value=False):
            manager._restart_core()
        saved = json.loads(manager.ssh.files[NaiveManager.STATE_PATH])['clients']['alice']
        self.assertEqual(saved['dataReceivedBytes'], 55)
        self.assertEqual(saved['dataSentBytes'], 115)
        stats_index = next(i for i, cmd in enumerate(manager.ssh.commands)
                           if 'StatsService/QueryStats' in cmd)
        restart_index = manager.ssh.commands.index('docker restart amnezia-naive')
        caddy_restart_index = manager.ssh.commands.index('docker restart amnezia-naive-caddy')
        self.assertLess(stats_index, restart_index)
        self.assertLess(restart_index, caddy_restart_index)

    def test_quota_auto_disables_and_persists_final_usage(self):
        manager, _ = self.manager(client_overrides={'quota': 125}, stats=[
            stat('alice', 'downlink', 100), stat('alice', 'uplink', 25)])
        with patch.object(manager, '_apply_state') as apply:
            clients = manager.get_clients()
        self.assertFalse(clients[0]['enabled'])
        state = apply.call_args.args[0]
        self.assertFalse(state['clients']['alice']['enabled'])
        self.assertEqual(state['clients']['alice']['dataReceivedBytes'], 25)
        self.assertEqual(state['clients']['alice']['dataSentBytes'], 100)


class BackupTests(unittest.TestCase):
    def test_restore_restarts_caddy_and_uses_host_configuration(self):
        ssh = FakeSSH()
        manager = BackupManager(ssh)
        self.assertEqual(manager._paths_for('naive', 'amnezia-naive'), {
            'host': ['/opt/amnezia/naive'], 'container': []})
        with patch.object(manager, '_fetch_remote_archive',
                          return_value=('/tmp/fake.tgz', None)), \
                patch.object(manager, 'inspect_archive', return_value={
                    'status': 'success', 'info': {'protocol': 'naive'}}), \
                patch('os.remove'):
            result = manager.restore_backup(
                'naive', 'amnezia-naive', 'naive-20261226T000000Z.tar.gz')
        self.assertEqual(result['status'], 'success')
        self.assertIn('/opt/amnezia/naive', ssh.scripts[-1])
        self.assertIn('docker restart amnezia-naive-caddy', ssh.scripts[-1])


class SiteTests(unittest.TestCase):
    def test_index_is_publicly_readable_and_editable(self):
        ssh = FakeSSH()
        manager = NaiveManager(ssh)
        manager.save_site_index(html='<h1>Fallback</h1>')
        self.assertEqual(ssh.files[NaiveManager.INDEX_PATH], '<h1>Fallback</h1>')
        self.assertEqual(manager.get_site_index(), '<h1>Fallback</h1>')


class NaiveTemplateTests(unittest.TestCase):
    def test_action_buttons_use_the_same_two_by_two_grid_as_the_proxy_card(self):
        page = (Path(__file__).resolve().parents[1]
                / 'templates' / 'server.html').read_text(encoding='utf-8')
        start = page.index("} else if (protoBase(proto) === 'naive') {")
        end = page.index("} else if (protoBase(proto) === 'xray') {", start)
        block = page[start:end]
        self.assertEqual(block.count('class="proxy-actions-grid"'), 1)
        self.assertEqual(block.count('<button class='), 4)
        self.assertNotIn('style="flex:1"', block)


if __name__ == '__main__':
    unittest.main()
