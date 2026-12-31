"""Run-scoped caching, batched file installation and rebuild coordination."""
import contextlib
import hashlib
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

import app as panel
from subscription_runtime import SubscriptionBuildContext, SubscriptionFileBatch, memoize_manager_reads
from tests.test_subscription_service import opt_in, state


class FakeSSH:
    def __init__(self, initial_output=''):
        self.initial_output = initial_output
        self.commands = []
        self.uploads = []

    def run_sudo_command(self, command, timeout=60):
        self.commands.append(command)
        if len(self.commands) == 1:
            return self.initial_output, '', 0
        return '', '', 0

    @contextlib.contextmanager
    def private_staging(self, sudo_cleanup=False):
        yield '/tmp/amnezia-private.test'

    def upload_file(self, content, remote_path):
        self.uploads.append((content, remote_path))


class ReadCacheTests(unittest.TestCase):
    def test_repeated_reads_hit_the_remote_only_once(self):
        read = Mock(return_value=[])
        manager = SimpleNamespace(_get_clients_table=read)
        memoize_manager_reads(manager, 'xray')
        manager._get_clients_table(strict=False)
        manager._get_clients_table(strict=False)
        manager._get_clients_table(strict=True)
        self.assertEqual(read.call_count, 2)

    def test_context_shares_managers_and_warp_snapshots(self):
        context = SubscriptionBuildContext()
        server = {'uid': 'node'}
        factory = Mock(side_effect=lambda ssh, protocol: SimpleNamespace())
        loader = Mock(return_value={'active': True})
        first = context.manager('ssh', server, 'xray', factory)
        second = context.manager('ssh', server, 'xray', factory)
        self.assertIs(first, second)
        factory.assert_called_once_with('ssh', 'xray')
        self.assertEqual(context.warp_context(server, 'awg', loader), {'active': True})
        self.assertEqual(context.warp_context(server, 'awg', loader), {'active': True})
        loader.assert_called_once_with(server, 'awg')


class FileBatchTests(unittest.TestCase):
    def test_unchanged_pair_is_not_uploaded(self):
        token = 'a' * 32
        payloads = {token: 'YQ==', token + '.shadowrocket': 'Yg=='}
        initial = ''.join(
            f'{hashlib.sha256(content.encode()).hexdigest()}  /opt/amnezia/nginx/html/sub/{name}\n'
            for name, content in payloads.items())
        ssh = FakeSSH(initial)
        batch = SubscriptionFileBatch(ssh, '/opt/amnezia/nginx/html/sub')
        self.assertTrue(batch.stage(token, payloads[token],
                                    payloads[token + '.shadowrocket']))
        self.assertEqual(batch.commit({token}), {'changed': 0, 'removed': 0})
        self.assertEqual(len(ssh.commands), 1)
        self.assertEqual(ssh.uploads, [])

    def test_one_manifest_installs_all_users_and_prunes_only_stale_tokens(self):
        stale = 'f' * 32
        initial = (f'{"0" * 64}  /opt/amnezia/nginx/html/sub/{stale}\n'
                   f'{"0" * 64}  /opt/amnezia/nginx/html/sub/{stale}.shadowrocket\n'
                   f'{"0" * 64}  /opt/amnezia/nginx/html/sub/index.html\n')
        ssh = FakeSSH(initial)
        batch = SubscriptionFileBatch(ssh, '/opt/amnezia/nginx/html/sub')
        tokens = ('a' * 32, 'b' * 32)
        for token in tokens:
            self.assertFalse(batch.stage(token, 'YQ==', 'Yg=='))
        result = batch.commit(set(tokens))
        self.assertEqual(result, {'changed': 4, 'removed': 2})
        self.assertEqual(len(ssh.uploads), 1)
        manifest, path = ssh.uploads[0]
        self.assertEqual(path, '/tmp/amnezia-private.test/subscriptions.tsv')
        rows = [line.split('\t') for line in manifest.splitlines()]
        self.assertEqual(len(rows), 4)
        self.assertEqual({name for name, payload in rows},
                         {name for token in tokens
                          for name in (token, token + '.shadowrocket')})
        self.assertTrue(all(payload in ('YQ==', 'Yg==') for name, payload in rows))
        install = ssh.commands[-1]
        self.assertIn('base64 -d', install)
        self.assertIn(stale, install)
        self.assertNotIn('index.html', install)

    def test_stale_only_run_does_not_create_a_manifest(self):
        stale = 'c' * 32
        ssh = FakeSSH(f'{"0" * 64}  /opt/amnezia/nginx/html/sub/{stale}\n')
        batch = SubscriptionFileBatch(ssh, '/opt/amnezia/nginx/html/sub')
        self.assertEqual(batch.commit(set()), {'changed': 0, 'removed': 1})
        self.assertEqual(ssh.uploads, [])
        self.assertIn('rm -f', ssh.commands[-1])

    def test_unsafe_manifest_names_and_payloads_are_rejected(self):
        for token, payload in (('../secret', 'YQ=='), ('a' * 32, 'bad\npayload')):
            with self.subTest(token=token, payload=payload):
                batch = SubscriptionFileBatch(FakeSSH(), '/opt/amnezia/nginx/html/sub')
                batch.stage(token, payload, 'Yg==')
                with self.assertRaises(ValueError):
                    batch.commit()


class MaskDomainTests(unittest.TestCase):
    def test_metadata_lookup_does_not_run_full_status(self):
        server = state()['servers'][0]
        ssh = Mock()
        nginx = Mock()
        nginx._read_metadata.return_value = {'domain': 'mask.example'}
        nginx.get_server_status.side_effect = AssertionError('full status is too expensive')
        with patch.object(panel, 'get_ssh', return_value=ssh), \
             patch('managers.nginx_manager.NginxManager', return_value=nginx):
            self.assertEqual(panel._subscription_mask_domain(server), 'mask.example')
        nginx.get_server_status.assert_not_called()
        nginx._get_server_config.assert_not_called()

    def test_config_is_only_a_fallback_when_metadata_has_no_domain(self):
        server = state()['servers'][0]
        nginx = Mock()
        nginx._read_metadata.return_value = {}
        nginx._get_server_config.return_value = 'server {\n server_name fallback.example;\n}'
        nginx._parse_domain.side_effect = lambda config: 'fallback.example'
        with patch.object(panel, 'get_ssh', return_value=Mock()), \
             patch('managers.nginx_manager.NginxManager', return_value=nginx):
            self.assertEqual(panel._subscription_mask_domain(server), 'fallback.example')


class PersistenceAndCoordinationTests(unittest.TestCase):
    def test_one_build_context_is_shared_across_users(self):
        data = opt_in(state())
        data['users'].append(dict(id='u2', username='bob'))
        data['user_connections'].append(
            dict(id='c2', user_id='u2', server_id=1,
                 protocol='xray', client_id='peer-2'))
        manager = Mock()
        manager.get_client_config.side_effect = (
            lambda protocol, client_id, *args, **kwargs:
            f'vless://{client_id}@entry.example:443')
        factory = Mock(return_value=manager)
        batch = Mock()
        batch.stage.return_value = False
        from subscription_runtime import SubscriptionBuildContext
        context = SubscriptionBuildContext()
        settings = panel.subscription_settings(data)
        with patch.object(panel, 'get_ssh', return_value=Mock()), \
             patch.object(panel, 'get_protocol_manager', factory), \
             patch.object(panel, 'protocol_public_endpoint',
                          return_value=('entry.example', None)):
            for user in data['users']:
                panel.push_user_subscription(
                    data, user, settings, data['servers'][0],
                    build_context=context, file_batch=batch)
        factory.assert_called_once()
        self.assertEqual(manager.get_client_config.call_count, 2)
        self.assertEqual(batch.stage.call_count, 2)

    def test_full_sync_does_not_prune_a_failed_users_previous_file(self):
        data = opt_in(state())
        data['users'].append(dict(id='u2', username='bob', sub_token='b' * 32))
        data['users'][0]['sub_token'] = 'a' * 32
        data['user_connections'].append(
            dict(id='c2', user_id='u2', server_id=1,
                 protocol='xray', client_id='peer-2'))
        batch = Mock()
        batch.commit.return_value = {'changed': 0, 'removed': 0}

        def push(data, user, *args, **kwargs):
            if user['id'] == 'u2':
                raise RuntimeError('temporary SSH failure')
            return user['sub_token'], 1, [], True

        with patch.object(panel, 'load_data', return_value=data), \
             patch.object(panel, '_subscription_mask_domain', return_value='mask.example'), \
             patch.object(panel, '_open_subscription_batch', return_value=(Mock(), batch)), \
             patch.object(panel, 'push_user_subscription', side_effect=push), \
             patch.object(panel, '_persist_subscription_results', Mock()), \
             patch.object(panel, '_apply_subscription_config', Mock()):
            outcome = panel.auto_push_subscriptions(data)
        self.assertEqual(outcome['failed_users'], ['u2'])
        batch.commit.assert_called_once_with({'a' * 32, 'b' * 32})

    def test_only_subscription_fields_are_merged_into_latest_data(self):
        latest = state()
        latest['users'][0]['username'] = 'renamed-concurrently'
        latest['settings']['appearance'] = {'title': 'Concurrent change'}
        row = {'user_id': 'u1', 'original_token': None,
               'sub_token': 'a' * 32, 'sub_url': 'https://mask.example/sub/' + 'a' * 32}
        with patch.object(panel, 'load_data', return_value=latest), \
             patch.object(panel, 'save_data', Mock()) as save:
            self.assertEqual(panel._persist_subscription_results([row]), 1)
        saved = save.call_args.args[0]
        self.assertEqual(saved['users'][0]['username'], 'renamed-concurrently')
        self.assertEqual(saved['settings']['appearance']['title'], 'Concurrent change')
        self.assertEqual(saved['users'][0]['sub_token'], 'a' * 32)

    def test_a_concurrent_token_reset_wins_the_compare_and_swap(self):
        latest = state()
        latest['users'][0]['sub_token'] = 'b' * 32
        row = {'user_id': 'u1', 'original_token': 'a' * 32,
               'sub_token': 'c' * 32, 'sub_url': 'https://old.example/c'}
        with patch.object(panel, 'load_data', return_value=latest), \
             patch.object(panel, 'save_data', Mock()) as save:
            self.assertEqual(panel._persist_subscription_results([row]), 0)
        save.assert_not_called()
        self.assertEqual(latest['users'][0]['sub_token'], 'b' * 32)

    def test_auto_push_skips_while_another_build_holds_the_lock(self):
        lock = panel._SUBSCRIPTION_BUILD_LOCK
        self.assertTrue(lock.acquire(blocking=False))
        self.addCleanup(lambda: lock.release() if lock.locked() else None)
        with patch.object(panel, 'load_data', Mock()) as load:
            self.assertEqual(panel.auto_push_subscriptions(state()), {'status': 'busy'})
        load.assert_not_called()

    def test_monitor_rebuilds_only_changed_users_between_full_syncs(self):
        data = opt_in(state())
        auto = Mock(return_value={'status': 'success'})
        with patch.object(panel, '_subscription_monitor_users', {}), \
             patch.object(panel, '_subscription_monitor_settings', ''), \
             patch.object(panel, '_subscription_last_full', 0.0), \
             patch.object(panel, 'load_data', return_value=data), \
             patch.object(panel, '_auto_push_subscriptions_locked', auto), \
             patch.object(panel, '_apply_subscription_config', Mock()) as apply:
            panel._subscription_monitor_pass(now=100)
            panel._subscription_monitor_pass(now=200)
            self.assertEqual(apply.call_count, 1)
            data['users'][0]['traffic_used'] = 123
            panel._subscription_monitor_pass(now=300)
            panel._subscription_monitor_pass(now=4000)
        self.assertEqual(auto.call_args_list[0].args, (data, None))
        self.assertEqual(auto.call_args_list[1].args, (data, ['u1']))
        self.assertEqual(auto.call_args_list[2].args, (data, None))


class BackgroundJobTests(unittest.TestCase):
    def request(self):
        return SimpleNamespace(cookies={}, headers={})

    def test_api_can_start_a_background_push(self):
        data = opt_in(state())
        with patch.object(panel, '_check_admin', return_value=True), \
             patch.object(panel, 'load_data', return_value=data), \
             patch.object(panel, '_start_subscription_push_job',
                          return_value={'job_id': 'job1', 'status': 'queued'}):
            result = panel.api_subscription_push(
                self.request(), panel.SubscriptionPushRequest(background=True))
        self.assertEqual(result, {'job_id': 'job1', 'status': 'queued'})

    def test_duplicate_background_start_reuses_the_active_job(self):
        jobs = {}
        with patch.object(panel, '_SUBSCRIPTION_PUSH_JOBS', jobs), \
             patch.object(panel.threading, 'Thread', Mock()) as thread:
            first = panel._start_subscription_push_job()
            second = panel._start_subscription_push_job()
        self.assertEqual(first['job_id'], second['job_id'])
        self.assertEqual(thread.call_count, 1)

    def test_completed_job_returns_the_manual_build_result(self):
        data = opt_in(state())
        jobs = {'job1': {'job_id': 'job1', 'status': 'queued', 'created_at': 1}}
        outcome = {'pushed': [], 'errors': [], 'path': 'sub',
                   'domain': 'mask.example', 'duration_seconds': 0.1}
        with patch.object(panel, '_SUBSCRIPTION_PUSH_JOBS', jobs), \
             patch.object(panel, 'load_data', return_value=data), \
             patch.object(panel, 'push_all_subscriptions', return_value=outcome), \
             patch.object(panel, '_check_admin', return_value=True):
            panel._run_subscription_push_job('job1')
            result = panel.api_subscription_push_status(self.request(), 'job1')
        self.assertEqual(result['status'], 'success')
        self.assertEqual(result['domain'], 'mask.example')
        self.assertEqual(result['job_id'], 'job1')


if __name__ == '__main__':
    unittest.main()
