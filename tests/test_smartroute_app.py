"""App-level wiring for the Smart Route self-heal.

The reconcile pass and the timer migration are started as background tasks, so
their gating (installed/enabled, done_at, pending count, the hook after a plugin
update) is not exercised by the service tests. These mirror the RKN/ICMP
migration tests: import the real app, patch every file and SSH side effect.
"""
import asyncio
import copy
import unittest
from contextlib import ExitStack
from unittest.mock import patch

from httpx import ASGITransport, AsyncClient

from smartroute_service import SmartRouteError


class SmartRouteAppCase(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        import app
        self.app = app
        self.data = {
            'servers': [
                {'name': 'A', 'uid': 'uid-a', 'host': '192.0.2.1',
                 'smartroute': {'installed': True, 'enabled': True},
                 'protocols': {'awg2': {'exit_link': {'exit_uid': 'E',
                                                      'smart_route': True}}}},
            ],
            'settings': {'appearance': {'title': 'x'}},
        }
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(patch.object(
            app, 'load_data', side_effect=lambda: copy.deepcopy(self.data)))
        self.stack.enter_context(patch.object(app, 'save_data', side_effect=self._save))
        self.stack.enter_context(patch.object(app, 'SMARTR_TIMER_MIGRATION', True))
        self.stack.enter_context(patch.object(app, 'SMARTR_TIMER_MIGRATION_DELAY', 0))

    def _save(self, data):
        self.data = copy.deepcopy(data)


class TimerMigrationTests(SmartRouteAppCase):
    async def test_writes_done_at_when_nothing_is_pending(self):
        async def fake(_server_id=None):
            return [{'server': 'A', 'uid': 'uid-a', 'state': 'unchanged'}]

        with patch.object(self.app.smartroute_svc, 'migrate_timer', side_effect=fake):
            await self.app.smartroute_timer_migration()
        rec = self.data['panel_migrations']['smartroute_timer_v1']
        self.assertTrue(rec['done_at'])
        self.assertEqual(rec['pending'], 0)

    async def test_failed_host_keeps_the_migration_pending(self):
        async def fake(_server_id=None):
            return [{'server': 'A', 'uid': 'uid-a', 'state': 'failed-not-armed'}]

        with patch.object(self.app.smartroute_svc, 'migrate_timer', side_effect=fake):
            await self.app.smartroute_timer_migration()
        rec = self.data['panel_migrations']['smartroute_timer_v1']
        self.assertNotIn('done_at', rec)
        self.assertEqual(rec['pending'], 1)

    async def test_done_at_skips_the_whole_pass(self):
        self.data['panel_migrations'] = {'smartroute_timer_v1': {'done_at': 'yes'}}
        with patch.object(self.app.smartroute_svc, 'migrate_timer') as migrate:
            await self.app.smartroute_timer_migration()
        migrate.assert_not_called()

    async def test_disabled_by_the_environment_flag(self):
        with patch.object(self.app, 'SMARTR_TIMER_MIGRATION', False), \
                patch.object(self.app.smartroute_svc, 'migrate_timer') as migrate:
            await self.app.smartroute_timer_migration()
        migrate.assert_not_called()


class WarpPolicyEndpointTests(SmartRouteAppCase):
    async def test_only_admins_can_save_warp_policy(self):
        body = {'server_uid': 'uid-a', 'cidrs': ['198.51.100.0/24'],
                'domains': ['shop.example.com'], 'collect': True,
                'exit_uid': 'exit-node-uid'}
        path = '/api/servers/0/smartroute/warp'
        async with AsyncClient(transport=ASGITransport(app=self.app.app),
                               base_url='http://example.com') as client:
            with patch.object(self.app.smartroute_svc, 'set_warp_policy',
                              return_value={'status': 'success', 'warp': {}}) as save, \
                    patch.object(self.app, 'get_current_user', return_value=None) as current_user:
                self.assertEqual((await client.post(path, json=body)).status_code, 401)
                current_user.return_value = {'id': 'test', 'role': 'user', 'enabled': True}
                self.assertEqual((await client.post(path, json=body)).status_code, 403)
                save.assert_not_called()
                current_user.return_value = {'id': 'test', 'role': 'admin', 'enabled': True}
                response = await client.post(path, json=body)
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.json(), {'status': 'success', 'warp': {}})
                save.assert_awaited_once_with(
                    0, 'uid-a', ['198.51.100.0/24'],
                    ['shop.example.com'], True, exit_uid='exit-node-uid')


class FullWarpGuardWiringTests(SmartRouteAppCase):
    async def test_service_reads_full_warp_state_for_protocol(self):
        with patch.object(self.app, 'srv_warp_ctx', return_value={'active': True}) as ctx:
            self.assertTrue(self.app.smartroute_svc._warp_active({'uid': 'uid-a'}, 'awg2'))
            ctx.assert_called_once_with({'uid': 'uid-a'}, 'awg2')


class ReconcilePassTests(SmartRouteAppCase):
    async def test_logs_a_repaired_instance(self):
        async def fake(_server_id=None):
            return [{'server': 'A', 'protocol': 'awg2', 'throw_routes': 0,
                     'repaired': True, 'throw_routes_after': 8664}]

        with patch.object(self.app.smartroute_svc, 'reconcile', side_effect=fake), \
                self.assertLogs('app', level='WARNING') as logs:
            await self.app.smartroute_reconcile_pass()
        self.assertTrue(any('re-applied' in line for line in logs.output))

    async def test_survives_a_failing_service(self):
        # The loop must never die on one bad pass: the next round retries.
        async def boom(_server_id=None):
            raise RuntimeError('ssh exploded')

        with patch.object(self.app.smartroute_svc, 'reconcile', side_effect=boom):
            self.assertEqual(await self.app.smartroute_reconcile_pass(), [])

    async def test_hook_after_plugin_update_calls_reconcile(self):
        calls = []

        async def fake(server_id):
            calls.append(server_id)

        with patch.object(self.app.smartroute_svc, 'reconcile', side_effect=fake):
            await self.app._smartroute_reconcile_after(3)
        self.assertEqual(calls, [3])

    async def test_hook_never_raises(self):
        async def boom(_server_id):
            raise SmartRouteError('ssh_failed', 'nope')

        with patch.object(self.app.smartroute_svc, 'reconcile', side_effect=boom):
            await self.app._smartroute_reconcile_after(0)   # no exception


if __name__ == '__main__':
    unittest.main()
