"""Server inventory deletion preserves accounting without requiring SSH.

The legacy remote-cleanup path stays fail-stop. The explicit panel-only path
never contacts the host and archives leftover rows as unverified.
"""
import asyncio
import copy
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

import app as panel
from peer_recovery import RecoveryError


def state(connections=None):
    return {
        'servers': [dict(uid='node-a', name='a', host='192.0.2.1', protocols={'awg3': {}})],
        'users': [dict(id='u', enabled=True, traffic_used=450, traffic_total=700)],
        'user_connections': connections if connections is not None else [
            dict(id='link', user_id='u', server_id=0, protocol='awg3',
                 client_id='peer', last_bytes=10),
        ],
    }


class ServerDeleteAccountingTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.data = state()
        self.saved = []
        self.commits = []
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.data_file = Path(self.tmp.name) / 'data.json'
        self.data_file.write_bytes(json.dumps(self.data).encode())
        self.stack = []
        self.addCleanup(lambda: [p.stop() for p in reversed(self.stack)])
        actor = {'id': 'admin', 'role': 'admin'}
        self.patch('_check_admin', lambda request: actor)
        self.patch('load_data', lambda: copy.deepcopy(self.data))
        self.patch('get_current_user', lambda request: actor)
        self.patch('DATA_FILE', str(self.data_file))
        self.patch('save_data', Mock(side_effect=lambda value: self.saved.append(copy.deepcopy(value))))
        self.patch('commit_finalize', Mock(side_effect=self._commit))
        self.patch('_finish_locked_worker', AsyncMock())
        self.patch('drop_ssh', Mock())
        self.exit = Mock()
        self.exit.detach_entries_for_exit = AsyncMock(return_value=[])
        self.exit.forget_entry_peers = AsyncMock(return_value=[])
        self.patch('exit_link_svc', self.exit)
        self.request = SimpleNamespace(
            cookies={}, headers={'host': 'localhost', 'origin': 'http://localhost'},
            base_url='http://localhost/', client=None,
        )

    def patch(self, name, value):
        p = patch.object(panel, name, value)
        self.stack.append(p)
        p.start()

    def _commit(self, data_file, operation_id, actor, kind, intent, before, after):
        self.commits.append({'kind': kind, 'before': before, 'after': copy.deepcopy(after)})
        return {'status': 'success', 'operation_id': operation_id, 'replayed': False,
                'counters_verified_final': False}

    async def delete(self, **kwargs):
        return await panel.api_delete_server(self.request, 0, server_uid='node-a', **kwargs)

    def status(self, result):
        return result.status_code if hasattr(result, 'status_code') else 200

    def body(self, result):
        return json.loads(result.body) if hasattr(result, 'body') else result

    async def test_delete_without_archive_names_the_blocking_rows(self):
        with patch.object(panel, 'get_ssh', side_effect=AssertionError('SSH forbidden')):
            result = await self.delete()
        self.assertEqual(self.status(result), 409)
        payload = self.body(result)
        self.assertEqual(payload['code'], 'traffic_finalization_required')
        self.assertEqual(payload['blocking'], [{
            'connection_id': 'link', 'user_id': 'u',
            'protocol': 'awg3', 'client_id': 'peer'}])
        self.assertEqual(self.saved, [])
        self.assertEqual(self.data['servers'][0]['uid'], 'node-a')

    async def test_panel_only_delete_never_contacts_the_server_and_archives_unverified_rows(self):
        with patch.object(panel, 'get_ssh', side_effect=AssertionError('SSH forbidden')), \
             patch.object(panel, '_probe_blocking_peer', side_effect=AssertionError('probe forbidden')):
            result = await self.delete(panel_only=True)
        self.assertEqual(self.status(result), 200)
        self.assertEqual(self.body(result), {
            'status': 'success', 'panel_only': True, 'archived': 1,
        })
        self.exit.detach_entries_for_exit.assert_not_called()
        self.exit.forget_entry_peers.assert_not_called()
        self.assertEqual(len(self.commits), 1)
        after = self.commits[0]['after']
        self.assertEqual(after['servers'], [])
        self.assertEqual(after['user_connections'], [])
        tombstone = after['accounting_recoveries'][0]
        self.assertEqual(tombstone['operation'], 'server_panel_remove_unverified')
        self.assertIsNone(tombstone['observed_bytes'])
        self.assertEqual(tombstone['committed_delta'], 0)
        self.assertFalse(tombstone['quiescent'])
        self.assertFalse(tombstone['counters_verified_final'])
        self.assertEqual(self.commits[0]['kind'], 'server_panel_remove')

    async def test_panel_only_delete_repairs_local_references_without_remote_cleanup(self):
        self.data = {
            'servers': [
                dict(uid='node-a', name='a', host='192.0.2.1', protocols={'exit': {}}),
                dict(uid='node-b', name='b', host='192.0.2.2', protocols={
                    'awg3': {'exit_link': {'exit_uid': 'node-a', 'exit_name': 'a'}},
                }),
                dict(uid='node-c', name='c', host='192.0.2.3', protocols={}),
            ],
            'users': [dict(id='u', traffic_total=10)],
            'user_connections': [
                dict(id='removed', user_id='u', server_id=0, protocol='awg3', client_id='p1'),
                dict(id='kept', user_id='u', server_id=2, protocol='awg3', client_id='p2'),
            ],
            'settings': {
                'exit_nodes': {'default_exit_uid': 'node-a'},
                'sync': {'remnawave_server_id': 2, 'remnawave_create_conns': True},
            },
        }
        result = await self.delete(panel_only=True)
        self.assertEqual(self.status(result), 200)
        after = self.commits[0]['after']
        self.assertEqual([server['uid'] for server in after['servers']], ['node-b', 'node-c'])
        self.assertEqual(after['user_connections'][0]['server_id'], 1)
        self.assertEqual(after['settings']['exit_nodes']['default_exit_uid'], '')
        self.assertEqual(after['settings']['sync']['remnawave_server_id'], 1)
        link = after['servers'][0]['protocols']['awg3']['exit_link']
        self.assertEqual(link['stale'], 'exit_server_removed_from_panel')
        self.exit.detach_entries_for_exit.assert_not_called()
        self.exit.forget_entry_peers.assert_not_called()

    async def test_panel_only_delete_disables_sync_when_its_server_is_removed(self):
        self.data['settings'] = {
            'sync': {'remnawave_server_id': 0, 'remnawave_create_conns': True},
        }
        result = await self.delete(panel_only=True)
        self.assertEqual(self.status(result), 200)
        sync = self.commits[0]['after']['settings']['sync']
        self.assertFalse(sync['remnawave_create_conns'])
        self.assertEqual(sync['remnawave_server_id'], 0)

    async def test_archive_rejects_a_peer_that_is_still_active(self):
        with patch.object(panel, '_probe_blocking_peer', return_value=(12, False)):
            result = await self.delete(archive_blocking=True)
        self.assertEqual(self.status(result), 409)
        self.assertEqual(self.body(result)['code'], 'blocked_peer_still_active')
        self.assertEqual(self.commits, [])
        self.assertEqual(self.saved, [])

    async def test_archive_absent_peer_commits_tombstone_and_removes_server(self):
        with patch.object(panel, '_probe_blocking_peer', return_value=(None, True)):
            result = await self.delete(archive_blocking=True)
        self.assertEqual(self.status(result), 200)
        self.assertEqual(self.body(result), {'status': 'success', 'archived': 1})
        self.assertEqual(len(self.commits), 1)
        after = self.commits[0]['after']
        self.assertEqual(after['servers'], [])
        self.assertEqual(after['user_connections'], [])
        tombstone = after['accounting_recoveries'][0]
        self.assertEqual(tombstone['operation'], 'archive_blocking_absent')
        self.assertTrue(tombstone['quiescent'])
        self.assertFalse(tombstone['counters_verified_final'])
        self.assertEqual(tombstone['scope']['server_uid'], 'node-a')
        self.assertEqual(self.commits[0]['kind'], 'server_archive_delete')
        self.exit.detach_entries_for_exit.assert_not_called()

    async def test_archive_disabled_peer_commits_observed_counters(self):
        with patch.object(panel, '_probe_blocking_peer', return_value=(25, True)):
            result = await self.delete(archive_blocking=True)
        self.assertEqual(self.status(result), 200)
        after = self.commits[0]['after']
        self.assertEqual(after['users'][0]['traffic_total'], 715)  # 25 - baseline 10
        tombstone = after['accounting_recoveries'][0]
        self.assertEqual(tombstone['observed_bytes'], 25)
        self.assertEqual(tombstone['committed_delta'], 15)
        self.assertFalse(tombstone['counters_verified_final'])

    async def test_archive_aborts_when_ownership_changes_after_the_probe(self):
        def probe(server, conn):
            self.data['user_connections'][0]['id'] = 'replaced'
            return None, True
        with patch.object(panel, '_probe_blocking_peer', side_effect=probe):
            result = await self.delete(archive_blocking=True)
        self.assertEqual(self.status(result), 409)
        payload = self.body(result)
        self.assertEqual(payload['code'], 'traffic_finalization_required')
        self.assertEqual(payload['blocking'][0]['connection_id'], 'replaced')
        self.assertEqual(self.commits, [])
        self.assertEqual(self.saved, [])

    async def test_archive_aborts_when_blocked_row_moves_server_after_probe(self):
        # T017 characterization: ownership is re-read after the SSH probe;
        # a blocked row that moved to another server in the meantime is no
        # longer the probed scope, so the commit must be refused (409).
        self.data['servers'].append(dict(uid='node-b', name='b', host='192.0.2.2', protocols={}))

        def probe(server, conn):
            self.data['user_connections'][0]['server_id'] = 1
            return None, True

        with patch.object(panel, '_probe_blocking_peer', side_effect=probe):
            result = await self.delete(archive_blocking=True)
        self.assertEqual(self.status(result), 409)
        payload = self.body(result)
        self.assertEqual(payload['code'], 'traffic_finalization_required')
        self.assertEqual(self.commits, [])
        self.assertEqual(self.saved, [])

    async def test_archive_preserves_parallel_writer_changes_made_during_probe(self):
        # T017 characterization: the probe awaits SSH outside DATA_LOCK.
        # Independent changes landing during it (user fields, a connection
        # on the surviving server, a rename) must be present in the fresh
        # reload the archive commit is built from, with indices remapped.
        self.data['servers'].append(dict(uid='node-b', name='b', host='192.0.2.2', protocols={}))
        self.data['user_connections'].append(dict(
            id='kept', user_id='u', server_id=1, protocol='awg3',
            client_id='kept-peer', last_bytes=0))

        def probe(server, conn):
            self.data['users'][0]['traffic_used'] = 999
            self.data['servers'][1]['name'] = 'b-renamed'
            self.data['user_connections'].append(dict(
                id='writer', user_id='u', server_id=1, protocol='awg3',
                client_id='writer-peer', last_bytes=0))
            return 25, True

        with patch.object(panel, '_probe_blocking_peer', side_effect=probe):
            result = await self.delete(archive_blocking=True)
        self.assertEqual(self.status(result), 200)
        self.assertEqual(len(self.commits), 1)
        after = self.commits[0]['after']
        self.assertEqual([s['uid'] for s in after['servers']], ['node-b'])
        self.assertEqual(after['servers'][0]['name'], 'b-renamed')
        # Writer value 999 survives; the archived delta (25-10) applies on top.
        self.assertEqual(after['users'][0]['traffic_used'], 999 + 15)
        self.assertEqual(after['users'][0]['traffic_total'], 715)
        self.assertEqual({c['id']: c['server_id'] for c in after['user_connections']},
                         {'kept': 0, 'writer': 0})
        self.assertEqual(after['accounting_recoveries'][0]['operation'],
                         'archive_blocking_absent')

    async def test_panel_only_delete_preserves_writer_after_outer_snapshot(self):
        # T017 characterization: the pre-delete load is only a guard read.
        # A writer holding DATA_LOCK lands changes after that snapshot (and
        # a new row on the server being panel-removed); the panel-only
        # reload+commit must preserve the writer and archive both rows on
        # the removed server instead of overwriting with the old snapshot.
        self.data['servers'].append(dict(uid='node-b', name='b', host='192.0.2.2', protocols={}))
        self.data['user_connections'].append(dict(
            id='kept', user_id='u', server_id=1, protocol='awg3',
            client_id='kept-peer', last_bytes=0))
        async with panel.DATA_LOCK:
            task = asyncio.create_task(self.delete(panel_only=True))
            await asyncio.sleep(0)
            await asyncio.sleep(0)
            await asyncio.sleep(0)
            self.data['users'][0]['traffic_used'] = 321
            self.data['servers'][1]['name'] = 'b-renamed'
            self.data['user_connections'].append(dict(
                id='late', user_id='u', server_id=0, protocol='awg3',
                client_id='late-peer', last_bytes=0))
            self.data['user_connections'].append(dict(
                id='writer', user_id='u', server_id=1, protocol='awg3',
                client_id='writer-peer', last_bytes=0))
        result = await asyncio.wait_for(task, 5)
        self.assertEqual(self.status(result), 200)
        self.assertEqual(self.body(result)['archived'], 2)
        self.assertEqual(len(self.commits), 1)
        after = self.commits[0]['after']
        self.assertEqual([s['uid'] for s in after['servers']], ['node-b'])
        self.assertEqual(after['servers'][0]['name'], 'b-renamed')
        self.assertEqual(after['users'][0]['traffic_used'], 321)
        self.assertEqual({c['id']: c['server_id'] for c in after['user_connections']},
                         {'kept': 0, 'writer': 0})
        self.assertEqual(len(after['accounting_recoveries']), 2)

    async def test_non_admin_cannot_archive(self):
        self.patch('_check_admin', lambda request: False)
        result = await self.delete(archive_blocking=True)
        self.assertEqual(self.status(result), 403)
        self.assertEqual(self.commits, [])

    async def test_archive_without_blockers_uses_the_plain_delete_path(self):
        self.data['user_connections'] = []
        with patch.object(panel, '_probe_blocking_peer', side_effect=AssertionError('no probe')):
            result = await self.delete(archive_blocking=True)
        self.assertEqual(self.status(result), 200)
        self.assertEqual(self.body(result), {'status': 'success'})
        self.assertEqual(self.commits, [])
        self.assertEqual(len(self.saved), 1)
        self.assertEqual(self.saved[0]['servers'], [])

    async def test_row_appearing_during_plain_delete_is_not_dropped(self):
        self.data['user_connections'] = []

        async def forget(server):
            self.data['user_connections'].append(dict(
                id='late', user_id='u', server_id=0, protocol='awg3',
                client_id='peer', last_bytes=0))
            return []

        self.exit.forget_entry_peers = AsyncMock(side_effect=forget)
        result = await self.delete()
        self.assertEqual(self.status(result), 409)
        self.assertEqual(self.body(result)['code'], 'traffic_finalization_required')
        self.assertEqual(self.commits, [])
        self.assertEqual(self.saved, [])

    async def test_row_appearing_before_commit_is_not_dropped_silently(self):
        def probe(server, conn):
            self.data['user_connections'].append(dict(
                id='late', user_id='u', server_id=0, protocol='awg3',
                client_id='peer-two', last_bytes=0))
            return None, True

        with patch.object(panel, '_probe_blocking_peer', side_effect=probe):
            result = await self.delete(archive_blocking=True)
        self.assertEqual(self.status(result), 409)
        payload = self.body(result)
        self.assertEqual(payload['code'], 'traffic_finalization_required')
        self.assertEqual([b['connection_id'] for b in payload['blocking']], ['link', 'late'])
        self.assertEqual(self.commits, [])
        self.assertEqual(self.saved, [])


class BlockingPeerProbeTests(unittest.TestCase):
    def probe(self, clients):
        ssh = Mock()
        manager = Mock()
        with patch.object(panel, 'get_ssh', return_value=ssh), \
             patch.object(panel, 'get_protocol_manager', return_value=manager), \
             patch.object(panel, '_manager_call', return_value=clients):
            return panel._probe_blocking_peer({'uid': 'node-a'}, {'protocol': 'awg3',
                                                                 'client_id': 'peer'})

    def test_absent_peer_is_quiescent(self):
        self.assertEqual(self.probe([]), (None, True))

    def test_enabled_peer_is_not_quiescent(self):
        clients = [{'clientId': 'peer', 'userData': {'enabled': True,
                                                     'dataReceivedBytes': 3,
                                                     'dataSentBytes': 4}}]
        self.assertEqual(self.probe(clients), (7, False))

    def test_disabled_peer_is_quiescent(self):
        clients = [{'clientId': 'peer', 'userData': {'enabled': False,
                                                     'dataReceivedBytes': 3,
                                                     'dataSentBytes': 4}}]
        self.assertEqual(self.probe(clients), (7, True))

    def test_unknown_counter_with_disabled_peer_is_quiescent(self):
        clients = [{'clientId': 'peer', 'userData': {'enabled': False}}]
        self.assertEqual(self.probe(clients), (None, True))

    def test_incomplete_peer_list_is_an_error(self):
        with self.assertRaises(RecoveryError):
            self.probe(None)

    def test_ambiguous_peer_identity_is_an_error(self):
        clients = [{'clientId': 'peer'}, {'clientId': 'peer'}]
        with self.assertRaises(RecoveryError):
            self.probe(clients)


if __name__ == '__main__':
    unittest.main()
