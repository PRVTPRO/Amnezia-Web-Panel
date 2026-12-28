"""Actual CRUD handlers + atomic JSON persistence; synthetic SSH/exit targets only."""
import ast
import asyncio
import copy
import inspect
import json
import os
from datetime import datetime
from pathlib import Path
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock
import uuid

from peer_accounting import ownership_rows as real_ownership_rows
from peer_finalization import finalize_connection_record as real_finalize_connection_record
from peer_recovery import digest as real_recovery_digest
from protocol_names import is_user_connection_protocol

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient
from pydantic import BaseModel, conint
from typing import List, Optional

FUNCTIONS = {'load_data', 'save_data', 'find_server_by_uid', '_finish_locked_worker',
             '_finish_server_operation', '_server_identity',
             '_classify_ssh_error', '_exception_text', '_drop_warp_server_state',
             'api_add_server', 'api_edit_server', 'api_reorder_servers', 'api_delete_server',
             'perform_mass_operations'}
MODELS = {'AddServerRequest', 'EditServerRequest', 'ReorderServersRequest'}


def seed():
    return {'servers': [dict(uid=uid, name=uid, host=f'{uid}.example.test', ssh_port=22,
                            username='fixture', password='test-only', private_key='', protocols={})
                        for uid in ['a', 'b', 'c']],
            'users': [{'id': 'user', 'traffic_used': 17, 'expiration_date': '2030-01-01'}],
            'user_connections': [dict(user_id='user', server_id=i, protocol='awg', client_id=uid)
                                 for i, uid in enumerate(['a', 'b', 'c'])]}


class CrudTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / 'data.json'
        source = Path(os.environ.get('PANEL_CRUD_SOURCE', Path(__file__).resolve().parents[1] / 'app.py'))
        tree = ast.parse(source.read_text(encoding='utf-8'))
        nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name in FUNCTIONS
                 or isinstance(n, ast.ClassDef) and n.name in MODELS]
        for node in nodes:
            node.decorator_list = []
        self.ssh = Mock()
        self.ssh.test_connection.return_value = {'os': 'synthetic'}
        self.exit = SimpleNamespace(detach_entries_for_exit=AsyncMock(return_value=[]),
                                    forget_entry_peers=AsyncMock(return_value=[]))
        self.p = dict(asyncio=asyncio, os=os, json=json, tempfile=tempfile, uuid=uuid,
                      Request=Request, JSONResponse=JSONResponse, BaseModel=BaseModel,
                      conint=conint, List=List, Optional=Optional, logger=Mock(), DATA_FILE=str(self.path),
                      DEFAULT_MAIL_SETTINGS={}, DEFAULT_SELF_SERVICE_SETTINGS={},
                      DATA_LOCK=asyncio.Lock(), SERVER_MUTATION_LOCK=asyncio.Lock(),
                      _check_admin=lambda r: r.headers.get('x-role', 'admin') == 'admin',
                      _require_admin_strict=lambda r: r.headers.get('x-role', 'admin') == 'admin',
                      _traffic_removal_guard=lambda *a, **k: None,
                      ownership_rows=lambda *a, **k: [],
                      warp_state_store=Mock(),
                      SKIP_SAVE=object(),
                      serialize_peer_lifecycle=lambda f: f,
                      is_user_connection_protocol=is_user_connection_protocol,
                      SSHManager=Mock(return_value=self.ssh), drop_ssh=Mock(), exit_link_svc=self.exit)
        exec(compile(ast.Module(body=nodes, type_ignores=[]), str(source), 'exec'), self.p)
        self.save = self.p['save_data']
        self.save(seed())
        self.request = SimpleNamespace(headers={})

    def data(self):
        return json.loads(self.path.read_text(encoding='utf-8'))

    def uids(self):
        return [s['uid'] for s in self.data()['servers']]

    def seed_with_ids(self, connection_servers=(0, 1, 2)):
        data = seed()
        data['user_connections'] = [
            dict(id=f'c{uid}', user_id='user', server_id=i, protocol='awg',
                 client_id=uid, last_bytes=0)
            for i, uid in enumerate(['a', 'b', 'c']) if i in connection_servers]
        self.save(data)
        return data

    def install_recovery_fakes(self):
        """Real finalize/ownership over the extracted handler, with a
        before-hash-checked commit_finalize fake (T017 characterization).

        The fake mirrors the one guarantee RecoveryStore.commit gives the
        panel-only/archive paths: the file must still equal the `before`
        bytes read inside the same DATA_LOCK section, otherwise the commit
        is refused instead of silently overwriting the intervening writer.
        """
        self.commits = []

        def commit(data_file, operation_id, actor, kind, intent, before, after):
            current = Path(data_file).read_bytes() if Path(data_file).exists() else b''
            if current != before:
                raise RuntimeError('recovery_state_changed')
            self.commits.append(copy.deepcopy(after))
            Path(data_file).write_text(json.dumps(after, indent=2), encoding='utf-8')
            return {'status': 'success', 'operation_id': operation_id,
                    'replayed': False, 'counters_verified_final': False}

        self.p.update(
            commit_finalize=commit,
            finalize_connection_record=real_finalize_connection_record,
            ownership_rows=real_ownership_rows,
            pathlib_read_data_bytes=lambda: Path(str(self.path)).read_bytes(),
            _actor_id=lambda request, actor: 'admin',
            recovery_digest=real_recovery_digest,
            time=time,
            _blocking_row_public=lambda c: {'connection_id': c.get('id')},
        )

    @staticmethod
    def status(result):
        return result.status_code if isinstance(result, JSONResponse) else 200

    async def add(self):
        req = self.p['AddServerRequest'](host='d.example.test', username='fixture', password='test-only', name='d')
        fn = self.p['api_add_server']
        return await fn(self.request, req) if inspect.iscoroutinefunction(fn) else await asyncio.to_thread(fn, self.request, req)

    async def reorder(self, order):
        return await self.p['api_reorder_servers'](self.request, self.p['ReorderServersRequest'](order=order))

    async def paused_delete(self, index=0, threaded=False):
        if threaded:
            started, release = threading.Event(), threading.Event()
            def worker(server):
                started.set()
                if not release.wait(5):
                    raise TimeoutError('fixture barrier not released')
                return []
            async def cleanup(server):
                return await asyncio.to_thread(worker, server)
        else:
            started, release = asyncio.Event(), asyncio.Event()
            async def cleanup(server):
                started.set()
                await release.wait()
                return []
        self.exit.forget_entry_peers.side_effect = cleanup
        task = asyncio.create_task(self.p['api_delete_server'](self.request, index))
        if threaded:
            self.assertTrue(await asyncio.to_thread(started.wait, 2))
        else:
            await asyncio.wait_for(started.wait(), 2)
        return task, release

    async def test_delete_reorder_never_deletes_replacement_index(self):
        task, release = await self.paused_delete()
        other = asyncio.create_task(self.reorder([1, 0, 2]))
        await asyncio.sleep(0)  # scheduling checkpoint, not a timing delay
        release.set()
        deleted, reordered = await asyncio.gather(task, other)
        self.assertEqual(self.status(deleted), 200)
        self.assertIn(self.status(reordered), [200, 409])
        self.assertEqual(set(self.uids()), {'b', 'c'})
        self.assertEqual({c['client_id'] for c in self.data()['user_connections']}, {'b', 'c'})

    async def test_duplicate_delete_cleans_uid_only_once(self):
        task, release = await self.paused_delete()
        other = asyncio.create_task(self.p['api_delete_server'](self.request, 0))
        await asyncio.sleep(0)
        release.set()
        await asyncio.gather(task, other)
        self.assertEqual(self.uids(), ['b', 'c'])
        self.assertEqual(self.exit.forget_entry_peers.await_count, 1)

    async def test_deletes_of_different_servers_preserve_remaining_connections(self):
        started, release = asyncio.Event(), asyncio.Event()
        async def cleanup(server):
            if server['uid'] == 'a':
                started.set()
                await release.wait()
            return []
        self.exit.forget_entry_peers.side_effect = cleanup
        first = asyncio.create_task(self.p['api_delete_server'](self.request, 0))
        await started.wait()
        second = asyncio.create_task(self.p['api_delete_server'](self.request, 1))
        await asyncio.sleep(0)
        release.set()
        await asyncio.gather(first, second)
        self.assertEqual(self.uids(), ['c'])
        self.assertEqual(self.data()['user_connections'][0]['server_id'], 0)
        self.assertEqual([call.args[0]['uid'] for call in self.exit.forget_entry_peers.await_args_list], ['a', 'b'])

    async def test_add_and_reorder_cannot_commit_an_old_inventory(self):
        original = self.p['load_data']
        loop = asyncio.get_running_loop()
        changed = asyncio.Event()
        release = threading.Event()
        paused = []
        loop_thread = threading.get_ident()
        def load():
            data = original()
            if threading.get_ident() != loop_thread and not paused:
                paused.append(True)
                loop.call_soon_threadsafe(changed.set)
                if not release.wait(5):
                    raise TimeoutError('fixture load barrier')
            return data
        self.p['load_data'] = load
        task = asyncio.create_task(self.add())
        task.add_done_callback(lambda _: changed.set())
        try:
            await asyncio.wait_for(changed.wait(), 2)
            await self.reorder([1, 0, 2] if paused else [1, 0, 2, 3])
        finally:
            release.set()
        self.assertEqual(self.status(await task), 200)
        self.assertEqual([s['name'] for s in self.data()['servers']], ['b', 'a', 'c', 'd'])
        self.assertEqual(len(set(self.uids())), 4)

    async def test_edit_ssh_does_not_block_independent_data_updates(self):
        started, release = threading.Event(), threading.Event()
        def verify():
            started.set()
            if not release.wait(5):
                raise TimeoutError('fixture SSH barrier')
            return {'os': 'synthetic'}
        self.ssh.test_connection.side_effect = verify
        task = asyncio.create_task(self.p['api_edit_server'](self.request, 0, self.p['EditServerRequest'](host='new.example.test')))
        try:
            self.assertTrue(await asyncio.to_thread(started.wait, 2))
            self.assertFalse(self.p['DATA_LOCK'].locked(), 'DATA_LOCK held across SSH')
            async with self.p['DATA_LOCK']:
                data = self.p['load_data']()
                data['users'][0]['traffic_used'] = 99
                data['servers'][0]['protocols']['awg'] = {'installed': True}
                self.save(data)
        finally:
            release.set()
            result = await task
        self.assertEqual(self.status(result), 200)
        self.assertEqual(self.data()['users'][0]['traffic_used'], 99)
        self.assertTrue(self.data()['servers'][0]['protocols']['awg']['installed'])
        self.assertEqual(self.data()['servers'][0]['uid'], 'a')
        self.assertEqual(self.p['drop_ssh'].call_args.args[0]['host'], 'a.example.test')

    async def test_edit_then_delete_keeps_uid_binding(self):
        started, release = threading.Event(), threading.Event()
        def verify():
            started.set()
            if not release.wait(5):
                raise TimeoutError('fixture SSH barrier')
            return {}
        self.ssh.test_connection.side_effect = verify
        edit = asyncio.create_task(self.p['api_edit_server'](self.request, 0, self.p['EditServerRequest'](name='renamed')))
        self.assertTrue(await asyncio.to_thread(started.wait, 2))
        delete = asyncio.create_task(self.p['api_delete_server'](self.request, 0))
        await asyncio.sleep(0)
        release.set()
        await asyncio.gather(edit, delete)
        self.assertEqual(self.uids(), ['b', 'c'])
        self.assertEqual(self.exit.forget_entry_peers.call_args.args[0]['uid'], 'a')

    async def test_delete_merges_concurrent_user_and_connection_changes(self):
        task, release = await self.paused_delete()
        async with self.p['DATA_LOCK']:
            data = self.p['load_data']()
            data['users'][0]['traffic_used'] = 99
            data['users'][0]['expiration_date'] = '2031-01-01'
            data['user_connections'].append(dict(user_id='user', server_id=1, protocol='awg', client_id='new'))
            self.save(data)
        release.set()
        await task
        self.assertEqual(self.data()['users'][0]['traffic_used'], 99)
        self.assertEqual(self.data()['users'][0]['expiration_date'], '2031-01-01')
        self.assertEqual(next(c for c in self.data()['user_connections'] if c['client_id'] == 'new')['server_id'], 0)

    async def test_delete_preserves_parallel_writer_on_other_servers_and_settings(self):
        # T017 characterization: while the delete is paused in remote cleanup
        # (SSH await), an independent writer lands user changes, a rename of
        # another server and connections on both remaining servers. The final
        # commit must be built from a fresh reload, not the pre-SSH snapshot.
        task, release = await self.paused_delete()
        async with self.p['DATA_LOCK']:
            data = self.p['load_data']()
            data['users'][0]['traffic_used'] = 99
            data['users'][0]['expiration_date'] = '2031-01-01'
            data['servers'][2]['name'] = 'c-renamed'
            data['user_connections'].append(dict(id='wb', user_id='user', server_id=1, protocol='awg', client_id='new-b'))
            data['user_connections'].append(dict(id='wc', user_id='user', server_id=2, protocol='awg', client_id='new-c'))
            self.save(data)
        release.set()
        self.assertEqual(self.status(await task), 200)
        final = self.data()
        self.assertEqual([s['name'] for s in final['servers']], ['b', 'c-renamed'])
        self.assertEqual(final['users'][0]['traffic_used'], 99)
        self.assertEqual(final['users'][0]['expiration_date'], '2031-01-01')
        self.assertEqual({c['client_id']: c['server_id'] for c in final['user_connections']},
                         {'b': 0, 'c': 1, 'new-b': 0, 'new-c': 1})

    async def test_plain_delete_late_connection_on_removed_server_returns_409(self):
        # T017 characterization: a connection row that appears on the removed
        # server during remote cleanup must abort the plain delete with 409,
        # never be dropped by an index filter built from the old snapshot.
        self.p['ownership_rows'] = real_ownership_rows
        self.p['_blocking_row_public'] = lambda c: {'connection_id': c.get('id')}
        self.seed_with_ids(connection_servers=(1, 2))
        started, release = asyncio.Event(), asyncio.Event()

        async def cleanup(server):
            started.set()
            await release.wait()
            async with self.p['DATA_LOCK']:
                data = self.p['load_data']()
                data['user_connections'].append(dict(
                    id='late', user_id='user', server_id=0, protocol='awg',
                    client_id='late-peer', last_bytes=0))
                self.save(data)
            return []

        self.exit.forget_entry_peers.side_effect = cleanup
        task = asyncio.create_task(self.p['api_delete_server'](self.request, 0))
        await asyncio.wait_for(started.wait(), 2)
        release.set()
        result = await task
        self.assertEqual(self.status(result), 409)
        self.assertEqual(json.loads(result.body)['code'], 'traffic_finalization_required')
        self.assertEqual(self.uids(), ['a', 'b', 'c'])
        self.assertIn('late', [c['id'] for c in self.data()['user_connections']])

    async def test_exit_delete_reorder_cleanup_uses_original_uid(self):
        data = self.data()
        data['servers'][0]['protocols']['exit'] = {'installed': True}
        self.save(data)
        task, release = await self.paused_delete()
        other = asyncio.create_task(self.reorder([1, 0, 2]))
        await asyncio.sleep(0)
        release.set()
        await asyncio.gather(task, other)
        self.exit.detach_entries_for_exit.assert_awaited_once_with('a', 'exit_server_deleted')
        self.assertNotIn('a', self.uids())
        self.assertIn('b', self.uids())

    async def test_failed_exit_cleanup_does_not_remove_server_or_connections(self):
        self.exit.forget_entry_peers.return_value = [{'status': 'error', 'error': 'synthetic unreachable'}]
        before = self.data()
        result = await self.p['api_delete_server'](self.request, 0)
        self.assertEqual(self.status(result), 409)
        self.assertEqual(self.data(), before)
        self.p['drop_ssh'].assert_not_called()

    async def test_cleanup_exception_is_not_swallowed(self):
        self.exit.forget_entry_peers.side_effect = RuntimeError('synthetic unreachable')
        before = self.data()
        result = await self.p['api_delete_server'](self.request, 0)
        self.assertNotEqual(self.status(result), 200)
        self.assertEqual(self.data(), before)

    async def test_cancelled_delete_finishes_before_unlocking(self):
        task, release = await self.paused_delete(threaded=True)
        try:
            task.cancel()
            await asyncio.sleep(0)
            task.cancel()
            await asyncio.sleep(0)
            await asyncio.sleep(0)
            self.assertFalse(task.done(), 'request cancellation abandoned running cleanup')
            self.assertTrue(self.p['SERVER_MUTATION_LOCK'].locked())
        finally:
            release.set()
            with self.assertRaises(asyncio.CancelledError):
                await task
        self.assertEqual(self.uids(), ['b', 'c'])

    async def test_save_failure_reports_uncommitted_partial_result(self):
        def fail(data):
            raise OSError('synthetic disk failure')
        self.p['save_data'] = fail
        before = self.data()
        result = await self.p['api_delete_server'](self.request, 0)
        self.assertEqual(self.status(result), 500)
        payload = json.loads(result.body)
        self.assertTrue(payload['cleanup_completed'])
        self.assertFalse(payload['deletion_committed'])
        self.assertEqual(self.data(), before)
        self.p['drop_ssh'].assert_not_called()

    async def test_delete_prunes_only_the_removed_warp_record(self):
        result = await self.p['api_delete_server'](self.request, 0)
        self.assertEqual(self.status(result), 200)
        mutate = self.p['warp_state_store'].mutate
        self.assertTrue(mutate.call_args_list)
        drop = mutate.call_args_list[-1].args[0]
        state = {'servers': {'a': {'protocols': {'awg': {}}},
                             'b': {'protocols': {}}}}
        self.assertTrue(drop(state))
        self.assertNotIn('a', state['servers'])
        self.assertIn('b', state['servers'])
        # An absent record asks for no write at all (SKIP_SAVE).
        self.assertIs(drop({'servers': {'b': {}}}), self.p['SKIP_SAVE'])

    async def test_invalid_server_indices_never_touch_ssh_or_state(self):
        for index in [-1, -999, 3, 99]:
            with self.subTest(index=index):
                before = self.data()
                self.assertEqual(self.status(await self.p['api_delete_server'](self.request, index)), 404)
                self.assertEqual(self.status(await self.p['api_edit_server'](self.request, index, self.p['EditServerRequest']())), 404)
                self.assertEqual(self.data(), before)
        self.p['SSHManager'].assert_not_called()
        self.exit.forget_entry_peers.assert_not_awaited()

    async def test_old_endpoint_pool_is_invalidated_after_edit(self):
        result = await self.p['api_edit_server'](self.request, 0, self.p['EditServerRequest'](host='new.example.test'))
        self.assertEqual(self.status(result), 200)
        self.assertEqual(self.p['drop_ssh'].call_args.args[0]['host'], 'a.example.test')

    async def test_ssh_failure_leaves_edit_and_add_state_unchanged(self):
        self.ssh.connect.side_effect = RuntimeError('synthetic SSH failure')
        before = self.data()
        edited = await self.p['api_edit_server'](self.request, 0, self.p['EditServerRequest'](host='other.example.test'))
        added = await self.add()
        self.assertEqual(self.status(edited), 400)
        self.assertEqual(self.status(added), 400)
        self.assertEqual(self.data(), before)
        self.assertEqual(self.ssh.disconnect.call_count, 2)
        self.p['drop_ssh'].assert_not_called()

    async def test_save_failure_preserves_edit_and_add_state(self):
        def fail(data):
            raise OSError('synthetic disk failure')
        self.p['save_data'] = fail
        before = self.data()
        edited = await self.p['api_edit_server'](self.request, 0, self.p['EditServerRequest'](host='other.example.test'))
        added = await self.add()
        self.assertEqual(self.status(edited), 500)
        self.assertEqual(self.status(added), 500)
        self.assertEqual(self.data(), before)
        self.p['drop_ssh'].assert_not_called()

    async def test_panel_only_delete_preserves_writer_after_outer_snapshot(self):
        # T017 characterization: the outer load_data() snapshot is only a
        # guard read. A writer landing after it (here: while this task holds
        # DATA_LOCK, which blocks the delete's first critical section) must
        # survive into the panel-only commit built from the inner reload.
        self.seed_with_ids()
        self.install_recovery_fakes()
        async with self.p['DATA_LOCK']:
            task = asyncio.create_task(
                self.p['api_delete_server'](self.request, 0, panel_only=True))
            await asyncio.sleep(0)
            await asyncio.sleep(0)
            data = self.p['load_data']()
            data['users'][0]['traffic_used'] = 77
            data['servers'][1]['name'] = 'b-renamed'
            data['user_connections'].append(dict(
                id='wb', user_id='user', server_id=1, protocol='awg',
                client_id='writer-b', last_bytes=0))
            self.save(data)
        result = await asyncio.wait_for(task, 5)
        self.assertEqual(self.status(result), 200)
        self.assertEqual(len(self.commits), 1)
        after = self.commits[0]
        self.assertEqual([s['uid'] for s in after['servers']], ['b', 'c'])
        self.assertEqual(after['servers'][0]['name'], 'b-renamed')
        self.assertEqual(after['users'][0]['traffic_used'], 77)
        self.assertEqual({c['client_id']: c['server_id'] for c in after['user_connections']},
                         {'b': 0, 'c': 1, 'writer-b': 0})
        tombstone = after['accounting_recoveries'][0]
        self.assertEqual(tombstone['operation'], 'server_panel_remove_unverified')

    async def test_archive_blocking_delete_preserves_writer_during_probe(self):
        # T017 characterization: the SSH probe runs outside DATA_LOCK; a
        # writer landing during it must be present in the fresh reload that
        # the archive commit is built from (and indices remapped).
        self.seed_with_ids()
        self.install_recovery_fakes()
        started, release = threading.Event(), threading.Event()

        def probe(server, conn):
            started.set()
            if not release.wait(5):
                raise TimeoutError('fixture probe barrier')
            return None, True

        self.p['_probe_blocking_peer'] = probe
        task = asyncio.create_task(
            self.p['api_delete_server'](self.request, 0, archive_blocking=True))
        self.assertTrue(await asyncio.to_thread(started.wait, 2))
        async with self.p['DATA_LOCK']:
            data = self.p['load_data']()
            data['users'][0]['traffic_used'] = 55
            data['servers'][2]['name'] = 'c-renamed'
            data['user_connections'].append(dict(
                id='wc', user_id='user', server_id=2, protocol='awg',
                client_id='writer-c', last_bytes=0))
            self.save(data)
        release.set()
        result = await asyncio.wait_for(task, 5)
        self.assertEqual(self.status(result), 200)
        self.assertEqual(len(self.commits), 1)
        after = self.commits[0]
        self.assertEqual([s['name'] for s in after['servers']], ['b', 'c-renamed'])
        self.assertEqual(after['users'][0]['traffic_used'], 55)
        self.assertEqual({c['client_id']: c['server_id'] for c in after['user_connections']},
                         {'b': 0, 'c': 1, 'writer-c': 1})
        tombstone = after['accounting_recoveries'][0]
        self.assertEqual(tombstone['operation'], 'archive_blocking_absent')

    async def test_perform_mass_operations_two_server_barrier_preserves_writer(self):
        # T017 characterization: two servers run their SSH creates in
        # parallel and rendezvous on a barrier; a writer lands while both
        # are suspended in SSH. Every per-create commit reloads under
        # DATA_LOCK, so the writer row and both created rows all survive.
        self.save({
            'servers': [dict(uid=uid, name=uid, host=f'{uid}.example.test',
                             username='fixture',
                             protocols={'awg3': {'port': 51820}})
                        for uid in ('a', 'b')],
            'users': [{'id': 'user', 'traffic_used': 1}],
            'user_connections': [],
        })
        barrier = threading.Barrier(3)
        arrived, both_arrived = [], threading.Event()
        arrived_lock = threading.Lock()

        def manager_call(manager, method, *args, **kwargs):
            if method != 'add_client':
                raise AssertionError(f'unexpected remote call {method}')
            with arrived_lock:
                arrived.append(manager.server_uid)
                if len(arrived) == 2:
                    both_arrived.set()
            barrier.wait(timeout=10)
            return {'client_id': f'peer-{manager.server_uid}'}

        def get_ssh(server):
            return SimpleNamespace(server_uid=server['uid'],
                                   connect=Mock(), disconnect=Mock())

        self.p.update(
            get_ssh=get_ssh,
            get_protocol_manager=lambda ssh, protocol: SimpleNamespace(server_uid=ssh.server_uid),
            _manager_call=manager_call,
            protocol_public_endpoint=lambda server, protocol: (server.get('host', ''), None),
            srv_warp_ctx=lambda server, protocol: {},
            protocol_base=lambda protocol: str(protocol or 'awg').split('__', 1)[0],
            AWG_PROTOCOLS=('awg', 'awg2', 'awg3', 'awg_legacy'),
            datetime=datetime,
        )
        task = asyncio.create_task(self.p['perform_mass_operations'](create_conns=[
            dict(server_id=0, protocol='awg3', user_id='user', name='na'),
            dict(server_id=1, protocol='awg3', user_id='user', name='nb'),
        ]))
        try:
            self.assertTrue(await asyncio.to_thread(both_arrived.wait, 5),
                            'both server SSH creates must reach the barrier')
            async with self.p['DATA_LOCK']:
                data = self.p['load_data']()
                data['users'][0]['traffic_used'] = 42
                data['user_connections'].append(dict(
                    id='ext', user_id='user', server_id=1, protocol='awg3',
                    client_id='writer-peer'))
                self.save(data)
        finally:
            await asyncio.to_thread(barrier.wait, 5)
        await asyncio.wait_for(task, 10)
        final = self.data()
        self.assertEqual(final['users'][0]['traffic_used'], 42)
        self.assertEqual(
            {c['client_id']: c['server_id'] for c in final['user_connections']},
            {'peer-a': 0, 'peer-b': 1, 'writer-peer': 1})

    async def test_http_crud_and_uid_remapping(self):
        app = FastAPI()
        for route, name in [('/api/servers/add', 'api_add_server'), ('/api/servers/reorder', 'api_reorder_servers'), ('/api/servers/{server_id}/delete', 'api_delete_server'), ('/api/servers/{server_id}/edit', 'api_edit_server')]:
            app.add_api_route(route, self.p[name], methods=['POST'])
        with TestClient(app) as client:
            r = client.post('/api/servers/add', json={'host': 'd.example.test', 'username': 'fixture', 'password': 'test-only', 'name': 'd'})
            self.assertEqual(r.status_code, 200, r.text)
            new_uid = self.uids()[3]
            r = client.post('/api/servers/0/edit?server_uid=a', json={'name': 'renamed'})
            self.assertEqual(r.status_code, 200, r.text)
            r = client.post('/api/servers/reorder', json={'order': [2, 0, 1, 3], 'server_uids': ['c', 'a', 'b', new_uid]})
            self.assertEqual(r.status_code, 200, r.text)
            before = self.data()
            r = client.post('/api/servers/0/delete?server_uid=a')
            self.assertEqual(r.status_code, 409, r.text)
            self.assertEqual(self.data(), before)
            r = client.post('/api/servers/1/delete?server_uid=a')
            self.assertEqual(r.status_code, 200, r.text)
            self.assertEqual(self.uids(), ['c', 'b', new_uid])
            self.assertEqual([(c['client_id'], c['server_id']) for c in self.data()['user_connections']], [('b', 1), ('c', 0)])
            r = client.post('/api/servers/1/delete?server_uid=a')
            self.assertEqual(r.status_code, 409, r.text)
            self.assertEqual(self.uids(), ['c', 'b', new_uid])

    async def test_http_stale_uid_and_negative_indices_are_rejected(self):
        app = FastAPI()
        for route, name in [('/api/servers/{server_id}/delete', 'api_delete_server'), ('/api/servers/{server_id}/edit', 'api_edit_server')]:
            app.add_api_route(route, self.p[name], methods=['POST'])
        with TestClient(app) as client:
            before = self.data()
            for path, body in [('/api/servers/-1/delete', {}), ('/api/servers/0/delete?server_uid=obsolete', {}), ('/api/servers/0/edit?server_uid=obsolete', {'name': 'unsafe'})]:
                r = client.post(path, json=body)
                self.assertIn(r.status_code, [404, 409], r.text)
                self.assertEqual(self.data(), before)
            r = client.post('/api/servers/0/delete', headers={'x-role': 'user'})
            self.assertEqual(r.status_code, 403)
            self.assertEqual(self.data(), before)


if __name__ == '__main__':
    unittest.main()
