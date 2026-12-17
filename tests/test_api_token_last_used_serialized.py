"""Deterministic regressions for serialized API token last_used_at updates.

The bearer-token touch must never block an HTTP response or overwrite an
unrelated change saved between its auth read and its disk write.  Synthetic
DATA_FILE only; SSH is forbidden.  Barriers and explicit worker drain/close are
used instead of sleeps.
"""
import asyncio
import copy
import hashlib
import json
import logging
import os
import shutil
import tempfile
import threading
import unittest
from datetime import datetime, timedelta
from types import SimpleNamespace
from unittest import mock

from fastapi.testclient import TestClient

import app as panel


ADMIN_TOKEN = 'awp_serialized-last-used-admin-token'
OTHER_TOKEN = 'awp_serialized-last-used-other-token'


class PanelFixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        old_data_file = panel.DATA_FILE
        panel.DATA_FILE = os.path.join(self.tmp, 'data.json')
        self.addCleanup(setattr, panel, 'DATA_FILE', old_data_file)
        panel.peer_lifecycle_lock.configure(panel.DATA_FILE)
        self.addCleanup(panel.peer_lifecycle_lock.configure, old_data_file)

        old_lock = panel.DATA_LOCK
        panel.DATA_LOCK = asyncio.Lock()
        self.addCleanup(setattr, panel, 'DATA_LOCK', old_lock)

        monitor = panel._conn_monitor_started
        panel._conn_monitor_started = True
        self.addCleanup(setattr, panel, '_conn_monitor_started', monitor)

        ssh = mock.patch.object(panel, 'get_ssh',
                                side_effect=AssertionError('SSH is forbidden in tests'))
        ssh.start()
        self.addCleanup(ssh.stop)

        self.write_data({
            'servers': [],
            'users': [{'id': 'admin-id', 'username': 'admin', 'role': 'admin',
                       'enabled': True, 'password_hash': panel.hash_password('admin')}],
            'user_connections': [],
            'settings': {'race_marker': 'initial'},
            'api_tokens': [
                self.token_entry('tok-1', ADMIN_TOKEN, 'admin-id', None),
                self.token_entry('tok-2', OTHER_TOKEN, 'admin-id',
                                 '2020-01-01T00:00:00', name='other'),
            ],
        })

    @staticmethod
    def token_entry(token_id, raw, user_id, last_used_at, name='admin'):
        return {'id': token_id, 'name': name, 'user_id': user_id,
                'token_hash': hashlib.sha256(raw.encode('utf-8')).hexdigest(),
                'token_prefix': raw[:len(panel.API_TOKEN_PREFIX) + 4],
                'created_at': '2020-01-01T00:00:00',
                'last_used_at': last_used_at}

    def write_data(self, data):
        with open(panel.DATA_FILE, 'w', encoding='utf-8') as destination:
            json.dump(data, destination)

    def read_data(self):
        with open(panel.DATA_FILE, encoding='utf-8') as source:
            return json.load(source)

    def token(self, token_id):
        return next((t for t in self.read_data().get('api_tokens', [])
                     if t.get('id') == token_id), None)

    @staticmethod
    def bearer(raw=ADMIN_TOKEN):
        return {'Authorization': 'Bearer ' + raw}

    @staticmethod
    def request(raw=ADMIN_TOKEN):
        return SimpleNamespace(session={}, headers={'Authorization': 'Bearer ' + raw},
                               state=SimpleNamespace())

    @staticmethod
    def portal_drain(client, timeout=5):
        drain = getattr(panel, '_drain_api_token_touches', None)
        if drain is not None:
            client.portal.call(drain, timeout)
        return drain is not None


class SerializedTouchAppTests(PanelFixture):
    def test_touch_api_token_only_computes_candidate(self):
        entry = self.token_entry('candidate', ADMIN_TOKEN, 'admin-id', None)
        candidate = panel._touch_api_token(entry)
        self.assertIsInstance(candidate, str)
        self.assertIsNone(entry.get('last_used_at'), 'request snapshot was mutated')
        datetime.fromisoformat(candidate)
        recent = self.token_entry('recent', ADMIN_TOKEN, 'admin-id',
                                  datetime.now().isoformat())
        before = recent['last_used_at']
        self.assertFalse(panel._touch_api_token(recent))
        self.assertEqual(recent['last_used_at'], before)
        aware_newer = self.token_entry('aware-newer', ADMIN_TOKEN, 'admin-id',
                                       '2030-01-01T00:00:00+00:00')
        self.assertFalse(panel._touch_api_token(aware_newer))
        self.assertEqual(panel.API_TOKEN_TOUCH_INTERVAL, 300)

    def test_check_admin_without_running_loop_returns_actor_without_disk_write(self):
        actor = panel._check_admin(self.request())
        self.assertEqual(actor['id'], 'admin-id')
        self.assertIsNone(self.token('tok-1')['last_used_at'])

    def test_lost_update_race_is_serialized(self):
        original_load = panel.load_data
        original_save = panel.save_data
        loaded = threading.Event()
        release = threading.Event()
        first = [True]
        first_lock = threading.Lock()

        def hooked_load():
            data = original_load()
            if threading.current_thread().name == 'auth-race':
                with first_lock:
                    take = first[0]
                    first[0] = False
                if take:
                    loaded.set()
                    release.wait(10)
            return data

        with TestClient(panel.app) as client:
            with mock.patch.object(panel, 'load_data', side_effect=hooked_load):
                result = {}

                def call_auth():
                    result['actor'] = panel._check_admin(self.request())

                auth = threading.Thread(target=call_auth, name='auth-race')
                auth.start()
                self.assertTrue(loaded.wait(5), 'auth never read the snapshot')

                async def write_marker():
                    async with panel.DATA_LOCK:
                        fresh = original_load()
                        fresh.setdefault('settings', {})['race_marker'] = 'writer-value'
                        await asyncio.to_thread(original_save, fresh)

                client.portal.call(write_marker)
                release.set()
                auth.join(5)
                self.assertFalse(auth.is_alive())
                self.assertEqual(result['actor']['id'], 'admin-id')
            self.portal_drain(client)
            data = self.read_data()
        self.assertEqual(data['settings']['race_marker'], 'writer-value')
        touched = next(t for t in data['api_tokens'] if t['id'] == 'tok-1')
        self.assertTrue(touched.get('last_used_at'))

    def test_revoked_token_touch_is_dropped_without_resurrection(self):
        original_load = panel.load_data
        original_save = panel.save_data
        loaded = threading.Event()
        release = threading.Event()
        first = [True]
        first_lock = threading.Lock()

        def hooked_load():
            data = original_load()
            if threading.current_thread().name == 'auth-revoke':
                with first_lock:
                    take = first[0]
                    first[0] = False
                if take:
                    loaded.set()
                    release.wait(10)
            return data

        with TestClient(panel.app) as client:
            with mock.patch.object(panel, 'load_data', side_effect=hooked_load):
                result = {}

                def call_auth():
                    result['actor'] = panel._check_admin(self.request())

                auth = threading.Thread(target=call_auth, name='auth-revoke')
                auth.start()
                self.assertTrue(loaded.wait(5), 'auth never read the snapshot')

                async def revoke():
                    async with panel.DATA_LOCK:
                        fresh = original_load()
                        fresh['api_tokens'] = [t for t in fresh.get('api_tokens', [])
                                               if t.get('id') != 'tok-1']
                        await asyncio.to_thread(original_save, fresh)

                client.portal.call(revoke)
                release.set()
                auth.join(5)
                self.assertFalse(auth.is_alive())
                self.assertEqual(result['actor']['id'], 'admin-id')
            self.portal_drain(client)
            ids = [t.get('id') for t in self.read_data().get('api_tokens', [])]
        self.assertNotIn('tok-1', ids)

    def test_http_response_is_not_blocked_by_token_save(self):
        writes = []
        save_started = threading.Event()
        release = threading.Event()
        response_done = threading.Event()

        def blocked_save(data):
            writes.append(copy.deepcopy(data))
            save_started.set()
            release.wait(10)

        with TestClient(panel.app) as client:
            with mock.patch.object(panel, 'save_data', side_effect=blocked_save):
                result = {}

                def request():
                    try:
                        result['response'] = client.get(
                            '/api/settings/tokens', headers=self.bearer())
                    finally:
                        response_done.set()

                call = threading.Thread(target=request)
                call.start()
                finished = response_done.wait(1.5)
                if not finished:
                    release.set()
                    call.join(5)
                    self.fail('HTTP response waited for save_data')
                call.join(5)
                self.assertTrue(save_started.wait(2.0), 'queued touch was not saved')
                release.set()
                self.portal_drain(client)
            response = result['response']
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(set(body), {'tokens'})
        self.assertEqual(set(body['tokens'][0]), {
            'id', 'name', 'token_prefix', 'created_at', 'last_used_at',
            'owner', 'owner_id'})
        self.assertEqual(len(writes), 1)
        saved = next(t for t in writes[0]['api_tokens'] if t['id'] == 'tok-1')
        self.assertTrue(saved.get('last_used_at'))


    def test_fresh_rmw_preserves_user_token_and_settings_changes(self):
        original_load = panel.load_data
        original_save = panel.save_data
        auth_done = threading.Event()
        lock_acquired = threading.Event()
        mutated_done = threading.Event()
        observed = {}

        async def hold_mutate_and_release():
            async with panel.DATA_LOCK:
                lock_acquired.set()
                await asyncio.to_thread(auth_done.wait, 5)
                fresh = original_load()
                observed['before_mutation'] = next(
                    t for t in fresh['api_tokens'] if t['id'] == 'tok-1'
                ).get('last_used_at')
                fresh['settings']['race_marker'] = 'fresh-rmw'
                for user in fresh['users']:
                    if user['id'] == 'admin-id':
                        user['username'] = 'admin-renamed'
                fresh['users'].append({'id': 'new-user-id', 'username': 'new-user',
                                       'role': 'user', 'enabled': True})
                await asyncio.to_thread(original_save, fresh)
            mutated_done.set()

        with TestClient(panel.app) as client:
            client.portal.start_task_soon(hold_mutate_and_release)
            self.assertTrue(lock_acquired.wait(5))
            result = {}

            def call_auth():
                try:
                    result['actor'] = panel._check_admin(self.request())
                finally:
                    auth_done.set()

            auth = threading.Thread(target=call_auth)
            auth.start()
            auth.join(5)
            self.assertFalse(auth.is_alive())
            self.assertEqual(result['actor']['id'], 'admin-id')
            self.assertTrue(mutated_done.wait(5), 'fresh data was never written')
            self.portal_drain(client)
            data = self.read_data()
        self.assertIsNone(observed['before_mutation'])
        self.assertEqual(data['settings']['race_marker'], 'fresh-rmw')
        admin = next(u for u in data['users'] if u['id'] == 'admin-id')
        self.assertEqual(admin['username'], 'admin-renamed')
        self.assertTrue(any(u['id'] == 'new-user-id' for u in data['users']))
        tokens = {t['id']: t for t in data['api_tokens']}
        self.assertTrue(tokens['tok-1'].get('last_used_at'))
        self.assertEqual(tokens['tok-2'].get('last_used_at'), '2020-01-01T00:00:00')

    def test_shutdown_rejects_touches_before_lease_release(self):
        import contextlib
        client = TestClient(panel.app)
        client.__enter__()
        exited = False
        stop_started = threading.Event()
        release_stop = threading.Event()
        order = []
        errors = []
        worker = panel._api_token_touch_worker
        original_close = worker.close

        async def recording_worker_close(*args, **kwargs):
            order.append('worker_close_start')
            try:
                return await original_close(*args, **kwargs)
            finally:
                order.append('worker_close_end')

        async def blocking_stop():
            order.append('stop_bot_start')
            stop_started.set()
            await asyncio.to_thread(release_stop.wait, 5)
            order.append('stop_bot_end')

        lease = panel._panel_lease
        original_lease_close = lease.close if lease is not None else None

        def recording_lease_close():
            order.append('lease_close')
            if original_lease_close is not None:
                return original_lease_close()

        def exit_app():
            try:
                client.__exit__(None, None, None)
            except BaseException as exc:  # pragma: no cover - surfaced below
                errors.append(exc)

        thread = None
        try:
            with contextlib.ExitStack() as stack:
                stack.enter_context(
                    mock.patch.object(worker, 'close', new=recording_worker_close))
                stack.enter_context(
                    mock.patch.object(panel.tg_bot, 'stop_bot', new=blocking_stop))
                if lease is not None:
                    stack.enter_context(
                        mock.patch.object(lease, 'close', new=recording_lease_close))
                thread = threading.Thread(target=exit_app)
                thread.start()
                self.assertTrue(stop_started.wait(5), 'shutdown never reached stop_bot')
                accepted = worker.submit('tok-1', datetime.now().isoformat())
                closed_before_stop = 'worker_close_end' in order
                release_stop.set()
                thread.join(10)
                exited = True
                self.assertFalse(thread.is_alive(), 'shutdown hung')
        finally:
            release_stop.set()
            if thread is not None and thread.is_alive():
                thread.join(10)
            if not exited:
                try:
                    client.__exit__(None, None, None)
                except Exception:
                    pass
        self.assertEqual(errors, [])
        self.assertFalse(accepted, 'touch was accepted during shutdown')
        self.assertTrue(closed_before_stop, order)
        self.assertLess(order.index('worker_close_end'), order.index('lease_close'))

    def test_disk_error_is_logged_once_without_auth_failure_or_retry(self):
        calls = []

        def failing_save(data):
            calls.append(1)
            raise OSError('synthetic disk full detail')

        with TestClient(panel.app) as client:
            with mock.patch.object(panel, 'save_data', side_effect=failing_save), \
                 self.assertLogs(panel.logger, level='WARNING') as captured:
                response = client.get('/api/settings/tokens', headers=self.bearer())
                self.portal_drain(client)
                self.portal_drain(client)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertIn('tokens', response.json())
        self.assertEqual(len(calls), 1)
        messages = [record.getMessage() for record in captured.records]
        self.assertIn('Failed to persist API token last_used_at', messages)
        self.assertFalse(any('synthetic disk full detail' in m for m in messages))


class _FakeDocs:
    def __init__(self, data):
        self.lock = asyncio.Lock()
        self.doc = copy.deepcopy(data)
        self.saves = []
        self.lock_states = []

    def load(self):
        self.lock_states.append(('load', self.lock.locked()))
        return copy.deepcopy(self.doc)

    def save(self, data):
        self.lock_states.append(('save', self.lock.locked()))
        self.saves.append(copy.deepcopy(data))
        self.doc = copy.deepcopy(data)


def _docs_with_tokens(*tokens):
    return _FakeDocs({
        'users': [{'id': 'admin-id', 'username': 'admin', 'role': 'admin',
                   'enabled': True}],
        'settings': {'marker': 'initial'},
        'api_tokens': [dict(token) for token in tokens],
    })


def _token(token_id, last_used_at=None):
    return {'id': token_id, 'name': token_id, 'user_id': 'admin-id',
            'token_hash': 'hash-' + token_id, 'token_prefix': 'awp_x',
            'created_at': '2020-01-01T00:00:00', 'last_used_at': last_used_at}


class ApiTokenTouchWorkerTests(unittest.TestCase):
    def worker_class(self):
        try:
            from api_token_touch import ApiTokenTouchWorker
        except ImportError as exc:
            self.fail(f'api_token_touch worker is missing: {exc}')
        return ApiTokenTouchWorker

    def make_worker(self, docs, logger=None, save=None):
        cls = self.worker_class()
        return cls(
            load=docs.load,
            save=save or docs.save,
            lock_provider=lambda: docs.lock,
            logger=logger or mock.Mock(),
            interval_getter=lambda: 300,
        )

    def test_coalesces_by_token_id_and_keeps_latest_timestamp(self):
        base = datetime(2026, 1, 1, 0, 0, 0)
        docs = _docs_with_tokens(_token('tok-1'), _token('tok-2'))

        async def scenario():
            worker = self.make_worker(docs)
            worker.start()
            try:
                # Out-of-order submissions before the worker task runs coalesce
                # into one pending item with the newest candidate timestamp.
                for seconds in (5, 1, 4, 2, 3):
                    self.assertTrue(worker.submit(
                        'tok-1', (base + timedelta(seconds=seconds)).isoformat()))
                self.assertTrue(await worker.drain(timeout=2))
                self.assertTrue(await worker.drain(timeout=2))
                self.assertEqual(len(docs.saves), 1)
                saved = next(t for t in docs.saves[0]['api_tokens']
                             if t['id'] == 'tok-1')
                self.assertEqual(saved['last_used_at'],
                                 (base + timedelta(seconds=5)).isoformat())
                # A touch inside the interval is dropped by fresh RMW check.
                self.assertTrue(worker.submit(
                    'tok-1', (base + timedelta(seconds=6)).isoformat()))
                self.assertTrue(await worker.drain(timeout=2))
                self.assertEqual(len(docs.saves), 1)
            finally:
                await worker.close(timeout=1)
            self.assertTrue(all(held for _, held in docs.lock_states),
                            docs.lock_states)

        asyncio.run(scenario())

    def test_fresh_rmw_skips_recent_newer_and_revoked_tokens(self):
        base = datetime(2026, 1, 1, 0, 0, 0)
        docs = _docs_with_tokens(
            _token('recent', base.isoformat()),
            _token('newer', (base + timedelta(seconds=1000)).isoformat()),
            _token('old', '2020-01-01T00:00:00'),
            _token('revoked', None),
        )

        async def scenario():
            worker = self.make_worker(docs)
            worker.start()
            try:
                self.assertTrue(worker.submit(
                    'recent', (base + timedelta(seconds=100)).isoformat()))
                self.assertTrue(worker.submit(
                    'newer', (base + timedelta(seconds=500)).isoformat()))
                self.assertTrue(worker.submit(
                    'old', (base + timedelta(seconds=2000)).isoformat()))
                self.assertTrue(worker.submit(
                    'missing', (base + timedelta(seconds=1)).isoformat()))
                self.assertTrue(worker.submit(
                    'revoked', (base + timedelta(seconds=1)).isoformat()))
                docs.doc['api_tokens'] = [t for t in docs.doc['api_tokens']
                                          if t['id'] != 'revoked']
                self.assertTrue(await worker.drain(timeout=2))
            finally:
                await worker.close(timeout=1)
            self.assertEqual(len(docs.saves), 1)
            tokens = {t['id']: t for t in docs.saves[0]['api_tokens']}
            self.assertEqual(set(tokens), {'recent', 'newer', 'old'})
            self.assertEqual(tokens['recent']['last_used_at'], base.isoformat())
            self.assertEqual(tokens['newer']['last_used_at'],
                             (base + timedelta(seconds=1000)).isoformat())
            self.assertEqual(tokens['old']['last_used_at'],
                             (base + timedelta(seconds=2000)).isoformat())

        asyncio.run(scenario())

    def test_mixed_naive_and_aware_timestamps_keep_newer_timestamp(self):
        docs = _docs_with_tokens(
            _token('aware-newer', '2030-01-01T00:00:00+00:00'),
            _token('naive-newer', '2030-01-01T00:00:00'),
            _token('tz-newer', '2030-01-01T03:00:00+03:00'),
            _token('old-mixed', '2020-01-01T00:00:00+00:00'),
        )

        async def scenario():
            worker = self.make_worker(docs)
            worker.start()
            try:
                self.assertTrue(worker.submit(
                    'aware-newer', '2026-01-01T00:00:00'))
                self.assertTrue(worker.submit(
                    'naive-newer', '2026-01-01T00:00:00+00:00'))
                self.assertTrue(worker.submit(
                    'tz-newer', '2029-12-31T23:00:00+00:00'))
                self.assertTrue(worker.submit(
                    'old-mixed', '2026-01-01T00:00:00'))
                self.assertTrue(await worker.drain(timeout=2))
            finally:
                await worker.close(timeout=1)
            self.assertEqual(len(docs.saves), 1)
            tokens = {t['id']: t for t in docs.saves[0]['api_tokens']}
            self.assertEqual(tokens['aware-newer']['last_used_at'],
                             '2030-01-01T00:00:00+00:00')
            self.assertEqual(tokens['naive-newer']['last_used_at'],
                             '2030-01-01T00:00:00')
            self.assertEqual(tokens['tz-newer']['last_used_at'],
                             '2030-01-01T03:00:00+03:00')
            self.assertEqual(tokens['old-mixed']['last_used_at'],
                             '2026-01-01T00:00:00')

        asyncio.run(scenario())

    def test_coalescing_normalizes_mixed_timestamps_and_out_of_order(self):
        docs = _docs_with_tokens(_token('tok-mixed'))
        newer = '2030-01-01T02:00:00'              # 02:00 UTC as naive
        older_aware = '2030-01-01T04:00:00+03:00'  # 01:00 UTC, lexically greater

        async def scenario():
            worker = self.make_worker(docs)
            worker.start()
            try:
                self.assertTrue(worker.submit('tok-mixed', newer))
                self.assertTrue(worker.submit('tok-mixed', older_aware))
                self.assertTrue(await worker.drain(timeout=2))
            finally:
                await worker.close(timeout=1)
            self.assertEqual(len(docs.saves), 1)
            self.assertEqual(docs.saves[0]['api_tokens'][0]['last_used_at'], newer)

        asyncio.run(scenario())

    def test_save_error_is_logged_once_and_dropped_without_hot_retry(self):
        base = datetime(2026, 1, 1, 0, 0, 0)
        docs = _docs_with_tokens(_token('tok-1'))
        calls = []
        logger = mock.Mock()

        def failing_save(data):
            calls.append(copy.deepcopy(data))
            raise OSError('synthetic failure detail')

        async def scenario():
            worker = self.make_worker(docs, logger=logger, save=failing_save)
            worker.start()
            try:
                self.assertTrue(worker.submit('tok-1', base.isoformat()))
                self.assertTrue(await worker.drain(timeout=2))
                self.assertTrue(await worker.drain(timeout=2))
                self.assertEqual(len(calls), 1)
                self.assertTrue(worker.submit(
                    'tok-1', (base + timedelta(seconds=1)).isoformat()))
                self.assertTrue(await worker.drain(timeout=2))
                self.assertEqual(len(calls), 2)
            finally:
                await worker.close(timeout=1)

        asyncio.run(scenario())
        warning_messages = [call.args[0] for call in logger.warning.call_args_list]
        self.assertIn('Failed to persist API token last_used_at', warning_messages)
        self.assertFalse(any('synthetic failure detail' in str(m)
                             for m in warning_messages))

    def test_close_drains_queue_before_shutdown(self):
        base = datetime(2026, 1, 1, 0, 0, 0)
        docs = _docs_with_tokens(_token('tok-1'))

        async def scenario():
            worker = self.make_worker(docs)
            worker.start()
            self.assertTrue(worker.submit('tok-1', base.isoformat()))
            await worker.close(timeout=1)
            self.assertEqual(len(docs.saves), 1)
            self.assertFalse(worker.submit('tok-1', base.isoformat()))
            self.assertTrue(await worker.drain(timeout=1))
            await worker.close(timeout=1)

        asyncio.run(scenario())

    def test_shutdown_with_blocked_disk_is_bounded_and_logs_leftover(self):
        base = datetime(2026, 1, 1, 0, 0, 0)
        started = threading.Event()
        release = threading.Event()
        finished = threading.Event()
        logger = mock.Mock()

        def blocking_save(data):
            started.set()
            release.wait(5)
            finished.set()

        async def scenario():
            docs = _docs_with_tokens(
                _token('tok-1'), _token('tok-2'), _token('tok-3'))
            worker = self.make_worker(docs, logger=logger, save=blocking_save)
            worker.start()
            self.assertTrue(worker.submit('tok-1', base.isoformat()))
            self.assertTrue(worker.submit(
                'tok-2', (base + timedelta(seconds=1)).isoformat()))
            self.assertTrue(await asyncio.to_thread(started.wait, 2))
            self.assertTrue(worker.submit(
                'tok-3', (base + timedelta(seconds=2)).isoformat()))
            loop = asyncio.get_running_loop()
            began = loop.time()
            await worker.close(timeout=0.05)
            elapsed = loop.time() - began
            self.assertLess(elapsed, 1.0)
            self.assertFalse(worker.submit('tok-1', base.isoformat()))
            release.set()
            self.assertTrue(await asyncio.to_thread(finished.wait, 2))

        asyncio.run(scenario())
        messages = [
            str(call.args[0]) % call.args[1:] if len(call.args) > 1
            else str(call.args[0])
            for call in logger.warning.call_args_list
        ]
        # Two tokens were already in the worker batch (one in flight, one not
        # started) and one remained in _pending: all three must be reported.
        self.assertTrue(any('shutdown drain timed out' in m
                            and 'dropped 3 pending update(s)' in m
                            for m in messages), messages)


if __name__ == '__main__':
    unittest.main()
