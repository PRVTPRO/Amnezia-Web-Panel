"""T015: request-scoped display snapshot pilot on GET /users.

One physical snapshot per request serves the handler and tpl(); auth is
never read from it (get_current_user/_check_admin stay fresh), enrichment
works on copies, and the snapshot dies with the request.
"""
import asyncio
import hashlib
import json
import os
import re
import tempfile
import threading
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from fastapi.testclient import TestClient

import app as panel


def seeded_data():
    return {
        'servers': [{'uid': 'node-1', 'name': 'file-server', 'host': '192.0.2.10',
                     'ssh_port': 22, 'username': 'root', 'protocols': {}}],
        'users': [
            {'id': 'admin-id', 'username': 'admin',
             'password_hash': panel.hash_password('admin'), 'role': 'admin', 'enabled': True},
            {'id': 'support-id', 'username': 'support',
             'password_hash': panel.hash_password('support'), 'role': 'support', 'enabled': True},
            {'id': 'alice-id', 'username': 'alice',
             'password_hash': panel.hash_password('alice'), 'role': 'user', 'enabled': True},
        ],
        'user_connections': [
            {'id': 'c1', 'user_id': 'alice-id', 'server_id': 0,
             'protocol': 'awg3', 'client_id': 'peer-1'}],
        'api_tokens': [],
    }


class DisplaySnapshotTestCase(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self._data_file = panel.DATA_FILE
        panel.DATA_FILE = os.path.join(self.tmp.name, 'data.json')
        self.addCleanup(setattr, panel, 'DATA_FILE', self._data_file)
        self._conn_monitor_started = panel._conn_monitor_started
        panel._conn_monitor_started = True
        self.addCleanup(setattr, panel, '_conn_monitor_started',
                        self._conn_monitor_started)
        ssh = mock.patch.object(panel, 'get_ssh',
                                side_effect=AssertionError('SSH forbidden'))
        ssh.start()
        self.addCleanup(ssh.stop)
        self.write(seeded_data())

    def write(self, data):
        with open(panel.DATA_FILE, 'w', encoding='utf-8') as f:
            json.dump(data, f)

    def read(self):
        with open(panel.DATA_FILE, encoding='utf-8') as f:
            return json.load(f)

    def login(self, client, username):
        r = client.post('/api/auth/login',
                        json={'username': username, 'password': username})
        self.assertEqual(r.status_code, 200, r.text)


class UsersPageSnapshotTests(DisplaySnapshotTestCase):
    def test_denied_panel_access_users_reads_no_data_file(self):
        original_access = dict(panel._PANEL_ACCESS)
        original_load = panel.load_data
        calls = {'n': 0}

        def counting():
            calls['n'] += 1
            return original_load()

        try:
            with mock.patch.object(panel, 'load_data', counting):
                with TestClient(panel.app) as client:
                    # Startup refreshes _PANEL_ACCESS from the seeded
                    # settings, so enable domain_only only after startup.
                    panel._PANEL_ACCESS.update({
                        'ip_allowlist_enabled': False, 'ip_allowlist': [],
                        'domain_only': True, 'allowed_domain': 'allowed.test',
                        'fleet_ips': []})
                    calls['n'] = 0
                    response = client.get(
                        '/users', headers={'Host': 'evil.example'},
                        follow_redirects=False)
        finally:
            panel._PANEL_ACCESS.clear()
            panel._PANEL_ACCESS.update(original_access)
        self.assertEqual(response.status_code, 404)
        self.assertEqual(calls['n'], 0)

    def test_users_page_contract_preserved(self):
        with TestClient(panel.app) as client:
            self.login(client, 'admin')
            response = client.get('/users')
        self.assertEqual(response.status_code, 200, response.text[:500])
        self.assertIn('page--users', response.text)
        self.assertEqual(response.context['current_user']['id'], 'admin-id')
        self.assertIn('class="nav-profile-copy"><strong>admin</strong>', response.text)
        self.assertIn('id="usersGrid"', response.text)
        self.assertIn('file-server', response.text)

    def test_sidebar_matches_settings_after_a_version_change(self):
        with TestClient(panel.app) as client:
            self.login(client, 'admin')
            for version in (panel.CURRENT_VERSION, 'v9.8.7-test'):
                with mock.patch.object(panel, 'CURRENT_VERSION', version):
                    for path in ('/users', '/servers', '/settings'):
                        with self.subTest(path=path, version=version):
                            response = client.get(path, follow_redirects=False)
                            self.assertEqual(response.status_code, 200)
                            self.assertIn(f'<span class="sidebar-version">{version}</span>', response.text)
                            if path == '/settings':
                                self.assertRegex(response.text, rf'id="currentVersionBadge"[^>]*>{re.escape(version)}</span>')

    def test_support_session_still_allowed_and_plain_user_redirected(self):
        with TestClient(panel.app) as client:
            self.login(client, 'support')
            response = client.get('/users')
            self.assertEqual(response.status_code, 200)
            for action in ('mail-user', 'share-user'):
                self.assertNotIn(f'data-action="{action}"', response.text)
            client.cookies.clear()
            self.login(client, 'alice')
            redirected = client.get('/users', follow_redirects=False)
        self.assertEqual(redirected.status_code, 302)
        self.assertEqual(redirected.headers.get('location'), '/my')

    def test_disabled_user_is_denied_fresh_despite_snapshot(self):
        with TestClient(panel.app) as client:
            self.login(client, 'admin')
            self.assertEqual(client.get('/users').status_code, 200)
            data = self.read()
            data['users'][0]['enabled'] = False
            self.write(data)
            denied = client.get('/users', follow_redirects=False)
        self.assertEqual(denied.status_code, 302)
        self.assertEqual(denied.headers.get('location'), '/login')

    def test_each_request_gets_a_fresh_snapshot(self):
        with TestClient(panel.app) as client:
            self.login(client, 'admin')
            first = client.get('/users')
            self.assertIn('file-server', first.text)
            data = self.read()
            data['servers'][0]['name'] = 'renamed-server'
            self.write(data)
            second = client.get('/users')
        self.assertIn('renamed-server', second.text)
        self.assertNotIn('file-server', second.text)

    def test_render_does_not_persist_enrichment(self):
        with TestClient(panel.app) as client:
            self.login(client, 'admin')
            before = Path(panel.DATA_FILE).read_bytes()
            self.assertEqual(client.get('/users').status_code, 200)
        after = Path(panel.DATA_FILE).read_bytes()
        self.assertEqual(before, after)
        for user in self.read()['users']:
            self.assertNotIn('connections_count', user)


class SnapshotUnitTests(DisplaySnapshotTestCase):
    def fake_request(self, session=None, snapshot=None):
        state = SimpleNamespace()
        if snapshot is not None:
            state.display_data_snapshot = snapshot
        return SimpleNamespace(
            method='GET', path='/users', url=SimpleNamespace(path='/users'),
            session=session or {}, cookies={}, headers={}, state=state)

    def test_snapshot_alone_never_authenticates(self):
        snapshot = panel.load_data()
        request = self.fake_request(session={}, snapshot=snapshot)
        response = panel.users_page(request)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers['location'], '/login')

    def test_tpl_ignores_arbitrary_current_user_kwarg(self):
        # Review LOW: tpl() must never render a caller-supplied identity;
        # only the actor resolved fresh for this request (marked on
        # request.state by the handler) may be handed over.
        request = self.fake_request(session={'user_id': 'alice-id'})
        servers = panel.load_data()['servers']
        response = panel.tpl(
            request, 'users.html', servers=servers,
            servers_public=panel.public_servers(servers),
            current_user={'id': 'admin-id', 'role': 'admin',
                          'username': 'admin'})
        body = response.body.decode('utf-8')
        self.assertIn('class="nav-profile-copy"><strong>alice</strong>', body)
        self.assertEqual(response.context['current_user']['id'], 'alice-id')
        self.assertNotIn('admin-id', body)

    def test_handler_enriches_copies_not_the_snapshot(self):
        snapshot = panel.load_data()
        snapshot['servers'] = [dict(snapshot['servers'][0], name='snap-server')]
        request = self.fake_request(session={'user_id': 'admin-id'}, snapshot=snapshot)
        response = panel.users_page(request)
        body = response.body.decode('utf-8')
        self.assertEqual(response.status_code, 200)
        self.assertIn('snap-server', body)
        self.assertNotIn('file-server', body)
        for user in snapshot['users']:
            self.assertNotIn('connections_count', user)
        self.assertNotIn('connections_count', self.read()['users'][2])

    def test_bearer_resolution_stays_strict_after_revocation(self):
        now = datetime.now(timezone.utc).isoformat()
        raw = 'awp-snapshot-revoked-token'
        data = self.read()
        data['api_tokens'] = [{
            'id': 'tok-1', 'name': 'test', 'user_id': 'admin-id',
            'token_hash': hashlib.sha256(raw.encode()).hexdigest(),
            'token_prefix': raw[:len(panel.API_TOKEN_PREFIX) + 4],
            'created_at': now, 'last_used_at': now}]
        self.write(data)

        def bearer_request():
            return SimpleNamespace(
                session={}, headers={'Authorization': 'Bearer ' + raw},
                cookies={}, state=SimpleNamespace())

        actor = panel._check_admin(bearer_request())
        self.assertEqual(actor['id'], 'admin-id')
        data = self.read()
        data['api_tokens'] = []
        self.write(data)
        self.assertIsNone(panel._check_admin(bearer_request()))


class SnapshotMiddlewareTests(DisplaySnapshotTestCase):
    async def run_middleware(self, request, calls):
        async def call_next(req):
            calls.append(getattr(req.state, 'display_data_snapshot', None))
            return 'response'
        result = await panel.users_display_snapshot_middleware(request, call_next)
        self.assertEqual(result, 'response')
        self.assertFalse(hasattr(request.state, 'display_data_snapshot'))

    async def test_middleware_attaches_then_destroys_snapshot(self):
        # The snapshot is only attached for an authorized admin/support
        # session: the middleware resolves the actor first.
        request = SimpleNamespace(
            method='GET', url=SimpleNamespace(path='/users'),
            session={'user_id': 'admin-id'}, cookies={}, headers={},
            state=SimpleNamespace())
        calls = []
        await self.run_middleware(request, calls)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]['servers'][0]['name'], 'file-server')

    async def test_parallel_requests_do_not_share_snapshot_object(self):
        seen = []

        async def probe(req):
            seen.append(req.state.display_data_snapshot)
            return 'ok'

        def make():
            return SimpleNamespace(
                method='GET', url=SimpleNamespace(path='/users'),
                session={'user_id': 'admin-id'}, cookies={}, headers={},
                state=SimpleNamespace())

        first, second = make(), make()
        await asyncio.gather(
            panel.users_display_snapshot_middleware(first, probe),
            panel.users_display_snapshot_middleware(second, probe))
        self.assertIsNot(seen[0], seen[1])
        self.assertIsNot(seen[0]['users'], seen[1]['users'])
        seen[0]['users'][0]['username'] = 'mutated'
        self.assertEqual(seen[1]['users'][0]['username'], 'admin')
        self.assertEqual(self.read()['users'][0]['username'], 'admin')
        self.assertFalse(hasattr(first.state, 'display_data_snapshot'))
        self.assertFalse(hasattr(second.state, 'display_data_snapshot'))

    async def test_non_pilot_route_gets_no_snapshot(self):
        request = SimpleNamespace(
            method='GET', url=SimpleNamespace(path='/my'),
            session={}, cookies={}, headers={}, state=SimpleNamespace())
        calls = []
        await self.run_middleware(request, calls)
        self.assertEqual(calls, [None])

    async def test_snapshot_read_runs_off_event_loop_thread(self):
        # Review MEDIUM: sync file I/O + JSON parse must not block the
        # event loop in async middleware - neither the actor resolve nor
        # the display read.
        import threading
        idents = []
        original = panel.load_data

        def recording():
            idents.append(threading.get_ident())
            return original()

        request = SimpleNamespace(
            method='GET', url=SimpleNamespace(path='/users'),
            session={'user_id': 'admin-id'}, cookies={}, headers={},
            state=SimpleNamespace())
        calls = []
        with mock.patch.object(panel, 'load_data', recording):
            await self.run_middleware(request, calls)
        self.assertTrue(idents)
        self.assertNotIn(threading.get_ident(), idents)
        self.assertEqual(calls[0]['servers'][0]['name'], 'file-server')

    async def test_snapshot_attached_under_root_path_scope(self):
        request = SimpleNamespace(
            method='GET', url=SimpleNamespace(path='/panel/users'),
            scope={'path': '/panel/users', 'root_path': '/panel'},
            session={'user_id': 'admin-id'}, cookies={}, headers={},
            state=SimpleNamespace())
        calls = []
        await self.run_middleware(request, calls)
        self.assertEqual(len(calls), 1)
        self.assertIsNotNone(calls[0])
        self.assertEqual(calls[0]['servers'][0]['name'], 'file-server')

    async def test_one_snapshot_and_one_auth_read_per_users_request(self):
        original = panel.load_data
        calls = {'n': 0}

        def counting():
            calls['n'] += 1
            return original()

        request = SimpleNamespace(
            method='GET', path='/users', url=SimpleNamespace(path='/users'),
            session={'user_id': 'admin-id'}, cookies={}, headers={},
            state=SimpleNamespace())

        async def call_next(req):
            return panel.users_page(req)

        with mock.patch.object(panel, 'load_data', counting):
            response = await panel.users_display_snapshot_middleware(
                request, call_next)
        self.assertEqual(response.status_code, 200)
        # 1 snapshot (middleware) + 1 fresh auth read (handler); tpl reuses both.
        self.assertEqual(calls['n'], 2)

    async def test_anonymous_request_reads_nothing_and_gets_no_snapshot(self):
        # Review MEDIUM: the snapshot used to be read before authorization,
        # so an anonymous GET /users paid a full data.json read. Now the
        # actor is resolved first and the snapshot is skipped.
        original_load = panel.load_data
        calls = {'n': 0}

        def counting():
            calls['n'] += 1
            return original_load()

        request = SimpleNamespace(
            method='GET', url=SimpleNamespace(path='/users'),
            session={}, cookies={}, headers={}, state=SimpleNamespace())
        seen = []

        async def call_next(req):
            seen.append(getattr(req.state, 'display_data_snapshot', None))
            return 'response'

        with mock.patch.object(panel, 'load_data', counting):
            await panel.users_display_snapshot_middleware(request, call_next)
        self.assertEqual(calls['n'], 0)
        self.assertEqual(seen, [None])

    async def test_plain_user_request_gets_no_snapshot(self):
        request = SimpleNamespace(
            method='GET', url=SimpleNamespace(path='/users'),
            session={'user_id': 'alice-id'}, cookies={}, headers={},
            state=SimpleNamespace())
        seen = []

        async def call_next(req):
            seen.append(getattr(req.state, 'display_data_snapshot', None))
            return 'response'

        await panel.users_display_snapshot_middleware(request, call_next)
        self.assertEqual(seen, [None])


if __name__ == '__main__':
    unittest.main()
