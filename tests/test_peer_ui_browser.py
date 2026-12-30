"""Real-browser smoke for the peer queue on the rendered /server/N page.

The page comes from the FastAPI TestClient with a temporary DATA_FILE and a
synthetic admin/server (see tests/test_server_page_render.py).  All page
scripts except the real inline server script and the real peer-queue.js are
removed; apiCall/fetch are stubbed, so no panel, SSH or live data is touched.
"""
import json
import os
import re
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

import app as panel

ROOT = Path(__file__).resolve().parents[1]


def seed_servers():
    return [
        {
            'name': 'Paris', 'host': '198.51.100.1', 'ssh_port': 22,
            'username': 'root', 'password': 'x', 'private_key': '',
            'server_info': {}, 'uid': 'entry-uid',
            'protocols': {'awg2': {
                'installed': True, 'port': '55424', 'awg_params': {},
                'base_protocol': 'awg2', 'instance': 1,
                'display_name': 'AmneziaWG 2.0', 'container_name': 'amnezia-awg2',
            }},
        },
    ]


STUB_JS = r"""
window.__calls = [];
window.__toasts = [];
window.__clients = [];
window.__unlinkCalls = [];
window.__addCalls = [];
window.__users = [
    {id: 'u1', username: 'Owner One', role: 'user'},
    {id: 'u2', username: 'Owner Two', role: 'user'},
];
window._ = function (key) { return window.I18N[key] || key; };
window.apiCall = async function (url, method = 'GET', body = null) {
    window.__calls.push({url: url, method: method || 'GET', body: body});
    if (url.indexOf('/connections?protocol=') >= 0) {
        return {clients: JSON.parse(JSON.stringify(window.__clients))};
    }
    if (url.indexOf('/connections/unlink') >= 0) {
        window.__unlinkCalls.push(JSON.parse(JSON.stringify(body || {})));
        if (!body || !body.stop) {
            const err = new Error('Peer is active. Stop it first or use stop-and-unlink.');
            err.payload = {code: 'peer_active_stop_required', can_stop: true};
            throw err;
        }
        const stopped = window.__clients.find(c => c.clientId === body.client_id);
        if (stopped) stopped.enabled = false;
        return {status: 'success'};
    }
    if (url.indexOf('/connections/add') >= 0) {
        window.__addCalls.push(JSON.parse(JSON.stringify(body || {})));
        return {status: 'success'};
    }
    if (url.indexOf('/connections/toggle') >= 0) {
        const client = window.__clients.find(c => c.clientId === body.client_id);
        if (client) client.enabled = !!body.enable;
        return {client_id: body.client_id, enabled: !!body.enable};
    }
    if (url.indexOf('/connections/rename') >= 0) {
        const client = window.__clients.find(c => c.clientId === body.client_id);
        if (client) {
            client.userData.clientName = body.new_name;
            if (typeof body.max_speed === 'number') client.userData.maxSpeed = body.max_speed;
        }
        return {client_id: body.client_id, name: body.new_name, max_speed: body.max_speed};
    }
    if (url.indexOf('/connections/remove') >= 0) {
        window.__clients = window.__clients.filter(c => c.clientId !== body.client_id);
        return {success: true};
    }
    if (url.indexOf('/api/users?') >= 0) return {users: window.__users};
    return {};
};
window.fetch = async function () { throw new Error('fetch must not be called'); };
window.showToast = function (message, kind) { window.__toasts.push({message: message, kind: kind}); };
window.openModal = function (id) { const el = document.getElementById(id); if (el) el.classList.add('active'); };
window.closeModal = function (id) { const el = document.getElementById(id); if (el) el.classList.remove('active'); };
window.confirm = function () { return true; };
"""


class PeerUiBrowserSmokeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            raise unittest.SkipTest('Playwright is not installed')
        cls._playwright = sync_playwright().start()
        try:
            cls.browser = cls._playwright.chromium.launch(headless=True)
        except Exception as exc:
            cls._playwright.stop()
            raise unittest.SkipTest(f'Chromium is not installed: {type(exc).__name__}: {exc}')
        cls.strings = json.loads((ROOT / 'translations' / 'en.json').read_text(encoding='utf-8'))

    @classmethod
    def tearDownClass(cls):
        browser = getattr(cls, 'browser', None)
        if browser is not None:
            browser.close()
        playwright = getattr(cls, '_playwright', None)
        if playwright is not None:
            playwright.stop()

    def setUp(self):
        ssh_guard = patch.object(panel, 'get_ssh', side_effect=AssertionError('Unexpected SSH call'))
        ssh_guard.start()
        self.addCleanup(ssh_guard.stop)
        self.tmp = tempfile.mkdtemp()
        self._data_file = panel.DATA_FILE
        panel.DATA_FILE = os.path.join(self.tmp, 'data.json')
        with open(panel.DATA_FILE, 'w', encoding='utf-8') as handle:
            json.dump({
                'servers': seed_servers(),
                'users': [{'id': 'admin-id', 'username': 'admin',
                           'password_hash': panel.hash_password('admin'),
                           'role': 'admin', 'enabled': True}],
                'user_connections': [],
            }, handle)
        self._monitor_flag = panel._conn_monitor_started
        panel._conn_monitor_started = True
        with TestClient(panel.app) as client:
            self.assertEqual(client.post('/api/auth/login',
                                         json={'username': 'admin', 'password': 'admin'}).status_code, 200)
            response = client.get('/server/0')
        self.assertEqual(response.status_code, 200)
        self.html = response.text
        scripts = re.findall(r'<script\b[^>]*>(.*?)</script>', self.html, re.S)
        main = next((item for item in scripts if 'const SERVER_ID =' in item), None)
        self.assertIsNotNone(main, 'the real server.html script was not rendered')
        self.main_js = main.split('    // ========== Init ==========')[0]
        # base.html owns these two icon constants; take the rendered definitions
        # instead of inventing markup.
        self.icons_js = '\n'.join(re.findall(
            r"window\.ICON_(?:PENCIL|TRASH)\s*=\s*'[^']*';", self.html))
        self.assertTrue(self.icons_js, 'the rendered icon constants were not found')

    def tearDown(self):
        panel.DATA_FILE = self._data_file
        panel._conn_monitor_started = self._monitor_flag
        shutil.rmtree(self.tmp, ignore_errors=True)

    def new_page(self):
        context = self.browser.new_context(viewport={'width': 1280, 'height': 900})
        self.addCleanup(context.close)
        page = context.new_page()
        errors = []
        page.on('pageerror', lambda error: errors.append('pageerror: ' + str(error)))
        page.on('console', lambda msg: errors.append('console: ' + msg.text) if msg.type == 'error' else None)
        self.addCleanup(self.assertEqual, errors, [], 'browser console/page errors')

        html = re.sub(r'<script\b[^>]*>.*?</script>', '', self.html, flags=re.S)
        html = re.sub(r'<link\b[^>]*>', '', html)
        page.set_content(html)
        page.add_style_tag(path=str(ROOT / 'static' / 'css' / 'style.css'))
        page.add_script_tag(content='window.I18N = ' + json.dumps(self.strings) + ';\n'
                            + self.icons_js + '\n' + STUB_JS)
        page.add_script_tag(path=str(ROOT / 'static' / 'js' / 'peer-queue.js'))
        page.add_script_tag(content=self.main_js)
        page.evaluate("""() => {
            setActiveList('vpn');
            document.getElementById('connProtoSelect').value = 'awg2';
            window.__clients = [{clientId: 'peer-1', enabled: true,
                userData: {clientName: 'Peer One', clientIp: '10.9.0.2'}}];
        }""")
        return page

    def test_peer_queue_toggle_rename_delete_on_rendered_page(self):
        page = self.new_page()

        # 1. loadConnections renders one peer from the stubbed API.
        page.evaluate('loadConnections()')
        page.wait_for_function("document.querySelectorAll('#entityListInner .client-item').length === 1")
        row = page.locator('#entityListInner .client-item')
        self.assertEqual(row.get_attribute('data-client-id'), 'peer-1')
        self.assertIn('Peer One', row.locator('.client-name').text_content())
        self.assertEqual(row.get_attribute('data-state'), 'enabled')
        self.assertEqual(page.evaluate('window.__calls.filter(c => c.url.includes("/connections?protocol=")).length'), 1)

        # 2. Toggle -> confirmed state lands on the row and in the store,
        #    with no full /connections reload.
        page.locator('#entityListInner button.peer-toggle').click()
        page.wait_for_function("document.querySelector('.client-item').dataset.state === 'disabled'")
        self.assertIn('peer-toggle-off', page.locator('#entityListInner button.peer-toggle').get_attribute('class'))
        self.assertIn('true', page.locator('#entityListInner button.peer-toggle').get_attribute('onclick'))
        self.assertFalse(page.evaluate("window.connectionsStore['peer-1'].enabled"))
        toggle_calls = page.evaluate("window.__calls.filter(c => c.url.includes('/connections/toggle'))")
        self.assertEqual(len(toggle_calls), 1)
        self.assertEqual(toggle_calls[0]['body'],
                         {'protocol': 'awg2', 'client_id': 'peer-1', 'enable': False})
        self.assertEqual(page.evaluate('window.__calls.filter(c => c.url.includes("/connections?protocol=")).length'), 1)

        # 3. Rename through the real editor -> queue action patches row and store.
        page.locator('#entityListInner button[onclick^="startRenameConnection("]').click()
        page.wait_for_function("!!document.querySelector('#entityListInner .rename-editor input')")
        page.locator('#entityListInner .rename-editor input[type="text"]').fill('Renamed Peer')
        page.locator('#entityListInner .rename-editor button:not(.rename-cancel)').click()
        page.wait_for_function("document.querySelector('.client-name').textContent.includes('Renamed Peer')")
        self.assertEqual(page.locator('#entityListInner .client-item').get_attribute('data-peer-name'), 'Renamed Peer')
        self.assertEqual(page.evaluate("window.connectionsStore['peer-1'].clientName"), 'Renamed Peer')
        rename_calls = page.evaluate("window.__calls.filter(c => c.url.includes('/connections/rename'))")
        self.assertEqual(len(rename_calls), 1)
        self.assertEqual(rename_calls[0]['body']['new_name'], 'Renamed Peer')
        self.assertEqual(page.evaluate('window.__calls.filter(c => c.url.includes("/connections?protocol=")).length'), 1)

        # 4. Delete -> the row disappears only after the confirmed response.
        page.locator('#entityListInner button[onclick^="removeConnection("]').click()
        page.wait_for_function("document.querySelectorAll('#entityListInner .client-item').length === 0")
        self.assertFalse(page.evaluate("'peer-1' in window.connectionsStore"))
        remove_calls = page.evaluate("window.__calls.filter(c => c.url.includes('/connections/remove'))")
        self.assertEqual(len(remove_calls), 1)
        self.assertEqual(remove_calls[0]['body'],
                         {'protocol': 'awg2', 'client_id': 'peer-1'})
        self.assertEqual(page.evaluate('window.__calls.filter(c => c.url.includes("/connections?protocol=")).length'), 1)
        self.assertTrue(page.locator('#entityListEmpty').is_visible())

        # 5. No caught ReferenceError either: loadConnections turns those into
        #    error toasts, so console/pageerror alone would miss them.
        self.assertEqual(page.evaluate('window.__toasts.filter(t => t.kind === "error").map(t => t.message)'), [])

    def test_clicking_three_delete_buttons_sends_one_single_and_one_batch(self):
        page = self.new_page()
        page.evaluate("""() => {
            for (const id of ['peer-2', 'peer-3']) {
                window.__clients.push({clientId: id, enabled: true,
                    userData: {clientName: 'test'}});
            }
            const existing = apiCall;
            window.apiCall = async (url, method, body) => {
                if (url.endsWith('/connections/remove')) {
                    await new Promise(resolve => { window.completeFirstDelete = resolve; });
                }
                if (url.endsWith('/connections/batch')) {
                    window.__calls.push({url, method, body});
                    return {results: body.client_ids.map(client_id => ({
                        client_id, status: 'success',
                    }))};
                }
                return existing(url, method, body);
            };
        }""")
        page.evaluate('loadConnections()')
        for peer_id in ('peer-1', 'peer-2', 'peer-3'):
            page.locator(
                f'[data-client-id="{peer_id}"] button[onclick^="removeConnection("]'
            ).click()
        self.assertEqual(page.locator('.peer-queue-running').count(), 1)
        self.assertEqual(page.locator('.peer-queue-queued').count(), 2)
        page.evaluate('completeFirstDelete()')
        page.wait_for_function('PeerQueue.isIdle()')
        self.assertEqual(page.locator('#entityListInner .client-item').count(), 0)
        calls = page.evaluate("""
            __calls.filter(c => c.url.endsWith('/connections/remove') ||
                c.url.endsWith('/connections/batch')).map(c => c.body)
        """)
        self.assertEqual(calls, [
            {'protocol': 'awg2', 'client_id': 'peer-1'},
            {'protocol': 'awg2', 'action': 'delete', 'client_ids': ['peer-2', 'peer-3']},
        ])

    def test_reassign_active_peer_stops_and_relinks_once(self):
        page = self.new_page()
        page.evaluate("""() => {
            window.__clients[0].assigned_user_id = 'u1';
            window.__clients[0].assigned_user = 'Owner One';
            window.__clients[0].userData.clientName = 'Owner Peer';
        }""")
        page.evaluate('loadConnections()')
        page.wait_for_function("document.querySelectorAll('#entityListInner .client-item').length === 1")
        row = page.locator('#entityListInner .client-item')
        self.assertEqual(row.get_attribute('data-assigned-user'), 'u1')

        page.locator('#entityListInner button[onclick^="startRenameConnection("]').click()
        page.wait_for_function("document.querySelectorAll('#entityListInner .rename-user option').length > 2")
        page.locator('#entityListInner .rename-user').select_option('u2')
        page.locator('#entityListInner .rename-editor button:not(.rename-cancel)').click()
        page.wait_for_function("window.PeerQueue.isIdle() && document.querySelector('.client-item').dataset.assignedUser === 'u2'")

        unlink_calls = page.evaluate('window.__unlinkCalls')
        self.assertEqual(len(unlink_calls), 2, unlink_calls)
        self.assertFalse(unlink_calls[0].get('stop', False))
        self.assertTrue(unlink_calls[1].get('stop', False))
        add_calls = page.evaluate('window.__addCalls')
        self.assertEqual(len(add_calls), 1, add_calls)
        self.assertEqual(add_calls[0]['client_id'], 'peer-1')
        self.assertEqual(add_calls[0]['name'], 'Owner Peer')

        badge = page.locator('#entityListInner .client-meta .badge-info').first
        self.assertIn('Owner Two', badge.text_content())
        self.assertEqual(page.locator('#entityListInner .client-item').get_attribute('data-state'), 'enabled')
        toggles = page.evaluate("window.__calls.filter(c => c.url.includes('/connections/toggle'))")
        self.assertEqual(len(toggles), 1, toggles)
        self.assertTrue(toggles[0]['body']['enable'])
        errors = page.evaluate('window.__toasts.filter(t => t.kind === "error").map(t => t.message)')
        self.assertEqual(errors, [])


if __name__ == '__main__':
    unittest.main()
