"""Playwright-проверки UI-гейтинга support на реальных отрендеренных страницах.

Запускает настоящие inline-скрипты base.html/server.html/my_connections.html
в Chromium против локального HTTP-стенда с моковыми API. Проверяет:
* динамические controls (protocol cards, peers, self-service) получают
  disabled/hidden через applyPanelCapabilities;
* ранний guard не даёт support отправить mutation fetch даже при прямом
  вызове write-handler из консоли;
* разрешённые read-only POST продолжают уходить;
* 403 read_only_role показывает локализованный toast без редиректа на /login;
* self-service `/my` отдельно гейтится и не теряет user/admin.
"""
import json
import re
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from playwright.sync_api import sync_playwright

from tests.test_support_read_only_ui import SupportUiRenderFixture, _TagSnapshot, _is_gated

ROOT = Path(__file__).resolve().parents[1]
EN = json.loads((ROOT / 'translations' / 'en.json').read_text(encoding='utf-8'))

ALLOWED_READ_POST = re.compile(
    r'^/api/servers/[^/]+/(?:stats|exit/peers|nginx/site|connections/config|awg/settings'
    r'|exit-link/(?:status|check-egress))$'
    r'|^/api/awg/i1/preview$'
    r'|^/api/settings/cheburcheck/token_check$'
    r'|^/api/my/connections/[^/]+/config$'
)


class _BrowserStand:
    def __init__(self, pages):
        self.pages = pages
        self.requests = []
        self.lock = threading.Lock()
        stand = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _send(self, code, body, content_type='text/html; charset=utf-8'):
                raw = body.encode('utf-8') if isinstance(body, str) else body
                self.send_response(code)
                self.send_header('Content-Type', content_type)
                self.send_header('Content-Length', str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                path = self.path.split('?', 1)[0]
                with stand.lock:
                    stand.requests.append(('GET', path, None))
                if path in stand.pages:
                    self._send(200, stand.pages[path])
                    return
                if path.startswith('/static/'):
                    target = (ROOT / path.lstrip('/')).resolve()
                    if ROOT not in target.parents or not target.is_file():
                        self._send(404, 'not found', 'text/plain')
                        return
                    ctype = 'application/javascript' if path.endswith('.js') else (
                        'text/css' if path.endswith('.css') else 'application/octet-stream')
                    if path.endswith('.css'):
                        ctype = 'text/css; charset=utf-8'
                    if path.endswith('.svg'):
                        ctype = 'image/svg+xml'
                    self._send(200, target.read_bytes(), ctype)
                    return
                if path.startswith('/api/'):
                    self._send(200, json.dumps(stand.api_response('GET', path, None)),
                               'application/json; charset=utf-8')
                    return
                self._send(404, 'not found', 'text/plain')

            def do_POST(self):
                length = int(self.headers.get('Content-Length') or 0)
                body = self.rfile.read(length) if length else b''
                path = self.path.split('?', 1)[0]
                with stand.lock:
                    stand.requests.append(('POST', path, body.decode('utf-8', 'replace')))
                if path.startswith('/api/'):
                    self._send(200, json.dumps(stand.api_response('POST', path, body)),
                               'application/json; charset=utf-8')
                    return
                self._send(404, 'not found', 'text/plain')

        self.httpd = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.origin = f'http://127.0.0.1:{self.httpd.server_port}'

    def api_response(self, method, path, body):
        if path == '/api/recovery/status':
            return {'blocked': False}
        if path == '/api/my/connections':
            return {'connections': [{
                'id': 'conn-1', 'name': 'My laptop', 'protocol': 'awg3',
                'protocol_name': 'AWG3', 'server_name': 'TEST',
                'created_by': 'self_service',
            }]}
        if path == '/api/my/connections/options':
            return {'enabled': True, 'servers': [{'id': 0, 'name': 'TEST'}],
                    'connections_count': 1, 'max_connections_per_user': 5}
        if path.endswith('/config'):
            return {'config': 'client-config', 'vpn_link': 'vpn://demo'}
        if path == '/api/servers/0/nginx/site':
            return {'html': '<html>site-config</html>'}
        if path == '/api/servers/0/server_config':
            return {'config': 'server-config'}
        if method == 'GET':
            if path.startswith('/api/servers/0/ip-status') or path.startswith('/api/servers/0/ipv4/status'):
                return {'can_write': False, 'host': {}, 'docker': {}, 'instances': []}
            return {}
        return {'status': 'success'}

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)

    def reset(self):
        with self.lock:
            self.requests.clear()

    def mutations(self):
        with self.lock:
            return [(m, p) for m, p, _ in self.requests
                    if m not in ('GET', 'HEAD', 'OPTIONS') and p.startswith('/api/')]


class SupportUiBrowserTests(SupportUiRenderFixture):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.pages = {
            '/server/0': cls.page('support', '/server/0'),
            '/admin-server': cls.page('admin', '/server/0'),
            '/support-settings': cls.page('support', '/settings'),
            '/my-support': cls.page('support', '/my'),
            '/my-user': cls.page('user', '/my'),
        }

    def _open(self, browser, stand, path):
        page = browser.new_page()
        errors = []
        page.on('pageerror', lambda err: errors.append(str(err)))
        page.on('console', lambda msg: errors.append(msg.text) if msg.type == 'error' else None)
        page.on('dialog', lambda dialog: dialog.accept())
        page.goto(stand.origin + path, wait_until='domcontentloaded')
        page.wait_for_timeout(400)
        return page, errors

    @classmethod
    def setUpClass_stand_only(cls):
        pass

    def test_support_dynamic_controls_and_no_mutation_fetch(self):
        stand = _BrowserStand({'/server/0': self.pages['/server/0']})
        self.addCleanup(stand.close)
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            try:
                page, errors = self._open(browser, stand, '/server/0')
                # Read-only кнопки просмотра остаются доступными.
                read_state = page.evaluate("""() => {
                    const ids = ['serverStatsBtn', 'ipSettingsBtn', 'managementBtn', 'themeToggle'];
                    return ids.map(id => {
                        const el = document.getElementById(id);
                        return {id, exists: !!el, disabled: el ? !!el.disabled : null,
                                hidden: el ? (el.hidden || el.classList.contains('hidden')) : null};
                    });
                }""")
                for item in read_state:
                    self.assertTrue(item['exists'], item)
                    self.assertFalse(item['disabled'], item)
                    self.assertFalse(item['hidden'], item)
                # Ни один мутирующий маршрут не ушёл с support-страницы.
                for method, path in stand.mutations():
                    self.assertRegex(path, ALLOWED_READ_POST,
                                     f'support sent mutation {method} {path}')
                # Динамические protocol cards: поддержка получает реальный рендер.
                page.evaluate("""() => {
                    updateProtocolCard('awg3', {
                        container_running: true, container_exists: true,
                        port: 51820, clients_count: 1, installed: true,
                        exit_link: null
                    });
                }""")
                # Controls создаются асинхронным рендером; observer обязан их закрыть.
                page.wait_for_timeout(150)
                state = page.evaluate("""() => {
                    const box = document.getElementById('awg3-actions');
                    const ctrl = document.getElementById('awg3-ctrl');
                    const all = Array.from((box || document).querySelectorAll('button, [data-write-action]'))
                        .concat(Array.from((ctrl || document).querySelectorAll('button, [data-write-action]')));
                    return all.map(el => ({
                        text: el.textContent.trim(),
                        onclick: el.getAttribute('onclick') || '',
                        disabled: !!el.disabled,
                        hidden: el.hidden || el.classList.contains('hidden'),
                        aria: el.getAttribute('aria-disabled'),
                        cls: el.classList.contains('is-read-only'),
                        title: el.getAttribute('title') || ''
                    }));
                }""")
                self.assertTrue(state, 'protocol card rendered no actions')
                write_handlers = ('uninstallProtocol', 'toggleContainer', 'openInstallModal',
                                  'showProtocolBackups')
                for item in state:
                    if any(h in item['onclick'] for h in write_handlers):
                        self.assertTrue(item['hidden'] or item['disabled'],
                                        f"dynamic write control left enabled: {item}")
                        if item['disabled']:
                            self.assertEqual(item['aria'], 'true')
                            self.assertTrue(item['cls'])
                            self.assertTrue(item['title'])
                # Read-only action карточки остаётся рабочим.
                read_items = [i for i in state if 'showEntityList' in i['onclick']]
                self.assertTrue(read_items)
                self.assertTrue(any(not i['disabled'] and not i['hidden'] for i in read_items))
                # Повторное применение идемпотентно.
                page.evaluate('applyPanelCapabilities(document); applyPanelCapabilities(document);')
                count_cls = page.evaluate(
                    "() => Array.from(document.querySelectorAll('.is-read-only'))"
                    ".filter(el => (el.className.match(/is-read-only/g) || []).length > 1).length")
                self.assertEqual(count_cls, 0)
                # Прямой вызов write-handlers не отправляет mutation fetch.
                stand.reset()
                page.evaluate("""() => {
                    uninstallProtocol('awg3');
                    toggleContainer('awg3', true);
                    installFromMarketplace('awg3');
                    deleteProxyAccount('acc1');
                    PeerQueue.enqueue({serverId: 0, protocol: 'awg3', clientId: 'c1', action: 'delete'});
                }""")
                page.wait_for_timeout(300)
                self.assertEqual(stand.mutations(), [],
                                 f'support emitted mutation fetch: {stand.mutations()}')
                toast_text = page.locator('#toastContainer').inner_text()
                self.assertIn(EN['support_read_only_toast'], toast_text)
                # Разрешённые read-only POST сохраняются, а /check остаётся закрыт.
                stand.reset()
                allowed_posts = [
                    '/api/servers/0/stats', '/api/servers/0/exit/peers',
                    '/api/servers/0/nginx/site', '/api/servers/0/connections/config',
                    '/api/servers/0/awg/settings', '/api/servers/0/exit-link/status',
                    '/api/servers/0/exit-link/check-egress',
                    '/api/awg/i1/preview',
                    '/api/settings/cheburcheck/token_check',
                ]
                page.evaluate("""(paths) => Promise.all(paths.map(p =>
                    apiCall(p, 'POST', {}).catch(() => {})))""", allowed_posts)
                page.evaluate("() => apiCall('/api/servers/0/check', 'POST', {}).catch(() => {})")
                page.wait_for_timeout(300)
                sent = [p for m, p in stand.mutations()]
                for path in allowed_posts:
                    self.assertIn(path, sent, f'allowed read-only POST was blocked: {path}')
                self.assertNotIn('/api/servers/0/check', sent)
                self.assertIn(('POST', '/api/servers/0/exit/peers'), stand.mutations() or [
                    (m, p) for m, p, _ in stand.requests
                    if m == 'POST' and p == '/api/servers/0/exit/peers'])
                self.assertTrue(any('ReferenceError' in e for e in errors) is False,
                                f'console ReferenceError: {errors}')
                page.close()
            finally:
                browser.close()

    def test_admin_page_has_no_read_only_gating_context(self):
        stand = _BrowserStand({'/admin-server': self.pages['/admin-server']})
        self.addCleanup(stand.close)
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            try:
                page, errors = self._open(browser, stand, '/admin-server')
                state = page.evaluate("""() => {
                    const probe = document.createElement('button');
                    probe.className = 'btn';
                    probe.hidden = true;
                    probe.textContent = 'probe';
                    document.body.appendChild(probe);
                    const display = getComputedStyle(probe).display;
                    probe.remove();
                    return {
                        readOnlyNodes: document.querySelectorAll('.is-read-only').length,
                        probeDisplay: display,
                    };
                }""")
                self.assertEqual(state['readOnlyNodes'], 0)
                # Глобальное правило [hidden] больше не перекрывает .btn у admin.
                self.assertNotEqual(state['probeDisplay'], 'none')
                self.assertFalse(any('ReferenceError' in e for e in errors), errors)
                page.close()
            finally:
                browser.close()

    def test_support_config_editor_is_not_replaced_by_codemirror(self):
        stand = _BrowserStand({
            '/server/0': self.pages['/server/0'],
            '/admin-server': self.pages['/admin-server'],
        })
        self.addCleanup(stand.close)
        fake_cm = """() => {
            window.__cmCalls = [];
            window.CodeMirror = {
                fromTextArea(textarea, options) {
                    window.__cmCalls.push({
                        readOnly: options && options.readOnly ? options.readOnly : false,
                    });
                    return {
                        setOption() {},
                        setValue(value) { textarea.value = value; },
                        getValue() { return textarea.value; },
                        refresh() {},
                    };
                },
            };
        }"""
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            try:
                page, errors = self._open(browser, stand, '/server/0')
                page.evaluate(fake_cm)
                page.evaluate("() => showNginxSite('nginx')")
                page.wait_for_timeout(250)
                support = page.evaluate("""() => ({
                    calls: window.__cmCalls.length,
                    value: document.getElementById('siteConfigText').value,
                    disabled: document.getElementById('siteConfigText').disabled,
                    cls: document.getElementById('siteConfigText').classList.contains('is-read-only'),
                    modalActive: document.getElementById('siteConfigModal').classList.contains('active'),
                    direct: (() => {
                        window.__cmCalls = [];
                        const editor = ensureConfigEditor('serverConfigText', {mode: 'properties'});
                        return {isNull: editor === null, calls: window.__cmCalls.length};
                    })(),
                })""")
                self.assertEqual(support['calls'], 0)
                self.assertEqual(support['value'], '<html>site-config</html>')
                self.assertTrue(support['disabled'])
                self.assertTrue(support['cls'])
                self.assertTrue(support['modalActive'])
                self.assertEqual(support['direct'], {'isNull': True, 'calls': 0})
                self.assertFalse(any('ReferenceError' in e for e in errors), errors)
                page.close()

                admin_page, admin_errors = self._open(browser, stand, '/admin-server')
                admin_page.evaluate(fake_cm)
                admin_page.evaluate("() => showNginxSite('nginx')")
                admin_page.wait_for_timeout(250)
                admin = admin_page.evaluate("""() => ({
                    calls: window.__cmCalls.length,
                    readOnly: window.__cmCalls[0] ? window.__cmCalls[0].readOnly : null,
                    value: document.getElementById('siteConfigText').value,
                    disabled: document.getElementById('siteConfigText').disabled,
                })""")
                self.assertEqual(admin['calls'], 1)
                self.assertFalse(admin['readOnly'])
                self.assertEqual(admin['value'], '<html>site-config</html>')
                self.assertFalse(admin['disabled'])
                self.assertFalse(any('ReferenceError' in e for e in admin_errors),
                                 admin_errors)
                admin_page.close()
            finally:
                browser.close()

    def test_support_settings_save_guard_and_403_toast(self):
        stand = _BrowserStand({'/support-settings': self.pages['/support-settings']})
        self.addCleanup(stand.close)
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            try:
                page, errors = self._open(browser, stand, '/support-settings')
                disabled = page.evaluate(
                    "() => { const b = document.getElementById('saveBtn');"
                    " return {disabled: b.disabled, aria: b.getAttribute('aria-disabled'),"
                    " cls: b.classList.contains('is-read-only'), title: b.getAttribute('title')}; }")
                self.assertTrue(disabled['disabled'], disabled)
                self.assertEqual(disabled['aria'], 'true')
                self.assertTrue(disabled['cls'])
                self.assertTrue(disabled['title'])
                stand.reset()
                page.evaluate('() => saveSettings()')
                page.wait_for_timeout(250)
                self.assertEqual(stand.mutations(), [],
                                 f'saveSettings bypassed guard: {stand.mutations()}')
                self.assertIn(EN['support_read_only_toast'],
                              page.locator('#toastContainer').inner_text())
                # 403 code=read_only_role -> локализованный toast, не 401/redirect.
                page.evaluate("""() => {
                    document.getElementById('toastContainer').innerHTML = '';
                    window.fetch = async () => new Response(
                        JSON.stringify({error: 'Forbidden', code: 'read_only_role'}),
                        {status: 403, headers: {'Content-Type': 'application/json'}});
                    window.__readOnlyError = null;
                    return apiCall('/api/settings/read-probe', 'GET').catch(e => {
                        window.__readOnlyError = {status: e.status, code: e.code, msg: e.message};
                    });
                }""")
                page.wait_for_timeout(150)
                self.assertTrue(page.url.endswith('/support-settings'), page.url)
                self.assertIn(EN['support_read_only_toast'],
                              page.locator('#toastContainer').inner_text())
                err = page.evaluate('() => window.__readOnlyError')
                self.assertEqual(err['status'], 403)
                self.assertEqual(err['code'], 'read_only_role')
                # Обычный 403 не подменяется на read-only и не ведёт на /login.
                page.evaluate("""() => {
                    document.getElementById('toastContainer').innerHTML = '';
                    window.fetch = async () => new Response(
                        JSON.stringify({error: 'Other forbidden'}),
                        {status: 403, headers: {'Content-Type': 'application/json'}});
                    window.__otherError = null;
                    return apiCall('/api/settings/other-probe', 'GET').catch(e => {
                        window.__otherError = {status: e.status, msg: e.message};
                    });
                }""")
                page.wait_for_timeout(150)
                self.assertTrue(page.url.endswith('/support-settings'), page.url)
                self.assertEqual(page.evaluate('() => window.__otherError'),
                                 {'status': 403, 'msg': 'Other forbidden'})
                self.assertEqual(page.locator('#toastContainer').inner_text().strip(), '')
                self.assertFalse(any('ReferenceError' in e for e in errors), errors)
                page.close()
            finally:
                browser.close()

    def test_self_service_my_page_support_vs_user(self):
        stand = _BrowserStand({
            '/my-support': self.pages['/my-support'],
            '/my-user': self.pages['/my-user'],
        })
        self.addCleanup(stand.close)
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            try:
                page, errors = self._open(browser, stand, '/my-support')
                visible = page.evaluate("""() => {
                    const create = Array.from(document.querySelectorAll('button'))
                        .find(b => (b.getAttribute('onclick') || '').includes('openCreateConnectionModal'));
                    const note = document.getElementById('supportReadOnlySelfServiceNote');
                    return {
                        create: create ? {
                            disabled: create.disabled,
                            hidden: create.hidden || create.classList.contains('hidden'),
                            cls: create.classList.contains('is-read-only')
                        } : null,
                        note: note ? (note.hidden ? '' : note.textContent.trim()) : '',
                        deleteButtons: Array.from(document.querySelectorAll('#connectionsGrid button'))
                            .filter(b => (b.getAttribute('onclick') || '').includes('deleteConnection')).length,
                        configButtons: Array.from(document.querySelectorAll('#connectionsGrid button'))
                            .filter(b => (b.getAttribute('onclick') || '').includes('showMyConfig')).length
                    };
                }""")
                self.assertIsNotNone(visible['create'])
                self.assertTrue(visible['create']['disabled'] or visible['create']['hidden'],
                                visible)
                self.assertIn(EN['support_read_only_self_service'], visible['note'])
                self.assertEqual(visible['deleteButtons'], 0)
                self.assertGreaterEqual(visible['configButtons'], 1)
                stand.reset()
                page.evaluate("""() => {
                    deleteConnection('conn-1', 'My laptop');
                    apiCall('/api/my/connections/add', 'POST', {server_id: 0, protocol: 'awg3', name: 'x'})
                        .catch(() => {});
                }""")
                page.wait_for_timeout(250)
                self.assertEqual(
                    [p for m, p in stand.mutations() if '/add' in p or '/delete' in p], [])
                self.assertIn(EN['support_read_only_self_service'],
                              page.locator('#toastContainer').inner_text())
                # Чтение конфига своего подключения (POST /config) разрешено.
                stand.reset()
                page.evaluate("() => showMyConfig('conn-1', 'My laptop', 'awg3')")
                page.wait_for_timeout(250)
                self.assertTrue(any(m == 'POST' and p == '/api/my/connections/conn-1/config'
                                    for m, p, _ in stand.requests))
                self.assertFalse(any('ReferenceError' in e for e in errors), errors)
                page.close()

                user_page, user_errors = self._open(browser, stand, '/my-user')
                user_state = user_page.evaluate("""() => {
                    const create = Array.from(document.querySelectorAll('button'))
                        .find(b => (b.getAttribute('onclick') || '').includes('openCreateConnectionModal'));
                    const del = Array.from(document.querySelectorAll('#connectionsGrid button'))
                        .filter(b => (b.getAttribute('onclick') || '').includes('deleteConnection'));
                    return {
                        createExists: !!create,
                        createDisabled: create ? create.disabled : null,
                        createHidden: create ? (create.hidden || create.classList.contains('hidden')) : null,
                        deletes: del.length
                    };
                }""")
                self.assertTrue(user_state['createExists'])
                self.assertFalse(user_state['createDisabled'])
                self.assertFalse(user_state['createHidden'])
                self.assertGreaterEqual(user_state['deletes'], 1)
                self.assertFalse(any('ReferenceError' in e for e in user_errors), user_errors)
                user_page.close()
            finally:
                browser.close()


if __name__ == '__main__':
    unittest.main()
