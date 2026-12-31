"""Регрессии stored XSS на странице «Пользователи».

Данные пользователя (имя, роль, источник, email, описание) приходят из API
и раньше вставлялись в `grid.innerHTML` без экранирования. Inline-onclick
дополнительно собирал JSON из этих же строк: одна кавычка ломала атрибут и
превращала имя в исполняемый код. `showToast` в base.html вставлял текст
через innerHTML — сообщение об ошибке могло принести разметку.

Тесты: статические проверки шаблонов, доказательство того, что API хранит
значения без санитайзинга, и реальный Chromium на отрендеренной странице.
"""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlsplit

try:
    from playwright.sync_api import sync_playwright
except ImportError:  # окружение без playwright: браузерные проверки не выдаются за выполненные
    sync_playwright = None

import app
from starlette.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
USERS_TEMPLATE = ROOT / 'templates' / 'users.html'
BASE_TEMPLATE = ROOT / 'templates' / 'base.html'

USERNAME_XSS = "x'><img src=x onerror=window.__xss=1>"
EMAIL_XSS = '" onmouseover="window.__xss=2'
DESCRIPTION_XSS = '<script>window.__xss=3</script>`backtick`'
# Имя пира приходит с сервера (userData.clientName) и попадает в title кнопки
# «Отвязать ключ» вместе с username. Кавычка там вырывалась из атрибута.
CONNECTION_NAME_XSS = '" onmouseover="window.__connXss=1'
# `&#39;` после HTML-декодирования атрибута onclick становится `'` и рвёт
# single-quoted JS-литерал — escapeJs обязан экранировать `&`.
CONNECTION_CLIENT_ID_ENTITY = "x&#39;, window.__js=1, &#39;"

CONNECTIONS_PAYLOAD = {
    'connections': [
        {'id': 'conn-title', 'server_id': 0, 'protocol': 'awg3',
         'client_id': 'peer-title', 'name': CONNECTION_NAME_XSS,
         'peer_name': CONNECTION_NAME_XSS, 'server_name': 'node',
         'protocol_name': 'AmneziaWG 3.1', 'enabled': True},
        {'id': 'conn-entity', 'server_id': 0, 'protocol': 'awg3',
         'client_id': CONNECTION_CLIENT_ID_ENTITY, 'name': 'Entity peer',
         'peer_name': 'Entity peer', 'server_name': 'node',
         'protocol_name': 'AmneziaWG 3.1', 'enabled': True},
    ],
}


def _chunk(source, start, end):
    first = source.index(start)
    return source[first:source.index(end, first)]


def _api_users_seed():
    return {
        'servers': [
            {'uid': 'node-a', 'name': 'Node A', 'host': '198.51.100.10',
             'ssh_port': 22, 'protocols': {
                 'awg': {'installed': True},
                 'xray': {'installed': True},
                 'awg2': {'installed': False},
                 'exit': {'installed': True},
             }},
            {'uid': 'node-b', 'name': 'Node B', 'host': '198.51.100.11',
             'ssh_port': 22, 'protocols': {
                 'awg3': {'installed': True},
                 'telemt': {'installed': True},
             }},
        ],
        'users': [
            {'id': 'admin-id', 'username': 'admin',
             'password_hash': app.hash_password('admin'),
             'role': 'admin', 'enabled': True},
            {'id': 'empty-id', 'username': '', 'role': 'none',
             'password_hash': None, 'email': None, 'description': None,
             'enabled': True, 'traffic_used': 0, 'traffic_total': 0,
             'traffic_limit': 0, 'max_connections': 0,
             'traffic_reset_strategy': 'never'},
        ],
        'user_connections': [], 'settings': {}, 'api_tokens': [],
    }


class UsersTemplateStaticTests(unittest.TestCase):
    def setUp(self):
        self.source = USERS_TEMPLATE.read_text(encoding='utf-8')
        self.base = BASE_TEMPLATE.read_text(encoding='utf-8')

    def test_local_escape_html_is_used_for_every_user_field(self):
        cells = _chunk(self.source, 'function renderUserTableCell(',
                       'function applyVisibleTableColumns(')
        for field in ('escapeHtml(username)', 'escapeHtml(u.id)',
                      "escapeHtml(u.role || '')", 'escapeHtml(u.connections_count || 0)',
                      'escapeHtml(JSON.stringify(editData))'):
            self.assertIn(field, cells, f'поле не экранировано: {field}')
        # Email and description are now carried in the escaped edit payload;
        # source is no longer a column.
        edit = _chunk(self.source, 'const editData = {', 'const cells = usersColumnDefinitions')
        self.assertIn("email: u.email || ''", edit)
        self.assertIn("desc: u.description || ''", edit)
        self.assertNotIn('u.source', cells)

    def test_raw_user_interpolations_are_gone(self):
        for raw in ('${u.username}', '${u.email}', '${u.description}',
                    '${u.source}', '${u.role.toUpperCase()}',
                    'u.username[0].toUpperCase()'):
            self.assertNotIn(raw, self.source, f'сырая вставка осталась: {raw}')

    def test_row_survives_empty_and_missing_username(self):
        self.assertIn("const username = u.username || '';", self.source)
        self.assertNotIn('u.username[0]', self.source)

    def test_dangerous_inline_handlers_are_replaced_by_data_actions(self):
        for old in ('onclick="viewUserConnections(',
                    'onclick="openAddConnectionForUser(',
                    "onclick='openEditUser({",
                    'onclick="deleteUser('):
            self.assertNotIn(old, self.source, f'опасный inline-onclick: {old}')
        for action in ('view-connections', 'add-connection',
                       'edit-user', 'delete-user'):
            self.assertIn(f'data-action="{action}"', self.source)
        self.assertIn("getElementById('usersGrid').addEventListener('click'",
                      self.source)
        self.assertIn('JSON.parse(el.dataset.editUser', self.source)
        self.assertIn('openEditUser(data)', self.source)

    def test_fetch_existing_clients_escapes_server_values(self):
        chunk = _chunk(self.source, 'async function fetchExistingClients(',
                       'async function doAddUserConnection(')
        self.assertIn('escapeHtml(c.id)', chunk)
        self.assertIn("escapeHtml(c.name || 'Unnamed')", chunk)
        self.assertIn('escapeHtml(err.message)', chunk)
        self.assertNotIn('value="${c.id}"', chunk)

    def test_unlink_tooltip_is_html_escaped(self):
        self.assertIn(
            'title="${escapeHtml(_(\'unlink_key_title\')', self.source,
            'title кнопки unlink собирается из имени пира и username без escapeHtml')
        self.assertIn(".replace('{}', currentConnsUsername))}\"", self.source)

    def test_escape_js_escapes_ampersand_entities(self):
        chunk = _chunk(self.source, 'function escapeJs(',
                       'async function refreshUsersList(')
        self.assertIn("'&': '&amp;'", chunk,
                      'escapeJs не экранирует &, поэтому &#39; декодируется в кавычку')
        self.assertIn("""'"': '&quot;'""", chunk,
                      'escapeJs не экранирует ", поэтому кавычка в имени рвёт атрибут onclick')
        self.assertIn('<>&', chunk, 'символ & отсутствует в классе замены')

    def test_show_toast_writes_text_not_markup(self):
        chunk = _chunk(self.base, 'function showToast(', '/* ===== Modal Management')
        self.assertNotIn('innerHTML', chunk)
        self.assertIn('textContent', chunk)
        self.assertIn('toast.append(icon, text)', chunk)
        self.assertNotIn('function escapeHtml', self.base,
                         'новый глобальный escapeHtml в base.html не нужен')


class UsersApiStoresRawValuesTests(unittest.TestCase):
    """Без output encoding эти значения исполняются в браузере админа."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        data_file = Path(cls.tmp.name) / 'data.json'
        data_file.write_text(json.dumps(_api_users_seed()), encoding='utf-8')
        with patch.multiple(app, DATA_FILE=str(data_file), _conn_monitor_started=True):
            with TestClient(app.app) as client:
                login = client.post('/api/auth/login',
                                    json={'username': 'admin', 'password': 'admin',
                                          'captcha': None})
                assert login.status_code == 200, login.text
                added = client.post('/api/users/add', json={
                    'username': USERNAME_XSS, 'role': 'none',
                    'email': EMAIL_XSS, 'description': DESCRIPTION_XSS,
                })
                assert added.status_code == 200, added.text
                users = client.get('/api/users?size=100')
                assert users.status_code == 200, users.text
                cls.payload = users.json()

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_api_returns_payload_verbatim(self):
        saved = next(u for u in self.payload['users']
                     if u['username'] == USERNAME_XSS)
        self.assertEqual(saved['email'], EMAIL_XSS)
        self.assertEqual(saved['description'], DESCRIPTION_XSS)
        self.assertIn('<img', saved['username'])
        self.assertIn('<script>', saved['description'])


@unittest.skipUnless(sync_playwright, 'playwright is not installed')
class UsersPageBrowserTests(unittest.TestCase):
    """Реальная страница /users из TestClient, исполняемая в Chromium."""

    BASE_URL = 'http://panel.test'

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        data_file = Path(cls.tmp.name) / 'data.json'
        seed = _api_users_seed()
        seed['users'].append({
            'id': 'victim-id', 'username': USERNAME_XSS, 'role': 'user',
            'password_hash': app.hash_password('secret'),
            'email': EMAIL_XSS, 'description': DESCRIPTION_XSS,
            'enabled': True, 'traffic_used': 0, 'traffic_total': 0,
            'traffic_limit': 0, 'max_connections': 0,
            'traffic_reset_strategy': 'never',
        })
        data_file.write_text(json.dumps(seed), encoding='utf-8')
        with patch.multiple(app, DATA_FILE=str(data_file), _conn_monitor_started=True):
            with TestClient(app.app) as client:
                login = client.post('/api/auth/login',
                                    json={'username': 'admin', 'password': 'admin',
                                          'captcha': None})
                assert login.status_code == 200, login.text
                cls.html = {
                    '/users': client.get('/users').text,
                    '/my': client.get('/my').text,
                    '/settings': client.get('/settings').text,
                }
                cls.users = client.get('/api/users?size=100').json()
        # Пользователь без поля username: API такого не отдаёт, но старый
        # `u.username[0]` падал и на нём тоже.
        cls.users['users'].append({
            'id': 'missing-id', 'role': 'user', 'enabled': True,
            'connections_count': 0, 'max_connections': 0,
            'traffic_used': 0, 'traffic_total': 0, 'traffic_limit': 0,
            'traffic_reset_strategy': 'never', 'source': 'Local',
        })

        cls.addClassCleanup(cls.tmp.cleanup)
        pw = sync_playwright().start()
        cls.addClassCleanup(pw.stop)
        cls.browser = pw.chromium.launch(headless=True)
        cls.addClassCleanup(cls.browser.close)

    def setUp(self):
        self.page = self.browser.new_page(service_workers='block')
        self.addCleanup(self.page.close)
        self.page.set_default_timeout(5000)
        self.page_errors = []
        self.console_errors = []
        self.connection_requests = []
        self.connection_failures = 0
        self.page.on('pageerror', lambda error: self.page_errors.append(str(error)))
        self.page.on('console', lambda msg: self.console_errors.append(msg.text)
                    if msg.type == 'error' else None)
        self.page.route('**/*', self._route)

    def _route(self, route):
        url = route.request.url
        path = urlsplit(url).path
        if path in self.html:
            route.fulfill(status=200, content_type='text/html; charset=utf-8',
                          body=self.html[path])
        elif path.startswith('/static/') and (ROOT / path[1:]).is_file():
            route.fulfill(path=ROOT / path[1:])
        elif urlsplit(url).hostname == 'fonts.googleapis.com':
            route.fulfill(content_type='text/css', body='')
        elif path == '/api/users':
            route.fulfill(status=200, content_type='application/json',
                          body=json.dumps(self.users))
        elif path == '/api/users/victim-id/connections':
            route.fulfill(status=200, content_type='application/json',
                          body=json.dumps(CONNECTIONS_PAYLOAD))
        elif (path == '/api/users/victim-id/connections/add'
              and route.request.method == 'POST'):
            self.connection_requests.append(json.loads(route.request.post_data or '{}'))
            if self.connection_failures:
                self.connection_failures -= 1
                route.fulfill(status=500, content_type='application/json',
                              body=json.dumps({'error': 'Synthetic timeout'}))
                return
            # A config in every response must stay unused in bulk mode.
            route.fulfill(status=200, content_type='application/json',
                          body=json.dumps({'status': 'success',
                                           'config': '[Interface]\nPrivateKey = secret',
                                           'vpn_link': 'awg://secret'}))
        elif route.request.method == 'GET' and path in {
            '/api/recovery/status', '/api/users/mail/bulk/status',
            '/api/my/connections', '/api/my/connections/options',
            '/api/settings/tokens', '/api/settings/tunnels/status',
            '/api/exit-nodes', '/api/settings/split-tunnel',
        }:
            route.fulfill(json={})
        else:
            route.abort()
            self.fail(f'Unexpected request: {route.request.method} {path}')

    def _open_users(self):
        self.page.goto(self.BASE_URL + '/users', wait_until='load')
        self.victim = self.page.locator('#usersGrid tr[data-user-row="victim-id"]')
        self.victim.wait_for()

    def test_payload_is_rendered_as_text_not_markup(self):
        self._open_users()
        grid = self.page.locator('#usersGrid')
        self.assertEqual(grid.locator('img').count(), 0)
        self.assertEqual(grid.locator('script').count(), 0)
        self.assertIsNone(self.page.evaluate('window.__xss'))
        self.assertEqual(grid.locator('[onmouseover], [onerror]').count(), 0)
        self.assertEqual(self.victim.locator('.user-primary').inner_text(), USERNAME_XSS)
        self.assertEqual(self.victim.locator('[data-user-select]').get_attribute('aria-label'), USERNAME_XSS)
        edit = json.loads(self.victim.locator('[data-edit-user]').get_attribute('data-edit-user'))
        self.assertEqual(edit['username'], USERNAME_XSS)
        self.assertEqual(edit['email'], EMAIL_XSS)
        self.assertEqual(edit['desc'], DESCRIPTION_XSS)
        self.assertEqual(self.page_errors, [])
        self.assertEqual(self.console_errors, [])

    def test_empty_and_missing_username_render_editable_rows(self):
        self._open_users()
        for user_id in ('empty-id', 'missing-id'):
            row = self.page.locator(f'#usersGrid tr[data-user-row="{user_id}"]')
            self.assertEqual(row.locator('.user-primary').text_content(), '', user_id)
            self.assertEqual(row.locator('[data-table-column="id"]').inner_text(), user_id)
            row.locator('[data-action="edit-user"]').click()
            self.assertEqual(self.page.locator('#editUserId').input_value(), user_id)
            self.assertEqual(self.page.locator('#editUserName').input_value(), '')
            self.page.locator('#editUserModal .modal-close').click()
        self.assertEqual(self.page_errors, [])

    def test_row_actions_open_the_real_modals(self):
        self._open_users()
        self.victim.locator('[data-action="view-connections"]').click()
        self.assertIn('active', self.page.locator('#userConnsModal').get_attribute('class'))
        self.page.locator('#userConnsList [data-conn-id="conn-entity"]').wait_for()
        self.assertIn('Entity peer', self.page.locator('#userConnsList').inner_text())
        self.assertIn(USERNAME_XSS, self.page.locator('#userConnsTitle').inner_text())
        self.page.locator('#userConnsModal .modal-close').click()

        self.victim.locator('[data-action="edit-user"]').click()
        self.assertIn('active', self.page.locator('#editUserModal').get_attribute('class'))
        self.assertEqual(self.page.locator('#editUserId').input_value(), 'victim-id')
        self.assertEqual(self.page.locator('#editUserName').input_value(), USERNAME_XSS)
        self.assertEqual(self.page.locator('#editUserEmail').input_value(), EMAIL_XSS)
        self.assertEqual(self.page.locator('#editUserDesc').input_value(), DESCRIPTION_XSS)
        self.assertIsNone(self.page.evaluate('window.__xss'))
        self.assertEqual(self.page_errors, [])
        self.assertEqual(self.console_errors, [])

    def test_share_and_mail_dialogs_treat_user_fields_as_data(self):
        self._open_users()
        user = next(u for u in self.users['users'] if u['id'] == 'victim-id')
        self.assertNotIn(user['share_token'], self.victim.inner_html())
        self.victim.locator('[data-action="share-user"] svg').click()
        self.assertIn('active', self.page.locator('#shareUserModal').get_attribute('class'))
        self.assertIn(USERNAME_XSS, self.page.locator('#shareModalTitle').inner_text())
        self.assertEqual(self.page.locator('#shareEnabled').is_checked(), user['share_enabled'])
        self.assertEqual(self.page.locator('#shareLink').input_value(),
                         self.BASE_URL + '/share/' + user['share_token'])
        self.page.locator('#shareUserModal .modal-close').click()

        self.victim.locator('[data-action="mail-user"] svg').click()
        self.assertIn('active', self.page.locator('#mailModal').get_attribute('class'))
        self.assertIn(USERNAME_XSS, self.page.locator('#mailModalTitle').inner_text())
        self.assertEqual(self.page.locator('#mailRecipient').input_value(), EMAIL_XSS)
        self.assertIsNone(self.page.evaluate('window.__xss'))
        self.page.locator('#mailModal .modal-close').click()
        self.page.locator('#bulkMailBtn').click()
        self.assertTrue(self.page.locator('#mailModal.active').is_visible())
        self.assertFalse(self.page.locator('#mailRecipient').is_visible())
        self.assertTrue(self.page.locator('#mailBulkTargets').is_visible())
        self.assertEqual(self.page_errors, [])
        self.assertEqual(self.console_errors, [])

    def test_bulk_create_uses_selected_targets_and_shows_only_success(self):
        self._open_users()
        self.victim.locator('[data-action="add-connection"]').click()
        self.page.locator('#ucMode').select_option('bulk')

        self.assertTrue(self.page.locator('#ucBulkGroup').is_visible())
        self.assertEqual(self.page.locator('#ucBulkServers [data-bulk-server]').count(), 2)
        self.assertEqual(self.page.locator('[data-bulk-protocol="exit"]').count(), 0)
        self.assertEqual(self.page.locator('[data-bulk-protocol="awg2"]').count(), 0)

        # Whole-server selection checks every installed protocol. Individual
        # protocol selection still allows leaving Telemt out on the second node.
        self.page.locator('[data-bulk-server="0"]').check()
        self.page.locator('[data-bulk-server="1"]').check()
        self.page.locator('[data-bulk-protocol="telemt"]').uncheck()
        self.assertEqual(
            self.page.locator('#ucBulkServers [data-bulk-protocol]:checked').count(), 3)

        self.page.locator('#ucAddBtn').click()
        self.page.wait_for_selector('#bulkConnSuccessModal.active')

        self.assertEqual(
            [(body['server_id'], body['protocol']) for body in self.connection_requests],
            [(0, 'awg'), (0, 'xray'), (1, 'awg3')],
        )
        operation_ids = [body['operation_id'] for body in self.connection_requests]
        self.assertEqual(len(set(operation_ids)), 3)
        self.assertTrue(all(len(value) == 36 for value in operation_ids))
        self.assertIn('3', self.page.locator('#bulkConnSuccessMessage').inner_text())
        self.assertEqual(self.page.locator('#configModal.active').count(), 0)
        self.assertEqual(self.page.locator('#addUserConnModal.active').count(), 0)
        self.assertEqual(self.page.locator('#ucBulkServers [data-bulk-protocol]:disabled').count(), 3)

        self.page.locator('#bulkConnSuccessModal .btn-primary').click()
        self.assertEqual(self.page.locator('#bulkConnSuccessModal.active').count(), 0)
        self.assertEqual(self.page_errors, [])
        self.assertEqual(self.console_errors, [])

    def test_bulk_retry_only_repeats_failed_target_with_same_operation(self):
        self._open_users()
        self.victim.locator('[data-action="add-connection"]').click()
        self.page.locator('#ucMode').select_option('bulk')
        self.page.locator('[data-bulk-server="0"]').check()
        self.page.locator('[data-bulk-protocol="xray"]').uncheck()
        self.page.locator('[data-bulk-server="1"]').check()
        self.page.locator('[data-bulk-protocol="telemt"]').uncheck()
        self.connection_failures = 1

        self.page.locator('#ucAddBtn').click()
        self.page.wait_for_selector('#ucBulkErrors:not(.hidden)')
        self.assertEqual(len(self.connection_requests), 2)
        self.assertEqual(self.page.locator('#bulkConnSuccessModal.active').count(), 0)
        self.assertEqual(self.page.locator('#ucBulkServers [data-bulk-protocol]:disabled').count(), 1)
        self.assertEqual(self.page.locator('#ucBulkServers [data-bulk-protocol]:checked').count(), 1)

        failed_operation = self.connection_requests[0]['operation_id']
        self.page.locator('#ucAddBtn').click()
        self.page.wait_for_selector('#bulkConnSuccessModal.active')
        self.assertEqual(len(self.connection_requests), 3)
        self.assertEqual(self.connection_requests[2]['server_id'], 0)
        self.assertEqual(self.connection_requests[2]['operation_id'], failed_operation)
        self.assertEqual(self.page.locator('#configModal.active').count(), 0)
        self.assertEqual(self.page_errors, [])
        # Chromium logs the deliberately injected HTTP 500; no other console
        # error is expected on the successful retry.
        self.assertEqual(len(self.console_errors), 1)
        self.assertIn('500 (Internal Server Error)', self.console_errors[0])

    def test_delete_uses_delegated_action_and_keeps_the_grid(self):
        self._open_users()
        dialogs = []
        self.page.once('dialog', lambda dialog: (dialogs.append(dialog.message),
                                                 dialog.dismiss()))
        self.victim.locator('[data-action="delete-user"]').click()
        self.assertEqual(len(dialogs), 1)
        self.assertTrue(dialogs[0])
        self.assertEqual(self.page.locator('#usersGrid tr[data-user-row]').count(), 4)
        self.assertTrue(self.victim.is_visible())

    def test_connection_actions_do_not_break_out_of_title_or_js(self):
        self._open_users()
        self.page.on('dialog', lambda dialog: dialog.dismiss())
        self.victim.locator('[data-action="view-connections"]').click()
        rows = self.page.locator('#userConnsList [data-conn-id]')
        rows.first.wait_for()

        # Без escapeHtml имя пира в title вырывалось из атрибута и создавало
        # обработчик onmouseover на кнопке unlink.
        self.assertEqual(self.page.locator('#userConnsList [onmouseover]').count(), 0)
        self.assertEqual(self.page.locator('#userConnsList img').count(), 0)
        unlink = rows.first.locator('button[onclick^="unlinkUserConnection("]')
        tip = unlink.get_attribute('title') or ''
        self.assertIn(CONNECTION_NAME_XSS, tip)
        self.assertIn(USERNAME_XSS, tip)
        self.assertIsNone(unlink.get_attribute('onmouseover'))
        unlink.hover()
        self.assertIsNone(self.page.evaluate('window.__connXss'))
        self.assertIsNone(self.page.evaluate('window.__xss'))

        # `&#39;` в client_id должен остаться текстом, а не закрыть JS-строку.
        rename = rows.nth(1).locator('button[onclick^="renameUserConnection("]')
        onclick = rename.get_attribute('onclick') or ''
        self.assertIn("'x&#39;, window.__js=1, &#39;'", onclick)
        rename.click()
        self.assertIsNone(self.page.evaluate('window.__js'))
        self.assertEqual(self.page_errors, [])

    def test_show_toast_renders_payload_as_text_on_my_and_settings(self):
        payload = '<img src=x onerror="window.__toastXss=1">'
        for path in ('/my', '/settings'):
            with self.subTest(path=path):
                self.page.goto(self.BASE_URL + path, wait_until='load')
                self.page.evaluate('(text) => showToast(text, "error")', payload)
                toast = self.page.locator('#toastContainer .toast').last
                self.assertTrue(toast.is_visible())
                self.assertEqual(toast.locator('img').count(), 0)
                self.assertIsNone(self.page.evaluate('window.__toastXss'))
                self.assertIn(payload, toast.inner_text())
                self.assertEqual(toast.locator('span').count(), 2)
                self.assertIn('toast-error', toast.get_attribute('class'))


if __name__ == '__main__':
    unittest.main()
