"""Exercise the rendered Users page with the shipped stylesheet and QR library."""
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import urlsplit

from playwright.sync_api import sync_playwright

import app as panel


ROOT = Path(__file__).resolve().parents[1]
URL = 'https://mask.example/sub/' + 'a' * 32


def users_html(lang='en', role='admin'):
    actor = {'id': 'admin', 'role': role, 'username': 'administrator-with-long-name',
             'email': 'long-address-for-header@example.test'}
    data = {'servers': [], 'users': [], 'settings': {
        'appearance': {'title': 'Amnezia Web Panel', 'logo': 'A'}, 'christmas': {'enabled': False}}}
    request = SimpleNamespace(path='/users', url=SimpleNamespace(path='/users'),
                              headers={}, cookies={'lang': lang}, session={},
                              state=SimpleNamespace(display_data_snapshot=data))
    with patch.object(panel, 'get_current_user', return_value=actor):
        return panel.users_page(request).body.decode()


class SidebarTests(unittest.TestCase):
    def test_sidebar_uses_the_installed_version_on_users(self):
        with patch.object(panel, 'CURRENT_VERSION', 'v9.8.7'):
            self.assertIn('<span class="sidebar-version">v9.8.7</span>',
                          next(line for line in users_html().splitlines() if 'sidebar-version' in line))


class UsersBrowserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        pw = sync_playwright().start()
        cls.addClassCleanup(pw.stop)
        cls.browser = pw.chromium.launch()
        cls.addClassCleanup(cls.browser.close)

    def setUp(self):
        self.page = self.browser.new_page(service_workers='block', has_touch=True, is_mobile=True)
        self.addCleanup(self.page.close)
        self.page.set_default_timeout(4000)
        self.errors = []
        self.page.on('pageerror', lambda error: self.errors.append(str(error)))
        self.page.route('**/*', self.route)
        self.rows = [dict(id=f'00000000-0000-0000-0000-{i:012}', username=f'User {i}',
                          role='user', enabled=True, connections_count=1) for i in range(10)]
        self.rows[0].update(sub_url=URL, can_rebuild_subscription=True)
        self.requests = []

    def route(self, route):
        path = urlsplit(route.request.url).path
        if path == '/users':
            route.fulfill(content_type='text/html; charset=utf-8', body=self.html)
        elif path == '/api/users':
            route.fulfill(json={'users': self.rows, 'page': 1, 'pages': 2})
        elif path.startswith('/static/') and (ROOT / path[1:]).is_file():
            route.fulfill(path=ROOT / path[1:])
        else:
            self.requests.append((route.request.method, route.request.url))
            route.fulfill(json={})

    def open(self, lang='en', width=390):
        self.html = users_html(lang)
        self.page.set_viewport_size({'width': width, 'height': 820})
        self.page.goto('https://panel.test/users')
        self.page.locator('#usersGrid tr').first.wait_for()
        self.assertEqual(self.errors, [])

    def test_mail_and_share_target_the_selected_user(self):
        self.rows[0].update(email='one@example.test', share_enabled=True, share_token='first')
        self.rows[1].update(email='two@example.test', share_enabled=False, has_share_password=True)
        self.open('ru', width=320)
        rows = self.page.locator('#usersGrid tr')
        self.assertTrue(rows.nth(2).locator('[data-action="mail-user"]').is_disabled())
        rows.first.get_by_role('button', name=panel._t('mail_send_btn', 'ru')).click()
        self.assertEqual(self.page.locator('#mailRecipient').input_value(), 'one@example.test')
        self.page.locator('#mailModal .modal-close').click()
        rows.nth(1).locator('[data-action="mail-user"]').click()
        self.assertEqual(self.page.locator('#mailRecipient').input_value(), 'two@example.test')
        user_path = '**/api/users/' + self.rows[1]['id']
        with self.page.expect_request(user_path + '/mail/send') as mail:
            self.page.locator('#mailSendBtn').click()
        self.assertEqual(mail.value.method, 'POST')
        self.assertEqual(mail.value.post_data_json['recipient'], 'two@example.test')
        rows.first.get_by_role('button', name=panel._t('share_access', 'ru')).click()
        self.assertTrue(self.page.locator('#shareEnabled').is_checked())
        self.assertEqual(self.page.locator('#shareLink').input_value(), 'https://panel.test/share/first')
        self.page.locator('#shareUserModal .modal-close').click()
        rows.nth(1).locator('[data-action="share-user"]').click()
        self.assertFalse(self.page.locator('#shareEnabled').is_checked())
        self.page.locator('#shareEnabled').check()
        self.assertEqual(self.page.locator('#shareLink').input_value(), '')
        with self.page.expect_request(user_path + '/share/setup') as share:
            self.page.locator('#saveShareBtn').click()
        self.assertEqual(share.value.method, 'POST')
        self.assertEqual(share.value.post_data_json, {'enabled': True})
        self.assertEqual(self.errors, [])

    def test_subscription_qr_copy_download_and_user_switch(self):
        self.rows[0]['username'] = '<img src=x>'
        self.rows[1]['can_rebuild_subscription'] = True
        self.open(width=320)
        self.page.context.grant_permissions(['clipboard-read', 'clipboard-write'])
        buttons = self.page.locator('[data-action="subscription"]')
        self.assertEqual(buttons.count(), 2)
        buttons.first.click()
        dialog = self.page.locator('#subscriptionDialog')
        self.assertIn('<img src=x>', dialog.inner_text())
        self.assertEqual(dialog.locator('textarea').input_value(), URL)
        self.assertTrue(dialog.locator('canvas').is_visible())
        self.assertTrue(dialog.evaluate('d => d.scrollWidth <= d.clientWidth'))
        dialog.locator('#subscriptionCopy').click()
        self.assertEqual(self.page.evaluate('navigator.clipboard.readText()'), URL)
        with self.page.expect_download() as download:
            dialog.locator('#subscriptionDownload').click()
        self.assertTrue(download.value.path().read_bytes().startswith(b'\x89PNG'))
        self.page.keyboard.press('Escape')
        buttons.nth(1).click()
        self.assertFalse(dialog.locator('canvas').is_visible())
        self.assertEqual(dialog.locator('textarea').input_value(), '')
        self.assertFalse(dialog.locator('#subscriptionCopy').is_visible())
        self.assertFalse(any(URL in url for _, url in self.requests))
        self.assertEqual(self.errors, [])

    def test_rebuild_and_share_only_the_selected_users_file(self):
        self.rows[1]['can_rebuild_subscription'] = True
        self.page.add_init_script('''navigator.canShare = ({files}) => files[0].type === 'image/png';
            navigator.share = async ({files}) => { window.shared = files[0].name; };''')
        self.open('ru')
        path = '/api/users/' + self.rows[1]['id'] + '/subscription/rebuild'
        updated = 'https://mask.example/sub/' + 'b' * 32
        self.page.route('**' + path, lambda route: route.fulfill(json={'status': 'success', 'url': updated}))
        buttons = self.page.locator('[data-action="subscription"]')
        buttons.nth(1).click()
        with self.page.expect_request('**' + path) as req:
            self.page.locator('#subscriptionRebuild').click()
        self.assertEqual(req.value.method, 'POST')
        self.page.locator('#subscriptionShare').click()
        self.assertEqual(self.page.evaluate('window.shared'), 'subscription.png')
        self.assertEqual(self.page.locator('#subscriptionUrl').input_value(), updated)
        self.page.keyboard.press('Escape')
        buttons.first.click()
        self.assertEqual(self.page.locator('#subscriptionUrl').input_value(), URL)
        self.assertEqual(self.errors, [])

    def test_rebuild_conflict_discards_stale_qr_but_busy_allows_retry(self):
        self.open()
        path = '**/subscription/rebuild'
        replies = iter([{'code': 'busy'}, {'error': 'Subscription changed during rebuild'}])
        self.page.route(path, lambda route: route.fulfill(status=409, json=next(replies)))
        button = self.page.locator('[data-action="subscription"]')
        button.click()
        rebuild = self.page.locator('#subscriptionRebuild')
        rebuild.click()
        self.page.get_by_text(panel._t('subscription_busy', 'en')).wait_for()
        self.assertEqual(self.page.locator('#subscriptionUrl').input_value(), URL)
        rebuild.click()
        self.page.get_by_text(panel._t('subscription_update_failed', 'en')).wait_for()
        self.assertFalse(self.page.locator('#subscriptionQr canvas').is_visible())
        self.page.keyboard.press('Escape')
        button.click()
        self.assertEqual(self.page.locator('#subscriptionUrl').input_value(), '')
        for action in ('Copy', 'Share', 'Download'):
            self.assertFalse(self.page.locator('#subscription' + action).is_visible())
        self.assertTrue(rebuild.is_enabled())
        self.assertEqual(self.errors, [])

    def test_fold_unfold_and_mobile_layout(self):
        for lang in ('ru', 'en', 'fr', 'fa', 'zh'):
            self.open(lang)
            for width in (320, 390, 768, 820, 1024, 1440, 344):
                with self.subTest(lang=lang, width=width):
                    self.page.set_viewport_size({'width': width, 'height': 820})
                    problems = self.page.evaluate('''() => {
                        const issues = [];
                        const rect = s => document.querySelector(s).getBoundingClientRect();
                        const controls = ['.page-header__title', '#userSearch', '#usersColumnsBtn',
                            '#bulkMailBtn', '.page-header__actions .btn-primary'];
                        const header = rect('.users-page-header');
                        controls.forEach((s, i) => {
                            const r = rect(s);
                            if (r.left < header.left - 1 || r.right > header.right + 1 || !r.width)
                                issues.push(s + ' outside header');
                            for (const other of controls.slice(i+1)) {
                                const t = rect(other);
                                if (r.left < t.right && t.left < r.right && r.top < t.bottom && t.top < r.bottom)
                                    issues.push(s + ' overlaps ' + other);
                            }
                        });
                        const profile = rect('#navProfileTrigger');
                        if (profile.left < 0 || profile.right > innerWidth) issues.push('profile clipped');
                        if (document.documentElement.scrollWidth > innerWidth) issues.push('page overflow');
                        const bar = document.querySelector('.mobile-tabbar');
                        if (bar.scrollWidth > bar.clientWidth + 1) issues.push('tabbar clipped');
                        if (innerWidth <= 1024) {
                            const icons = [...document.querySelectorAll('#usersGrid tr:first-child .row-actions .btn-icon')];
                            const boxes = icons.map(el => el.getBoundingClientRect());
                            if (boxes.length !== 5 || boxes.some(b => b.left < 0 || b.right > innerWidth ||
                                    b.width < 40 || b.top !== boxes[0].top)) issues.push('row actions clipped or split');
                            const id = document.querySelector('td[data-table-column=id]');
                            if (id.scrollWidth > id.clientWidth + 1 || id.getBoundingClientRect().right > innerWidth)
                                issues.push('ID clipped');
                            if (rect('#userSearch').width < header.width * .75) issues.push('search too narrow');
                        }
                        return issues;
                    }''')
                    self.assertEqual(problems, [])
            self.page.locator('#navProfileTrigger').click()
            menu = self.page.locator('#navProfileDropdown').bounding_box()
            self.assertGreaterEqual(menu['x'], 0)
            self.assertLessEqual(menu['x'] + menu['width'], 344)
            self.page.locator('#navProfileTrigger').click()
            self.page.locator('#pagination').scroll_into_view_if_needed()
            self.assertTrue(self.page.evaluate('''() => document.querySelector('#pagination')
                .getBoundingClientRect().bottom <= document.querySelector('.mobile-tabbar').getBoundingClientRect().top'''))
            self.assertTrue(self.page.evaluate('''() => document.querySelector('.app-container')
                .getBoundingClientRect().bottom <= document.querySelector('.mobile-tabbar').getBoundingClientRect().top'''))
            self.assertEqual(self.errors, [])

    def test_column_picker_restores_fields_after_reload_and_unfold(self):
        self.open()
        self.page.locator('#usersColumnsBtn').click()
        toggle = self.page.locator('[data-column-toggle="id"]')
        toggle.uncheck()
        self.page.reload()
        self.page.locator('#usersGrid tr').first.wait_for()
        self.page.set_viewport_size({'width': 820, 'height': 820})
        self.page.locator('#usersColumnsBtn').click()
        toggle.check()
        self.assertEqual(self.page.locator('td[data-table-column=id]').first.inner_text(), self.rows[0]['id'])
        self.assertEqual(self.errors, [])

    def test_late_rebuild_does_not_replace_another_users_qr(self):
        self.rows[1]['can_rebuild_subscription'] = True
        self.open()
        self.page.evaluate('''() => {
            window.apiCall = () => new Promise(resolve => window.finishBuild = resolve);
        }''')
        buttons = self.page.locator('[data-action="subscription"]')
        buttons.nth(1).click()
        self.page.locator('#subscriptionRebuild').click()
        self.page.keyboard.press('Escape')
        buttons.first.click()
        self.page.evaluate("window.finishBuild({status:'success', url:'https://mask.example/sub/second'})")
        self.assertEqual(self.page.locator('#subscriptionUrl').input_value(), URL)
        self.assertTrue(self.page.locator('#subscriptionQr canvas').is_visible())
        self.assertEqual(self.errors, [])
