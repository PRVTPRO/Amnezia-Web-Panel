import os
from pathlib import Path
import unittest

from playwright.sync_api import expect, sync_playwright

from tests.test_worker_ui import render


ROOT = Path(__file__).resolve().parents[1]
INVENTORY = {
    'containers': [{'name': 'demo-web', 'state': 'running', 'created': 1704067200}],
    'images': [{'id': 'sha256:example', 'size': 1048576, 'used': True, 'created': 1704067200}],
    'networks': [{'name': 'demo-net', 'driver': 'bridge', 'ipv4_subnet': '172.18.0.0/16'}],
    'volumes': [
        {'name': 'recent', 'created': '2024-01-01T03:00:00.123456789+03:00'},
        {'name': 'older', 'created': '2023-12-31T23:45:00Z'},
        {'name': 'missing', 'created': ''},
        {'name': 'invalid', 'created': 'not-a-date'},
    ],
    'stacks': [{'name': 'demo', 'containers': 36, 'running': 23}],
    'events': [{'time': 1704067200, 'type': 'container', 'action': 'start', 'name': 'demo-web'}],
    'host': [{'name': 'ServerVersion', 'value': '29.2.1'},
             {'name': 'OperatingSystem', 'value': 'Ubuntu 24.04.3 LTS'},
             {'name': 'OSType', 'value': 'linux'}, {'name': 'NCPU', 'value': 8},
             {'name': 'MemTotal', 'value': 16768626688},
             {'name': 'ContainersRunning', 'value': 23}, {'name': 'ContainersPaused', 'value': 0}],
}


class WorkerBrowserCase(unittest.TestCase):
    lang = 'en'
    configured = True

    def setUp(self):
        pw = self.enterContext(sync_playwright())
        executable = os.environ.get('PANEL_BROWSER_EXECUTABLE')
        options = {'executable_path': executable} if executable else {}
        browser = pw.chromium.launch(headless=True, **options)
        self.addCleanup(browser.close)
        self.page = browser.new_page(locale='en-US', timezone_id='UTC', viewport={'width': 1280, 'height': 850})
        self.page.set_default_timeout(5000)
        self.requests = []
        self.fail_inventory = False

        def serve(route):
            path = route.request.url.split('worker.test', 1)[1].split('?', 1)[0]
            if path == '/server/7/worker':
                html = render('worker.html', worker_configured=self.configured, lang=self.lang)
                route.fulfill(body=html, content_type='text/html; charset=utf-8')
            elif path.startswith('/api/servers/7/worker/'):
                section = path.rsplit('/', 1)[-1]
                self.requests.append((route.request.method, section))
                if self.fail_inventory:
                    route.fulfill(status=502, json={'error': 'raw diagnostic'})
                else:
                    route.fulfill(json={'status': 'ok'} if section == 'health' else {'items': INVENTORY[section]})
            elif path in ('/static/css/style.css', '/static/css/worker.css', '/static/js/worker.js'):
                route.fulfill(path=ROOT / path.lstrip('/'))
            else:
                route.fulfill(status=204)

        self.page.route('http://worker.test/**', serve)
        self.page.goto('http://worker.test/server/7/worker')
        self.table = self.page.locator('#worker-table')
        self.nav = self.page.locator('#workerSidebarNav:visible, #workerMobileNav:visible')
        if self.configured:
            expect(self.table).to_be_visible()
        else:
            expect(self.page.locator('#worker-setup-form')).to_be_visible()

    def select(self, name):
        link = self.nav.get_by_role('link', name=name, exact=True)
        link.click()
        expect(link).to_have_attribute('aria-current', 'page')
        expect(self.page.locator('#worker-section-title')).to_have_text(name)
        expect(self.table).to_be_visible()




class WorkerSetupBrowserTest(WorkerBrowserCase):
    configured = False

    def test_setup_switch_changes_visible_mode_and_submits_only_active_fields(self):
        install = self.page.locator('#worker-install-fields')
        connect = self.page.locator('#worker-connect-fields')
        expect(install).to_be_visible()
        expect(connect).to_be_hidden()
        expect(self.page.locator('#worker-setup-submit')).to_have_text('Install via SSH')
        expect(self.page.locator('#worker-bind-ip')).to_be_enabled()
        expect(self.page.locator('#worker-certificate')).to_be_disabled()

        self.page.get_by_role('radio', name='Connect existing').check(force=True)
        expect(install).to_be_hidden()
        expect(connect).to_be_visible()
        expect(self.page.locator('#worker-setup-submit')).to_have_text('Verify and connect')
        expect(self.page.locator('#worker-bind-ip')).to_be_disabled()
        expect(self.page.locator('#worker-certificate')).to_be_enabled()

        self.page.get_by_role('radio', name='Install via SSH').check(force=True)
        expect(install).to_be_visible()
        expect(connect).to_be_hidden()
        expect(self.page.locator('#worker-setup-submit')).to_have_text('Install via SSH')


class WorkerBrowserTest(WorkerBrowserCase):
    def test_inventory_formats_dates_and_keeps_chronological_sort(self):
        for section in ('Containers', 'Images', 'Volumes', 'Events'):
            with self.subTest(section=section):
                self.select(section)
                stamp = self.table.locator('time[datetime^="2024-01-01T00:00:00"]')
                expect(stamp).to_have_text('01/01/2024, 00:00:00')

        self.select('Volumes')
        created = self.table.get_by_role('button', name='Created', exact=True)
        names = self.table.locator('tbody tr td:first-child')
        created.click()
        expect(names).to_have_text(['older', 'recent', 'missing', 'invalid'])
        created.click()
        expect(names).to_have_text(['recent', 'older', 'missing', 'invalid'])
        expect(self.table.locator('tbody tr').filter(has_text='invalid').locator('td').last).to_have_text('—')
        search = self.page.locator('#worker-search')
        for query in ('01/01/2024', '2024-01-01T03:00:00'):
            search.fill(query)
            expect(names).to_have_text(['recent'])

    def test_host_formats_labels_and_memory_without_converting_counts(self):
        self.select('Host')
        rows = self.table.locator('tbody tr')
        expect(rows.locator('td:first-child')).to_have_text([
            'Docker Version', 'Operating System', 'OS Type', 'CPU Cores',
            'Total Memory', 'Containers Running', 'Containers Paused',
        ])
        expect(rows.locator('td:last-child')).to_have_text([
            '29.2.1', 'Ubuntu 24.04.3 LTS', 'linux', '8', '15.62 GiB', '23', '0',
        ])
        self.page.locator('#worker-search').fill('MemTotal')
        expect(rows).to_have_count(1)
        expect(rows.first).to_contain_text('Total Memory')

    def test_inventory_toolbar_and_navigation_fit_on_desktop_and_mobile(self):
        expect(self.page.get_by_text('Docker inventory for', exact=False)).to_have_count(0)
        search = self.page.get_by_role('searchbox', name='Search current section')
        refresh = self.page.get_by_role('button', name='Refresh', exact=True)
        for width in (1280, 769, 768, 390, 320):
            with self.subTest(width=width):
                self.page.set_viewport_size({'width': width, 'height': 850})
                links = self.nav.get_by_role('link')
                expect(links).to_have_count(7)
                for link in links.all():
                    expect(link.locator('svg > *').first).to_be_visible()
                    self.assertGreaterEqual(link.bounding_box()['height'], 44)
                search_box, refresh_box = search.bounding_box(), refresh.bounding_box()
                self.assertAlmostEqual(search_box['y'] + search_box['height'] / 2,
                                       refresh_box['y'] + refresh_box['height'] / 2, delta=1)
                self.assertGreaterEqual(search_box['width'], 125)
                self.assertLessEqual(refresh_box['x'] + refresh_box['width'], width)
                self.assertEqual(self.page.evaluate('document.documentElement.scrollWidth'), width)

        self.select('Networks')
        expect(self.table).to_contain_text('172.18.0.0/16')
        self.select('Stacks')
        expect(self.table.locator('tbody td')).to_have_text(['demo', '36', '23'])
        self.requests.clear()
        refresh.click()
        expect(self.table).to_be_visible()
        expect(self.page.locator('#worker-health')).to_have_text('Worker online')
        self.assertCountEqual(self.requests, [('GET', 'health'), ('GET', 'stacks')])


class LocalizedWorkerLayoutTest(WorkerBrowserCase):
    def test_all_panel_languages_render_at_mobile_width(self):
        expected = {'en': 'Containers', 'ru': 'Контейнеры', 'fr': 'Conteneurs',
                    'zh': '容器', 'fa': 'کانتینرها'}
        self.page.set_viewport_size({'width': 320, 'height': 850})
        for lang, title in expected.items():
            with self.subTest(lang=lang):
                self.lang = lang
                self.page.reload()
                document = self.page.locator('html')
                expect(document).to_have_attribute('lang', lang)
                self.assertEqual(document.evaluate('(el) => getComputedStyle(el).direction'),
                                 'rtl' if lang == 'fa' else 'ltr')
                expect(self.page.locator('#worker-section-title')).to_have_text(title)
                expect(self.table).to_be_visible()
                self.assertEqual(document.evaluate('(el) => el.scrollWidth'), 320)
                labels = self.nav.locator('a span')
                expect(labels).to_have_count(7)
                for label in labels.all():
                    self.assertTrue(label.evaluate('''el => {
                        const button = el.closest('a').getBoundingClientRect();
                        const text = el.getBoundingClientRect();
                        return text.left >= button.left && text.right <= button.right;
                    }'''))


class RussianWorkerBrowserTest(WorkerBrowserCase):
    lang = 'ru'

    def test_inventory_text_is_localized_without_translating_docker_names(self):
        expect(self.page.locator('#worker-health')).to_have_text('Worker в сети')
        expect(self.page.locator('#worker-section-title')).to_have_text('Контейнеры')
        expect(self.page.locator('#worker-page-summary')).to_have_text('1–1 из 1')
        expect(self.table.get_by_role('columnheader', name='Состояние')).to_be_visible()
        expect(self.table.locator('tbody')).to_contain_text('Запущен')
        expect(self.table.locator('tbody')).to_contain_text('demo-web')
        expect(self.table.locator('time')).to_have_text('01.01.2024, 00:00:00')
        search = self.page.get_by_role('searchbox', name='Поиск в текущем разделе')
        for query in ('running', 'запущен'):
            search.fill(query)
            expect(self.table).to_be_visible()
        search.fill('no-such-container')
        expect(self.page.locator('#worker-inventory-status')).to_have_text('Ничего не найдено.')
        self.select('Образы')
        expect(self.table.locator('tbody')).to_contain_text('Да')
        self.select('Хост')
        expect(self.table.locator('tbody')).to_contain_text('Объём памяти')
        expect(self.table.locator('tbody')).to_contain_text('Ubuntu 24.04.3 LTS')
        self.select('События')
        expect(self.table.locator('tbody')).to_contain_text('start')
        self.fail_inventory = True
        self.page.get_by_role('button', name='Обновить', exact=True).click()
        expect(self.page.locator('#worker-inventory-status')).to_have_text('Не удалось загрузить раздел. Нажмите «Обновить».')
