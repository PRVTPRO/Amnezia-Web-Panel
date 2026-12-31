import unittest
from pathlib import Path
from unittest.mock import patch

from starlette.requests import Request
import app as panel


def render(template, role='admin', lang='en', **context):
    request = Request({'type': 'http', 'method': 'GET', 'path': '/server/7',
                       'headers': [(b'cookie', f'lang={lang}'.encode())], 'session': {}})
    with (patch.object(panel, 'load_data', return_value={'settings': {}, 'servers': [], 'users': []}),
          patch.object(panel, 'get_current_user', return_value={'role': role, 'username': 'operator'})):
        return panel.tpl(request, template,
                         server=dict(name='<Example>', host='example.test', ssh_port=22, username='operator', uid='test-node'),
                         server_id=7, users=[], copy_targets=[], warp_import_sources=[],
                         torrent_plugin={}, **context).body.decode()


class WorkerTemplatesTest(unittest.TestCase):
    def test_worker_entry_points(self):
        href = 'href="/server/7/worker"'
        self.assertEqual(render('server.html').count(href), 1)
        self.assertEqual(render('server.html', worker_configured=True).count(href), 2)
        self.assertNotIn(href, render('server.html', role='support', worker_configured=True))

    def test_language_selection_returns_to_worker_and_translates_setup(self):
        from fastapi.testclient import TestClient

        path = '/server/0/worker'
        data = {'servers': [{'host': 'node.test', 'name': 'Docker node'}], 'settings': {}, 'users': []}
        with (TestClient(panel.app, base_url='https://panel.test', raise_server_exceptions=False) as client,
              patch.object(panel, '_panel_lease') as lease,
              patch.object(panel, 'load_data', return_value=data),
              patch.object(panel, 'get_current_user', return_value={'role': 'admin', 'username': 'operator'})):
            self.assertIn('Connect Worker', client.get(path).text)
            result = client.get('/set_lang/ru', headers={'Referer': f'https://panel.test{path}?demo=1'},
                                follow_redirects=False)
            self.assertEqual(result.status_code, 307)
            self.assertEqual(result.headers['location'], path + '?demo=1')
            html = client.get(result.headers['location']).text
            self.assertIn('Подключение Worker', html)
            self.assertIn('Установка Worker по SSH', html)
            self.assertIn('Docker node</a>', html)
            self.assertIn('Открыть Worker</a>', render('server.html', lang='ru'))

    def test_unconfigured_worker_uses_one_switchable_setup_form(self):
        html = render('worker.html', worker_configured=False)
        self.assertIn('id="worker-setup-form"', html)
        self.assertNotIn('id="worker-install"', html)
        self.assertNotIn('id="worker-connect"', html)
        self.assertIn('name="worker-mode"', html)
        self.assertIn('value="install"', html)
        self.assertIn('value="connect"', html)
        self.assertIn('id="worker-install-fields"', html)
        self.assertIn('id="worker-connect-fields"', html)
        self.assertIn('data-mode="install"', html)
        self.assertIn('data-mode="connect"', html)
        self.assertEqual(html.count('id="worker-setup-form"'), 1)

    def test_unconfigured_worker_has_empty_connect_fields(self):
        html = render('worker.html', worker_configured=False)
        self.assertIn('data-configured="false"', html)
        self.assertIn('type="password"', html)
        self.assertIn('id="worker-connect-fields"', html)
        self.assertIn('id="worker-install-fields"', html)
        self.assertIn('id="worker-install-port"', html)
        self.assertIn('id="worker-bind-ip"', html)

        self.assertIn('&lt;Example&gt;', html)
        self.assertIn('href="#worker-setup"', html)
        self.assertIn('value="19443"', html)
        self.assertIn('value="20443"', render('worker.html', worker_configured=False, worker_port=20443))
        self.assertNotIn('value="secret-token"', render(
            'worker.html', worker_configured=False, worker_token='secret-token'))

    def test_configured_worker_has_mobile_section_navigation(self):
        html = render('worker.html', worker_configured=True)
        self.assertIn('data-configured="true"', html)
        self.assertIn('id="workerMobileNav"', html)

    def test_configured_worker_navigation_moves_to_global_sidebar(self):
        detail = render('server.html', worker_configured=True)
        unconfigured = render('server.html', worker_configured=False)
        worker_page = render('worker.html', worker_configured=True)

        self.assertIn('id="workerSidebarNav"', detail)
        self.assertIn('class="sidebar-nav sidebar-nav--worker"', detail)
        self.assertIn('border-top: 1px solid var(--border-color);',
                      (Path(panel.__file__).resolve().parent / 'static' / 'css' / 'style.css').read_text(encoding='utf-8'))
        for section in ('containers', 'images', 'networks', 'volumes', 'stacks', 'events', 'host'):
            self.assertIn(f'href="/server/7/worker?section={section}"', detail)
        self.assertNotIn('id="workerSidebarNav"', unconfigured)
        self.assertIn('id="workerSidebarNav"', worker_page)
        self.assertNotIn('id="workerMobileNav"', detail)

    def test_worker_page_keeps_docker_navigation_visible(self):
        configured = render('worker.html', worker_configured=True)
        unconfigured = render('worker.html', worker_configured=False)
        support = render('worker.html', role='support', worker_configured=True)

        self.assertIn('id="workerSidebarNav"', configured)
        for section in ('containers', 'images', 'networks', 'volumes', 'stacks', 'events', 'host'):
            self.assertIn(f'href="/server/7/worker?section={section}"', configured)
        self.assertNotIn('id="workerSidebarNav"', unconfigured)
        self.assertNotIn('id="workerSidebarNav"', support)
        self.assertNotIn('id="workerMobileNav"', unconfigured)
        self.assertNotIn('id="workerMobileNav"', support)

    def test_sidebar_server_and_monitor_items_share_alignment_and_narrow_width(self):
        stylesheet = (Path(panel.__file__).resolve().parent / 'static' / 'css' / 'style.css').read_text(encoding='utf-8')
        self.assertIn('.app-sidebar .nav-link-subitem { padding-inline-start: 10px; }', stylesheet)
        self.assertIn('grid-template-columns: 252px minmax(0, 1fr);', stylesheet)

    def test_sidebar_separates_primary_navigation_and_scrolls_worker_resources(self):
        detail = render('server.html', worker_configured=True)
        self.assertIn('class="sidebar-scroll"', detail)
        self.assertIn('id="primarySidebarNav"', detail)
        self.assertIn('class="sidebar-section-label sidebar-section-label--primary"', detail)
        sidebar = detail.split('<aside class="app-sidebar"', 1)[1].split('</aside>', 1)[0]
        primary = sidebar.split('id="primarySidebarNav"', 1)[1].split('</div>', 1)[0]
        worker_pos = sidebar.index('id="workerSidebarNav"')
        self.assertIn('href="/users"', primary)
        self.assertIn('href="/settings"', sidebar)
        self.assertIn('href="/my"', primary)
        self.assertGreater(worker_pos, sidebar.index('href="/users"'))
        self.assertGreater(worker_pos, sidebar.index('href="/settings"'))
        self.assertGreater(worker_pos, sidebar.index('href="/my"'))
        stylesheet = (Path(panel.__file__).resolve().parent / 'static' / 'css' / 'style.css').read_text(encoding='utf-8')
        self.assertIn('.sidebar-scroll', stylesheet)
        self.assertIn('overflow-y: auto;', stylesheet)

    def test_sidebar_labels_use_primary_text_and_section_headings_hide_when_collapsed(self):
        stylesheet = (Path(panel.__file__).resolve().parent / 'static' / 'css' / 'style.css').read_text(encoding='utf-8')
        self.assertIn('.app-sidebar .nav-link > span { color: var(--text-primary); }', stylesheet)
        self.assertIn('body.sidebar-collapsed .app-sidebar .sidebar-section-label { display: none; }', stylesheet)


if __name__ == '__main__':
    unittest.main()
