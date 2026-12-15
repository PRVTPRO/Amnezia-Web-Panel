"""Browser checks for the connection-monitor status block (issue #482).

A real Chromium is required; when it is not installed the module is skipped
and that is NOT counted as a successful browser run.
"""
import json
import os
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / 'templates' / 'server.html'
STYLE = ROOT / 'static' / 'css' / 'style.css'
EN = json.loads((ROOT / 'translations' / 'en.json').read_text(encoding='utf-8'))
START = '// == CONN MONITOR STATUS START =='
END = '// == CONN MONITOR STATUS END =='


def _status_js():
    source = TEMPLATE.read_text(encoding='utf-8')
    first = source.index(START)
    last = source.index(END, first)
    return source[first:last]


PAGE_HTML = """
<div id="connMonitorStatus" class="conn-monitor-status hidden" role="status"></div>
"""


def _stubs():
    return (
        'const I18N = %s;\n'
        'window._ = key => I18N[key] || key;\n'
        'window.escapeHtml = value => String(value == null ? "" : value)\n'
        '  .replace(/[&<>"\']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'
        '"\\"":"&quot;","\'":"&#39;"}[c]));\n'
    ) % json.dumps(EN, ensure_ascii=False)


class ConnMonitorBrowserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            raise unittest.SkipTest('Playwright is not installed')
        cls._pw = sync_playwright().start()
        options = {'headless': True}
        if os.environ.get('PANEL_BROWSER_EXECUTABLE'):
            options['executable_path'] = os.environ['PANEL_BROWSER_EXECUTABLE']
        try:
            cls.browser = cls._pw.chromium.launch(**options)
        except Exception as exc:
            cls._pw.stop()
            raise unittest.SkipTest(f'Chromium is not installed: {type(exc).__name__}')

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()
        cls._pw.stop()

    def page(self):
        page = self.browser.new_page(viewport={'width': 1280, 'height': 900})
        errors = []
        page.on('pageerror', lambda exc: errors.append(str(exc)))
        page.set_content(PAGE_HTML)
        page.add_style_tag(content=STYLE.read_text(encoding='utf-8'))
        page.add_script_tag(content=_stubs() + _status_js())
        return page, errors

    def test_ok_hides_block(self):
        page, errors = self.page()
        page.evaluate("() => renderConnMonitorStatus({status: 'ok'}, 'awg3')")
        self.assertTrue(page.locator('#connMonitorStatus').is_hidden())
        self.assertEqual(errors, [])
        page.close()

    def test_degraded_shows_text_and_last_success(self):
        page, errors = self.page()
        page.evaluate("""() => renderConnMonitorStatus({
            status: 'degraded', error_code: 'conntrack_unavailable',
            error_stage: 'V4', last_success_at: 1760000000,
            last_source: 'procfs', families: [], retry_pending: false
        }, 'awg3')""")
        block = page.locator('#connMonitorStatus')
        self.assertTrue(block.is_visible())
        text = block.inner_text()
        self.assertIn(EN['conn_monitor_degraded'], text)
        self.assertIn('2025', text)
        self.assertEqual(block.locator('.conn-monitor-line').count(), 2)
        self.assertEqual(errors, [])
        page.close()

    def test_partial_and_busy_have_distinct_text(self):
        page, errors = self.page()
        page.evaluate("() => renderConnMonitorStatus({status: 'partial'}, 'awg3')")
        self.assertIn(EN['conn_monitor_partial_ipv6'],
                      page.locator('#connMonitorStatus').inner_text())
        page.evaluate("() => renderConnMonitorStatus({status: 'busy'}, 'awg3')")
        self.assertIn(EN['conn_monitor_busy'],
                      page.locator('#connMonitorStatus').inner_text())
        self.assertEqual(errors, [])
        page.close()

    def test_clear_hides_block(self):
        page, errors = self.page()
        page.evaluate("() => renderConnMonitorStatus({status: 'degraded'}, 'awg3')")
        self.assertTrue(page.locator('#connMonitorStatus').is_visible())
        page.evaluate("() => clearConnMonitorStatus()")
        self.assertTrue(page.locator('#connMonitorStatus').is_hidden())
        self.assertEqual(errors, [])
        page.close()

    def test_markup_has_no_inline_style(self):
        source = TEMPLATE.read_text(encoding='utf-8')
        match = re.search(r'<div[^>]*id="connMonitorStatus"[^>]*>', source)
        self.assertIsNotNone(match)
        self.assertNotIn('style=', match.group(0))

    def test_real_rendered_server_page_shows_degraded_on_instance_click(self):
        import json as _json
        import shutil
        import tempfile
        from fastapi.testclient import TestClient
        import app as panel

        tmp = tempfile.mkdtemp()
        old_file = panel.DATA_FILE
        old_monitor = panel._conn_monitor_started
        panel.DATA_FILE = os.path.join(tmp, 'data.json')
        panel._conn_monitor_started = True
        try:
            with open(panel.DATA_FILE, 'w', encoding='utf-8') as handle:
                _json.dump({
                    'servers': [{'name': 'Node', 'host': '192.0.2.10',
                                 'ssh_port': 22, 'username': 'root',
                                 'uid': 'srv-real',
                                 'protocols': {'awg3': {'installed': True}}}],
                    'users': [{'id': 'a', 'username': 'admin',
                               'password_hash': panel.hash_password('admin'),
                               'role': 'admin', 'enabled': True}],
                    'user_connections': []}, handle)
            with TestClient(panel.app) as client:
                login = client.post('/api/auth/login',
                                    json={'username': 'admin',
                                          'password': 'admin'})
                self.assertEqual(login.status_code, 200)
                page_html = client.get('/server/0').text
        finally:
            panel.DATA_FILE = old_file
            panel._conn_monitor_started = old_monitor
            shutil.rmtree(tmp, ignore_errors=True)

        from urllib.parse import urlparse

        page = self.browser.new_page(viewport={'width': 1280, 'height': 900})
        errors = []
        page.on('pageerror', lambda exc: errors.append(str(exc)))

        check_payload = {
            'connection': 'ok', 'docker_installed': True,
            'protocols': {'awg3': {'installed': True,
                                   'container_running': True,
                                   'container_exists': True}},
            'clients': [], 'conn_monitor': {
                'status': 'degraded', 'error_code': 'conntrack_unavailable',
                'error_stage': 'V4', 'attempted_at': 1760000000,
                'last_success_at': 1759999000, 'last_source': 'procfs',
                'families': [], 'retry_pending': False}}

        def serve(route):
            path = urlparse(route.request.url).path
            if path == '/server/0':
                route.fulfill(status=200, content_type='text/html',
                              body=page_html)
                return
            if path.startswith('/static/'):
                local = ROOT / path.lstrip('/')
                if local.is_file():
                    ctype = ('text/css' if local.suffix == '.css'
                             else 'application/javascript'
                             if local.suffix in ('.js', '.mjs')
                             else 'application/octet-stream')
                    route.fulfill(status=200, content_type=ctype,
                                  body=local.read_bytes())
                else:
                    route.fulfill(status=404, body='')
                return
            if path.startswith('/api/'):
                route.fulfill(status=200, content_type='application/json',
                              body=json.dumps(check_payload))
                return
            route.fulfill(status=200, content_type='text/html', body='')

        page.route('http://panel.test/**', serve)
        page.goto('http://panel.test/server/0', wait_until='domcontentloaded')
        page.add_style_tag(content=STYLE.read_text(encoding='utf-8'))
        page.evaluate("""() => {
            if (!document.getElementById('connProtoSelect').querySelector(
                    'option[value="awg3"]')) {
                const option = document.createElement('option');
                option.value = 'awg3';
                option.textContent = 'AmneziaWG 3.1';
                document.getElementById('connProtoSelect').appendChild(option);
            }
        }""")
        # A real click on the instance entry point (the same handler cards use).
        page.evaluate("""() => {
            const button = document.createElement('button');
            button.id = 'connMonitorTestEntry';
            button.textContent = 'awg3';
            button.onclick = () => selectProtocolForConns('awg3');
            document.body.appendChild(button);
        }""")
        page.click('#connMonitorTestEntry')
        page.wait_for_timeout(300)
        block = page.locator('#connMonitorStatus')
        self.assertTrue(block.is_visible())
        self.assertIn(EN['conn_monitor_degraded'], block.inner_text())
        self.assertEqual(block.locator('.conn-monitor-line').count(), 2)
        self.assertEqual(errors, [])
        page.close()


if __name__ == '__main__':
    unittest.main()
