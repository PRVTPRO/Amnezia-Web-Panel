"""Regression tests for the Overview landing page and /servers inventory route."""
import json
import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
APP = (ROOT / 'app.py').read_text(encoding='utf-8')
BASE = (ROOT / 'templates' / 'base.html').read_text(encoding='utf-8')
OVERVIEW = (ROOT / 'templates' / 'overview.html').read_text(encoding='utf-8') if (ROOT / 'templates' / 'overview.html').exists() else ''
STYLE = (ROOT / 'static' / 'css' / 'style.css').read_text(encoding='utf-8')


class OverviewPageTests(unittest.TestCase):
    def test_root_is_overview_and_servers_has_inventory_route(self):
        root_route = APP.split("@app.get('/',", 1)[1].split("@app.get('/servers',", 1)[0]
        self.assertIn("return tpl(request, 'overview.html'", root_route)
        self.assertIn("@app.get('/servers', response_class=HTMLResponse", APP)
        servers_route = APP.split("@app.get('/servers',", 1)[1].split("@app.get('/monitor',", 1)[0]
        self.assertIn("return tpl(request, 'index.html'", servers_route)
        self.assertNotIn("return tpl(request, 'index.html'", root_route)

    def test_overview_template_has_dashboard_hierarchy(self):
        self.assertIn('page--overview', OVERVIEW)
        self.assertIn('overview-hero', OVERVIEW)
        self.assertIn('overview-metrics', OVERVIEW)
        self.assertIn('overview-services', OVERVIEW)
        self.assertIn('overview-status-card', OVERVIEW)
        self.assertIn('overview-quick-actions', OVERVIEW)
        self.assertIn("{{ _('overview_title') }}", OVERVIEW)
        self.assertIn("{{ _('overview_manage_servers') }}", OVERVIEW)

    def test_overview_sections_have_explicit_vertical_gaps(self):
        overview_page = STYLE.split('.overview-page {', 1)[1].split('}', 1)[0]
        self.assertIn('display: grid;', overview_page)
        self.assertIn('gap: var(--space-lg);', overview_page)

    def test_sidebar_starts_with_overview_and_servers_uses_new_route(self):
        sidebar = BASE.split('<aside class="app-sidebar"', 1)[1].split('</aside>', 1)[0]
        overview_pos = sidebar.index('href="/"')
        overview_block = sidebar[overview_pos:]
        servers_pos = overview_block.index('href="/servers"')
        self.assertLess(overview_pos, overview_pos + servers_pos)
        self.assertIn("{{ _('nav_overview') }}", overview_block[:servers_pos])
        self.assertIn("{{ _('nav_servers') }}", overview_block[servers_pos:])
        self.assertIn('data-search-route="/servers"', BASE)
        self.assertIn('data-mobile-search-route="/servers"', BASE)

    def test_supported_languages_have_overview_strings(self):
        required = {
            'nav_overview', 'overview_title', 'overview_subtitle',
            'overview_manage_servers', 'overview_connections',
            'overview_active_protocols', 'overview_users',
            'overview_fleet_status', 'overview_server_status',
            'overview_quick_actions', 'overview_no_servers',
        }
        for path in (ROOT / 'translations').glob('*.json'):
            if path.name not in {'en.json', 'ru.json', 'fr.json', 'zh.json', 'fa.json'}:
                continue
            values = json.loads(path.read_text(encoding='utf-8'))
            self.assertTrue(required.issubset(values), path.name)

    def test_overview_hero_copy_uses_control_panel_wording_in_all_languages(self):
        expected = {
            'en.json': {
                'overview_eyebrow': 'CONTROL PANEL',
                'overview_subtitle': 'A concise view of your infrastructure and connections.',
            },
            'ru.json': {
                'overview_eyebrow': 'ПАНЕЛЬ УПРАВЛЕНИЯ',
                'overview_subtitle': 'Краткое состояние инфраструктуры и подключений.',
            },
            'fr.json': {
                'overview_eyebrow': 'PANNEAU DE CONTRÔLE',
                'overview_subtitle': 'Vue synthétique de votre infrastructure et de vos connexions.',
            },
            'zh.json': {
                'overview_eyebrow': '控制面板',
                'overview_subtitle': '基础设施和连接状态概览。',
            },
            'fa.json': {
                'overview_eyebrow': 'پنل مدیریت',
                'overview_subtitle': 'نمایی کوتاه از زیرساخت و اتصال‌های شما.',
            },
        }
        for filename, values in expected.items():
            catalog = json.loads((ROOT / 'translations' / filename).read_text(encoding='utf-8'))
            for key, value in values.items():
                self.assertEqual(catalog[key], value, f'{filename}:{key}')

    def test_overview_does_not_serialize_full_server_records(self):
        self.assertNotRegex(OVERVIEW, r'\.ssh_credentials|private_key|password')
        self.assertNotIn('server_json', OVERVIEW)


if __name__ == '__main__':
    unittest.main()
