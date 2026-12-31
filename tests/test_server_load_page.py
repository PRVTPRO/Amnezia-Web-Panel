"""Server load is a first-class monitor page, not a dashboard modal."""
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
BASE = (ROOT / 'templates' / 'base.html').read_text(encoding='utf-8')
INDEX = (ROOT / 'templates' / 'index.html').read_text(encoding='utf-8')
SERVER_LOAD_JS = (ROOT / 'static' / 'js' / 'server-load.js').read_text(encoding='utf-8')
STYLE = (ROOT / 'static' / 'css' / 'style.css').read_text(encoding='utf-8')
APP = (ROOT / 'app.py').read_text(encoding='utf-8')


class ServerLoadPageTests(unittest.TestCase):
    def test_sidebar_has_monitor_load_link_under_servers(self):
        servers = BASE.split('data-tooltip="{{ _(\'nav_servers\') }}"', 1)[1]
        monitor = servers.split('data-tooltip="{{ _(\'nav_users\') }}"', 1)[0]
        self.assertIn('href="/monitor"', monitor)
        self.assertIn("{{ _('server_load_button') }}", monitor)

    def test_dashboard_no_longer_owns_server_load_modal(self):
        self.assertNotIn('id="serverLoadBtn"', INDEX)
        self.assertNotIn('id="serverLoadModal"', INDEX)
        self.assertIn('/static/js/server-load.js', INDEX)

    def test_monitor_template_owns_live_load_view(self):
        page = (ROOT / 'templates' / 'server_load.html').read_text(encoding='utf-8')
        self.assertIn('page--server-load', page)
        self.assertIn('card page-header page-header--card server-load-page__header', page)
        self.assertIn('id="serverLoadGrid"', page)
        self.assertIn('id="serverLoadSubtitle"', page)
        self.assertIn('/static/js/server-load.js', page)

    def test_monitor_template_does_not_render_server_credentials(self):
        from jinja2 import Environment, FileSystemLoader
        env = Environment(loader=FileSystemLoader(str(ROOT / 'templates')), autoescape=True)
        page_source = (ROOT / 'templates' / 'server_load.html').read_text(encoding='utf-8')
        self.assertNotIn("'private_key'", page_source)
        self.assertNotIn("'password'", page_source)
        html = env.get_template('server_load.html').render(
            request=None, lang='en', static_v='synthetic',
            site_settings={'title': 'Synthetic', 'subtitle': '', 'logo': ''},
            current_user={'username': 'admin', 'role': 'admin'},
            _=lambda key: key, servers=[{
                'name': 'Node', 'host': '192.0.2.1', 'ssh_port': 22,
            }],
        )
        payload = html.split('window.SERVER_LOAD_SERVERS = ', 1)[1].split(';', 1)[0]
        self.assertIn('192.0.2.1', payload)
        self.assertNotIn('DO_NOT_RENDER', payload)
        self.assertNotIn('[REDACTED:secret]', payload)

    def test_server_load_script_initializes_standalone_page(self):
        self.assertIn('SERVER_LOAD_SERVERS', SERVER_LOAD_JS)
        self.assertIn('function isMonitorPage()', SERVER_LOAD_JS)
        self.assertIn('if (isMonitorPage())', SERVER_LOAD_JS)
        self.assertIn('startTimer();', SERVER_LOAD_JS)

    def test_monitor_page_uses_monitor_label(self):
        translations = []
        for path in (ROOT / 'translations').glob('*.json'):
            translations.append(path.read_text(encoding='utf-8'))
        for content in translations:
            self.assertNotIn('"server_load_button": "Show load"', content)
            self.assertNotIn('"server_load_button": "Показать нагрузку"', content)
        self.assertNotIn("button: 'Show load'", SERVER_LOAD_JS)

    def test_monitor_route_is_registered(self):
        source = (ROOT / 'app.py').read_text(encoding='utf-8')
        self.assertIn("@app.get('/monitor', response_class=HTMLResponse", source)
        self.assertIn("return tpl(request, 'server_load.html'", source)

    def test_monitor_grid_does_not_swallow_page_wheel_scroll(self):
        css = (ROOT / 'static' / 'css' / 'server-load.css').read_text(encoding='utf-8')
        start = css.index('.server-load-grid {')
        end = css.index('}', start) + 1
        grid_rule = css[start:end]
        # A scroll container with overscroll-behavior: contain and no
        # internal overflow swallows the wheel and freezes the page scroll.
        self.assertNotIn('overflow-y: auto', grid_rule)
        self.assertNotIn('overscroll-behavior: contain', grid_rule)
        modal_start = css.index('.modal.server-load-modal .server-load-grid {')
        modal_end = css.index('}', modal_start) + 1
        modal_rule = css[modal_start:modal_end]
        self.assertIn('overflow-y: auto', modal_rule)
        self.assertIn('overscroll-behavior: contain', modal_rule)

    def test_servers_page_mounts_live_load_inside_each_server_card(self):
        self.assertIn('server-load-inline', INDEX)
        self.assertIn('id="server-load-inline-{{ loop.index0 }}"', INDEX)
        self.assertIn('window.SERVER_LOAD_SERVERS', INDEX)

    def test_servers_page_uses_a_single_column_list_and_renders_protocol_metadata(self):
        self.assertIn('grid-template-columns: minmax(0, 1fr)', STYLE)
        self.assertIn("'protocols': protocols", APP)
        self.assertIn('server-load-inline__protocols', SERVER_LOAD_JS)
        self.assertIn('data-f=\"trafficTotal\"', SERVER_LOAD_JS)
        self.assertIn('/static/js/server-load.js', INDEX)

    def test_servers_page_avoids_emoji_server_icon_and_inline_style(self):
        self.assertNotIn('<div class="server-icon">🖥</div>', INDEX)
        self.assertNotIn('🛡', INDEX)
        self.assertNotIn('<span>＋</span>', INDEX)
        self.assertIn("ui_icon('server')", INDEX)
        self.assertRegex(INDEX, r'class="server-meta__body(?:\s[^"]*)?"')

    def test_inline_monitor_uses_disk_metric_and_ends_after_uptime(self):
        self.assertIn('.server-load-inline .server-load-error[hidden]', STYLE)
        self.assertIn('data-f="disk"', SERVER_LOAD_JS)
        self.assertNotIn('server-load-inline__disk', SERVER_LOAD_JS)
        self.assertNotIn('data-f="diskBarPct"', SERVER_LOAD_JS)
        self.assertNotIn('data-f="ipv6"', SERVER_LOAD_JS)
        self.assertIn('<span data-f="uptime"></span>', SERVER_LOAD_JS)
        self.assertNotIn('<span data-f="uptime"></span><span data-f="ipv6"', SERVER_LOAD_JS)
        inline_rule_start = STYLE.index('.server-card .server-load-inline {')
        inline_rule_end = STYLE.index('}', inline_rule_start) + 1
        inline_rule = STYLE[inline_rule_start:inline_rule_end]
        self.assertIn('margin-bottom: 0;', inline_rule)
        self.assertIn('padding-bottom: 0;', inline_rule)
        self.assertIn('.server-load-inline__foot {', STYLE)
        self.assertIn('margin-bottom: 0;', STYLE)
        self.assertIn('padding-bottom: 0;', STYLE)
        self.assertIn("card.classList.toggle('is-critical', critical)", SERVER_LOAD_JS)
        self.assertNotIn("card.classList.toggle('is-offline', critical)", SERVER_LOAD_JS)

    def test_protocols_are_rendered_once_with_optional_version(self):
        self.assertIn('server-load-inline__protocols', SERVER_LOAD_JS)
        self.assertNotIn('server-load-inline__versions', SERVER_LOAD_JS)

    def test_inline_server_card_uses_dense_layout_without_hiding_metrics(self):
        self.assertNotIn('server-load-inline__disk', SERVER_LOAD_JS)
        self.assertIn('grid-template-columns: minmax(0, 1fr) minmax(180px, .55fr)', STYLE)
        self.assertIn('.server-card .server-load-inline {', STYLE)
        for field_name in ('cpu', 'loadavg', 'ram', 'disk', 'swap', 'rx', 'tx', 'trafficTotal', 'uptime'):
            self.assertIn('data-f="%s"' % field_name, SERVER_LOAD_JS)
        self.assertNotIn('.server-load-inline__metric[data-f="%s"] { display: none' % 'cpu', STYLE)

    def test_server_actions_live_in_the_server_meta_header(self):
        meta_start = INDEX.index('<div class="server-meta">')
        monitor_start = INDEX.index('<div class="server-load-inline"', meta_start)
        meta_region = INDEX[meta_start:monitor_start]
        self.assertIn('<div class="server-actions">', INDEX[meta_start:INDEX.index('<div class="server-load-inline"', meta_start)])
        self.assertIn('.server-meta > .server-actions {', STYLE)
        self.assertIn('margin-inline-start: auto;', STYLE)

    def test_server_reorder_uses_one_drag_handle_instead_of_arrow_buttons(self):
        actions = INDEX[INDEX.index('<div class="server-actions">'):INDEX.index('</div>\n            </div>', INDEX.index('<div class="server-actions">'))]
        self.assertNotIn('reorder-btns', actions)
        self.assertNotIn('moveServer(', actions)
        self.assertIn('class="btn btn-secondary btn-sm btn-icon server-drag-handle"', actions)
        self.assertIn("title=\"{{ _('drag_server') }}\"", actions)
        self.assertIn('openServerManagement(this)', actions)
        self.assertGreater(actions.index('server-drag-handle'), actions.index('openServerManagement(this)'))
        self.assertNotIn('draggable="true"', INDEX)
        self.assertIn("addEventListener('pointerdown'", INDEX)
        self.assertIn("addEventListener('pointermove'", INDEX)
        self.assertIn("addEventListener('pointerup'", INDEX)
        self.assertNotIn("addEventListener('dragstart'", INDEX)
        self.assertNotIn("addEventListener('dragover'", INDEX)
        self.assertNotIn("addEventListener('drop'", INDEX)
        self.assertIn('.server-drag-handle {', STYLE)
        card_rule_start = STYLE.index('.server-card {')
        card_rule_end = STYLE.index('}', card_rule_start) + 1
        self.assertNotIn('cursor: grab;', STYLE[card_rule_start:card_rule_end])
        self.assertNotIn('.server-card:active {\n    cursor: grabbing;', STYLE)
        for locale in ('en', 'ru', 'fr', 'zh', 'fa'):
            catalog = (ROOT / 'translations' / (locale + '.json')).read_text(encoding='utf-8')
            self.assertIn('"drag_server"', catalog)

    def test_mobile_server_actions_wrap_below_identity_without_overlap(self):
        mobile_start = STYLE.index('/* awp-mobile-tight-v2')
        mobile_end = STYLE.index('@media (max-width: 640px)', mobile_start)
        mobile_rules = STYLE[mobile_start:mobile_end]
        self.assertIn('.server-card .server-meta {', mobile_rules)
        self.assertIn('flex-wrap: wrap;', mobile_rules)
        self.assertIn('.server-card .server-meta__body {', mobile_rules)
        self.assertIn('flex: 1 1 180px;', mobile_rules)
        self.assertIn('.server-card .server-actions {', mobile_rules)
        self.assertIn('width: auto;', mobile_rules)
        self.assertIn('flex: 0 0 auto;', mobile_rules)
        self.assertIn('margin-inline-start: auto;', mobile_rules)
        self.assertIn('max-width: 100%;', mobile_rules)

    def test_server_load_script_supports_inline_servers_page_cards(self):
        self.assertIn('function isServersPage()', SERVER_LOAD_JS)
        self.assertIn('server-load-inline-', SERVER_LOAD_JS)
        self.assertIn('buildInlineCards();', SERVER_LOAD_JS)
        self.assertIn("if (isServersPage())", SERVER_LOAD_JS)


if __name__ == '__main__':
    unittest.main()
