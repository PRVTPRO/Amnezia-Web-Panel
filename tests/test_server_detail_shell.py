"""Server detail shell surfaces follow the page card visual system."""
from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[1]
SERVER_TEMPLATE = (ROOT / "templates" / "server.html").read_text(encoding="utf-8")
STYLE = (ROOT / "static" / "css" / "style.css").read_text(encoding="utf-8")
BASE_TEMPLATE = (ROOT / "templates" / "base.html").read_text(encoding="utf-8")
SERVER_NEW_TEMPLATE = (ROOT / "templates" / "server_new.html").read_text(encoding="utf-8")


class ServerDetailShellTests(unittest.TestCase):
    def test_server_detail_page_scopes_shell_surfaces_to_card_tokens(self):
        self.assertIn("{% block page_class %}page page--server-detail{% endblock %}", SERVER_TEMPLATE)
        self.assertIn("body:has(.app-container) .app-header,", STYLE)
        self.assertIn("body:has(.app-container) .app-sidebar {", STYLE)
        selector_start = "body:has(.app-container) .app-header,"
        shell_rules = STYLE.split(selector_start, 1)[1].split("}", 1)[0]
        self.assertIn("background: var(--bg-card);", shell_rules)
        self.assertIn("border: 1px solid var(--border-color);", shell_rules)
        self.assertIn("border-radius: var(--radius-lg);", shell_rules)
        self.assertIn("box-shadow: var(--shadow-card);", shell_rules)

    def test_server_detail_page_does_not_render_back_to_servers_link(self):
        self.assertNotIn('class="back-link page-back-link"', SERVER_TEMPLATE)
        self.assertNotIn("{{ _('back_to_servers') }}", SERVER_TEMPLATE)

    def test_server_detail_shell_does_not_use_theme_specific_surface_colors(self):
        selector_start = "body:has(.app-container) .app-header,"
        shell_rules = STYLE.split(selector_start, 1)[1].split("}", 1)[0]
        self.assertNotIn("#", shell_rules)
        self.assertNotIn("rgba(", shell_rules)
        self.assertIn("var(--bg-card)", shell_rules)
        self.assertIn("var(--border-color)", shell_rules)
        self.assertIn("var(--shadow-card)", shell_rules)

    def test_protocol_descriptions_are_info_popovers_next_to_card_names(self):
        self.assertIn("class=\"protocol-info-trigger\"", SERVER_TEMPLATE)
        self.assertIn("class=\"protocol-info-wrap\"", SERVER_TEMPLATE)
        self.assertIn("function enhanceProtocolDescriptions(root = document)", SERVER_TEMPLATE)
        self.assertIn("protocol-info-trigger", STYLE)
        self.assertIn("protocol-info-wrap.is-open .protocol-desc", STYLE)
        self.assertIn("ui_icon('info', 15)", SERVER_TEMPLATE)

    def test_dynamic_protocol_cards_keep_info_popover_relationships(self):
        self.assertIn("enhanceProtocolDescriptions(clone)", SERVER_TEMPLATE)
        self.assertIn("aria-expanded", SERVER_TEMPLATE)
        self.assertIn("aria-controls", SERVER_TEMPLATE)
        self.assertIn("aria-describedby", SERVER_TEMPLATE)

    def test_open_protocol_info_popover_raises_card_above_adjacent_cards(self):
        self.assertIn(".protocol-card:has(.protocol-info-wrap.is-open)", STYLE)
        active_card_rule = STYLE.split(
            ".protocol-card:has(.protocol-info-wrap:hover)", 1
        )[1].split("}", 1)[0]
        self.assertIn("overflow: visible", active_card_rule)
        self.assertIn("z-index: 50", active_card_rule)

    def test_marketplace_modal_uses_fullscreen_layout_and_dense_template_grid(self):
        self.assertIn('class="modal modal--marketplace"', SERVER_TEMPLATE)
        self.assertIn(".modal.modal--marketplace", SERVER_TEMPLATE)
        self.assertIn("width: 100vw", SERVER_TEMPLATE)
        self.assertIn("height: 100vh", SERVER_TEMPLATE)
        self.assertIn("grid-template-columns: repeat(auto-fit, minmax(260px, 1fr))", SERVER_TEMPLATE)
        self.assertIn(".modal--marketplace .marketplace-app-card", SERVER_TEMPLATE)

    def test_worker_is_a_colored_non_sticky_card_at_marketplace_end(self):
        content_start = SERVER_TEMPLATE.index('<div id="marketplaceContent">')
        content_end = SERVER_TEMPLATE.index('</div>\n\n{% include \'_server_management_modal.html\' %}', content_start)
        worker_pos = SERVER_TEMPLATE.index('id="marketplace-worker-card"')
        self.assertIn('id="marketplaceDynamicContent"', SERVER_TEMPLATE)
        self.assertLess(worker_pos, content_end)
        self.assertGreater(worker_pos, content_start)
        self.assertIn("marketplace-worker-card", SERVER_TEMPLATE)
        self.assertIn("ui_icon('container', 20)", SERVER_TEMPLATE)
        self.assertIn(".modal--marketplace .marketplace-category-title {\n        position: static;", SERVER_TEMPLATE)

    def test_marketplace_templates_use_local_brand_logos_instead_of_emoji_icons(self):
        marketplace_start = SERVER_TEMPLATE.index('const MARKETPLACE_LOGOS = {')
        marketplace_end = SERVER_TEMPLATE.index('let currentInstallProto', marketplace_start)
        marketplace = SERVER_TEMPLATE[marketplace_start:marketplace_end]
        self.assertNotRegex(marketplace, r'[\U0001F300-\U0001FAFF\u2600-\u27BF]')
        self.assertIn('logo:', marketplace)
        self.assertIn('const MARKETPLACE_LOGOS = {', marketplace)
        self.assertIn("shield: '/static/img/protocols/torrent-guard.svg'", marketplace)
        self.assertIn('function marketplaceLogo(', marketplace)
        self.assertIn('marketplaceLogo(app.logo, app.title)', SERVER_TEMPLATE)
        self.assertIn('marketplaceLogo(app.logo, _(app.titleKey))', SERVER_TEMPLATE)

        cards_start = SERVER_TEMPLATE.index('<div class="protocol-cards')
        cards_end = SERVER_TEMPLATE.index('id="entityListSection"', cards_start)
        cards = SERVER_TEMPLATE[cards_start:cards_end]
        self.assertNotRegex(cards, r'<div class="protocol-icon">\s*[\U0001F300-\U0001FAFF\u2600-\u27BF]')
        self.assertGreaterEqual(cards.count('<img src="/static/img/'), 6)

        logo_dir = ROOT / 'static' / 'img' / 'protocols'
        for name in ('adguard.svg', 'cloudflare.svg', 'docker.svg', 'nginx.svg',
                     'speedtest.svg', 'telegram.svg', 'torrent-guard.svg'):
            self.assertTrue((logo_dir / name).is_file(), name)

    def test_profile_dropdown_keeps_only_logout_action(self):
        self.assertNotIn('href="/settings#settings-access"', BASE_TEMPLATE)
        self.assertNotIn('href="/settings#access-log"', BASE_TEMPLATE)
        self.assertIn('href="/logout"', BASE_TEMPLATE)

    def test_new_server_page_does_not_render_back_to_servers_link(self):
        self.assertNotIn("{{ _('back_to_servers') }}", SERVER_NEW_TEMPLATE)
        self.assertNotIn('class="back-link"', SERVER_NEW_TEMPLATE)

    def test_connections_render_in_two_columns_on_wide_server_detail(self):
        self.assertIn('id="entityListInner"', SERVER_TEMPLATE)
        self.assertRegex(
            STYLE,
            r'\.page--server-detail\s+\.clients-list\s*\{[^}]*display:\s*grid',
        )
        self.assertRegex(
            STYLE,
            r'\.page--server-detail\s+\.clients-list\s*\{[^}]*grid-template-columns:\s*repeat\(2,\s*minmax\(0,\s*1fr\)\)',
        )
        self.assertRegex(
            STYLE,
            r'@media\s*\(max-width:\s*900px\)[\s\S]*?\.page--server-detail\s+\.clients-list\s*\{[^}]*grid-template-columns:\s*1fr',
        )


if __name__ == "__main__":
    unittest.main()
