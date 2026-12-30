"""Regression tests for the compact mobile navigation and overflow menu."""
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
BASE = (ROOT / 'templates' / 'base.html').read_text(encoding='utf-8')
STYLE = (ROOT / 'static' / 'css' / 'style.css').read_text(encoding='utf-8')


class MobileNavigationTests(unittest.TestCase):
    def test_mobile_navigation_has_overflow_more_item(self):
        self.assertIn('mobile-tabbar__more', BASE)
        self.assertIn('mobileMoreMenu', BASE)
        self.assertIn('nav_more', BASE)
        self.assertIn('monitor', BASE)

    def test_mobile_navigation_uses_compact_rounded_visual_contract(self):
        self.assertIn('.mobile-tabbar {', STYLE)
        self.assertIn('border-radius:', STYLE)
        self.assertIn('min-height: 62px;', STYLE)
        self.assertIn('.mobile-tabbar__more', STYLE)
        self.assertIn('.mobile-more-menu', STYLE)

    def test_mobile_navigation_keeps_four_primary_slots_before_more(self):
        self.assertIn('data-mobile-nav-primary', BASE)
        self.assertIn('data-mobile-nav-toggle aria-expanded="false"', BASE)
        self.assertIn('addEventListener(\'click\'', BASE)

    def test_mobile_navigation_starts_with_overview(self):
        tabbar = BASE.split('<nav class="mobile-tabbar"', 1)[1].split('</nav>', 1)[0]
        self.assertIn('href="/"', tabbar)
        self.assertIn("{{ _('nav_overview') }}", tabbar)
        self.assertIn('href="/servers"', tabbar)

    def test_sidebar_items_match_search_action_density(self):
        self.assertIn('.app-sidebar .nav-link {', STYLE)
        self.assertIn('min-height: 42px;', STYLE)
        self.assertIn('padding: 0 10px;', STYLE)
        self.assertIn('gap: 10px;', STYLE)
        self.assertIn('font: inherit;', STYLE)
        self.assertIn('.app-sidebar .nav-link-subitem { padding-inline-start: 10px; }', STYLE)


if __name__ == '__main__':
    unittest.main()
