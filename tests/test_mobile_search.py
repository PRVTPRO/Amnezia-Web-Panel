"""Regression tests for the mobile full-screen navigation search."""
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
BASE = (ROOT / 'templates' / 'base.html').read_text(encoding='utf-8')
STYLE = (ROOT / 'static' / 'css' / 'style.css').read_text(encoding='utf-8')


class MobileSearchTests(unittest.TestCase):
    def test_mobile_search_has_compact_trigger_and_full_screen_dialog(self):
        self.assertIn('id="mobileSearchToggle"', BASE)
        self.assertIn('id="mobileSearchOverlay"', BASE)
        self.assertIn('id="mobileSearchInput"', BASE)
        self.assertIn('id="mobileSearchCancel"', BASE)
        self.assertIn('role="dialog"', BASE)
        self.assertIn('aria-modal="true"', BASE)

    def test_mobile_search_is_translated_and_contains_panel_actions(self):
        self.assertIn("_('mobile_search_placeholder')", BASE)
        self.assertIn("_('mobile_search_cancel')", BASE)
        self.assertIn("_('mobile_recently_opened')", BASE)
        self.assertIn("_('recently_opened')", BASE)
        self.assertIn('id="desktopSearchRecentSection"', BASE)
        self.assertIn('id="mobileSearchRecent"', BASE)
        self.assertIn('id="desktopSearchActionsTitle"', BASE)
        self.assertIn('data-mobile-search-route="/"', BASE)
        self.assertIn('data-search-route="/servers"', BASE)
        self.assertIn('data-mobile-search-route="/servers"', BASE)
        self.assertIn('data-mobile-search-route="/users"', BASE)
        self.assertIn('data-mobile-search-route="/settings"', BASE)
        self.assertIn('data-mobile-search-route="/my"', BASE)

    def test_mobile_search_has_open_close_focus_and_escape_behavior(self):
        self.assertIn('mobileSearchToggle.addEventListener', BASE)
        self.assertIn('mobileSearchCancel.addEventListener', BASE)
        self.assertIn("event.key === 'Escape'", BASE)
        self.assertIn('mobileSearchInput.focus()', BASE)
        self.assertIn('mobileSearchToggle.focus()', BASE)

    def test_recent_search_history_is_shared_by_desktop_and_mobile(self):
        self.assertIn("const RECENT_SEARCH_STORAGE_KEY = 'panel-recent-routes'", BASE)
        self.assertIn('recordCurrentRoute()', BASE)
        self.assertIn('renderRecentSearches()', BASE)
        self.assertIn('renderRecentMobileSearch()', BASE)
        self.assertIn('localStorage.getItem(RECENT_SEARCH_STORAGE_KEY)', BASE)
        self.assertIn('localStorage.setItem(RECENT_SEARCH_STORAGE_KEY', BASE)
        self.assertIn('currentPageLabel()', BASE)
        self.assertIn('document.querySelector(\'main h1\')', BASE)
        self.assertIn('data-recent-search-route', BASE)
        self.assertIn('{% from "_ui_icons.html" import ui_icon, ui_icon_json %}', BASE)
        self.assertIn("const actionsTitle = document.getElementById('desktopSearchActionsTitle')", BASE)

    def test_mobile_search_visual_contract_is_compact_and_full_screen(self):
        self.assertIn('.mobile-search-toggle', STYLE)
        self.assertIn('.mobile-search-overlay', STYLE)
        self.assertIn('.mobile-search-overlay[hidden]', STYLE)
        self.assertIn('inset: 0;', STYLE)
        self.assertIn('border-radius: 50%;', STYLE)


if __name__ == '__main__':
    unittest.main()
