"""Page headers use the same highlighted card surface as the Servers page."""
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
STYLE = (ROOT / "static" / "css" / "style.css").read_text(encoding="utf-8")


class PageHeaderSurfaceTests(unittest.TestCase):
    def test_users_header_is_a_card_with_search_and_actions(self):
        template = (ROOT / "templates" / "users.html").read_text(encoding="utf-8")
        self.assertIn(
            'class="card page-header page-header--card page-header--with-search users-page-header"',
            template,
        )

    def test_settings_header_is_a_card(self):
        template = (ROOT / "templates" / "settings.html").read_text(encoding="utf-8")
        self.assertIn(
            'class="card page-header page-header--card settings-page-header"',
            template,
        )

    def test_my_connections_header_is_a_card(self):
        template = (ROOT / "templates" / "my_connections.html").read_text(encoding="utf-8")
        self.assertIn(
            'class="card page-header page-header--card my-connections-page-header"',
            template,
        )

    def test_requested_page_headers_share_servers_surface_tokens(self):
        for selector in (
            ".page--users .users-page-header,",
            ".page--settings .settings-page-header,",
            ".page--my-connections .my-connections-page-header",
        ):
            self.assertIn(selector, STYLE)
        for declaration in (
            "background: var(--bg-card);",
            "border: 1px solid var(--border-color);",
            "border-radius: var(--radius-lg);",
            "box-shadow: var(--shadow-card);",
        ):
            self.assertIn(declaration, STYLE)


if __name__ == "__main__":
    unittest.main()
