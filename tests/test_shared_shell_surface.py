"""All authenticated pages use one shared header/sidebar surface contract."""
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
STYLE = (ROOT / 'static' / 'css' / 'style.css').read_text(encoding='utf-8')


class SharedShellSurfaceTests(unittest.TestCase):
    def test_shell_surface_is_global_for_the_authenticated_app_container(self):
        selector = 'body:has(.app-container) .app-header,\nbody:has(.app-container) .app-sidebar {'
        self.assertIn(selector, STYLE)
        rules = STYLE.split(selector, 1)[1].split('}', 1)[0]
        self.assertIn('background: var(--bg-card);', rules)
        self.assertIn('border: 1px solid var(--border-color);', rules)
        self.assertIn('border-radius: var(--radius-lg);', rules)
        self.assertIn('box-shadow: var(--shadow-card);', rules)

    def test_no_page_specific_shell_surface_variants_remain(self):
        self.assertNotIn('body:has(main.page--server-detail) .app-header', STYLE)
        self.assertNotIn('body:has(main.page--servers) .app-header', STYLE)
        self.assertNotIn('body:has(main.page--overview) .app-header', STYLE)


if __name__ == '__main__':
    unittest.main()