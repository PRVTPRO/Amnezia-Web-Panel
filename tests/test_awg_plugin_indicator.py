"""Заголовочный индикатор плагинов: зелёный = актуальны, красный = есть обновления."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class AwgPluginIndicatorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = (ROOT / 'templates/server.html').read_text(encoding='utf-8')

    def test_ok_state_is_green_like_the_neighbours(self):
        self.assertIn(
            '.awg-plugin-btn.is-ok .awg-plugin-dot { background: var(--success); }',
            self.source,
        )

    def test_update_state_is_red(self):
        self.assertIn(
            '.awg-plugin-btn.is-update { border-color: var(--danger-border); '
            'background: var(--danger-bg); color: var(--danger); }',
            self.source,
        )
        self.assertIn(
            '.awg-plugin-btn.is-update .awg-plugin-dot { background: var(--danger);',
            self.source,
        )


if __name__ == '__main__':
    unittest.main()
