"""Design-system regression guards (accessibility, icons, i18n, type scale)."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEMPLATES = ROOT / 'templates'
STYLE = (ROOT / 'static' / 'css' / 'style.css').read_text(encoding='utf-8')


def relative_luminance(color):
    # WCAG relative luminance of an opaque sRGB hex token.
    def linear(channel):
        value = channel / 255
        return value / 12.92 if value <= 0.04045 else ((value + 0.055) / 1.055) ** 2.4

    r, g, b = map(linear, bytes.fromhex(color))
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


class TestDesignSystem(unittest.TestCase):
    def test_global_focus_visible_outline(self):
        self.assertRegex(STYLE, r':focus-visible\s*\{[^}]*outline:\s*2px solid var\(--accent\)')

    def test_global_reduced_motion(self):
        blocks = STYLE.split('@media (prefers-reduced-motion: reduce)')
        self.assertGreaterEqual(len(blocks), 2, 'expected a global reduced-motion block')
        self.assertIn('animation-duration: 0.01ms !important', STYLE)
        self.assertIn('transition-duration: 0.01ms !important', STYLE)

    def test_muted_text_passes_aa_contrast(self):
        for theme in (':root', '[data-theme="light"]'):
            block = STYLE.split(theme, 1)[1].split('}', 1)[0]
            colors = dict(re.findall(r'(--[\w-]+):\s*#([\da-fA-F]{6});', block))
            for text in ('--text-muted', '--text-secondary'):
                for surface in ('--bg-primary', '--bg-secondary', '--bg-card'):
                    with self.subTest(theme=theme, text=text, surface=surface):
                        dark, light = sorted(relative_luminance(colors[key])
                                             for key in (text, surface))
                        self.assertGreaterEqual((light + 0.05) / (dark + 0.05), 4.5)

    def test_tabbar_and_section_icons_use_svg_not_emoji(self):
        for name in ('base.html', 'index.html', 'users.html', 'my_connections.html', 'settings.html'):
            src = (TEMPLATES / name).read_text(encoding='utf-8')
            self.assertNotRegex(
                src,
                r'class="tab-icon"[^>]*>\s*[^<]{1,4}\s*<',
                f'{name}: tab-icon must wrap an SVG, not an emoji',
            )
            self.assertNotRegex(
                src,
                r'class="icon">\s*[^<]{1,4}\s*<',
                f'{name}: section icon must wrap an SVG, not an emoji',
            )

    def test_icon_constants_defined(self):
        base = (TEMPLATES / 'base.html').read_text(encoding='utf-8')
        for key in (
            'ICON_SERVERS', 'ICON_USERS', 'ICON_SETTINGS', 'ICON_LINK',
            'ICON_FILE', 'ICON_PLUS', 'ICON_POWER', 'ICON_SHARE', 'ICON_LOCK',
            'ICON_GLOBE', 'ICON_KEY', 'ICON_INFO', 'ICON_REFRESH', 'ICON_COPY',
            'ICON_DOWNLOAD', 'ICON_UPLOAD', 'ICON_DOCS', 'ICON_CHECK', 'ICON_X',
        ):
            self.assertIn(f'window.{key}', base, f'missing {key}')

    def test_no_hardcoded_russian_or_telemt_labels(self):
        for name in ('users.html', 'server.html'):
            src = (TEMPLATES / name).read_text(encoding='utf-8')
            self.assertNotIn('Без срока', src)
            self.assertNotIn('Secret (Hex 32 chars)', src)
            self.assertNotIn('Max TCP Conns', src)
            self.assertNotIn('Quota (Bytes)', src)
            self.assertNotIn('Max Unique IPs', src)

    def test_translation_keys_added(self):
        import json
        for lang in ('en', 'ru'):
            d = json.loads((ROOT / 'translations' / f'{lang}.json').read_text(encoding='utf-8'))
            for key in (
                'no_expiry', 'telemt_secret_label', 'telemt_ad_tag_label',
                'telemt_max_conns_label', 'telemt_quota_label',
                'telemt_max_ips_label', 'telemt_expiry_label', 'optional',
            ):
                self.assertIn(key, d, f'{lang}.json missing {key}')

    def test_type_scale_tokens_defined(self):
        self.assertIn('--text-xs:', STYLE)
        self.assertIn('--text-sm:', STYLE)
        self.assertIn('--text-base:', STYLE)
        self.assertIn('--text-lg:', STYLE)
        self.assertIn('--text-xl:', STYLE)
        self.assertIn('--text-2xl:', STYLE)

    def test_tabular_numerics_on_metrics(self):
        self.assertRegex(STYLE, r'\.client-meta[^}]*font-variant-numeric:\s*tabular-nums')
        self.assertRegex(STYLE, r'\.ping-ms[^}]*font-variant-numeric:\s*tabular-nums')

    def test_settings_has_section_nav(self):
        settings = (TEMPLATES / 'settings.html').read_text(encoding='utf-8')
        self.assertIn('settings-nav', settings)
        self.assertIn('id="settings-appearance"', settings)
        self.assertIn('id="settings-tunnels"', settings)
        self.assertIn('id="settings-ssl"', settings)
        self.assertRegex(STYLE, r'\.settings-nav\s*\{[^}]*position:\s*sticky')

    def test_button_controls_share_one_height_token(self):
        """Every button-like control takes its height from --control-h (issue #465)."""
        self.assertIn('--control-h:', STYLE)
        for selector in (
            '.btn', '.btn-sm', '.btn-icon', '.theme-toggle', '.modal-close',
            '.config-tab', '.qr-format-btn', '.tab',
        ):
            block = re.search(
                rf'(?m)^{re.escape(selector)}\s*\{{([^}}]*)\}}', STYLE
            )
            self.assertIsNotNone(block, f'missing {selector} rule')
            self.assertIn(
                'var(--control-h)', block.group(1),
                f'{selector} does not use --control-h',
            )
        self.assertRegex(
            STYLE,
            r'\.seg-group label\.seg-btn\s*\{[^}]*height:\s*var\(--control-h\)',
        )
        # .btn may wrap long labels (white-space: normal) and must grow, not clip.
        self.assertRegex(
            STYLE, r'(?m)^\.btn\s*\{[^}]*min-height:\s*var\(--control-h\)'
        )
        self.assertNotRegex(STYLE, r'(?m)^\.btn\s*\{[^}]*\bheight:\s*\d+px')


if __name__ == '__main__':
    unittest.main()
