import json
import unittest
from pathlib import Path

import app as panel


ROOT = Path(__file__).resolve().parents[1]
LOCALES = ('en', 'fa', 'fr', 'ru', 'zh')


class ChristmasModeContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.settings_template = (ROOT / 'templates' / 'settings.html').read_text(encoding='utf-8')
        cls.base_template = (ROOT / 'templates' / 'base.html').read_text(encoding='utf-8')
        cls.script = (ROOT / 'static' / 'js' / 'christmas.js').read_text(encoding='utf-8')
        cls.css = (ROOT / 'static' / 'css' / 'style.css').read_text(encoding='utf-8')

    def test_settings_model_has_a_persisted_christmas_mode(self):
        request = panel.SaveSettingsRequest(
            appearance=panel.AppearanceSettings(),
            sync=panel.SyncSettings(),
            captcha=panel.CaptchaSettings(),
            telegram=panel.TelegramSettings(),
            ssl=panel.SSLSettings(),
            christmas=panel.ChristmasSettings(enabled=True),
        )
        self.assertTrue(request.christmas.enabled)

    def test_new_install_defaults_christmas_mode_to_enabled(self):
        source = (ROOT / 'app.py').read_text(encoding='utf-8')
        self.assertIn("settings.setdefault('christmas', {'enabled': True})", source)
        self.assertIn("enabled: bool = True", source)

    def test_settings_and_base_wire_the_global_mode(self):
        self.assertIn('id="settings-christmas"', self.settings_template)
        self.assertIn('id="christmas_enabled"', self.settings_template)
        self.assertIn('christmas', self.settings_template)
        self.assertIn('/static/js/christmas.js?v={{ static_v }}', self.base_template)
        self.assertIn('holiday_settings', self.base_template)
        self.assertIn('christmasMode', self.script)

    def test_base_renders_with_and_without_holiday_context(self):
        from jinja2 import Environment, FileSystemLoader
        env = Environment(loader=FileSystemLoader(ROOT / 'templates'), autoescape=True)
        template = env.get_template('base.html')
        for context, expected in (({}, 'off'), ({'holiday_settings': {'enabled': False}}, 'off'),
                                  ({'holiday_settings': {'enabled': True}}, 'on')):
            with self.subTest(context=context):
                html = template.render(_=str, site_settings={}, current_user=None, **context)
                self.assertIn(f'dataset.christmasMode = "{expected}";', html)

    def test_settings_save_payload_contains_christmas_settings(self):
        self.assertIn('const christmas = {', self.settings_template)
        self.assertIn('JSON.stringify({ appearance, christmas, sync', self.settings_template)

    def test_snow_script_is_decorative_and_respects_reduced_motion(self):
        self.assertIn("setAttribute('aria-hidden', 'true')", self.script)
        self.assertIn('prefers-reduced-motion', self.script)
        self.assertIn('christmas-snow', self.script)
        self.assertIn('@keyframes christmas-snowfall', self.css)
        self.assertIn('pointer-events: none', self.css)

    def test_christmas_labels_exist_in_every_shipped_locale(self):
        required = {
            'christmas_title', 'christmas_enabled', 'christmas_description',
            'christmas_snow_description',
        }
        for locale in LOCALES:
            with self.subTest(locale=locale):
                catalog = json.loads((ROOT / 'translations' / f'{locale}.json').read_text(encoding='utf-8'))
                self.assertTrue(required.issubset(catalog))


if __name__ == '__main__':
    unittest.main()
