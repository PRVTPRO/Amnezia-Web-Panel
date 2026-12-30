"""UI-гейтинг роли support: серверный рендер, capabilities, локали и инварианты.

Проверки отвечают на вопросы ТЗ §5:
* support получает read-only capabilities и баннер с иконкой shield;
* статические write-контролы на privileged-страницах скрыты или disabled
  с aria-disabled/is-read-only/локализованным title;
* admin-вид не меняется, а self-service `/my` гейтится отдельным флагом;
* пять локалей имеют полный паритет новых литеральных ключей;
* в новой разметке нет inline-стилей и незарегистрированных иконок.
"""
import json
import os
import re
import shutil
import tempfile
import unittest
from html.parser import HTMLParser
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

import app as panel
from translation_keys import collect_used, missing

ROOT = Path(__file__).resolve().parents[1]
LOCALES = ('en', 'ru', 'fr', 'fa', 'zh')
NEW_KEYS = (
    'support_read_only_badge',
    'support_read_only_banner',
    'support_read_only_action',
    'support_read_only_toast',
    'support_read_only_self_service',
)


class _TagCollector(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tags = []

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, {name: value for name, value in attrs}))

    handle_startendtag = handle_starttag


class _TagSnapshot:
    def __init__(self, html):
        parser = _TagCollector()
        parser.feed(html)
        self.tags = parser.tags

    def by_id(self, element_id):
        for tag, attrs in self.tags:
            if attrs.get('id') == element_id:
                return tag, attrs
        return None

    def buttons_with_onclick(self, handler):
        found = []
        for tag, attrs in self.tags:
            if tag != 'button':
                continue
            onclick = attrs.get('onclick', '')
            if re.search(r'\b%s\s*\(' % re.escape(handler), onclick):
                found.append(attrs)
        return found


def _attr_true(attrs, name):
    return name in attrs


def _is_hidden(attrs):
    classes = set((attrs.get('class') or '').split())
    return _attr_true(attrs, 'hidden') or 'hidden' in classes


def _is_gated(attrs):
    return _is_hidden(attrs) or _attr_true(attrs, 'disabled')


def _is_disabled_with_reason(attrs):
    classes = set((attrs.get('class') or '').split())
    return (
        _attr_true(attrs, 'disabled')
        and attrs.get('aria-disabled') == 'true'
        and 'is-read-only' in classes
        and bool((attrs.get('title') or '').strip())
    )


class SupportUiRenderFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.data_file = Path(cls.tmp.name) / 'data.json'
        seed = {
            'servers': [{
                'name': 'TEST', 'host': '192.0.2.1', 'ssh_port': 22,
                'username': 'root', 'uid': 'test-node',
                'protocols': {
                    'awg3': {
                        'installed': True, 'container_running': True,
                        'port': 51820, 'clients_count': 1,
                    },
                },
            }],
            'users': [
                {'id': 'admin-id', 'username': 'admin',
                 'password_hash': panel.hash_password('admin'),
                 'role': 'admin', 'enabled': True},
                {'id': 'support-id', 'username': 'support',
                 'password_hash': panel.hash_password('support'),
                 'role': 'support', 'enabled': True},
                {'id': 'user-id', 'username': 'user',
                 'password_hash': panel.hash_password('user'),
                 'role': 'user', 'enabled': True},
            ],
            'user_connections': [{
                'id': 'conn-1', 'user_id': 'user-id', 'server_id': 0,
                'protocol': 'awg3', 'client_id': 'client-1',
                'created_by': 'self_service', 'name': 'My laptop',
            }],
            'settings': {}, 'api_tokens': [],
        }
        cls.data_file.write_text(json.dumps(seed), encoding='utf-8')
        cls.patch_data = mock.patch.object(panel, 'DATA_FILE', str(cls.data_file))
        cls.patch_data.start()
        cls.patch_monitor = mock.patch.object(panel, '_conn_monitor_started', True)
        cls.patch_monitor.start()

    @classmethod
    def tearDownClass(cls):
        cls.patch_monitor.stop()
        cls.patch_data.stop()
        cls.tmp.cleanup()

    @classmethod
    def fetch(cls, username, path, lang='en'):
        with TestClient(panel.app, base_url='https://panel.test',
                        raise_server_exceptions=False) as client:
            login = client.post('/api/auth/login', json={
                'username': username, 'password': username, 'captcha': None,
            })
            if login.status_code != 200:
                raise AssertionError(login.text)
            client.cookies.set('lang', lang)
            return client.get(path)

    @classmethod
    def page(cls, username, path, lang='en'):
        response = cls.fetch(username, path, lang=lang)
        if response.status_code != 200:
            raise AssertionError(response.text[:300])
        return response.text


class SupportCapabilitiesAndBannerTests(SupportUiRenderFixture):
    def _capabilities(self, html):
        match = re.search(r'window\.PANEL_CAPABILITIES\s*=\s*(\{.*?\});', html, re.S)
        self.assertIsNotNone(match, 'base.html must emit PANEL_CAPABILITIES JSON')
        return json.loads(match.group(1))

    def test_support_capabilities_are_read_only(self):
        html = self.page('support', '/server/0')
        caps = self._capabilities(html)
        self.assertIs(caps['can_write'], False)
        self.assertEqual(caps['role'], 'support')
        self.assertIs(caps['can_self_service_write'], False)
        self.assertIn('supportReadOnlyBanner', html)

    def test_admin_capabilities_stay_writable(self):
        html = self.page('admin', '/server/0')
        caps = self._capabilities(html)
        self.assertIs(caps['can_write'], True)
        self.assertEqual(caps['role'], 'admin')
        self.assertIs(caps['can_self_service_write'], True)
        self.assertNotIn('id="supportReadOnlyBanner"', html)

    def test_support_sees_shield_banner_in_rendered_page(self):
        html = self.page('support', '/users')
        en = json.loads((ROOT / 'translations' / 'en.json').read_text(encoding='utf-8'))
        self.assertIn(en['support_read_only_badge'], html)
        self.assertIn(en['support_read_only_banner'], html)
        banner = re.search(
            r'<div[^>]*id="supportReadOnlyBanner"[^>]*>(.*?)</div>', html, re.S)
        self.assertIsNotNone(banner)
        block = banner.group(1)
        self.assertIn('ui-icon', block)
        self.assertIn('<svg', block)
        # Иконка именно shield из реестра _ui_icons.html, не самодельный SVG.
        icons = (ROOT / 'templates' / '_ui_icons.html').read_text(encoding='utf-8')
        shield = re.search(r"'shield':\s*'([^']+)'", icons).group(1)
        self.assertIn(shield.split('"')[0], block)
        self.assertNotIn('style=', banner.group(0))

    def test_user_can_self_service_write_but_no_admin_write(self):
        html = self.page('user', '/my')
        caps = self._capabilities(html)
        self.assertIs(caps['can_write'], False)
        self.assertEqual(caps['role'], 'user')
        self.assertIs(caps['can_self_service_write'], True)


class StaticWriteControlsMatrixTests(SupportUiRenderFixture):
    def test_settings_direct_get_has_no_enabled_write_controls(self):
        support = _TagSnapshot(self.page('support', '/settings'))
        admin = _TagSnapshot(self.page('admin', '/settings'))
        for element_id in ('saveBtn', 'restoreBtn', 'subSaveBtn', 'subPushBtn'):
            found = support.by_id(element_id)
            self.assertIsNotNone(found, element_id)
            self.assertTrue(_is_gated(found[1]), f'{element_id} must be gated for support')
            self.assertTrue(
                _is_disabled_with_reason(found[1]),
                f'{element_id} must carry disabled/aria-disabled/is-read-only/title')
        # Поля форм настроек недоступны для ввода.
        for element_id in ('captcha_enabled', 'tg_token', 'mail_host', 'ssl_enabled',
                           'pa_domain', 'autoBackupEnabled', 'ss_enabled',
                           'cb_enabled', 'sub_enabled', 'subName'):
            found = support.by_id(element_id)
            self.assertIsNotNone(found, element_id)
            self.assertTrue(_is_gated(found[1]), f'{element_id} must be gated')
        # Токены и восстановление — админские секретные действия.
        restore = support.by_id('restoreBtn')[1]
        self.assertTrue(_is_gated(restore))
        # Admin не потерял управление.
        for element_id in ('saveBtn', 'restoreBtn', 'subSaveBtn'):
            self.assertFalse(
                _is_gated(admin.by_id(element_id)[1]),
                f'admin {element_id} must stay enabled')
        self.assertFalse(_is_gated(admin.by_id('captcha_enabled')[1]))
        # Разрешённые read-only действия не отключаются: проверка токена
        # Cheburcheck (SUPPORT_READ_POST), смена темы/языка, поиск и пагинация.
        self.assertFalse(_is_gated(support.by_id('cb_token_check_btn')[1]))
        self.assertFalse(_is_gated(support.by_id('themeToggle')[1]))

    def test_server_page_gates_marketplace_install_and_config_controls(self):
        support = _TagSnapshot(self.page('support', '/server/0'))
        admin = _TagSnapshot(self.page('admin', '/server/0'))
        for element_id in ('marketplaceBtn', 'awg3-install-btn', 'installBtn',
                           'awgSaveBtn', 'proxySettingsSaveBtn', 'backupProto',
                           'createBackupBtn', 'uploadBackupBtn', 'saveConnConfigBtn',
                           'rknblock-toggle-btn'):
            found = support.by_id(element_id)
            self.assertIsNotNone(found, f'support misses {element_id}')
            self.assertTrue(_is_gated(found[1]), f'{element_id} must be gated')
        self.assertTrue(_is_disabled_with_reason(support.by_id('awg3-install-btn')[1]))
        # Статическая кнопка marketplace в исходнике не disabled (регрессия #353);
        # для support её гейтит рендер.
        self.assertFalse(_is_gated(admin.by_id('marketplaceBtn')[1]))
        self.assertFalse(_is_gated(admin.by_id('installBtn')[1]))
        for handler in ('installRknBlock', 'installWarp', 'toggleSmartRoute',
                        'saveRknOptions'):
            buttons = support.buttons_with_onclick(handler)
            self.assertTrue(buttons, f'no static buttons with {handler}')
            for attrs in buttons:
                self.assertTrue(_is_gated(attrs), f'{handler} must be gated: {attrs}')
        # Read-only просмотр конфигурации остаётся доступным.
        config_text = support.by_id('configText')
        self.assertIsNotNone(config_text)
        self.assertFalse(_is_gated(config_text[1]))
        for read_handler in ('openIpSettings', 'toggleServerStats'):
            show_buttons = support.buttons_with_onclick(read_handler)
            self.assertTrue(show_buttons, read_handler)
            self.assertTrue(any(not _is_gated(attrs) for attrs in show_buttons),
                            read_handler)

    def test_index_page_hides_server_mutations_for_support(self):
        support = _TagSnapshot(self.page('support', '/servers'))
        admin = _TagSnapshot(self.page('admin', '/servers'))
        edit = support.buttons_with_onclick('openEditServer')
        self.assertTrue(edit)
        self.assertTrue(all(_is_gated(attrs) for attrs in edit))
        move = [attrs for tag, attrs in support.tags
                if tag == 'button' and 'server-drag-handle' in (attrs.get('class') or '')]
        self.assertEqual(len(move), 1)
        self.assertTrue(all(_is_gated(attrs) for attrs in move))
        self.assertTrue(admin.buttons_with_onclick('openEditServer'))
        self.assertFalse(_is_gated(admin.buttons_with_onclick('openEditServer')[0]))
        admin_move = [attrs for tag, attrs in admin.tags
                      if tag == 'button' and 'server-drag-handle' in (attrs.get('class') or '')]
        self.assertEqual(len(admin_move), 1)
        self.assertFalse(_is_gated(admin_move[0]))
        # Модалка редактирования остаётся в DOM, но её submit закрыт.
        # Модалка добавления сервера не рендерится support (admin-only разметка).
        found = support.by_id('editServerBtn')
        self.assertIsNotNone(found)
        self.assertTrue(_is_gated(found[1]))
        add_server = support.by_id('addServerBtn')
        if add_server is not None:
            self.assertTrue(_is_gated(add_server[1]))

    def test_users_page_gates_static_modals_and_actions(self):
        support = _TagSnapshot(self.page('support', '/users'))
        admin = _TagSnapshot(self.page('admin', '/users'))
        for element_id in ('addUserBtn', 'saveEditBtn', 'ucAddBtn', 'saveShareBtn',
                           'mailSendBtn', 'resetTrafficBtn'):
            found = support.by_id(element_id)
            self.assertIsNotNone(found, element_id)
            self.assertTrue(_is_gated(found[1]), f'{element_id} must be gated')
        # Read-пагинация и поиск остаются доступны support.
        self.assertFalse(_is_gated(support.by_id('prevPage')[1]))
        self.assertFalse(_is_gated(support.by_id('userSearch')[1]))
        self.assertFalse(_is_gated(admin.by_id('saveEditBtn')[1]))

    def test_my_page_support_has_no_create_or_delete_controls(self):
        support_html = self.page('support', '/my')
        support = _TagSnapshot(support_html)
        create_buttons = [
            attrs for tag, attrs in support.tags
            if tag == 'button' and 'openCreateConnectionModal' in (attrs.get('onclick') or '')
        ]
        self.assertTrue(create_buttons)
        for attrs in create_buttons:
            self.assertTrue(_is_gated(attrs), f'support /my create is enabled: {attrs}')
        self.assertIn('cannot create or delete', support_html.lower())
        self.assertIn('id="supportReadOnlySelfServiceNote"', support_html)
        support_buttons = [
            attrs for tag, attrs in support.tags
            if tag == 'button' and 'openCreateConnectionModal' in (attrs.get('onclick') or '')
        ]
        self.assertEqual(support_buttons[0].get('aria-describedby'),
                         'supportReadOnlySelfServiceNote')
        self.assertEqual(support_buttons[0].get('data-self-service-action'), 'create')
        self.assertIsNotNone(support.by_id('supportReadOnlySelfServiceNote'))
        # Admin и user сохраняют self-service кнопки и прежний DOM без висячих
        # ссылок на отсутствующее пояснение support.
        for username in ('admin', 'user'):
            html = self.page(username, '/my')
            snapshot = _TagSnapshot(html)
            buttons = [
                attrs for tag, attrs in snapshot.tags
                if tag == 'button' and 'openCreateConnectionModal' in (attrs.get('onclick') or '')
            ]
            self.assertTrue(buttons, f'{username} lost create connection button')
            self.assertFalse(_is_gated(buttons[0]), f'{username} create unexpectedly gated')
            self.assertNotIn('aria-describedby', buttons[0], username)
            self.assertNotIn('data-self-service-action', buttons[0], username)
            self.assertNotIn('is-read-only', (buttons[0].get('class') or '').split(), username)
            self.assertIsNone(snapshot.by_id('supportReadOnlySelfServiceNote'), username)
            self.assertNotIn('data-self-service-action="delete"', html, username)

    def test_direct_admin_only_pages_stay_forbidden_for_support(self):
        self.assertEqual(self.fetch('support', '/servers/new').status_code, 403)
        self.assertEqual(self.fetch('support', '/server/0/worker').status_code, 403)
        self.assertEqual(self.fetch('admin', '/servers/new').status_code, 200)


class SupportUiI18nAndHygieneTests(unittest.TestCase):
    def _locale(self, name):
        return json.loads(
            (ROOT / 'translations' / f'{name}.json').read_text(encoding='utf-8'))

    def test_new_keys_exist_with_real_translations_in_all_five_locales(self):
        baseline = self._locale('en')
        self.assertTrue(set(NEW_KEYS).issubset(baseline.keys()))
        for name in LOCALES:
            data = self._locale(name)
            for key in NEW_KEYS:
                self.assertIn(key, data, f'{name}.json misses {key}')
                self.assertIsInstance(data[key], str)
                self.assertTrue(data[key].strip(), f'{name}.json empty {key}')
                self.assertNotEqual(data[key], key, f'{name}.json raw key {key}')
        # Кириллица/французский/фарси/китайский — не копия английского.
        for name in ('ru', 'fr', 'fa', 'zh'):
            self.assertNotEqual(self._locale(name)['support_read_only_banner'],
                                baseline['support_read_only_banner'],
                                f'{name}.json must translate the banner, not copy English')
        # Паритет всего множества ключей всех пяти файлов.
        sets = {name: set(self._locale(name)) for name in LOCALES}
        for name in LOCALES:
            self.assertEqual(sets[name], sets['en'], f'{name}.json key set differs')

    def test_literal_calls_present_and_no_dynamic_new_keys(self):
        used = collect_used(ROOT)
        for key in NEW_KEYS:
            self.assertIn(key, used, f'key {key} is not called literally in UI')
        for path in list((ROOT / 'templates').glob('*.html')) + \
                list((ROOT / 'static' / 'js').glob('*.js')):
            text = path.read_text(encoding='utf-8', errors='ignore')
            self.assertNotRegex(
                text,
                r"_\(\s*['\"]support_read_only_['\"]\s*\+",
                f'{path.name}: dynamic key construction is forbidden')
        for name in LOCALES:
            gaps = [key for key in NEW_KEYS if key not in self._locale(name)]
            self.assertEqual(gaps, [])

    def test_missing_new_key_in_one_locale_is_detected(self):
        # Негативный контроль на реальной копии набора: удаляем ключ в одной
        # локали и прогоняем боевую функцию паритета translation_keys.missing.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shutil.copytree(ROOT / 'translations', root / 'translations')
            shutil.copytree(ROOT / 'templates', root / 'templates')
            shutil.copytree(ROOT / 'static' / 'js', root / 'static' / 'js')
            for path in ROOT.glob('*.py'):
                shutil.copy2(path, root / path.name)
            (root / 'managers').mkdir()
            for path in (ROOT / 'managers').glob('*.py'):
                shutil.copy2(path, root / 'managers' / path.name)
            self.assertEqual(missing(root), {},
                             'baseline copy must pass the real parity check')
            locale_file = root / 'translations' / 'ru.json'
            data = json.loads(locale_file.read_text(encoding='utf-8'))
            data.pop('support_read_only_action')
            locale_file.write_text(
                json.dumps(data, ensure_ascii=False, indent=2) + '\n',
                encoding='utf-8',
            )
            gaps = missing(root)
            self.assertIn('ru', gaps)
            self.assertIn('support_read_only_action', gaps['ru'])
            for other in ('en', 'fr', 'fa', 'zh'):
                self.assertNotIn('support_read_only_action', gaps.get(other, []))

    def test_read_only_markup_uses_registered_shield_and_no_new_inline_styles(self):
        base = (ROOT / 'templates' / 'base.html').read_text(encoding='utf-8')
        match = re.search(r'id="supportReadOnlyBanner".*?</div>', base, re.S)
        self.assertIsNotNone(match)
        self.assertNotIn('style=', match.group(0))
        self.assertIn("ui_icon('shield'", base)
        icons = (ROOT / 'templates' / '_ui_icons.html').read_text(encoding='utf-8')
        self.assertIn("'shield':", icons)
        readonly = ROOT / 'templates' / '_read_only.html'
        if readonly.exists():
            src = readonly.read_text(encoding='utf-8')
            self.assertNotIn('style=', src)
            self.assertNotRegex(src, r"ui_icon\('(?!" + 'shield' + r")")
        # Новые иконки вне реестра не добавлены: в _ui_icons нет новых имён.
        names = set(re.findall(r"'([a-z0-9-]+)':\s*'<", icons))
        self.assertIn('shield', names)
        self.assertNotIn('shield-readonly', names)

    def test_js_helpers_and_guard_are_declared_in_base(self):
        base = (ROOT / 'templates' / 'base.html').read_text(encoding='utf-8')
        for marker in ('function applyPanelCapabilities(',
                       'function canAdminWrite(',
                       'function canSelfServiceWrite(',
                       'function panelMutationAllowed(',
                       'PANEL_CAPABILITIES',
                       'applyPanelCapabilities(document)'):
            self.assertIn(marker, base, f'base.html misses {marker}')
        # Никаких inline-стилей для гейтинга в новом JS.
        script = base.split('window.PANEL_CAPABILITIES', 1)[1]
        self.assertNotIn('.style.display', script)
        self.assertNotIn('style=', script)

    def test_hidden_gating_css_is_scoped_to_read_only_context(self):
        css = (ROOT / 'static' / 'css' / 'style.css').read_text(encoding='utf-8')
        self.assertIn('.is-read-only[hidden]', css)
        self.assertRegex(
            css,
            r'\.is-read-only\[hidden\]\s*\{\s*display:\s*none\s*!important;\s*\}',
        )
        # Глобальные правила для [hidden] у всех ролей меняли admin-страницы.
        self.assertNotRegex(
            css,
            r'(?m)^\s*(?:button|input|select|textarea|form)\[hidden\]\b',
        )

    def test_static_helpers_available_in_macro(self):
        # Общий helper/macro должен возвращать атрибуты для disabled-контролов.
        self.assertTrue((ROOT / 'templates' / '_read_only.html').is_file())


if __name__ == '__main__':
    unittest.main()
