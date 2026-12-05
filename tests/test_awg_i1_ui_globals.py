"""Регрессии блока I1: неопределённые функции и расхождение локалей.

Основание — инцидент 2026-11-20 (`uiIcon is not defined` на проде):
`node --check` и pytest по шаблону ловят синтаксис и разметку, но не
вызов необъявленного глобала. Тест рендерит реальную страницу сервера
и проверяет, что каждая функция I1-блока объявлена на этой же странице.
Отдельно сверяются ключи `awg_i1_*` во всех пяти локалях.
"""
import json
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import app
from managers.awg_junk import DOMAIN_POOLS, parse_i1
from managers.awg_manager import generate_awg_params
from starlette.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / 'templates' / 'server.html'
TRANSLATIONS = ROOT / 'translations'
LOCALES = ('en', 'fa', 'fr', 'ru', 'zh')

# Любая функция, в имени которой есть I1: awgI1El, previewAwgI1, ...
I1_CALL_RE = re.compile(r'\b([A-Za-z_$][\w$]*I1[\w$]*)\s*\(')
DEFINITION_RES = (
    re.compile(r'\bfunction\s+([A-Za-z_$][\w$]*I1[\w$]*)\s*\('),
    re.compile(r'\b(?:const|let|var)\s+([A-Za-z_$][\w$]*I1[\w$]*)\s*='),
    re.compile(r'\b([A-Za-z_$][\w$]*I1[\w$]*)\s*=\s*function'),
)
USED_KEY_RE = re.compile(r"_\(\s*'(awg_i1_[a-z0-9_]+)'\s*\)")


def _strip_js_comments(source):
    source = re.sub(r'/\*.*?\*/', '', source, flags=re.S)
    lines = []
    for line in source.splitlines():
        idx = line.find('//')
        lines.append(line if idx < 0 else line[:idx])
    return '\n'.join(lines)


class AwgI1JsGlobalsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        data_file = Path(cls.tmp.name) / 'data.json'
        seed = {
            'servers': [{'name': 'TEST', 'host': '192.0.2.1', 'protocols': {}}],
            'users': [{'id': 'admin-id', 'username': 'admin',
                       'password_hash': app.hash_password('admin'),
                       'role': 'admin', 'enabled': True}],
            'user_connections': [], 'settings': {}, 'api_tokens': [],
        }
        data_file.write_text(json.dumps(seed), encoding='utf-8')
        with patch.object(app, 'DATA_FILE', str(data_file)):
            with TestClient(app.app) as client:
                login = client.post('/api/auth/login',
                                    json={'username': 'admin', 'password': 'admin',
                                          'captcha': None})
                assert login.status_code == 200, login.text
                page = client.get('/server/0')
                assert page.status_code == 200, page.text
                cls.html = page.text

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_every_i1_function_is_defined_on_the_page(self):
        code = _strip_js_comments(self.html)
        called = set(I1_CALL_RE.findall(code))
        defined = set()
        for pattern in DEFINITION_RES:
            defined.update(pattern.findall(code))
        undefined = sorted(called - defined)
        self.assertEqual(undefined, [],
                         f'вызовы без объявления на странице: {undefined}')

    def test_inline_handlers_reference_declared_functions(self):
        source = TEMPLATE.read_text(encoding='utf-8')
        handlers = set(re.findall(r'on(?:click|change|input)="([A-Za-z_$][\w$]*)\(',
                                  source))
        handlers = {name for name in handlers if 'I1' in name}
        self.assertTrue(handlers, 'в шаблоне нет I1-обработчиков')
        code = _strip_js_comments(source)
        defined = set()
        for pattern in DEFINITION_RES:
            defined.update(pattern.findall(code))
        self.assertEqual(sorted(handlers - defined), [],
                         'inline-обработчик I1 зовёт необъявленную функцию')


class AwgI1LocaleParityTests(unittest.TestCase):
    def _keys(self, locale):
        data = json.loads((TRANSLATIONS / f'{locale}.json').read_text(encoding='utf-8'))
        return {key for key in data if key.startswith('awg_i1_')}

    def test_all_locales_have_the_same_i1_keys(self):
        per_locale = {locale: self._keys(locale) for locale in LOCALES}
        union = set().union(*per_locale.values())
        self.assertTrue(union, 'ключи awg_i1_* не найдены')
        for locale, keys in per_locale.items():
            self.assertEqual(sorted(union - keys), [],
                             f'{locale}.json: нет ключей awg_i1_*')

    def test_template_keys_exist_in_every_locale(self):
        used = set(USED_KEY_RE.findall(TEMPLATE.read_text(encoding='utf-8')))
        self.assertTrue(used, 'шаблон не использует I1-ключи')
        for locale in LOCALES:
            missing = sorted(used - self._keys(locale))
            self.assertEqual(missing, [], f'{locale}.json: {missing}')


class AwgI1PrefillTests(unittest.TestCase):
    """Установка без выбора режима обязана получить валидный I1, не пусто."""

    def test_new_install_generates_a_parseable_packet(self):
        # Те же аргументы, что передаёт install_protocol: AWG 2.0 —
        # use_ranges=True, AWG 3.1 — awg3=True. Legacy AWG special junk
        # не поддерживает и I1 не получает (вне объёма PR-3).
        for kwargs in ({'use_ranges': True}, {'awg3': True}):
            with self.subTest(**kwargs):
                params = generate_awg_params(**kwargs)
                self.assertTrue(params.get('i1'), 'I1 пустой после генерации')
                parsed = parse_i1(params['i1'])
                self.assertIsNotNone(parsed, 'сгенерированный I1 не разбирается')
                self.assertIn(parsed['domain'], DOMAIN_POOLS)
                self.assertTrue(parsed['in_pool'], 'адрес вне пула домена')
                self.assertFalse(parsed['default'],
                                 'новый I1 совпал с общим дефолтом клиента')

    def test_empty_domain_means_random_not_empty_value(self):
        for _ in range(10):
            params = generate_awg_params(awg3=True, i1_domain=None, i1_pool=None)
            self.assertIsNotNone(parse_i1(params['i1']))


class AwgI1RoutesTests(unittest.TestCase):
    def test_i1_routes_are_registered(self):
        paths = {getattr(route, 'path', '') for route in app.app.routes}
        self.assertIn('/api/awg/i1/catalog', paths)
        self.assertIn('/api/awg/i1/preview', paths)


if __name__ == '__main__':
    unittest.main()
