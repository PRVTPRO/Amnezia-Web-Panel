"""Quiet variants A/C: language picker and shared server management modal."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _lang_modal(name):
    text = (ROOT / 'templates' / name).read_text(encoding='utf-8')
    start = text.index('<div class="modal-backdrop" id="langModal">')
    end = text.index('    <script>', start) if name == 'base.html' else text.index('    {% if telegram_webapp_auth_enabled %}', start)
    return text[start:end]


def test_language_modal_uses_quiet_decision_variant():
    for name in ('base.html', 'login.html'):
        block = _lang_modal(name)
        assert 'modal--decision' in block
        assert 'role="dialog"' in block and 'aria-modal="true"' in block
        assert 'aria-labelledby="langModalTitle"' in block
        assert 'id="langModalTitle"' in block
        assert 'style="' not in block
        for flag in ('🇺🇸', '🇷🇺', '🇫🇷', '🇨🇳', '🇮🇷'):
            assert flag not in block, (name, flag)
        assert 'class="lang-list"' in block
        assert '{% for l_code, l_key in langs %}' in block
        assert 'class="lang-option' in block
        assert block.count('<svg class="lang-check"') == 1
    base = (ROOT / 'templates' / 'base.html').read_text(encoding='utf-8')
    login = (ROOT / 'templates' / 'login.html').read_text(encoding='utf-8')
    assert '.lang-check {' not in base
    assert '.lang-check {' not in login


def test_server_management_modal_uses_quiet_form_variant():
    block = (ROOT / 'templates' / '_server_management_modal.html').read_text(encoding='utf-8')
    assert 'class="modal modal--form"' in block
    assert 'role="dialog"' in block and 'aria-modal="true"' in block
    assert 'aria-labelledby="serverManagementTitle"' in block
    assert 'style="' not in block
    assert "ui_icon('settings', 16)" in block


def test_quiet_variants_are_token_based_and_shared():
    css = (ROOT / 'static' / 'css' / 'style.css').read_text(encoding='utf-8')
    for selector in ('.modal.modal--form', '.modal.modal--decision',
                     '.modal--form .btn-primary', '.modal--decision .btn-primary',
                     '.lang-list', '.lang-option', '.lang-check',
                     '.modal--form .sm-action', '.modal--form .form-input'):
        assert selector in css, selector
    assert 'background: var(--text-primary)' in css
    assert 'text-transform: uppercase' not in css.split('.modal--form .sm-field-label', 1)[1].split('}', 1)[0]
