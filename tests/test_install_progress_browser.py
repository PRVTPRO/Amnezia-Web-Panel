"""The shared install poller drives the standard protocol progress view."""
import json
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from playwright.sync_api import sync_playwright
from starlette.testclient import TestClient

import app


def test_protocol_install_uses_shared_poller(tmp_path, monkeypatch):
    data = tmp_path / 'data.json'
    data.write_text(json.dumps({
        'servers': [{'name': 'test', 'host': '192.0.2.1', 'protocols': {}}],
        'users': [{'id': 'admin-id', 'username': 'admin', 'role': 'admin',
                   'password_hash': app.hash_password('admin'), 'enabled': True}],
        'user_connections': [], 'settings': {}, 'api_tokens': [],
    }), encoding='utf-8')
    monkeypatch.setattr(app, 'DATA_FILE', str(data))
    with TestClient(app.app) as client:
        assert client.post('/api/auth/login',
                           json={'username': 'admin', 'password': 'admin'}).is_success
        response = client.get('/server/0')
        assert response.is_success
        html = response.text

    polls = []
    errors = []

    def handle(route):
        url = urlsplit(route.request.url)
        if url.path == '/server/0':
            return route.fulfill(content_type='text/html', body=html)
        if url.path.startswith('/static/'):
            file = Path(__file__).resolve().parents[1] / url.path[1:]
            if file.is_file():
                return route.fulfill(path=file)
        if url.path == '/api/servers/0/protocol/install/op':
            offset = parse_qs(url.query).get('offset', ['0'])[0]
            polls.append(offset)
            if offset == '0':
                return route.fulfill(json={
                    'flow': 'protocol', 'state': 'running', 'step': 1, 'total': 10,
                    'percent': 10, 'stage': 'build', 'next_offset': 1,
                    'lines': [{'ts': '12:00', 'stage': 'build', 'text': 'line one'}]})
            return route.fulfill(json={
                'flow': 'protocol', 'state': 'failed', 'step': 2, 'total': 10,
                'percent': 20, 'stage': 'error', 'next_offset': 2,
                'error': {'message': 'test'}, 'lines': [
                    {'ts': '12:01', 'stage': 'error', 'text': 'line two'}]})
        return route.fulfill(json={})

    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        try:
            page = browser.new_page(service_workers='block')
            page.on('pageerror', lambda exc: errors.append(str(exc)))
            page.route('**/*', handle)
            page.set_default_timeout(6000)
            page.goto('https://example.com/server/0')
            page.evaluate("renderInstallOpProgress('op', 'protocol')")
            page.wait_for_function(
                "document.querySelector('#installStage').textContent.includes('test')")
            assert polls == ['0', '1']
            assert 'line one' in page.inner_text('#installLog')
            assert 'line two' in page.inner_text('#installLog')
            assert page.get_attribute('#installProgressFill', 'style').find('width: 100%') >= 0
            assert 'test' in page.inner_text('#installStage')
            assert not errors, errors
        finally:
            browser.close()
