"""S6 browser smoke over both HTTP and HTTPS through panel_front.

Checks the real login page with global CAPTCHA enabled, the share CAPTCHA
after five failures, challenge refresh on error, one-use submit, and a clean
browser console.  A real Chromium is required.
"""
import base64
import datetime
import json
import os
import shutil
import socket
import ssl
import tempfile
import threading
import time
import unittest
from unittest import mock

from fastapi.testclient import TestClient

import app as panel
import panel_front

PNG_1X1 = base64.b64decode(
    'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=')
ANSWER = 'AbC72'


class _FakeImage:
    def save(self, target, format=None):
        target.write(PNG_1X1)


class _FakeCaptcha:
    def __init__(self, answer):
        self.characters = answer
        self.image = _FakeImage()


class _FakeGenerator:
    def __init__(self, scale):
        self.scale = scale

    def gen_captcha_image(self, difficult_level=2):
        return _FakeCaptcha(ANSWER)


def _wait_until(predicate, timeout=10.0, step=0.02):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(step)
    return bool(predicate())


def _free_port():
    probe = socket.socket()
    probe.bind(('127.0.0.1', 0))
    port = probe.getsockname()[1]
    probe.close()
    return port


def _make_cert(tmpdir):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, 'panel.example.com')])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder()
            .subject_name(subject).issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=2))
            .add_extension(x509.SubjectAlternativeName([
                x509.DNSName('panel.example.com')]), critical=False)
            .sign(key, hashes.SHA256()))
    cert_file = os.path.join(tmpdir, 'cert.pem')
    key_file = os.path.join(tmpdir, 'key.pem')
    with open(cert_file, 'wb') as handle:
        handle.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(key_file, 'wb') as handle:
        handle.write(key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption()))
    return cert_file, key_file


class _PanelStack:
    """Real panel backend (optionally TLS) behind the real byte-relay front."""

    def __init__(self, data_file, scheme):
        self.data_file = data_file
        self.scheme = scheme
        self.tmp = tempfile.mkdtemp()
        self.patches = []
        self.threads = []

    def __enter__(self):
        import uvicorn
        backend_port = _free_port()
        front_port = _free_port()
        self.front_port = front_port
        ssl_files = None
        if self.scheme == 'https':
            ssl_files = _make_cert(self.tmp)
        kwargs = dict(app=panel.app, host='127.0.0.1', port=backend_port,
                      log_level='warning', lifespan='off', server_header=False,
                      proxy_headers=False)
        if ssl_files:
            kwargs['ssl_certfile'], kwargs['ssl_keyfile'] = ssl_files
        server = uvicorn.Server(uvicorn.Config(**kwargs))
        backend_thread = threading.Thread(target=server.run, daemon=True)
        backend_thread.start()
        if not _wait_until(lambda: server.started):
            raise RuntimeError('backend did not start')
        self.server = server
        self.threads.append(backend_thread)

        access = {'allowlist_enabled': False, 'allowlist': [], 'fleet': [],
                  'domain_only': False, 'domain': '',
                  'backend_tls': self.scheme == 'https'}
        self._start(mock.patch.object(panel_front, 'load_access', return_value=access))
        self._start(mock.patch.object(panel, 'DATA_FILE', self.data_file))
        self._start(mock.patch.object(panel, 'CaptchaGenerator', _FakeGenerator))
        self._start(mock.patch.dict(os.environ, {'PANEL_FRONT': '1'}))
        self._access_original = dict(panel._PANEL_ACCESS)
        panel._PANEL_ACCESS.update({
            'ip_allowlist_enabled': False, 'ip_allowlist': [],
            'domain_only': False, 'allowed_domain': '', 'fleet_ips': []})
        front_thread = threading.Thread(
            target=panel_front.serve,
            kwargs={'host': '127.0.0.1', 'port': front_port,
                    'backend': ('127.0.0.1', backend_port)}, daemon=True)
        front_thread.start()
        self.threads.append(front_thread)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            try:
                with socket.create_connection(('127.0.0.1', front_port), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.02)
        else:
            raise RuntimeError('front did not start')
        return self

    def _start(self, patcher):
        patcher.start()
        self.patches.append(patcher)

    def url(self, path=''):
        return f'{self.scheme}://127.0.0.1:{self.front_port}{path}'

    def __exit__(self, *exc):
        self.server.should_exit = True
        for thread in self.threads:
            thread.join(timeout=3)
        for patcher in reversed(self.patches):
            patcher.stop()
        panel._PANEL_ACCESS.clear()
        panel._PANEL_ACCESS.update(self._access_original)
        shutil.rmtree(self.tmp, ignore_errors=True)


class S6AuthBrowserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            raise unittest.SkipTest('Playwright is not installed')
        cls._pw = sync_playwright().start()
        try:
            cls.browser = cls._pw.chromium.launch(headless=True)
        except Exception as exc:
            cls._pw.stop()
            raise unittest.SkipTest(f'Chromium is not installed: {type(exc).__name__}')

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()
        cls._pw.stop()

    def setUp(self):
        self.tmp_data = tempfile.mkdtemp()
        self.data_file = os.path.join(self.tmp_data, 'data.json')
        data = {
            'servers': [], 'user_connections': [], 'api_tokens': [],
            'settings': {'captcha': {'enabled': True}},
            'users': [
                {'id': 'admin-id', 'username': 'admin',
                 'password_hash': panel.hash_password('admin-secret'),
                 'role': 'admin', 'enabled': True},
                {'id': 'share-id', 'username': 'shareowner',
                 'password_hash': panel.hash_password('other-secret'),
                 'role': 'user', 'enabled': True,
                 'share_enabled': True, 'share_token': 'browser-token',
                 'share_password_hash': panel.hash_password('share-secret'),
                 'share_auth_revision': 0},
            ],
        }
        with open(self.data_file, 'w', encoding='utf-8') as handle:
            json.dump(data, handle)
        try:
            import auth_throttle as throttle_module
            throttle_module.auth_throttle.reset()
        except ImportError:
            pass
        try:
            import client_ip_registry as registry_module
            registry_module.connection_registry.clear()
        except ImportError:
            pass

    def tearDown(self):
        shutil.rmtree(self.tmp_data, ignore_errors=True)

    def _new_page(self):
        context = self.browser.new_context(ignore_https_errors=True)
        self.addCleanup(context.close)
        page = context.new_page()
        errors = []
        page.on('pageerror', lambda exc: errors.append(f'pageerror: {exc}'))
        page.on('console', lambda msg: errors.append(f'console: {msg.text}')
                if msg.type == 'error' and (
                    'ReferenceError' in msg.text
                    or 'TypeError' in msg.text
                    or 'Uncaught' in msg.text) else None)
        return page, errors

    def _smoke_login(self, scheme):
        with _PanelStack(self.data_file, scheme) as stack:
            page, errors = self._new_page()
            page.goto(stack.url('/login'), wait_until='domcontentloaded')
            page.wait_for_selector('#captchaImage')
            page.wait_for_function(
                "() => { const i = document.getElementById('captchaImage');"
                " return i && i.complete && i.naturalWidth > 0; }")
            page.fill('#username', 'admin')
            page.fill('#password', 'admin-secret')
            page.fill('#captcha', ANSWER)
            page.click('#loginBtn')
            page.wait_for_url(
                lambda url: '/login' not in url, timeout=15000)
            self.assertNotIn('/login', page.url)
            self.assertEqual(errors, [])
            page.close()

    def _smoke_share(self, scheme):
        with _PanelStack(self.data_file, scheme) as stack:
            page, errors = self._new_page()
            dialogs = []
            page.on('dialog', lambda dialog: (dialogs.append(dialog.message),
                                              dialog.accept()))
            page.goto(stack.url('/share/browser-token'),
                      wait_until='domcontentloaded')
            page.wait_for_selector('#sharePassword')
            for _ in range(5):
                before = len(dialogs)
                page.fill('#sharePassword', 'wrong')
                page.click('#authBtn')
                deadline = time.monotonic() + 10
                while len(dialogs) == before and time.monotonic() < deadline:
                    page.wait_for_timeout(50)
                self.assertGreater(len(dialogs), before)
                page.wait_for_selector('#authBtn:not([disabled])')
            page.reload(wait_until='domcontentloaded')
            page.wait_for_selector('#shareCaptchaImage')
            page.wait_for_function(
                "() => { const i = document.getElementById('shareCaptchaImage');"
                " return i && i.complete && i.naturalWidth > 0; }")
            first_src = page.get_attribute('#shareCaptchaImage', 'src')
            before = len(dialogs)
            page.fill('#sharePassword', 'share-secret')
            page.fill('#shareCaptcha', 'wrong')
            page.click('#authBtn')
            deadline = time.monotonic() + 10
            while len(dialogs) == before and time.monotonic() < deadline:
                page.wait_for_timeout(50)
            self.assertGreater(len(dialogs), before)
            page.wait_for_function(
                "(old) => { const i = document.getElementById('shareCaptchaImage');"
                " return i && i.src !== old && i.src.indexOf('/api/auth/captcha?') !== -1; }",
                arg=first_src)
            self.assertEqual(page.input_value('#shareCaptcha'), '')
            page.fill('#shareCaptcha', ANSWER)
            page.click('#authBtn')
            page.wait_for_selector('#connectionsList', timeout=15000)
            self.assertEqual(page.locator('#shareCaptchaImage').count(), 0)
            self.assertEqual(page.locator('#authForm').count(), 0)
            self.assertEqual(errors, [])
            page.close()

    def _smoke_live_share_captcha(self, scheme):
        with _PanelStack(self.data_file, scheme) as stack:
            page, errors = self._new_page()
            dialogs = []
            page.on('dialog', lambda dialog: (dialogs.append(dialog.message),
                                              dialog.accept()))
            page.goto(stack.url('/share/browser-token'),
                      wait_until='domcontentloaded')
            page.wait_for_selector('#sharePassword')
            self.assertEqual(page.locator('#shareCaptchaImage').count(), 0)
            for _ in range(5):
                before = len(dialogs)
                page.fill('#sharePassword', 'wrong')
                page.click('#authBtn')
                deadline = time.monotonic() + 10
                while len(dialogs) == before and time.monotonic() < deadline:
                    page.wait_for_timeout(50)
                self.assertGreater(len(dialogs), before)
                page.wait_for_selector('#authBtn:not([disabled])')
            self.assertEqual(page.locator('#shareCaptchaImage').count(), 0)
            # The next attempt crosses the server threshold while the page is
            # still open: the CAPTCHA field must be created after the error,
            # without requiring a page reload.
            before = len(dialogs)
            page.fill('#sharePassword', 'share-secret')
            page.click('#authBtn')
            deadline = time.monotonic() + 10
            while len(dialogs) == before and time.monotonic() < deadline:
                page.wait_for_timeout(50)
            self.assertGreater(len(dialogs), before)
            page.wait_for_selector('#shareCaptchaImage', timeout=2000)
            page.wait_for_function(
                "() => { const i = document.getElementById('shareCaptchaImage');"
                " return i && i.complete && i.naturalWidth > 0; }")
            self.assertEqual(page.locator('#shareCaptcha').count(), 1)
            page.fill('#shareCaptcha', ANSWER)
            page.click('#authBtn')
            page.wait_for_selector('#connectionsList', timeout=15000)
            self.assertEqual(page.locator('#shareCaptchaImage').count(), 0)
            self.assertEqual(errors, [])
            page.close()

    def test_login_and_share_over_http(self):
        self._smoke_login('http')
        try:
            import auth_throttle as throttle_module
            throttle_module.auth_throttle.reset()
        except ImportError:
            pass
        self._smoke_share('http')

    def test_login_and_share_over_https(self):
        self._smoke_login('https')
        try:
            import auth_throttle as throttle_module
            throttle_module.auth_throttle.reset()
        except ImportError:
            pass
        self._smoke_share('https')

    def test_share_captcha_appears_live_after_threshold_over_http(self):
        self._smoke_live_share_captcha('http')

    def test_share_captcha_appears_live_after_threshold_over_https(self):
        self._smoke_live_share_captcha('https')


if __name__ == '__main__':
    unittest.main()
