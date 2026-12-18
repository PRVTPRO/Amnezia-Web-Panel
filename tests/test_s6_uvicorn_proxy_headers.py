"""S6 B1 regression: the real uvicorn stack must not trust X-Forwarded-For.

The public front relays bytes (including client-supplied headers) to a
loopback uvicorn backend.  uvicorn's default ProxyHeadersMiddleware would
overwrite scope['client'] with that header before the application middleware
runs, rotating the soft-limiter bucket and changing panel-access decisions.
The panel must start uvicorn with proxy_headers disabled and resolve the
client itself through the active front registry.
"""
import http.client
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _free_port():
    probe = socket.socket()
    probe.bind(('127.0.0.1', 0))
    port = probe.getsockname()[1]
    probe.close()
    return port


def _wait_until(predicate, timeout=20.0, step=0.05):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(step)
    return bool(predicate())


class UvicornProxyHeadersTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.procs = []

    def tearDown(self):
        for proc in self.procs:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)

    def start_panel(self, allowlist=None):
        public_port = _free_port()
        internal_port = _free_port()
        while internal_port == public_port:
            internal_port = _free_port()
        data_file = os.path.join(self.tmp, 'data.json')
        with open(data_file, 'w', encoding='utf-8') as handle:
            json.dump({
                'servers': [], 'user_connections': [], 'api_tokens': [],
                'settings': {
                    'ssl': {'enabled': False, 'panel_port': public_port},
                    'captcha': {'enabled': False},
                    'panel_access': {
                        'ip_allowlist_enabled': bool(allowlist),
                        'ip_allowlist': list(allowlist or []),
                        'domain_only': False, 'allowed_domain': '',
                    },
                },
                'users': [],
            }, handle)
        env = os.environ.copy()
        env.update({
            'DATA_FILE': data_file,
            'TUNNEL_STATE_FILE': os.path.join(self.tmp, 'tunnels.json'),
            'SSH_KNOWN_HOSTS_FILE': os.path.join(self.tmp, 'known_hosts'),
            'PANEL_FRONT': '1',
            'PANEL_INTERNAL_PORT': str(internal_port),
            'FORWARDED_ALLOW_IPS': '*',
            'PYTHONUNBUFFERED': '1',
        })
        env.pop('PANEL_STORAGE', None)
        log_path = os.path.join(self.tmp, 'panel.log')
        log_handle = open(log_path, 'wb')
        self.addCleanup(log_handle.close)
        proc = subprocess.Popen(
            [sys.executable, str(ROOT / 'app.py')],
            cwd=str(ROOT), env=env, stdin=subprocess.DEVNULL,
            stdout=log_handle, stderr=subprocess.STDOUT)
        self.procs.append(proc)

        def ready():
            if proc.poll() is not None:
                return True
            try:
                conn = http.client.HTTPConnection('127.0.0.1', public_port, timeout=0.5)
                conn.request('GET', '/login')
                response = conn.getresponse()
                response.read()
                conn.close()
                return True
            except OSError:
                return False

        if not _wait_until(ready):
            self.fail('panel did not start')
        if proc.poll() is not None:
            with open(log_path, 'r', encoding='utf-8', errors='replace') as log:
                self.fail('panel exited on startup:\n' + log.read()[-4000:])
        return public_port

    def request(self, port, method, path, xff=None, body=None):
        headers = {}
        if xff is not None:
            headers['X-Forwarded-For'] = xff
        payload = None
        if body is not None:
            payload = json.dumps(body).encode('utf-8')
            headers['Content-Type'] = 'application/json'
        conn = http.client.HTTPConnection('127.0.0.1', port, timeout=15)
        started = time.monotonic()
        try:
            conn.request(method, path, body=payload, headers=headers)
            response = conn.getresponse()
            response.read()
            status = response.status
        finally:
            conn.close()
        return status, time.monotonic() - started

    def test_spoofed_xff_does_not_rotate_limiter_buckets(self):
        port = self.start_panel(allowlist=[])
        for index in range(5):
            status, _ = self.request(
                port, 'POST', '/api/auth/login',
                xff=f'192.0.2.{index + 10}',
                body={'username': 'nobody', 'password': 'wrong'})
            self.assertEqual(status, 401, f'attempt {index + 1}')
        status, elapsed = self.request(
            port, 'POST', '/api/auth/login',
            xff='192.0.2.200',
            body={'username': 'nobody', 'password': 'wrong'})
        self.assertEqual(status, 401)
        self.assertGreaterEqual(
            elapsed, 0.4,
            f'rotating spoofed XFF bypassed the 0.5 s soft pause: {elapsed:.3f}s')

    def test_spoofed_xff_does_not_change_panel_access_identity(self):
        port = self.start_panel(allowlist=['203.0.113.7'])
        # The real peer is loopback (allowed); a spoofed public XFF must not
        # replace it and trigger the allowlist denial.
        status, _ = self.request(
            port, 'GET', '/login', xff='198.51.100.5')
        self.assertEqual(status, 200)


if __name__ == '__main__':
    unittest.main()
