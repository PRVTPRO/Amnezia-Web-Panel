"""S6 stage A: trustworthy client IP behind the byte-relay panel front.

Real socket fixtures prove that both plain HTTP and TLS passthrough carry the
real peer address from panel_front to the application.  The front never
terminates TLS: it registers the backend socketname before relaying the first
byte and the application resolves the peer only through that active record.
"""
import asyncio
import datetime
import io
import json
import os
import socket
import ssl
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from fastapi import Request
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

import app as panel
import panel_front


def _wait_until(predicate, timeout=5.0, step=0.02):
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


class _BackendServer:
    """Run the real panel ASGI app on a real TCP socket in a thread."""

    def __init__(self, ssl_files=None):
        import uvicorn
        self.port = _free_port()
        kwargs = dict(app=panel.app, host='127.0.0.1', port=self.port,
                      log_level='warning', lifespan='off', server_header=False,
                      proxy_headers=False)
        if ssl_files:
            kwargs['ssl_certfile'], kwargs['ssl_keyfile'] = ssl_files
        self.server = uvicorn.Server(uvicorn.Config(**kwargs))
        self.thread = threading.Thread(target=self.server.run, daemon=True)

    def __enter__(self):
        self.thread.start()
        if not _wait_until(lambda: self.server.started, timeout=10):
            raise RuntimeError('backend did not start')
        return self

    def __exit__(self, *exc):
        self.server.should_exit = True
        self.thread.join(timeout=5)


class _FrontServer:
    """Run panel_front.serve in a daemon thread against a real backend port."""

    def __init__(self, backend_port, backend_tls):
        self.port = _free_port()
        self.backend_port = backend_port
        self.backend_tls = backend_tls
        self.patch = None
        self.thread = None

    def __enter__(self):
        access = {'allowlist_enabled': False, 'allowlist': [], 'fleet': [],
                  'domain_only': False, 'domain': '',
                  'backend_tls': self.backend_tls}
        self.patch = mock.patch.object(panel_front, 'load_access', return_value=access)
        self.patch.start()
        self.thread = threading.Thread(
            target=panel_front.serve,
            kwargs={'host': '127.0.0.1', 'port': self.port,
                    'backend': ('127.0.0.1', self.backend_port)},
            daemon=True)
        self.thread.start()
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            try:
                with socket.create_connection(('127.0.0.1', self.port), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.02)
        else:
            raise RuntimeError('front did not start')
        return self

    def __exit__(self, *exc):
        if self.patch is not None:
            self.patch.stop()


def _probe_route(request: Request):
    return JSONResponse({
        'ip': panel._request_client_ip(request),
        'peer': request.client.host if request.client else None,
        'peer_port': request.client.port if request.client else None,
        'xff': request.headers.get('x-forwarded-for'),
    })


def _read_http_response(sock, pending=b''):
    data = pending
    while b'\r\n\r\n' not in data:
        chunk = sock.recv(65536)
        if not chunk:
            break
        data += chunk
    head, _, rest = data.partition(b'\r\n\r\n')
    lines = head.split(b'\r\n')
    status = int(lines[0].split()[1]) if lines and len(lines[0].split()) > 1 else 0
    length = 0
    for line in lines[1:]:
        if line.lower().startswith(b'content-length:'):
            length = int(line.split(b':', 1)[1].strip())
            break
    while len(rest) < length:
        chunk = sock.recv(65536)
        if not chunk:
            break
        rest += chunk
    body = rest[:length]
    leftover = rest[length:]
    try:
        payload = json.loads(body.decode('utf-8'))
    except Exception:
        payload = None
    return status, payload, leftover


def _raw_get(source_ip, port, path='/__s6_client_ip', headers='', keep_alive=False):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind((source_ip, 0))
    sock.settimeout(5)
    sock.connect(('127.0.0.1', port))
    conn = 'keep-alive' if keep_alive else 'close'
    request = (f'GET {path} HTTP/1.1\r\nHost: panel.example.com\r\n'
               f'Connection: {conn}\r\n{headers}\r\n').encode('ascii')
    sock.sendall(request)
    status, payload, leftover = _read_http_response(sock)
    return sock, status, payload, leftover


def _tls_get(source_ip, port, path='/__s6_client_ip', headers=''):
    raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw.bind((source_ip, 0))
    raw.settimeout(5)
    raw.connect(('127.0.0.1', port))
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    sock = context.wrap_socket(raw, server_hostname='panel.example.com')
    request = (f'GET {path} HTTP/1.1\r\nHost: panel.example.com\r\n'
               f'Connection: close\r\n{headers}\r\n').encode('ascii')
    sock.sendall(request)
    status, payload, _ = _read_http_response(sock)
    sock.close()
    return status, payload


class _RouteFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.route = APIRoute('/__s6_client_ip', _probe_route, methods=['GET'])
        panel.app.router.routes.append(cls.route)

    @classmethod
    def tearDownClass(cls):
        try:
            panel.app.router.routes.remove(cls.route)
        except ValueError:
            pass

    def setUp(self):
        self._env_front = os.environ.get('PANEL_FRONT')
        self._access = dict(panel._PANEL_ACCESS)
        try:
            import client_ip_registry as registry_module
            registry_module.connection_registry.clear()
        except ImportError:
            pass

    def tearDown(self):
        if self._env_front is None:
            os.environ.pop('PANEL_FRONT', None)
        else:
            os.environ['PANEL_FRONT'] = self._env_front
        panel._PANEL_ACCESS.clear()
        panel._PANEL_ACCESS.update(self._access)
        try:
            import client_ip_registry as registry_module
            registry_module.connection_registry.clear()
        except ImportError:
            pass


class RealSocketClientIpTests(_RouteFixture):
    @staticmethod
    def _peer_ips():
        if sys.platform != 'darwin':
            return ('127.0.0.2', '127.0.0.3')
        # macOS does not bind arbitrary 127/8 aliases. Use a second local
        # source address; the front still listens exclusively on loopback.
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET, socket.SOCK_STREAM):
            ip = info[4][0]
            if ip not in ('127.0.0.1', '0.0.0.0'):
                try:
                    with socket.socket() as probe:
                        probe.bind((ip, 0))
                except OSError:
                    continue
                return (ip, '127.0.0.1')
        raise RuntimeError('Client IP tests need two distinct local IPv4 addresses')

    def test_http_and_https_carry_two_real_peer_ips(self):
        peers = self._peer_ips()
        with _BackendServer() as http_backend, \
                _FrontServer(http_backend.port, backend_tls=False) as front:
            os.environ['PANEL_FRONT'] = '1'
            for source_ip in peers:
                sock, status, payload, _ = _raw_get(source_ip, front.port)
                sock.close()
                self.assertEqual(status, 200, payload)
                self.assertEqual(payload['ip'], source_ip,
                                 'plain HTTP backend must see the real peer address')

        tmp = tempfile.mkdtemp()
        try:
            cert_file, key_file = _make_cert(tmp)
            with _BackendServer((cert_file, key_file)) as https_backend, \
                    _FrontServer(https_backend.port, backend_tls=True) as front:
                os.environ['PANEL_FRONT'] = '1'
                for source_ip in peers:
                    status, payload = _tls_get(source_ip, front.port)
                    self.assertEqual(status, 200, payload)
                    self.assertEqual(payload['ip'], source_ip,
                                     'TLS passthrough must preserve the real peer address')
        finally:
            for name in os.listdir(tmp):
                try:
                    os.remove(os.path.join(tmp, name))
                except OSError:
                    pass
            try:
                os.rmdir(tmp)
            except OSError:
                pass

    def test_keep_alive_reuses_ip_and_registry_cleans_up_after_close(self):
        import client_ip_registry as registry_module
        registry = registry_module.connection_registry
        with _BackendServer() as backend, \
                _FrontServer(backend.port, backend_tls=False) as front:
            os.environ['PANEL_FRONT'] = '1'
            source_ip = self._peer_ips()[0]
            sock, status, first, leftover = _raw_get(source_ip, front.port, keep_alive=True)
            self.assertEqual(status, 200, first)
            self.assertEqual(first['ip'], source_ip)
            sock.sendall(b'GET /__s6_client_ip HTTP/1.1\r\n'
                         b'Host: panel.example.com\r\nConnection: close\r\n\r\n')
            status2, second, _ = _read_http_response(sock, leftover)
            self.assertEqual(status2, 200, second)
            self.assertEqual(second['ip'], source_ip)
            sock.close()
            self.assertTrue(
                _wait_until(lambda: registry.stats()['active'] == 0),
                'front must remove the connection record after close')
            with TestClient(panel.app, client=('127.0.0.1', 43210)) as client:
                # A reused ephemeral port without a fresh registration is unknown.
                response = client.get('/__s6_client_ip',
                                      headers={'X-Forwarded-For': '198.51.100.20'})
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json()['ip'], registry_module.CLIENT_IP_UNKNOWN)


class SpoofAndPanelAccessTests(_RouteFixture):
    def register_testclient(self, client_port, real_ip):
        import client_ip_registry as registry_module
        registry = registry_module.connection_registry
        key = ('127.0.0.1', client_port)
        token = registry.register(key, real_ip)
        self.assertIsNotNone(token)
        self.addCleanup(registry.unregister, key, token)
        return registry

    def test_loopback_external_xff_is_ignored_in_front_mode(self):
        os.environ['PANEL_FRONT'] = '1'
        with TestClient(panel.app, client=('127.0.0.1', 45001)) as client:
            response = client.get('/__s6_client_ip', headers={
                'X-Forwarded-For': '192.0.2.10, 203.0.113.9'})
        self.assertEqual(response.status_code, 200)
        import client_ip_registry as registry_module
        self.assertEqual(response.json()['ip'], registry_module.CLIENT_IP_UNKNOWN)
        self.assertNotEqual(response.json()['xff'], '192.0.2.10')
        self.assertNotEqual(response.json()['xff'], '203.0.113.9')

    def test_registered_record_wins_over_spoofed_chain(self):
        os.environ['PANEL_FRONT'] = '1'
        self.register_testclient(45002, '198.51.100.20')
        with TestClient(panel.app, client=('127.0.0.1', 45002)) as client:
            response = client.get('/__s6_client_ip', headers={
                'X-Forwarded-For': '192.0.2.10'})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()['ip'], '198.51.100.20')
        self.assertEqual(response.json()['xff'], '198.51.100.20')

    def test_panel_access_uses_real_address_not_spoofed_header(self):
        os.environ['PANEL_FRONT'] = '1'
        self.register_testclient(45003, '198.51.100.20')
        with TestClient(panel.app, client=('127.0.0.1', 45003)) as client:
            panel._PANEL_ACCESS.update({
                'ip_allowlist_enabled': True, 'ip_allowlist': ['198.51.100.20'],
                'domain_only': False, 'allowed_domain': '', 'fleet_ips': []})
            allowed = client.get('/login', headers={
                'X-Forwarded-For': '192.0.2.10'})
            self.assertEqual(allowed.status_code, 200)
            panel._PANEL_ACCESS.update({
                'ip_allowlist_enabled': True, 'ip_allowlist': ['192.0.2.10'],
                'domain_only': False, 'allowed_domain': '', 'fleet_ips': []})
            denied = client.get('/login', headers={
                'X-Forwarded-For': '192.0.2.10'})
            self.assertEqual(denied.status_code, 404)

    def test_public_direct_peer_ignores_external_xff(self):
        os.environ.pop('PANEL_FRONT', None)
        with TestClient(panel.app, client=('198.51.100.20', 5000)) as client:
            response = client.get('/__s6_client_ip', headers={
                'X-Forwarded-For': '192.0.2.10'})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()['ip'], '198.51.100.20')

    def test_direct_loopback_proxy_still_honours_valid_xff(self):
        os.environ.pop('PANEL_FRONT', None)
        with TestClient(panel.app, client=('127.0.0.1', 5000)) as client:
            response = client.get('/__s6_client_ip', headers={
                'X-Forwarded-For': '198.51.100.20, 203.0.113.9'})
            invalid = client.get('/__s6_client_ip', headers={
                'X-Forwarded-For': 'not-an-ip'})
        self.assertEqual(response.json()['ip'], '198.51.100.20')
        self.assertEqual(invalid.json()['ip'], '127.0.0.1')

    def test_middleware_order_normalizes_ip_before_access_and_throttle(self):
        entries = list(panel.app.user_middleware)
        names = []
        for index, entry in enumerate(entries):
            dispatch = entry.kwargs.get('dispatch')
            names.append(('idx', index, entry.cls, dispatch))
        client_index = next(
            (index for index, entry in enumerate(entries)
             if getattr(entry.cls, '__name__', '') == 'ClientIpMiddleware'), None)
        self.assertIsNotNone(client_index, 'ClientIpMiddleware must be installed')
        throttle_index = next(
            (index for index, entry in enumerate(entries)
             if getattr(entry.kwargs.get('dispatch'), '__name__', '') == 'auth_throttle_middleware'),
            None)
        self.assertIsNotNone(throttle_index, 'auth_throttle_middleware must be installed')
        access_index = next(
            index for index, entry in enumerate(entries)
            if getattr(entry.kwargs.get('dispatch'), '__name__', '') == 'panel_access_middleware')
        session_index = next(
            index for index, entry in enumerate(entries)
            if entry.cls.__name__ == 'SessionMiddleware')
        self.assertLess(client_index, session_index)
        self.assertLess(client_index, access_index)
        self.assertLess(client_index, throttle_index)
        self.assertLess(session_index, access_index)
        self.assertLess(access_index, throttle_index)


class ConnectionRegistryTests(_RouteFixture):
    def test_bounded_capacity_fails_closed_without_evicting_active(self):
        import client_ip_registry as registry_module
        registry = registry_module.ConnectionRegistry(max_entries=2)
        token1 = registry.register(('127.0.0.1', 40001), '198.51.100.20')
        token2 = registry.register(('127.0.0.1', 40002), '203.0.113.5')
        self.assertIsNotNone(token1)
        self.assertIsNotNone(token2)
        self.assertIsNone(registry.register(('127.0.0.1', 40003), '203.0.113.6'))
        self.assertIsNone(registry.lookup(('127.0.0.1', 40003)))
        self.assertEqual(registry.lookup(('127.0.0.1', 40001)), '198.51.100.20')
        self.assertGreaterEqual(registry.stats().get('rejected', 0), 1)
        self.assertTrue(registry.unregister(('127.0.0.1', 40001), token1))
        self.assertIsNone(registry.lookup(('127.0.0.1', 40001)))
        self.assertIsNotNone(registry.register(('127.0.0.1', 40003), '203.0.113.6'))

    def test_stale_token_cannot_remove_reused_port_record(self):
        import client_ip_registry as registry_module
        registry = registry_module.ConnectionRegistry(max_entries=4)
        key = ('127.0.0.1', 40010)
        old = registry.register(key, '198.51.100.20')
        new = registry.register(key, '203.0.113.5')
        self.assertFalse(registry.unregister(key, old))
        self.assertEqual(registry.lookup(key), '203.0.113.5')
        self.assertTrue(registry.unregister(key, new))
        self.assertIsNone(registry.lookup(key))

    def test_canonical_ipv6_and_mapped_addresses(self):
        import client_ip_registry as registry_module
        self.assertEqual(registry_module.canonical_ip('2001:0db8:0:0::1'), '2001:db8::1')
        self.assertEqual(registry_module.canonical_ip('::ffff:198.51.100.20'), '198.51.100.20')
        self.assertIsNone(registry_module.canonical_ip('not-an-ip'))
        self.assertIsNone(registry_module.canonical_ip(''))


if __name__ == '__main__':
    unittest.main()
