import ipaddress
import ssl
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from managers.worker_client import WorkerClient, allowed_origin, worker_url


def make_certificate(directory, address):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, address)])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(address))]), False)
            .sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM))
    cert_path = directory / 'cert.pem'
    key_path = directory / 'key.pem'
    cert_path.write_bytes(cert)
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    return cert.decode(), cert_path, key_path


class WorkerClientTests(unittest.TestCase):
    def test_only_host_and_port_can_select_worker_endpoint(self):
        self.assertEqual(worker_url('2001:db8::1', 8443), 'https://[2001:db8::1]:8443')
        for host in ('admin@example.com', 'foo/bar', 'https://foo', 'foo?bar', 'foo:12'):
            with self.subTest(host=host), self.assertRaises(ValueError):
                worker_url(host, 8443)

    def test_settings_origin_must_match_panel(self):
        self.assertTrue(allowed_origin('https://panel.example:8443', 'panel.example:8443'))
        self.assertFalse(allowed_origin('https://evil.example', 'panel.example:8443'))
        self.assertFalse(allowed_origin('https://panel.example@evil.example', 'panel.example'))
        self.assertFalse(allowed_origin(None, 'panel.example'))

    def test_tls_rejects_replaced_certificate_and_wrong_identity(self):
        calls = []

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                calls.append((self.path, self.headers.get('Authorization')))
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(b'{"status":"ok"}')

            def log_message(self, *_):
                pass

        token = 'test-' + 't' * 40
        with tempfile.TemporaryDirectory() as tmp:
            srv = HTTPServer(('127.0.0.1', 0), Handler)
            root = Path(tmp)
            good, cert, key = make_certificate(root, '127.0.0.1')
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cert, key)
            srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
            thread = threading.Thread(target=srv.serve_forever, daemon=True)
            thread.start()
            try:
                settings = {'port': srv.server_port, 'certificate': good, 'token': token}
                self.assertEqual(WorkerClient('127.0.0.1', settings).get('health'), {'status': 'ok'})
                with self.assertRaises(ValueError):
                    WorkerClient('127.0.0.1', settings).get('../fail')
                with self.assertRaises(httpx.TransportError):
                    WorkerClient('localhost', settings).get('health')
                replaced, _, _ = make_certificate(root, '127.0.0.1')
                with self.assertRaises(httpx.TransportError):
                    WorkerClient('127.0.0.1', dict(settings, certificate=replaced)).get('health')
                self.assertEqual(calls, [('/v1/health', 'Bearer ' + token)])
            finally:
                srv.shutdown()
                srv.server_close()
                thread.join()
