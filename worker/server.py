"""Fixed, authenticated HTTPS API. No request parameter reaches Docker."""

import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import socket
import ssl
import sqlite3
from threading import BoundedSemaphore
from typing import cast


ROUTES = {f'/v1/{name}': name for name in (
    'containers', 'images', 'networks', 'volumes', 'stacks', 'events', 'host', 'health',
)}


def load_token(path):
    token = Path(path).read_bytes().rstrip(b'\r\n')
    if not re.fullmatch(rb'[A-Za-z0-9._~+/-]+=*', token):
        raise ValueError('invalid Bearer token file')
    return token


class Handler(BaseHTTPRequestHandler):
    @property
    def worker(self):
        return cast(TLSServer, self.server)

    def log_message(self, format, *args):
        # Do not log request lines, headers, or backend details.
        pass

    def reply(self, status, payload, headers=()):
        body = json.dumps(payload, separators=(',', ':'), allow_nan=False).encode('ascii')
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Connection', 'close')
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(body)
        self.close_connection = True

    def send_error(self, code, message=None, explain=None):
        self.reply(code, {'error': 'invalid request'})

    def parse_request(self):
        if not super().parse_request():
            return False
        values = self.headers.get_all('Authorization', [])
        scheme, _, supplied = values[0].partition(' ') if len(values) == 1 else ('', '', '')
        if scheme.lower() != 'bearer' or not hmac.compare_digest(
            supplied.encode('latin-1'), self.worker.token
        ):
            self.reply(401, {'error': 'unauthorized'}, [('WWW-Authenticate', 'Bearer')])
            return False
        if self.command != 'GET':
            self.reply(405, {'error': 'method not allowed'}, [('Allow', 'GET')])
            return False
        return True

    def do_GET(self):
        # BaseHTTPRequestHandler normalizes leading //; route the literal target.
        route = ROUTES.get(self.requestline.split()[1])
        if route is None:
            self.reply(404, {'error': 'not found'})
        else:
            try:
                rows = self.worker.inventory(route)
            except (OSError, ValueError, BackendError, sqlite3.Error):
                self.reply(503, {'error': 'unavailable'})
            else:
                self.reply(200, {'status': 'ok'} if route == 'health' else {'items': rows})


class BackendError(Exception):
    """An upstream data source is unavailable."""


class TLSServer(ThreadingHTTPServer):
    def __init__(self, address, context, token, inventory):
        self.context = context
        self.token = token
        self.inventory = inventory
        self.slots = BoundedSemaphore(32)
        super().__init__(address, Handler)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            request = cast(socket.socket, request)
            request.settimeout(10)
            try:
                secured = self.context.wrap_socket(request, server_side=True)
            except OSError:
                self.shutdown_request(request)
                return
            super().process_request_thread(secured, client_address)
        finally:
            self.slots.release()

    def handle_error(self, request, client_address):
        # The default trace can include local paths or request data.
        pass


def create_server(address, cert, key, token_path, inventory):
    token = load_token(token_path)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert, key, password='')
    return TLSServer(address, context, token, inventory)
