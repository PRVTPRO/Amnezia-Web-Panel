import http.client
import json
from pathlib import Path
import shutil
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit


class ApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from worker.server import create_server

        openssl = shutil.which('openssl')
        if not openssl:
            raise unittest.SkipTest('OpenSSL CLI needed for the loopback TLS fixture')
        directory = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        cert, key, token = (directory / name for name in ('cert.pem', 'key.pem', 'token'))
        subprocess.run([
            openssl, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
            '-subj', '/CN=localhost', '-addext', 'subjectAltName=IP:127.0.0.1',
            '-keyout', str(key), '-out', str(cert),
        ], check=True, capture_output=True)
        cls.token = 'loopback-test-only'
        token.write_text(cls.token + '\n', encoding='ascii')
        cls.called = []

        def inventory(route):
            cls.called.append(route)
            if route == 'host' or (route == 'health' and cls.docker_offline):
                raise OSError('private socket path')
            return []

        cls.docker_offline = False
        cls.server = create_server(('127.0.0.1', 0), cert, key, token, inventory)
        thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        thread.start()
        cls.addClassCleanup(thread.join, 5)
        cls.addClassCleanup(cls.server.server_close)
        cls.addClassCleanup(cls.server.shutdown)
        cls.context = ssl.create_default_context(cafile=str(cert))

    def request(self, path, *, auth=True, method='GET'):
        connection = http.client.HTTPSConnection('127.0.0.1', self.server.server_port,
                                                 context=self.context, timeout=5)
        try:
            headers = {'Authorization': f'Bearer {self.token}'} if auth is True else {}
            if isinstance(auth, str):
                headers['Authorization'] = auth
            connection.request(method, path, headers=headers)
            response = connection.getresponse()
            self.assertEqual(response.getheader('Content-Type'), 'application/json')
            self.assertEqual(response.getheader('Cache-Control'), 'no-store')
            return response.status, json.loads(response.read())
        finally:
            connection.close()

    def test_auth_applies_to_health_and_inventory(self):
        for path in ('/v1/health', '/v1/containers'):
            for auth in (False, 'Basic loopback-test-only', 'Bearer wrong'):
                self.assertEqual(self.request(path, auth=auth)[0], 401)
        self.assertEqual(self.request('/v1/health'), (200, {'status': 'ok'}))

    def test_fixed_get_routes_only(self):
        for route in ('stacks', 'containers', 'images', 'networks', 'volumes', 'events'):
            self.assertEqual(self.request(f'/v1/{route}'), (200, {'items': []}))
        before = list(self.called)
        for path in ('/containers/json', '/v1/containers?all=1', '/v1/containers/',
                     '//v1/containers', '/v1/%63ontainers'):
            self.assertEqual(self.request(path)[0], 404)
        self.assertEqual(self.request('/v1/containers', method='POST')[0], 405)
        self.assertEqual(self.called, before)

    def test_backend_error_does_not_expose_details(self):
        self.assertEqual(self.request('/v1/host'), (503, {'error': 'unavailable'}))

    def test_worker_is_not_ready_when_docker_is_unavailable(self):
        type(self).docker_offline = True
        try:
            self.assertEqual(self.request('/v1/health'), (503, {'error': 'unavailable'}))
        finally:
            type(self).docker_offline = False


class ImageDefinitionTests(unittest.TestCase):
    def test_worker_dockerfile_uses_root_context_and_worker_entrypoint(self):
        text = (Path(__file__).resolve().parents[1] / 'worker' / 'Dockerfile').read_text()
        self.assertIn('COPY worker/ /app/worker/', text)
        self.assertIn('EXPOSE 8443', text)
        self.assertIn('VOLUME ["/data"]', text)
        self.assertIn('["python", "-m", "worker"]', text)


class InventoryTests(unittest.TestCase):
    def test_inventory_uses_only_read_endpoints_and_projects_exact_fields(self):
        from worker.docker import DockerClient, Inventory

        compose = {'com.docker.compose.project': 'demo', 'unrelated': 'DO-NOT-EXPOSE'}
        fixtures = {
            '/containers/json?all=1': [{
                'Names': ['/web'], 'Image': 'demo:latest', 'ImageID': 'sha256:abc',
                'State': 'running', 'Created': 1730000000, 'Labels': compose,
                'NetworkSettings': {'Networks': {'default': {'IPAddress': '172.20.0.2'}}},
                'Ports': [{'PrivatePort': 80, 'PublicPort': 8080, 'Type': 'tcp'}],
                'Command': 'DO-NOT-EXPOSE', 'Env': ['DO-NOT-EXPOSE'],
                'Mounts': [{'Source': 'DO-NOT-EXPOSE'}],
            }, {
                'Names': ['/db'], 'ImageID': 'sha256:def', 'State': 'exited', 'Labels': compose,
            }, {'Names': ['/standalone'], 'State': 'running'}],
            '/images/json?all=1': [
                {'Id': 'sha256:abc', 'RepoTags': ['demo:latest'], 'Size': 123, 'Labels': compose},
                {'Id': 'sha256:def', 'RepoTags': None}, {'Id': 'sha256:unused'},
            ],
            '/networks': [{
                'Name': 'demo_default', 'Labels': compose, 'Driver': 'bridge', 'Attachable': False,
                'IPAM': {'Driver': 'default', 'Config': [
                    {'Subnet': '172.20.0.0/16', 'Gateway': '172.20.0.1'},
                    {'Subnet': 'fd00::/64', 'Gateway': 'fd00::1', 'Aux': 'DO-NOT-EXPOSE'},
                ]}, 'Options': {'path': 'DO-NOT-EXPOSE'},
            }, {'Name': 'bridge', 'Driver': 'bridge'}],
            '/volumes': {'Volumes': [{
                'Name': 'demo_data', 'Driver': 'local', 'Scope': 'local', 'Labels': compose,
                'CreatedAt': '2024-01-01T00:00:00Z', 'Mountpoint': 'DO-NOT-EXPOSE',
            }]},
            '/info': {'Name': 'demo-host', 'ServerVersion': '28.0.0', 'NCPU': 4,
                      'DockerRootDir': 'DO-NOT-EXPOSE', 'Labels': ['DO-NOT-EXPOSE']},
        }
        with FakeDocker(fixtures) as (client, calls):
            inventory = Inventory(client)
            rows = {route: inventory(route) for route in
                    ('containers', 'images', 'networks', 'volumes', 'stacks', 'host')}
            self.assertTrue(all(method == 'GET' and path in fixtures for method, path in calls))

        keys = {
            'containers': 'name state stack image created ip ports',
            'images': 'id tags used size created',
            'networks': ('name stack driver attachable ipam ipv4_subnet ipv4_gateway '
                         'ipv6_subnet ipv6_gateway system'),
            'volumes': 'name driver scope stack created',
            'stacks': 'name containers running', 'host': 'name value',
        }
        for route, fields in keys.items():
            self.assertTrue(rows[route], route)
            for row in rows[route]:
                self.assertEqual(set(row), set(fields.split()), route)
        self.assertNotIn('DO-NOT-EXPOSE', json.dumps(rows))
        self.assertEqual(rows['containers'][0]['ip'], ['172.20.0.2'])
        self.assertEqual(rows['containers'][0]['ports'], ['8080:80/tcp'])
        self.assertEqual(rows['stacks'], [{'name': 'demo', 'containers': 2, 'running': 1}])
        self.assertEqual([row['used'] for row in rows['images']], [True, True, False])
        self.assertEqual(rows['networks'][0]['ipv6_gateway'], 'fd00::1')
        self.assertTrue(rows['networks'][1]['system'])
        self.assertEqual(rows['volumes'][0]['stack'], 'demo')

        class BadClient(DockerClient):
            def containers(self):
                return [{'Names': [{'bad': 'DO-NOT-EXPOSE'}], 'State': ['DO-NOT-EXPOSE']}]

        self.assertNotIn('DO-NOT-EXPOSE', json.dumps(Inventory(BadClient())('containers')))


class FakeDocker:
    def __init__(self, fixtures):
        self.fixtures = fixtures

    def __enter__(self):
        from contextlib import ExitStack
        from http.server import BaseHTTPRequestHandler

        from worker.docker import DockerClient, UnixConnection

        calls = []
        fixtures = self.fixtures

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                calls.append((self.command, self.path))
                if callable(fixtures):
                    body = fixtures(self.path)
                elif self.path in fixtures:
                    body = json.dumps(fixtures[self.path]).encode('utf-8')
                else:
                    body = None
                # (bytes, length) lets a fixture model a broken upstream connection.
                length = None
                if isinstance(body, tuple):
                    body, length = body
                self.send_response(200 if body is not None else 404)
                if length is not None:
                    self.send_header('Content-Length', str(length))
                self.end_headers()
                if body is not None:
                    assert isinstance(body, bytes)
                    self.wfile.write(body)

        self.cleanup = ExitStack()
        directory = Path(self.cleanup.enter_context(tempfile.TemporaryDirectory()))
        path = str(directory / 'docker.sock')
        try:
            unix_server = getattr(socketserver, 'UnixStreamServer', None)
            if hasattr(socket, 'AF_UNIX') and unix_server is not None:
                server = self.cleanup.enter_context(unix_server(path, Handler))
            else:
                # Windows CPython does not expose AF_UNIX. Swap only the dialer.
                tcp = self.cleanup.enter_context(socketserver.TCPServer(('127.0.0.1', 0), Handler))
                server = tcp
                port = tcp.server_address[1]

                def connect(connection):
                    connection.sock = socket.create_connection(('127.0.0.1', port), timeout=5)

                self.cleanup.enter_context(patch.object(UnixConnection, 'connect', connect))
            thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': .01},
                                      daemon=True)
            thread.start()
            self.cleanup.callback(thread.join, 5)
            self.cleanup.callback(server.shutdown)
        except BaseException:
            self.cleanup.close()
            raise
        return DockerClient(path), calls

    def __exit__(self, *exc):
        return self.cleanup.__exit__(*exc)


class RuntimeTests(unittest.TestCase):
    def test_module_wires_fixed_paths_and_starts_event_collector(self):
        from worker import __main__ as runtime

        with patch.object(runtime, 'EventStore') as store, patch.object(runtime, 'DockerClient') as docker, \
             patch.object(runtime, 'create_server') as server, patch.object(runtime, 'Thread') as thread, \
             patch.object(runtime.signal, 'signal'):
            runtime.main()
        docker.assert_called_once_with('/var/run/docker.sock')
        store.assert_called_once_with(Path('/data/events.sqlite3'))
        self.assertEqual(server.call_args.args[:4], (
            ('0.0.0.0', 8443), '/config/cert.pem', '/config/key.pem', '/config/token',
        ))
        self.assertIs(server.call_args.args[4].docker, docker.return_value)
        self.assertIs(thread.call_args.kwargs['target'], store.return_value.run)
        thread.return_value.start.assert_called_once()
        server.return_value.__enter__.return_value.serve_forever.assert_called_once()


class EventTests(unittest.TestCase):
    def test_truncated_event_stream_does_not_commit_or_advance_cursor(self):
        from worker.events import EventStore
        from worker.server import BackendError

        body = self.event_stream((190, 'start'))
        with tempfile.TemporaryDirectory() as directory:
            store = EventStore(Path(directory) / 'events.sqlite3', max_age=100)
            with FakeDocker(lambda _: (body, len(body) + 10)) as (docker, _):
                with self.assertRaises(BackendError):
                    store.collect(docker, now=200)
            self.assertEqual(store.items(now=200), [])
            with FakeDocker(lambda _: body) as (docker, calls):
                store.collect(docker, now=210)
            self.assertEqual(calls, [('GET', '/events?since=110&until=210')])
            self.assertEqual(len(store.items(now=210)), 1)

    def test_collection_persists_deduplicates_and_preserves_a_resume_cursor(self):
        from worker.events import EventStore

        def fixtures(path):
            if urlsplit(path).path == '/events':
                return self.event_stream((190, 'start'), (191, 'exec_create: DO-NOT-EXPOSE'))

        with tempfile.TemporaryDirectory() as directory, FakeDocker(fixtures) as (docker, calls):
            db = Path(directory) / 'events.sqlite3'
            EventStore(db, max_age=100).collect(docker, now=200)
            store = EventStore(db, max_age=100)
            store.collect(docker, now=210)
            self.assertEqual(store.items(now=210), [
                {'time': 191, 'type': 'container', 'action': 'exec_create', 'name': 'demo'},
                {'time': 190, 'type': 'container', 'action': 'start', 'name': 'demo'},
            ])
            self.assertEqual([parse_qs(urlsplit(path).query) for _, path in calls], [
                {'since': ['100'], 'until': ['200']}, {'since': ['199'], 'until': ['210']},
            ])
            self.assertNotIn(b'DO-NOT-EXPOSE', db.read_bytes())

    def test_maintenance_enforces_age_and_row_limits_even_when_docker_fails(self):
        from worker.docker import Inventory
        from worker.events import EventStore
        from worker.server import BackendError

        with tempfile.TemporaryDirectory() as directory, FakeDocker(lambda _: self.event_stream(
            (180, 'start'), (195, 'die'), (196, 'start'), (197, 'stop'),
        )) as (docker, _):
            store = EventStore(Path(directory) / 'events.sqlite3', max_age=20, max_rows=2)
            store.collect(docker, now=200)
            with patch('worker.events.time.time', return_value=200):
                self.assertEqual([item['time'] for item in Inventory(docker, store)('events')], [197, 196])
            with FakeDocker({}) as (failing, _):
                with self.assertRaises(BackendError):
                    store.collect(failing, now=218)
            self.assertEqual(store.items(now=200), [])  # rows deleted, not only hidden

    @staticmethod
    def event_stream(*events):
        return b''.join(json.dumps({
            'timeNano': stamp * 10**9, 'time': stamp, 'Type': 'container', 'Action': action,
            'Actor': {'ID': 'demo-id', 'Attributes': {'name': 'demo', 'secret': 'DO-NOT-EXPOSE'}},
        }).encode('ascii') + b'\n' for stamp, action in events)
