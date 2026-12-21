"""Индексы серверов из HTTP или сохранённых данных не должны вести к servers[-1].

``-1`` — допустимый индекс Python, а ``True``/``False`` — целые числа, поэтому
проверка ``if server_id >= len(data['servers'])`` позволяет отрицательному id
выбрать последний узел и выполнить на нём SSH-мутацию. Тесты фиксируют ответ
404 на исправленных входных точках и на чтениях сохранённых данных (/my,
share, mail, telegram), где используется сохранённый ``server_id``.
"""

import ast
import copy
import inspect
import re
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import ValidationError

import app as panel
import telegram_bot


def state():
    return {
        'servers': [
            dict(uid=f'node-{i}', name=f'node-{i}', host=f'192.0.2.{i + 1}', ssh_port=22,
                 protocols={'awg3': {'port': '55424'}})
            for i in range(3)
        ],
        'users': [dict(id='u1', username='alice', role='user', enabled=True,
                       telegramId='100', share_token='tok', share_enabled=True)],
        'user_connections': [dict(id='c1', user_id='u1', server_id=-1,
                                  protocol='awg3', client_id='peer-1',
                                  name='Laptop')],
    }


class FakeRequest:
    def __init__(self, body=None):
        self.cookies = {}
        self.headers = {'host': 'localhost'}
        self.client = None
        self.base_url = 'http://localhost/'
        self.body = body or {}

    async def json(self):
        return self.body


def status_of(result):
    return getattr(result, 'status_code', None)


class ServerIndexGuardTests(unittest.IsolatedAsyncioTestCase):
    """Обработчики с ``>= len(servers)`` теперь сразу отклоняют ``-1``."""

    def setUp(self):
        self.data = state()
        self.saved = Mock()
        self.ssh = Mock(side_effect=AssertionError('SSH must not be reached'))
        patchers = [
            patch.object(panel, '_check_admin',
                         lambda request: {'id': 'admin', 'role': 'admin'}),
            patch.object(panel, 'get_current_user',
                         lambda request: {'id': 'u1', 'role': 'user'}),
            patch.object(panel, 'load_data', lambda: copy.deepcopy(self.data)),
            patch.object(panel, 'save_data', self.saved),
            patch.object(panel, 'get_ssh', self.ssh),
            patch.object(panel, '_share_session_authorized',
                         lambda user, request: True),
        ]
        for patcher in patchers:
            patcher.start()
            self.addCleanup(patcher.stop)

    async def call(self, handler, *args):
        result = handler(*args)
        return await result if inspect.isawaitable(result) else result

    async def test_negative_id_is_404_for_mutating_handlers(self):
        request = FakeRequest()
        cases = {
            'clear': (panel.api_clear_server, (request, -1)),
            'reboot': (panel.api_reboot_server, (request, -1)),
            'delete': (panel.api_delete_server, (request, -1)),
            'host_tuning': (panel.api_host_tuning, (request, -1)),
            'ssh_cooldown': (panel.api_ssh_cooldown, (request, -1)),
            'poll_interval': (panel.api_peer_poll_interval, (request, -1)),
            'install': (panel.api_install_protocol,
                        (request, -1, SimpleNamespace(protocol='awg3',
                                                      install_another=False))),
            'proxy_install': (panel.api_proxy_install,
                              (request, -1, SimpleNamespace())),
            'container_toggle': (panel.api_container_toggle,
                                 (request, -1, SimpleNamespace(protocol='awg3'))),
            'toggle_connection': (panel.api_toggle_connection,
                                  (request, -1, SimpleNamespace(
                                      protocol='awg3', client_id='peer-1',
                                      enable=True))),
            'selfsteal_apply': (panel.api_xray_selfsteal_apply,
                                (request, -1, SimpleNamespace(protocol='xray'))),
            'exit_peer_add': (panel.api_exit_peer_add,
                              (request, -1, SimpleNamespace(
                                  peer_id='peer', public_key='key'))),
            'exit_peer_remove': (panel.api_exit_peer_remove,
                                 (request, -1, SimpleNamespace(
                                     peer_id='peer', public_key='key'))),
            'awg_settings_get': (panel.api_awg_settings_get,
                                 (request, -1, SimpleNamespace(protocol='awg3'))),
            'awg_settings_save': (panel.api_awg_settings_save,
                                  (request, -1, SimpleNamespace(protocol='awg3'))),
            'backups_list': (panel.api_protocol_backups_list,
                             (request, -1, SimpleNamespace(protocol='awg3'))),
            'backup_create': (panel.api_protocol_backup_create,
                              (request, -1, SimpleNamespace(protocol='awg3'))),
            'wgeasy_preview': (panel.api_wgeasy_preview,
                               (request, -1, SimpleNamespace())),
            'wgeasy_import': (panel.api_wgeasy_import,
                              (request, -1, SimpleNamespace())),
            'rename_protocol': (panel.api_rename_protocol,
                                (request, -1, SimpleNamespace())),
            'public_endpoint': (panel.api_set_protocol_public_endpoint,
                                (request, -1, SimpleNamespace())),
            'nginx_get': (panel.api_nginx_site_get,
                          (request, -1, SimpleNamespace())),
            'nginx_save': (panel.api_nginx_site_save,
                           (request, -1, SimpleNamespace())),
            'add_connection': (panel.api_add_connection,
                               (request, -1, SimpleNamespace())),
            'edit_connection': (panel.api_edit_connection,
                                (request, -1, SimpleNamespace())),
            'clear_conn_warnings': (panel.api_clear_conn_warnings,
                                    (request, -1, SimpleNamespace())),
        }
        for name, (handler, args) in cases.items():
            with self.subTest(handler=name):
                self.assertEqual(status_of(await self.call(handler, *args)), 404,
                                 name)
        self.ssh.assert_not_called()
        self.saved.assert_not_called()

    async def test_read_handlers_refuse_negative_without_ssh(self):
        request = FakeRequest()
        cases = {
            'used_ports': (panel.api_used_ports, (request, -1)),
            'stats': (panel.api_server_stats, (request, -1)),
            'clients': (panel.api_get_server_clients, (request, -1, 'awg3')),
            'selfsteal': (panel.api_xray_selfsteal_plan, (request, -1)),
            'ipv4_status': (panel.api_ipv4_status, (request, -1)),
            'exit_peers': (panel.api_exit_peers,
                           (request, -1, SimpleNamespace(protocol='xray4'))),
            'port_check': (panel.api_check_protocol_port,
                           (request, -1, '443')),
            'connections': (panel.api_get_connections,
                            (request, -1, 'awg3')),
        }
        for name, (handler, args) in cases.items():
            with self.subTest(handler=name):
                self.assertEqual(status_of(await self.call(handler, *args)), 404,
                                 name)
        self.ssh.assert_not_called()

    async def test_len_and_len_plus_one_are_not_found(self):
        request = FakeRequest()
        for value in (3, 4):
            with self.subTest(value=value):
                self.assertEqual(status_of(await self.call(
                    panel.api_clear_server, request, value)), 404)
                self.assertEqual(status_of(await self.call(
                    panel.api_get_server_clients, request, value, 'awg3')), 404)
        self.ssh.assert_not_called()

    async def test_valid_indices_still_work(self):
        ssh = Mock()
        with patch.object(panel, 'get_ssh', return_value=ssh), \
                patch.object(panel, 'get_protocol_manager', return_value=Mock()), \
                patch.object(panel, '_manager_call', return_value=[]):
            for index in range(3):
                result = await self.call(panel.api_get_server_clients,
                                         FakeRequest(), index, 'awg3')
                self.assertEqual(result, {'clients': []})
        self.assertTrue(ssh.connect.called)
        self.saved.assert_not_called()

    async def test_my_surface_hides_a_corrupted_saved_server(self):
        request = FakeRequest()
        listed = await self.call(panel.api_my_connections, request)
        self.assertEqual(listed['connections'][0]['server_name'], 'Unknown')
        refused = await self.call(panel.api_my_connection_config, request, 'c1')
        self.assertEqual(status_of(refused), 404)
        self.ssh.assert_not_called()

    async def test_share_surface_hides_and_refuses_a_corrupted_saved_server(self):
        request = FakeRequest()
        listed = await self.call(panel.api_share_connections, 'tok', request)
        self.assertEqual(listed['connections'][0]['server_name'], 'Unknown')
        refused = await self.call(panel.api_share_config, 'tok', 'c1', request)
        self.assertEqual(status_of(refused), 404)
        self.ssh.assert_not_called()

    async def test_get_user_connections_skips_corrupted_saved_indices(self):
        """Битый сохранённый sid — фантом: запись не попадает в список."""
        for value in (None, '0', True, False, -1, 3, 4):
            data = state()
            data['user_connections'][0]['server_id'] = value
            with patch.object(panel, 'load_data', lambda: copy.deepcopy(data)):
                listed = await self.call(panel.api_get_user_connections,
                                         FakeRequest(), 'u1')
            with self.subTest(value=value):
                self.assertEqual(listed['connections'], [])
        self.ssh.assert_not_called()

    async def test_get_user_connections_keeps_a_valid_saved_index(self):
        data = state()
        data['user_connections'][0]['server_id'] = 1
        ssh = Mock()
        with patch.object(panel, 'load_data', lambda: copy.deepcopy(data)), \
                patch.object(panel, 'get_ssh', return_value=ssh), \
                patch.object(panel, 'get_protocol_manager', return_value=Mock()), \
                patch.object(panel, '_manager_call', return_value=[]):
            listed = await self.call(panel.api_get_user_connections,
                                     FakeRequest(), 'u1')
        self.assertEqual(len(listed['connections']), 1)
        conn = listed['connections'][0]
        self.assertEqual(conn['server_name'], 'node-1')
        self.assertEqual(conn['protocol_name'], 'AmneziaWG 3.1')
        ssh.connect.assert_called_once_with()

    async def test_my_connections_survive_corrupted_saved_indices(self):
        """Строка остаётся видимой, sid не выбирает последний узел и не падает."""
        for value in (None, '0', True, False, -1, 3, 4):
            data = state()
            data['user_connections'][0]['server_id'] = value
            with patch.object(panel, 'load_data', lambda: copy.deepcopy(data)):
                listed = await self.call(panel.api_my_connections, FakeRequest())
            with self.subTest(value=value):
                conn = listed['connections'][0]
                self.assertEqual(conn['server_name'], 'Unknown')
                self.assertEqual(conn['protocol_name'], 'AmneziaWG 3.1')
        self.ssh.assert_not_called()

    async def test_my_connections_use_a_valid_saved_index(self):
        data = state()
        data['user_connections'][0]['server_id'] = 2
        with patch.object(panel, 'load_data', lambda: copy.deepcopy(data)):
            listed = await self.call(panel.api_my_connections, FakeRequest())
        conn = listed['connections'][0]
        self.assertEqual(conn['server_name'], 'node-2')
        self.assertEqual(conn['protocol_name'], 'AmneziaWG 3.1')
        self.ssh.assert_not_called()


class StoredServerIdReadersTests(unittest.TestCase):
    def test_mail_skips_a_negative_saved_server_without_ssh(self):
        from tests import test_mail_service as fixtures
        data = fixtures.base_data()
        for conn in data['user_connections']:
            conn['server_id'] = -1
        service, _client = fixtures.make_service(data)
        ssh = Mock(side_effect=AssertionError('SSH must not be reached'))
        service._get_ssh = ssh
        items, errors = service.collect_items(data, data['users'][0])
        self.assertEqual(items, [])
        self.assertEqual(len(errors), 2)
        self.assertTrue(all('server -1 not found' in error for error in errors),
                        errors)
        ssh.assert_not_called()


class TelegramStoredServerIdTests(unittest.IsolatedAsyncioTestCase):
    def data(self):
        return {
            'servers': [dict(uid=f'n{i}', name=f'node-{i}',
                             host=f'192.0.2.{i + 1}') for i in range(3)],
            'users': [dict(id='u1', telegramId='100', role='user',
                           username='alice')],
            'user_connections': [dict(id='c1', user_id='u1', server_id=-1,
                                      protocol='awg3', client_id='peer-1',
                                      name='Laptop')],
        }

    def test_connection_keyboard_does_not_borrow_the_last_node(self):
        data = self.data()
        keyboard = telegram_bot._build_connections_keyboard(
            data['user_connections'], data, 'en')
        labels = [button['text'] for row in keyboard['inline_keyboard']
                  for button in row]
        self.assertFalse(any('node-2' in label for label in labels), labels)
        self.assertIn('Unknown', labels[0])

    async def test_config_retrieval_refuses_a_negative_saved_server(self):
        api = Mock()
        api.answer_callback = AsyncMock()
        api.send_message = AsyncMock(return_value={'result': {'message_id': 1}})
        link = Mock()
        await telegram_bot._handle_get_config(
            api, 10, 11, 'cb', 'c1', '100', None, self.data, link, 'en')
        api.send_message.assert_awaited_once_with(
            10, f"❌ {telegram_bot._tt('en', 'server_not_found')}")
        link.assert_not_called()

    async def test_admin_user_keyboard_does_not_borrow_the_last_node(self):
        api = Mock()
        api.edit_message = AsyncMock()
        await telegram_bot._admin_user_detail(api, 10, 11, 'u1', self.data, 'en')
        markup = api.edit_message.await_args.kwargs['reply_markup']
        labels = [button['text'] for row in markup['inline_keyboard']
                  for button in row]
        self.assertFalse(any('node-2' in label for label in labels), labels)


class ServerResolverTests(unittest.TestCase):
    def test_helper_rejects_non_int_and_out_of_range(self):
        data = state()
        for value in (-1, 3, 4, True, False, '0', None, 0.0):
            with self.subTest(value=value):
                server, error = panel._server_or_404(data, value)
                self.assertIsNone(server)
                self.assertEqual(status_of(error), 404)
        for value in range(3):
            server, error = panel._server_or_404(data, value)
            self.assertIsNone(error)
            self.assertEqual(server, data['servers'][value])


class PydanticBoundsTests(unittest.TestCase):
    def test_body_models_reject_negative_server_ids(self):
        builders = (
            lambda: panel.SelfServiceConnectionRequest(server_id=-1),
            lambda: panel.AddUserConnectionRequest(server_id=-1),
            lambda: panel.UnlinkConnectionRequest(server_id=-1),
            lambda: panel.InstanceCopyRequest(protocol='awg3',
                                              target_server_id=-1),
            lambda: panel.AddUserRequest(username='alice', server_id=-1),
        )
        for build in builders:
            with self.subTest(model=build):
                with self.assertRaises(ValidationError):
                    build()

    def test_optional_and_valid_values_survive(self):
        self.assertIsNone(panel.AddUserRequest(username='alice').server_id)
        self.assertEqual(
            panel.SelfServiceConnectionRequest(server_id=2).server_id, 2)
        self.assertEqual(
            panel.InstanceCopyRequest(protocol='awg3',
                                      target_server_id=0).target_server_id, 0)


class AsgiBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.data = state()
        self.ssh = Mock(side_effect=AssertionError('SSH must not be reached'))
        patchers = [
            patch.object(panel, '_check_admin',
                         lambda request: {'id': 'admin', 'role': 'admin'}),
            patch.object(panel, 'load_data', lambda: copy.deepcopy(self.data)),
            patch.object(panel, 'save_data'),
            patch.object(panel, 'get_ssh', self.ssh),
        ]
        for patcher in patchers:
            patcher.start()
            self.addCleanup(patcher.stop)
        self.app = FastAPI()
        self.app.add_api_route('/api/servers/{server_id}/{protocol}/clients',
                               panel.api_get_server_clients, methods=['GET'])
        self.app.add_api_route('/api/my/connections/add',
                               panel.api_my_connection_add, methods=['POST'])

    def test_negative_and_out_of_range_paths_are_404_before_ssh(self):
        with TestClient(self.app) as client:
            for path in ('/api/servers/-1/awg3/clients',
                         '/api/servers/3/awg3/clients',
                         '/api/servers/4/awg3/clients'):
                with self.subTest(path=path):
                    self.assertEqual(client.get(path).status_code, 404)
        self.ssh.assert_not_called()

    def test_negative_body_is_422_at_the_validation_boundary(self):
        with TestClient(self.app) as client:
            response = client.post('/api/my/connections/add',
                                   json={'server_id': -1, 'protocol': 'awg3'})
        self.assertEqual(response.status_code, 422)
        detail = response.json()['detail'][0]
        self.assertEqual(detail['loc'], ['body', 'server_id'])
        self.assertEqual(detail['type'], 'greater_than_equal')

    def test_valid_indices_through_asgi_smoke(self):
        ssh = Mock()
        with patch.object(panel, 'get_ssh', return_value=ssh), \
                patch.object(panel, 'get_protocol_manager', return_value=Mock()), \
                patch.object(panel, '_manager_call', return_value=[]):
            with TestClient(self.app) as client:
                for index in range(3):
                    response = client.get(f'/api/servers/{index}/awg3/clients')
                    self.assertEqual(response.status_code, 200, response.text)


class UnsafeGuardPatternTests(unittest.TestCase):
    """Структурный страж двух форм, породивших дефект.

    Одностороннее условие (``x >= len(servers)`` или ``x < len(servers)``)
    по-прежнему допускает отрицательные индексы, а прямое ``servers[x]``
    допустимо только после проверки диапазона или через resolver. Остаток
    должен быть перечислен с обоснованием, а не молча пропущен.
    """

    FILES = ('app.py', 'mail_service.py', 'telegram_bot.py')
    UNSAFE_CONDITION = re.compile(
        r'\bif\b[^#\n]*\b(?:server_id|sid|srv_id|req\.server_id|'
        r'req\.target_server_id)\b[^#\n]*(?:>=|<)\s*len\(')
    DIRECT_INDEX_ALLOWED = {
        ('app.py', '_run_xray_update'):
            'only reached from api_xray_update after its 0 <= id < len guard',
        ('app.py', '_instance_copy_rollback_panel'):
            'plan indices are validated in api_instance_copy_* helpers',
        ('telegram_bot.py', '_admin_toggle_protocol'):
            'sid only from server-issued callback refs built over enumerate(servers)',
        ('telegram_bot.py', '_admin_clients'):
            'sid only from server-issued callback refs built over enumerate(servers)',
        ('telegram_bot.py', '_admin_create_client'):
            'sid only from server-issued callback refs built over enumerate(servers)',
        ('telegram_bot.py', '_admin_toggle_client'):
            'sid only from server-issued callback refs built over enumerate(servers)',
        ('telegram_bot.py', '_admin_remove_client'):
            'sid only from server-issued callback refs built over enumerate(servers)',
    }

    def source(self, name):
        return (Path(__file__).resolve().parents[1] / name).read_text(encoding='utf-8')

    def test_no_single_bound_server_index_condition(self):
        for name in self.FILES:
            for number, line in enumerate(self.source(name).splitlines(), 1):
                if self.UNSAFE_CONDITION.search(line) and '< 0' not in line \
                        and '0 <=' not in line:
                    self.fail(f'{name}:{number}: {line.strip()}')

    def test_direct_server_indexing_is_guarded_or_classified(self):
        names = {'server_id', 'sid', 'srv_id', 'target_server_id'}
        for name in self.FILES:
            source = self.source(name)
            tree = ast.parse(source)
            functions = [node for node in ast.walk(tree)
                         if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]
            for function in functions:
                params = {a.arg for a in
                          list(function.args.args) + list(function.args.kwonlyargs)}
                indexed = params & names
                if not indexed:
                    continue
                body = ast.get_source_segment(source, function) or ''
                for node in ast.walk(function):
                    if not isinstance(node, ast.Subscript):
                        continue
                    base = ast.get_source_segment(source, node.value) or ''
                    if 'servers' not in base:
                        continue
                    if not isinstance(node.slice, ast.Name) \
                            or node.slice.id not in indexed:
                        continue
                    index = node.slice.id
                    guarded = any(token in body for token in (
                        f'0 <= {index} < len(',
                        f'{index} < 0',
                        '_server_or_404(',
                        '_rkn_server_index(',
                    ))
                    if guarded or (name, function.name) in self.DIRECT_INDEX_ALLOWED:
                        continue
                    self.fail(f'{name}:{node.lineno}: {base}[{index}] in '
                              f'{function.name} has no range guard')


class ModelServerIdStrictnessTests(unittest.TestCase):
    """``Field(ge=0)`` принимает ``True`` как 1 и ``False`` как 0: bool обязан
    отсекаться строгим int, иначе модель пропускает логический id."""

    CASES = (
        ('AddUserRequest', 'server_id', {'username': 'alice'}),
        ('InstanceCopyRequest', 'target_server_id', {'protocol': 'awg3'}),
        ('SelfServiceConnectionRequest', 'server_id', {}),
        ('AddUserConnectionRequest', 'server_id', {}),
        ('UnlinkConnectionRequest', 'server_id', {}),
    )

    def test_bool_and_string_are_rejected(self):
        for name, field, required in self.CASES:
            model = getattr(panel, name)
            for bad in (True, False, '0'):
                with self.subTest(model=name, value=bad):
                    with self.assertRaises(ValidationError):
                        model(**{field: bad, **required})

    def test_ints_and_optional_none_are_accepted(self):
        self.assertIsNone(panel.AddUserRequest(username='alice', server_id=None).server_id)
        self.assertEqual(panel.AddUserRequest(username='alice', server_id=2).server_id, 2)
        self.assertEqual(panel.InstanceCopyRequest(protocol='awg3', target_server_id=0).target_server_id, 0)
        self.assertEqual(panel.UnlinkConnectionRequest(server_id=0).server_id, 0)


class StoredServerIdHelpersTests(unittest.TestCase):
    """bool и не-int в сохранённых данных не должны выбирать чужой узел."""

    def test_bool_is_not_a_server_index(self):
        data = state()
        self.assertIsNone(panel._rkn_server_index(copy.deepcopy(data), True, None))
        self.assertIsNone(panel._cheburcheck_server_index(True, copy.deepcopy(data)))
        self.assertEqual(panel._rkn_server_index(copy.deepcopy(data), 1, None), 1)
        self.assertEqual(panel._cheburcheck_server_index(1, copy.deepcopy(data)), 1)

    def test_non_int_index_does_not_raise(self):
        self.assertIsNone(panel._cheburcheck_server_index('0', state()))

    def test_user_connection_identity_ignores_a_bool_index(self):
        data = state()
        data['user_connections'][0]['server_id'] = True
        identity = panel._user_connection_identity(data, 'u1')[0][3]
        self.assertIsNone(identity)


if __name__ == '__main__':
    unittest.main()
