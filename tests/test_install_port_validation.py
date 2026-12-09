"""Install port: one strict check at the boundary, re-checked by consumers.

Fail-first on v1.8.20: the manager builders below accepted shell
metacharacters and interpolated them into ``docker run`` / ``bash -c``.
"""
import ipaddress
import json
import shlex
import unittest
from unittest import mock

from managers.port_validation import InvalidPortError, canonical_port, validate_port


class ValidatePortTests(unittest.TestCase):
    VALID = (1, '1', 443, '443', 55424, '55424', 65535, '65535', '00443')
    INVALID = (
        0, '0', -1, '-1', 65536, '65536', 999999,
        '55424; id', '55424 && id', '55424 | id', "55424'", "'; id; '",
        '55424"', '55424\n', '55424\r\nid', '$(id)', '55424$(id)',
        '`id`', '55424`id`', 'abc', '55424udp', '1.5', '', ' ', '+443',
        ' 443', '443 ', '1_000', True, False, 443.0, [], {}, '9' * 10000,
        '\uff15\uff15\uff14\uff12\uff14',
    )

    def test_valid_values(self):
        for value in self.VALID:
            with self.subTest(value=value):
                number = validate_port(value)
                self.assertIs(type(number), int)
                self.assertTrue(1 <= number <= 65535)
                self.assertEqual(int(canonical_port(value)), number)

    def test_invalid_values_are_rejected_without_echo(self):
        for value in self.INVALID:
            with self.subTest(value=repr(value)):
                with self.assertRaises(InvalidPortError) as raised:
                    validate_port(value)
            if str(value).strip():
                self.assertNotIn(str(value), str(raised.exception))


class FakeSSH:
    def __init__(self):
        self.commands = []

    def run_sudo_command(self, command, timeout=60):
        self.commands.append(command)
        return '', '', 0

    def run_command(self, command, timeout=60, **kwargs):
        self.commands.append(command)
        return '', '', 0


class AwgBuilderTests(unittest.TestCase):
    def test_docker_run_rejects_metacharacters(self):
        from managers.awg_manager import AWGManager
        for port in ('55424; id', "55424'", '55424\n', '$(id)', '`id`'):
            with self.subTest(port=port):
                with self.assertRaises(InvalidPortError):
                    AWGManager._docker_run_cmd('amnezia-awg3', 'image', port, False)

    def test_docker_run_quotes_the_whole_mapping(self):
        from managers.awg_manager import AWGManager
        with mock.patch('managers.awg_manager.shlex.quote',
                        wraps=shlex.quote) as quoted:
            command = AWGManager._docker_run_cmd('c', 'image', '55424', False)
        quoted.assert_any_call('55424:55424/udp')
        self.assertIn('55424:55424/udp', shlex.split(command))

    def test_docker_run_quotes_host_bound_mapping(self):
        from managers.awg_manager import AWGManager
        command = AWGManager._docker_run_cmd(
            'c', 'image', '55424', False, host_ip='192.0.2.10')
        self.assertIn('192.0.2.10:55424:55424/udp', shlex.split(command))


class ExitBuilderTests(unittest.TestCase):
    @staticmethod
    def manager():
        from managers.exit_manager import ExitManager
        manager = ExitManager.__new__(ExitManager)
        manager.ssh = FakeSSH()
        manager.protocol = 'exit'
        return manager

    def test_transit_config_rejects_injected_lines(self):
        manager = self.manager()
        with self.assertRaises(InvalidPortError):
            manager._transit_config(
                '55424\nPostUp = id', ipaddress.ip_network('10.9.0.0/24'), None)

    def test_transit_config_has_exactly_one_listen_line(self):
        manager = self.manager()
        text = manager._transit_config(
            '55520', ipaddress.ip_network('10.9.0.0/24'), None)
        listen = [line for line in text.splitlines()
                  if line.startswith('ListenPort')]
        self.assertEqual(listen, ['ListenPort = 55520'])

    def test_configure_container_quotes_the_script(self):
        manager = self.manager()
        manager._configure_exit_container(
            '55520', ipaddress.ip_network('10.9.0.0/24'), None)
        command = manager.ssh.commands[-1]
        tokens = shlex.split(command)
        script = tokens[tokens.index('-c') + 1]
        self.assertIn('ListenPort = 55520', script)
        self.assertNotIn(';', tokens)

    def test_configure_container_rejects_metacharacters(self):
        manager = self.manager()
        with self.assertRaises(InvalidPortError):
            manager._configure_exit_container(
                "55520'; id; '", ipaddress.ip_network('10.9.0.0/24'), None)
        self.assertEqual(manager.ssh.commands, [])


class InstallRequestModelTests(unittest.TestCase):
    def test_model_rejects_and_canonicalizes(self):
        from pydantic import ValidationError
        from app import InstallProtocolRequest
        for bad in ('55424; id', "55424'", '55424\n', '$(id)', '`id`',
                    '', ' ', 0, 65536, -1, True, False, 443.0, [], {}):
            with self.subTest(value=repr(bad)):
                with self.assertRaises(ValidationError):
                    InstallProtocolRequest(port=bad)
        self.assertEqual(InstallProtocolRequest(port='00443').port, '443')
        self.assertEqual(InstallProtocolRequest(port=443).port, '443')
        self.assertEqual(InstallProtocolRequest().port, '55424')


class ValidationHandlerTests(unittest.TestCase):
    @staticmethod
    def request(path):
        from starlette.requests import Request
        return Request({'type': 'http', 'method': 'POST', 'path': path,
                        'headers': [], 'query_string': b'',
                        'server': ('example.com', 443), 'client': ('192.0.2.10', 1),
                        'scheme': 'https', 'root_path': ''})

    @staticmethod
    def error(loc):
        from fastapi.exceptions import RequestValidationError
        return RequestValidationError([{
            'type': 'value_error', 'loc': loc, 'msg': 'invalid',
            'input': '55424; id',
        }])

    def test_install_port_maps_to_the_stable_400_contract(self):
        import asyncio
        from app import request_validation_error_handler
        response = asyncio.run(request_validation_error_handler(
            self.request('/api/servers/0/install'), self.error(('body', 'port'))))
        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            json.loads(response.body),
            {'error': 'Port must be an integer from 1 to 65535',
             'code': 'install_port_invalid', 'field': 'port'})
        self.assertNotIn('55424; id', response.body.decode())

    def test_other_field_or_path_keeps_the_default_answer(self):
        import asyncio
        from app import request_validation_error_handler
        other_field = asyncio.run(request_validation_error_handler(
            self.request('/api/servers/0/install'), self.error(('body', 'protocol'))))
        other_path = asyncio.run(request_validation_error_handler(
            self.request('/api/servers/0/check'), self.error(('body', 'port'))))
        self.assertEqual(other_field.status_code, 422)
        self.assertEqual(other_path.status_code, 422)


if __name__ == '__main__':
    unittest.main()
