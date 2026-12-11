"""Only the edited proxy instance is exempt from its own busy-port check.

Fail-first on v1.8.21: every port published by ANY own proxy container was
treated as free, so two own instances could be given the same port.
"""
import unittest
from unittest import mock

import app as panel

DOCKER_PS = (
    'amnezia-socks5proxy 0.0.0.0:1081->1081/tcp\n'
    'amnezia-httpproxy 0.0.0.0:8311->8311/tcp\n'
    'amnezia-socks5proxy-2 0.0.0.0:1082->1082/tcp\n'
    'amnezia-httpproxy-2 0.0.0.0:8312->8312/tcp\n'
    'other-container 0.0.0.0:9999->9999/tcp\n'
)


class FakeSSH:
    def run_sudo_command(self, command, timeout=60):
        return DOCKER_PS, '', 0


class ProxyPortOwnershipTests(unittest.TestCase):
    def test_owned_containers_are_only_the_instance(self):
        self.assertEqual(panel._proxy_owned_containers('socks5__2'),
                         {'amnezia-socks5proxy-2', 'amnezia-httpproxy-2'})
        self.assertEqual(panel._proxy_owned_containers('socks5'),
                         {'amnezia-socks5proxy', 'amnezia-httpproxy'})

    def test_published_ports_can_be_scoped_to_one_instance(self):
        ssh = FakeSSH()
        self.assertEqual(panel._proxy_published_ports(ssh),
                         {'1081', '8311', '1082', '8312'})
        self.assertEqual(
            panel._proxy_published_ports(
                ssh, panel._proxy_owned_containers('socks5__2')),
            {'1082', '8312'})

    def test_foreign_protocol_keeps_the_conservative_default(self):
        self.assertEqual(panel._proxy_owned_containers('xray'),
                         {'amnezia-socks5proxy', 'amnezia-httpproxy'})

    def test_another_own_instance_port_is_busy(self):
        ssh = FakeSSH()
        used = {'tcp': {'1081': 'docker-proxy', '1082': 'docker-proxy'}}
        with mock.patch.object(panel, 'get_used_ports', return_value=used):
            busy = panel._proxy_busy_ports(ssh, ['1081', '1082'], 'socks5__2')
        # 1082 belongs to the edited instance -> free; 1081 belongs to another
        # own instance -> conflict (the old code exempted both).
        self.assertEqual(busy, [('1081', 'docker-proxy')])


class ProxyUiContractTests(unittest.TestCase):
    def test_the_ui_sends_the_instance_protocol(self):
        # Without protocol the modal falls back to the fleet-wide view and
        # shows another own instance's port as free (Kimi review).
        from pathlib import Path
        template = (Path(__file__).resolve().parents[1]
                    / 'templates' / 'server.html').read_text(encoding='utf-8')
        self.assertIn(
            "proxy/port-check', 'POST', { port: port, protocol: 'socks5' }",
            template)


if __name__ == '__main__':
    unittest.main()
