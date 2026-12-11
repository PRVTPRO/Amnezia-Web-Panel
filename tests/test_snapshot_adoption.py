"""T013: оставшиеся exists/running пробы идут через docker-снимок.

None от снимка = прямой fallback со старой семантикой; мутации
(remove_container) инвалидируют снимок в finally, даже при ошибке.
"""
import unittest

from managers.awg_manager import AWGManager
from managers.nginx_manager import NginxManager
from managers.telemt_manager import TelemtManager
from managers.wireguard_manager import WireGuardManager
from managers.xray_manager import XrayManager


class FakeSSH:
    def __init__(self, states=None, snapshot_ok=True, direct=None):
        self.states = states or {}
        self.snapshot_ok = snapshot_ok
        self.direct = direct or []  # [(needle, (out, err, code))]
        self.commands = []
        self.invalidated = 0

    def docker_container_state(self, name):
        if not self.snapshot_ok:
            return None
        return self.states.get(name, (False, False))

    def docker_ps_invalidate(self):
        self.invalidated += 1

    def _answer(self, cmd):
        self.commands.append(cmd)
        for needle, reply in self.direct:
            if needle in cmd:
                return reply
        return '', '', 0

    def run_sudo_command(self, cmd, timeout=60):
        return self._answer(cmd)

    def run_command(self, cmd, timeout=60):
        return self._answer(cmd)

    def upload_file(self, *args, **kwargs):
        pass

    def upload_file_sudo(self, *args, **kwargs):
        pass


class XrayRunningTests(unittest.TestCase):
    def test_running_from_snapshot_without_direct_probe(self):
        ssh = FakeSSH({'amnezia-xray': (True, True)})
        mgr = XrayManager(ssh)
        self.assertTrue(mgr.check_container_running())
        self.assertEqual(ssh.commands, [])

    def test_not_running_from_snapshot(self):
        ssh = FakeSSH({'amnezia-xray': (True, False)})
        self.assertFalse(XrayManager(ssh).check_container_running())
        self.assertEqual(ssh.commands, [])

    def test_fallback_direct_probe_when_snapshot_unavailable(self):
        ssh = FakeSSH(snapshot_ok=False,
                      direct=[('docker ps', ('Up 2 hours', '', 0))])
        self.assertTrue(XrayManager(ssh).check_container_running())
        self.assertEqual(len(ssh.commands), 1)


class NginxCertbotTests(unittest.TestCase):
    def test_certbot_running_from_snapshot(self):
        ssh = FakeSSH({'amnezia-nginx-certbot': (True, True)})
        self.assertTrue(NginxManager(ssh).check_certbot_running())
        self.assertEqual(ssh.commands, [])

    def test_certbot_fallback_when_snapshot_unavailable(self):
        ssh = FakeSSH(snapshot_ok=False,
                      direct=[('docker ps', ('Up 5 minutes', '', 0))])
        self.assertTrue(NginxManager(ssh).check_certbot_running())
        self.assertEqual(len(ssh.commands), 1)


class TelemtRunningTests(unittest.TestCase):
    def test_running_from_snapshot_no_inspect(self):
        ssh = FakeSSH({'telemt': (True, False)})
        status = TelemtManager(ssh).get_server_status('telemt')
        self.assertTrue(status['container_exists'])
        self.assertFalse(status['container_running'])
        self.assertFalse(any('inspect' in c for c in ssh.commands))

    def test_running_fallback_inspect_when_snapshot_unavailable(self):
        ssh = FakeSSH(snapshot_ok=False,
                      direct=[('docker inspect', ('false\n', '', 0))])
        status = TelemtManager(ssh).get_server_status('telemt')
        self.assertFalse(status['container_running'])
        self.assertTrue(any('inspect' in c for c in ssh.commands))


class DefaultDnsTests(unittest.TestCase):
    def test_awg_default_dns_from_snapshot(self):
        ssh = FakeSSH({'amnezia-dns': (True, True)})
        self.assertEqual(AWGManager(ssh)._default_dns(),
                         '172.29.172.254, 1.0.0.1')
        self.assertEqual(ssh.commands, [])

    def test_awg_default_dns_absent_in_snapshot(self):
        ssh = FakeSSH({'amnezia-dns': (False, False)})
        self.assertEqual(AWGManager(ssh)._default_dns(), '1.1.1.1, 1.0.0.1')
        self.assertEqual(ssh.commands, [])

    def test_awg_default_dns_fallback_direct(self):
        ssh = FakeSSH(snapshot_ok=False,
                      direct=[('docker ps -a', ('amnezia-dns\n', '', 0))])
        self.assertEqual(AWGManager(ssh)._default_dns(),
                         '172.29.172.254, 1.0.0.1')

    def test_wireguard_dns_from_snapshot(self):
        ssh = FakeSSH({'amnezia-dns': (True, False)})
        self.assertEqual(WireGuardManager(ssh)._get_dns(),
                         '172.29.172.254, 1.0.0.1')
        self.assertFalse(any('docker ps -a' in c for c in ssh.commands))

    def test_wireguard_dns_fallback_direct(self):
        ssh = FakeSSH(snapshot_ok=False,
                      direct=[('docker ps -a', ('amnezia-dns\n', '', 0))])
        self.assertEqual(WireGuardManager(ssh)._get_dns(),
                         '172.29.172.254, 1.0.0.1')


class RemoveInvalidatesTests(unittest.TestCase):
    def test_xray_remove_invalidates_on_success_and_failure(self):
        ssh = FakeSSH(direct=[("docker ps -a --format '{{.Image}}'",
                               ('amnezia-xray\n', '', 0))])
        self.assertTrue(XrayManager(ssh).remove_container())
        self.assertEqual(ssh.invalidated, 1)

        failing = FakeSSH(direct=[('docker stop', ('', 'boom', 1))])
        with self.assertRaises(RuntimeError):
            XrayManager(failing).remove_container()
        self.assertEqual(failing.invalidated, 1)

    def test_telemt_remove_invalidates(self):
        ssh = FakeSSH()
        TelemtManager(ssh).remove_container()
        self.assertEqual(ssh.invalidated, 1)

    def test_nginx_remove_invalidates(self):
        ssh = FakeSSH()
        self.assertTrue(NginxManager(ssh).remove_container())
        self.assertEqual(ssh.invalidated, 1)

    def test_wireguard_remove_invalidates(self):
        ssh = FakeSSH()
        self.assertTrue(WireGuardManager(ssh).remove_container())
        self.assertEqual(ssh.invalidated, 1)


if __name__ == '__main__':
    unittest.main()


class PrefetchFallbackTests(unittest.TestCase):
    """A missing snapshot must not silently skip a running container.

    The direct probe is a fresh single-container docker ps, not a second
    (equally failed) snapshot call.
    """

    def make(self, snapshot_ok=True, running_name=None):
        states = {running_name: (True, True)} if running_name and snapshot_ok else {}
        direct = [('docker ps --filter', (running_name or '', '', 0))]
        return FakeSSH(states, snapshot_ok=snapshot_ok, direct=direct)

    def sent_commands(self, ssh):
        return [c for c in ssh.commands if 'for c in' in c]

    def test_awg_prefetch_probes_directly_when_snapshot_unavailable(self):
        ssh = self.make(snapshot_ok=False, running_name='amnezia-awg')
        AWGManager(ssh).prefetch_awg_state(['awg'])
        sent = self.sent_commands(ssh)
        self.assertEqual(len(sent), 1)
        self.assertIn('amnezia-awg', sent[0])

    def test_awg_prefetch_skips_when_snapshot_and_direct_fail(self):
        ssh = FakeSSH(snapshot_ok=False, direct=[('docker ps --filter', ('', 'boom', 1))])
        AWGManager(ssh).prefetch_awg_state(['awg'])
        self.assertEqual(self.sent_commands(ssh), [])
        self.assertEqual(ssh._awg_batch.get('containers'), {})

    def test_awg_prefetch_uses_no_direct_probe_with_snapshot(self):
        ssh = self.make(snapshot_ok=True, running_name='amnezia-awg')
        AWGManager(ssh).prefetch_awg_state(['awg'])
        self.assertEqual([c for c in ssh.commands if 'docker ps --filter' in c], [])

    def test_ip_status_prefetch_probes_directly_when_snapshot_unavailable(self):
        ssh = self.make(snapshot_ok=False, running_name='amnezia-awg')
        AWGManager(ssh).prefetch_ip_status(['awg'])
        sent = self.sent_commands(ssh)
        self.assertEqual(len(sent), 1)
        self.assertIn('amnezia-awg', sent[0])

    def test_ip_status_prefetch_skips_when_snapshot_and_direct_fail(self):
        ssh = FakeSSH(snapshot_ok=False, direct=[('docker ps --filter', ('', 'boom', 1))])
        AWGManager(ssh).prefetch_ip_status(['awg'])
        self.assertEqual(self.sent_commands(ssh), [])
        self.assertEqual(ssh._awg_batch.get('containers'), {})

    def test_ip_status_prefetch_uses_no_direct_probe_with_snapshot(self):
        ssh = self.make(snapshot_ok=True, running_name='amnezia-awg')
        AWGManager(ssh).prefetch_ip_status(['awg'])
        self.assertEqual([c for c in ssh.commands if 'docker ps --filter' in c], [])
