"""Connection counts must ignore peers whose VPN session is offline.

Conntrack entries (TCP ESTABLISHED) survive the peer's disconnect for
hours/days, so a raw per-IP conntrack count attributes stale flows to
offline peers and the flood warning fires for users who are not even
connected. _count_connections_by_ip must only count peers with a fresh
handshake.

Issue #482: the fixture now understands the UUID-marked composite script and
journal actual producer calls, and a degraded liveness read is an explicit
ConnMonitorError instead of a silent empty dict.
"""
import re
import unittest
from unittest import mock

from managers import awg_manager as awg_module
from managers.awg_manager import AWGManager, ConnMonitorError

CONFIG = """[Interface]
Address = 10.8.1.1/24
ListenPort = 55424
"""

AWG_SHOW = """interface: awg0
  public key: SERVERPUB
  private key: (hidden)
  listening port: 55424

peer: KEY_LIVE
  endpoint: 203.0.113.10:5000
  allowed ips: 10.8.1.17/32
  latest handshake: 45 seconds ago
  transfer: 1.2 MiB received, 3.4 MiB sent

peer: KEY_IDLE
  allowed ips: 10.8.1.4/32
  latest handshake: 1 hour, 2 minutes ago
  transfer: 0 B received, 0 B sent

peer: KEY_OFFLINE
  allowed ips: 10.8.1.20/32
  transfer: 0 B received, 0 B sent
"""

AWG3_SHOW = """interface: awg0
  public key: SERVERPUB
  private key: (hidden)
  listening port: 55424
  jc: 10
  jmin: 11
  jmax: 41
  s1: 40
  s2: 14
  s3: 39
  s4: 26
  i1: <r 2><b 0x858000010001>
  i2: <r 2><b 0x858000010002>
  i3: <r 2><b 0x858000010003>
  i4: <r 2><b 0x858000010004>
  i5: <r 2><b 0x858000010005>
  h1: 2
  h2: 3
  h3: 1
  h4: 4
  header protection key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
  content padding addition: 14-44
  rekey after time: 103-131
  rekey timeout: 4-5
  reject after time: 149-165
  keepalive timeout: 10-15
  max handshake attempts: 15-21
  random trailers: on
  disable cookies: on

peer: KEY_LIVE
  preshared key: (hidden)
  endpoint: 203.0.113.10:5000
  allowed ips: 10.8.1.17/32
  latest handshake: 45 seconds ago
  transfer: 1.2 MiB received, 3.4 MiB sent

peer: KEY_IDLE
  allowed ips: 10.8.1.4/32
  latest handshake: 1 hour, 2 minutes ago
  transfer: 0 B received, 0 B sent
"""

CONNTRACK_COUNTS = """    897 10.8.1.17
     42 10.8.1.4
    905 10.8.1.20
     11 198.51.100.8
"""


class FakeSSH:
    """Recognises UUID-marked PROC/V4/V6/show sections and journals producers."""

    def __init__(self, conntrack_out=CONNTRACK_COUNTS, show_out=AWG_SHOW,
                 show_code=0, proc_rc=0):
        self.host = '203.0.113.5'
        self._is_root = True
        self.conntrack_out = conntrack_out
        self.show_out = show_out
        self.show_code = show_code
        self.proc_rc = proc_rc
        self.producer_calls = []
        self.commands = []
        self.files = {}

    def run_sudo_command(self, command, timeout=60):
        self.commands.append(command)
        if '@@CONN1_' in command:
            marker = re.search(r'@@CONN1_[0-9a-f]+@@', command).group(0)
            self.producer_calls.append('proc')
            out = self.conntrack_out
            if out and not out.endswith('\n'):
                out += '\n'
            return out + f'{marker}!PROC {self.proc_rc}', '', 0
        if '@@CONNSNAP_' in command:
            marker = re.search(r'@@CONNSNAP_[0-9a-f]+@@', command).group(0)
            parts = []
            for name, key in (('COUNTS', 'counts'), ('WARNINGS', 'warnings'),
                              ('STATUS', 'status')):
                value = self.files.get(key)
                if value is None:
                    parts.append(f'{marker}!{name} 1')
                else:
                    parts.append(value.rstrip('\n'))
                    parts.append(f'{marker}!{name} 0')
            return '\n'.join(parts), '', 0
        if 'awg show' in command:
            return self.show_out, '', self.show_code
        return '', '', 1

    def run_command(self, command, timeout=60):
        return self.run_sudo_command(command, timeout)

    def upload_file(self, content, path):
        return True


def fake_ssh(conntrack_out=CONNTRACK_COUNTS, show_out=AWG_SHOW, show_code=0):
    return FakeSSH(conntrack_out, show_out, show_code)


def manager(ssh):
    mgr = AWGManager(ssh)
    mgr._get_server_config = mock.Mock(return_value=CONFIG)
    mgr._get_clients_table = mock.Mock(return_value=[])
    mgr._wg_show = mock.Mock(return_value={})
    mgr._parse_peers_from_config = mock.Mock(return_value={})
    return mgr


class ConnCountLivenessTests(unittest.TestCase):
    def setUp(self):
        with awg_module._CONN_MONITOR_REGISTRY_GUARD:
            awg_module._CONN_MONITOR_LOCKS.clear()
            awg_module._CONN_REFRESH_STATE.clear()

    def test_stale_entries_of_offline_peers_are_not_counted(self):
        counts = manager(fake_ssh())._count_connections_by_ip('awg')
        # 10.8.1.20 is in conntrack with 905 flows but has no live handshake;
        # 10.8.1.4's handshake is hours old; only 10.8.1.17 qualifies.
        self.assertEqual(counts, {'10.8.1.17': 897})

    def test_counts_empty_when_liveness_cannot_be_determined(self):
        ssh = fake_ssh(show_out='', show_code=1)
        with self.assertRaises(ConnMonitorError) as raised:
            manager(ssh)._count_connections_by_ip('awg')
        self.assertEqual(raised.exception.code, 'liveness_unavailable')

    def test_external_ips_never_counted(self):
        counts = manager(fake_ssh())._count_connections_by_ip('awg')
        self.assertNotIn('198.51.100.8', counts)

    def test_handshake_age_parsing(self):
        p = AWGManager._parse_handshake_age
        self.assertEqual(p('45 seconds ago'), 45)
        self.assertEqual(p('1 minute, 51 seconds ago'), 111)
        self.assertEqual(p('2 hours, 3 minutes ago'), 7380)
        self.assertEqual(p('3 days, 1 hour ago'), 262800)
        self.assertIsNone(p(''))
        self.assertIsNone(p('no handshake'))

    def test_connected_peer_ips_parses_show_output(self):
        mgr = manager(fake_ssh())
        self.assertEqual(mgr._connected_peer_ips('awg'), {'10.8.1.17'})

    def test_awg3_show_interface_fields_are_accepted(self):
        ssh = fake_ssh(show_out=AWG3_SHOW)
        mgr = manager(ssh)
        self.assertEqual(mgr._connected_peer_ips('awg'), {'10.8.1.17'})
        self.assertEqual(mgr._count_connections_by_ip('awg'),
                         {'10.8.1.17': 897})

    def test_unknown_awg_show_interface_field_is_still_rejected(self):
        bad = AWG3_SHOW.replace('  jc: 10', '  jc: 10\n  unexpected_field: 1')
        self.assertIsNone(
            manager(fake_ssh())._parse_awg_show_live_ips(bad))

    def test_liveness_probes_tunnel_interface_only(self):
        ssh = fake_ssh(show_out=AWG3_SHOW)
        manager(ssh)._connected_peer_ips('awg')
        show_cmds = [c for c in ssh.commands if 'awg show' in c]
        self.assertTrue(show_cmds)
        self.assertIn('awg show awg0', show_cmds[-1])

    def test_procfs_success_uses_no_cli_producer(self):
        ssh = fake_ssh()
        manager(ssh)._count_connections_by_ip('awg')
        self.assertEqual(ssh.producer_calls, ['proc'])


if __name__ == '__main__':
    unittest.main()
