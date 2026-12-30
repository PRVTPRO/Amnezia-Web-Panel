import unittest

from managers.awg_manager import AWGManager


class FakeSSH:
    """Records which transport a caller used: a single sudo command only
    elevates its first line, a script is uploaded and run as a whole."""

    def __init__(self, script_output='', command_output=''):
        self.script_output = script_output
        self.command_output = command_output
        self.calls = []

    def run_sudo_script(self, script, timeout=120):
        self.calls.append(('script', script))
        return self.script_output, '', 0

    def run_sudo_command(self, command, timeout=60):
        self.calls.append(('command', command))
        return self.command_output, '', 0


TUNING_OUTPUT = """HOST_CC=bbr
HOST_QDISC=fq
HOST_AWG_MODULE=3.1.20260812
CT_NAME=amnezia-awg2
CT_RUNNING=1
CTK_net.core.rmem_max=26214400
CT_NAME=amnezia-xray
CT_RUNNING=1
CT_VERSION=26.10.31
CT_NAME=amnezia-xray-2
CT_RUNNING=0
CT_NAME=amnezia-exit
CT_RUNNING=0
"""


class HostTuningTests(unittest.TestCase):
    def test_setup_applies_official_naive_http2_recommendations(self):
        ssh = FakeSSH()
        self.assertTrue(AWGManager(ssh).setup_host_tuning())

        self.assertEqual([kind for kind, _ in ssh.calls], ['script'])
        script = ssh.calls[0][1]
        self.assertIn("'net.ipv4.tcp_wmem = 4096 131072 67108864'", script)
        self.assertIn("'net.ipv4.tcp_slow_start_after_idle = 0'", script)
        self.assertIn("sysctl -w 'net.ipv4.tcp_wmem=4096 131072 67108864'", script)
        self.assertIn('sysctl -w net.ipv4.tcp_slow_start_after_idle=0', script)
        # The optional low-water mark needs a workload-specific benchmark, and
        # the server-side receive window can retain the kernel auto-tuning.
        self.assertNotIn('tcp_notsent_lowat', script)
        self.assertNotIn('net.ipv4.tcp_rmem', script)

    def test_reads_containers_through_a_privileged_script(self):
        ssh = FakeSSH(script_output=TUNING_OUTPUT)
        info = AWGManager(ssh).get_host_tuning()

        # the whole thing runs as one privileged script, not as `sudo <script>`
        self.assertEqual([kind for kind, _ in ssh.calls], ['script'])
        script = ssh.calls[0][1]
        self.assertIn('HOST_AWG_MODULE=', script)
        self.assertIn("grep -E '^amnezia-(awg|exit|xray)'", script)
        # xray containers report their core version instead of sysctls
        self.assertIn('/usr/bin/xray version', script)

        self.assertEqual(info['host']['cc'], 'bbr')
        self.assertEqual(info['host']['awg_module'], '3.1.20260812')
        self.assertEqual([(c['name'], c['running']) for c in info['containers']],
                         [('amnezia-awg2', True), ('amnezia-xray', True),
                          ('amnezia-xray-2', False), ('amnezia-exit', False)])
        self.assertEqual(info['containers'][0]['ct'], {'net.core.rmem_max': '26214400'})
        # the version only exists for a running xray container
        self.assertEqual(info['containers'][1]['version'], '26.10.31')
        self.assertEqual(info['containers'][1]['ct'], {})
        self.assertEqual(info['containers'][2].get('version'), None)
        self.assertEqual(info['containers'][3].get('version'), None)

    def test_empty_output_is_not_an_error(self):
        self.assertEqual(AWGManager(FakeSSH()).get_host_tuning(), {'host': {}, 'containers': []})


if __name__ == '__main__':
    unittest.main()
