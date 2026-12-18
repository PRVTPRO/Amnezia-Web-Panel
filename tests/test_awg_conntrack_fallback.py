"""Issue #482: per-peer AWG connection counts without /proc/net/nf_conntrack.

The conntrack table is read inside the instance container through the legacy
procfs file first and through `conntrack -L` (ctnetlink) as a fallback. Both
producers feed one strict parser; every failure mode has its own state.
"""
import base64
import json
import re
import shlex
import time
import unittest
from unittest import mock

from managers import awg_manager as awg_module
from managers.awg_manager import (
    AWGManager,
    ConnCountResult,
    ConnMonitorError,
)

CONFIG_DUAL = """[Interface]
Address = 10.8.1.1/24, fd00:1234::1/64
ListenPort = 55424
"""
CONFIG_V4 = """[Interface]
Address = 10.8.1.1/24
ListenPort = 55424
"""

SHOW_LIVE = """interface: awg0
  public key: SERVERPUB
  private key: (hidden)
  listening port: 55424

peer: KEY_LIVE
  allowed ips: 10.8.1.17/32
  latest handshake: 45 seconds ago
  transfer: 1.2 MiB received, 3.4 MiB sent
"""

SHOW_V6 = """interface: awg0
  public key: SERVERPUB
  private key: (hidden)
  listening port: 55424

peer: KEY_LIVE
  allowed ips: 10.8.1.17/32, fd00:1234::11/128
  latest handshake: 45 seconds ago
  transfer: 1.2 MiB received, 3.4 MiB sent
"""

PROC_OK = "    897 10.8.1.17\n"
V4_OK = "    897 10.8.1.17\n"
V6_OK = "     12 fd00:1234::11\n"


class FakeSSH:
    """SSH transport stub that understands the UUID-marked composite scripts."""

    def __init__(self, root=True):
        self.host = '203.0.113.5'
        self._is_root = root
        self.script_calls = []
        self.producer_calls = []
        self.commands = []
        self.config = CONFIG_DUAL
        self.proc_out = PROC_OK
        self.proc_rc = 0
        self.v4_out = V4_OK
        self.v4_rc = 0
        self.v6_out = V6_OK
        self.v6_rc = 0
        self.show_out = SHOW_LIVE
        self.show_rc = 0
        self.show_err = ''
        self.files = {}
        self.host_files = {}
        self.temp_files = {}
        self.fail_upload = {}
        self.fail_cp = {}
        self.fail_mv = {}
        self.fail_rm = {}
        self.busy_upload = {}
        self.busy_cp = {}
        self.busy_mv = {}
        self.fail_invalidate_status = False
        self.omit_section = None
        self.raw_collect = None
        self.outer_code = 0
        self.outer_err = ''

    # -- helpers -----------------------------------------------------------
    def _marker(self, text, prefix):
        match = re.search(prefix + r'[0-9a-f]+@@', text)
        return match.group(0) if match else None

    @staticmethod
    def _kind_from_text(text):
        if 'conn_monitor_status.json' in text or '.conn_monitor_status.json.' in text:
            return 'status'
        for kind in ('counts', 'warnings'):
            if 'conn_' + kind + '.json' in text or '_amnz_' + kind + '_' in text:
                return kind
        if '_amnz_status_' in text:
            return 'status'
        return None

    def _collect_reply(self, script):
        marker = self._marker(script, r'@@CONN1_')
        if marker is None:
            return None
        has_proc = '/proc/net/nf_conntrack' in script
        has_v4 = 'conntrack -L -f ipv4' in script
        has_v6 = 'conntrack -L -f ipv6' in script
        if self.raw_collect is not None:
            return (self.raw_collect.replace('@@MARKER@@', marker),
                    self.outer_err, self.outer_code)
        parts = []
        called = []
        if has_proc:
            called.append('proc')
            parts.append((self.proc_out, 'PROC', self.proc_rc))
        if (not has_proc) or self.proc_rc != 0:
            if has_v4:
                called.append('v4')
                parts.append((self.v4_out, 'V4', self.v4_rc))
            if has_v6:
                called.append('v6')
                parts.append((self.v6_out, 'V6', self.v6_rc))
        self.producer_calls.extend(called)
        out = []
        for payload, name, rc in parts:
            if payload:
                out.append(payload if payload.endswith('\n') else payload + '\n')
            if self.omit_section == name:
                continue
            out.append(f'{marker}!{name} {rc}\n')
        return ''.join(out), self.outer_err, self.outer_code

    def _snapshot_reply(self, script):
        marker = self._marker(script, r'@@CONNSNAP_')
        if marker is None:
            return None
        out = []
        for name, key in (('COUNTS', 'counts'), ('WARNINGS', 'warnings'),
                          ('STATUS', 'status')):
            if name not in script:
                continue
            value = self.files.get(key)
            if value is None:
                rc = 1
            else:
                rc = 0
                out.append(value if value.endswith('\n') else value + '\n')
            out.append(f'{marker}!{name} {rc}\n')
        return ''.join(out), '', 0

    def connect(self):
        pass

    def disconnect(self):
        pass

    # -- transport ---------------------------------------------------------
    def run_sudo_command(self, command, timeout=60):
        self.commands.append(command)
        encoded = re.match(r"sh -c 'echo ([A-Za-z0-9+/=]+) \| base64 -d \| sh'",
                           command)
        if encoded:
            self.script_calls.append(command)
            decoded = base64.b64decode(encoded.group(1)).decode('utf-8')
            return self.run_sudo_command(decoded, timeout)
        if '@@CONN1_' in command:
            self.script_calls.append(command)
            return self._collect_reply(command)
        if '@@CONNSNAP_' in command:
            self.script_calls.append(command)
            return self._snapshot_reply(command)
        if 'show' in command and ('awg show' in command or 'wg show' in command):
            return self.show_out, self.show_err, self.show_rc
        if command.startswith('docker exec') and ' rm -f ' in command \
                and 'conn_monitor_status.json' in command:
            if self.fail_invalidate_status:
                return '', 'rm failed', 1
            self.files.pop('status', None)
            return '', '', 0
        if command.startswith('docker cp '):
            kind = self._kind_from_text(command)
            if kind and self.busy_cp.get(kind):
                mode = self.busy_cp[kind]
                if mode == 'tuple':
                    return '', ('SSH to 203.0.113.5 is still busy with a '
                                'previous command'), -1
                if mode == 'backoff':
                    raise awg_module.SSHBackoff('backing off')
                raise awg_module.SSHBusy('still busy')
            if kind and self.fail_cp.get(kind):
                return '', 'cp failed', 1
            tokens = shlex.split(command)
            if len(tokens) >= 4:
                host_path = tokens[2]
                target = tokens[3].split(':', 1)[1]
                if host_path in self.host_files:
                    self.temp_files[target] = self.host_files[host_path]
            return '', '', 0
        if ' mv ' in command and 'conn_' in command:
            kind = self._kind_from_text(command)
            if kind and self.busy_mv.get(kind):
                mode = self.busy_mv[kind]
                if mode == 'tuple':
                    return '', ('SSH to 203.0.113.5 is still busy with a '
                                'previous command'), -1
                if mode == 'backoff':
                    raise awg_module.SSHBackoff('backing off')
                raise awg_module.SSHBusy('still busy')
            if kind and self.fail_mv.get(kind):
                return '', 'mv failed', 1
            match = re.search(r"(/\S+\.tmp)\s+(/\S+conn_\w+\.json)",
                              command)
            if match:
                tmp_path, final_path = match.groups()
                base = final_path.rsplit('/', 1)[-1]
                if base == 'conn_monitor_status.json':
                    final_key = 'status'
                else:
                    final_key = base.replace('conn_', '').replace('.json', '')
                if tmp_path in self.temp_files:
                    self.files[final_key] = self.temp_files.pop(tmp_path)
            return '', '', 0
        if command.startswith('rm -f /tmp/_amnz_'):
            kind = self._kind_from_text(command)
            if kind and self.fail_rm.get(kind):
                return '', 'rm failed', 1
            tokens = shlex.split(command)
            if len(tokens) >= 3:
                self.host_files.pop(tokens[-1], None)
            return '', '', 0
        if 'cat ' in command and '/opt/amnezia/awg/' in command:
            kind = self._kind_from_text(command)
            if kind and kind in self.files:
                return self.files[kind], '', 0
            return '', '', 1
        return '', '', 1

    def run_command(self, command, timeout=60):
        return self.run_sudo_command(command, timeout)

    def upload_file(self, content, remote_path):
        kind = self._kind_from_text(remote_path)
        if kind and self.busy_upload.get(kind):
            mode = self.busy_upload[kind]
            if mode == 'ssh_backoff':
                raise awg_module.SSHBackoff('SSH recently failed, backing off')
            raise awg_module.SSHBusy('SSH to 203.0.113.5 is still busy')
        if kind and self.fail_upload.get(kind):
            return False
        self.host_files[remote_path] = content
        return True


def manager(ssh, config=None):
    mgr = AWGManager(ssh)
    config_text = ssh.config if config is None else config
    mgr._get_server_config = mock.Mock(return_value=config_text)
    mgr._get_clients_table = mock.Mock(return_value=[])
    mgr._wg_show = mock.Mock(return_value={})
    mgr._parse_peers_from_config = mock.Mock(return_value={})
    return mgr


def reset_state():
    with awg_module._CONN_MONITOR_REGISTRY_GUARD:
        awg_module._CONN_MONITOR_LOCKS.clear()
        awg_module._CONN_REFRESH_STATE.clear()


class ProducerParserTests(unittest.TestCase):
    def setUp(self):
        reset_state()

    def test_procfs_success_keeps_legacy_path_and_skips_conntrack(self):
        ssh = FakeSSH()
        ssh.config = CONFIG_V4
        result = manager(ssh)._collect_conn_count_result('awg')
        self.assertEqual(result.status, 'ok')
        self.assertEqual(result.source, 'procfs')
        self.assertEqual(result.counts, {'10.8.1.17': 897})
        self.assertEqual(ssh.producer_calls, ['proc'])

    def test_missing_procfs_uses_conntrack_and_returns_same_counts(self):
        proc_ssh = FakeSSH()
        proc = manager(proc_ssh)._collect_conn_count_result('awg')
        cli_ssh = FakeSSH()
        cli_ssh.proc_rc = 1
        cli_ssh.proc_out = ''
        cli_ssh.v6_out = V6_OK
        cli_ssh.show_out = SHOW_V6
        cli = manager(cli_ssh)._collect_conn_count_result('awg')
        self.assertEqual(cli.status, 'ok')
        self.assertEqual(cli.source, 'conntrack')
        self.assertEqual(cli.counts['10.8.1.17'], proc.counts['10.8.1.17'])
        self.assertIn('v4', cli_ssh.producer_calls)
        self.assertIn('v6', cli_ssh.producer_calls)

    def test_procfs_read_error_falls_back(self):
        for rc in (1, 13):
            with self.subTest(rc=rc):
                reset_state()
                ssh = FakeSSH()
                ssh.proc_rc = rc
                ssh.proc_out = ''
                ssh.config = CONFIG_V4
                result = manager(ssh)._collect_conn_count_result('awg')
                self.assertEqual(result.status, 'ok')
                self.assertEqual(result.source, 'conntrack')

    def test_dual_procfs_without_ipv6_records_is_ok(self):
        # A successful procfs read is a complete measurement: a dual-stack
        # tunnel with only IPv4 flow records simply has no IPv6 peers online,
        # which is not an ipv6_unavailable signal.
        ssh = FakeSSH()
        ssh.config = CONFIG_DUAL
        ssh.proc_out = PROC_OK  # IPv4-only flow records
        ssh.proc_rc = 0
        ssh.show_out = SHOW_V6
        result = manager(ssh)._collect_conn_count_result('awg')
        self.assertEqual(result.status, 'ok')
        self.assertEqual(result.source, 'procfs')
        self.assertIsNone(result.error_code)
        self.assertEqual(result.families, ['ipv4', 'ipv6'])
        self.assertEqual(result.counts, {'10.8.1.17': 897})
        self.assertEqual(ssh.producer_calls, ['proc'])

    def test_procfs_empty_is_success_and_does_not_fall_back(self):
        ssh = FakeSSH()
        ssh.proc_out = ''
        ssh.proc_rc = 0
        result = manager(ssh)._collect_conn_count_result('awg')
        self.assertEqual(result.status, 'ok')
        self.assertEqual(result.counts, {})
        self.assertEqual(result.source, 'procfs')
        self.assertEqual(ssh.producer_calls, ['proc'])

    def test_conntrack_empty_is_success(self):
        ssh = FakeSSH()
        ssh.proc_rc = 1
        ssh.proc_out = ''
        ssh.v4_out = ''
        ssh.v4_rc = 0
        ssh.config = CONFIG_V4
        result = manager(ssh)._collect_conn_count_result('awg')
        self.assertEqual(result.status, 'ok')
        self.assertEqual(result.counts, {})
        self.assertEqual(result.source, 'conntrack')

    def test_conntrack_missing_is_distinct_from_unavailable(self):
        missing = FakeSSH()
        missing.proc_rc = 1
        missing.proc_out = ''
        missing.v4_rc = 127
        missing.v4_out = ''
        missing.config = CONFIG_V4
        r_missing = manager(missing)._collect_conn_count_result('awg')
        unavailable = FakeSSH()
        unavailable.proc_rc = 1
        unavailable.proc_out = ''
        unavailable.v4_rc = 1
        unavailable.v4_out = ''
        unavailable.config = CONFIG_V4
        r_unavail = manager(unavailable)._collect_conn_count_result('awg')
        self.assertEqual(r_missing.status, 'degraded')
        self.assertEqual(r_missing.error_code, 'conntrack_missing')
        self.assertEqual(r_unavail.status, 'degraded')
        self.assertEqual(r_unavail.error_code, 'conntrack_unavailable')

    def test_conntrack_partial_stdout_on_failure_is_discarded(self):
        ssh = FakeSSH()
        ssh.proc_rc = 1
        ssh.proc_out = ''
        ssh.v4_rc = 1
        ssh.v4_out = V4_OK
        ssh.config = CONFIG_V4
        result = manager(ssh)._collect_conn_count_result('awg')
        self.assertEqual(result.status, 'degraded')
        self.assertIsNone(result.counts)

    def test_only_instance_container_is_queried(self):
        ssh = FakeSSH()
        ssh.config = CONFIG_V4
        result = manager(ssh)._collect_conn_count_result('awg3__2')
        self.assertEqual(result.status, 'ok')
        joined = '\n'.join(ssh.script_calls)
        self.assertIn('amnezia-awg3-2', joined)
        self.assertNotIn('docker exec -i amnezia-awg3 ', joined)

    def test_run_script_used_for_root_and_sudo(self):
        for root in (True, False):
            with self.subTest(root=root):
                ssh = FakeSSH(root=root)
                ssh.config = CONFIG_V4
                result = manager(ssh)._collect_conn_count_result('awg')
                self.assertEqual(result.status, 'ok')
                self.assertTrue(ssh.script_calls)
                if root:
                    self.assertIn('@@CONN1_', ssh.script_calls[0])
                else:
                    self.assertIn('base64 -d | sh', ssh.script_calls[0])
                    self.assertNotIn('@@CONN1_', ssh.script_calls[0])

    def test_missing_required_marker_is_truncated(self):
        ssh = FakeSSH()
        ssh.omit_section = 'PROC'
        result = manager(ssh)._collect_conn_count_result('awg')
        self.assertEqual(result.status, 'degraded')
        self.assertEqual(result.error_code, 'conntrack_output_truncated')

    def test_duplicate_unknown_or_trailing_section_is_rejected(self):
        for tail in ('@@MARKER@@!EXTRA 0', 'trailing garbage'):
            with self.subTest(tail=tail):
                reset_state()
                ssh = FakeSSH()
                ssh.config = CONFIG_V4
                ssh.raw_collect = (
                    PROC_OK + '@@MARKER@@!PROC 0\n' + tail + '\n')
                result = manager(ssh)._collect_conn_count_result('awg')
                self.assertEqual(result.status, 'degraded')
                self.assertEqual(result.error_code,
                                 'conntrack_output_truncated')

    def test_garbage_compact_line_is_parse_error(self):
        ssh = FakeSSH()
        ssh.proc_out = 'garbage line\n'
        ssh.config = CONFIG_V4
        ssh.v4_out = 'garbage line\n'
        ssh.v4_rc = 0
        result = manager(ssh)._collect_conn_count_result('awg')
        self.assertEqual(result.status, 'degraded')
        self.assertEqual(result.error_code, 'conntrack_parse_error')

    def test_proc_parse_error_keeps_fallback_producer_rc_priority(self):
        for rc, code in ((127, 'conntrack_missing'),
                         (1, 'conntrack_unavailable')):
            with self.subTest(rc=rc):
                reset_state()
                ssh = FakeSSH()
                ssh.proc_out = 'garbage line\n'
                ssh.config = CONFIG_V4
                ssh.v4_rc = rc
                ssh.v4_out = V4_OK
                result = manager(ssh)._collect_conn_count_result('awg')
                self.assertEqual(result.status, 'degraded')
                self.assertEqual(result.error_code, code)
                self.assertEqual(result.error_stage, 'V4')
                self.assertIsNone(result.counts)

    def test_conntrack_producer_wrapped_in_timeout(self):
        for family in ('ipv4', 'ipv6'):
            snippet = AWGManager._conn_section_snippet(
                'V4', '@@m@@', 'uid', family)
            self.assertIn('command -v timeout', snippet)
            self.assertIn('timeout 55', snippet)
            self.assertIn('$tmo conntrack -L -f ' + family, snippet)

    def test_remote_timeout_rc_is_conntrack_timeout(self):
        ssh = FakeSSH()
        ssh.proc_rc = 1
        ssh.proc_out = ''
        ssh.config = CONFIG_V4
        ssh.v4_rc = 124
        ssh.v4_out = ''
        result = manager(ssh)._collect_conn_count_result('awg')
        self.assertEqual(result.status, 'degraded')
        self.assertEqual(result.error_code, 'conntrack_timeout')
        self.assertEqual(result.error_stage, 'V4')

    def test_pipeline_stage_rc_is_captured_for_all_stages(self):
        snippet = AWGManager._conn_section_snippet(
            'PROC', '@@m@@', 'uid', 'proc')
        self.assertGreaterEqual(snippet.count('echo $? >'), 6)
        for stage in ('tr ', 'grep ', 'cut ', 'sort', 'uniq'):
            self.assertIn(stage, snippet)
        self.assertIn('trf=', snippet)
        self.assertIn('cutf=', snippet)
        self.assertIn('sortf=', snippet)
        self.assertIn('uniqf=', snippet)

    def test_records_without_src_and_invalid_ips_are_not_counted(self):
        ssh = FakeSSH()
        ssh.config = CONFIG_V4
        ssh.proc_out = ("  5 not-an-ip\n  7 34.225.159.174\n"
                        "  9 10.8.1.17\n")
        result = manager(ssh)._collect_conn_count_result('awg')
        self.assertEqual(result.status, 'ok')
        self.assertEqual(result.counts, {'10.8.1.17': 9})

    def test_output_over_limit_is_rejected_for_procfs_and_conntrack(self):
        big = '  1 10.8.1.17\n' + (' ' * (4 * 1024 * 1024))
        proc_ssh = FakeSSH()
        proc_ssh.proc_out = big
        proc_ssh.config = CONFIG_V4
        proc_ssh.v4_out = big
        proc_ssh.v4_rc = 0
        proc = manager(proc_ssh)._collect_conn_count_result('awg')
        self.assertEqual(proc.status, 'degraded')
        self.assertEqual(proc.error_code, 'conntrack_output_too_large')
        cli_ssh = FakeSSH()
        cli_ssh.proc_rc = 1
        cli_ssh.proc_out = ''
        cli_ssh.v4_out = big
        cli_ssh.config = CONFIG_V4
        cli = manager(cli_ssh)._collect_conn_count_result('awg')
        self.assertEqual(cli.status, 'degraded')
        self.assertEqual(cli.error_code, 'conntrack_output_too_large')

    def test_ssh_busy_is_busy_and_not_degraded(self):
        ssh = FakeSSH()
        ssh.outer_code = -1
        ssh.outer_err = 'SSH to 203.0.113.5 is still busy with a previous command'
        result = manager(ssh)._collect_conn_count_result('awg')
        self.assertEqual(result.status, 'busy')
        self.assertEqual(result.error_code, 'ssh_busy')
        self.assertTrue(result.retry_pending)

    def test_ssh_backoff_is_busy_not_conntrack_failure(self):
        ssh = FakeSSH()
        with mock.patch.object(
                ssh, 'run_sudo_command',
                side_effect=awg_module.SSHBackoff('backing off')):
            result = manager(ssh)._collect_conn_count_result('awg')
        self.assertEqual(result.status, 'busy')
        self.assertEqual(result.error_code, 'ssh_backoff')

    def test_negative_one_interrupted_is_not_timeout_or_unavailable(self):
        ssh = FakeSSH()
        ssh.outer_code = -1
        ssh.outer_err = 'SSH connection lost while running the command'
        result = manager(ssh)._collect_conn_count_result('awg')
        self.assertEqual(result.status, 'busy')
        self.assertEqual(result.error_code, 'ssh_interrupted')

    def test_explicit_ssh_timeout_has_separate_code(self):
        ssh = FakeSSH()
        ssh.outer_code = -1
        ssh.outer_err = 'SSH command timed out after 60s'
        result = manager(ssh)._collect_conn_count_result('awg')
        self.assertEqual(result.status, 'busy')
        self.assertEqual(result.error_code, 'ssh_timeout')
        self.assertNotEqual(result.error_code, 'conntrack_timeout')

    def test_liveness_ssh_busy_is_transient_busy_not_degraded(self):
        ssh = FakeSSH()
        ssh.show_rc = -1
        ssh.show_err = ('SSH to 203.0.113.5 is still busy with a previous '
                        'command')
        result = manager(ssh)._collect_conn_count_result('awg')
        self.assertEqual(result.status, 'busy')
        self.assertEqual(result.error_code, 'ssh_busy')
        self.assertTrue(result.retry_pending)

    def test_liveness_ssh_backoff_exception_is_busy_not_raised(self):
        ssh = FakeSSH()
        original = ssh.run_sudo_command

        def sudo(command, timeout=60):
            if 'awg show' in command:
                raise awg_module.SSHBackoff('SSH recently failed, backing off')
            return original(command, timeout)

        ssh.run_sudo_command = sudo
        result = manager(ssh)._collect_conn_count_result('awg')
        self.assertEqual(result.status, 'busy')
        self.assertEqual(result.error_code, 'ssh_backoff')
        self.assertTrue(result.retry_pending)

    def test_liveness_transport_timeout_and_interrupt_are_busy(self):
        cases = (
            ('SSH command timed out after 60s', 'ssh_timeout'),
            ('SSH connection lost while running the command', 'ssh_interrupted'),
        )
        for err, code in cases:
            with self.subTest(code=code):
                reset_state()
                ssh = FakeSSH()
                ssh.show_rc = -1
                ssh.show_err = err
                result = manager(ssh)._collect_conn_count_result('awg')
                self.assertEqual(result.status, 'busy')
                self.assertEqual(result.error_code, code)
                self.assertTrue(result.retry_pending)

    def test_config_read_busy_is_busy_not_invalid_network(self):
        cases = (
            ('still busy', 'ssh_busy'),
            ('backing off', 'ssh_backoff'),
            ('recently failed', 'ssh_backoff'),
        )
        for text, code in cases:
            with self.subTest(text=text):
                reset_state()
                ssh = FakeSSH()
                mgr = manager(ssh)
                mgr._get_server_config = mock.Mock(side_effect=RuntimeError(
                    'Failed to get server config: SSH to 203.0.113.5 is '
                    + text + ' with a previous command'))
                result = mgr._collect_conn_count_result('awg')
                self.assertEqual(result.status, 'busy')
                self.assertEqual(result.error_code, code)
                self.assertTrue(result.retry_pending)
                self.assertEqual(ssh.script_calls, [])
        reset_state()
        ssh = FakeSSH()
        mgr = manager(ssh)
        mgr._get_server_config = mock.Mock(side_effect=TimeoutError())
        result = mgr._collect_conn_count_result('awg')
        self.assertEqual(result.status, 'busy')
        self.assertEqual(result.error_code, 'ssh_timeout')
        self.assertTrue(result.retry_pending)

    def test_config_read_failure_still_invalid_network(self):
        ssh = FakeSSH()
        mgr = manager(ssh)
        mgr._get_server_config = mock.Mock(side_effect=RuntimeError(
            'Failed to get server config: container not running'))
        result = mgr._collect_conn_count_result('awg')
        self.assertEqual(result.status, 'degraded')
        self.assertEqual(result.error_code, 'invalid_peer_network')
        self.assertEqual(ssh.script_calls, [])

    def test_attempt_deadline_cuts_slow_producers_in_the_transport(self):
        original_deadline = awg_module.CONN_ATTEMPT_DEADLINE_SECONDS
        original_overhead = awg_module.CONN_SSH_WORST_CASE_OVERHEAD
        original_floor = awg_module.CONN_SSH_TIMEOUT_FLOOR
        awg_module.CONN_ATTEMPT_DEADLINE_SECONDS = 0.1
        awg_module.CONN_SSH_WORST_CASE_OVERHEAD = 0.05
        awg_module.CONN_SSH_TIMEOUT_FLOOR = 0.02
        try:
            reset_state()
            ssh = FakeSSH()
            ssh.proc_rc = 1
            ssh.proc_out = ''
            ssh.config = CONFIG_V4
            needed = 0.24  # both conntrack producers are slow
            requested = []

            def honest(command, timeout=60):
                # A transport that honours the timeout it was given: the
                # call is cut when the budget cannot cover the work.
                if '@@CONN1_' in command:
                    requested.append(timeout)
                    if timeout < needed:
                        raise TimeoutError(
                            f'SSH command timed out after {timeout:.2f}s')
                    time.sleep(needed)
                return ssh_original(command, timeout)

            ssh_original = ssh.run_sudo_command
            ssh.run_sudo_command = honest
            started = time.monotonic()
            result = manager(ssh)._collect_conn_count_result('awg')
            elapsed = time.monotonic() - started
            self.assertEqual(result.status, 'busy')
            self.assertTrue(result.retry_pending)
            self.assertIn(result.error_code, ('ssh_timeout', 'attempt_timeout'))
            # Primary, deterministic proof: the timeout handed to the
            # transport fits the attempt budget including the real
            # transport worst case (2*timeout + overhead), so the call can
            # never cover both slow producers, and no liveness follows.
            self.assertTrue(requested)
            for timeout in requested:
                self.assertLessEqual(
                    2 * timeout + awg_module.CONN_SSH_WORST_CASE_OVERHEAD,
                    awg_module.CONN_ATTEMPT_DEADLINE_SECONDS)
                self.assertLess(timeout, needed)
            self.assertNotIn('awg show', '\n'.join(ssh.commands))
            # Wall clock only as a generous sanity margin: the attempt never
            # runs away, whatever the host scheduling does.
            self.assertLess(elapsed,
                            awg_module.CONN_ATTEMPT_DEADLINE_SECONDS + 0.5)
        finally:
            awg_module.CONN_ATTEMPT_DEADLINE_SECONDS = original_deadline
            awg_module.CONN_SSH_WORST_CASE_OVERHEAD = original_overhead
            awg_module.CONN_SSH_TIMEOUT_FLOOR = original_floor

    def test_attempt_deadline_covers_two_slow_producers(self):
        original_deadline = awg_module.CONN_ATTEMPT_DEADLINE_SECONDS
        original_overhead = awg_module.CONN_SSH_WORST_CASE_OVERHEAD
        original_floor = awg_module.CONN_SSH_TIMEOUT_FLOOR
        awg_module.CONN_ATTEMPT_DEADLINE_SECONDS = 0.1
        awg_module.CONN_SSH_WORST_CASE_OVERHEAD = 0.05
        awg_module.CONN_SSH_TIMEOUT_FLOOR = 0.02
        try:
            reset_state()
            ssh = FakeSSH()
            ssh.proc_rc = 1
            ssh.proc_out = ''
            ssh.config = CONFIG_V4
            original = ssh.run_sudo_command

            def slow(command, timeout=60):
                if '@@CONN1_' in command:
                    # Two slow producers (conntrack V4 and V6) inside one
                    # composite script already burn the whole attempt.
                    time.sleep(0.12)
                    reply = original(command, timeout)
                    time.sleep(0.12)
                    return reply
                return original(command, timeout)

            ssh.run_sudo_command = slow
            result = manager(ssh)._collect_conn_count_result('awg')
            self.assertEqual(result.status, 'busy')
            self.assertEqual(result.error_code, 'attempt_timeout')
            self.assertEqual(result.error_stage, 'deadline')
            self.assertTrue(result.retry_pending)
            # The deadline is enforced before the liveness stage.
            self.assertNotIn('awg show', '\n'.join(ssh.commands))
        finally:
            awg_module.CONN_ATTEMPT_DEADLINE_SECONDS = original_deadline
            awg_module.CONN_SSH_WORST_CASE_OVERHEAD = original_overhead
            awg_module.CONN_SSH_TIMEOUT_FLOOR = original_floor

    def test_liveness_call_gets_the_sized_budget(self):
        original_deadline = awg_module.CONN_ATTEMPT_DEADLINE_SECONDS
        original_overhead = awg_module.CONN_SSH_WORST_CASE_OVERHEAD
        original_floor = awg_module.CONN_SSH_TIMEOUT_FLOOR
        awg_module.CONN_ATTEMPT_DEADLINE_SECONDS = 30
        awg_module.CONN_SSH_WORST_CASE_OVERHEAD = 0.05
        awg_module.CONN_SSH_TIMEOUT_FLOOR = 0.02
        try:
            reset_state()
            ssh = FakeSSH()
            ssh.config = CONFIG_V4
            seen = []
            original = ssh.run_sudo_command

            def watch(command, timeout=60):
                seen.append(timeout)
                return original(command, timeout)

            ssh.run_sudo_command = watch
            result = manager(ssh)._collect_conn_count_result('awg')
            self.assertEqual(result.status, 'ok')
            # Every SSH call of the attempt carries a sized budget, never
            # the default one.
            self.assertEqual(len(seen), 2)
            for timeout in seen:
                self.assertLess(timeout, 60)
                self.assertLessEqual(timeout, 30.0)
        finally:
            awg_module.CONN_ATTEMPT_DEADLINE_SECONDS = original_deadline
            awg_module.CONN_SSH_WORST_CASE_OVERHEAD = original_overhead
            awg_module.CONN_SSH_TIMEOUT_FLOOR = original_floor

    def test_deadline_ssh_timeout_covers_transport_worst_case(self):
        # Sizing proof for the production constants: the worst case the SSH
        # manager can add on top of 2*timeout (kill switch, stream drain,
        # exec-lock queue) still fits inside the attempt deadline.
        timeout = awg_module.AWGManager._deadline_ssh_timeout(
            time.monotonic() + awg_module.CONN_ATTEMPT_DEADLINE_SECONDS)
        worst = 2 * timeout + awg_module.CONN_SSH_WORST_CASE_OVERHEAD
        self.assertGreaterEqual(timeout,
                                awg_module.CONN_SSH_TIMEOUT_FLOOR)
        self.assertLessEqual(
            worst, awg_module.CONN_ATTEMPT_DEADLINE_SECONDS)

    def test_small_remaining_budget_skips_ssh_entirely(self):
        # A remaining budget that cannot fit even the smallest SSH call
        # (worst case 2*floor + overhead) must not open one - not even the
        # config read - and the attempt reports the deadline immediately.
        original_deadline = awg_module.CONN_ATTEMPT_DEADLINE_SECONDS
        try:
            for remaining in (36.99, 20, 1):
                with self.subTest(remaining=remaining):
                    reset_state()
                    awg_module.CONN_ATTEMPT_DEADLINE_SECONDS = remaining
                    ssh = FakeSSH()
                    mgr = manager(ssh)
                    config_calls = []
                    original_config = mgr._get_server_config

                    def config_spy(protocol_type, timeout=None):
                        config_calls.append(timeout)
                        return original_config(protocol_type)

                    mgr._get_server_config = config_spy
                    result = mgr._collect_conn_count_result('awg')
                    self.assertEqual(result.status, 'busy')
                    self.assertEqual(result.error_code, 'attempt_timeout')
                    self.assertEqual(result.error_stage, 'deadline')
                    self.assertTrue(result.retry_pending)
                    # No SSH call and not even a config read happened.
                    self.assertEqual(ssh.commands, [])
                    self.assertEqual(ssh.script_calls, [])
                    self.assertEqual(config_calls, [])
        finally:
            awg_module.CONN_ATTEMPT_DEADLINE_SECONDS = original_deadline

    def test_minimum_fitting_budget_runs_with_sized_timeout(self):
        # Once the remaining budget can fit the smallest call, the attempt
        # proceeds and every call carries a timeout whose worst case still
        # fits the budget.
        original_deadline = awg_module.CONN_ATTEMPT_DEADLINE_SECONDS
        try:
            for deadline in (37.5, 60):
                with self.subTest(deadline=deadline):
                    reset_state()
                    awg_module.CONN_ATTEMPT_DEADLINE_SECONDS = deadline
                    ssh = FakeSSH()
                    seen = []
                    original = ssh.run_sudo_command

                    def watch(command, timeout=60):
                        seen.append(timeout)
                        return original(command, timeout)

                    ssh.run_sudo_command = watch
                    result = manager(ssh)._collect_conn_count_result('awg')
                    self.assertEqual(result.status, 'ok')
                    self.assertTrue(seen)
                    for timeout in seen:
                        self.assertLessEqual(
                            2 * timeout
                            + awg_module.CONN_SSH_WORST_CASE_OVERHEAD,
                            deadline)
        finally:
            awg_module.CONN_ATTEMPT_DEADLINE_SECONDS = original_deadline

    def test_config_success_with_spent_budget_skips_collect(self):
        # A successful config read that consumed almost the whole budget
        # must not be followed by a collect call: no SSH stage starts when
        # the remaining budget cannot fit one.
        original_deadline = awg_module.CONN_ATTEMPT_DEADLINE_SECONDS
        original_overhead = awg_module.CONN_SSH_WORST_CASE_OVERHEAD
        original_floor = awg_module.CONN_SSH_TIMEOUT_FLOOR
        awg_module.CONN_ATTEMPT_DEADLINE_SECONDS = 0.2
        awg_module.CONN_SSH_WORST_CASE_OVERHEAD = 0.05
        awg_module.CONN_SSH_TIMEOUT_FLOOR = 0.02
        try:
            reset_state()
            ssh = FakeSSH()
            mgr = manager(ssh)
            config_calls = []

            def slow_config(protocol_type, timeout=None):
                config_calls.append(timeout)
                # The config read consumed almost the whole budget.
                time.sleep(0.15)
                return CONFIG_V4

            mgr._get_server_config = slow_config
            started = time.monotonic()
            result = mgr._collect_conn_count_result('awg')
            elapsed = time.monotonic() - started
            self.assertEqual(result.status, 'busy')
            self.assertEqual(result.error_code, 'attempt_timeout')
            self.assertEqual(result.error_stage, 'deadline')
            self.assertTrue(result.retry_pending)
            # The config read itself ran (the guard before it passed) ...
            self.assertEqual(len(config_calls), 1)
            self.assertIsNotNone(config_calls[0])
            # ... but the collect script never opened an SSH call.
            self.assertEqual(ssh.script_calls, [])
            self.assertEqual(ssh.commands, [])
            # Wall clock only as a generous sanity margin.
            self.assertLess(elapsed,
                            awg_module.CONN_ATTEMPT_DEADLINE_SECONDS + 0.5)
        finally:
            awg_module.CONN_ATTEMPT_DEADLINE_SECONDS = original_deadline
            awg_module.CONN_SSH_WORST_CASE_OVERHEAD = original_overhead
            awg_module.CONN_SSH_TIMEOUT_FLOOR = original_floor

    def test_config_read_is_bounded_by_the_attempt_budget(self):
        original_deadline = awg_module.CONN_ATTEMPT_DEADLINE_SECONDS
        original_overhead = awg_module.CONN_SSH_WORST_CASE_OVERHEAD
        original_floor = awg_module.CONN_SSH_TIMEOUT_FLOOR
        awg_module.CONN_ATTEMPT_DEADLINE_SECONDS = 0.5
        awg_module.CONN_SSH_WORST_CASE_OVERHEAD = 0.1
        awg_module.CONN_SSH_TIMEOUT_FLOOR = 0.02
        try:
            reset_state()
            ssh = FakeSSH()
            seen = []

            def slow_config(protocol_type, timeout=None):
                # A slow config read that respects the timeout it is given.
                seen.append(timeout)
                time.sleep(min(0.2, timeout if timeout is not None else 0.2))
                return CONFIG_V4

            mgr = manager(ssh)
            mgr._get_server_config = slow_config
            started = time.monotonic()
            result = mgr._collect_conn_count_result('awg')
            elapsed = time.monotonic() - started
            self.assertEqual(result.status, 'ok')
            # Primary, deterministic proof: the config read received a
            # sized budget, not the default one.
            self.assertEqual(len(seen), 1)
            self.assertIsNotNone(seen[0])
            self.assertLess(seen[0], 60)
            self.assertLessEqual(
                2 * seen[0] + awg_module.CONN_SSH_WORST_CASE_OVERHEAD,
                awg_module.CONN_ATTEMPT_DEADLINE_SECONDS)
            # Wall clock only as a generous sanity margin.
            self.assertLess(elapsed,
                            awg_module.CONN_ATTEMPT_DEADLINE_SECONDS + 0.5)
        finally:
            awg_module.CONN_ATTEMPT_DEADLINE_SECONDS = original_deadline
            awg_module.CONN_SSH_WORST_CASE_OVERHEAD = original_overhead
            awg_module.CONN_SSH_TIMEOUT_FLOOR = original_floor

    def test_collect_call_fits_transport_worst_case_in_deadline(self):
        original_deadline = awg_module.CONN_ATTEMPT_DEADLINE_SECONDS
        original_overhead = awg_module.CONN_SSH_WORST_CASE_OVERHEAD
        original_floor = awg_module.CONN_SSH_TIMEOUT_FLOOR
        awg_module.CONN_ATTEMPT_DEADLINE_SECONDS = 0.5
        awg_module.CONN_SSH_WORST_CASE_OVERHEAD = 0.1
        awg_module.CONN_SSH_TIMEOUT_FLOOR = 0.02
        try:
            reset_state()
            ssh = FakeSSH()
            ssh.proc_rc = 1
            ssh.proc_out = ''
            ssh.config = CONFIG_V4
            original = ssh.run_sudo_command
            requested = []

            def worst_case(command, timeout=60):
                if '@@CONN1_' in command:
                    # The real transport can block for up to
                    # 2*timeout + overhead on one call.
                    requested.append(timeout)
                    time.sleep(2 * timeout
                               + awg_module.CONN_SSH_WORST_CASE_OVERHEAD)
                return original(command, timeout)

            ssh.run_sudo_command = worst_case
            started = time.monotonic()
            result = manager(ssh)._collect_conn_count_result('awg')
            elapsed = time.monotonic() - started
            self.assertEqual(result.status, 'busy')
            self.assertEqual(result.error_code, 'attempt_timeout')
            self.assertTrue(result.retry_pending)
            # Primary, deterministic proof: the timeout the attempt issued
            # has a worst case that fits inside the budget.
            self.assertTrue(requested)
            for timeout in requested:
                self.assertLessEqual(
                    2 * timeout + awg_module.CONN_SSH_WORST_CASE_OVERHEAD,
                    awg_module.CONN_ATTEMPT_DEADLINE_SECONDS)
            # Wall clock only as a generous sanity margin: the attempt never
            # runs away, whatever the host scheduling does.
            self.assertLess(elapsed,
                            awg_module.CONN_ATTEMPT_DEADLINE_SECONDS + 0.5)
        finally:
            awg_module.CONN_ATTEMPT_DEADLINE_SECONDS = original_deadline
            awg_module.CONN_SSH_WORST_CASE_OVERHEAD = original_overhead
            awg_module.CONN_SSH_TIMEOUT_FLOOR = original_floor

    def test_cli_liveness_ssh_busy_is_busy_not_degraded(self):
        ssh = FakeSSH()
        ssh.proc_rc = 1
        ssh.proc_out = ''
        ssh.config = CONFIG_V4
        ssh.show_rc = -1
        ssh.show_err = 'SSH to 203.0.113.5 is still busy with a previous command'
        result = manager(ssh)._collect_conn_count_result('awg')
        self.assertEqual(result.status, 'busy')
        self.assertEqual(result.error_code, 'ssh_busy')
        self.assertTrue(result.retry_pending)

    def test_producer_rc_priority_and_write_error_is_last(self):
        ssh = FakeSSH()
        ssh.proc_rc = 1
        ssh.proc_out = 'garbage\n'
        ssh.v4_out = 'garbage\n'
        ssh.v4_rc = 1
        ssh.config = CONFIG_V4
        result = manager(ssh)._collect_conn_count_result('awg')
        self.assertEqual(result.error_code, 'conntrack_unavailable')
        self.assertEqual(result.error_stage, 'V4')


class NetworkLivenessTests(unittest.TestCase):
    def setUp(self):
        reset_state()

    def test_invalid_peer_network_is_strict(self):
        for config in (
                'Address = bad/24\n',
                'Address = 10.8.1.1/24, bad\n',
                'Address = 10.8.1.1/24, fd00:1234::1\n',
                'ListenPort = 1\n',
        ):
            with self.subTest(config=config):
                ssh = FakeSSH()
                mgr = manager(ssh, config=config)
                result = mgr._collect_conn_count_result('awg')
                self.assertEqual(result.status, 'degraded')
                self.assertEqual(result.error_code, 'invalid_peer_network')
                self.assertEqual(ssh.script_calls, [])

    def test_ipv6_prefix_comes_from_second_address_part(self):
        ssh = FakeSSH()
        mgr = manager(ssh, config=CONFIG_DUAL)
        net4, net6 = mgr._peer_networks_strict('awg')
        self.assertEqual(str(net4), '10.8.1.0/24')
        self.assertEqual(str(net6), 'fd00:1234::/64')

    def test_ipv6_command_is_not_run_for_ipv4_only(self):
        ssh = FakeSSH()
        ssh.config = CONFIG_V4
        mgr = manager(ssh)
        result = mgr._collect_conn_count_result('awg')
        self.assertEqual(result.status, 'ok')
        self.assertEqual(ssh.producer_calls, ['proc'])

    def test_ipv6_failure_marks_partial_without_losing_ipv4(self):
        ssh = FakeSSH()
        ssh.proc_rc = 1
        ssh.proc_out = ''
        ssh.v6_rc = 1
        ssh.v6_out = ''
        ssh.show_out = SHOW_LIVE
        mgr = manager(ssh)
        result = mgr._collect_conn_count_result('awg')
        self.assertEqual(result.status, 'partial')
        self.assertEqual(result.error_code, 'ipv6_unavailable')
        self.assertEqual(result.counts, {'10.8.1.17': 897})

    def test_all_allowed_ips_of_live_peer_are_used(self):
        mgr = manager(FakeSSH())
        live = mgr._connected_peer_ips('awg') if False else None
        ssh = FakeSSH()
        ssh.show_out = SHOW_V6
        mgr = manager(ssh)
        self.assertEqual(mgr._connected_peer_ips('awg'),
                         {'10.8.1.17', 'fd00:1234::11'})

    def test_liveness_failure_is_degraded_not_empty(self):
        ssh = FakeSSH()
        ssh.show_out = ''
        ssh.show_rc = 1
        result = manager(ssh)._collect_conn_count_result('awg')
        self.assertEqual(result.status, 'degraded')
        self.assertEqual(result.error_code, 'liveness_unavailable')

    def test_malformed_awg_show_is_not_empty_success(self):
        samples = {
            'garbage': 'hello world\n',
            'empty peer': 'interface: awg0\npeer:\n  allowed ips: 10.8.1.17/32\n',
            'bad allowed ips': 'interface: awg0\npeer: K\n  allowed ips: nope\n',
            'bad handshake': ('interface: awg0\npeer: K\n  allowed ips: 10.8.1.17/32\n'
                              '  latest handshake: soon\n'),
            'truncated': 'interface: awg0\npeer: K\n',
        }
        for name, text in samples.items():
            with self.subTest(name=name):
                reset_state()
                ssh = FakeSSH()
                ssh.show_out = text
                result = manager(ssh)._collect_conn_count_result('awg')
                self.assertEqual(result.status, 'degraded')
                self.assertEqual(result.error_code, 'liveness_unavailable')

    def test_valid_interface_without_peers_is_valid_empty(self):
        ssh = FakeSSH()
        ssh.config = CONFIG_V4
        ssh.show_out = ('interface: awg0\n  public key: P\n'
                        '  listening port: 55424\n')
        result = manager(ssh)._collect_conn_count_result('awg')
        self.assertEqual(result.status, 'ok')
        self.assertEqual(result.counts, {})

    def test_malformed_handshake_age_is_not_live(self):
        for bad in ('ago', 'soon 1 minute ago', '1 minute ago garbage',
                    '5 bananas ago', 'no handshake'):
            with self.subTest(bad=bad):
                self.assertIsNone(AWGManager._parse_handshake_age(bad))
        ssh = FakeSSH()
        ssh.show_out = SHOW_LIVE.replace('45 seconds ago', 'ago')
        result = manager(ssh)._collect_conn_count_result('awg')
        self.assertEqual(result.status, 'degraded')
        self.assertEqual(result.error_code, 'liveness_unavailable')

    def test_handshake_boundary_300_seconds(self):
        ssh = FakeSSH()
        ssh.show_out = SHOW_LIVE.replace('45 seconds ago', '5 minutes ago')
        result = manager(ssh)._collect_conn_count_result('awg')
        self.assertEqual(result.counts, {'10.8.1.17': 897})
        reset_state()
        ssh = FakeSSH()
        ssh.show_out = SHOW_LIVE.replace('45 seconds ago', '301 seconds ago')
        result = manager(ssh)._collect_conn_count_result('awg')
        self.assertEqual(result.counts, {})

    def test_handshake_age_now_and_years(self):
        self.assertEqual(AWGManager._parse_handshake_age('Now'), 0)
        for text, seconds in (
                ('1 year ago', 365 * 86400),
                ('2 years ago', 2 * 365 * 86400),
                ('1 year, 2 minutes ago', 365 * 86400 + 120),
                ('3 years, 4 seconds ago', 3 * 365 * 86400 + 4),
        ):
            with self.subTest(text=text):
                self.assertEqual(AWGManager._parse_handshake_age(text),
                                 seconds)
        for bad in ('1 month ago', '1 decade ago', 'year ago', 'Now ago',
                    '1 years, soon ago'):
            with self.subTest(bad=bad):
                self.assertIsNone(AWGManager._parse_handshake_age(bad))

    def test_handshake_now_is_live_through_full_collect(self):
        ssh = FakeSSH()
        ssh.show_out = SHOW_LIVE.replace('45 seconds ago', 'Now')
        result = manager(ssh)._collect_conn_count_result('awg')
        self.assertEqual(result.status, 'ok')
        self.assertEqual(result.counts, {'10.8.1.17': 897})

    def test_allowed_ips_none_is_a_valid_empty_peer(self):
        show = ('interface: awg0\n'
                '  public key: SERVERPUB\n'
                'peer: KEY_EMPTY\n'
                '  allowed ips: (none)\n'
                '  latest handshake: 10 seconds ago\n')
        ssh = FakeSSH()
        ssh.show_out = show
        mgr = manager(ssh)
        self.assertEqual(mgr._parse_awg_show_live_ips(show), set())
        result = mgr._collect_conn_count_result('awg')
        self.assertEqual(result.status, 'ok')
        self.assertEqual(result.counts, {})
        # A peer whose block is truncated (no allowed ips line at all) stays
        # malformed: (none) must be explicit.
        truncated = ('interface: awg0\n'
                     'peer: KEY_EMPTY\n'
                     '  latest handshake: 10 seconds ago\n')
        self.assertIsNone(mgr._parse_awg_show_live_ips(truncated))

    def test_mixed_show_with_empty_and_live_peers(self):
        show = ('interface: awg0\n'
                '  public key: SERVERPUB\n'
                'peer: KEY_EMPTY\n'
                '  allowed ips: (none)\n'
                '  latest handshake: 10 seconds ago\n'
                'peer: KEY_LIVE\n'
                '  allowed ips: 10.8.1.17/32\n'
                '  latest handshake: Now\n')
        ssh = FakeSSH()
        ssh.show_out = show
        mgr = manager(ssh)
        self.assertEqual(mgr._parse_awg_show_live_ips(show),
                         {'10.8.1.17'})

    def test_handshake_none_is_offline_peer_not_malformed_show(self):
        # `latest handshake: (none)` is valid output for a peer that never
        # completed a handshake: it stays offline, the rest of the show is
        # still parsed and the attempt stays ok.
        show = ('interface: awg0\n'
                '  public key: SERVERPUB\n'
                'peer: KEY_OLD\n'
                '  allowed ips: 10.8.1.99/32\n'
                '  latest handshake: (none)\n'
                'peer: KEY_LIVE\n'
                '  allowed ips: 10.8.1.17/32\n'
                '  latest handshake: 45 seconds ago\n')
        ssh = FakeSSH()
        ssh.show_out = show
        mgr = manager(ssh)
        self.assertEqual(mgr._parse_awg_show_live_ips(show),
                         {'10.8.1.17'})
        self.assertIsNone(AWGManager._parse_handshake_age('(none)'))
        result = mgr._collect_conn_count_result('awg')
        self.assertEqual(result.status, 'ok')
        self.assertEqual(result.counts, {'10.8.1.17': 897})
        # A show whose only peer is offline is a valid empty live set.
        only_offline = show.replace(
            'peer: KEY_LIVE\n'
            '  allowed ips: 10.8.1.17/32\n'
            '  latest handshake: 45 seconds ago\n', '')
        ssh = FakeSSH()
        ssh.show_out = only_offline
        mgr = manager(ssh)
        self.assertEqual(mgr._parse_awg_show_live_ips(only_offline), set())
        result = mgr._collect_conn_count_result('awg')
        self.assertEqual(result.status, 'ok')
        self.assertEqual(result.counts, {})

    def test_equivalent_ipv6_keys_are_canonicalized(self):
        ssh = FakeSSH()
        ssh.proc_rc = 1
        ssh.proc_out = ''
        ssh.config = CONFIG_DUAL
        ssh.v4_out = V4_OK
        ssh.v6_out = ('  12 fd00:1234:0:0::11\n'
                      '   3 fd00:1234::11\n')
        ssh.show_out = SHOW_V6
        result = manager(ssh)._collect_conn_count_result('awg')
        self.assertEqual(result.status, 'ok')
        self.assertEqual(result.counts['fd00:1234::11'], 15)
        self.assertEqual(result.counts['10.8.1.17'], 897)


class ConnMonitorErrorCompatTests(unittest.TestCase):
    def setUp(self):
        reset_state()

    def test_wrapper_raises_conn_monitor_error_on_degraded(self):
        ssh = FakeSSH()
        ssh.show_rc = 1
        ssh.show_out = ''
        mgr = manager(ssh)
        with self.assertRaises(ConnMonitorError) as raised:
            mgr._count_connections_by_ip('awg')
        self.assertEqual(raised.exception.code, 'liveness_unavailable')


class SnapshotWriterTests(unittest.TestCase):
    def setUp(self):
        reset_state()

    def test_unique_temp_names_and_finally_cleanup(self):
        ssh = FakeSSH()
        mgr = manager(ssh)
        calls = []
        orig = ssh.upload_file

        def upload(content, path):
            calls.append(path)
            return orig(content, path)

        ssh.upload_file = upload
        mgr._save_conn_counts('awg', {'10.8.1.17': 1})
        mgr._save_conn_counts('awg', {'10.8.1.17': 2})
        self.assertEqual(len(calls), 2)
        self.assertNotEqual(calls[0], calls[1])
        self.assertTrue(all(p.startswith('/tmp/_amnz_counts_') for p in calls))
        self.assertEqual(ssh.host_files, {})
        self.assertEqual(json.loads(ssh.files['counts']), {'10.8.1.17': 2})

    def test_snapshot_write_failure_is_classified(self):
        for stage in ('upload', 'cp', 'mv'):
            for kind in ('counts', 'status', 'warnings'):
                with self.subTest(stage=stage, kind=kind):
                    reset_state()
                    ssh = FakeSSH()
                    mgr = manager(ssh)
                    if stage == 'upload':
                        ssh.fail_upload[kind] = True
                    elif stage == 'cp':
                        ssh.fail_cp[kind] = True
                    else:
                        ssh.fail_mv[kind] = True
                    with self.assertRaises(ConnMonitorError) as raised:
                        mgr._write_container_json('awg', kind, '{}')
                    self.assertEqual(raised.exception.code,
                                     'snapshot_write_failed')
                    self.assertEqual(raised.exception.stage, kind)

    def test_cleanup_failure_is_checked_and_classified(self):
        ssh = FakeSSH()
        ssh.fail_rm['counts'] = True
        mgr = manager(ssh)
        with self.assertRaises(ConnMonitorError) as raised:
            mgr._write_container_json('awg', 'counts', '{}')
        self.assertEqual(raised.exception.code, 'snapshot_cleanup_failed')
        self.assertEqual(raised.exception.stage, 'counts_cleanup')

    def test_ssh_busy_during_snapshot_write_is_classified_busy(self):
        cases = (
            ('upload', 'ssh_busy', 'ssh_busy'),
            ('upload', 'ssh_backoff', 'ssh_backoff'),
            ('cp', 'ssh_busy', 'ssh_busy'),
            ('cp', 'tuple', 'ssh_busy'),
            ('mv', 'ssh_busy', 'ssh_busy'),
            ('mv', 'backoff', 'ssh_backoff'),
        )
        for stage, mode, expected in cases:
            with self.subTest(stage=stage, mode=mode):
                reset_state()
                ssh = FakeSSH()
                mgr = manager(ssh)
                getattr(ssh, 'busy_' + stage).setdefault('counts', mode) \
                    if stage in ('upload', 'cp') else \
                    ssh.busy_mv.__setitem__('counts', mode)
                with self.assertRaises(ConnMonitorError) as raised:
                    mgr._write_container_json('awg', 'counts', '{}')
                self.assertEqual(raised.exception.code, expected)
                self.assertEqual(ssh.files, {})


if __name__ == '__main__':
    unittest.main()
