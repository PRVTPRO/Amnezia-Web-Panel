"""T009: host_status — один SSH-вызов, секции с маркерами, усечение = unknown."""
import json
import os
import re
import shlex
import subprocess
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from managers import smartroute_manager as srm
from managers.smartroute_manager import SmartRouteManager, _parse_marked_sections

STATUS_JSON = ('{"prefixes_v4": 8000, "prefixes_v6": 300, '
               '"base_prefixes_v4": 8000, "updated_at": "2026-10-14T10:00:00", '
               '"error": null}')
SOURCE_JSON = json.dumps({
    'version': 1, 'fetched_at': '2026-11-29T23:00:00Z',
    'sources': {'a': {'status': 'ok'}, 'b': {'status': 'lkg'},
                'c': {'status': 'error'}}})


class BatchSSH:
    """Фейк хоста: на compound-команду отвечает размеченными секциями."""

    def __init__(self):
        self.calls = []
        self.uploads = []
        self.sections = {
            'STATUS': (STATUS_JSON, 0),
            'NEXT': ('2026-10-14 11:00:00', 0),
            'INSTANCES': ('amnezia-awg3\namnezia-awg2', 0),
            'STAMP': ('1760000000\n1760003600', 0),
            'COUNTS': ('8000\n7000\n12\n100', 0),
            'SOURCE': (SOURCE_JSON, 0),
            'INSTALLED': ('yes', 0),
        }
        self.omit = set()

    def _reply(self, cmd):
        match = re.search(r'p="(@@[^"]+@@)"', cmd)
        if not match:
            return '', '', 0
        marker = match.group(1)
        out = []
        for name, (text, rc) in self.sections.items():
            if name in self.omit:
                continue
            if text:
                out.append(text)
            out.append(f'{marker}!{name} {rc}')
        return '\n'.join(out) + '\n', '', 0

    def run_sudo_command(self, cmd, timeout=60):
        self.calls.append(('sudo', cmd))
        return self._reply(cmd)

    def run_command(self, cmd, timeout=60):
        self.calls.append(('run', cmd))
        return self._reply(cmd)

    def upload_file(self, content, path):
        self.uploads.append((path, content))


class HostStatusBatchTests(unittest.TestCase):
    def test_one_ssh_call_and_golden_response(self):
        ssh = BatchSSH()
        status = SmartRouteManager(ssh).host_status()
        self.assertEqual(len(ssh.calls), 1, ssh.calls)
        self.assertEqual(ssh.uploads, [])
        self.assertEqual(status['prefixes_v4'], 8000)
        self.assertEqual(status['base_prefixes_v4'], 8000)
        self.assertEqual(status['merged_v4'], 7000)
        self.assertEqual(status['forced_exit_v4'], 12)
        self.assertEqual(status['asn_prefixes_v4'], 100)
        self.assertFalse(status['counts_error'])
        self.assertTrue(status['base_ready'])
        self.assertEqual(status['next_run'], '2026-10-14 11:00:00')
        self.assertEqual(status['next_update'], status['next_run'])
        self.assertEqual(status['instances'], ['amnezia-awg2', 'amnezia-awg3'])
        self.assertTrue(status['installed'])
        self.assertEqual(status['timer_age_sec'], 3600)
        self.assertEqual(status['last_trigger'], datetime.fromtimestamp(
            1760000000, timezone.utc).isoformat(timespec='seconds'))
        self.assertTrue(status['timer_armed'])
        self.assertFalse(status['timer_stale'])
        self.assertEqual(status['aggregator'], {
            'available': True, 'version': 1,
            'fetched_at': '2026-11-29T23:00:00Z', 'sources': 3,
            'ok': 1, 'lkg': 1, 'failed': 1})
        self.assertEqual(status['degraded_reasons'], [
            '1 source(s) served from LKG', '1 source(s) have no data'])
        self.assertEqual(status['status']['degraded_reasons'],
                         status['degraded_reasons'])

    def test_sent_command_is_valid_bash(self):
        ssh = BatchSSH()
        SmartRouteManager(ssh).host_status()
        cmd = ssh.calls[0][1]
        parts = shlex.split(cmd)
        self.assertEqual(parts[:2], ['bash', '-c'], cmd)
        proc = subprocess.run(['bash', '-n'], input=parts[2], text=True,
                              capture_output=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_missing_counts_section_is_unknown_not_zero(self):
        ssh = BatchSSH()
        ssh.omit = {'COUNTS'}
        status = SmartRouteManager(ssh).host_status()
        self.assertIsNone(status['base_prefixes_v4'])
        self.assertIsNone(status['merged_v4'])
        self.assertIsNone(status['forced_exit_v4'])
        self.assertIsNone(status['asn_prefixes_v4'])
        self.assertTrue(status['counts_error'])
        self.assertIn('prefix list counts are unavailable',
                      status['degraded_reasons'])

    def test_real_zero_counts_are_zero_not_error(self):
        ssh = BatchSSH()
        ssh.sections['COUNTS'] = ('0\n0\n0\n0', 0)
        status = SmartRouteManager(ssh).host_status()
        self.assertEqual(status['base_prefixes_v4'], 0)
        self.assertFalse(status['counts_error'])
        self.assertFalse(status['base_ready'])
        self.assertIn('base RU list is not ready', status['degraded_reasons'])
        self.assertNotIn('prefix list counts are unavailable',
                         status['degraded_reasons'])

    def test_missing_source_section_is_unavailable_with_degraded(self):
        ssh = BatchSSH()
        ssh.omit = {'SOURCE'}
        status = SmartRouteManager(ssh).host_status()
        self.assertFalse(status['aggregator']['available'])
        self.assertIn('unavailable', status['aggregator'].get('error', ''))
        self.assertTrue(any('source status' in r
                            for r in status['degraded_reasons']))

    def test_invalid_status_json_in_present_section(self):
        ssh = BatchSSH()
        ssh.sections['STATUS'] = ('not-json', 0)
        status = SmartRouteManager(ssh).host_status()
        self.assertEqual(status['error'], 'status file is not valid JSON')
        self.assertIn('status file is not valid JSON',
                      status['degraded_reasons'])

    def test_missing_status_section_is_interrupted_probe_not_absent_file(self):
        ssh = BatchSSH()
        ssh.omit = {'STATUS'}
        status = SmartRouteManager(ssh).host_status()
        self.assertIn('interrupted', status['error'])
        self.assertIn(status['error'], status['degraded_reasons'])
        # Остальные секции при этом читаются как раньше.
        self.assertEqual(status['base_prefixes_v4'], 8000)

    def test_absent_status_file_section_present_is_not_an_error(self):
        ssh = BatchSSH()
        ssh.sections['STATUS'] = ('', 1)
        status = SmartRouteManager(ssh).host_status()
        self.assertFalse(status.get('error'))
        self.assertFalse(any('status' in r and 'interrupted' in r
                             for r in status['degraded_reasons']))

    def test_missing_instances_section_is_empty_list_with_degraded(self):
        ssh = BatchSSH()
        ssh.omit = {'INSTANCES'}
        status = SmartRouteManager(ssh).host_status()
        self.assertEqual(status['instances'], [])
        self.assertIsInstance(status['instances'], list)
        self.assertIn('smartroute instance markers are unavailable',
                      status['degraded_reasons'])

    def test_partial_status_with_rc1_is_interrupted_not_empty(self):
        for partial in ('{"prefixes_v4": 8000, "pref', '{"prefixes_v4": 8000}'):
            with self.subTest(partial=partial):
                ssh = BatchSSH()
                ssh.sections['STATUS'] = (partial, 1)
                status = SmartRouteManager(ssh).host_status()
                self.assertIn('interrupted', status['error'])
                self.assertIn(status['error'], status['degraded_reasons'])
                self.assertIsNone(status.get('prefixes_v4'))

    def test_partial_source_with_rc1_is_interrupted(self):
        ssh = BatchSSH()
        ssh.sections['SOURCE'] = ('{"version": 1, "sour', 1)
        status = SmartRouteManager(ssh).host_status()
        self.assertFalse(status['aggregator']['available'])
        self.assertIn('interrupted', status['aggregator'].get('error', ''))
        self.assertTrue(any('source status' in r and 'interrupted' in r
                            for r in status['degraded_reasons']))

    def test_absent_source_file_rc1_empty_is_not_interrupted(self):
        ssh = BatchSSH()
        ssh.sections['SOURCE'] = ('', 1)
        status = SmartRouteManager(ssh).host_status()
        self.assertFalse(status['aggregator']['available'])
        self.assertNotIn('error', status['aggregator'])
        self.assertFalse(any('source status' in r
                             for r in status['degraded_reasons']))

    def test_failed_stamp_probe_is_unknown_not_never_fired(self):
        for content in ('0\n1760003600', '1760000000\n1760003600'):
            with self.subTest(content=content):
                ssh = BatchSSH()
                ssh.sections['STAMP'] = (content, 1)
                status = SmartRouteManager(ssh).host_status()
                self.assertEqual(status['last_trigger'], '')
                self.assertIsNone(status['timer_age_sec'])
                self.assertIn('timer stamp is unavailable',
                              status['degraded_reasons'])

    def test_instances_rc1_is_degraded_not_silent_empty(self):
        ssh = BatchSSH()
        ssh.sections['INSTANCES'] = ('', 1)
        status = SmartRouteManager(ssh).host_status()
        self.assertEqual(status['instances'], [])
        self.assertIn('smartroute instance markers are unavailable',
                      status['degraded_reasons'])

    def test_instances_partial_rc1_keeps_names_with_degraded(self):
        ssh = BatchSSH()
        ssh.sections['INSTANCES'] = ('amnezia-awg2', 1)
        status = SmartRouteManager(ssh).host_status()
        self.assertEqual(status['instances'], ['amnezia-awg2'])
        self.assertIn('smartroute instance markers are unavailable',
                      status['degraded_reasons'])

    def test_instances_empty_rc0_is_legit_empty_list(self):
        ssh = BatchSSH()
        ssh.sections['INSTANCES'] = ('', 0)
        status = SmartRouteManager(ssh).host_status()
        self.assertEqual(status['instances'], [])
        self.assertNotIn('smartroute instance markers are unavailable',
                         status['degraded_reasons'])

    def test_next_rc1_is_degraded_not_silent_empty(self):
        for content in ('2026-10-14 11:00:00', ''):
            with self.subTest(content=content):
                ssh = BatchSSH()
                ssh.sections['NEXT'] = (content, 1)
                status = SmartRouteManager(ssh).host_status()
                self.assertEqual(status['next_run'], '')
                self.assertIn('next timer run is unavailable',
                              status['degraded_reasons'])

    def test_next_empty_rc0_no_extra_degraded(self):
        ssh = BatchSSH()
        ssh.sections['NEXT'] = ('', 0)
        status = SmartRouteManager(ssh).host_status()
        self.assertEqual(status['next_run'], '')
        self.assertNotIn('next timer run is unavailable',
                         status['degraded_reasons'])
        self.assertIn('prefix update timer is stale',
                      status['degraded_reasons'])

    def test_installed_probe_failure_rc127_is_degraded(self):
        ssh = BatchSSH()
        ssh.sections['INSTALLED'] = ('', 127)
        status = SmartRouteManager(ssh).host_status()
        self.assertFalse(status['installed'])
        self.assertIn('smartroute installation check failed',
                      status['degraded_reasons'])

    def test_installed_absent_rc1_is_plain_not_installed(self):
        ssh = BatchSSH()
        ssh.sections['INSTALLED'] = ('', 1)
        status = SmartRouteManager(ssh).host_status()
        self.assertFalse(status['installed'])
        self.assertNotIn('smartroute installation check failed',
                         status['degraded_reasons'])

    def test_no_terminators_at_all_means_everything_unknown(self):
        ssh = BatchSSH()
        ssh.omit = set(ssh.sections)
        status = SmartRouteManager(ssh).host_status()
        self.assertIsNone(status['base_prefixes_v4'])
        self.assertTrue(status['counts_error'])
        self.assertEqual(status['instances'], [])
        self.assertIn('smartroute instance markers are unavailable',
                      status['degraded_reasons'])
        self.assertFalse(status['installed'])
        self.assertIsNone(status['timer_age_sec'])
        self.assertEqual(status['last_trigger'], '')
        self.assertFalse(status['aggregator']['available'])
        self.assertTrue(status['degraded_reasons'])

    def test_ts_zero_means_never_fired_not_unknown(self):
        ssh = BatchSSH()
        ssh.sections['STAMP'] = ('0\n1760003600', 0)
        status = SmartRouteManager(ssh).host_status()
        self.assertEqual(status['last_trigger'], '')
        self.assertIsNone(status['timer_age_sec'])
        self.assertFalse(any('timer stamp' in r
                             for r in status['degraded_reasons']))
        self.assertFalse(any('timer age unknown' in r
                             for r in status['degraded_reasons']))

    def test_stamp_without_host_clock_age_unknown_no_panel_clock(self):
        ssh = BatchSSH()
        ssh.sections['STAMP'] = ('1760000000', 0)
        status = SmartRouteManager(ssh).host_status()
        self.assertIsNone(status['timer_age_sec'])
        self.assertEqual(status['last_trigger'], datetime.fromtimestamp(
            1760000000, timezone.utc).isoformat(timespec='seconds'))
        # Известный TS без часов хоста — деградация, а не здоровый таймер.
        self.assertIn('timer age unknown', status['degraded_reasons'])
        self.assertFalse(status['timer_stale'])


class HostVersionProbeTests(unittest.TestCase):
    """Версии плагина — только подтверждённые хостом, не константы панели."""

    def test_missing_version_sections_are_unknown_not_panel_constants(self):
        ssh = BatchSSH()
        status = SmartRouteManager(ssh).host_status()
        self.assertIsNone(status['script_version'])
        self.assertIsNone(status['aggregator_version'])
        self.assertIsNone(status['status']['script_version'])
        self.assertIsNone(status['status']['aggregator_version'])
        self.assertNotEqual(status['script_version'], srm.SMARTR_SCRIPT_VERSION)
        self.assertNotEqual(status['aggregator_version'], srm.SMARTR_AGG_VERSION)
        self.assertEqual(status['degraded_reasons'], [
            '1 source(s) served from LKG', '1 source(s) have no data'])

    def test_version_sections_expose_host_numbers(self):
        ssh = BatchSSH()
        ssh.sections['SCRIPT_VERSION'] = ('10', 0)
        ssh.sections['AGG_VERSION'] = ('4', 0)
        status = SmartRouteManager(ssh).host_status()
        self.assertEqual(status['script_version'], 10)
        self.assertEqual(status['aggregator_version'], 4)
        self.assertEqual(status['status']['script_version'], 10)
        self.assertEqual(status['status']['aggregator_version'], 4)

    def test_invalid_or_failed_version_sections_are_unknown(self):
        for text, rc in (('', 0), ('0', 0), ('abc', 0), ('10 extra', 0),
                         ('-3', 0), ('10', 1), ('007', 0)):
            with self.subTest(text=text, rc=rc):
                ssh = BatchSSH()
                ssh.sections['SCRIPT_VERSION'] = (text, rc)
                ssh.sections['AGG_VERSION'] = (text, rc)
                status = SmartRouteManager(ssh).host_status()
                if text == '007' and rc == 0:
                    self.assertEqual(status['script_version'], 7)
                    self.assertEqual(status['aggregator_version'], 7)
                else:
                    self.assertIsNone(status['script_version'])
                    self.assertIsNone(status['aggregator_version'])

    def test_aggregator_falls_back_to_status_json_aggregator_version(self):
        ssh = BatchSSH()
        ssh.sections['STATUS'] = (json.dumps(
            {'prefixes_v4': 8000, 'aggregator_version': 3}), 0)
        status = SmartRouteManager(ssh).host_status()
        self.assertEqual(status['aggregator_version'], 3)

    def test_installed_aggregate_py_version_wins_over_stale_status_json(self):
        ssh = BatchSSH()
        ssh.sections['STATUS'] = (json.dumps(
            {'prefixes_v4': 8000, 'aggregator_version': 3}), 0)
        ssh.sections['AGG_VERSION'] = ('4', 0)
        status = SmartRouteManager(ssh).host_status()
        self.assertEqual(status['aggregator_version'], 4)
        self.assertEqual(status['status']['aggregator_version'], 4)

    def test_status_json_non_integer_aggregator_version_is_unknown(self):
        for value in (True, '4', 0, -1, None, 4.5):
            with self.subTest(value=value):
                ssh = BatchSSH()
                ssh.sections['STATUS'] = (json.dumps(
                    {'prefixes_v4': 8000, 'aggregator_version': value}), 0)
                status = SmartRouteManager(ssh).host_status()
                self.assertIsNone(status['aggregator_version'])

    def test_generated_probe_reads_versions_from_host_files(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bin_path = root / 'smartroute-update.sh'
            bin_path.write_text(
                '#!/bin/bash\nSMARTR_SCRIPT_VERSION=71\n', encoding='utf-8',
                newline='\n')
            agg_path = root / 'aggregate.py'
            agg_path.write_text(
                '#!/usr/bin/env python3\nAGG_VERSION = 64\n', encoding='utf-8',
                newline='\n')
            status_path = root / 'status.json'
            status_path.write_text(json.dumps(
                {'prefixes_v4': 8000, 'aggregator_version': 3}),
                encoding='utf-8', newline='')

            class ExecSSH:
                def run_sudo_command(self, cmd, timeout=60):
                    parts = shlex.split(cmd)
                    if parts[:2] != ['bash', '-c']:
                        raise AssertionError(cmd)
                    proc = subprocess.run(
                        ['bash', '-c', parts[2]], capture_output=True, text=True,
                        timeout=timeout, check=False)
                    return proc.stdout, proc.stderr, proc.returncode

            patchers = [
                mock.patch.object(srm, 'SMARTR_STATUS', status_path.as_posix()),
                mock.patch.object(srm, 'SMARTR_SOURCE_STATUS',
                                  (root / 'sources' / 'source-status.json').as_posix()),
                mock.patch.object(srm, 'SMARTR_INSTANCES',
                                  (root / 'instances').as_posix()),
                mock.patch.object(srm, 'SMARTR_V4', (root / 'ru_v4.cidr').as_posix()),
                mock.patch.object(srm, 'SMARTR_MERGED',
                                  (root / 'merged_v4.cidr').as_posix()),
                mock.patch.object(srm, 'SMARTR_FORCED',
                                  (root / 'forced_exit_v4.cidr').as_posix()),
                mock.patch.object(srm, 'SMARTR_ASN', (root / 'asn_v4.cidr').as_posix()),
                mock.patch.object(srm, 'SMARTR_BIN', bin_path.as_posix()),
                mock.patch.object(srm, 'SMARTR_AGG_PY', agg_path.as_posix()),
            ]
            for patcher in patchers:
                patcher.start()
            try:
                status = SmartRouteManager(ExecSSH()).host_status()
            finally:
                for patcher in patchers:
                    patcher.stop()
        self.assertEqual(status['script_version'], 71)
        self.assertEqual(status['aggregator_version'], 64)
        self.assertEqual(status['status']['script_version'], 71)
        self.assertEqual(status['status']['aggregator_version'], 64)


class NextRunRcTests(unittest.TestCase):
    """rc секции NEXT — это rc systemctl, а не awk из pipeline."""

    def _next_rc(self, systemctl_body):
        import os
        import tempfile as _tf
        ssh = BatchSSH()
        SmartRouteManager(ssh).host_status()
        cmd = ssh.calls[0][1]
        script = shlex.split(cmd)[2]
        with _tf.TemporaryDirectory() as td:
            stub = os.path.join(td, 'systemctl')
            with open(stub, 'w', encoding='utf-8', newline='\n') as fh:
                fh.write('#!/bin/bash\n' + systemctl_body)
            os.chmod(stub, 0o755)
            env = dict(os.environ)
            env['PATH'] = td + os.pathsep + env.get('PATH', '')
            proc = subprocess.run(['bash', '-c', script], capture_output=True,
                                  text=True, env=env, check=False)
        for line in proc.stdout.splitlines():
            if '!NEXT ' in line:
                return line.rsplit(' ', 1)[-1].strip(), proc.stdout
        self.fail(f'NEXT terminator not found in: {proc.stdout!r} {proc.stderr!r}')

    def test_systemctl_failure_surfaces_in_next_rc(self):
        rc, _out = self._next_rc('exit 1\n')
        self.assertNotEqual(rc, '0')

    def test_systemctl_success_next_rc_zero(self):
        rc, out = self._next_rc(
            'echo "x 2026-10-14 11:00:00 UTC"\n')
        self.assertEqual(rc, '0')
        self.assertIn('2026-10-14 11:00:00', out)


class GluedMarkerBatchSSH(BatchSSH):
    """Эмуляция cat без завершающего newline: маркер приклеен к JSON."""

    def _reply(self, cmd):
        match = re.search(r'p="(@@[^"]+@@)"', cmd)
        if not match:
            return '', '', 0
        marker = match.group(1)
        out = []
        for name, (text, rc) in self.sections.items():
            if name in self.omit:
                continue
            if name in ('STATUS', 'SOURCE') and text:
                out.append(f'{text}{marker}!{name} {rc}')
            else:
                if text:
                    out.append(text)
                out.append(f'{marker}!{name} {rc}')
        return '\n'.join(out) + '\n', '', 0


class MarkedSectionNewlineTests(unittest.TestCase):
    def test_parser_accepts_marker_mid_line(self):
        marker = '@@M@@'
        out = ('{"prefixes_v4": 8000}@@M@@!STATUS 0\n'
               '2026-12-21 21:15:47@@M@@!NEXT 0\n')
        sections, codes = _parse_marked_sections(out, marker)
        self.assertEqual(sections['STATUS'], '{"prefixes_v4": 8000}')
        self.assertEqual(sections['NEXT'], '2026-12-21 21:15:47')
        self.assertEqual(codes['STATUS'], 0)
        self.assertEqual(codes['NEXT'], 0)

    def test_status_without_trailing_newline_keeps_status_and_timer(self):
        status = SmartRouteManager(GluedMarkerBatchSSH()).host_status()
        self.assertIsNone(status.get('error'))
        self.assertEqual(status['prefixes_v4'], 8000)
        self.assertEqual(status['next_run'], '2026-10-14 11:00:00')
        self.assertTrue(status['timer_armed'])
        self.assertFalse(status['timer_stale'])
        self.assertTrue(status['aggregator']['available'])

    def test_generated_probe_survives_files_without_trailing_newline(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            status_path = root / 'status.json'
            status_path.write_text(
                '{"prefixes_v4": 12084, "prefixes_v6": 0, '
                '"updated_at": "2026-12-21T20:11:03", "error": null}',
                encoding='utf-8', newline='')
            sources_dir = root / 'sources'
            sources_dir.mkdir()
            source_path = sources_dir / 'source-status.json'
            source_path.write_text(json.dumps({
                'version': 1, 'fetched_at': '2026-12-21T14:44:20Z',
                'sources': {'a': {'status': 'ok'}}}),
                encoding='utf-8', newline='')
            instances_dir = root / 'instances'
            instances_dir.mkdir()
            merged = root / 'merged_v4.cidr'
            merged.write_text('10.0.0.0/8\n' * 1001, encoding='utf-8')
            forced = root / 'forced_exit_v4.cidr'
            forced.write_text('', encoding='utf-8')
            bin_path = root / 'smartroute-update.sh'
            bin_path.write_text('#!/bin/sh\n', encoding='utf-8')
            stub_dir = root / 'bin'
            stub_dir.mkdir()
            systemctl = stub_dir / 'systemctl'
            systemctl.write_text(
                '#!/bin/bash\n'
                'if [ "$1" = list-timers ]; then\n'
                '  echo "Mon 2026-12-21 21:15:47 IST 2h left"\n'
                'elif [ "$1" = show ]; then\n'
                '  echo ""\n'
                'fi\n'
                'exit 0\n', encoding='utf-8', newline='\n')
            systemctl.chmod(0o755)
            env = {**os.environ,
                   'PATH': stub_dir.as_posix() + os.pathsep + os.environ.get('PATH', '')}

            class ExecSSH:
                def run_sudo_command(self, cmd, timeout=60):
                    parts = shlex.split(cmd)
                    if parts[:2] != ['bash', '-c']:
                        raise AssertionError(cmd)
                    proc = subprocess.run(
                        ['bash', '-c', parts[2]], capture_output=True, text=True,
                        env=env, timeout=timeout, check=False)
                    return proc.stdout, proc.stderr, proc.returncode

            patchers = [
                mock.patch.object(srm, 'SMARTR_STATUS', status_path.as_posix()),
                mock.patch.object(srm, 'SMARTR_SOURCE_STATUS', source_path.as_posix()),
                mock.patch.object(srm, 'SMARTR_INSTANCES', instances_dir.as_posix()),
                mock.patch.object(srm, 'SMARTR_V4', (root / 'ru_v4.cidr').as_posix()),
                mock.patch.object(srm, 'SMARTR_MERGED', merged.as_posix()),
                mock.patch.object(srm, 'SMARTR_FORCED', forced.as_posix()),
                mock.patch.object(srm, 'SMARTR_ASN', (root / 'asn_v4.cidr').as_posix()),
                mock.patch.object(srm, 'SMARTR_BIN', bin_path.as_posix()),
            ]
            for patcher in patchers:
                patcher.start()
            try:
                status = SmartRouteManager(ExecSSH()).host_status()
            finally:
                for patcher in patchers:
                    patcher.stop()

        self.assertIsNone(status.get('error'))
        self.assertEqual(status['prefixes_v4'], 12084)
        self.assertEqual(status['merged_v4'], 1001)
        self.assertIsNone(status['base_prefixes_v4'])
        self.assertIsNone(status['asn_prefixes_v4'])
        self.assertFalse(status['counts_error'])
        self.assertTrue(status['base_ready'])
        self.assertEqual(status['next_run'], '2026-12-21 21:15:47')
        self.assertTrue(status['timer_armed'])
        self.assertFalse(status['timer_stale'])
        self.assertTrue(status['aggregator']['available'])
        self.assertEqual(status['degraded_reasons'], [])
        self.assertIsNone(status['script_version'])
        self.assertIsNone(status['aggregator_version'])

    def test_v3_counts_without_legacy_files_are_ready(self):
        ssh = BatchSSH()
        ssh.sections['COUNTS'] = ('ERROR\n12084\n0\nERROR', 0)
        status = SmartRouteManager(ssh).host_status()
        self.assertIsNone(status['base_prefixes_v4'])
        self.assertEqual(status['merged_v4'], 12084)
        self.assertEqual(status['forced_exit_v4'], 0)
        self.assertIsNone(status['asn_prefixes_v4'])
        self.assertFalse(status['counts_error'])
        self.assertTrue(status['base_ready'])
        self.assertNotIn('prefix list counts are unavailable',
                         status['degraded_reasons'])
        self.assertNotIn('base RU list is not ready',
                         status['degraded_reasons'])

    def test_forced_count_missing_is_still_counts_error(self):
        ssh = BatchSSH()
        ssh.sections['COUNTS'] = ('ERROR\n12084\nERROR\nERROR', 0)
        status = SmartRouteManager(ssh).host_status()
        self.assertTrue(status['counts_error'])
        self.assertIn('prefix list counts are unavailable',
                      status['degraded_reasons'])


if __name__ == '__main__':
    unittest.main()
