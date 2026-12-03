"""ТЗ №5, пакет B: панельная интеграция RKN Block.

Проверяет отсутствие mutable GitHub main, bundled LF/tar payload, длину
SSH-команды, bundled phase_download, raw uninstall probe, parser-поля и
политику legacy-миграции.
"""
import asyncio
import base64
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import app
from fastapi.responses import JSONResponse

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / 'app.py'
INSTALL = ROOT / 'scripts' / 'rknblock' / 'install-rkn-extra.sh'

BASH = shutil.which('bash') or next(
    (str(p) for p in (Path(r'C:\Program Files\Git\bin\bash.exe'),
                      Path(r'C:\Program Files\Git\usr\bin\bash.exe')) if p.exists()), None)


class NoMutableMainTests(unittest.TestCase):
    def test_app_has_no_mutable_rkn_url(self):
        source = APP.read_text(encoding='utf-8')
        self.assertNotIn('raw.githubusercontent.com/PRVTPRO/Amnezia-Web-Panel', source)
        self.assertNotIn('RKN_SCRIPT_URL', source)
        self.assertNotIn('RKN_RAW_BASE', source)

    def test_normal_run_cmd_is_installed_copy_without_network(self):
        for sub in ('on', 'off', 'update', 'clearscans',
                    'set block_in=on block_out=off log_in=on log_out=off'):
            cmd = app._rkn_run_cmd(sub)
            self.assertIn('/usr/local/sbin/rkn-extra-block', cmd)
            self.assertIn('"$rkn_cmd" ' + sub + ';', cmd)
            self.assertNotIn('curl', cmd)
            self.assertNotIn('tmp_dir', cmd)
            self.assertLess(len(cmd), 2000)

    def test_install_and_repair_payloads_have_no_network(self):
        for cmd in (app._rkn_install_script('all'),
                    app._rkn_install_script('download'),
                    app._rkn_repair_script(),
                    app._rkn_bundled_run_cmd('uninstall')):
            self.assertNotIn('curl', cmd)
            self.assertNotIn('raw.githubusercontent', cmd)
            self.assertIn('base64 -d | tar xzf', cmd)
            self.assertIn('sha256sum -c SHA256SUMS', cmd)


class BundleTests(unittest.TestCase):
    def test_members_are_lf_and_complete(self):
        members = app._rkn_bundle_members()
        expected = {'repo/' + name for name, _d, _m in app.RKN_PAYLOAD_FILES}
        expected |= {'install-rkn-extra.sh', 'SHA256SUMS'}
        self.assertEqual(set(members), expected)
        for name, data in members.items():
            self.assertNotIn(b'\r\n', data, name)
        sums = members['SHA256SUMS'].decode('utf-8').splitlines()
        self.assertEqual(len(sums), len(expected) - 1)
        for line in sums:
            digest, name = line.split('  ', 1)
            self.assertEqual(digest, app.hashlib.sha256(members[name]).hexdigest())

    def test_archive_is_valid_tar_gz(self):
        raw = base64.b64decode(app._rkn_bundle_archive())
        with tarfile.open(fileobj=io.BytesIO(raw), mode='r:gz') as tar:
            names = set(tar.getnames())
        self.assertIn('repo/rkn-extra-block.sh', names)
        self.assertIn('repo/rkn-extra-block-ensure.timer', names)
        self.assertIn('repo/rkn-extra-block-ensure.service', names)
        self.assertIn('install-rkn-extra.sh', names)
        self.assertIn('SHA256SUMS', names)

    def test_members_include_ensure_units(self):
        members = app._rkn_bundle_members()
        self.assertIn('repo/rkn-extra-block-ensure.service', members)
        self.assertIn('repo/rkn-extra-block-ensure.timer', members)
        self.assertGreater(len(members['repo/rkn-extra-block-ensure.service']), 0)
        self.assertGreater(len(members['repo/rkn-extra-block-ensure.timer']), 0)

    def test_commands_fit_arg_max_budget(self):
        for cmd in (app._rkn_install_script('all'),
                    app._rkn_install_script('files'),
                    app._rkn_repair_script(),
                    app._rkn_bundled_run_cmd('uninstall')):
            self.assertLessEqual(len(cmd), 120000)
        self.assertLessEqual(len(app._rkn_run_cmd('on')), 2000)

    def test_repair_installs_ensure_and_agent_files(self):
        payload = app._rkn_repair_script()
        for name, dest, _mode in app.RKN_PAYLOAD_FILES:
            self.assertIn('repo/' + name, payload)
            self.assertIn('|' + dest + '|', payload)
        self.assertIn('backups-rkn-repair-', payload)
        self.assertIn('/usr/local/sbin/rkn-extra-block repair', payload)


class BundleInstallFailureTests(unittest.TestCase):
    @unittest.skipUnless(BASH, 'requires bash')
    def test_failure_removes_only_current_tmp_files(self):
        tmp = Path(tempfile.mkdtemp(prefix='rkn-install-fail-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        dest_one = tmp / 'rkn-test-one'
        dest_two = tmp / 'rkn-test-two'
        dest_one.write_text('old-one\n', encoding='utf-8')
        dest_two.write_text('old-two\n', encoding='utf-8')
        bindir = tmp / 'bin'
        bindir.mkdir()
        counter = tmp / 'install.count'
        wrapper = bindir / 'install'
        wrapper.write_text(
            '#!/usr/bin/env bash\n'
            'n=$(cat "%s" 2>/dev/null || echo 0)\n'
            'n=$((n + 1)); echo "$n" > "%s"\n'
            'if [ "$n" -eq 2 ]; then exit 1; fi\n'
            'exec /usr/bin/install "$@"\n' % (counter, counter),
            encoding='utf-8', newline='\n')
        wrapper.chmod(0o755)
        specs = (
            ('rkn-extra-block.sh', str(dest_one), '0644'),
            ('rkn-extra-block.timer', str(dest_two), '0644'),
        )
        with patch.object(app, 'RKN_PAYLOAD_FILES', specs):
            script = app._rkn_bundle_install_snippet(
                backup_prefix=str(tmp / 'backups-rkn-'))
        script_path = tmp / 'install.sh'
        script_path.write_text(script, encoding='utf-8', newline='\n')
        env = dict(os.environ,
                   PATH=str(bindir) + os.pathsep + os.environ.get('PATH', ''))
        proc = subprocess.run([BASH, str(script_path)], capture_output=True,
                              text=True, timeout=120, env=env)
        self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertFalse((tmp / 'rkn-test-one.amnezia-tmp').exists())
        self.assertFalse((tmp / 'rkn-test-two.amnezia-tmp').exists())
        self.assertEqual(dest_one.read_text(encoding='utf-8'), 'old-one\n')
        self.assertEqual(dest_two.read_text(encoding='utf-8'), 'old-two\n')
        backups = list(tmp.glob('backups-rkn-*'))
        self.assertEqual(len(backups), 1)
        self.assertTrue((backups[0] / 'rkn-test-one').exists())
        self.assertTrue((backups[0] / 'rkn-test-two').exists())


class InstallerBundledDownloadTests(unittest.TestCase):
    def test_installer_has_no_curl_or_mutable_main(self):
        text = INSTALL.read_text(encoding='utf-8')
        self.assertNotIn('curl -', text)
        self.assertNotIn('raw.githubusercontent.com/PRVTPRO', text)
        self.assertIn('bundled payload', text)
        self.assertIn('refusing to download', text)
        self.assertIn('for dep in tar sha256sum base64', text)

    def _run_download(self, stage):
        env = dict(os.environ, RKN_STAGE_DIR=str(stage))
        return subprocess.run([BASH, str(INSTALL), 'download'],
                              capture_output=True, text=True, timeout=60, env=env)

    @unittest.skipUnless(BASH, 'requires bash')
    def test_phase_download_uses_bundled_stage(self):
        tmp = Path(tempfile.mkdtemp(prefix='rkn-stage-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        repo = tmp / 'repo'
        repo.mkdir()
        names = [n for n, _d, _m in app.RKN_PAYLOAD_FILES]
        for name in names:
            (repo / name).write_text('x\n', encoding='utf-8')
        proc = self._run_download(tmp)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn('bundled payload ready', proc.stdout)

    @unittest.skipUnless(BASH, 'requires bash')
    def test_phase_download_without_bundle_fails_closed(self):
        tmp = Path(tempfile.mkdtemp(prefix='rkn-stage-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        proc = self._run_download(tmp)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn('bundled payload is missing', proc.stderr)
        self.assertIn('refusing to download', proc.stderr)


class UninstallProbeTests(unittest.TestCase):
    def test_probe_covers_all_frontends_sets_paths_units(self):
        probe = app.RKN_UNINSTALL_PROBE
        for token in ('iptables', 'iptables-legacy', 'ip6tables',
                      'ip6tables-legacy', 'rkn_extra_', '/etc/rkn-extra-block',
                      '/var/lib/rkn-extra-block', 'rkn-agent.timer',
                      'LEFTOVER_JUMP', 'LEFTOVER_CHAIN', 'LEFTOVER_PATH'):
            self.assertIn(token, probe)
        self.assertNotIn('.old-', probe)  # архивы допустимы

    def _run_probe(self, iptables_body='exit 0'):
        tmp = Path(tempfile.mkdtemp(prefix='rkn-probe-'))
        self.addCleanup(shutil.rmtree, tmp, True)
        bindir = tmp / 'bin'
        bindir.mkdir()
        for name in ('iptables', 'iptables-legacy', 'ip6tables', 'ip6tables-legacy'):
            (bindir / name).write_text('#!/usr/bin/env bash\n' + iptables_body + '\n',
                                       encoding='utf-8', newline='\n')
            (bindir / name).chmod(0o755)
        (bindir / 'ipset').write_text('#!/usr/bin/env bash\nexit 0\n',
                                      encoding='utf-8', newline='\n')
        (bindir / 'systemctl').write_text('#!/usr/bin/env bash\nexit 1\n',
                                          encoding='utf-8', newline='\n')
        for p in (bindir / 'ipset', bindir / 'systemctl'):
            p.chmod(0o755)
        env = dict(os.environ, PATH=str(bindir) + os.pathsep + os.environ.get('PATH', ''))
        return subprocess.run([BASH, '-c', app.RKN_UNINSTALL_PROBE],
                              capture_output=True, text=True, timeout=60, env=env)

    @unittest.skipUnless(BASH, 'requires bash')
    def test_clean_probe_returns_zero(self):
        proc = self._run_probe('exit 0')
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(proc.stdout.strip(), '')

    @unittest.skipUnless(BASH, 'requires bash')
    def test_residue_probe_returns_nonzero(self):
        proc = self._run_probe('echo "-A INPUT -j RKN_EXTRA_IN"; exit 0')
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn('LEFTOVER_JUMP:iptables', proc.stdout)


class UpgradeFallbackTests(unittest.IsolatedAsyncioTestCase):
    def test_needs_upgrade_markers(self):
        response = JSONResponse({'error': 'command failed: Использование: rkn-extra-block ...'},
                                status_code=500)
        self.assertTrue(app._rkn_needs_upgrade(response))
        response = JSONResponse({'error': 'command failed: permission denied'},
                                status_code=500)
        self.assertFalse(app._rkn_needs_upgrade(response))

    async def test_failed_old_command_retries_with_bundled_payload(self):
        calls = []

        async def fake(server, cmd, timeout):
            calls.append(cmd)
            if len(calls) == 1:
                return JSONResponse({'error': 'command failed: Использование: ...'},
                                    status_code=500)
            return None

        server = {'uid': 'node-a', 'host': '192.0.2.1'}
        with patch.object(app, '_rkn_ssh_run', side_effect=fake):
            err = await app._rkn_run_with_upgrade(server, 'clearscans', 60)
        self.assertIsNone(err)
        self.assertEqual(len(calls), 2)
        self.assertIn('"$rkn_cmd" clearscans;', calls[0])
        self.assertIn('base64 -d | tar xzf', calls[1])
        self.assertIn('/usr/local/sbin/rkn-extra-block clearscans', calls[1])

    async def test_non_usage_failure_is_not_retried(self):
        calls = []

        async def fake(server, cmd, timeout):
            calls.append(cmd)
            return JSONResponse({'error': 'command failed: permission denied'},
                                status_code=500)

        with patch.object(app, '_rkn_ssh_run', side_effect=fake):
            err = await app._rkn_run_with_upgrade({'uid': 'u'}, 'on', 60)
        self.assertIsNotNone(err)
        self.assertEqual(len(calls), 1)


class MigrationPolicyTests(unittest.TestCase):
    def test_legacy_boot_restore_only(self):
        self.assertEqual(app.RKN_MIGRATION_KEY, 'rkn_boot_restore_v1')
        source = APP.read_text(encoding='utf-8')
        doc = app.rkn_boot_restore_migration.__doc__
        self.assertIn('v5 rollout', doc)
        self.assertIn('does not switch the Docker firewall backend', doc)
        self.assertNotIn('rkn_v5', source)
        self.assertNotIn('docker_backend_switch', source)


if __name__ == '__main__':
    unittest.main()
