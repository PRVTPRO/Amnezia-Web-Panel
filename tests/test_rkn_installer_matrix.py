"""Матрица установщика RKN Block: apt-get / dnf / yum / apk и деградация.

Все проверки идут через настоящий bash с заглушками в PATH: реальные
пакетные менеджеры не вызываются, хосты не трогаются, сеть не нужна.
Проверяется выбор менеджера по факту наличия бинаря, формируемые команды,
необязательность nft, деградация без ipset и отказ без менеджера пакетов.
"""
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INSTALL = ROOT / 'scripts' / 'rknblock' / 'install-rkn-extra.sh'
APP = ROOT / 'app.py'

BASH = shutil.which('bash') or next(
    (str(p) for p in (Path(r'C:\Program Files\Git\bin\bash.exe'),
                      Path(r'C:\Program Files\Git\usr\bin\bash.exe')) if p.exists()), None)


def _script(body):
    return '#!/bin/sh\n' + body.replace('\r\n', '\n')


class InstallerSandbox:
    """PATH из одних заглушек: ни один системный менеджер не виден."""

    def __init__(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='rkn-matrix-'))
        self.bin = self.tmp / 'bin'
        self.bin.mkdir()
        self.log = self.tmp / 'calls.log'
        self.log.write_text('', encoding='utf-8')
        self.env = {
            'PATH': self.bin.as_posix(),
            'SANDBOX': self.tmp.as_posix(),
            'STUB_LOG': self.log.as_posix(),
            'LC_ALL': 'C.UTF-8',
            'LANG': 'C.UTF-8',
            'HOME': self.tmp.as_posix(),
        }
        # Всё, что установщик вызывает вне пакетного менеджера.
        self._write('mktemp', _script('echo "$SANDBOX/tmp.$$.$RANDOM"\n'))
        self._write('rm', _script('exit 0\n'))
        self._write('tail', _script('exit 0\n'))
        self._write('flock', _script('exit 0\n'))
        self._write('tar', _script('exit 0\n'))
        self._write('sha256sum', _script('exit 0\n'))
        self._write('base64', _script('exit 0\n'))
        self._write('curl', _script('exit 0\n'))
        self._write('iptables', _script('echo "iptables v1.8.9 (legacy)"\nexit 0\n'))
        self._write('ip6tables', _script('echo "ip6tables v1.8.9 (legacy)"\nexit 0\n'))

    def _write(self, name, body):
        path = self.bin / name
        path.write_bytes(body.encode('utf-8'))
        try:
            path.chmod(0o755)
        except OSError:
            pass

    def add_manager(self, name):
        self._write(name, _script(
            'echo "%s $*" >> "$STUB_LOG"\n'
            '[ -n "${FAIL_MATCH:-}" ] || exit 0\n'
            'case " $* " in\n'
            '  *" $FAIL_MATCH "*) echo "E: simulated failure ($FAIL_MATCH)" >&2; exit 1 ;;\n'
            'esac\n'
            'exit 0\n' % name))

    def add_ipset(self):
        self._write('ipset', _script('echo "ipset v7.15, protocol version 7"\nexit 0\n'))

    def add_nft(self):
        self._write('nft', _script('echo "nftables v1.0.9"\nexit 0\n'))

    def calls(self):
        return self.log.read_text(encoding='utf-8').splitlines()

    def run(self, phase='packages', fail_match=None):
        env = dict(self.env)
        if fail_match:
            env['FAIL_MATCH'] = fail_match
        return subprocess.run(
            [BASH, str(INSTALL), phase],
            capture_output=True, text=True, encoding='utf-8', errors='replace',
            timeout=120, env=env)

    def cleanup(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


class MatrixCase(unittest.TestCase):
    """Общая песочница; без bash матрица не имеет смысла и скипается."""

    @classmethod
    def setUpClass(cls):
        if not BASH:
            raise unittest.SkipTest('requires bash')
    def sandbox(self, *managers, ipset=True, nft=False):
        sb = InstallerSandbox()
        self.addCleanup(sb.cleanup)
        for name in managers:
            sb.add_manager(name)
        if ipset:
            sb.add_ipset()
        if nft:
            sb.add_nft()
        return sb

    @staticmethod
    def output(proc):
        return (proc.stdout or '') + (proc.stderr or '')


class ManagerSelectionTests(MatrixCase):
    def test_apt_get_wins_when_several_managers_exist(self):
        sb = self.sandbox('apt-get', 'dnf', 'yum', 'apk', ipset=False)
        proc = sb.run()
        out = self.output(proc)
        self.assertEqual(proc.returncode, 0, out)
        self.assertIn('package manager: apt-get', proc.stdout)
        calls = sb.calls()
        self.assertIn('apt-get update -qq', calls)
        self.assertIn('apt-get install -y -qq iptables curl tar coreutils util-linux', calls)
        self.assertIn('apt-get install -y -qq ipset', calls)
        self.assertFalse([c for c in calls if c.split()[0] in ('dnf', 'yum', 'apk')], calls)

    def test_dnf_is_used_on_alma_rocky(self):
        sb = self.sandbox('dnf', ipset=False)
        proc = sb.run()
        out = self.output(proc)
        self.assertEqual(proc.returncode, 0, out)
        self.assertIn('package manager: dnf', proc.stdout)
        calls = sb.calls()
        self.assertIn('dnf install -y iptables curl tar coreutils util-linux', calls)
        # iptables-services даёт unit сохранения правил, но может отсутствовать.
        self.assertIn('dnf install -y iptables-services', calls)
        self.assertIn('dnf install -y ipset', calls)
        self.assertFalse([c for c in calls if c.startswith('apt-get')], calls)

    def test_yum_is_used_on_rhel7(self):
        sb = self.sandbox('yum', ipset=False)
        proc = sb.run()
        out = self.output(proc)
        self.assertEqual(proc.returncode, 0, out)
        self.assertIn('package manager: yum', proc.stdout)
        self.assertIn('yum install -y iptables curl tar coreutils util-linux', sb.calls())

    def test_apk_is_used_on_alpine(self):
        sb = self.sandbox('apk', ipset=False)
        proc = sb.run()
        out = self.output(proc)
        self.assertEqual(proc.returncode, 0, out)
        self.assertIn('package manager: apk', proc.stdout)
        calls = sb.calls()
        self.assertIn('apk add --no-cache iptables curl tar coreutils util-linux', calls)
        self.assertIn('apk add --no-cache ipset', calls)

    def test_no_manager_is_a_hard_error_with_manual_hint(self):
        sb = self.sandbox()
        proc = sb.run()
        out = self.output(proc)
        self.assertNotEqual(proc.returncode, 0, out)
        self.assertIn('no supported package manager', out)
        self.assertIn('apt-get install iptables ipset curl tar coreutils util-linux', out)
        self.assertIn('dnf install iptables ipset curl tar coreutils util-linux', out)
        self.assertEqual(sb.calls(), [], 'no package manager call may run without a manager')

    def test_repeat_run_is_idempotent(self):
        sb = self.sandbox('apt-get')
        first = sb.run()
        second = sb.run()
        self.assertEqual(first.returncode, 0, self.output(first))
        self.assertEqual(second.returncode, 0, self.output(second))
        self.assertIn('all dependencies present', second.stdout)


class DegradationTests(MatrixCase):
    def test_missing_nft_does_not_fail_install(self):
        sb = self.sandbox('apt-get')
        proc = sb.run()
        out = self.output(proc)
        self.assertEqual(proc.returncode, 0, out)
        rows = [line for line in proc.stdout.splitlines() if line.strip().startswith('nft')]
        self.assertTrue(rows, proc.stdout)
        self.assertIn('no', rows[0])
        self.assertIn('optional', rows[0])
        self.assertNotIn('DEGRADED', out)
        self.assertIn('all dependencies present', proc.stdout)

    def test_nft_present_is_reported_as_optional(self):
        sb = self.sandbox('apt-get', nft=True)
        proc = sb.run()
        self.assertEqual(proc.returncode, 0, self.output(proc))
        rows = [line for line in proc.stdout.splitlines() if line.strip().startswith('nft')]
        self.assertIn('yes', rows[0])
        self.assertIn('optional', rows[0])

    def test_ipset_install_failure_warns_and_marks_degraded(self):
        sb = self.sandbox('apt-get', ipset=False)
        proc = sb.run(fail_match='ipset')
        out = self.output(proc)
        # Установка не падает: N6 — деградация без падения.
        self.assertEqual(proc.returncode, 0, out)
        self.assertIn('WARNING: ipset is not available', out)
        self.assertIn('DEGRADED', out)
        self.assertIn('continuing without ipset', out)
        self.assertIn('apt-get install ipset', out)
        # Нельзя выдавать это за полный успех.
        self.assertNotIn('all dependencies present', out)

    def test_required_package_failure_is_fatal(self):
        sb = self.sandbox('apt-get')
        proc = sb.run(fail_match='coreutils')
        out = self.output(proc)
        self.assertNotEqual(proc.returncode, 0, out)
        self.assertIn('package installation failed', out)

    def test_ipset_already_installed_is_not_reinstalled(self):
        sb = self.sandbox('apt-get')
        proc = sb.run()
        self.assertEqual(proc.returncode, 0, self.output(proc))
        self.assertFalse([c for c in sb.calls() if 'ipset' in c], sb.calls())
        self.assertIn('ipset already present', proc.stdout)


class InstallerPayloadContractTests(unittest.TestCase):
    """Установщик не должен ссылаться на файлы вне bundled payload."""

    @classmethod
    def setUpClass(cls):
        cls.text = INSTALL.read_text(encoding='utf-8')
        cls.app_text = APP.read_text(encoding='utf-8')

    def panel_payload_names(self):
        block = re.search(r'^RKN_PAYLOAD_FILES = \((.*?)^\)',
                          self.app_text, re.S | re.M)
        self.assertIsNotNone(block)
        return {m.group(1) for m in
                re.finditer(r"\('([^']+)',\s*'[^']+',\s*'[0-9]+'\)", block.group(1))}

    def installer_payload_names(self):
        match = re.search(r'^RKN_PAYLOAD_FILES="([^"]+)"', self.text, re.M)
        self.assertIsNotNone(match)
        return set(match.group(1).split())

    def test_payload_lists_match_the_panel_bundle(self):
        self.assertEqual(self.installer_payload_names(), self.panel_payload_names())

    def test_every_stage_repo_reference_is_a_payload_member(self):
        refs = set(re.findall(r'\$STAGE/repo/([A-Za-z0-9._-]+)', self.text))
        self.assertEqual(len(refs), 8, refs)
        self.assertEqual(refs, self.installer_payload_names())

    def test_no_foreign_persistence_or_nft_package_is_required(self):
        # iptables-persistent тянет чужой persistence и конфликтует с nft-вариантом.
        self.assertNotIn('install iptables-persistent', self.text)
        self.assertNotIn('install -y nftables', self.text)
        self.assertNotIn('add --no-cache nftables', self.text)

    def test_installer_is_manager_agnostic(self):
        self.assertIn('detect_pkg_mgr()', self.text)
        self.assertIn('manual_packages_hint()', self.text)
        for name in ('apt-get', 'dnf', 'yum', 'apk'):
            self.assertIn(name, self.text)
        # dpkg-проверка не должна быть безусловной на rpm/apk-хостах.
        self.assertIn('if command -v dpkg >/dev/null 2>&1; then', self.text)


if __name__ == '__main__':
    unittest.main()

