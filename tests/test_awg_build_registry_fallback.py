"""Rebuild from the local base image when Docker Hub is unreachable.

A host that blocks Cloudflare cannot resolve ``auth.docker.io``, so
``docker build --pull`` dies before the first layer even though the tunnel
itself never needs the registry. When the base image is already on the host
the install must fall back to ``--pull=false`` instead of failing, and a
host without the image must get an error that names the registry.
"""

import unittest
from unittest import mock

from managers.awg_manager import AWGManager

AUTH_ERROR = (
    '#2 ERROR: failed to authorize: DeadlineExceeded: failed to fetch '
    'anonymous token: Get "https://auth.docker.io/token?scope=repository'
    '%3Aamneziavpn%2Famneziawg-go%3Apull&service=registry.docker.io": '
    'dial tcp 203.0.113.5:443: i/o timeout'
)

PLAIN_ERROR = 'ERROR: failed to solve: process "/bin/sh -c false" did not ' \
              'complete successfully: exit code: 1'

IMAGE = 'amneziavpn/amneziawg-go:latest'
NAME = 'amnezia-awg3'


class ScriptedBuildSSH:
    """Minimal SSH fake for the detached docker build sequence."""

    def __init__(self, results, base_present=True):
        self.results = list(results)
        self.base_present = base_present
        self.commands = []
        self.builds = []
        self._current = (0, '')

    def run_sudo_command(self, command, timeout=60):
        self.commands.append(command)
        if command.startswith('docker image inspect'):
            return ('yes\n', '', 0) if self.base_present else ('', '', 0)
        if "docker build --no-cache" in command:
            self.builds.append('pull' if '--no-cache --pull' in command else 'local')
            self._current = self.results.pop(0) if self.results else (0, '')
            return ('', '', 0)
        if command.startswith('cat /tmp/docker-build-') and command.endswith(
                '.code 2>/dev/null'):
            return (f'{self._current[0]}\n', '', 0)
        if command.startswith('tail -c 6000'):
            return (self._current[1], '', 0)
        if command.startswith('tail -n 1'):
            return ('', '', 0)
        return ('', '', 0)


class RegistryFailureDetectionTests(unittest.TestCase):
    def test_auth_timeout_is_a_registry_failure(self):
        self.assertTrue(AWGManager._looks_like_registry_failure(AUTH_ERROR))

    def test_dns_and_refused_are_registry_failures(self):
        for detail in ('dial tcp: lookup auth.docker.io: no such host',
                       'failed to resolve source metadata for '
                       'docker.io/amneziavpn/amneziawg-go:latest',
                       'dial tcp 203.0.113.5:443: connect: connection refused'):
            self.assertTrue(AWGManager._looks_like_registry_failure(detail), detail)

    def test_plain_build_error_is_not_a_registry_failure(self):
        self.assertFalse(AWGManager._looks_like_registry_failure(PLAIN_ERROR))
        self.assertFalse(AWGManager._looks_like_registry_failure(''))


class LocalBaseFallbackTests(unittest.TestCase):
    def setUp(self):
        self._sleep = mock.patch('time.sleep', lambda seconds: None)
        self._sleep.start()

    def tearDown(self):
        self._sleep.stop()

    def _build(self, ssh, progress=None):
        manager = AWGManager(ssh)
        return manager._build_container_image(
            NAME, f'/opt/amnezia/{NAME}', IMAGE, progress)

    def test_falls_back_to_the_local_image_without_pull(self):
        ssh = ScriptedBuildSSH([(1, AUTH_ERROR), (0, '')])
        code, detail, note = self._build(ssh)
        self.assertEqual(code, 0)
        self.assertEqual(ssh.builds, ['pull', 'local'])
        self.assertIn('without --pull', note)
        second = next(c for c in ssh.commands
                      if 'docker build --no-cache -t ' + NAME in c)
        self.assertNotIn('--pull', second)

    def test_missing_base_image_does_not_retry(self):
        ssh = ScriptedBuildSSH([(1, AUTH_ERROR)], base_present=False)
        code, detail, note = self._build(ssh)
        self.assertEqual(code, 1)
        self.assertIsNone(note)
        self.assertEqual(ssh.builds, ['pull'])

    def test_unrelated_failure_does_not_retry(self):
        ssh = ScriptedBuildSSH([(1, PLAIN_ERROR)])
        code, detail, note = self._build(ssh)
        self.assertEqual(code, 1)
        self.assertIsNone(note)
        self.assertEqual(ssh.builds, ['pull'])

    def test_failed_retry_is_reported_as_such(self):
        ssh = ScriptedBuildSSH([(1, AUTH_ERROR), (1, PLAIN_ERROR)])
        code, detail, note = self._build(ssh)
        self.assertEqual(code, 1)
        self.assertIn('retry failed', note)
        self.assertIn('did not complete successfully', detail)

    def test_fallback_is_announced_to_the_install_log(self):
        seen = []
        ssh = ScriptedBuildSSH([(1, AUTH_ERROR), (0, '')])
        self._build(ssh, lambda stage, msg, pct=None: seen.append(msg))
        self.assertTrue(any('local base image' in msg for msg in seen))

    def test_failure_message_names_the_registry_and_the_fix(self):
        ssh = ScriptedBuildSSH([])
        message = AWGManager(ssh)._build_failure_message(AUTH_ERROR, IMAGE)
        self.assertIn('auth.docker.io', message)
        self.assertIn('registry-mirrors', message)
        self.assertIn(IMAGE, message)

    def test_plain_failure_message_is_unchanged(self):
        ssh = ScriptedBuildSSH([])
        message = AWGManager(ssh)._build_failure_message(PLAIN_ERROR, IMAGE)
        self.assertEqual(message, f'Failed to build container: {PLAIN_ERROR}')


if __name__ == '__main__':
    unittest.main()
