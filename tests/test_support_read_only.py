"""Support is read-only: the middleware refuses writes, reads stay open."""
import unittest
from types import SimpleNamespace
from unittest import mock
from urllib.parse import urlparse

import app as panel


class FakeRequest:
    def __init__(self, path, method='POST'):
        self.url = urlparse('https://example.com' + path)
        self.method = method
        self.headers = {}


async def call_next(_request):
    return {'passed': True}


class SupportReadOnlyMiddlewareTests(unittest.IsolatedAsyncioTestCase):
    async def run_middleware(self, path, method, role):
        with mock.patch.object(panel, '_check_admin',
                               return_value=({'role': role} if role else None)):
            return await panel.support_read_only_middleware(
                FakeRequest(path, method), call_next)

    async def test_support_writes_are_refused(self):
        for path in ('/api/servers/0/reboot', '/api/servers/0/install',
                     '/api/settings/save', '/api/servers/0/connections/add',
                     '/api/settings/tokens', '/api/users/add'):
            with self.subTest(path=path):
                response = await self.run_middleware(path, 'POST', 'support')
                self.assertEqual(response.status_code, 403)
                self.assertIn(b'read_only_role', response.body)

    async def test_support_reads_and_read_only_posts_pass(self):
        for path, method in (('/api/servers', 'GET'),
                             ('/api/servers/0/stats', 'POST'),
                             ('/api/awg/i1/preview', 'POST'),
                             ('/api/settings/cheburcheck/token_check', 'POST')):
            with self.subTest(path=path):
                self.assertEqual(
                    await self.run_middleware(path, method, 'support'),
                    {'passed': True})

    async def test_check_is_not_allowlisted_because_it_writes(self):
        # /check rewrites saved protocol records and can drop them (save_data),
        # so support must not reach it even though it is a POST "probe".
        self.assertFalse(panel.SUPPORT_READ_POST.match('/api/servers/0/check'))
        response = await self.run_middleware('/api/servers/0/check', 'POST', 'support')
        self.assertEqual(response.status_code, 403)

    def test_allowlist_is_the_reviewed_set(self):
        allowed = (
            '/api/servers/0/stats', '/api/servers/0/exit/peers',
            '/api/servers/0/nginx/site', '/api/servers/0/connections/config',
            '/api/servers/0/awg/settings', '/api/servers/0/exit-link/status',
            '/api/servers/0/exit-link/check-egress',
            '/api/awg/i1/preview', '/api/settings/cheburcheck/token_check',
        )
        for path in allowed:
            with self.subTest(allowed=path):
                self.assertTrue(panel.SUPPORT_READ_POST.match(path))
        for path in ('/api/servers/0/check', '/api/servers/0/reboot',
                     '/api/servers/0/install', '/api/servers/0/backups',
                     '/api/servers/0/backups/create',
                     '/api/servers/0/wgeasy/preview',
                     '/api/servers/0/nginx/site/save', '/api/settings/save'):
            with self.subTest(refused=path):
                self.assertFalse(panel.SUPPORT_READ_POST.match(path))

    def test_allowlist_stays_exact_for_sibling_paths(self):
        # A prefix match would let /settings/save inherit /settings.
        self.assertFalse(panel.SUPPORT_READ_POST.match('/api/servers/0/awg/settings/save'))
        self.assertFalse(panel.SUPPORT_READ_POST.match('/api/servers/0/connections/config/save'))
        self.assertFalse(panel.SUPPORT_READ_POST.match('/api/servers/0/exit-link/failover/check'))

    async def test_support_keeps_public_and_self_service_paths(self):
        for path in ('/api/auth/login', '/api/share/token/auth',
                     '/api/my/connections'):
            with self.subTest(path=path):
                self.assertEqual(
                    await self.run_middleware(path, 'POST', 'support'),
                    {'passed': True})

    async def test_admin_and_anonymous_are_not_blocked(self):
        for role in ('admin', None):
            with self.subTest(role=role):
                self.assertEqual(
                    await self.run_middleware('/api/servers/0/reboot', 'POST', role),
                    {'passed': True})


class ActorCacheTests(unittest.TestCase):
    def test_bearer_token_is_resolved_once_per_request(self):
        request = SimpleNamespace(state=SimpleNamespace(),
                                  headers={'Authorization': 'Bearer awp_test'})
        resolved = ({}, {'role': 'support'})
        with mock.patch.object(panel, 'get_current_user', return_value=None) as current, \
                mock.patch.object(panel, 'load_data', return_value={}), \
                mock.patch.object(panel, '_resolve_api_token',
                                  return_value=resolved) as resolve, \
                mock.patch.object(panel, '_touch_api_token', return_value=False):
            first = panel._check_admin(request)
            second = panel._check_admin(request)
        self.assertEqual(first, resolved[1])
        self.assertEqual(second, resolved[1])
        current.assert_called_once()
        resolve.assert_called_once()


class SelfServiceRoleTests(unittest.TestCase):
    def test_support_cannot_mutate_self_service(self):
        from connection_service import ConnectionService, SelfServiceError
        with self.assertRaises(SelfServiceError) as raised:
            ConnectionService._reject_read_only_role({'role': 'support'})
        self.assertEqual(getattr(raised.exception, 'status_code', None), 403)
        for role in ('user', 'admin', None):
            with self.subTest(role=role):
                ConnectionService._reject_read_only_role({'role': role})


class SettingsRedactionTests(unittest.TestCase):
    def test_support_does_not_see_reusable_secrets(self):
        from app import redact_settings_for_support
        settings = {
            'telegram': {'token': 'bot-secret', 'enabled': True},
            'mail': {'password': 'smtp-secret'},
            'duckdns': {'token': 'dns-secret'},
            'sync': {'remnawave_api_key': 'rw-secret'},
            'ssl': {'key_text': 'tls-private-key'},
            'appearance': {'title': 'Amnezia'},
        }
        redacted = redact_settings_for_support(settings)
        for section, key in (('telegram', 'token'), ('mail', 'password'),
                             ('duckdns', 'token'), ('sync', 'remnawave_api_key'),
                             ('ssl', 'key_text')):
            with self.subTest(section=section):
                self.assertEqual(redacted[section][key], '')
        self.assertTrue(redacted['telegram']['enabled'])
        self.assertEqual(redacted['appearance']['title'], 'Amnezia')
        # The original snapshot is never modified.
        self.assertEqual(settings['telegram']['token'], 'bot-secret')


if __name__ == '__main__':
    unittest.main()
