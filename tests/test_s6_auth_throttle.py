"""S6 stage B: soft per-IP auth throttling and one-use share CAPTCHA.

Keys are only ``(login, canonical_ip)`` and ``(share, canonical_ip)``.
Wrong passwords raise a bounded delay progression (0.5/1/2/4 s, capped at 4 s)
and never lock a username, a share token or a whole NAT.  Successful auth does
not clear the IP history; only TTL expiry does.  Unknown client addresses and
store overflow get the conservative maximum delay and mandatory share CAPTCHA.
"""
import importlib
import json
import os
import socket
import time
import unittest
from unittest import mock

from fastapi.testclient import TestClient

import app as panel


def _throttle_or_none():
    try:
        return importlib.import_module('auth_throttle')
    except ImportError:
        return None


def _throttle_required():
    module = _throttle_or_none()
    if module is None:
        raise AssertionError('auth_throttle module is missing')
    return module


class _FakeImage:
    def save(self, target, format=None):
        target.write(b'\x89PNG\r\n\x1a\nS6')


class _FakeCaptcha:
    def __init__(self, answer):
        self.characters = answer
        self.image = _FakeImage()


class _FakeGenerator:
    answer = 'AbC72'

    def __init__(self, scale):
        self.scale = scale

    def gen_captcha_image(self, difficult_level=2):
        return _FakeCaptcha(self.answer)


class StoreTests(unittest.TestCase):
    def test_soft_progression_then_cap_and_ttl_reset(self):
        module = _throttle_required()
        now = [1000.0]
        store = module.AuthThrottleStore(clock=lambda: now[0])
        delays = []
        for _ in range(10):
            delays.append(store.check('login', '198.51.100.20').delay)
            store.record_failure('login', '198.51.100.20')
        self.assertEqual(delays, [0, 0, 0, 0, 0, 0.5, 1, 2, 4, 4])
        self.assertEqual(store.check('login', '198.51.100.20').delay, 4)
        now[0] += 301
        reset = store.check('login', '198.51.100.20')
        self.assertEqual(reset.delay, 0)
        self.assertFalse(reset.captcha_required)
        self.assertEqual(store.stats()['active'], 0)

    def test_login_and_share_buckets_are_independent(self):
        module = _throttle_required()
        now = [2000.0]
        store = module.AuthThrottleStore(clock=lambda: now[0])
        for _ in range(5):
            store.record_failure('login', '198.51.100.20')
        self.assertEqual(store.check('login', '198.51.100.20').delay, 0.5)
        share = store.check('share', '198.51.100.20')
        self.assertEqual(share.delay, 0)
        self.assertFalse(share.captcha_required)
        for _ in range(5):
            store.record_failure('share', '198.51.100.20')
        self.assertEqual(store.check('login', '198.51.100.20').delay, 0.5)
        self.assertEqual(store.check('share', '198.51.100.20').delay, 0.5)
        self.assertTrue(store.check('share', '198.51.100.20').captcha_required)
        self.assertFalse(store.check('login', '198.51.100.20').captcha_required)

    def test_ipv6_canonical_form_shares_one_bucket(self):
        module = _throttle_required()
        store = module.AuthThrottleStore(clock=lambda: 100.0)
        for _ in range(5):
            store.record_failure('login', '2001:0db8:0:0::1')
        decision = store.check('login', '2001:db8::1')
        self.assertEqual(decision.delay, 0.5)

    def test_overflow_is_conservative_and_keeps_existing_records(self):
        module = _throttle_required()
        now = [3000.0]
        store = module.AuthThrottleStore(max_entries=2, clock=lambda: now[0])
        store.record_failure('share', '198.51.100.1')
        store.record_failure('share', '198.51.100.2')
        overflow_share = store.check('share', '198.51.100.3')
        self.assertEqual(overflow_share.delay, 4.0)
        self.assertTrue(overflow_share.captcha_required)
        self.assertTrue(overflow_share.overflow)
        overflow_login = store.check('login', '198.51.100.3')
        self.assertEqual(overflow_login.delay, 4.0)
        self.assertFalse(overflow_login.captcha_required)
        store.record_failure('share', '198.51.100.3')
        self.assertEqual(store.stats()['active'], 2)
        self.assertEqual(store.check('share', '198.51.100.1').delay, 0)
        self.assertEqual(store.check('share', '198.51.100.2').delay, 0)

    def test_unknown_client_ip_is_always_conservative(self):
        module = _throttle_required()
        store = module.AuthThrottleStore(clock=lambda: 50.0)
        share = store.check('share', module.CLIENT_IP_UNKNOWN)
        login = store.check('login', module.CLIENT_IP_UNKNOWN)
        self.assertEqual(share.delay, 4.0)
        self.assertTrue(share.captcha_required)
        self.assertTrue(share.unknown)
        self.assertEqual(login.delay, 4.0)
        self.assertFalse(login.captcha_required)
        self.assertEqual(store.stats()['active'], 0)


class AuthFlowTestCase(unittest.TestCase):
    def setUp(self):
        self.data = {
            'servers': [], 'user_connections': [], 'api_tokens': [],
            'settings': {'captcha': {'enabled': False}},
            'users': [
                {'id': 'admin-id', 'username': 'admin',
                 'password_hash': 'hash:admin-secret', 'role': 'admin',
                 'enabled': True},
                {'id': 'owner-id', 'username': 'owner',
                 'password_hash': 'hash:owner-secret', 'role': 'user',
                 'enabled': True, 'share_enabled': True,
                 'share_token': 'token-1',
                 'share_password_hash': 'hash:share-secret',
                 'share_auth_revision': 0},
                {'id': 'disabled-id', 'username': 'disabled',
                 'password_hash': 'hash:disabled-secret', 'role': 'user',
                 'enabled': False},
                {'id': 'second-id', 'username': 'second',
                 'password_hash': 'hash:second-secret', 'role': 'user',
                 'enabled': True, 'share_enabled': True,
                 'share_token': 'token-2',
                 'share_password_hash': 'hash:share2-secret',
                 'share_auth_revision': 0},
            ],
        }
        self._patches = []
        self._start(mock.patch.object(panel, 'load_data', return_value=self.data))
        self._start(mock.patch.object(panel, 'save_data'))
        self._start(mock.patch.object(
            panel, 'verify_password',
            side_effect=lambda password, hashed: hashed == 'hash:' + password))
        self._start(mock.patch.object(panel, 'CaptchaGenerator', _FakeGenerator))
        self.sleeps = []

        async def fake_sleep(seconds):
            self.sleeps.append(seconds)

        self.throttle_module = _throttle_or_none()
        if self.throttle_module is not None:
            self.throttle_module.auth_throttle.reset()
            self._start(mock.patch.object(self.throttle_module, 'sleep', fake_sleep))
        self._env_front = os.environ.get('PANEL_FRONT')
        os.environ.pop('PANEL_FRONT', None)
        self._access = dict(panel._PANEL_ACCESS)
        panel._PANEL_ACCESS.update({
            'ip_allowlist_enabled': False, 'ip_allowlist': [],
            'domain_only': False, 'allowed_domain': '', 'fleet_ips': []})
        try:
            registry_module = importlib.import_module('client_ip_registry')
            registry_module.connection_registry.clear()
        except ImportError:
            registry_module = None
        self.registry_module = registry_module
        self._clients = []

    def _start(self, patcher):
        patcher.start()
        self._patches.append(patcher)

    def tearDown(self):
        for patcher in reversed(self._patches):
            patcher.stop()
        for client in self._clients:
            client.close()
        if self._env_front is None:
            os.environ.pop('PANEL_FRONT', None)
        else:
            os.environ['PANEL_FRONT'] = self._env_front
        panel._PANEL_ACCESS.clear()
        panel._PANEL_ACCESS.update(self._access)
        if self.throttle_module is not None:
            self.throttle_module.auth_throttle.reset()
        if self.registry_module is not None:
            self.registry_module.connection_registry.clear()

    def client(self, ip='203.0.113.50', port=50000):
        client = TestClient(panel.app, client=(ip, port))
        self._clients.append(client)
        return client

    def login(self, client, username, password, captcha=None):
        body = {'username': username, 'password': password}
        if captcha is not None:
            body['captcha'] = captcha
        return client.post('/api/auth/login', json=body)

    def share_auth(self, client, token, password, captcha=None):
        body = {'password': password}
        if captcha is not None:
            body['captcha'] = captcha
        return client.post(f'/api/share/{token}/auth', json=body)


class SoftProgressionIntegrationTests(AuthFlowTestCase):
    def test_login_sleeps_progression_uses_async_sleep(self):
        client = self.client()
        with mock.patch.object(time, 'sleep', side_effect=AssertionError('blocking sleep')):
            statuses = [self.login(client, 'admin', 'wrong').status_code
                        for _ in range(10)]
        self.assertEqual(statuses, [401] * 10)
        self.assertEqual(self.sleeps, [0.5, 1, 2, 4, 4])

    def test_success_does_not_reset_ip_history(self):
        client = self.client()
        for _ in range(5):
            self.assertEqual(self.login(client, 'owner', 'wrong').status_code, 401)
        self.assertEqual(self.sleeps, [])
        ok = self.login(client, 'owner', 'owner-secret')
        self.assertEqual(ok.status_code, 200)
        self.assertEqual(self.sleeps, [0.5])
        self.assertEqual(self.login(client, 'owner', 'wrong').status_code, 401)
        self.assertEqual(self.sleeps, [0.5, 0.5])
        self.assertEqual(self.login(client, 'owner', 'wrong').status_code, 401)
        self.assertEqual(self.sleeps, [0.5, 0.5, 1])

    def test_successful_other_account_and_other_share_do_not_reset_share(self):
        from captcha_challenges import captcha_challenges
        client = self.client()
        for _ in range(5):
            self.assertEqual(
                self.share_auth(client, 'token-1', 'wrong').status_code, 401)
        # The share bucket is per IP, not per token: another token on the same
        # IP already needs the CAPTCHA and shares the failure history.
        other_without = self.share_auth(client, 'token-2', 'share2-secret')
        self.assertEqual(other_without.status_code, 400)
        self.assertEqual(other_without.json(),
                         {'error': panel._t('invalid_captcha', 'ru')})
        self.assertEqual(client.get('/api/auth/captcha').status_code, 200)
        ok = self.share_auth(client, 'token-2', 'share2-secret',
                             captcha=_FakeGenerator.answer)
        self.assertEqual(ok.status_code, 200)
        self.assertEqual(ok.json(), {'status': 'success'})
        page = client.get('/share/token-1')
        self.assertEqual(page.status_code, 200)
        self.assertIn('shareCaptchaImage', page.text)
        denied = self.share_auth(client, 'token-1', 'share-secret')
        self.assertEqual(denied.status_code, 400)
        self.assertEqual(denied.json(),
                         {'error': panel._t('invalid_captcha', 'ru')})

    def test_404_and_403_do_not_create_password_failures(self):
        client = self.client()
        for _ in range(6):
            self.assertEqual(
                self.share_auth(client, 'missing-token', 'wrong').status_code, 404)
            self.assertEqual(self.login(client, 'disabled', 'disabled-secret').status_code,
                             403)
        share_page = client.get('/share/token-1')
        self.assertEqual(share_page.status_code, 200)
        self.assertNotIn('shareCaptchaImage', share_page.text)
        self.assertEqual(
            self.share_auth(client, 'token-1', 'share-secret').status_code, 200)
        self.assertEqual(self.sleeps, [])

    def test_invalid_login_captcha_400_does_not_create_password_failure(self):
        self.data['settings']['captcha']['enabled'] = True
        client = self.client()
        for _ in range(6):
            response = self.login(client, 'owner', 'owner-secret')
            self.assertEqual(response.status_code, 400)
            self.assertEqual(response.json(),
                             {'error': panel._t('invalid_captcha', 'ru')})
        module = _throttle_required()
        self.assertEqual(module.auth_throttle.check('login', '203.0.113.50').failures, 0)
        self.assertEqual(self.sleeps, [])

    def test_middleware_keys_only_use_canonical_ip_not_username_or_token(self):
        client = self.client()
        for _ in range(5):
            self.assertEqual(self.login(client, 'admin', 'wrong').status_code, 401)
        self.assertEqual(self.login(client, 'second', 'wrong').status_code, 401)
        self.assertEqual(self.sleeps, [0.5])
        client2 = self.client('203.0.113.51', 50001)
        for _ in range(5):
            self.assertEqual(
                self.share_auth(client2, 'token-1', 'wrong').status_code, 401)
        # A different token on the same IP is the same bucket: CAPTCHA and the
        # 0.5 s pause from the five failures apply immediately.
        other_token = self.share_auth(client2, 'token-2', 'wrong')
        self.assertEqual(other_token.status_code, 400)
        self.assertEqual(other_token.json(),
                         {'error': panel._t('invalid_captcha', 'ru')})
        self.assertEqual(self.sleeps, [0.5, 0.5])


class NoLockoutTests(AuthFlowTestCase):
    def test_owner_from_another_ip_is_not_locked_by_hundreds_of_failures(self):
        attacker = self.client('203.0.113.1', 50101)
        for _ in range(100):
            self.assertEqual(
                self.login(attacker, 'owner', 'wrong').status_code, 401)
        self.assertTrue(self.sleeps)
        self.assertLessEqual(max(self.sleeps), 4.0)
        self.assertEqual(self.sleeps[-1], 4.0)
        before = len(self.sleeps)
        owner_other_ip = self.client('203.0.113.2', 50102)
        ok = self.login(owner_other_ip, 'owner', 'owner-secret')
        self.assertEqual(ok.status_code, 200)
        self.assertEqual(len(self.sleeps), before,
                         'another IP must not wait for this IP history')

        self.data['settings']['captcha']['enabled'] = True
        captcha = attacker.get('/api/auth/captcha')
        self.assertEqual(captcha.status_code, 200)
        response = self.login(attacker, 'owner', 'owner-secret',
                              captcha=_FakeGenerator.answer)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.sleeps[-1], 4.0)
        self.assertNotEqual(response.status_code, 429)

    def test_share_owner_passes_after_max_delay_and_captcha(self):
        attacker = self.client('203.0.113.10', 50201)
        module = _throttle_required()
        for _ in range(100):
            module.auth_throttle.record_failure('share', '203.0.113.10')
        before = len(self.sleeps)
        other = self.client('203.0.113.11', 50202)
        ok = self.share_auth(other, 'token-1', 'share-secret')
        self.assertEqual(ok.status_code, 200)
        self.assertEqual(len(self.sleeps), before)
        without = self.share_auth(attacker, 'token-1', 'share-secret')
        self.assertEqual(without.status_code, 400)
        captcha = attacker.get('/api/auth/captcha')
        self.assertEqual(captcha.status_code, 200)
        ok2 = self.share_auth(attacker, 'token-1', 'share-secret',
                              captcha=_FakeGenerator.answer)
        self.assertEqual(ok2.status_code, 200)
        self.assertEqual(ok2.json(), {'status': 'success'})
        self.assertEqual(self.sleeps[-1], 4.0)


class ShareCaptchaTests(AuthFlowTestCase):
    def setUp(self):
        super().setUp()
        from captcha_challenges import CaptchaChallengeStore
        import captcha_challenges as captcha_module
        self.now = [1000.0]
        self.store = CaptchaChallengeStore(
            ttl_seconds=300, max_entries=128, clock=lambda: self.now[0])
        self._start(mock.patch.object(panel, 'captcha_challenges', self.store))
        self._start(mock.patch.object(captcha_module, 'captcha_challenges', self.store))

    def test_old_client_works_before_threshold(self):
        client = self.client()
        ok = self.share_auth(client, 'token-1', 'share-secret')
        self.assertEqual(ok.status_code, 200)
        self.assertEqual(ok.json(), {'status': 'success'})
        self.assertNotIn('shareCaptchaImage', ok.text)

    def test_after_five_failures_captcha_is_one_use_and_required_before_password(self):
        client = self.client()
        for _ in range(5):
            response = self.share_auth(client, 'token-1', 'wrong')
            self.assertEqual(response.status_code, 401)
            self.assertEqual(response.json(),
                             {'error': panel._t('wrong_share_password', 'ru')})
        page = client.get('/share/token-1')
        self.assertEqual(page.status_code, 200)
        self.assertIn('shareCaptchaImage', page.text)
        self.assertIn('/api/auth/captcha', page.text)

        missing = self.share_auth(client, 'token-1', 'share-secret')
        self.assertEqual(missing.status_code, 400)
        self.assertEqual(missing.json(),
                         {'error': panel._t('invalid_captcha', 'ru')})
        wrong = self.share_auth(client, 'token-1', 'share-secret', captcha='wrong')
        self.assertEqual(wrong.status_code, 400)

        captcha = client.get('/api/auth/captcha')
        self.assertEqual(captcha.status_code, 200)
        challenge_cookie = client.cookies.get('session')
        ok = self.share_auth(client, 'token-1', 'share-secret',
                             captcha=_FakeGenerator.answer)
        self.assertEqual(ok.status_code, 200)
        self.assertEqual(ok.json(), {'status': 'success'})
        # Replay the one-use challenge with a fresh session (the original
        # client is already authorized and intentionally skips the CAPTCHA).
        replay_client = self.client()
        replay_client.cookies.set('session', challenge_cookie,
                                  domain='testserver.local', path='/')
        replay = self.share_auth(replay_client, 'token-1', 'share-secret',
                                 captcha=_FakeGenerator.answer)
        self.assertEqual(replay.status_code, 400)
        self.assertNotEqual(replay.status_code, 200)

    def test_expired_challenge_is_rejected(self):
        client = self.client()
        for _ in range(5):
            self.share_auth(client, 'token-1', 'wrong')
        self.assertEqual(client.get('/api/auth/captcha').status_code, 200)
        self.now[0] += 301
        expired = self.share_auth(client, 'token-1', 'share-secret',
                                  captcha=_FakeGenerator.answer)
        self.assertEqual(expired.status_code, 400)
        self.assertEqual(expired.json(),
                         {'error': panel._t('invalid_captcha', 'ru')})

    def test_authorized_session_does_not_repeat_captcha(self):
        client = self.client()
        for _ in range(5):
            self.share_auth(client, 'token-1', 'wrong')
        self.assertEqual(client.get('/api/auth/captcha').status_code, 200)
        ok = self.share_auth(client, 'token-1', 'share-secret',
                             captcha=_FakeGenerator.answer)
        self.assertEqual(ok.status_code, 200)
        page = client.get('/share/token-1')
        self.assertEqual(page.status_code, 200)
        self.assertNotIn('shareCaptchaImage', page.text)
        connections = client.get('/api/share/token-1/connections')
        self.assertEqual(connections.status_code, 200)
        self.assertEqual(connections.json()['connections'], [])

    def test_authorized_session_skips_captcha_on_repeat_auth(self):
        client = self.client()
        first = self.share_auth(client, 'token-1', 'share-secret')
        self.assertEqual(first.status_code, 200)
        module = _throttle_required()
        # The IP crosses the share threshold after the session is authorized
        # (NAT neighbour or the owner's earlier failures).
        for _ in range(5):
            module.auth_throttle.record_failure('share', '203.0.113.50')
        repeat = self.share_auth(client, 'token-1', 'share-secret')
        self.assertEqual(repeat.status_code, 200)
        self.assertEqual(repeat.json(), {'status': 'success'})

    def test_invalid_captcha_does_not_add_password_failure(self):
        client = self.client()
        for _ in range(5):
            self.share_auth(client, 'token-1', 'wrong')
        module = _throttle_required()
        before = module.auth_throttle.check('share', '203.0.113.50').failures
        for _ in range(5):
            self.assertEqual(
                self.share_auth(client, 'token-1', 'wrong', captcha='bad').status_code,
                400)
        after = module.auth_throttle.check('share', '203.0.113.50')
        self.assertEqual(after.failures, before)
        self.assertEqual(after.delay, 0.5)


class UnknownAndOverflowIntegrationTests(AuthFlowTestCase):
    def test_unknown_front_client_gets_max_delay_and_share_captcha(self):
        os.environ['PANEL_FRONT'] = '1'
        client = self.client('127.0.0.1', 46001)
        page = client.get('/share/token-1')
        self.assertEqual(page.status_code, 200)
        self.assertIn('shareCaptchaImage', page.text)
        denied = self.share_auth(client, 'token-1', 'share-secret')
        self.assertEqual(denied.status_code, 400)
        self.assertEqual(self.login(client, 'owner', 'wrong').status_code, 401)
        self.assertEqual(self.sleeps, [4.0, 4.0])
        ok = self.login(client, 'owner', 'owner-secret')
        self.assertEqual(ok.status_code, 200)
        self.assertEqual(self.sleeps, [4.0, 4.0, 4.0])

    def test_overflow_does_not_remove_existing_records_or_bypass_new_ip(self):
        module = _throttle_required()
        small = module.AuthThrottleStore(max_entries=2)
        with mock.patch.object(module, 'auth_throttle', small):
            first = self.client('203.0.113.71', 50301)
            second = self.client('203.0.113.72', 50302)
            third = self.client('203.0.113.73', 50303)
            self.assertEqual(self.login(first, 'admin', 'wrong').status_code, 401)
            self.assertEqual(self.login(second, 'admin', 'wrong').status_code, 401)
            self.assertEqual(self.sleeps, [])
            page = third.get('/share/token-1')
            self.assertEqual(page.status_code, 200)
            self.assertIn('shareCaptchaImage', page.text)
            self.assertEqual(self.login(third, 'admin', 'wrong').status_code, 401)
            self.assertEqual(self.sleeps, [4.0])
            self.assertEqual(self.login(first, 'admin', 'owner-secret').status_code, 401)
            self.assertEqual(self.sleeps, [4.0])
            # First IP keeps its own progression (one failure => no delay).
            self.assertEqual(self.login(first, 'owner', 'owner-secret').status_code, 200)
            self.assertEqual(self.sleeps, [4.0])


if __name__ == '__main__':
    unittest.main()
