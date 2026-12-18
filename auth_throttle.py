"""Bounded in-process soft throttle for login and share authentication.

The key is strictly ``(scope, canonical_ip)``.  Usernames and share tokens are
never part of the key: dozens of failures against one account cannot lock its
owner out from another address, and a valid session never clears the address
history (it expires only with the 300 second TTL).  Unknown client addresses
and store overflow degrade to the maximum soft delay and mandatory share
CAPTCHA instead of a zero delay or a global lockout.
"""
import asyncio
from collections import OrderedDict, deque
from dataclasses import dataclass
import re
import threading
import time

from client_ip_registry import CLIENT_IP_UNKNOWN, canonical_ip

DEFAULT_WINDOW_SECONDS = 300.0
DEFAULT_THRESHOLD = 5
DEFAULT_BASE_DELAY = 0.5
DEFAULT_MAX_DELAY = 4.0
DEFAULT_MAX_ENTRIES = 4096


@dataclass(frozen=True)
class ThrottleDecision:
    delay: float
    captcha_required: bool
    unknown: bool = False
    overflow: bool = False
    failures: int = 0


class AuthThrottleStore:
    def __init__(self, window_seconds=DEFAULT_WINDOW_SECONDS,
                 threshold=DEFAULT_THRESHOLD,
                 base_delay=DEFAULT_BASE_DELAY,
                 max_delay=DEFAULT_MAX_DELAY,
                 max_entries=DEFAULT_MAX_ENTRIES,
                 clock=time.monotonic):
        if window_seconds <= 0 or threshold <= 0 or max_entries <= 0:
            raise ValueError('throttle TTL, threshold and capacity must be positive')
        if base_delay < 0 or max_delay < base_delay:
            raise ValueError('invalid throttle delay bounds')
        self._window = float(window_seconds)
        self._threshold = int(threshold)
        self._base_delay = float(base_delay)
        self._max_delay = float(max_delay)
        self._max_entries = int(max_entries)
        self._clock = clock
        # scope, canonical IP -> [deque of failure timestamps, last activity]
        self._entries = OrderedDict()
        self._max_failures_per_entry = max(64, self._threshold + 8)
        self._lock = threading.Lock()
        self._counters = {'failures': 0, 'overflow': 0}

    @property
    def max_entries(self):
        return self._max_entries

    @staticmethod
    def _normalize_ip(value):
        if value == CLIENT_IP_UNKNOWN:
            return CLIENT_IP_UNKNOWN
        canonical = canonical_ip(value)
        if canonical is not None:
            return canonical
        raw = str(value or '').strip()
        return raw or CLIENT_IP_UNKNOWN

    def _prune_expired(self, now, key=None):
        if key is not None:
            entry = self._entries.get(key)
            if entry is not None:
                cutoff = now - self._window
                failures = entry[0]
                while failures and failures[0] <= cutoff:
                    failures.popleft()
                if not failures or entry[1] <= cutoff:
                    del self._entries[key]
            return
        cutoff = now - self._window
        while self._entries:
            oldest_key, entry = next(iter(self._entries.items()))
            if entry[1] > cutoff:
                break
            del self._entries[oldest_key]

    def _delay_for(self, failures):
        if failures < self._threshold:
            return 0.0
        delay = self._base_delay
        steps = failures - self._threshold
        # Saturate once the capped maximum is reached; avoids huge exponents.
        for _ in range(steps):
            if delay >= self._max_delay:
                break
            delay = min(self._max_delay, delay * 2.0)
        return min(self._max_delay, delay)

    def check(self, scope, ip, now=None):
        now = self._clock() if now is None else now
        normalized_ip = self._normalize_ip(ip)
        key = (str(scope), normalized_ip)
        if normalized_ip == CLIENT_IP_UNKNOWN:
            return ThrottleDecision(
                delay=self._max_delay,
                captcha_required=(scope == 'share'),
                unknown=True,
                failures=self._threshold)
        with self._lock:
            self._prune_expired(now)
            entry = self._entries.get(key)
            if entry is None:
                if len(self._entries) >= self._max_entries:
                    self._counters['overflow'] += 1
                    return ThrottleDecision(
                        delay=self._max_delay,
                        captcha_required=(scope == 'share'),
                        overflow=True)
                return ThrottleDecision(delay=0.0, captcha_required=False)
            self._prune_expired(now, key)
            entry = self._entries.get(key)
            if entry is None:
                return ThrottleDecision(delay=0.0, captcha_required=False)
            failures = len(entry[0])
            return ThrottleDecision(
                delay=self._delay_for(failures),
                captcha_required=(scope == 'share' and failures >= self._threshold),
                failures=failures)

    def record_failure(self, scope, ip, now=None):
        now = self._clock() if now is None else now
        normalized_ip = self._normalize_ip(ip)
        if normalized_ip == CLIENT_IP_UNKNOWN:
            return False
        key = (str(scope), normalized_ip)
        with self._lock:
            self._prune_expired(now)
            entry = self._entries.get(key)
            if entry is None:
                if len(self._entries) >= self._max_entries:
                    self._counters['overflow'] += 1
                    return False
                failures = deque(maxlen=self._max_failures_per_entry)
                entry = [failures, now]
                self._entries[key] = entry
            else:
                failures = entry[0]
                cutoff = now - self._window
                while failures and failures[0] <= cutoff:
                    failures.popleft()
                self._entries.move_to_end(key)
            failures.append(now)
            entry[1] = now
            self._counters['failures'] += 1
            return True

    def reset(self):
        with self._lock:
            self._entries.clear()
            for name in self._counters:
                self._counters[name] = 0

    def stats(self):
        with self._lock:
            result = dict(self._counters)
            result['active'] = len(self._entries)
            result['max_entries'] = self._max_entries
            return result

    def __len__(self):
        with self._lock:
            return len(self._entries)


def request_client_ip(request):
    """Client address already normalized by the early ASGI middleware."""
    state = getattr(request, 'state', None)
    if state is not None:
        for attribute in ('client_ip', '_auth_throttle_client_ip'):
            value = getattr(state, attribute, None)
            if value:
                return str(value)
    client = getattr(request, 'client', None)
    if isinstance(client, (tuple, list)) and client:
        return str(client[0] or '')
    host = getattr(client, 'host', None)
    return str(host or '')


_SHARE_AUTH_PATH = re.compile(r'^/api/share/[^/]+/auth$')


def auth_route_scope(method, path):
    """Only these two POST routes receive the soft throttle middleware."""
    if str(method or '').upper() != 'POST':
        return None
    path = str(path or '')
    if path == '/api/auth/login':
        return 'login'
    if _SHARE_AUTH_PATH.match(path):
        return 'share'
    return None


async def default_sleep(seconds):
    await asyncio.sleep(seconds)


# Tests may replace this hook with a fake recorder; production always awaits
# asyncio.sleep so a delay never blocks the event loop.
sleep = default_sleep
auth_throttle = AuthThrottleStore()
