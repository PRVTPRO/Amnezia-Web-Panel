"""Process-local registry of panel_front -> application connections.

The public front is a byte relay (including TLS passthrough), so it cannot add
an HTTP header to an encrypted request.  Instead, right after opening the
backend connection and before sending the first byte, the front records
(backend host, backend ephemeral port) -> canonical real peer IP.  The panel
application reads that record only when the direct peer is loopback and only
while the connection is still registered.
"""
import ipaddress
import threading

CLIENT_IP_UNKNOWN = 'client_ip_unknown'


def canonical_ip(value):
    """Canonical textual IP (IPv4-mapped IPv6 folded to IPv4), or None."""
    if value is None:
        return None
    raw = str(value).strip()
    if not raw:
        return None
    if raw.startswith('[') and raw.endswith(']'):
        raw = raw[1:-1]
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return addr.compressed


def is_loopback_ip(value):
    canonical = canonical_ip(value)
    if canonical is None:
        return False
    try:
        return ipaddress.ip_address(canonical).is_loopback
    except ValueError:
        return False


def make_connection_key(host, port):
    """Normalize the backend socketname / ASGI client tuple into one key."""
    normalized_host = canonical_ip(host) or str(host or '').strip().lower()
    try:
        normalized_port = int(port)
    except (TypeError, ValueError):
        return None
    if not normalized_host or normalized_port <= 0:
        return None
    return (normalized_host, normalized_port)


def normalize_connection_key(key):
    if isinstance(key, (tuple, list)) and len(key) >= 2:
        return make_connection_key(key[0], key[1])
    return None


class ConnectionRegistry:
    """Thread-safe bounded map of active relayed connections."""

    def __init__(self, max_entries=4096):
        if int(max_entries) <= 0:
            raise ValueError('connection registry capacity must be positive')
        self._max_entries = int(max_entries)
        self._entries = {}
        self._next_token = 1
        self._lock = threading.Lock()
        self._counters = {
            'registered': 0,
            'unregistered': 0,
            'rejected': 0,
            'hits': 0,
            'misses': 0,
            'invalid': 0,
        }

    @property
    def max_entries(self):
        return self._max_entries

    def register(self, key, client_ip):
        normalized_key = normalize_connection_key(key)
        canonical = canonical_ip(client_ip)
        if normalized_key is None or canonical is None:
            with self._lock:
                self._counters['invalid'] += 1
            return None
        with self._lock:
            if normalized_key not in self._entries and len(self._entries) >= self._max_entries:
                self._counters['rejected'] += 1
                return None
            token = self._next_token
            self._next_token += 1
            self._entries[normalized_key] = (canonical, token)
            self._counters['registered'] += 1
            return token

    def unregister(self, key, token=None):
        normalized_key = normalize_connection_key(key)
        if normalized_key is None:
            return False
        with self._lock:
            entry = self._entries.get(normalized_key)
            if entry is None:
                return False
            if token is not None and entry[1] != token:
                return False
            del self._entries[normalized_key]
            self._counters['unregistered'] += 1
            return True

    def lookup(self, key, port=None):
        if port is not None:
            key = (key, port)
        normalized_key = normalize_connection_key(key)
        with self._lock:
            entry = self._entries.get(normalized_key) if normalized_key else None
            if entry is None:
                self._counters['misses'] += 1
                return None
            self._counters['hits'] += 1
            return entry[0]

    def clear(self):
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


connection_registry = ConnectionRegistry()
