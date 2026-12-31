"""Cloudflare WARP as a server app + per-instance warp egress (issue #277).

Pure logic only: state store, MTU budget, DNS slot parsing, instance state
classification and quota bookkeeping. SSH orchestration and HTTP wiring live
in app.py / warp_runtime.py, so everything here is unit-tested without a
panel, network or Docker.

State layout (``<DATA_FILE>.srv_warp_state.json``)::

    {
      "version": 1,
      "servers": {
        "<server_uid>": {
          "protocols": {
            "<protocol>": {              # an AmneziaWG instance, or xray / xray__N
              "warp": {registered, conf_hash, handshake_fails,
                       last_handshake_fail_at, rate_limited_until,
                       repair_state: {...}, quarantine,
                       first_seen_stopped, needs_rebind},
              "client_mtu_warp": int | null,
              "warp_link": {active, dns_via_warp, applied_at, stale,
                            dataplane_ok, dataplane_ok_at,
                            server_uid, entry_uid, protocol},
              "warp_egress_regen": {"<uid>:<proto>": {mtu, done, ts}}
            }
          },
          "exit": {warp_egress, warp_egress_entries: {...},
                   registered, conf_hash}
        }
      }
    }
"""

import base64
import copy
import ipaddress
import json
import logging
import os
import re
import tempfile
import threading
import time

from credential_store import (
    CredentialError,
    CredentialStore,
    ENCRYPTED_STATE_FORMAT,
    WARP_STATE_CONTEXT,
    default_key_path,
)

logger = logging.getLogger(__name__)

# --- constants (single source of truth) -------------------------------------

WARP_TABLE = 210
WARP_IFACE_MTU = 1280
# The WireGuard port Cloudflare's endpoint name answers on.
WARP_ENDPOINT_PORT = 2408
# warp0 runs at 1280 and the entry decapsulates the client packet before it
# reaches warp0, so a full 1280-byte inner packet still fits. Going lower is
# not an option while the client config advertises ::/0: IPv6 needs 1280
# (RFC 8200) and Windows/Apple clients refuse to set up an IPv6 interface
# under that floor. A narrower uplink budget is still accepted, but then the
# generated client config drops ::/0 instead of advertising a route it cannot
# carry (see warp_peer_allowed_ips in awg_manager).
WARP_CLIENT_MTU_CAP = 1280
WARP_MIN_CLIENT_MTU = 1200
# Links created before the cap was corrected stored that old cap verbatim.
# A one-time state migration (migrate_legacy_client_mtu) rewrites them; a
# budget of 1220 written afterwards is a real constraint and must be kept.
_LEGACY_CLIENT_MTU_CAP = 1220
WARP_MTU_MIGRATION_KEY = 'client_mtu_cap_1280_migrated'
WARP_TRANSPORT_OVERHEAD = 60
WARP_DEFAULT_LINK_MTU = 1500
WARP_DNS_SLOTS = 7
# Registration attempts are recorded for audit but are not capped by the
# panel: 0 means unlimited. The window remains only for the used-count
# reported in the status payload.
WARP_REGISTER_LIMIT = 0
WARP_REGISTER_WINDOW_SECONDS = 7 * 24 * 3600
WARP_REGISTERS_KEEP = 20

# Причины устаревания активного линка: короткие машинные строки в state.
STALE_DATAPLANE_DOWN = 'dataplane_down'
STALE_CONTAINER_RESTART = 'container_restart'
STALE_CONTAINER_RECREATED = 'container_recreated'
STALE_EGRESS_SWITCH = 'egress_switch'

WARP_PREF_ENTRY_C2C = 181
WARP_PREF_ENTRY_DNS_NET = 182
WARP_PREF_ENTRY_DNS_FIRST = 183
WARP_PREF_B_TRANSIT = 171
WARP_PREF_CATCH_ALL = WARP_TABLE  # pref convention: pref == table number

STATE_VERSION = 1
# Set on a state loaded from a newer panel: reads are allowed, writes are not.
STATE_VERSION_MARKER = '_unsupported_version'

# Instance states (per-instance view; aggregate is separate).
ST_NOT_INSTALLED = 'not_installed'
ST_AVAILABLE_NOT_LINKED = 'available_not_linked'
ST_CONNECTED = 'connected'
ST_CONNECTING = 'connecting'
ST_DISCONNECTED = 'disconnected'
ST_ERROR = 'error'
ST_STOPPED = 'stopped'
ST_UNREACHABLE = 'unreachable'
ST_RATE_LIMITED = 'warp_rate_limited'

INSTANCE_STATES = (
    ST_NOT_INSTALLED, ST_AVAILABLE_NOT_LINKED, ST_CONNECTED, ST_CONNECTING,
    ST_DISCONNECTED, ST_ERROR, ST_STOPPED, ST_UNREACHABLE, ST_RATE_LIMITED,
)

AGG_NOT_INSTALLED = 'not_installed'
AGG_INSTALLED = 'installed'
AGG_DEGRADED = 'degraded'
AGG_UNREACHABLE = 'unreachable'

_PRIVATE_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8',
    '169.254.0.0/16', '172.16.0.0/12', '192.0.0.0/24', '192.0.2.0/24',
    '192.168.0.0/16', '198.18.0.0/15', '198.51.100.0/24',
    '203.0.113.0/24', '224.0.0.0/4', '240.0.0.0/4',
))


class SrvWarpError(Exception):
    """User-facing failure with a stable code for the UI/i18n."""

    def __init__(self, code, http_status=400, message=''):
        super().__init__(message or code)
        self.code = code
        self.http_status = int(http_status)


class WarpIdentityInUse(SrvWarpError):
    """The same WARP identity is already active on another server.

    Two live tunnels of one Cloudflare device break each other (measured
    2026-11-22), so the store refuses to record a second active link of one
    ``conf_hash`` on a different server uid. Instances of the *same* uid are
    an intentional exception: one host may run several AmneziaWG containers
    on a single identity, and the existing sibling copy relies on it.
    """

    def __init__(self, code='srv_warp_identity_in_use'):
        super().__init__(code, 409)


# --- small helpers -----------------------------------------------------------

def _norm_uid(value):
    return '' if value is None else str(value)


def now_ts():
    return int(time.time())


def container_warp_prefix(protocol, kind='awg'):
    """Credential directory inside the instance container."""
    if kind == 'exit':
        return '/opt/amnezia/exit/warp'
    return '/opt/amnezia/awg/warp/%s' % protocol


def marker_path(protocol):
    return '/opt/amnezia/awg/warp-link-%s' % protocol


def is_public_ipv4(text):
    try:
        ip = ipaddress.ip_address(str(text).strip())
    except ValueError:
        return False
    if ip.version != 4:
        return False
    if ip.is_loopback or ip.is_multicast or ip.is_link_local \
            or ip.is_unspecified or ip.is_reserved:
        return False
    return not any(ip in net for net in _PRIVATE_NETWORKS)


def _ipv4_token(token):
    """Return the bare IPv4 address from one Address token, or ``''``."""
    token = str(token or '').strip()
    if '/' in token:
        token = token.split('/', 1)[0]
    try:
        ip = ipaddress.ip_address(token)
    except ValueError:
        return ''
    return token if ip.version == 4 else ''


def _section_index(lines, name):
    target = name.strip().lower()
    for index, line in enumerate(lines):
        if line.strip().lower() == target:
            return index
    return None


def sanitize_warp_profile(text):
    """Return a warp0.conf that is safe to feed to ``wg setconf``.

    wgcf emits a full wg-quick profile: a ``DNS`` line, an IPv4+IPv6
    ``Address``, ``::/0`` in ``AllowedIPs`` and no MTU/Table hints. The panel
    manages WARP inside an already running namespace, so DNS must never touch
    the container resolv.conf, IPv6 is not routed and quick-style routing is
    disabled explicitly (``Table = off``) in case the file is ever passed to
    ``wg-quick`` by mistake. The function is pure and idempotent.
    """
    header = '# DO NOT wg-quick/awg-quick up'
    lines = []
    for raw in str(text or '').replace('\r\n', '\n').replace('\r', '\n').split('\n'):
        stripped = raw.strip()
        lowered = stripped.lower()
        if not stripped:
            lines.append('')
            continue
        if stripped == header:
            continue
        if lowered.startswith('dns'):
            continue
        if lowered.startswith('address'):
            _key, _sep, value = raw.partition('=')
            ipv4 = ''
            for token in value.split(','):
                ipv4 = _ipv4_token(token)
                if ipv4:
                    break
            if ipv4:
                lines.append('Address = %s' % ipv4)
            continue
        if lowered.startswith('allowedips'):
            lines.append('AllowedIPs = 0.0.0.0/0')
            continue
        if lowered.startswith('mtu') or lowered.startswith('table') \
                or lowered.startswith('persistentkeepalive'):
            continue
        lines.append(raw.rstrip())

    interface_index = _section_index(lines, '[Interface]')
    if interface_index is None:
        lines = ['[Interface]', 'MTU = 1280', 'Table = off'] + lines
    else:
        lines[interface_index + 1:interface_index + 1] = [
            'MTU = 1280', 'Table = off']

    peer_index = _section_index(lines, '[Peer]')
    if peer_index is None:
        lines += ['', '[Peer]', 'PersistentKeepalive = 25']
    else:
        lines[peer_index + 1:peer_index + 1] = ['PersistentKeepalive = 25']

    compact = []
    for line in lines:
        if line == '' and (not compact or compact[-1] == ''):
            continue
        compact.append(line)
    while compact and compact[0] == '':
        compact.pop(0)
    while compact and compact[-1] == '':
        compact.pop()
    return '\n'.join([header] + compact) + '\n'


def parse_dns_targets(dns_value):
    """Split a DNS setting into (public_ipv4, private_or_v6, hostnames).

    ``_get_dns`` may return a comma-joined string that includes a hostname or
    an IPv6 address. Only public IPv4 addresses get their own warp exception
    rule (one pref slot each); everything else is returned for the caller to
    reject or resolve.
    """
    public, other, hosts = [], [], []
    if not dns_value:
        return public, other, hosts
    tokens = [t.strip() for t in str(dns_value).replace(';', ',').split(',')]
    for token in tokens:
        if not token:
            continue
        try:
            ip = ipaddress.ip_address(token)
        except ValueError:
            hosts.append(token)
            continue
        if ip.version == 4 and is_public_ipv4(token):
            if token not in public:
                public.append(token)
        else:
            other.append(token)
    return public, other, hosts


def dns_rule_targets(dns_value, dns_via_warp, dns_net_cidr=None):
    """Pref/selector pairs for the entry warp block.

    With ``dns_via_warp`` the client resolver is Cloudflare itself, so no
    direct-DNS exception is installed. Without it every public IPv4 resolver
    gets its own rule (max ``WARP_DNS_SLOTS``), and the AmneziaDNS network
    keeps its own direct rule.
    """
    if dns_via_warp:
        return []
    public, _other, _hosts = parse_dns_targets(dns_value)
    if len(public) > WARP_DNS_SLOTS:
        raise SrvWarpError('srv_warp_dns_too_many', 409)
    rules = []
    if dns_net_cidr:
        rules.append({'pref': WARP_PREF_ENTRY_DNS_NET, 'to': dns_net_cidr})
    for index, ip in enumerate(public):
        rules.append({
            'pref': WARP_PREF_ENTRY_DNS_FIRST + index,
            'to': '%s/32' % ip,
        })
    return rules


def warp_client_mtu(raw_conf_mtu, transport_overhead, warped_b=False,
                    b_regen_mtu=None):
    """Client MTU budget for a warp-linked instance.

    The inner client packet stops at warp0, whose MTU is 1280, so 1280 is the
    ceiling; it is also the RFC-8200 floor for IPv6. The awg uplink adds its
    own obfuscation overhead on the wire, which is what the second candidate
    accounts for.

    Returns ``(mtu, reason)`` where ``mtu`` is None when the budget falls
    below ``WARP_MIN_CLIENT_MTU`` and ``reason`` explains a refusal.
    """
    candidates = [WARP_CLIENT_MTU_CAP,
                  WARP_DEFAULT_LINK_MTU - int(transport_overhead or 0)]
    if warped_b and b_regen_mtu:
        candidates.append(int(b_regen_mtu))
    if raw_conf_mtu:
        candidates.append(int(raw_conf_mtu))
    budget = min(candidates)
    if budget < WARP_MIN_CLIENT_MTU:
        return None, 'srv_warp_budget_mismatch'
    return budget, None


# --- state store -------------------------------------------------------------

def _empty_state():
    return {'version': STATE_VERSION, 'servers': {}}


class WarpStateUnsupportedVersion(RuntimeError):
    """State written by a newer panel: read-only here.

    Raising (instead of returning an empty state) keeps the file intact: the
    old behaviour wiped every AWG registration on the next save.
    """

    def __init__(self, found, supported=STATE_VERSION):
        super().__init__('warp state version %r is newer than supported %r'
                         % (found, supported))
        self.found = found
        self.supported = supported


# A mutate() callback returns this when there is nothing to write. Without it
# an idempotent prune would create the state file on hosts that have none.
SKIP_SAVE = object()


def _active_identities(state):
    """``{conf_hash: {(server_uid, protocol), ...}}`` for every active link.

    Only the hash is used: it is a digest of the sanitized profile, never the
    key itself. Each link counts on its own, so two instances of the same
    server cannot share an active identity either. A link without a hash
    cannot participate in the store guard; the callers ensure the hash is
    actual before a link is written.
    """
    found = {}
    for uid, server in ((state or {}).get('servers') or {}).items():
        for proto, record in (server.get('protocols') or {}).items():
            if not warp_link(record):
                continue
            digest = str((record.get('warp') or {}).get('conf_hash') or '')
            if not digest:
                continue
            found.setdefault(digest, set()).add((_norm_uid(uid), str(proto)))
    return found


def find_active_identity_conflict(state, conf_hash, uid=None, protocol=None):
    """``(server_uid, protocol)`` of another active link of this identity.

    Every active link counts, on the same server as well as on another one:
    one Cloudflare identity cannot carry two live WARP tunnels at once. The
    exact ``(uid, protocol)`` being checked is ignored, so a repair of an
    existing link does not conflict with itself. Pure: reads the state only.
    """
    digest = str(conf_hash or '')
    if not digest:
        return None
    own = _norm_uid(uid) if uid else ''
    own_proto = str(protocol or '')
    for server_uid, server in ((state or {}).get('servers') or {}).items():
        for proto, record in (server.get('protocols') or {}).items():
            if not warp_link(record):
                continue
            if (own and _norm_uid(server_uid) == own and own_proto
                    and str(proto) == own_proto):
                continue
            stored = str((record.get('warp') or {}).get('conf_hash') or '')
            if stored and stored != digest:
                continue
            if not stored:
                # A foreign link without a hash cannot be proved different:
                # refuse instead of letting it bypass the one-identity rule.
                return server_uid, proto
            return server_uid, proto
    return None


def _new_identity_conflicts(before, after):
    """Identity hashes that the mutation gave a new second active link."""
    fresh = {}
    for digest, links in after.items():
        if len(links) < 2:
            continue
        if digest not in before or len(links) > len(before[digest]):
            fresh[digest] = links
    return fresh


def _coerce_state_version(raw):
    """Version of a parsed state file, or None when it cannot be trusted."""
    if not isinstance(raw, dict):
        return None
    if 'version' not in raw:
        return 1
    value = raw['version']
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def migrate_state(raw):
    """Normalize a supported state without losing any record.

    The version is deliberately *not* bumped: an older panel returns an empty
    state for any unknown version and its next save overwrites the file, so a
    bump would make a rollback destructive. Only additive normalization
    happens here (``registers`` -> ``registers_ts``), and every unknown key is
    preserved for the same reason.
    """
    if not isinstance(raw, dict):
        return _empty_state(), False
    state = dict(raw)
    changed = False
    if state.get('version') != STATE_VERSION:
        state['version'] = STATE_VERSION
        changed = True
    servers = state.get('servers')
    if not isinstance(servers, dict):
        state['servers'] = {}
        changed = True
        servers = state['servers']
    for record in servers.values():
        if not isinstance(record, dict):
            continue
        current = record.get('registers_ts')
        if current is None:
            legacy = record.get('registers')
            record['registers_ts'] = (list(legacy)
                                      if isinstance(legacy, list) else [])
            changed = True
        elif not isinstance(current, list):
            record['registers_ts'] = []
            changed = True
    return state, changed


def _open_state_envelope(envelope, store):
    if not isinstance(envelope, dict):
        raise CredentialError('invalid_warp_state_envelope')
    if envelope.get('format') != ENCRYPTED_STATE_FORMAT:
        raise CredentialError('unsupported_state_envelope')
    raw = store.open_bytes(envelope, WARP_STATE_CONTEXT)
    try:
        payload = json.loads(raw.decode('utf-8'))
    except (ValueError, UnicodeError):
        raise CredentialError('invalid_warp_state_payload') from None
    if not isinstance(payload, dict):
        raise CredentialError('invalid_warp_state_payload')
    return payload


def decode_warp_state_document(raw, store):
    """Validate plaintext or encrypted WARP state bytes with ``store``.

    Used by backup staging before a restored tree is published. Raises
    CredentialError for malformed or undecryptable envelopes.
    """
    if isinstance(raw, (bytes, bytearray)):
        try:
            raw = json.loads(raw.decode('utf-8'))
        except (ValueError, UnicodeError):
            raise CredentialError('invalid_warp_state') from None
    if not isinstance(raw, dict):
        raise CredentialError('invalid_warp_state')
    if 'format' in raw:
        return _open_state_envelope(raw, store)
    return raw


class WarpStateStore:
    """Atomic encrypted JSON store for operational warp state.

    Kept separate from ``data.json`` on purpose: dozens of panel writers save
    their own stale ``data.json`` snapshots, so warp records would be silently
    overwritten. This file has a single writer discipline, an AES-GCM envelope
    authenticated with the panel credential key and tmp+rename atomicity.
    """

    def __init__(self, path, key_path=None):
        self.path = path
        if key_path is None:
            base = str(path)
            suffix = '.srv_warp_state.json'
            data_file = base[:-len(suffix)] if base.endswith(suffix) else base
            key_path = default_key_path(data_file)
        self._credentials = CredentialStore(key_path)
        self._lock = threading.RLock()

    def _read_existing(self):
        try:
            with open(self.path, 'rb') as fh:
                payload = fh.read()
        except FileNotFoundError:
            return None
        except OSError:
            raise CredentialError('warp_state_unreadable') from None
        try:
            parsed = json.loads(payload.decode('utf-8'))
        except (ValueError, UnicodeError):
            raise CredentialError('invalid_warp_state') from None
        if not isinstance(parsed, dict):
            raise CredentialError('invalid_warp_state')
        return parsed

    def _check_existing_before_save(self):
        if not os.path.exists(self.path):
            return
        raw = self._read_existing()
        if raw is None:
            return
        if 'format' in raw:
            payload = _open_state_envelope(raw, self._credentials)
            version = _coerce_state_version(payload)
            if version is None or version > STATE_VERSION:
                raise WarpStateUnsupportedVersion(version)
            return
        version = _coerce_state_version(raw)
        if version is None or version > STATE_VERSION:
            raise WarpStateUnsupportedVersion(version)

    def load(self):
        with self._lock:
            raw = self._read_existing()
            if raw is None:
                return _empty_state()
            encrypted = 'format' in raw
            state = (_open_state_envelope(raw, self._credentials)
                     if encrypted else raw)
            version = _coerce_state_version(state)
            if version is None or version > STATE_VERSION:
                state = dict(state)
                if not isinstance(state.get('servers'), dict):
                    state['servers'] = {}
                state[STATE_VERSION_MARKER] = version
                return state
            state, changed = migrate_state(state)
            if encrypted and not changed:
                # Already encrypted and normalized: a read never rewrites it.
                return state
            try:
                self.save(state)
            except OSError:
                # Read paths must keep working on a read-only or full disk.
                logger.warning("warp state migration could not be saved",
                               exc_info=True)
            return state

    def save(self, state):
        if isinstance(state, dict) and STATE_VERSION_MARKER in state:
            raise WarpStateUnsupportedVersion(state.get(STATE_VERSION_MARKER))
        if not isinstance(state, dict) or 'format' in state:
            raise CredentialError('invalid_warp_state_state')
        payload = json.dumps(state, ensure_ascii=False, sort_keys=True).encode('utf-8')
        directory = os.path.dirname(os.path.abspath(self.path))
        with self._lock:
            # Refuse to overwrite an unreadable or foreign state before any
            # temporary file is created.
            self._check_existing_before_save()
            envelope = self._credentials.seal_bytes(payload, WARP_STATE_CONTEXT)
            encoded = json.dumps(envelope, ensure_ascii=False, sort_keys=True)
            os.makedirs(directory, exist_ok=True)
            fd, tmp = tempfile.mkstemp(
                prefix=os.path.basename(self.path) + '.', suffix='.tmp',
                dir=directory,
            )
            try:
                if hasattr(os, 'fchmod'):
                    os.fchmod(fd, 0o600)
                with os.fdopen(fd, 'w', encoding='utf-8') as fh:
                    fh.write(encoded)
                    fh.flush()
                    os.fsync(fh.fileno())
                os.replace(tmp, self.path)
            finally:
                if os.path.exists(tmp):
                    try:
                        os.remove(tmp)
                    except OSError:
                        pass

    def mutate(self, fn):
        """Load, mutate in place, save atomically. Returns fn's result.

        Before anything is written, the result is checked for one identity
        active on more than one link: the store, not each caller, is the
        last line of defence, so a new link path cannot forget the guard.
        """
        with self._lock:
            state = self.load()
            if isinstance(state, dict) and STATE_VERSION_MARKER in state:
                raise WarpStateUnsupportedVersion(
                    state.get(STATE_VERSION_MARKER))
            before = _active_identities(state)
            result = fn(state)
            if result is SKIP_SAVE:
                return result
            conflicts = _new_identity_conflicts(
                before, _active_identities(state))
            if conflicts:
                # Nothing is saved: the file stays as it was.
                raise WarpIdentityInUse()
            self.save(state)
            return result


# --- state accessors ---------------------------------------------------------

def server_record(state, server_uid):
    servers = state.setdefault('servers', {})
    return servers.setdefault(_norm_uid(server_uid), {
        'protocols': {},
        'exit': {
            'warp_egress': False,
            'warp_egress_entries': {},
            'registered': False,
            'conf_hash': None,
        },
    })


def proto_record(state, server_uid, protocol):
    server = server_record(state, server_uid)
    return (server.setdefault('protocols', {})
            .setdefault(protocol, {
                'warp': {
                    'registered': False,
                    'conf_hash': None,
                    'handshake_fails': 0,
                    'last_handshake_fail_at': None,
                    'rate_limited_until': None,
                    'repair_state': None,
                    'quarantine': False,
                    'first_seen_stopped': None,
                },
                'client_mtu_warp': None,
                'warp_link': None,
                'warp_egress_regen': {},
            }))


def warp_link(record):
    link = (record or {}).get('warp_link') or {}
    return link if link.get('active') else None


def mark_warp_links_stale(state, server_uid, protocols=None,
                          reason=STALE_DATAPLANE_DOWN):
    """Пометить активные линки сервера устаревшими.

    Вызывается внутри ``warp_state_store.mutate``: мутатор меняет только
    ``stale`` и ``dataplane_ok``, остальные поля записи линка сохраняет.
    ``protocols=None`` означает все протоколы сервера, отсутствующие записи
    не создаются. Возвращает число затронутых линков.
    """
    server = (state.get('servers') or {}).get(_norm_uid(server_uid)) or {}
    records = server.get('protocols') or {}
    selected = records if protocols is None else protocols
    changed = 0
    for proto in selected:
        rec = records.get(proto)
        link = warp_link(rec)
        if not link:
            continue
        link['stale'] = reason
        link['dataplane_ok'] = False
        changed += 1
    return changed


def clear_warp_links_stale(state, server_uid, protocols=None):
    """Снять метку устаревания с активных линков сервера.

    Подтверждение dataplane_ok выставляется вызывающей стороной только после
    реальной пробы; здесь сбрасывается исключительно ``stale``.
    """
    server = (state.get('servers') or {}).get(_norm_uid(server_uid)) or {}
    records = server.get('protocols') or {}
    selected = records if protocols is None else protocols
    changed = 0
    for proto in selected:
        rec = records.get(proto)
        link = warp_link(rec)
        if not link:
            continue
        link['stale'] = None
        changed += 1
    return changed


def exit_record(state, server_uid):
    return server_record(state, server_uid).setdefault('exit', {
        'warp_egress': False,
        'warp_egress_entries': {},
        'registered': False,
        'conf_hash': None,
    })


def egress_regen_for(record, entry_uid, protocol):
    key = '%s:%s' % (_norm_uid(entry_uid), protocol)
    return ((record or {}).get('warp_egress_regen') or {}).get(key)


def warp_ctx_for(state, server_uid, protocol):
    """Context handed to the managers for config generation and rendering."""
    record = proto_record(state, server_uid, protocol)
    link = warp_link(record)
    server_uid = _norm_uid(server_uid)
    transit_cidr = transit_gateway = ''
    regen = None
    if link:
        regen = egress_regen_for(record, server_uid, protocol)
        if regen:
            transit_cidr = regen.get('subnet_cidr') or ''
            transit_gateway = regen.get('transit_gateway') or ''
    return {
        'active': bool(link),
        'dns_via_warp': bool((link or {}).get('dns_via_warp')),
        'client_mtu': _authoritative_client_mtu(record, link, regen),
        'dns_ips': list((record or {}).get('warp_dns_ips') or []),
        'transit_cidr': transit_cidr,
        'transit_gateway': transit_gateway,
        'prefix': container_warp_prefix(protocol),
        'protocol': protocol,
        'entry_uid': _norm_uid((link or {}).get('entry_uid') or server_uid),
    }


def migrate_legacy_client_mtu(state):
    """One-time persistent rewrite of budgets stored with the old cap.

    Deciding by value on every read would silently inflate a *legitimate*
    1220 budget (a narrow uplink or an instance whose own MTU is 1220). The
    marker makes the rewrite happen exactly once, at startup, so budgets
    written later are never touched. Regen records are migrated too.
    """
    if state.get(WARP_MTU_MIGRATION_KEY):
        return 0
    changed = 0
    for srv in (state.get('servers') or {}).values():
        for rec in (srv.get('protocols') or {}).values():
            if rec.get('client_mtu_warp') == _LEGACY_CLIENT_MTU_CAP:
                rec['client_mtu_warp'] = WARP_CLIENT_MTU_CAP
                changed += 1
            for entry in (rec.get('warp_egress_regen') or {}).values():
                if isinstance(entry, dict) and entry.get('mtu') == _LEGACY_CLIENT_MTU_CAP:
                    entry['mtu'] = WARP_CLIENT_MTU_CAP
                    changed += 1
    state[WARP_MTU_MIGRATION_KEY] = True
    return changed


def _authoritative_client_mtu(record, link, regen):
    if regen and regen.get('mtu'):
        return int(regen['mtu'])
    stored = (record or {}).get('client_mtu_warp')
    return int(stored) if stored else None


# --- quota -------------------------------------------------------------------

def register_timestamps(registers, now=None):
    """Valid registration timestamps inside the rolling window."""
    now = now_ts() if now is None else now
    stamps = []
    for item in registers or []:
        ts = item.get('ts') if isinstance(item, dict) else item
        try:
            ts = int(ts)
        except (TypeError, ValueError):
            continue
        if now - ts < WARP_REGISTER_WINDOW_SECONDS:
            stamps.append(ts)
    return stamps


def registers_prune(registers, keep=WARP_REGISTERS_KEEP):
    items = list(registers or [])
    return items[-keep:]


def quota_exhausted(registers, now=None):
    return WARP_REGISTER_LIMIT > 0 and \
        len(register_timestamps(registers, now)) >= WARP_REGISTER_LIMIT


def _normalize_register(item):
    """One registration entry, with its provenance, or None."""
    if isinstance(item, dict):
        raw_ts = item.get('ts')
    else:
        raw_ts = item
    try:
        ts = int(raw_ts)
    except (TypeError, ValueError):
        return None

    def text(value):
        return '' if value is None else str(value)

    if not isinstance(item, dict):
        return {'ts': ts, 'source': '', 'protocol': '', 'source_uid': '',
                'target_uid': '', 'target_protocol': '', 'status': '',
                'attempt_id': ''}
    return {
        'ts': ts,
        'source': text(item.get('source')),
        'protocol': text(item.get('protocol')),
        'source_uid': text(item.get('source_uid')),
        # A gateway registration is charged to the gateway; the target is
        # audit information, not a second charge.
        'target_uid': text(item.get('target_uid')),
        'target_protocol': text(item.get('target_protocol')),
        # pending/unknown entries count like a finished one: a timeout must
        # not let the next attempt exceed Cloudflare's limit.
        'status': text(item.get('status')),
        'attempt_id': text(item.get('attempt_id')),
    }


def _register_identity(entry):
    """Dedup key: legacy entries have no attempt id and still deduplicate."""
    return (entry['ts'], entry['source'], entry['protocol'],
            entry['source_uid'], entry.get('target_uid', ''),
            entry.get('target_protocol', ''), entry['attempt_id'])


def merge_registers(*groups):
    """Normalized, deduplicated, pruned union of several register lists."""
    seen = set()
    merged = []
    for group in groups:
        for item in group or []:
            entry = _normalize_register(item)
            if entry is None:
                continue
            key = _register_identity(entry)
            if key in seen:
                continue
            seen.add(key)
            merged.append(entry)
    merged.sort(key=lambda entry: entry['ts'])
    return registers_prune(merged)


def merged_registers(server, state, uid):
    """Registration timestamps from ``data.json`` and the state store.

    Imports used to record timestamps in ``data.json``; registration accounting
    now writes them to the store. The quota window must see both, and legacy
    entries must keep counting without migrating ``data.json``.
    """
    record = ((state or {}).get('servers') or {}).get(_norm_uid(uid)) or {}
    buckets = ((server or {}).get('warp') or {}, record)
    merged = []
    for bucket in buckets:
        if not isinstance(bucket, dict):
            continue
        for key in ('registers_ts', 'registers'):
            value = bucket.get(key)
            if isinstance(value, list):
                merged.append(value)
    return merge_registers(*merged)


def reserve_registration(state, uid, legacy_registers, entry):
    """Add a reservation under the store lock, refusing an exhausted quota.

    ``pending``/``unknown`` reservations occupy the window exactly like a
    finished registration: the check and the write happen in one mutation, so
    two threads or a crash after ``wgcf`` cannot hide an attempt.
    """
    record = server_record(state, uid)
    stored = list(record.get('registers_ts') or [])
    pool = merge_registers(legacy_registers, stored)
    if quota_exhausted(pool):
        raise SrvWarpError('srv_warp_quota_exhausted', 409)
    stored.append(dict(entry))
    record['registers_ts'] = registers_prune(stored)
    return entry


def settle_registration(state, uid, attempt_id, status):
    """Finish a reservation: ``failed`` drops it, anything else records it."""
    servers = (state or {}).get('servers') or {}
    record = servers.get(_norm_uid(uid))
    if not isinstance(record, dict):
        return False
    stored = list(record.get('registers_ts') or [])
    changed = False
    kept = []
    for item in stored:
        if isinstance(item, dict) and item.get('attempt_id') == attempt_id:
            if status == 'failed':
                changed = True
                continue
            item['status'] = status
            changed = True
        kept.append(item)
    record['registers_ts'] = kept
    return changed


# --- Xray consumer (issue #398, v1) -------------------------------------------
#
# An AmneziaWG instance runs warp0 inside its container and routes with policy
# rules. An Xray instance has no warp0: the tunnel is a WireGuard outbound of
# the core itself, in userspace, and "linked" means that outbound is what the
# instance egresses through. Everything below is pure configuration work, so
# the panel can prove the result with the core before anything live changes.

WARP_OUTBOUND_TAG = 'warp-out'
WARP_PROBE_TAG = 'warp-probe'
# Loopback only, inside the instance container: the panel's own way to send
# one request through the live tunnel and see whether it carries traffic. An
# HTTP proxy, because every curl speaks HTTP CONNECT and not every curl is
# built with SOCKS.
WARP_PROBE_PORT = 10809
WARP_PROBE_URL = 'https://1.1.1.1/cdn-cgi/trace'
# The identity proof runs a second core where the live one runs, so it shares
# the live core's loopback and must not have its proxy on the live port.
WARP_PROOF_PORT = WARP_PROBE_PORT + 1
# Outbound tags that drop traffic. Rules leading to them stay ahead of the
# tunnel, so an instance that blocks something keeps blocking it.
WARP_BLOCK_TAGS = ('block', 'blackhole')
# The panel's mark on a copy it made of the operator's block rule: a field of
# its own in the rule. The core reads the fields it knows and no others, so
# the mark costs nothing there, and it says whose rule it is however the
# rule it was made from changes afterwards.
WARP_COPY_MARK = 'awpWarpCopy'


def _wg_pairs(text):
    """(section, key, value) of a wg-quick style file, keys lower-cased."""
    section = ''
    for raw in str(text or '').replace('\r\n', '\n').replace('\r', '\n').split('\n'):
        line = raw.strip()
        if not line or line[0] in '#;':
            continue
        if line.startswith('[') and line.endswith(']'):
            section = line[1:-1].strip().lower()
            continue
        key, sep, value = line.partition('=')
        if sep:
            yield section, key.strip().lower(), value.strip()


def warp_reserved(client_id):
    """The three bytes of a WARP device's registration that can go where a
    WireGuard packet keeps three bytes for nobody.

    They are the ``client_id`` of the registration, three bytes in base64.
    Cloudflare's authentication server hands it out and its load balancer
    hashes it to pick the machine a packet goes to; a standard WireGuard
    device sends zeros there, and Cloudflare takes those too, by a route of
    its own. So the bytes are not what makes a handshake succeed. Bytes
    that are nobody's make it fail though: the first servers sent three
    bytes of the device id, a UUID, and no handshake was ever answered,
    with nothing in the logs to say why.

    The answer to ``wgcf register`` carries the client id, and wgcf keeps
    the rest of the answer and drops that. An identity whose client id is
    not known sends zeros, as the kernel implementation and wgcf's own
    users do.
    """
    text = str(client_id or '').strip().rstrip('=')
    if not text:
        return [0, 0, 0]
    # Some tools write it without padding, or in the other alphabet, which
    # spells the same bytes.
    text += '=' * (-len(text) % 4)
    for spelled in (text, text.translate(str.maketrans('-_', '+/'))):
        try:
            raw = base64.b64decode(spelled, validate=True)
        except ValueError:
            continue
        if len(raw) == 3:
            return list(raw)
    raise SrvWarpError('srv_warp_profile_invalid', 502)


def warp_outbound(profile_text, account_text, client_id=''):
    """The core's WireGuard outbound for one WARP identity.

    ``profile_text`` is the sanitized warp0.conf the AWG contour already
    writes (see sanitize_warp_profile); ``account_text`` is account.toml,
    which has to name the device the profile was issued to;
    ``client_id`` is what Cloudflare registered that device with, or ''
    when the device sends zeros (see warp_reserved). Raises
    ``srv_warp_profile_invalid`` when any of it cannot be read: a tunnel
    built from half an identity never comes up, silently.
    """
    interface, peer = {}, {}
    for section, key, value in _wg_pairs(profile_text):
        if section == 'interface':
            interface.setdefault(key, value)
        elif section == 'peer':
            peer.setdefault(key, value)
    secret = interface.get('privatekey', '')
    address = _first_ipv4(interface.get('address'))
    public = peer.get('publickey', '')
    endpoint = peer.get('endpoint', '')
    # Nothing of the account goes into the outbound; a device id that is not
    # a UUID is not the account the profile was issued to.
    if not (address and endpoint) or not _is_wg_key(secret) \
            or not _is_wg_key(public) \
            or (peer.get('presharedkey') and not _is_wg_key(peer['presharedkey'])) \
            or not re.search(r"(?m)^\s*device_id\s*=\s*['\"][0-9A-Fa-f-]{36}['\"]",
                             str(account_text or '')):
        # The core refuses a key of the wrong length too, but as one line
        # about a configuration it could not build.
        raise SrvWarpError('srv_warp_profile_invalid', 502)
    if ':' not in endpoint.rsplit(']', 1)[-1]:
        endpoint = '%s:%d' % (endpoint, WARP_ENDPOINT_PORT)
    try:
        keep_alive = int(peer.get('persistentkeepalive') or 25)
        mtu = int(interface.get('mtu') or WARP_IFACE_MTU)
    except ValueError:
        raise SrvWarpError('srv_warp_profile_invalid', 502)
    tunnel = {
        'publicKey': public,
        'endpoint': endpoint,
        'keepAlive': keep_alive,
    }
    if peer.get('presharedkey'):
        tunnel['preSharedKey'] = peer['presharedkey']
    settings = {
        'secretKey': secret,
        # IPv4 only: the tunnel carries no v6, and a v6 address is one
        # more thing a host without IPv6 cannot use.
        'address': ['%s/32' % address],
        'peers': [tunnel],
        'mtu': mtu,
        # The core's own TCP/IP stack: no TUN device to create in the
        # container, nothing left behind when the core exits.
        'noKernelTun': True,
    }
    # Left out, the core sends zeros, as any WireGuard device does, and
    # Cloudflare routes the tunnel its own way. The bytes of the
    # registration go in for a device that gets through only with them:
    # where zeros get through they are the better route. One server had a
    # tunnel that crawled with the bytes and ran without them.
    client_bytes = warp_reserved(client_id)
    if any(client_bytes):
        settings['reserved'] = client_bytes
    return {
        'tag': WARP_OUTBOUND_TAG,
        'protocol': 'wireguard',
        'settings': settings,
        # The endpoint is a name with A and AAAA records and the core picks
        # one at random: an IPv4-only host then fails half the time.
        'streamSettings': {'sockopt': {'domainStrategy': 'UseIPv4'}},
    }


def _first_ipv4(value):
    for token in str(value or '').split(','):
        ipv4 = _ipv4_token(token)
        if ipv4:
            return ipv4
    return ''


def _is_wg_key(text):
    """A WireGuard key as the core accepts one: 32 bytes in base64 or in hex."""
    text = str(text or '').strip()
    if re.fullmatch(r'[0-9A-Fa-f]{64}', text):
        return True
    if not re.fullmatch(r'[A-Za-z0-9+/_-]+={0,2}', text):
        return False
    try:
        raw = base64.b64decode(text + '=' * (-len(text) % 4), altchars=b'-_')
    except (ValueError, TypeError):
        return False
    return len(raw) == 32


def is_warp_outbound(outbound):
    return (outbound or {}).get('tag') == WARP_OUTBOUND_TAG


def config_warp_bound(config):
    """Whether a configuration egresses through the panel's warp-out.

    Xray uses a WireGuard outbound; current sing-box uses a WireGuard endpoint.
    Accepting both also lets an existing panel migrate its obsolete sing-box
    binding without temporarily reporting WARP as unlinked.
    """
    config = config or {}
    return any(is_warp_outbound(item)
               for key in ('outbounds', 'endpoints')
               for item in config.get(key) or [])


def config_warp_managed(config):
    """Whether a configuration carries what only the panel's binding leaves:
    its loopback probe, among the inbounds or named by a rule. A WireGuard
    outbound under the tunnel's tag alone may be the operator's own."""
    config = config or {}
    if any((item or {}).get('tag') == WARP_PROBE_TAG
           for item in config.get('inbounds') or []):
        return True
    return any(WARP_PROBE_TAG in (rule.get('inboundTag') or [])
               for rule in (config.get('routing') or {}).get('rules') or [])


def _warp_rule_key(rule):
    """A rule as a value that two copies of it share."""
    return json.dumps(rule, sort_keys=True, separators=(',', ':'),
                      ensure_ascii=False, default=str)


def _warp_carried(config):
    """Tags of the inbounds the tunnel carries, in their order: every one
    but the API's and the probe's."""
    return [item['tag'] for item in (config or {}).get('inbounds') or []
            if item.get('tag') and item['tag'] not in ('api', WARP_PROBE_TAG)]


def _warp_rules(config, rules, carried, bound):
    """(opening, rest, copied): the operator's rules around the panel's.

    No rule of the operator's moves. The rule for the API and the block
    rules that open the list stay ahead of the tunnel, where they were, and
    everything else stays behind it, for the tunnel to bypass. A block rule
    back there would never be reached for client traffic, so one written
    below a rule of any other kind goes ahead of the tunnel as a copy, in
    the order they were written. The original stays where it was: taking
    the tunnel out drops the copies and gives the operator their routing
    back as they wrote it.

    ``opening`` and ``rest`` are the operator's own rules, the panel's
    copies left out of the first; ``copied`` are the ones among ``rest`` a
    copy is made of. ``rules`` are as the configuration has them, the
    tunnel's own taken out.

    A copy is known by the panel's mark on it (WARP_COPY_MARK). It is made
    from a rule of the operator's, which may change or go while the
    instance is linked, so what it equals is no way to tell it. A binding
    made before the mark existed has its copies unmarked: ``bound`` says
    the configuration carries one, and there a block rule ahead that the
    rest holds an equal rule to is taken for the copy it was.
    """
    blocked = set(WARP_BLOCK_TAGS)
    blocked.update(outbound.get('tag') for outbound in config.get('outbounds') or []
                   if outbound.get('protocol') == 'blackhole')
    carried = set(carried)

    def block(rule):
        """A rule that sends what it matches to a blackhole."""
        return rule.get('outboundTag') in blocked

    def applies(rule):
        """A block rule that traffic from a carried inbound can reach."""
        tags = rule.get('inboundTag') or []
        return block(rule) and (not tags or carried & set(tags))

    def opens(rule):
        """A rule that may stay ahead of the tunnel where it is: the core
        stays manageable through the API, and nothing gets past a block."""
        tags = rule.get('inboundTag') or []
        return block(rule) or (tags and all(tag == 'api' for tag in tags))

    split = 0
    while split < len(rules) and opens(rules[split]):
        split += 1
    opening, rest = rules[:split], rules[split:]
    if any(rule.get(WARP_COPY_MARK) for rule in opening):
        # Marked, they are the panel's; nothing else ahead is.
        opening = [rule for rule in opening if not rule.get(WARP_COPY_MARK)]
    elif bound:
        keys = [_warp_rule_key(rule) for rule in opening]
        taken = set()
        for rule in rest:
            if not applies(rule):
                continue
            key = _warp_rule_key(rule)
            twin = next((i for i, item in enumerate(opening) if i not in taken
                         and applies(item) and keys[i] == key), -1)
            if twin >= 0:
                taken.add(twin)
        opening = [item for i, item in enumerate(opening) if i not in taken]
    return opening, rest, [rule for rule in rest if applies(rule)]


def apply_warp_binding(config, outbound, probe_port=WARP_PROBE_PORT):
    """Make an instance egress through ``outbound``, and keep it provable.

    ``outbound`` goes first, which makes it the core's default: whatever no
    rule claims leaves through the tunnel. A rule per inbound tag pins that
    down as well, so a configuration whose first outbound is not the one its
    traffic takes is covered too. Every block rule that can touch a carried
    inbound is in charge ahead of the tunnel: the opening ones where they
    were, the others as copies of themselves, marked as the panel's. Every
    other rule is bypassed for client traffic, which is what keeps a linked
    instance from ever egressing directly. No rule of the operator's moves,
    and remove_warp_binding gives the routing back as it was written.

    A proxy on loopback, reachable only inside the container, lets the
    panel send one request through the live tunnel. Idempotent: the copies
    are made anew of the operator's rules as they stand, and the ones made
    before go, whatever became of the rules they were made of.
    ``probe_port`` is that proxy's port: the live one, or another for a
    core that runs beside the live one.
    """
    bound = config_warp_managed(config)
    config['outbounds'] = [outbound] + [
        item for item in config.get('outbounds') or [] if not is_warp_outbound(item)]
    inbounds = config.setdefault('inbounds', [])
    inbounds[:] = [item for item in inbounds if item.get('tag') != WARP_PROBE_TAG]
    inbounds.append({
        'listen': '127.0.0.1',
        'port': probe_port,
        'protocol': 'http',
        'tag': WARP_PROBE_TAG,
    })
    rules = [rule for rule in (config.get('routing') or {}).get('rules') or []
             if rule.get('outboundTag') != WARP_OUTBOUND_TAG]
    carried = _warp_carried(config)
    mine = [{'type': 'field', 'inboundTag': [WARP_PROBE_TAG],
             'outboundTag': WARP_OUTBOUND_TAG}]
    if carried:
        mine.append({'type': 'field', 'inboundTag': list(carried),
                     'outboundTag': WARP_OUTBOUND_TAG})
    opening, rest, copied = _warp_rules(config, rules, carried, bound)
    copies = [dict(copy.deepcopy(rule), **{WARP_COPY_MARK: True})
              for rule in copied]
    config.setdefault('routing', {})['rules'] = opening + copies + mine + rest
    return config


def remove_warp_binding(config):
    """Take the panel's outbound, probe and rules out of a configuration,
    the copies it made of the operator's block rules with them. True when
    something was there."""
    changed = False
    managed = config_warp_managed(config)
    for key, managed_items in (
            ('outbounds', is_warp_outbound),
            ('inbounds', lambda item: item.get('tag') == WARP_PROBE_TAG)):
        items = (config or {}).get(key) or []
        kept = [item for item in items if not managed_items(item)]
        if len(kept) != len(items):
            config[key] = kept
            changed = True
    routing = config.setdefault('routing', {})
    rules = routing.get('rules') or []
    kept = [rule for rule in rules if rule.get('outboundTag') != WARP_OUTBOUND_TAG]
    if len(kept) != len(rules):
        # The tunnel's rules were there, and so may be its copies of the
        # operator's block rules: marked as its, they go with it wherever
        # they stand ahead. Copies made before the mark are told by an
        # equal rule below only where the binding is the panel's: in a
        # configuration that merely sends traffic into a tunnel of the
        # operator's own, two equal block rules are theirs, both of them.
        opening, rest, _copied = _warp_rules(config, kept,
                                             _warp_carried(config), managed)
        routing['rules'] = opening + rest
        changed = True
    return changed


def warp_throwaway_key():
    """A key of the right shape that belongs to nobody: what a protocol
    backup carries in place of the WARP identity."""
    return base64.b64encode(bytes(range(1, 33))).decode('ascii')


def warp_probe_verdict(trace_text):
    """(through the tunnel, egress address) from Cloudflare's trace."""
    fields = {}
    for line in str(trace_text or '').splitlines():
        key, sep, value = line.partition('=')
        if sep:
            fields[key.strip()] = value.strip()
    return fields.get('warp', '') in ('on', 'plus'), fields.get('ip', '')


# --- state classification ----------------------------------------------------

def classify_instance_state(*, installed, link_active, ssh_ok=True,
                            container_running=True, handshake_age=None,
                            probe_ok=None, probe_private=None,
                            probe_direct=None, rate_limited=False,
                            max_age=240):
    """Map live signals to exactly one of ``INSTANCE_STATES``.

    Precedence: unreachable > stopped > error > disconnected > connecting >
    connected; ``not_installed``/``available_not_linked``/``rate_limited``
    come from the record, not from the probe.  With no handshake telemetry
    a linked instance is ``connecting`` (awaiting confirmation), never
    ``disconnected``.
    """
    if not ssh_ok:
        return ST_UNREACHABLE
    if not installed:
        return ST_NOT_INSTALLED
    if not link_active:
        return ST_RATE_LIMITED if rate_limited else ST_AVAILABLE_NOT_LINKED
    if not container_running:
        return ST_STOPPED
    if probe_private or probe_direct is True:
        return ST_ERROR
    if rate_limited:
        return ST_RATE_LIMITED
    if handshake_age is None:
        # No handshake telemetry: the status projection has no live probe, so
        # an unknown age must not be reported as a failure.  A configured but
        # unmeasured link is "connecting", not "disconnected" -- otherwise
        # every linked instance kept the server badge at "degraded" forever.
        return ST_CONNECTING
    if handshake_age > max_age:
        return ST_DISCONNECTED
    if probe_ok is False:
        return ST_CONNECTING
    return ST_CONNECTED


def aggregate_state(per_instance_states, remote_unreachable=False):
    """Server-level view over per-instance states."""
    states = [s for s in per_instance_states if s]
    if remote_unreachable:
        return AGG_UNREACHABLE
    if not states or all(s == ST_NOT_INSTALLED for s in states):
        return AGG_NOT_INSTALLED
    for state in states:
        if state in (ST_ERROR, ST_DISCONNECTED, ST_STOPPED):
            return AGG_DEGRADED
    return AGG_INSTALLED
