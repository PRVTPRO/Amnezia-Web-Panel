"""
AWG Protocol Manager - handles AmneziaWG and AmneziaWG-Legacy protocol
installation, configuration, and client management on remote servers.

Replicates the logic from:
- client/server_scripts/awg/ and awg_legacy/
- client/configurators/wireguard_configurator.cpp
- client/ui/models/clientManagementModel.cpp
"""

import json
import math
import os
import secrets
import hashlib
import struct
import ipaddress
import logging
import re
import shlex
import time
import uuid
import functools
import threading
from contextlib import nullcontext
from dataclasses import dataclass, field
from managers.torrent_guard import TorrentGuard
from managers.ssh_manager import SSHBusy, SSHBackoff
from managers.client_config_sync import sync_saved_client_config

from managers.awg_junk import (
    DEFAULT_I1 as _DEFAULT_I1,
    DEVICE_PROFILES,
    catalog as junk_catalog,
    generate_i1,
    is_legacy_default,
    is_valid_domain,
    parse_i1,
    pool_for,
)

def _parse_marked_output(out, marker):
    """Разбор вывода, размеченного терминаторами `<marker>!ИМЯ rc`.

    Секция — это всё, что накопилось после предыдущего терминатора; rc
    печатает сама оболочка сразу после своей секции. Усечённый вывод (обрыв
    канала) не создаёт фантомную секцию с rc=0: её просто не будет в словаре.
    """
    sections, codes, buffer = {}, {}, []
    for line in (out or '').splitlines():
        if line.startswith(marker + '!'):
            name, _, raw_code = line[len(marker) + 1:].partition(' ')
            name = name.strip()
            sections[name] = '\n'.join(buffer)
            codes[name] = int(raw_code) if raw_code.strip().lstrip('-').isdigit() else 1
            buffer = []
        elif not line.startswith(marker):
            buffer.append(line)
    return sections, codes

CONN_PAYLOAD_LIMIT = 4 * 1024 * 1024
CONN_LOCK_WAIT_SECONDS = 2.0
CONN_REFRESH_BACKOFF_SECONDS = 60
CONN_STATUS_MAX_AGE = 2 * 600
CONN_STATUS_FUTURE_SKEW = 60
CONN_SNAPSHOT_PATHS = {
    'counts': '/opt/amnezia/awg/conn_counts.json',
    'warnings': '/opt/amnezia/awg/conn_warnings.json',
    'status': '/opt/amnezia/awg/conn_monitor_status.json',
}
CONN_BUSY_CODES = ('ssh_busy', 'ssh_backoff', 'ssh_timeout', 'ssh_interrupted')
CONN_ATTEMPT_DEADLINE_SECONDS = 60
# Smallest timeout handed to one SSH call inside an attempt.
CONN_SSH_TIMEOUT_FLOOR = 1.0
# Worst-case wall clock a single run_sudo_command(timeout=T) can consume on
# the real transport on top of 2*T: the kill switch allows
# 2*T + _KILL_SWITCH_GRACE (15s), the stream drain 2*T + grace + 5, and a
# worker may queue for the per-server exec lock for _EXEC_LOCK_SLACK (15s)
# on top. Sizing the timeout with this overhead keeps that worst case
# inside the remaining attempt budget.
CONN_SSH_WORST_CASE_OVERHEAD = 35.0

_CONN_MONITOR_REGISTRY_GUARD = threading.Lock()
_CONN_MONITOR_LOCKS = {}
_CONN_REFRESH_STATE = {}


def _conn_monitor_lock(host, container):
    """Per-container monitoring lock, independent from the clients-table lock."""
    key = (str(host or ''), str(container or ''))
    with _CONN_MONITOR_REGISTRY_GUARD:
        lock = _CONN_MONITOR_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _CONN_MONITOR_LOCKS[key] = lock
        return lock


class ConnMonitorError(Exception):
    """Structured connection-monitor failure (stable code + stage)."""

    def __init__(self, code, stage=None, result=None):
        super().__init__(code)
        self.code = code
        self.stage = stage
        self.result = result


@dataclass
class ConnCountResult:
    status: str = 'degraded'
    counts: dict = None
    source: str = None
    error_code: str = None
    error_stage: str = None
    attempted_at: int = 0
    last_success_at: int = None
    families: list = field(default_factory=list)
    retry_pending: bool = False
    secondary_error_code: str = None
    secondary_error_stage: str = None
    force_stale: bool = False
    warnings: dict = None


@dataclass
class ConnSnapshot:
    present: bool = False
    valid: bool = False
    data: dict = None
    stale: bool = True
    reason: str = None
    status: dict = None
    warnings: dict = None
    warnings_present: bool = False


def _parse_conn_sections(out, marker, allowed):
    """Strict wrapper around _parse_marked_output for the UUID sections."""
    sections, codes = _parse_marked_output(out, marker)
    names = []
    malformed = False
    unknown = False
    duplicate = False
    lines = (out or '').splitlines()
    last_term = -1
    for index, line in enumerate(lines):
        if line.startswith(marker + '!'):
            rest = line[len(marker) + 1:]
            name, _, raw = rest.partition(' ')
            name = name.strip()
            raw = raw.strip()
            if not name or not re.fullmatch(r'-?\d+', raw or ''):
                malformed = True
            if name in names:
                duplicate = True
            names.append(name)
            if name not in allowed:
                unknown = True
            last_term = index
        elif line.startswith(marker):
            unknown = True
    trailing = any(line.strip() for line in lines[last_term + 1:])
    if malformed or unknown or duplicate or trailing:
        return {}, {}, 'conntrack_output_truncated'
    return sections, codes, None


def _awg_batch_lock_of(obj):
    """Return a usable context manager for the AWG batch lock,
    tolerating objects (Mock-based fakes) that expose a truthy but
    non-context-manager `_awg_batch_lock` attribute."""
    lock = getattr(obj, '_awg_batch_lock', None)
    if (lock is not None and
            type(lock).__name__ not in ('Mock', 'MagicMock',
                                      'NonCallableMock', 'PropertyMock') and
            hasattr(lock, '__enter__') and hasattr(lock, '__exit__')):
        return lock
    return nullcontext()
from managers.clients_table_reader import clients_table_missing
from base64 import b64encode, b64decode
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives import serialization
from managers.clients_table import save_clients_table
import warp_service as warp_logic
from managers import split_tunnel
from managers import docker_image_cleanup

logger = logging.getLogger(__name__)

# Dual-stack behaviour for AWG tunnels, overridable like the panel's other
# environment knobs (SECRET_KEY, TUNNEL_BIN_DIR): "auto" probes the server,
# "off" keeps every tunnel IPv4-only, "on" forces dual-stack.
AWG_IPV6_ENV = 'AWG_IPV6'
IPV6_FORCE_OFF = ('off', 'false', '0', 'no', 'disable', 'disabled')
IPV6_FORCE_ON = ('on', 'true', '1', 'yes', 'force', 'forced')

# The panel used to add `-p icmp --icmp-type echo-request -j DROP` to INPUT in
# setup_firewall(). That made the host itself unpingable, so ICMP that arrived
# through a tunnel was dropped after decryption and diagnostics lied. New
# installs remove the rule instead; app.py reuses the same script to clean up
# hosts provisioned by an older panel.
ICMP_ECHO_ALLOW_SCRIPT = """
ICMP_ECHO_DROP_LEFT=0
for bin in iptables iptables-legacy; do
    command -v "$bin" >/dev/null 2>&1 || continue
    for spec in "-p icmp --icmp-type echo-request" "-p icmp -m icmp --icmp-type echo-request" "-p icmp --icmp-type 8" "-p icmp -m icmp --icmp-type 8"; do
        while "$bin" -C INPUT $spec -j DROP 2>/dev/null; do
            "$bin" -D INPUT $spec -j DROP 2>/dev/null || break
        done
    done
done
if [ -f /etc/iptables/rules.v4 ]; then
    if grep -E -q '^-A INPUT .*-p icmp .*(--icmp-type (8|echo-request)).*-j DROP' /etc/iptables/rules.v4; then
        cp -p /etc/iptables/rules.v4 "/etc/iptables/rules.v4.bak.$(date +%Y%m%d-%H%M%S)" 2>/dev/null || true
        if grep -E -v '^-A INPUT .*-p icmp .*(--icmp-type (8|echo-request)).*-j DROP' /etc/iptables/rules.v4 > /etc/iptables/rules.v4.awp.tmp 2>/dev/null; then
            mv /etc/iptables/rules.v4.awp.tmp /etc/iptables/rules.v4 || rm -f /etc/iptables/rules.v4.awp.tmp
        else
            rm -f /etc/iptables/rules.v4.awp.tmp
        fi
    fi
fi
for bin in iptables iptables-legacy; do
    command -v "$bin" >/dev/null 2>&1 || continue
    n=$("$bin" -S INPUT 2>/dev/null | grep -E -c -- '-p icmp .*--icmp-type (8|echo-request) .*-j DROP' || true)
    ICMP_ECHO_DROP_LEFT=$((ICMP_ECHO_DROP_LEFT + ${n:-0}))
done
echo "ICMP_ECHO_DROP_LEFT=$ICMP_ECHO_DROP_LEFT"
exit 0
"""

# Default AWG parameters (from protocols_defs.h)
AWG_DEFAULTS = {
    'port': '55424',
    'mtu': '1376',
    'subnet_address': '10.8.1.0',
    'subnet_cidr': '24',
    'subnet_ip': '10.8.1.1',
    # IPv6 ULA subnet used for dual-stack tunnels (NAT66, no provider prefix needed)
    'subnet_ipv6_ip': 'fd42:8:1::1',
    'subnet_ipv6_cidr': '64',
    'dns1': '1.1.1.1',
    'dns2': '1.0.0.1',
    # Default IPv6 resolver appended to client DNS when the tunnel is dual-stack
    'dns6': '2606:4700:4700::1111',
    # AWG obfuscation parameters
    'junk_packet_count': '3',
    'junk_packet_min_size': '10',
    'junk_packet_max_size': '30',
    'init_packet_junk_size': '15',
    'response_packet_junk_size': '18',
    'cookie_reply_packet_junk_size': '20',
    'transport_packet_junk_size': '23',
    'init_packet_magic_header': '1020325451',
    'response_packet_magic_header': '3288052141',
    'transport_packet_magic_header': '2528465083',
    'underload_packet_magic_header': '1766607858',
}

def parse_subnet_indexes(address_lines):
    """Subnet indexes (N in 10.8.N.x / fd42:8:N::) already used on a host.

    `address_lines` are Address lines ("Address = ..." or a bare value) from
    the server configs of all awg/wireguard containers on the host. Both the
    IPv4 and the IPv6 form encode the same index, so either is enough to
    mark N as taken.
    """
    used = set()
    for line in address_lines:
        line = line.strip()
        if line.lower().startswith('address'):
            _, _, line = line.partition('=')
        for part in line.split(','):
            addr = part.strip().split('/')[0].strip()
            if not addr:
                continue
            m = re.match(r'^10\.8\.(\d+)\.\d+$', addr)
            if m:
                used.add(int(m.group(1)))
                continue
            m = re.match(r'^fd42:8:([0-9a-fA-F]+)::', addr)
            if m:
                # New configs write decimal (matching IPv4); old ones used hex.
                raw = m.group(1)
                used.add(int(raw) if raw.isdigit() else int(raw, 16))
    return used


def first_free_subnet_index(used):
    """Smallest subnet index >= 1 not present in `used`."""
    n = 1
    while n in used:
        n += 1
    return n


# AWG 3.1 parameters: (internal key, config key).
# HeaderProtectionKey/ContentPaddingAddition and the timings came with 3.0,
# RandomTrailers/DisableCookies with 3.1. Ranges use the "min-max" form.
AWG3_PARAM_MAP = [
    ('header_protection_key', 'HeaderProtectionKey'),
    ('content_padding_addition', 'ContentPaddingAddition'),
    ('rekey_after_time', 'RekeyAfterTime'),
    ('rekey_timeout', 'RekeyTimeout'),
    ('reject_after_time', 'RejectAfterTime'),
    ('keepalive_timeout', 'KeepaliveTimeout'),
    ('max_handshake_attempts', 'MaxHandshakeAttempts'),
    ('random_trailers', 'RandomTrailers'),
    ('disable_cookies', 'DisableCookies'),
]

# AWG 3.1 keys must not leak into legacy configs — the legacy container
# ships tools that reject them.
AWG3_CONFIG_KEYS = tuple(config_key for _, config_key in AWG3_PARAM_MAP)

# Fields a client config shares with the server's live [Interface] config.
# Used both by the generator and by the auto-sync of old saved configs.
AWG_CLIENT_CONFIG_FIELDS = [
    ('junk_packet_count', 'Jc'),
    ('junk_packet_min_size', 'Jmin'),
    ('junk_packet_max_size', 'Jmax'),
    ('init_packet_junk_size', 'S1'),
    ('response_packet_junk_size', 'S2'),
    ('cookie_reply_packet_junk_size', 'S3'),
    ('transport_packet_junk_size', 'S4'),
    ('init_packet_magic_header', 'H1'),
    ('response_packet_magic_header', 'H2'),
    ('underload_packet_magic_header', 'H3'),
    ('transport_packet_magic_header', 'H4'),
    ('i1', 'I1'),
    ('i2', 'I2'),
    ('i3', 'I3'),
    ('i4', 'I4'),
    ('i5', 'I5'),
    ('cps', 'CPS'),
] + AWG3_PARAM_MAP
AWG_CLIENT_CONFIG_MANAGED = {key.lower() for _, key in AWG_CLIENT_CONFIG_FIELDS}
AWG_LEGACY_SKIP_CLIENT_KEYS = (
    {'S3', 'S4', 'I1', 'I2', 'I3', 'I4', 'I5', 'CPS'} | set(AWG3_CONFIG_KEYS))

# With HeaderProtectionKey set, the kernel module requires every junk size
# S1-S4 to be at least HEADER_PROTECTION_NONCE_SIZE (12) — see the S1..S4
# checks in netlink.c. Below that `awg setconf` fails with a bare
# "Invalid argument": the explanation only goes to net_dbg_ratelimited.
AWG3_MIN_JUNK_SIZE = 12

# AWG 3.1 keys only exist in amneziawg kernel module 3.0+ (the 1.0.x line the
# Amnezia PPA still ships predates them). awg-quick prefers the host module and
# falls back to amneziawg-go only when `ip link add ... type amneziawg` fails,
# i.e. when no module is installed at all. With an older module loaded the
# interface is created, `awg setconf` then fails with a bare "Invalid argument"
# and awg-quick deletes the interface again: the install reports success and no
# tunnel exists (issue #113). The container's amneziawg-go does speak the full
# 3.1 key set, so the way out is to force userspace for awg3 on such hosts.
AWG3_MIN_KERNEL_MODULE_MAJOR = 3

# awg-quick has no switch for that, so the image gets a one-line patch adding
# one. Without WG_FORCE_USERSPACE set the function behaves exactly as before.
AWG_QUICK_FORCE_USERSPACE_PATCH = (
    'RUN sed -i \'s|if ! cmd ip link add "$INTERFACE" type amneziawg; then'
    '|if [ -n "$WG_FORCE_USERSPACE" ]; then'
    ' cmd "${WG_QUICK_USERSPACE_IMPLEMENTATION:-amneziawg-go}" "$INTERFACE";'
    ' return 0; fi;'
    ' if ! cmd ip link add "$INTERFACE" type amneziawg; then|\' /usr/bin/awg-quick'
    ' && grep -q WG_FORCE_USERSPACE /usr/bin/awg-quick\n'
)

# Entry side of an exit-node link: a second WireGuard interface inside the
# protocol container plus policy routing that sends the client subnet through
# it. State is file-driven - exit0.conf present means "linked" - so the same
# shell block runs at container start and when the panel (un)links live.
EXIT_DIR = '/opt/amnezia/awg/exit'
EXIT_CONF = f'{EXIT_DIR}/exit0.conf'
EXIT_CONF_BACKUP = f'{EXIT_DIR}/exit0.conf.failover-bak'
EXIT_KEY = f'{EXIT_DIR}/exit_private.key'
EXIT_IFACE = 'exit0'
# Sentinel: "the prefetch has no exit block for this instance", distinct from
# None ("the instance has no exit link file"), so the caller falls back to SSH.
_EXIT_MISS = object()
EXIT_TABLE = 200
EXIT_MTU = 1420

# Every AWG data packet on the wire is the client payload plus 20 (IPv4)
# + 8 (UDP) + 32 (WireGuard transport header), and on top of that whatever
# the obfuscation appends to *each* packet: S4 always, and on 3.x a random
# ContentPaddingAddition. Junk packets (Jc/Jmin/Jmax) and the handshake
# sizes (S1-S3) travel in their own packets and do not count here.
WG_TRANSPORT_OVERHEAD = 60
# Ethernet without jumbo frames. Hosts that tunnel customer traffic hand
# out less (1456 and 1400 are both common); the AWG settings let an
# operator dial the client MTU down to whatever their uplink really is.
DEFAULT_LINK_MTU = 1500
# RFC 8200 floor - never propose a client MTU below this.
MIN_CLIENT_MTU = 1280
EXIT_HANDSHAKE_UP_SECONDS = 300  # REJECT_AFTER_TIME (180) + keepalive slack; 180 itself flaps on idle links
DNS_NET = '172.29.172.0/24'      # amnezia-dns-net: AmneziaDNS / AdGuard live here, reached via eth1
ENTRY_PRIVATE_KEY_PLACEHOLDER = '__ENTRY_PRIVATE_KEY__'

# Policy-routing helpers shared by the exit-link and the WARP blocks. They are
# idempotent on purpose: start.sh re-runs after every container restart and the
# panel applies the same live block on link/switch.
_IP_RULE_HELPERS = (
    'x_rule()    { ip "$1" rule show 2>/dev/null | grep -q "^$2:" || ip "$1" rule add pref "$2" "${@:3}"; }\n'
    'x_unrule()  { while ip "$1" rule del pref "$2" 2>/dev/null; do :; done; }\n'
    'x_ipt_add() { iptables -t "$1" -C "${@:2}" 2>/dev/null || iptables -t "$1" -A "${@:2}"; }\n'
    'x_ipt_del() { while iptables -t "$1" -D "${@:2}" 2>/dev/null; do :; done; }\n'
)

# Egress check: the container asks a public "what is my IP" service twice -
# once bound to the tunnel gateway (that source address is what policy routing
# sends through exit0, i.e. exactly the client path) and once unbound. Two
# services, so a single one being down does not read as "no egress".
EGRESS_CHECK_URLS = ('https://api.ipify.org', 'https://ifconfig.me/ip')
EGRESS_CHECK_TIMEOUT = 8
IPV4_RE = re.compile(r'^\d{1,3}(?:\.\d{1,3}){3}$')

# Obfuscation keys carried on a transit link (exit node <-> entry node). S3/S4
# pad every cookie/transport packet and would eat the MTU budget of a tunnel
# inside a tunnel, so only the handshake-side keys are used on that hop.
TRANSIT_PARAM_KEYS = (
    ('junk_packet_count', 'Jc'),
    ('junk_packet_min_size', 'Jmin'),
    ('junk_packet_max_size', 'Jmax'),
    ('init_packet_junk_size', 'S1'),
    ('response_packet_junk_size', 'S2'),
    ('init_packet_magic_header', 'H1'),
    ('response_packet_magic_header', 'H2'),
    ('underload_packet_magic_header', 'H3'),
    ('transport_packet_magic_header', 'H4'),
)

# AWG 3.1 keys of a transit link. HeaderProtectionKey makes the kernel demand
# S1-S4 >= AWG3_MIN_JUNK_SIZE, so S3/S4 come back at the floor (12) - the
# MTU budget pays for S4, and the entry side must write the same set.
# H1-H4 stay at the 1..4 compatibility values: with header protection on the
# custom-header mechanism is off, and ranged headers plus RandomTrailers
# misclassify transport packets as handshakes (amneziawg-go#186).
TRANSIT_AWG3_PARAM_KEYS = (
    ('cookie_reply_packet_junk_size', 'S3'),
    ('transport_packet_junk_size', 'S4'),
    ('header_protection_key', 'HeaderProtectionKey'),
    ('content_padding_addition', 'ContentPaddingAddition'),
    ('rekey_after_time', 'RekeyAfterTime'),
    ('rekey_timeout', 'RekeyTimeout'),
    ('reject_after_time', 'RejectAfterTime'),
    ('keepalive_timeout', 'KeepaliveTimeout'),
    ('max_handshake_attempts', 'MaxHandshakeAttempts'),
    ('random_trailers', 'RandomTrailers'),
    ('disable_cookies', 'DisableCookies'),
    ('i1', 'I1'),
    ('i2', 'I2'),
    ('i3', 'I3'),
    ('i4', 'I4'),
    ('i5', 'I5'),
)

# Transit 3.1 padding is deliberately narrower than on a client instance: the
# link is a tunnel inside a tunnel, and every padded byte is lost client MTU.
TRANSIT_AWG3_PADDING = '8-24'

# Runs inside the awg3 container before awg-quick. Creating a throwaway
# interface both loads the module (a module present on disk but not yet loaded
# would otherwise read as absent) and proves the container can reach it.
AWG3_USERSPACE_GUARD = """
# AWG 3.1 needs amneziawg kernel module 3.0+; an older one accepts the
# interface but rejects the config, and awg-quick will not fall back once
# `ip link add` has succeeded (issue #113).
if ip link add awgprobe type amneziawg 2>/dev/null; then
  KMOD_VERSION=$(cat /sys/module/amneziawg/version 2>/dev/null)
  ip link delete awgprobe 2>/dev/null
  case "$KMOD_VERSION" in
    3.*|[4-9].*|[1-9][0-9].*) ;;
    *) echo "amneziawg kernel module ${KMOD_VERSION:-unknown} predates AWG 3.1, using userspace amneziawg-go"
       export WG_FORCE_USERSPACE=1 ;;
  esac
fi
"""

# Special junk packets I1-I5: free-form packets the peer sends right before
# the handshake initiation, so a session opens with bytes that belong to some
# other protocol. The kernel module parses each value as a list of tags
# (jp_parse_tags in junk.c):
#   <b 0xHEX>  fixed bytes          <r N>   N random bytes
#   <c>        packet counter, 4B   <rc N>  N random latin letters
#   <t>        unix time, 4B        <rd N>  N random digits
SPECIAL_JUNK_KEYS = ('i1', 'i2', 'i3', 'i4', 'i5')

# Byte-identical to protocols::awg::defaultSpecialJunk1 in the desktop client:
# a DNS response for icloud.com preceded by a random 2-byte transaction id.
# Kept for reference and for instances created before per-instance
# generation: new installs get their own value from managers.awg_junk, so
# the 42 constant bytes of this packet are no longer shared by every
# deployment.
AWG_DEFAULT_I1 = _DEFAULT_I1

_SPECIAL_JUNK_TAG_RE = re.compile(r'<(b|t|r|rc|rd)(?: ([^>]*))?>')

# A junk packet still has to fit into one datagram.
SPECIAL_JUNK_MAX_SIZE = 1280


def validate_special_junk(value):
    """Validate an I1-I5 value and return the packet size it produces."""
    raw = value or ''
    if '\n' in raw or '\r' in raw:
        # The value lands in the server config as `I1 = <value>`; a line break
        # would split it into extra lines and corrupt [Interface].
        raise ValueError("line breaks are not allowed in the I1-I5 value")
    # Both parsers are stricter than Python whitespace: the kernel splits a
    # tag into key/value on a single space (jp_parse_tags), so tabs, NBSP and
    # Unicode separators make it reject the config while Go accepts it.
    if any(ord(ch) < 0x20 or ord(ch) > 0x7e for ch in raw):
        raise ValueError("only printable ASCII is allowed in the I1-I5 value")
    text = raw.strip()
    if not text:
        return 0

    # Only the intersection of both parsers is allowed. A tag understood by
    # one side only makes the peer drop the whole config: amneziawg-go
    # (device/obf.go) has b,t,r,rc,rd,d,ds,dz while the kernel module
    # (src/junk.c) has b,t,r,rc,rd,c.
    for match in re.finditer(r'<\s*([a-z]+)', text):
        tag = match.group(1)
        if tag == 'c':
            raise ValueError(
                "<c> is parsed by the kernel module only; a client running "
                "amneziawg-go rejects the whole config")
        if tag in ('d', 'ds', 'dz'):
            raise ValueError(
                f"<{tag}> is parsed by amneziawg-go only; the kernel module "
                f"rejects the whole config")
        if tag not in ('b', 't', 'r', 'rc', 'rd'):
            raise ValueError(f"unknown tag <{tag}>")

    size = 0
    pos = 0
    for match in _SPECIAL_JUNK_TAG_RE.finditer(text):
        between = text[pos:match.start()].strip()
        if between:
            raise ValueError(f"unexpected text outside a tag: {between!r}")
        pos = match.end()

        tag = match.group(1)
        arg = (match.group(2) or '').strip()
        canonical = f"<{tag} {arg}>" if arg else f"<{tag}>"
        if match.group(0) != canonical:
            # `<r  2>`, `< r 2>` or `<r 2 >` are rejected by the kernel
            # parser even though they look harmless.
            raise ValueError(
                f"tag must be written exactly as {canonical}, got {match.group(0)!r}")
        if tag in ('c', 't'):
            if arg:
                raise ValueError(f"<{tag}> takes no argument")
            size += 4
        elif tag == 'b':
            digits = arg[2:] if arg[:2].lower() == '0x' else ''
            if not digits or len(digits) % 2 or not all(c in '0123456789abcdefABCDEF' for c in digits):
                raise ValueError("<b> expects an even number of hex digits, e.g. <b 0xdeadbeef>")
            size += len(digits) // 2
        else:
            if not arg.isdigit() or int(arg) <= 0:
                raise ValueError(f"<{tag}> expects a positive byte count, e.g. <{tag} 16>")
            size += int(arg)

    trailing = text[pos:].strip()
    if trailing:
        raise ValueError(f"unexpected text outside a tag: {trailing!r}")
    if size == 0:
        raise ValueError("no packet tags found, nothing would be sent")
    if size > SPECIAL_JUNK_MAX_SIZE:
        raise ValueError(f"packet is {size} bytes, maximum is {SPECIAL_JUNK_MAX_SIZE}")
    return size


def normalize_special_junk(values):
    """Validate an {'i1': ..., 'i5': ...} mapping and drop empty entries."""
    result = {}
    for key in SPECIAL_JUNK_KEYS:
        value = (values or {}).get(key)
        value = (value or '').strip()
        if not value:
            continue
        try:
            validate_special_junk(value)
        except ValueError as exc:
            raise ValueError(f"{key.upper()}: {exc}") from exc
        result[key] = value
    return result

# Connection flood monitoring (P2P/torrent detection)
# 600 triggers false positives on peers whose OS downloads updates over P2P
# (Windows Delivery Optimization opens ~500-800 connections), so the bar
# sits above that range at 900.
CONN_WARN_THRESHOLD = 900    # simultaneous connections per peer that trigger a warning
CONN_WARN_COOLDOWN = 3600    # min seconds between two recorded warnings for the same peer
CONN_WARN_MAX_EVENTS = 5     # how many recent warnings are kept per peer
# Conntrack entries outlive the VPN session by hours/days (TCP ESTABLISHED
# timeout), so a peer that disconnected keeps "owning" its old flows in the
# table. Counts are only trusted for peers whose handshake is fresh.
CONN_LIVE_HANDSHAKE_SECONDS = 300


# ----- clientsTable mutation serialization -----
# Every mutating op does read-table -> modify -> save-table. Uvicorn serves
# requests concurrently (blocking manager calls run in a thread pool), and
# the prefetched batch cache can hand out a table snapshot taken seconds
# earlier. Two overlapping ops then overwrite each other: the last save
# wins with a stale snapshot, silently dropping rows added by the other op.
# A dropped row resurfaces as a synthesized 'External (native app)' entry
# (the config carries no names), which is how peer names were lost. The
# lock is keyed by server host + container so unrelated servers/instances
# never block each other.
_TABLE_LOCKS = {}
_TABLE_LOCKS_GUARD = threading.Lock()
_TABLE_WRITE_STATE = threading.local()


def _clients_table_lock(host, container_name):
    with _TABLE_LOCKS_GUARD:
        return _TABLE_LOCKS.setdefault((host, container_name), threading.Lock())


def _serialized_table_write(method):
    """Hold the per-container table lock for the whole read-modify-write."""
    @functools.wraps(method)
    def wrapper(self, protocol_type, *args, **kwargs):
        host = getattr(self.ssh, 'host', '') or 'unknown'
        container = self._container_name(protocol_type)
        with _clients_table_lock(host, container):
            previous = getattr(_TABLE_WRITE_STATE, 'target', None)
            _TABLE_WRITE_STATE.target = (host, container)
            try:
                return method(self, protocol_type, *args, **kwargs)
            finally:
                _TABLE_WRITE_STATE.target = previous
    return wrapper


def generate_wg_keypair():
    """Generate a WireGuard X25519 keypair (private, public) as base64 strings."""
    private_key = X25519PrivateKey.generate()
    private_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption()
    )
    public_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )
    return b64encode(private_bytes).decode(), b64encode(public_bytes).decode()


def generate_psk():
    """Generate a WireGuard preshared key."""
    return b64encode(secrets.token_bytes(32)).decode()


def _param_max(value):
    """Largest value a parameter can take, for plain numbers and "min-max" ranges.

    Returns 0 for anything unparseable so a malformed config degrades into
    "assume no overhead" instead of raising while generating a client config.
    """
    text = str(value or '').strip()
    if not text:
        return 0
    try:
        return max(int(part) for part in text.split('-') if part.strip())
    except ValueError:
        return 0


def transport_overhead(awg_params):
    """Bytes added to every data packet on top of the client payload."""
    params = awg_params or {}
    return (WG_TRANSPORT_OVERHEAD
            + _param_max(params.get('transport_packet_junk_size'))
            + _param_max(params.get('content_padding_addition')))


def warp_peer_allowed_ips(warp_ctx):
    """Client ``AllowedIPs`` for a warp-linked instance.

    Both default routes are advertised by default: AmneziaVPN treats
    AllowedIPs without ``::/0`` as a non-full-tunnel server and disables split
    tunneling in the UI (#158/#193). A warp budget below 1280 cannot carry
    IPv6 at all (RFC 8200) and strict clients refuse such a config, so that
    case asks for IPv4 only instead of advertising a route that cannot work.
    """
    if warp_ctx and warp_ctx.get('active'):
        try:
            budget = int(warp_ctx.get('client_mtu') or 0)
        except (TypeError, ValueError):
            budget = 0
        if 0 < budget < MIN_CLIENT_MTU:
            return '0.0.0.0/0'
    return '0.0.0.0/0, ::/0'


def warp_fix_saved_config(config_text, warp_ctx):
    """Bring a saved customConfig in line with an active WARP budget.

    Saved configs are returned verbatim by ``get_client_config``, so clients
    linked under the old 1220 cap would keep handing out a config that
    Windows/Apple refuse to import even after the cap was corrected. The
    stored text stays untouched; only the served copy is normalized.
    """
    if not (warp_ctx and warp_ctx.get('active')):
        return config_text
    try:
        budget = int(warp_ctx.get('client_mtu') or 0)
    except (TypeError, ValueError):
        return config_text
    if not budget:
        return config_text
    # Saved configs may be CRLF (they are stored verbatim); Python's `$` in
    # MULTILINE mode stops before `\n`, leaving `\r` in the matched line.
    crlf = '\r\n' in config_text
    text = config_text.replace('\r\n', '\n').replace('\r', '\n')
    fixed = re.sub(r'(?m)^[ \t]*MTU[ \t]*=[ \t]*\d+[ \t]*$',
                   'MTU = %d' % budget, text)
    if 0 < budget < MIN_CLIENT_MTU:
        # Only the panel's own full-tunnel line is safe to narrow; a manually
        # edited AllowedIPs list must stay as the operator wrote it.
        fixed = re.sub(
            r'(?m)^([ \t]*AllowedIPs[ \t]*=[ \t]*)0\.0\.0\.0/0[ \t]*,[ \t]*::/0[ \t]*$',
            r'\g<1>0.0.0.0/0', fixed)
    return fixed.replace('\n', '\r\n') if crlf else fixed


class MTUBudgetError(RuntimeError):
    """Известный линк не несёт минимальный MTU: конфиг писать нельзя.

    ``code`` - стабильный идентификатор для UI/i18n, ``budget`` - исходный
    словарь бюджета (link/overhead/deficit) для отчёта. Текст сообщения
    английский, как у остальных ошибок менеджеров; подробности и подсказка
    остаются в самом сообщении.
    """

    code = 'mtu_unfeasible'

    def __init__(self, budget):
        budget = budget if isinstance(budget, dict) else {}
        self.budget = dict(budget)
        link = budget.get('link', 'unknown')
        overhead = budget.get('overhead', 'unknown')
        deficit = budget.get('deficit', 'unknown')
        super().__init__(
            f'MTU budget is unfeasible: link={link} overhead={overhead} '
            f'deficit={deficit}; the link cannot carry the {MIN_CLIENT_MTU}-byte '
            'IPv6 floor. Lower ContentPaddingAddition or '
            'TransportPacketJunkSize (S4), or use a link with a larger MTU.')


def mtu_or_fail(budget):
    """Вернуть конкретный MTU или отказаться писать конфиг.

    Все места, которые подставляют бюджет в ``MTU = ...`` или передают его в
    контейнер, обязаны идти через этот helper: ``None`` из unfeasible-бюджета
    иначе превращается в строку ``MTU = None``.
    """
    if not isinstance(budget, dict):
        raise MTUBudgetError({})
    if budget.get('feasible') is False or budget.get('mtu') is None:
        raise MTUBudgetError(budget)
    try:
        return int(budget['mtu'])
    except (TypeError, ValueError, OverflowError):
        raise MTUBudgetError(budget)


def _link_budget(link_mtu):
    """Реальный MTU канала и признак, что путь действительно известен.

    ``None``, bool, неразбираемое значение, inf/NaN и любой неположительный
    MTU означают неизвестный путь: для обратной совместимости арифметика
    по-прежнему берёт DEFAULT_LINK_MTU, но результат нельзя объявлять
    unfeasible - сравнивать не с чем, и новая установка не должна
    блокироваться на догадке. bool отсекается отдельно: True — это int(1),
    и без проверки он прошёл бы за линк в один байт. Верхнего потолка здесь
    нет: jumbo-линк должен оставаться валидным вводом.
    """
    if link_mtu is None or isinstance(link_mtu, bool):
        return DEFAULT_LINK_MTU, False
    try:
        if isinstance(link_mtu, float) and not math.isfinite(link_mtu):
            return DEFAULT_LINK_MTU, False
        budget = int(link_mtu)
    except (TypeError, ValueError, OverflowError):
        return DEFAULT_LINK_MTU, False
    if budget <= 0:
        return DEFAULT_LINK_MTU, False
    return budget, True


def _mtu_suggestions(overhead, room):
    """Что подкрутить, если линк не несёт минимальный MTU.

    Единственная часть overhead под контролем панели - служебные байты AWG:
    заголовки WG/IP/UDP (60) и пол IPv6 (1280) фиксированы, поэтому не
    влезающей установке остаётся снижать S4 или ContentPaddingAddition.
    """
    return [
        f'overhead {overhead} leaves only {room} of the link',
        'lower ContentPaddingAddition and/or TransportPacketJunkSize (S4)',
    ]


def _mtu_budget(overhead, link, known, cap=None, align=1):
    """Структурированный бюджет MTU, общий для клиентской и транзитной формул.

    На входе ``link`` - реальный MTU канала; в результате ``mtu`` - значение
    формулы (транзитный потолок или клиентский бюджет), а не измеренный
    путь. Вызывающий, увидев ``feasible=False``, обязан отказаться писать
    конфиг, а не молча зажимать значение до пола: старый ``max(MIN_CLIENT_MTU,
    ...)`` прятал переполнение и давал туннель, который падал только на самых
    крупных пакетах («подключается, объёмная передача встаёт»).

    Модель намеренно консервативная: она резервирует худший пакет, а не
    каждый. По README upstream amneziawg-go у transport-пакетов трейлер - нули
    внутри шифрованного payload, а при заданном ContentPaddingAddition
    приоритет у него, поэтому именно добавка раздувает самый большой пакет.
    """
    raw = link - overhead
    if known and raw < MIN_CLIENT_MTU:
        return {
            'feasible': False,
            'mtu': None,
            'link': link,
            'link_known': True,
            'overhead': overhead,
            'deficit': MIN_CLIENT_MTU - raw,
            'suggestions': _mtu_suggestions(overhead, raw),
        }
    room = raw // align * align
    if cap is not None:
        room = min(cap, room)
    if not known:
        # Путь неизвестен: держим значение не ниже пола IPv6, чтобы строгий
        # клиент не отказался импортировать конфиг.
        room = max(MIN_CLIENT_MTU, room)
    return {
        'feasible': True,
        'mtu': room,
        'link': link,
        'link_known': known,
        'overhead': overhead,
        'deficit': 0,
        'suggestions': [],
    }


def safe_client_mtu(awg_params, link_mtu=None):
    """Largest client MTU whose worst-case data packet still fits the link.

    ``link_mtu`` - необязательный реальный MTU аплинка сервера. Если он не
    задан, берётся исторических 1500, но путь считается неизвестным: ответ
    остаётся консервативным и никогда не объявляется unfeasible.

    ContentPaddingAddition is a range, so the oversized packets are only the
    ones that happen to draw its upper end: the tunnel looks healthy, small
    requests succeed, and bulk transfers stall. Sizing against the maximum is
    what keeps that from happening.
    """
    link, known = _link_budget(link_mtu)
    return _mtu_budget(transport_overhead(awg_params), link, known)


def generate_awg_params(use_ranges=False, awg3=False, i1_domain=None,
                        i1_pool=None):
    """Generate random AWG obfuscation parameters.
    
    For AWG 2.0 (use_ranges=True): generates H1-H4 as non-overlapping
    ranges (min-max) for dynamic packet signature. Each packet gets a
    random value from its range, defeating static DPI signatures.
    For legacy AWG (use_ranges=False): generates fixed single H values.
    For AWG 3.1 (awg3=True): additionally generates header protection key,
    content padding and randomized protocol timings.
    Non-legacy protocols also get the default special junk packet (I1).
    """
    import random

    # Official amneziawg-go README: "Jc: int, recommended range is 4-12".
    # The native AmneziaVPN installer picks 4-6; stay within the documented
    # band so fresh instances do not fall below the recommended floor.
    jc = random.randint(4, 12)
    jmin = random.randint(5, 20)
    jmax = random.randint(jmin + 10, jmin + 50)
    # AWG 3.1 enables header protection, which puts a floor under the junk sizes.
    s_min = AWG3_MIN_JUNK_SIZE if awg3 else 10
    if awg3:
        # Официальная документация AmneziaWG: при включённом RandomTrailers
        # рекомендуется одинаковый размер для всех четырёх S (S1 = S2 = S3 = S4).
        # Если размеры разные, пакет, добитый до одного из них, можно принять за
        # пакет другого типа и неверно классифицировать. Один скаляр на все
        # четыре поля применяется только к новым инсталляциям: уже сохранённые
        # параметры инстансов не переписываются.
        s1 = s2 = s3 = s4 = random.randint(s_min, 50)
    else:
        s1 = random.randint(s_min, 50)
        s2 = random.randint(s_min, 50)
        s3 = random.randint(s_min, 50)
        s4 = random.randint(s_min, 50)

    if use_ranges:
        # AWG 2.0: H1-H4 as non-overlapping ranges (min-max)
        # Split [1B, 4.29B] into 4 equal zones, pick random sub-range in each
        # Guarantees no intersections between H1-H4 per AWG 2.0 spec
        def make_ranges(total_min=1000000000, total_max=4294967295):
            zone_size = (total_max - total_min) // 4
            result = []
            for i in range(4):
                z_start = total_min + i * zone_size
                z_end = z_start + zone_size - 1
                padding = min(100000, zone_size // 4)
                a = random.randint(z_start + padding, z_end - padding)
                b = random.randint(a + 1, z_end)
                result.append(f"{a}-{b}")
            return result
        
        h1, h2, h3, h4 = make_ranges()
    elif awg3:
        # AWG 3.1: the official docs prescribe the compatibility values
        # 1,2,3,4 when HeaderProtection is enabled - the custom-header
        # mechanism is OFF then and Header Protection (ChaCha20 with the
        # random per-server HeaderProtectionKey) hides the message type.
        # This is exactly what the native AmneziaVPN client generates.
        # Ranged H1-H4 with RandomTrailers=on are actively harmful:
        # transport packets get misclassified as handshakes and die at
        # CheckMAC1 (amneziawg-go#186, kernel-module#226).
        h1, h2, h3, h4 = '1', '2', '3', '4'
    else:
        h1 = str(random.randint(100000000, 4294967295))
        h2 = str(random.randint(100000000, 4294967295))
        h3 = str(random.randint(100000000, 4294967295))
        h4 = str(random.randint(100000000, 4294967295))

    params = {
        'junk_packet_count': str(jc),
        'junk_packet_min_size': str(jmin),
        'junk_packet_max_size': str(jmax),
        'init_packet_junk_size': str(s1),
        'response_packet_junk_size': str(s2),
        'cookie_reply_packet_junk_size': str(s3),
        'transport_packet_junk_size': str(s4),
        'init_packet_magic_header': h1,
        'response_packet_magic_header': h2,
        'underload_packet_magic_header': h3,
        'transport_packet_magic_header': h4,
    }

    if use_ranges or awg3:
        # Each instance gets its own packet. The desktop client's default
        # (a DNS answer for icloud.com with an address from Yandex) is shared
        # by every deployment, so keeping it makes the first packet of a
        # session a global signature. i1_domain narrows the choice; without
        # one a known domain is picked at random.
        params['i1'] = generate_i1(i1_domain, i1_pool)

    if awg3:
        # Ranges are "min-max" (u16_range_from_string in amneziawg-tools).
        # reject_after_time must stay above rekey_after_time, otherwise a
        # session is dropped before the rekey window opens.
        rekey_after = random.randint(100, 130)
        reject_after = random.randint(rekey_after + 40, rekey_after + 70)
        keepalive = random.randint(8, 12)
        rekey_timeout = random.randint(4, 6)
        attempts = random.randint(15, 20)
        padding_min = random.randint(8, 24)

        params.update({
            'header_protection_key': generate_psk(),
            'content_padding_addition': f"{padding_min}-{padding_min + random.randint(24, 48)}",
            'rekey_after_time': f"{rekey_after}-{rekey_after + random.randint(10, 40)}",
            'rekey_timeout': f"{rekey_timeout}-{rekey_timeout + random.randint(1, 3)}",
            'reject_after_time': f"{reject_after}-{reject_after + random.randint(10, 30)}",
            'keepalive_timeout': f"{keepalive}-{keepalive + random.randint(2, 6)}",
            'max_handshake_attempts': f"{attempts}-{attempts + random.randint(2, 6)}",
            'random_trailers': 'on',
            'disable_cookies': 'on',
        })

    return params


def is_awg31_params(params):
    """Whether a transit param dict carries the AWG 3.1 header-protection set."""
    return bool((params or {}).get('header_protection_key'))


def transit_param_lines(params):
    """Obfuscation lines of a transit config.

    Both ends render from the very same dict: the entry copies it from the exit
    node record, so header protection keys, padding and timings always match.
    2.0 links carry TRANSIT_PARAM_KEYS only - S3/S4 pad every transport packet
    and are left out of that hop; a 3.1 link needs them to satisfy the
    header-protection floor, so they come back with the rest of that set.
    """
    params = params or {}
    keys = TRANSIT_PARAM_KEYS
    if is_awg31_params(params):
        keys = keys + TRANSIT_AWG3_PARAM_KEYS
    return ''.join(
        f"{config_key} = {params[param_key]}\n"
        for param_key, config_key in keys
        if params.get(param_key)
    )


def transit_param_names():
    """Config keys that belong to the obfuscation block (plus MTU)."""
    names = {config_key.lower() for _, config_key in
             TRANSIT_PARAM_KEYS + TRANSIT_AWG3_PARAM_KEYS}
    names.add('mtu')
    return names


def rewrite_transit_conf(text, awg_params):
    """Replace the obfuscation block and MTU of a transit config in place.

    Everything else - the private key, Address, ListenPort, Table, the
    ``# ProtocolVersion`` marker and every ``[Peer]`` section with its
    PresharedKey - is copied through untouched. Used to switch an already
    configured link between the 3.1 and 2.0 parameter sets: regenerating the
    file from scratch would rotate the key pair and drop the peers.
    """
    names = transit_param_names()
    version = '3.1' if is_awg31_params(awg_params) else (
        '2.0' if awg_params else 'wireguard')
    block = transit_param_lines(awg_params)
    # Unfeasible-бюджет обязан остановить перезапись до того, как в конфиг
    # попадёт строка "MTU = None".
    mtu = mtu_or_fail(transit_mtu(awg_params))
    out, in_interface, inserted = [], False, False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith('['):
            in_interface = stripped == '[Interface]'
            out.append(line)
            continue
        if not in_interface:
            out.append(line)
            continue
        if not stripped:
            out.append(line)
            continue
        if stripped.startswith('#'):
            if stripped.lower().startswith('# protocolversion'):
                out.append(f'# ProtocolVersion = {version}')
            else:
                out.append(line)
            continue
        name = stripped.split('=', 1)[0].strip().lower()
        if name in names:
            continue
        out.append(line)
        if name == 'address' and not inserted:
            out.append(f'MTU = {mtu}')
            if block:
                out.extend(block.rstrip('\n').splitlines())
            inserted = True
    if not inserted:
        raise RuntimeError('exit link config has no Address line')
    return '\n'.join(out) + '\n'


def transit_mtu(params, link_mtu=None):
    """MTU exit0, который ещё несёт overhead обфускации транзита.

    Контракт тот же, что у safe_client_mtu: считать по *максимуму*
    ContentPaddingAddition/S4, по реальному MTU аплинка когда он известен, и
    держать исторический потолок 1420. Overhead транзита считается только по
    его собственному набору параметров (S4=12, CPA 8-24 для 3.1) и никогда не
    смешивается с клиентским бюджетом. ``link_mtu`` - реальный MTU аплинка,
    а возвращённый ``mtu`` - готовый потолок транзитного туннеля.
    """
    link, known = _link_budget(link_mtu)
    return _mtu_budget(transport_overhead(params), link, known,
                       cap=EXIT_MTU, align=8)


def generate_transit_params(awg3=False):
    """Obfuscation parameters of an exit-node transit link.

    `awg3` produces the full 3.1 set: header protection, narrow content
    padding, the fixed H1-H4 compatibility values, S3/S4 at the module floor
    and the desktop client's special junk packet (I1).
    """
    if not awg3:
        wanted = {param_key for param_key, _ in TRANSIT_PARAM_KEYS}
        return {k: v for k, v in generate_awg_params(use_ranges=False).items()
                if k in wanted}

    wanted = {param_key for param_key, _ in
              TRANSIT_PARAM_KEYS + TRANSIT_AWG3_PARAM_KEYS}
    params = generate_awg_params(awg3=True)
    params.setdefault('i1', AWG_DEFAULT_I1)
    # HeaderProtectionKey needs S1-S4 >= 12; S3/S4 are the ones a 2.0 link
    # leaves out, so pin them to the floor instead of the random 12-50.
    params['cookie_reply_packet_junk_size'] = str(AWG3_MIN_JUNK_SIZE)
    params['transport_packet_junk_size'] = str(AWG3_MIN_JUNK_SIZE)
    params['content_padding_addition'] = TRANSIT_AWG3_PADDING
    return {k: v for k, v in params.items() if k in wanted}


# ----- start.sh delivery -----
# `docker cp` keeps the mode of the source file, and the entrypoint is
# ["dumb-init", "/opt/amnezia/start.sh"]. A script that lands as 0644 cannot
# be executed: the container dies with 'Permission denied' (exit 2) and
# Docker restarts it forever. `docker exec chmod` cannot repair it - the
# container is already down, which is exactly when it is needed. The fixes
# below therefore work on the host copy, which docker accepts for stopped
# containers too.
START_SCRIPT_PATH = '/opt/amnezia/start.sh'


def start_script_mode(ssh, container, path=START_SCRIPT_PATH):
    """Permission bits of the in-container script, or None when unreadable."""
    token = os.urandom(6).hex()
    tmp = f'/tmp/amnezia-start-mode-{token}.sh'
    try:
        _out, _err, code = ssh.run_sudo_command(
            f'docker cp {shlex.quote(container)}:{shlex.quote(path)} '
            f'{shlex.quote(tmp)}')
        if code != 0:
            return None
        out, _err, code = ssh.run_sudo_command(f'stat -c %a {shlex.quote(tmp)}')
        if code != 0:
            return None
    finally:
        ssh.run_sudo_command(f'rm -f {shlex.quote(tmp)}')
    try:
        return int((out or '').strip().splitlines()[-1], 8)
    except (IndexError, ValueError):
        return None


def ensure_start_script_executable(ssh, container, path=START_SCRIPT_PATH):
    """Restore the executable bit on the entrypoint script.

    Returns (ok, detail). Repairing needs a round trip through the host:
    the container may be stopped, so neither `docker exec` nor a bind-path
    chmod is available.
    """
    token = os.urandom(6).hex()
    tmp = f'/tmp/amnezia-start-fix-{token}.sh'
    try:
        _out, err, code = ssh.run_sudo_command(
            f'docker cp {shlex.quote(container)}:{shlex.quote(path)} '
            f'{shlex.quote(tmp)}')
        if code != 0:
            return False, (err or 'cannot read the script').strip()
        _out, err, code = ssh.run_sudo_command(f'chmod 755 {shlex.quote(tmp)}')
        if code != 0:
            return False, (err or 'cannot chmod the script copy').strip()
        _out, err, code = ssh.run_sudo_command(
            f'docker cp {shlex.quote(tmp)} '
            f'{shlex.quote(container)}:{shlex.quote(path)}')
        if code != 0:
            return False, (err or 'cannot write the script back').strip()
    finally:
        ssh.run_sudo_command(f'rm -f {shlex.quote(tmp)}')
    mode = start_script_mode(ssh, container, path)
    if mode is None:
        return False, 'script mode unreadable after repair'
    return bool(mode & 0o111), f'mode {mode:o}'


class AWGManager:
    """Manages AmneziaWG protocol installation and client management."""

    # Protocol types
    AWG = 'awg'          # New AWG (awg-go based, uses awg/awg-quick)
    AWG_LEGACY = 'awg_legacy'  # Legacy AWG (uses wg/wg-quick)
    AWG2 = 'awg2'        # AmneziaWG 2.0 (separate container amnezia-awg2)
    AWG3 = 'awg3'        # AmneziaWG 3.1 (separate container amnezia-awg3)

    def __init__(self, ssh_manager):
        self.ssh = ssh_manager
        # Short-lived caches: a single UI refresh asks for the same config
        # path/content several times; each call is a separate SSH command.
        # 10s TTL keeps edits visible while collapsing duplicates.
        self._config_path_cache = {}   # protocol_type -> (ts, path)
        self._server_config_cache = {} # protocol_type -> (ts, content)
        self._CACHE_TTL = 10

    def _base_protocol(self, protocol_type):
        """Return base protocol for instance keys like awg__2."""
        return str(protocol_type or self.AWG).split('__', 1)[0]

    def _instance_index(self, protocol_type):
        parts = str(protocol_type or '').split('__', 1)
        if len(parts) == 2:
            try:
                return max(1, int(parts[1]))
            except ValueError:
                return 1
        return 1

    def _container_name(self, protocol_type):
        """Get Docker container name for protocol type/instance.
        First instances keep legacy names; additional instances get -N suffix.
        """
        base = self._base_protocol(protocol_type)
        idx = self._instance_index(protocol_type)
        if base == self.AWG_LEGACY:
            name = 'amnezia-awg-legacy'
        elif base == self.AWG2:
            name = 'amnezia-awg2'
        elif base == self.AWG3:
            name = 'amnezia-awg3'
        else:
            name = 'amnezia-awg'
        return name if idx <= 1 else f'{name}-{idx}'

    def _config_path(self, protocol_type):
        """Get server config path inside container."""
        if self._base_protocol(protocol_type) == self.AWG_LEGACY:
            return '/opt/amnezia/awg/wg0.conf'
        # Both AWG and AWG2 use awg0.conf
        return '/opt/amnezia/awg/awg0.conf'

    def _config_path_candidates(self, protocol_type):
        """Return possible config paths, ordered by the expected path first."""
        expected = self._config_path(protocol_type)
        fallback = '/opt/amnezia/awg/awg0.conf' if self._base_protocol(protocol_type) == self.AWG_LEGACY else '/opt/amnezia/awg/wg0.conf'
        return [expected, fallback]

    def _resolve_config_path(self, protocol_type):
        """Resolve the real config path in existing containers.

        AWG Legacy should use wg0.conf, but some older or manually modified
        installations may have a different file name. Resolve the existing file
        instead of requiring users to create symlinks inside the container.
        """
        container_name = self._container_name(protocol_type)
        cached = self._config_path_cache.get(protocol_type)
        if cached and time.time() - cached[0] < self._CACHE_TTL:
            return cached[1]
        candidates = self._config_path_candidates(protocol_type)
        paths = ' '.join(candidates)
        script = f'for p in {paths}; do if [ -f "$p" ]; then echo "$p"; exit 0; fi; done; exit 1'
        out, _, code = self.ssh.run_sudo_command(
            f"docker exec -i {container_name} sh -c '{script}'"
        )
        result = out.strip().splitlines()[0] if code == 0 and out.strip() else self._config_path(protocol_type)
        self._config_path_cache[protocol_type] = (time.time(), result)
        return result

    def _wg_binary(self, protocol_type):
        """Get the wireguard binary name."""
        if self._base_protocol(protocol_type) == self.AWG_LEGACY:
            return 'wg'
        # AWG and AWG2 both use 'awg' binary
        return 'awg'


    def _quick_binary(self, protocol_type):
        """Get the wireguard-quick binary name."""
        if self._base_protocol(protocol_type) == self.AWG_LEGACY:
            return 'wg-quick'
        # AWG and AWG2 both use 'awg-quick'
        return 'awg-quick'


    def _interface_name(self, protocol_type, config_path=None):
        """Get the interface name."""
        if config_path:
            return os.path.splitext(os.path.basename(config_path))[0]
        if self._base_protocol(protocol_type) == self.AWG_LEGACY:
            return 'wg0'
        # AWG and AWG2 both use 'awg0' interface
        return 'awg0'

    def _docker_image(self, protocol_type):
        """Get Docker image for protocol type."""
        if self._base_protocol(protocol_type) in (self.AWG, self.AWG2, self.AWG3):
            return 'amneziavpn/amneziawg-go:latest'
        return 'amneziavpn/amnezia-wg:latest'

    def _clients_table_path(self):
        """Path to the clients table file inside container."""
        return '/opt/amnezia/awg/clientsTable'

    def _used_subnet_indexes(self, exclude=None):
        """Subnet indexes (N of 10.8.N.0/24) taken by the awg/wireguard
        containers on this host. `exclude` skips one container name, so a
        switch can compare an instance with its neighbours only. Best effort:
        on any SSH failure returns an empty set."""
        skip = ''
        if exclude:
            safe = re.sub(r'[^A-Za-z0-9_.-]', '', exclude)
            skip = f"[ \"$c\" = \"{safe}\" ] && continue; "
        cmd = (
            "for c in $(docker ps -a --format '{{.Names}}' "
            "| grep -E '^amnezia-(awg|wireguard)'); do "
            f"{skip}"
            "docker exec \"$c\" sh -c "
            "'grep -h -m1 \"^Address\" "
            "/opt/amnezia/awg/awg0.conf /opt/amnezia/awg/wg0.conf "
            "/opt/amnezia/wireguard/wg0.conf 2>/dev/null' 2>/dev/null; "
            "done"
        )
        out, _, code = self.ssh.run_sudo_command(cmd, timeout=60)
        if code != 0 or not out:
            return set()
        return parse_subnet_indexes(out.splitlines())

    def _config_exists(self, protocol_type):
        container_name = self._container_name(protocol_type)
        config_path = self._config_path(protocol_type)
        _, _, code = self.ssh.run_sudo_command(
            f"docker exec -i {container_name} test -f {config_path}")
        return code == 0

    def _get_subnet_ip(self, protocol_type):
        """Get the subnet IP (gateway) from server config, or fallback to default."""
        try:
            config = self._get_server_config(protocol_type)
            for line in config.split('\n'):
                if line.startswith('Address'):
                    # Take the first (IPv4) part of a possibly dual-stack Address line
                    addr = line.split('=')[1].strip().split(',')[0].strip()
                    ip = addr.split('/')[0]
                    return ip
        except Exception:
            pass
        return AWG_DEFAULTS['subnet_ip']

    def _get_subnet_cidr(self, protocol_type):
        """Get the subnet CIDR from server config, or fallback to default."""
        try:
            config = self._get_server_config(protocol_type)
            for line in config.split('\n'):
                if line.startswith('Address'):
                    # Take the first (IPv4) part of a possibly dual-stack Address line
                    addr = line.split('=')[1].strip().split(',')[0].strip()
                    if '/' in addr:
                        return addr.split('/')[1]
        except Exception:
            pass
        return AWG_DEFAULTS['subnet_cidr']

    def _get_subnet_base(self, protocol_type):
        """Get the subnet network address (e.g. 172.16.21.0) from server config."""
        subnet_ip = self._get_subnet_ip(protocol_type)
        cidr = int(self._get_subnet_cidr(protocol_type))
        parts = list(map(int, subnet_ip.split('.')))
        mask = (0xFFFFFFFF << (32 - cidr)) & 0xFFFFFFFF
        network = struct.pack('!I', (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3])
        net_int = struct.unpack('!I', network)[0] & mask
        net_parts = [(net_int >> 24) & 0xFF, (net_int >> 16) & 0xFF, (net_int >> 8) & 0xFF, net_int & 0xFF]
        return '.'.join(map(str, net_parts))

    def _get_subnet_ipv6_ip(self, protocol_type):
        """Get the IPv6 gateway from server config, or '' if the tunnel is IPv4-only."""
        try:
            config = self._get_server_config(protocol_type)
            for line in config.split('\n'):
                line = line.strip()
                if line.startswith('Address'):
                    addr = line.split('=', 1)[1]
                    for part in addr.split(','):
                        part = part.strip()
                        if ':' in part:
                            return part.split('/')[0]
        except Exception:
            pass
        return ''

    def _get_client_ipv6(self, protocol_type, client_ip):
        """Derive a client's IPv6 address from its IPv4 address.

        The last hextet mirrors the IPv4 last octet (in hex), so every client
        with 10.8.1.N deterministically gets <prefix>::<hex(N)>. Returns ''
        when the server tunnel has no IPv6 gateway configured.
        """
        return self._derive_client_ipv6(protocol_type, client_ip, self._get_subnet_ipv6_ip(protocol_type))

    @staticmethod
    def _derive_client_ipv6(protocol_type, client_ip, gateway):
        if not gateway:
            return ''
        try:
            octet = int(client_ip.split('.')[3])
        except (ValueError, IndexError, AttributeError):
            logger.warning("Cannot derive IPv6 for client %r on %s", client_ip, protocol_type)
            return ''
        prefix = gateway.rsplit(':', 1)[0] + ':'
        return f"{prefix}{octet:x}"

    def _detect_server_ipv6(self, protocol_type=None, preference=None):
        """Decide whether the tunnel should be dual-stack.

        An explicit server preference (True/False) wins; otherwise the
        AWG_IPV6 environment variable forces the answer ("off" / "on"), and
        in the default "auto" mode the server is probed.

        Auto-detection requires IPv6 to work end-to-end: a global address on
        the host *and* a default IPv6 route inside the protocol container.
        Docker networks are IPv4-only unless the daemon is explicitly
        configured for IPv6, so checking the host alone can enable a
        dual-stack tunnel whose NAT66 has nowhere to forward. Clients then
        receive an IPv6 address, an IPv6 DNS server and ::/0 with no route
        out, which blackholes traffic on IPv6-preferring clients (notably
        macOS) even though the host's own IPv6 is fine.
        """
        # The environment override is an operator decision: it wins over the
        # panel preference, because the host may forbid IPv6 outright.
        mode = os.environ.get(AWG_IPV6_ENV, 'auto').strip().lower()
        if mode not in IPV6_FORCE_OFF and mode not in IPV6_FORCE_ON:
            if preference is True:
                logger.info("Server preference forces a dual-stack tunnel")
                return True
            if preference is False:
                logger.info("Server preference keeps the tunnel IPv4-only")
                return False
        if mode in IPV6_FORCE_OFF:
            logger.info("%s=%s, keeping the tunnel IPv4-only", AWG_IPV6_ENV, mode)
            return False
        if mode in IPV6_FORCE_ON:
            logger.info("%s=%s, forcing a dual-stack tunnel", AWG_IPV6_ENV, mode)
            return True

        out, _, _ = self.ssh.run_sudo_command("ip -6 route show default 2>/dev/null")
        if not out.strip():
            out, _, _ = self.ssh.run_sudo_command("ip -6 addr show scope global 2>/dev/null")
            if not out.strip():
                return False

        if protocol_type is None:
            return True

        container_name = self._container_name(protocol_type)
        out, _, _ = self.ssh.run_sudo_command(
            f"docker exec {container_name} ip -6 route show default 2>/dev/null"
        )
        if out.strip():
            return True

        logger.info(
            "Host has IPv6 but container %s has no IPv6 default route "
            "(Docker IPv6 is disabled), keeping the tunnel IPv4-only",
            container_name,
        )
        return False

    # --- IPv6 status and control -----------------------------------------

    def _host_ipv6_info(self):
        """Global addresses, default route and the system IPv6 switch.

        Все пять host-проб идут одним SSH-вызовом: на host-b каждая лишняя
        команда стоила ~0.2-0.4 с, а /ip-status вызывается на каждой загрузке
        страницы и раз в минуту поллингом.
        """
        marker = '@@HOST6_' + uuid.uuid4().hex + '@@'
        script = (
            'p="' + marker + '"; '
            'ip -6 route get 2606:4700::1111 2>/dev/null; echo "$p!V6ROUTE $?"; '
            'ip -6 route show default 2>/dev/null; echo "$p!V6DEF $?"; '
            'ip route get 1.1.1.1 2>/dev/null | head -1; echo "$p!V4ROUTE $?"; '
            'cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null; echo "$p!SYSCTL $?"; '
            'grep -q ipv6.disable=1 /proc/cmdline 2>/dev/null && echo yes; echo "$p!CMDLINE $?"'
        )
        out, _err, code = self._run_script(script, timeout=30)
        sections, codes = _parse_marked_output(out, marker)
        v6route = sections.get('V6ROUTE', '')
        match = re.search(r'src\s+([0-9a-fA-F:]+)', v6route)
        address = match.group(1) if match else ''
        if address.lower().startswith(('fc', 'fd', 'fe80')):
            address = ''
        dev = re.search(r'dev\s+(\S+)', v6route)
        if dev and re.match(r'^(docker|br-|veth|tun|awg|amn0)', dev.group(1)):
            # A container bridge address is not the host's own IPv6.
            address = ''
        route = sections.get('V6DEF', '')
        ipv4 = sections.get('V4ROUTE', '')
        sysctl = sections.get('SYSCTL', '')
        cmdline = sections.get('CMDLINE', '')
        # A host without IPv6 still answers `ip -6 route show default` with
        # exit code 0 and empty output. A failed composite command means the
        # SSH command itself failed, so the status is unknown, not absent.
        readable = (code == 0
                    or codes.get('V6DEF') == 0
                    or codes.get('V4ROUTE') == 0)
        m4 = re.search(r'src\s+(\d+\.\d+\.\d+\.\d+)', ipv4 or '')
        disabled = ((sysctl or '').strip() == '1'
                    or (cmdline or '').strip() == 'yes')
        return {'address': address, 'ipv4': m4.group(1) if m4 else '',
                'default_route': bool((route or '').strip()),
                'disabled_by_sysctl': disabled,
                'readable': readable}

    def _docker_ipv6_info(self):
        """IPv6 state of the Docker daemon and the default bridge."""
        info = {'installed': False, 'ipv6_enabled': False,
                'bridge_ipv6': False, 'daemon_json_present': False,
                'restart_required': False, 'ip6tables_ok': True,
                'flags_conflict': False, 'version_ok': False}
        # `command` is a shell builtin and sudo would try to exec it directly,
        # so the availability probe stays its own `sh -c` command.
        out, _, _ = self.ssh.run_sudo_command(
            "sh -c 'command -v docker' >/dev/null 2>&1 && echo yes")
        info['installed'] = (out or '').strip() == 'yes'
        if not info['installed']:
            return info
        # Остальные шесть проб — одним вызовом: раньше это были шесть
        # отдельных SSH-кругов на каждый /ip-status.
        marker = '@@DOCKER6_' + uuid.uuid4().hex + '@@'
        script = (
            'p="' + marker + '"; '
            'test -f /etc/docker/daemon.json && echo yes; echo "$p!DAEMON $?"; '
            'docker network inspect bridge -f "{{.EnableIPv6}}" 2>/dev/null; echo "$p!BRIDGE $?"; '
            'cat /etc/docker/daemon.json 2>/dev/null; echo "$p!DAEMONJSON $?"; '
            'ip6tables -t nat -L -n >/dev/null 2>&1 && echo yes; echo "$p!IP6T $?"; '
            'docker version >/dev/null 2>&1; echo "$p!VERSION $?"; '
            'systemctl cat docker 2>/dev/null | grep -E -- "--ipv6|--ip6tables" || true; '
            'echo "$p!FLAGS $?"'
        )
        out, _err, _code = self._run_script(script, timeout=30)
        sections, codes = _parse_marked_output(out, marker)
        if not sections:
            # Композитный вызов не ответил: установленный Docker остаётся
            # установленным, остальное неизвестно — значения по умолчанию.
            return info
        info['daemon_json_present'] = sections.get('DAEMON', '').strip() == 'yes'
        info['bridge_ipv6'] = sections.get('BRIDGE', '').strip().lower() == 'true'
        info['ipv6_enabled'] = info['bridge_ipv6']
        # daemon.json читается целиком и разбирается здесь: grep по
        # `"ipv6": true` ломался на экранировании кавычек в композитной
        # команде, а JSON и так обязан быть валидным для Docker.
        wants_ipv6 = False
        raw_daemon = sections.get('DAEMONJSON', '')
        try:
            daemon_conf = json.loads(raw_daemon) if raw_daemon.strip() else {}
        except ValueError:
            daemon_conf = None
        if isinstance(daemon_conf, dict):
            wants_ipv6 = daemon_conf.get('ipv6') is True
        elif raw_daemon:
            wants_ipv6 = bool(re.search(r'"ipv6"\s*:\s*true', raw_daemon, re.I))
        # Restart is pending only when daemon.json asks for IPv6 and the
        # running daemon does not have it yet.
        info['restart_required'] = wants_ipv6 and not info['bridge_ipv6']
        info['ip6tables_ok'] = sections.get('IP6T', '').strip() == 'yes'
        info['version_ok'] = codes.get('VERSION') == 0
        info['flags_conflict'] = bool(sections.get('FLAGS', '').strip())
        return info

    @staticmethod
    def _clients_row_ud(row):
        """Real client data of one clientsTable row.

        Every writer in this codebase stores client fields inside `userData`
        (clientIp, clientIpv6, enabled, psk). Reading them off the row top
        level silently reports zero peers with IPv6 on a live instance, which
        is exactly how a server with IPv6 peers got the orange chip.
        """
        row = row or {}
        ud = row.get('userData')
        if isinstance(ud, dict):
            merged = dict(row)
            merged.pop('userData', None)
            merged.update(ud)
            return merged
        return row

    def _peers_state(self, protocol_type):
        """Peer counters. readable=False when a read failed.

        Counts the union of enabled clientsTable rows and config [Peer]
        sections. Disabled rows are not live peers and must not block the
        zero-peer gate that guards enabling IPv6.
        """
        total, v6 = 0, 0
        try:
            table = self._get_clients_table(protocol_type) or []
            config = self._get_server_config(protocol_type)
        except Exception:
            return 0, 0, False
        if not isinstance(config, str) or not config.strip():
            return 0, 0, False
        try:
            config_peers = self._parse_peers_from_config(protocol_type) or {}
        except Exception:
            return 0, 0, False
        known = set()
        for row in table:
            ud = self._clients_row_ud(row)
            client_id = (row or {}).get('clientId')
            if client_id and ud.get('enabled', True) is not False:
                known.add(client_id)
        total = len(known | set(config_peers))
        for row in table:
            ud = self._clients_row_ud(row)
            if ud.get('enabled', True) is not False and ud.get('clientIpv6'):
                v6 += 1
        return total, v6, True

    def _container_state(self, protocol_type):
        container = self._container_name(protocol_type)
        state_fn = getattr(self.ssh, 'docker_container_state', None)
        st = None
        try:
            st = state_fn(container) if state_fn else None
        except Exception:
            st = None
        if isinstance(st, tuple) and len(st) == 2:
            return bool(st[0] and st[1]), container
        # Snapshot unavailable: ask Docker directly for this container.
        out, _, _ = self.ssh.run_sudo_command(
            "docker inspect -f '{{.State.Running}}' "
            f"{container} 2>/dev/null")
        return (out or '').strip().lower() == 'true', container

    def get_instance_ipv6_state(self, protocol_type, docker_info=None,
                                host_info=None):
        """IPv6 state of one instance, as shown in the panel.

        The config is read exactly once and a read failure is reported as
        `state_unreadable` instead of falling back to the swallowing
        `_get_subnet_ip`/`_get_subnet_ipv6_ip` helpers, which turn a dead
        SSH link into "IPv6 is absent".
        """
        docker_info = docker_info or self._docker_ipv6_info()
        if host_info is None:
            host_info = self._host_ipv6_info()
        running, container = self._container_state(protocol_type)
        # Батч после prefetch_ip_status: disable_ipv6 и exit0.conf уже сняты
        # одним вызовом, отдельных SSH-кругов здесь больше нет.
        entry = self._batch_entry(container)
        capable = False
        if running:
            batched_disable = entry.get('disable_ipv6') if entry else None
            if batched_disable:
                capable = batched_disable.strip() == '0'
            else:
                out, _, _ = self.ssh.run_sudo_command(
                    f"docker exec {container} cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null")
                capable = (out or '').strip() == '0'
        exit_linked = self._exit_linked(protocol_type, entry)
        env_mode = os.environ.get(AWG_IPV6_ENV, 'auto').strip().lower()
        disabled_by_sysctl = bool((host_info or {}).get('disabled_by_sysctl'))

        gateway = ''
        subnet_v4 = None
        try:
            config = self._get_server_config(protocol_type)
            if not isinstance(config, str) or not config.strip():
                raise RuntimeError('empty config')
        except Exception:
            # A stopped container cannot be read with `docker exec`; that is a
            # server_off state, not a broken SSH link. A running container
            # whose config cannot be read is state_unreadable.
            reason = 'state_unreadable' if running else 'server_off'
            return {
                'proto': protocol_type,
                'container': container,
                'subnet_v4': None,
                'subnet_v6': None,
                'peers': None,
                'peers_v6': 0,
                'ipv6_enabled': False,
                'container_running': running,
                'container_ipv6_capable': capable,
                'needs_recreate': False,
                'can_enable': False,
                'can_disable': False,
                'blocked_reason': reason,
                'exit_linked': exit_linked,
            }
        for line in config.split('\n'):
            if not line.strip().startswith('Address'):
                continue
            parts = [p.strip() for p in line.split('=', 1)[1].split(',')]
            for part in parts:
                if ':' in part and not gateway:
                    gateway = part.split('/')[0]
                elif '.' in part and subnet_v4 is None:
                    subnet_v4 = part.split('/')[0]
            break

        peers, peers_v6, peers_readable = self._peers_state(protocol_type)
        if not peers_readable:
            return {
                'proto': protocol_type,
                'container': container,
                'subnet_v4': None,
                'subnet_v6': None,
                'peers': None,
                'peers_v6': 0,
                'ipv6_enabled': False,
                'container_running': running,
                'container_ipv6_capable': capable,
                'needs_recreate': False,
                'can_enable': False,
                'can_disable': False,
                'blocked_reason': 'state_unreadable',
                'exit_linked': exit_linked,
            }
        needs_recreate = bool(running and not capable and not gateway)
        if not running:
            reason = 'server_off'
        elif peers > 0:
            reason = 'peers'
        elif gateway:
            reason = 'none'
        elif exit_linked:
            reason = 'exit_link'
        elif env_mode in IPV6_FORCE_OFF or disabled_by_sysctl:
            reason = 'env_off'
        elif not docker_info.get('ipv6_enabled'):
            reason = 'docker_off'
        elif needs_recreate:
            reason = 'needs_recreate'
        else:
            reason = 'none'
        can_enable = bool(
            peers == 0
            and not exit_linked
            and docker_info.get('ipv6_enabled')
            and capable
            and not needs_recreate
            and env_mode not in IPV6_FORCE_OFF
            and not disabled_by_sysctl)
        can_disable = bool(
            running
            and gateway
            and (peers == 0 or exit_linked)
            and env_mode not in IPV6_FORCE_ON)
        return {
            'proto': protocol_type,
            'container': container,
            'subnet_v4': subnet_v4,
            'subnet_v6': gateway or None,
            'peers': peers,
            'peers_v6': peers_v6,
            'ipv6_enabled': bool(gateway),
            'container_running': running,
            'container_ipv6_capable': capable,
            'needs_recreate': needs_recreate,
            'can_enable': can_enable,
            # A broken exit link may be repaired by dropping IPv6, even with
            # peers: IPv4 keeps working. A stopped container cannot be
            # (re)configured at all.
            'can_disable': can_disable,
            'blocked_reason': reason,
            'exit_linked': exit_linked,
        }

    def get_ip_status(self, protocols, port_usage=None):
        """Full IPv4/IPv6 status of a server and its AWG instances.

        ``port_usage`` carries the host-port protocols the panel does not
        manage IPv6 for (Xray today): ``[{'running': bool, 'clients': int}]``.
        A running port instance uses the host IPv4 just like an AWG subnet
        does, and its clients join the IPv4 chip counts.
        """
        try:
            self.prefetch_ip_status(protocols)
        except Exception as exc:
            logger.warning("IPv6 status prefetch failed, falling back to "
                           "per-instance reads: %s", exc)
        host = self._host_ipv6_info()
        docker = self._docker_ipv6_info()
        instances = []
        for proto in protocols:
            try:
                instances.append(self.get_instance_ipv6_state(
                    proto, docker_info=docker, host_info=host))
            except Exception as exc:
                logger.warning("IPv6 status failed for %s: %s", proto, exc)
                instances.append({'proto': proto, 'blocked_reason': 'state_unreadable',
                                  'peers': None, 'ipv6_enabled': False,
                                  'can_enable': False, 'can_disable': False})
        port_usage = [u for u in (port_usage or []) if u.get('running')]
        used = any(i.get('ipv6_enabled') for i in instances)
        peers_v6 = sum(i.get('peers_v6') or 0 for i in instances)
        if host.get('disabled_by_sysctl'):
            v6_state = 'disabled'
        elif not host['address'] and not host['default_route']:
            v6_state = 'absent'
        elif not host['default_route']:
            v6_state = 'no_route'
        elif peers_v6 > 0:
            v6_state = 'in_use'
        elif used:
            v6_state = 'enabled_no_peers'
        else:
            v6_state = 'host_only'
        v4_used = any(i.get('subnet_v4') for i in instances) or bool(port_usage)
        unreadable = any(i.get('peers') is None for i in instances)
        host_readable = host.get('readable') is not False
        if not host_readable:
            # Both route probes failed: the SSH link is dead. An empty answer
            # here would otherwise masquerade as "no IPv6" (red) instead of
            # "unknown" (grey).
            state, error = 'unknown', 'ssh_failed'
        elif unreadable:
            state, error = 'degraded', 'container_unreadable'
        else:
            state, error = 'ok', None
        return {
            'state': state,
            'error': error,
            'host': {'ipv4': host.get('ipv4', ''), 'ipv6': host['address'],
                     'ipv4_state': ('unknown' if not host_readable
                                    else ('in_use' if v4_used else 'host_only')),
                     'ipv4_counts': {
                         'instances': (sum(1 for i in instances if i.get('subnet_v4'))
                                       + len(port_usage)),
                         'peers': (sum(i.get('peers') or 0 for i in instances)
                                   + sum(u.get('clients') or 0 for u in port_usage)),
                     },
                     'ipv6_state': ('unknown' if not host_readable else v6_state),
                     'ipv6_default_route': host['default_route'],
                     'ipv6_disabled_by_sysctl': bool(host.get('disabled_by_sysctl'))},
            'docker': docker,
            'instances': instances,
        }

    def enable_docker_ipv6(self, restart=False):
        """Merge Docker IPv6 settings into daemon.json. Restart on request."""
        info = self._docker_ipv6_info()
        if info.get('flags_conflict'):
            # The unit already passes --ipv6/--ip6tables: daemon.json alone
            # cannot win, and the flags would fight the file.
            raise RuntimeError('docker_flags_conflict')
        if self._host_ipv6_info().get('disabled_by_sysctl'):
            raise RuntimeError('ipv6_disabled_by_sysctl')
        # A restart with no working ip6tables would enable Docker IPv6
        # without NAT66, which blackholes IPv6 traffic. Refuse before writing.
        if restart and not info.get('ip6tables_ok'):
            raise RuntimeError('ip6tables_unsupported')
        out, _, _ = self.ssh.run_sudo_command(
            "cat /etc/docker/daemon.json 2>/dev/null")
        config = {}
        if (out or '').strip():
            try:
                config = json.loads(out)
            except ValueError:
                raise RuntimeError('daemon_json_invalid')
        config.update({'ipv6': True, 'experimental': True})
        if not config.get('fixed-cidr-v6'):
            config['fixed-cidr-v6'] = 'fd00:42::/64'
        if not info.get('ip6tables_ok'):
            config.pop('ip6tables', None)
        else:
            config['ip6tables'] = True
        payload = json.dumps(config, indent=2)
        # base64 keeps quotes and newlines out of the shell. The whole script
        # runs as root; a plain `run_sudo_command("a; b")` would sudo only `a`.
        encoded = b64encode(payload.encode('utf-8')).decode('ascii')
        script = (
            "set -e\n"
            "# Unconditional backup: cp -n would skip refreshing a stale .bak on\n"
            "# repeated calls; skip the backup entirely when daemon.json is absent.\n"
            "if [ -f /etc/docker/daemon.json ]; then\n"
            "  cp -f /etc/docker/daemon.json /etc/docker/daemon.json.bak\n"
            "fi\n"
            f"printf '%s' '{encoded}' | base64 -d > /etc/docker/daemon.json.tmp\n"
            "mv /etc/docker/daemon.json.tmp /etc/docker/daemon.json\n"
            "chmod 0644 /etc/docker/daemon.json\n"
        )
        _out, err, code = self.ssh.run_sudo_script(script)
        if code != 0:
            logger.warning("daemon.json write failed: %s", err)
            raise RuntimeError('daemon_json_invalid')
        if not restart:
            return {'pending': True}

        def recover():
            self.ssh.run_sudo_command(
                "cp -f /etc/docker/daemon.json.bak /etc/docker/daemon.json 2>/dev/null || true")
            self.ssh.run_sudo_command("systemctl restart docker")

        _out, err, code = self.ssh.run_sudo_command("systemctl restart docker")
        if code != 0:
            logger.warning("Docker restart failed: %s", err)
            recover()
            raise RuntimeError('docker_recovery_failed')
        # The daemon needs a moment before it answers on the socket.
        for _attempt in range(10):
            out, _, code = self.ssh.run_sudo_command(
                "docker version --format '{{.Server.Version}}' 2>/dev/null")
            if code == 0 and (out or '').strip():
                break
            time.sleep(2)
        else:
            recover()
            raise RuntimeError('docker_recovery_failed')
        out, _, _ = self.ssh.run_sudo_command(
            "docker network inspect bridge -f '{{.EnableIPv6}}' 2>/dev/null")
        if (out or '').strip().lower() != 'true':
            raise RuntimeError('docker_bridge_ipv6_missing')
        return {'pending': False}

    def _config_sha(self, container, path):
        out, _, _ = self.ssh.run_sudo_command(
            f"docker exec {container} sha256sum {path} 2>/dev/null")
        parts = (out or '').split()
        return parts[0] if parts else ''

    @staticmethod
    def _verify_tmp_path(container, path):
        name = re.sub(r'[^A-Za-z0-9_.-]', '_', f'{container}_{path}')
        return f'/tmp/awp_verify_{name}'

    def _container_file_sha(self, container, path):
        """sha256 of a file inside a stopped container, read on the host.

        `docker exec` cannot run in a stopped container, so the file is
        copied out with `docker cp` and hashed on the host. Returns '' when
        the file cannot be read.
        """
        tmp = self._verify_tmp_path(container, path)
        _out, _err, code = self.ssh.run_sudo_command(
            f"docker cp {container}:{path} {tmp}")
        if code != 0:
            return ''
        out, _, code = self.ssh.run_sudo_command(f"sha256sum {tmp}")
        self.ssh.run_sudo_command(f"rm -f {tmp}")
        parts = (out or '').split()
        return parts[0] if code == 0 and parts else ''

    def _container_file_json_ok(self, container, path):
        """Whether the file copied out of the container parses as JSON."""
        tmp = self._verify_tmp_path(container, path)
        _out, _err, code = self.ssh.run_sudo_command(
            f"docker cp {container}:{path} {tmp}")
        if code != 0:
            return False
        check = shlex.quote(
            f'import json; json.load(open({tmp!r}))')
        _out, _err, code = self.ssh.run_sudo_command(
            f"python3 -c {check}")
        self.ssh.run_sudo_command(f"rm -f {tmp}")
        return code == 0

    def _container_peer_count(self, container, path):
        """Number of [Peer] sections in a config, or None when unreadable."""
        tmp = self._verify_tmp_path(container, path)
        _out, _err, code = self.ssh.run_sudo_command(
            f"docker cp {container}:{path} {tmp}")
        if code != 0:
            return None
        out, _, code = self.ssh.run_sudo_command(f"grep -c '^\\[Peer\\]' {tmp}")
        self.ssh.run_sudo_command(f"rm -f {tmp}")
        try:
            return int((out or '').strip()) if code == 0 else None
        except ValueError:
            return None

    def _set_config_address_ipv6(self, protocol_type, prefix=None):
        """Add or remove the IPv6 gateway in the server `Address` line.

        The edit is guarded three ways: a verified copy at `<path>.ipv6bak`,
        an in-container probe that the netns can take an IPv6 address, and a
        read-back of the Address line. Any failure restores the copy.
        """
        container = self._container_name(protocol_type)
        path = self._resolve_config_path(protocol_type)
        backup = f'{path}.ipv6bak'
        _out, err, code = self.ssh.run_sudo_command(
            f"docker exec {container} cp -f {path} {backup}")
        before = self._config_sha(container, path) if code == 0 else ''
        if not before or before != self._config_sha(container, backup):
            logger.warning("Config backup check failed for %s: %s", path, err)
            raise RuntimeError('state_unreadable')

        def restore():
            self.ssh.run_sudo_command(
                f"docker exec {container} cp -f {backup} {path}")

        if prefix:
            probe = (
                "sh -c 'ip link add awp6probe type dummy 2>/dev/null; "
                f"ip -6 addr add {prefix} dev awp6probe 2>/dev/null; "
                "rc=$?; ip link del awp6probe 2>/dev/null; exit $rc'")
            _out, err, code = self.ssh.run_sudo_command(
                f"docker exec {container} {probe}")
            if code != 0:
                logger.warning("Container cannot take IPv6: %s", err)
                raise RuntimeError('env_off')
            expr = f"s|^(Address = [^,]+) *$|\\1, {prefix}|"
        else:
            expr = r"s|^(Address = [^,]+)(, *[0-9a-fA-F:]+/[0-9]+)+|\1|"

        out, err, code = self.ssh.run_sudo_command(
            f"docker exec {container} sed -i -E '{expr}' {path}")
        if code != 0:
            logger.warning("Address rewrite failed: %s", err or out)
            restore()
            raise RuntimeError('state_unreadable')
        # sed exits 0 even when no line matches: read the line back.
        line_out, _, line_code = self.ssh.run_sudo_command(
            f"docker exec {container} grep -m1 '^Address' {path} 2>/dev/null")
        line = (line_out or '').strip()
        address = line.split('=', 1)[1] if '=' in line else ''
        done = prefix in address if prefix else (bool(address) and ':' not in address)
        if line_code != 0 or not done:
            logger.warning("Address not applied: %s", line or err)
            restore()
            raise RuntimeError('state_unreadable')

        # Keep the DNS6 comment in step with the gateway.
        if prefix:
            dns6 = self._read_config_key(protocol_type, 'DNS6') or AWG_DEFAULTS['dns6']
            self.ssh.run_sudo_command(
                f"docker exec {container} sh -c \"grep -q '^# DNS6' {path} "
                f"|| echo '# DNS6 = {shlex.quote(str(dns6))}' >> {path}\"")
        else:
            self.ssh.run_sudo_command(
                f"docker exec {container} sed -i '/^# DNS6/d' {path}")
        self.ssh.run_sudo_command(
            f"docker exec {container} rm -f {backup}")

    def _container_run_image(self, container):
        """Image the container was created from (falls back to its own name)."""
        out, _, _ = self.ssh.run_sudo_command(
            f"docker inspect -f '{{{{.Config.Image}}}}' {container} 2>/dev/null")
        return out.strip() or container

    def _inspect_container(self, container):
        """Parsed `docker inspect`, or None when the call failed."""
        out, _, code = self.ssh.run_sudo_command(
            f"docker inspect {container} 2>/dev/null")
        if code != 0 or not (out or '').strip():
            return None
        try:
            parsed = json.loads(out)
        except ValueError:
            return None
        return parsed[0] if isinstance(parsed, list) and parsed else None

    @staticmethod
    def _run_cmd_from_inspect(info, name, image, port_override=None,
                              host_ip_override=None):
        """Rebuild the run command from the container's own inspect data.

        Keeps binds, caps, ulimits, ports, restart policy and sysctls, then
        forces the two IPv6 sysctls the old container was missing.

        ``port_override`` republishes every UDP mapping on another port; the
        instance copy uses it to move a container to a free port on the target.
        ``host_ip_override`` rewrites every published port's host address
        (ingress binding); '' restores publishing on all addresses.
        """
        if not isinstance(info, dict):
            return None
        host = info.get('HostConfig') or {}
        parts = ['docker run -d']
        policy = (host.get('RestartPolicy') or {}).get('Name')
        if policy:
            parts.append(f'--restart {shlex.quote(str(policy))}')
        if host.get('Privileged'):
            parts.append('--privileged')
        for cap in host.get('CapAdd') or []:
            parts.append(f'--cap-add={shlex.quote(str(cap))}')
        for cap in host.get('CapDrop') or []:
            parts.append(f'--cap-drop={shlex.quote(str(cap))}')
        for bind in host.get('Binds') or []:
            parts.append(f'-v {shlex.quote(str(bind))}')
        for extra in host.get('ExtraHosts') or []:
            parts.append(f'--add-host {shlex.quote(str(extra))}')
        for limit in host.get('Ulimits') or []:
            limit_name = limit.get('Name')
            if limit_name and limit.get('Soft') is not None:
                parts.append(
                    f'--ulimit {shlex.quote(str(limit_name))}='
                    f'{limit["Soft"]}:{limit.get("Hard")}')
        mode = host.get('NetworkMode')
        if mode and mode not in ('default', 'bridge'):
            parts.append(f'--network {shlex.quote(str(mode))}')
        sysctls = dict(host.get('Sysctls') or {})
        sysctls['net.ipv6.conf.all.disable_ipv6'] = '0'
        sysctls['net.ipv6.conf.default.disable_ipv6'] = '0'
        for key, value in sysctls.items():
            parts.append(f'--sysctl {shlex.quote(str(key))}={shlex.quote(str(value))}')
        # Carry the container's own runtime config: environment, entrypoint,
        # labels and the command to run inside the container.
        config = info.get('Config') or {}
        env_keys = set()
        for entry in config.get('Env') or []:
            if not entry:
                continue
            key, _, value = entry.partition('=')
            if not key or key in env_keys:
                continue
            env_keys.add(key)
            parts.append(f'-e {shlex.quote(key)}={shlex.quote(value)}')
        # Docker semantics: `--entrypoint` replaces Entrypoint[0]; the rest of
        # an exec-form Entrypoint list is prepended to Cmd. Passing only
        # entrypoint[0] drops the actual start command and the container
        # exits immediately (dumb-init with no child).
        entrypoint = config.get('Entrypoint')
        entrypoint_tail = []
        if isinstance(entrypoint, list):
            if entrypoint:
                parts.append(f'--entrypoint {shlex.quote(str(entrypoint[0]))}')
                entrypoint_tail = [str(arg) for arg in entrypoint[1:]]
        elif isinstance(entrypoint, str) and entrypoint.strip():
            parts.append(f'--entrypoint {shlex.quote(entrypoint)}')
        for key, value in (config.get('Labels') or {}).items():
            if key:
                parts.append(
                    f'--label {shlex.quote(str(key))}={shlex.quote(str(value))}')
        # -p bindings are invalid for host/container networking: skip them,
        # but keep the rest of the command.
        skip_ports = bool(mode) and (mode == 'host' or str(mode).startswith('container:'))
        for port, bindings in (host.get('PortBindings') or {}).items():
            if skip_ports:
                break
            protocol = port.partition('/')[2]
            try:
                override = int(port_override) if port_override else None
            except (TypeError, ValueError):
                override = None
            container_port = (f'{override}/{protocol}' if protocol else str(override)) if override else port
            for binding in bindings or []:
                host_ip = binding.get('HostIp') or ''
                if host_ip_override is not None:
                    host_ip = str(host_ip_override)
                host_port = str(override) if override else (binding.get('HostPort') or '')
                mapping = (f'{host_ip}:{host_port}:{container_port}' if host_ip
                           else f'{host_port}:{container_port}')
                parts.append(f'-p {shlex.quote(mapping)}')
        parts.append(f'--name {shlex.quote(name)}')
        parts.append(shlex.quote(image))
        # Cmd runs as the container's own arguments, after the image. Docker
        # always prepends the remainder of an exec-form Entrypoint list to
        # Cmd, so both parts are emitted in that order (the real AmneziaWG
        # image has Entrypoint ['dumb-init', '/opt/amnezia/start.sh']).
        cmd_args = list(entrypoint_tail) + list(config.get('Cmd') or [])
        for arg in cmd_args:
            parts.append(shlex.quote(str(arg)))
        return ' '.join(parts)

    @staticmethod
    def _container_udp_port(config_text):
        """Published UDP port, taken from the server config."""
        match = re.search(r'^ListenPort\s*=\s*(\d+)', config_text or '', re.M)
        return match.group(1) if match else str(AWG_DEFAULTS['port'])

    # Known failure codes raised by this path (and handled by callers):
    # server_off, env_off, state_unreadable, recreate_rollback_failed.
    def _tunnel_up(self, container):
        """Whether the tunnel interface itself is up. 'running' is not
        enough: a freshly created container can boot before its extra
        networks settle and come up without the tunnel."""
        out, _, _ = self.ssh.run_sudo_command(
            f"docker exec {container} sh -c "
            f"'awg show 2>/dev/null || wg show 2>/dev/null'")
        return bool((out or '').strip())

    def _wait_tunnel(self, container, polls=8, pause=2):
        for _ in range(polls):
            if self._tunnel_up(container):
                return True
            time.sleep(pause)
        return self._tunnel_up(container)

    def _recreate_awg_container(self, protocol_type, host_ip=None, ipv6=False):
        """The state-safe container recreate shared by the IPv6-enable and
        the ingress-binding flows: the running container is renamed to a
        backup and kept until the new one is verified, the in-container
        state (keys, peers, clientsTable) is copied over and checked
        before start, and any failure rolls the backup back. The image is
        never removed, so a retry stays cheap.

        host_ip pins the published UDP port to that address ('' = all
        addresses); the IPv6 flow keeps the bindings as they are.
        """
        container = self._container_name(protocol_type)
        path = self._resolve_config_path(protocol_type)
        config_text = self._get_server_config(protocol_type)
        if not (config_text or '').strip():
            raise RuntimeError('state_unreadable')
        image = self._container_run_image(container)
        port = self._container_udp_port(config_text)
        backup = f'{container}-ipv6bak' if ipv6 else f'{container}-ingressbak'
        self.ssh.run_sudo_command(f"docker rm -f {backup} >/dev/null 2>&1; true")
        _out, _err, code = self.ssh.run_sudo_command(f"docker stop {container}")
        if code != 0:
            raise RuntimeError('server_off')
        _out, _err, code = self.ssh.run_sudo_command(
            f"docker rename {container} {backup}")
        if code != 0:
            self.ssh.run_sudo_command(f"docker start {container}")
            raise RuntimeError('server_off')

        def restore():
            # Best effort: drop a half-created replacement under the original name.
            self.ssh.run_sudo_command(f"docker rm -f {container} >/dev/null 2>&1; true")
            _out, err, code = self.ssh.run_sudo_command(f"docker rename {backup} {container}")
            if code != 0:
                logger.warning("rollback: cannot rename %s back to %s: %s", backup, container, err)
                self.ssh.run_sudo_command(f"docker start {backup} >/dev/null 2>&1; true")
                return False
            _out, err, code = self.ssh.run_sudo_command(f"docker start {container}")
            if code != 0:
                logger.warning("rollback: cannot start %s: %s", container, err)
                return False
            return True

        # Rebuild from the container's own runtime config, not from a guess.
        run_cmd = (self._run_cmd_from_inspect(
            self._inspect_container(backup), container, image,
            host_ip_override=None if ipv6 else (host_ip or ''))
            or self._docker_run_cmd(container, image, port, True,
                                    host_ip=None if ipv6 else (host_ip or None)))
        _out, _err, code = self.ssh.run_sudo_command(run_cmd)
        if code != 0:
            if not restore():
                raise RuntimeError('recreate_rollback_failed')
            raise RuntimeError('env_off')
        # The run command usually already attaches amnezia-dns-net. Connecting
        # it a second time makes Docker return an error and aborts a healthy
        # recreate, so connect only when the network is missing.
        networks, _, _ = self.ssh.run_sudo_command(
            "docker inspect -f '{{json .NetworkSettings.Networks}}' "
            f"{container} 2>/dev/null")
        out, err, code = ('', '', 0)
        if 'amnezia-dns-net' not in (networks or ''):
            out, err, code = self.ssh.run_sudo_command(
                f"docker network connect amnezia-dns-net {container}")
            if code != 0 and 'already exists' in (f'{out}{err}').lower():
                code = 0
        if code != 0:
            if not restore():
                raise RuntimeError('recreate_rollback_failed')
            raise RuntimeError('env_off')
        # All AWG state (keys, clientsTable, bwlimits, config) lives in
        # /opt/amnezia/awg. Copying only the config file loses every peer and
        # key, so the whole directory is copied. docker cp cannot copy
        # container-to-container ("copying between containers is not
        # supported"), so both hops go through a temp dir on the host - one
        # atomic chain, cleaned up on any failure.
        awg_dir = path.rsplit('/', 1)[0]
        tmp_dir = f'/tmp/awg-recreate-{container}'
        _out, copy_err, code = self.ssh.run_sudo_command(
            f'rm -rf {tmp_dir} && mkdir -p {tmp_dir} && '
            f'docker cp {backup}:{awg_dir}/. {tmp_dir}/ && '
            f'docker cp {tmp_dir}/. {container}:{awg_dir}/ && '
            f'docker cp {backup}:/opt/amnezia/start.sh {tmp_dir}/start.sh && '
            f'chmod 755 {tmp_dir}/start.sh && '
            f'docker cp {tmp_dir}/start.sh {container}:/opt/amnezia/start.sh && '
            f'rm -rf {tmp_dir}')
        if code != 0:
            self.ssh.run_sudo_command(f'rm -rf {tmp_dir}')
            logger.warning("State copy from %s to %s failed: %s",
                           backup, container, copy_err)
            if not restore():
                raise RuntimeError('recreate_rollback_failed')
            raise RuntimeError('state_unreadable')

        def failed_verification(message):
            logger.warning("%s recreate verification failed: %s",
                           'IPv6' if ipv6 else 'Ingress', message)
            if not restore():
                raise RuntimeError('recreate_rollback_failed')
            raise RuntimeError('state_unreadable')

        # The copy must be faithful: the new container's config has to be
        # byte-identical to the backup's. The panel's config view is not a
        # valid reference - it can differ from the file on disk.
        old_config = self._container_file_sha(backup, path)
        copied_sha = self._container_file_sha(container, path)
        if not old_config or not copied_sha:
            failed_verification('config sha unreadable')
        if old_config != copied_sha:
            failed_verification(f'config sha {copied_sha} != backup {old_config}')
        # The keys must survive the copy: a new private key would invalidate
        # every issued client config.
        for key_name in ('wireguard_server_private_key.key',
                         'wireguard_server_public_key.key',
                         'wireguard_psk.key'):
            key_path = f'{awg_dir}/{key_name}'
            old_key = self._container_file_sha(backup, key_path)
            new_key = self._container_file_sha(container, key_path)
            if old_key and old_key != new_key:
                failed_verification(f'{key_name} changed')
        # clientsTable must exist and still be valid JSON.
        table_path = f'{awg_dir}/clientsTable'
        old_table = self._container_file_sha(backup, table_path)
        if old_table:
            if old_table != self._container_file_sha(container, table_path):
                failed_verification('clientsTable changed')
            if not self._container_file_json_ok(container, table_path):
                failed_verification('clientsTable is not valid JSON')
        # Peer count from Address/[Peer] must not change.
        old_peers = self._container_peer_count(backup, path)
        new_peers = self._container_peer_count(container, path)
        if old_peers is not None and old_peers != new_peers:
            failed_verification(f'peer count {new_peers} != {old_peers}')

        self.ssh.run_sudo_command(f"docker start {container}")
        try:
            self._wait_container_running(container)
        except RuntimeError:
            if not restore():
                raise RuntimeError('recreate_rollback_failed')
            raise RuntimeError('env_off')
        # A container can boot before its extra networks settle and come up
        # without the tunnel (awg show empty, bare iptables). Restart it
        # once with the networks attached and require the interface itself.
        if not self._wait_tunnel(container):
            self.ssh.run_sudo_command(f"docker restart {container}")
            try:
                self._wait_container_running(container)
            except RuntimeError:
                if not restore():
                    raise RuntimeError('recreate_rollback_failed')
                raise RuntimeError('env_off')
            if not self._wait_tunnel(container):
                if not restore():
                    raise RuntimeError('recreate_rollback_failed')
                raise RuntimeError('env_off')
        if ipv6:
            out, _, _ = self.ssh.run_sudo_command(
                f"docker exec {container} ip -6 route show default 2>/dev/null")
            if not (out or '').strip():
                if not restore():
                    raise RuntimeError('recreate_rollback_failed')
                raise RuntimeError('env_off')
        else:
            # The published port must actually listen on the wanted
            # address (docker prints 0.0.0.0 for all-address bindings).
            out, _, _ = self.ssh.run_sudo_command(
                f"docker port {container} {port}/udp 2>/dev/null")
            if (host_ip or '0.0.0.0') not in (out or ''):
                if not restore():
                    raise RuntimeError('recreate_rollback_failed')
                raise RuntimeError('env_off')
        _out, err, code = self.ssh.run_sudo_command(
            f"docker rm -f {backup} >/dev/null 2>&1")
        if code != 0:
            # A leftover copy must not look like a second instance.
            logger.warning("Could not remove the recreate backup container %s: %s",
                           backup, err)
        if hasattr(self.ssh, 'docker_ps_invalidate'):
            self.ssh.docker_ps_invalidate()
        self._invalidate_config_cache(protocol_type)
        return container

    def _recreate_container_ipv6(self, protocol_type):
        """Recreate an IPv4-only container as dual-stack.

        The old container is renamed to `<name>-ipv6bak` and kept until the new
        one answers on IPv6. On any failure the old container is renamed back
        and started again. The image is never removed, so a retry stays cheap.
        """
        return self._recreate_awg_container(protocol_type, ipv6=True)

    def recreate_container(self, protocol_type, ingress_ip=None):
        """Recreate the AWG container with its UDP port published on
        ingress_ip (None or '' = all addresses). Same state-safe dance
        as the IPv6 recreate: keys, peers and clientsTable are copied to
        the fresh container and verified before start, with rollback to
        the renamed backup on any failure."""
        return self._recreate_awg_container(
            protocol_type, host_ip=ingress_ip or '', ipv6=False)

    def set_instance_ipv6(self, protocol_type, enabled, allow_repair=False):
        """Enable or disable IPv6 on an instance.

        Enabling needs zero peers. Disabling also needs zero peers, except for
        the repair path: an instance linked to an exit node whose link is
        already broken may drop IPv6 with `allow_repair=True`.
        """
        state = self.get_instance_ipv6_state(protocol_type)
        env_mode = os.environ.get(AWG_IPV6_ENV, 'auto').strip().lower()
        if enabled and env_mode in IPV6_FORCE_OFF:
            raise RuntimeError('env_off')
        if not enabled and env_mode in IPV6_FORCE_ON:
            raise RuntimeError('env_on')
        # Idempotent no-op: the requested state already holds. Return before
        # the peer and blocked_reason checks so a repeat never rewrites the
        # config or restarts the container, and never fails because of peers.
        if enabled and state.get('ipv6_enabled'):
            return state
        if not enabled and not state.get('ipv6_enabled'):
            return state
        if enabled and state.get('blocked_reason') in (
                'docker_off', 'server_off', 'exit_link', 'state_unreadable'):
            raise RuntimeError(state['blocked_reason'])
        repair = (enabled is False and allow_repair
                  and bool(state.get('exit_linked')))
        if state['peers'] is None:
            raise RuntimeError(state['blocked_reason'] or 'state_unreadable')
        if state['peers'] != 0 and not repair:
            raise RuntimeError(state['blocked_reason'] or 'peers')
        if enabled and state['exit_linked']:
            raise RuntimeError('exit_link')
        if enabled and state.get('needs_recreate'):
            self._recreate_container_ipv6(protocol_type)
            state = self.get_instance_ipv6_state(protocol_type)
            if state.get('blocked_reason') != 'none':
                raise RuntimeError(state.get('blocked_reason') or 'env_off')
            if state.get('peers'):
                # A client appeared while the container was rebuilt.
                raise RuntimeError('peers_appeared')
        index = self._subnet_ip(protocol_type)
        prefix = f'fd42:8:{index}::1/64'
        if enabled:
            try:
                taken = int(index) in self._used_subnet_indexes(
                    exclude=state['container'])
            except (TypeError, ValueError):
                taken = False
            if taken:
                raise RuntimeError('ipv6_pool_exhausted')
        # Second peer check right before the write: a peer can appear while
        # the container is being rebuilt or the netns is probed.
        peers, _v6, readable = self._peers_state(protocol_type)
        if not readable:
            raise RuntimeError('state_unreadable')
        if peers != 0 and not repair:
            raise RuntimeError('peers')
        # Remember the gateway we had before this call: every rollback path
        # must restore it, not blindly drop IPv6 (a failed disable must not
        # destroy an IPv6 instance).
        previous_gateway = state.get('subnet_v6')
        previous_prefix = (previous_gateway.split('/')[0] + '/64'
                           if previous_gateway else None)

        def restore_previous():
            try:
                self._set_config_address_ipv6(protocol_type, previous_prefix)
                self._write_start_script(protocol_type)
                self.ssh.run_sudo_command(
                    f"docker restart {state['container']}")
            except Exception as exc:  # restore failure is secondary
                logger.warning("address rollback failed: %s", exc)

        try:
            if enabled:
                self._set_config_address_ipv6(protocol_type, prefix)
            else:
                self._set_config_address_ipv6(protocol_type, None)
            self._write_start_script(protocol_type)
            out, err, code = self.ssh.run_sudo_command(
                f"docker restart {state['container']}")
        except Exception:
            restore_previous()
            raise
        if code != 0:
            logger.warning("docker restart failed: %s", err or out)
            # Do not leave a rewritten Address in a config whose container
            # will not come up: restore the previous Address and retry.
            restore_previous()
            raise RuntimeError('server_off')
        self._invalidate_config_cache(protocol_type)
        # Both directions must prove the container is back: on disable there
        # is no IPv6 route to check, and a silent restart failure would look
        # like success.
        running, _container = self._container_state(protocol_type)
        if not running:
            raise RuntimeError('server_off')
        try:
            self._verify_interface_up(protocol_type)
        except RuntimeError as exc:
            logger.warning("Tunnel interface check failed: %s", exc)
            if enabled:
                restore_previous()
            raise RuntimeError('env_off')
        if enabled:
            out, _, _ = self.ssh.run_sudo_command(
                f"docker exec {state['container']} ip -6 route show default 2>/dev/null")
            if not (out or '').strip():
                restore_previous()
                raise RuntimeError('env_off')
        elif self._get_subnet_ipv6_ip(protocol_type):
            raise RuntimeError('env_off')
        return self.get_instance_ipv6_state(protocol_type)

    def _subnet_ip(self, protocol_type):
        """IPv4 subnet index of an instance (10.8.N.1/24 -> N)."""
        gateway = self._get_subnet_ip(protocol_type) or ''
        parts = gateway.split('.')
        return parts[2] if len(parts) == 4 else '1'

    def _userspace_guard(self, protocol_type):
        """Shell snippet forcing userspace for awg3 on a pre-3.1 kernel module."""
        if self._base_protocol(protocol_type) != self.AWG3:
            return ''
        return AWG3_USERSPACE_GUARD

    def _host_awg_module_version(self):
        """Version of the amneziawg kernel module on the host, or None.

        modinfo covers the module that is installed but not loaded yet: the
        container loads it implicitly on the first `ip link add`, so it counts.
        """
        out, _, _ = self.ssh.run_sudo_command(
            "cat /sys/module/amneziawg/version 2>/dev/null || "
            "modinfo -F version amneziawg 2>/dev/null"
        )
        version = out.strip().split('\n')[0].strip()
        return version or None

    @staticmethod
    def _module_supports_awg3(version):
        """Whether an amneziawg module version speaks the AWG 3.1 key set."""
        try:
            return int(version.split('.')[0]) >= AWG3_MIN_KERNEL_MODULE_MAJOR
        except (AttributeError, ValueError):
            return False

    def _verify_interface_up(self, protocol_type):
        """Fail loudly when the tunnel interface did not survive awg-quick.

        A config the kernel module rejects leaves a running container with no
        interface at all, which used to be reported to the UI as a successful
        install (issue #113).
        """
        container_name = self._container_name(protocol_type)
        iface = self._interface_name(protocol_type)
        _, _, code = self.ssh.run_sudo_command(
            f"docker exec {container_name} ip link show {iface}"
        )
        if code == 0:
            return

        logs, _, _ = self.ssh.run_sudo_command(
            f"docker logs --tail 20 {container_name} 2>&1"
        )
        raise RuntimeError(
            f"{iface} is not up in {container_name}: the tunnel config was "
            f"rejected. Container log:\n{logs.strip()}"
        )

    # ===================== INSTALLATION =====================

    def check_docker_installed(self):
        """Check if Docker is installed and running."""
        _, _, code = self.ssh.run_command(
            "export LC_ALL=C; docker --version >/dev/null 2>&1 && "
            "if command -v systemctl >/dev/null 2>&1; then "
            "systemctl is-active --quiet docker; "
            "else service docker status >/dev/null 2>&1; fi", timeout=30)
        return code == 0

    def install_docker(self):
        """Install Docker on the server (mirrors install_docker.sh)."""
        script = r"""
if which apt-get > /dev/null 2>&1; then pm=$(which apt-get); silent_inst="-yq install"; check_pkgs="-yq update"; docker_pkg="docker.io"; dist="debian";
elif which dnf > /dev/null 2>&1; then pm=$(which dnf); silent_inst="-yq install"; check_pkgs="-yq check-update"; docker_pkg="docker"; dist="fedora";
elif which yum > /dev/null 2>&1; then pm=$(which yum); silent_inst="-y -q install"; check_pkgs="-y -q check-update"; docker_pkg="docker"; dist="centos";
elif which zypper > /dev/null 2>&1; then pm=$(which zypper); silent_inst="-nq install"; check_pkgs="-nq refresh"; docker_pkg="docker"; dist="opensuse";
elif which pacman > /dev/null 2>&1; then pm=$(which pacman); silent_inst="-S --noconfirm --noprogressbar --quiet"; check_pkgs="-Sup"; docker_pkg="docker"; dist="archlinux";
else echo "Packet manager not found"; exit 1; fi;
echo "Dist: $dist, Packet manager: $pm";
if [ "$dist" = "debian" ]; then export DEBIAN_FRONTEND=noninteractive; fi;
if ! command -v docker > /dev/null 2>&1; then
  $pm $check_pkgs; $pm $silent_inst $docker_pkg;
  sleep 5; systemctl enable --now docker; sleep 5;
fi;
if [ "$(systemctl is-active docker)" != "active" ]; then
  $pm $check_pkgs; $pm $silent_inst $docker_pkg;
  sleep 5; systemctl start docker; sleep 5;
fi;
docker --version
"""
        out, err, code = self.ssh.run_sudo_script(script, timeout=180)
        if code != 0:
            raise RuntimeError(f"Failed to install Docker: {err}")
        return out

    def check_container_running(self, protocol_type):
        """Check if AWG container is running."""
        container_name = self._container_name(protocol_type)
        state = self._snapshot_state(container_name)
        if state is not None:
            return state[1]
        # Use ^name$ for exact match (Docker name filter does substring match)
        out, _, code = self.ssh.run_sudo_command(
            f"docker ps --filter name=^{container_name}$ --format '{{{{.Status}}}}'"
        )
        return 'Up' in out

    def check_protocol_installed(self, protocol_type):
        """Check if protocol is installed (container exists)."""
        container_name = self._container_name(protocol_type)
        state = self._snapshot_state(container_name)
        if state is not None:
            return state[0]
        out, _, code = self.ssh.run_sudo_command(
            f"docker ps -a --filter name=^{container_name}$ --format '{{{{.Names}}}}'"
        )
        # Exact match check
        return container_name in out.strip().split('\n')

    def _snapshot_state(self, container_name):
        """(exists, running) from the shared docker ps snapshot, or None."""
        fn = getattr(self.ssh, 'docker_container_state', None)
        return fn(container_name) if fn else None

    def _running_direct(self, container_name):
        """Direct docker ps probe used only when the snapshot is unavailable.

        The snapshot and this probe answer different questions: the snapshot
        is a cached fleet view, this is a fresh single-container check. Only a
        successful query mentioning the exact container counts as running;
        any failure keeps the previous degraded behaviour (skip it).
        """
        if not re.fullmatch(r'[A-Za-z0-9_.-]+', container_name or ''):
            return False
        out, _err, code = self.ssh.run_sudo_command(
            "docker ps --filter name=^%s$ --format '{{.Names}}'"
            % container_name, timeout=30)
        return code == 0 and container_name in (out or '').split()

    # ----- batched status prefetch: one SSH command for every AWG container -----

    def prefetch_awg_state(self, protocol_types, exit_protocols=None):
        """Populate ssh._awg_batch with configs, clients tables and exit links.

        A /check used to spend 3-4 SSH round trips per running AWG instance
        (config, awg params, clientsTable) plus one `exit_link_status` per
        linked instance. On high-latency servers this was the bulk of the wait.
        Here a single command dumps everything for all running AWG containers;
        _get_server_config/_get_clients_table/_batched_exit_link then read from
        the cache. The cache lives only for this request (TTL).

        `exit_protocols` is the subset that has an exit link in data.json; only
        those containers get the extra `wg show exit0` block. The manager has no
        access to the panel data, so the caller passes it explicitly.
        """
        containers = []
        for proto in protocol_types:
            cname = self._container_name(proto)
            state = self._snapshot_state(cname)
            # A missing snapshot is not a stopped container: probe that one
            # container directly instead of silently skipping it. A second
            # docker_container_state() call would only repeat the failed
            # snapshot, so the probe is a plain docker ps.
            running = state[1] if state is not None else self._running_direct(cname)
            if running:
                containers.append(cname)
        if not containers:
            with _awg_batch_lock_of(self.ssh):
                self.ssh._awg_batch = {'_ts': time.time(), 'containers': {}}
            return
        # Unique marker per call so concurrent/interleaved prefetches
        # cannot confuse each other's split boundaries.
        clients_marker = '@@CLIENTS_' + uuid.uuid4().hex + '@@'
        # Exit-link sections: one block per instance that has a link. The
        # three `show` outputs are separated by `---` INSIDE their own block,
        # and the block is delimited by unique markers, so `_parse_wg_peer_lists`
        # never sees the `---` of another container.
        exit_marker = '@@EXIT_' + uuid.uuid4().hex + '@@'
        exit_rc_marker = '@@EXITRC_' + uuid.uuid4().hex + '@@'
        # container name -> wg binary. _wg_binary keys on the protocol, while
        # the loop walks container names, so the map is built up front.
        bin_by_container = {}
        exit_containers = []
        exit_set = set(exit_protocols or ())
        for proto in protocol_types:
            cname = self._container_name(proto)
            if cname not in containers:
                continue
            bin_by_container[cname] = self._wg_binary(proto)
            if proto in exit_set:
                exit_containers.append(cname)
        exit_script = ''
        for cname in exit_containers:
            wg_bin = bin_by_container.get(cname) or 'awg'
            # `rc=$?` right after the test: inside the outer loop the shell
            # only reports the loop's status, so "file missing" (9) and "show
            # failed" (non-zero) would both be lost. An `echo` follows every
            # payload so a file without a trailing newline cannot glue its
            # last line to the marker.
            exit_script += (
                # The exit block is emitted after the container loop, so the
                # container name must be literal here: `$c` is unset there.
                'echo "' + exit_marker + ' ' + cname + '"; '
                'docker exec "' + cname + '" sh -c \''
                # `test -f` answers 1, while the direct path uses `|| exit 9`:
                # map it to 9 so both paths report "no link file" identically.
                f'if [ -f {EXIT_CONF} ]; then rc=0; else rc=9; fi; echo; '
                'echo "' + exit_rc_marker + ' $rc"; '
                '[ "$rc" = 0 ] || exit 0; '
                f'{wg_bin} show {EXIT_IFACE} latest-handshakes; echo; '
                'echo ---; '
                f'{wg_bin} show {EXIT_IFACE} transfer; echo; '
                'echo ---; '
                f'{wg_bin} show {EXIT_IFACE} endpoints; echo\'; '
            )
        # The trailing `echo` inside sh -c matters: when awg0.conf or
        # clientsTable has no trailing newline, `cat` leaves the cursor
        # mid-line and the next marker gets glued to the payload's last
        # line (observed on host-c: all three containers' dumps merged
        # into one section -> the awg2 card counted ~120 union peers).
        cmd = (
            'for c in ' + ' '.join(containers) + '; do '
            'echo "@@CONTAINER@@ $c"; '
            'docker exec "$c" sh -c \'cat /opt/amnezia/awg/awg0.conf 2>/dev/null; '
            'echo; echo "' + clients_marker + '"; '
            'cat /opt/amnezia/awg/clientsTable 2>/dev/null; echo\'; '
            'done; '
            + exit_script
        )
        out, err, code = self._run_script(cmd, timeout=60)
        if code != 0:
            logger.warning(
                "prefetch_awg_state composite command failed "
                "(exit %s): %s" % (code, err))
            with _awg_batch_lock_of(self.ssh):
                self.ssh._awg_batch = None
            return
        # Exit blocks are appended AFTER the container loop, so they must be
        # cut off before the clients split runs: otherwise the last
        # container's clientsTable would swallow the whole exit tail and stop
        # being valid JSON, dropping its batch entry on every check.
        container_out = out or ''
        exit_out = ''
        if exit_containers:
            exit_at = container_out.find(exit_marker)
            if exit_at != -1:
                exit_out = container_out[exit_at:]
                container_out = container_out[:exit_at]
        batch = {}
        current = None
        # Belt and braces: split on markers found anywhere in the stream,
        # not only at line start, so even a glued marker still separates
        # sections (the payload fragment before it stays with its owner).
        for piece in re.split(r'(@@CONTAINER@@ [^\n]+|' + re.escape(clients_marker) + ')', container_out):
            if piece.startswith('@@CONTAINER@@ '):
                current = piece.split(' ', 1)[1].strip()
                batch[current] = {'config': [], 'clients': [], 'part': 'config'}
            elif current and piece.strip() == clients_marker:
                batch[current]['part'] = 'clients'
            elif current:
                batch[current][batch[current]['part']].extend(piece.splitlines())
        # Exit-link blocks live after all container dumps, each opened by its
        # own marker with the container name. `---` separators stay inside the
        # block: the block is cut on markers, never on `---`.
        exit_data = {}
        exit_current = None
        if exit_containers and exit_out:
            exit_chunks = re.split(
                r'(' + re.escape(exit_marker) + r' [^\n]+)', exit_out)
            for chunk in exit_chunks:
                if chunk.startswith(exit_marker + ' '):
                    exit_current = chunk.split(' ', 1)[1].strip()
                    exit_data[exit_current] = {'raw': [], 'link_rc': None}
                    continue
                if not exit_data or exit_current is None:
                    continue
                entry = exit_data[exit_current]
                # Pull the rc marker out first: it may sit glued to the payload
                # line (the composite echoes a newline before it, but a file
                # without a trailing newline still merges them).
                text = chunk
                rc_match = re.search(
                    re.escape(exit_rc_marker) + r' (-?\d+)', text)
                if rc_match:
                    entry['link_rc'] = int(rc_match.group(1))
                    text = (text[:rc_match.start()] + text[rc_match.end():])
                entry['raw'].extend(text.splitlines())
        with _awg_batch_lock_of(self.ssh):
            self.ssh._awg_batch = {
                '_ts': time.time(),
                'containers': {
                    name: {'config': '\n'.join(parts['config']),
                           'clients': '\n'.join(parts['clients'])}
                    for name, parts in batch.items()
                },
                'exit': {
                    name: {'raw': '\n'.join(parts['raw']),
                           'link_rc': parts['link_rc']}
                    for name, parts in exit_data.items()
                },
            }

    def _batched_exit_link(self, protocol_type, now=None):
        """Exit-link state from the /check prefetch, or _EXIT_MISS when absent.

        Returns the same shape as `exit_link_status`; "file absent" (rc 9)
        answers None (exactly like the direct path), a failed `wg show` answers
        an error dict. _EXIT_MISS means "no batched answer", so the caller
        falls back to the direct SSH read instead of inventing a state.
        """
        with _awg_batch_lock_of(self.ssh):
            batch = getattr(self.ssh, '_awg_batch', None)
            if not isinstance(batch, dict):
                return _EXIT_MISS
            stamp = batch.get('_ts', 0)
            if not isinstance(stamp, (int, float)) or time.time() - stamp > 15:
                return _EXIT_MISS
            entries = batch.get('exit')
            entry = entries.get(self._container_name(protocol_type)) if isinstance(entries, dict) else None
        if not isinstance(entry, dict):
            return _EXIT_MISS
        link_rc = entry.get('link_rc')
        if link_rc == 9:
            return None
        if link_rc not in (0, None):
            detail = (entry.get('raw') or '').strip()
            return {'up': False, 'handshake_age': None, 'rx_bytes': 0,
                    'tx_bytes': 0, 'endpoint': '',
                    'error': detail or f'exit-link probe failed (rc {link_rc})'}
        raw = entry.get('raw') or ''
        if not raw.strip():
            return _EXIT_MISS
        peers = self._parse_wg_peer_lists(raw)
        peer = next(iter(peers.values()), {})
        handshake = peer.get('latest_handshake', 0)
        age = int((now or time.time()) - handshake) if handshake else None
        return {
            'up': age is not None and 0 <= age < EXIT_HANDSHAKE_UP_SECONDS,
            'handshake_age': age,
            'rx_bytes': peer.get('rx_bytes', 0),
            'tx_bytes': peer.get('tx_bytes', 0),
            'endpoint': peer.get('endpoint', ''),
        }

    @staticmethod
    def _parse_exit_link_output(out):
        """Разбор вывода grep по exit0.conf в тот же словарь, что отдаёт
        exit_link_info. Общий для прямой команды и для батча."""
        info = {}
        for line in (out or '').split('\n'):
            stripped = line.strip().lstrip('#').strip()
            if '=' not in stripped:
                continue
            key, _, value = stripped.partition('=')
            info[key.strip()] = value.strip()
        return {
            'exit_uid': info.get('ExitUid', ''),
            'exit_name': info.get('ExitName', ''),
            'obfuscation': info.get('Obfuscation') == 'on',
            'dns_via_exit': info.get('DnsViaExit') == 'on',
            'address': info.get('Address', ''),
            'endpoint': info.get('Endpoint', ''),
        }

    def _exit_linked(self, protocol_type, entry=None):
        """Есть ли у инстанса связь с выходной нодой.

        Если батч prefetch_ip_status уже снял exit0.conf - отвечаем по нему,
        иначе читаем напрямую. Тот же контракт, что у bool(exit_link_info()).
        """
        if entry is not None and 'exit_rc' in entry:
            if entry.get('exit_rc') != 0:
                return False
            return bool(self._parse_exit_link_output(entry.get('exit') or ''))
        return bool(self.exit_link_info(protocol_type))

    def prefetch_awg_usage(self, protocol_types):
        """Dump `show all` for several instances in ONE remote command.

        The user key list is served by the light path (clientsTable only), so it
        has no handshake/transfer. One `show` per instance would add a round trip
        per instance; this composite keeps it at a single command per server.
        The dump is returned to the caller and never stored on the pooled SSH
        object: two concurrent requests to the same host would overwrite each
        other's usage. The per-instance exit code is kept, because an empty dump
        (no peers) is not a failure while a non-zero code is.
        """
        entries = []
        seen = set()
        for proto in protocol_types or []:
            container = self._container_name(proto)
            if not container or container in seen:
                continue
            seen.add(container)
            # Skip a container known to be stopped, but do NOT force a
            # `docker ps` just for this check: on a legacy-only cold request
            # prefetch_awg_state is empty and that would add a second command.
            ps = getattr(self.ssh, '_docker_ps_cache', None)
            states = ps[1] if ps else None
            if states is not None and container in states:
                if states[container] != 'running':
                    continue
            else:
                # No shared docker ps snapshot (for example a legacy-only
                # request, where prefetch_awg_state skips the instance): ask
                # for the state directly. A stopped container makes `show all`
                # fail, which used to mark the whole light answer incomplete.
                state = self._snapshot_state(container)
                if state and not state[1]:
                    continue
            entries.append((proto, container, self._wg_binary(proto)))
        cache = {'_ts': time.time(), 'usage': {}}
        if not entries:
            return cache
        marker = '@@USAGE_' + uuid.uuid4().hex + '@@'
        script = []
        for proto, container, binary in entries:
            script.append(f'echo "{marker} {proto}"')
            script.append(f'docker exec {container} {binary} show all 2>/dev/null')
            script.append('rc=$?')
            script.append('echo')
            script.append(f'echo "@@RC@@ {proto} $rc"')
        out, err, code = self._run_script('\n'.join(script), timeout=60)
        if code != 0:
            logger.warning(
                "prefetch_awg_usage composite command failed (exit %s): %s",
                code, err)
            return None
        # A marker or a payload can arrive without a trailing newline, so split
        # on the marker anywhere in the stream instead of only at line start.
        usage = {}
        current = None
        buffer = []
        for piece in re.split(
                '(' + re.escape(marker) + r'[^\n]*|@@RC@@ [^\n]+)', out or ''):
            if piece.startswith(marker):
                if current is not None:
                    usage[current]['out'] = '\n'.join(buffer)
                current = piece[len(marker):].strip()
                usage[current] = {'out': '', 'rc': None}
                buffer = []
            elif piece.startswith('@@RC@@ ') and current is not None:
                parts = piece.split()
                if len(parts) == 3 and parts[1] == current:
                    try:
                        usage[current]['rc'] = int(parts[2])
                    except ValueError:
                        usage[current]['rc'] = None
            elif current is not None:
                buffer.append(piece)
        if current is not None:
            usage[current]['out'] = '\n'.join(buffer)
        cache['usage'] = usage
        return cache

    def usage_for(self, protocol_type, cache=None):
        """Return (parsed show data, exit code) from a usage dump.

        `cache` is the value returned by `prefetch_awg_usage` for THIS request;
        looking it up on the SSH object would mix concurrent requests.
        `None` for the data means the prefetch did not run for this instance;
        `rc == 0` with empty data means "no peers", not a failure.
        """
        entry = ((cache or {}).get('usage') or {}).get(protocol_type)
        if entry is None:
            return None, None
        return self._parse_wg_show(entry.get('out') or ''), entry.get('rc')

    def _run_script(self, script, timeout=30):
        """Композитный скрипт на удалённом хосте.

        run_sudo_command для не-root подставляет `sudo` перед первым словом
        строки, а `p="..."` или `for ...; do` под sudo не запускаются, и вся
        цепочка молча уходит в непривилегированный шелл. Поэтому на не-root
        подключении скрипт уходит как `sudo sh -c '<base64> | base64 -d | sh'`:
        привилегирован весь конвейер, а base64 сохраняет кавычки внутри.
        На root-подключении команда идёт как есть.
        """
        if getattr(self.ssh, '_is_root', True):
            return self.ssh.run_sudo_command(script, timeout=timeout)
        encoded = b64encode(script.encode('utf-8')).decode('ascii')
        return self.ssh.run_sudo_command(
            "sh -c 'echo " + encoded + " | base64 -d | sh'", timeout=timeout)

    def prefetch_ip_status(self, protocol_types):
        """Один SSH-вызов на весь IPv6-статус всех запущенных инстансов.

        get_ip_status раньше тратил 2-4 команды на инстанс (disable_ipv6,
        exit0.conf, конфиг, clientsTable): на host-b это 30 команд и ~7.7 с
        на каждой загрузке страницы и раз в минуту поллингом. Здесь всё это
        снимается одним композитным вызовом и кладётся в тот же ssh._awg_batch,
        который читают _get_server_config/_get_clients_table, поэтому
        per-instance SSH-команд после prefetch не остаётся.
        """
        containers = []
        for proto in protocol_types:
            cname = self._container_name(proto)
            state = self._snapshot_state(cname)
            # A missing snapshot is not a stopped container: probe that one
            # container directly instead of silently skipping it. A second
            # docker_container_state() call would only repeat the failed
            # snapshot, so the probe is a plain docker ps.
            running = state[1] if state is not None else self._running_direct(cname)
            if running:
                containers.append(cname)
        if not containers:
            with _awg_batch_lock_of(self.ssh):
                self.ssh._awg_batch = {'_ts': time.time(), 'containers': {}}
            return
        clients_marker = '@@CLIENTS_' + uuid.uuid4().hex + '@@'
        disable_marker = '@@DISABLE_' + uuid.uuid4().hex + '@@'
        exit_marker = '@@EXIT_' + uuid.uuid4().hex + '@@'
        container_marker = '@@CONTAINER_' + uuid.uuid4().hex + '@@'
        # Всё по одному контейнеру снимается ОДНИМ `docker exec`: на host-b
        # сам exec стоит ~0.25 с, и четыре отдельных exec на инстанс (28 на
        # сервер) съедали больше, чем экономили убранные SSH-круги.
        # `rc=$?` снимается сразу после команды, перевод строки добавляется
        # после него: `cat` без завершающего \n иначе склеил бы свою последнюю
        # строку с маркером (та же ловушка, что в prefetch_awg_state).
        # Конфиг: у legacy-инстанса он в wg0.conf, у остальных - в awg0.conf.
        cmd = (
            'for c in ' + ' '.join(containers) + '; do '
            'echo "' + container_marker + ' $c"; '
            'docker exec "$c" sh -c \''
            'cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null; rc=$?; '
            'echo; echo "' + disable_marker + ' $rc"; '
            'if [ -f ' + EXIT_CONF + ' ]; then '
            'grep -E "^# (ExitUid|ExitName|Obfuscation|DnsViaExit) =|^Address|^Endpoint" '
            + EXIT_CONF + '; echo "' + exit_marker + ' 0"; '
            'else echo "' + exit_marker + ' 9"; fi; '
            'if [ -s /opt/amnezia/awg/awg0.conf ]; then '
            'cat /opt/amnezia/awg/awg0.conf; '
            'else cat /opt/amnezia/awg/wg0.conf 2>/dev/null; fi; echo; '
            'echo "' + clients_marker + '"; '
            'cat /opt/amnezia/awg/clientsTable 2>/dev/null; echo'
            '\'; '
            'done'
        )
        out, err, code = self._run_script(cmd, timeout=60)
        if code != 0:
            logger.warning(
                "IPv6 status prefetch composite command failed (exit %s): %s"
                % (code, err))
            with _awg_batch_lock_of(self.ssh):
                self.ssh._awg_batch = None
            return
        batch = {}
        parts = re.split('(' + re.escape(container_marker) + r' [^\n]+)', out or '')
        for index in range(1, len(parts), 2):
            name = parts[index].split(' ', 1)[1].strip()
            remainder = parts[index + 1] if index + 1 < len(parts) else ''
            sections = {}
            # Порядок секций задаёт сама команда: disable -> exit -> конфиг.
            for key, marker in (('disable', disable_marker), ('exit', exit_marker)):
                match = re.search(re.escape(marker) + r' (-?\d+)', remainder)
                if not match:
                    sections[key] = ('', 1)
                    continue
                sections[key] = (remainder[:match.start()], int(match.group(1)))
                remainder = remainder[match.end():]
            config_part, _, clients_part = remainder.partition(clients_marker)
            batch[name] = {
                'config': config_part.strip('\n'),
                'clients': clients_part.strip('\n'),
                'disable_ipv6': sections['disable'][0].strip(),
                'exit': sections['exit'][0].strip(),
                'exit_rc': sections['exit'][1],
            }
        with _awg_batch_lock_of(self.ssh):
            self.ssh._awg_batch = {'_ts': time.time(), 'containers': batch}

    def _batch_entry(self, container_name):
        with _awg_batch_lock_of(self.ssh):
            batch = getattr(self.ssh, '_awg_batch', None)
            # Mock-based fakes expose every attribute: without the isinstance
            # guard the timestamp arithmetic below raises on them.
            if not isinstance(batch, dict):
                return None
            stamp = batch.get('_ts', 0)
            if not isinstance(stamp, (int, float)) or time.time() - stamp > 15:
                return None
            containers = batch.get('containers')
            if not isinstance(containers, dict):
                return None
            entry = containers.get(container_name)
        return entry if isinstance(entry, dict) else None

    def prepare_host(self, protocol_type, allow_ipv6=True):
        """Prepare host for container (mirrors prepare_host.sh).

        `allow_ipv6` is False when the admin explicitly disabled IPv6 or the
        AWG_IPV6 environment variable forces IPv4-only. The host-level Docker
        setting must then stay untouched: enabling it anyway would contradict
        the preference and restart Docker for nothing.
        """
        container_name = self._container_name(protocol_type)
        dockerfile_folder = f"/opt/amnezia/{container_name}"
        allow_ipv6_flag = 1 if allow_ipv6 else 0
        script = f"""
mkdir -p {dockerfile_folder}
ALLOW_IPV6={allow_ipv6_flag}
if ! docker network ls | grep -q amnezia-dns-net; then
  docker network create --driver bridge --subnet=172.29.172.0/24 --opt com.docker.network.bridge.name=amn0 amnezia-dns-net
fi
# Enable Docker IPv6 when the host has a global IPv6 address. Without this
# containers get no IPv6 route and dual-stack tunnels silently fall back
# to IPv4-only. Also enable ip6tables (+experimental): without them Docker
# sets no NAT66 for the fixed-cidr-v6 ULA subnet and v6 traffic blackholes.
# daemon.json is merged (not overwritten) and backed up. Docker is
# restarted only when the file actually changed AND no amnezia-* or panel
# containers are running - restarting the daemon mid-install kills every
# container on the host (tunnels drop, a dockerized panel dies with its
# own install request). Otherwise the restart is deferred and reported
# as AWP_DOCKER_IPV6=pending so the install log can warn the admin.
if [ "$ALLOW_IPV6" = "1" ] && ip -6 -o addr show scope global 2>/dev/null | grep -q inet6; then
  cp /etc/docker/daemon.json /etc/docker/daemon.json.bak.awp 2>/dev/null
  IPV6_STATE=$(python3 - <<'PYEOF' 2>/dev/null
import json, os
p = '/etc/docker/daemon.json'
d = {{}}
if os.path.exists(p):
    try:
        d = json.load(open(p))
    except Exception:
        print('invalid')
        raise SystemExit(0)
need = {{'ipv6': True, 'experimental': True, 'ip6tables': True}}
changed = False
for k, v in need.items():
    if d.get(k) != v:
        d[k] = v; changed = True
if 'fixed-cidr-v6' not in d:
    d['fixed-cidr-v6'] = 'fd00:42::/64'; changed = True
if changed:
    json.dump(d, open(p, 'w'), indent=2)
print('changed' if changed else 'ok')
PYEOF
)
  if [ "$IPV6_STATE" = "invalid" ]; then
    # Never overwrite a file we cannot parse: it may hold foreign keys.
    echo "AWP_DOCKER_IPV6=invalid"
  elif [ "$IPV6_STATE" = "changed" ]; then
    if docker ps --format '{{{{.Names}}}}' 2>/dev/null | grep -qiE '^amnezia-|panel'; then
      echo "AWP_DOCKER_IPV6=pending"
    else
      systemctl restart docker
      echo "AWP_DOCKER_IPV6=restarted"
    fi
  elif [ "$IPV6_STATE" = "ok" ]; then
    echo "AWP_DOCKER_IPV6=ok"
  elif grep -q '"ipv6"' /etc/docker/daemon.json 2>/dev/null; then
    echo "AWP_DOCKER_IPV6=ok"
  else
    echo '{{"ipv6": true, "fixed-cidr-v6": "fd00:42::/64", "experimental": true, "ip6tables": true}}' > /etc/docker/daemon.json
    echo "AWP_DOCKER_IPV6=pending"
  fi
fi
"""
        out, err, code = self.ssh.run_sudo_script(script)
        if code != 0:
            logger.warning(f"prepare_host warning: {err}")
        for line in (out or '').splitlines():
            if line.startswith('AWP_DOCKER_IPV6='):
                return line.split('=', 1)[1].strip()
        return None

    # Kernel module version that supports AWG 3.1 features and stays
    # backward-compatible with AWG 2.0 configs.
    AWG_MODULE_VERSION = "3.1.20260812"
    AWG_MODULE_REPO = "https://github.com/amnezia-vpn/amneziawg-linux-kernel-module.git"

    def setup_kernel_module(self):
        """Install the amneziawg kernel module via DKMS (best effort).

        Without the module, awg-quick inside the container falls back to
        the userspace amneziawg-go implementation, which is noticeably
        slower under load. The container mounts /lib/modules and has
        SYS_MODULE capability, so once the module exists on the host,
        awg-quick picks it automatically on (re)start.

        Skipped (userspace fallback) when:
        - module already present
        - Secure Boot is enabled (unsigned module would not load)
        - kernel headers / build tools cannot be installed
        - the DKMS build fails (e.g. very old kernels)
        """
        v = self.AWG_MODULE_VERSION
        script = f"""
CUR=$(modinfo amneziawg 2>/dev/null | awk '/^version:/{{print $2; exit}}')
if [ -n "$CUR" ]; then
    # Never downgrade: a newer (or equal) module is left untouched.
    NEWEST=$(printf '%s\\n%s\\n' "$CUR" "{v}" | sort -V | tail -1)
    if [ "$NEWEST" = "$CUR" ]; then
        echo "KERNEL_MODULE: ok: already present ($CUR)"
        exit 0
    fi
fi
if [ -n "$CUR" ]; then
    # An older module is present: upgrade. The module can only be
    # unloaded when no tunnel uses it; otherwise defer the upgrade.
    if docker ps --format '{{{{.Names}}}}' 2>/dev/null | grep -q '^amnezia-awg'; then
        echo "KERNEL_MODULE: skipped: $CUR installed, {v} wanted; stop the AWG containers to upgrade"
        exit 0
    fi
    if ! modprobe -r amneziawg 2>/dev/null; then
        echo "KERNEL_MODULE: skipped: version $CUR present but in use by running tunnels; stop all AWG containers and reinstall to upgrade to {v}"
        exit 0
    fi
    dkms remove "amneziawg/$CUR" --all >/dev/null 2>&1 || true
    echo "KERNEL_MODULE: upgrading from $CUR"
fi
if command -v mokutil >/dev/null 2>&1 && mokutil --sb-state 2>/dev/null | grep -qi 'enabled'; then
    echo "KERNEL_MODULE: skipped: Secure Boot enabled (unsigned module would not load)"
    exit 0
fi
KVER=$(uname -r)
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
if ! apt-get install -y -qq dkms "linux-headers-$KVER" git make gcc >/tmp/awg-kmod.log 2>&1; then
    if ! apt-cache show "linux-headers-$KVER" >/dev/null 2>&1; then
        echo "KERNEL_MODULE: failed: headers for the running kernel $KVER are no longer in the repos - upgrade the kernel (apt install linux-image-amd64) and reboot, then reinstall the protocol"
    else
        echo "KERNEL_MODULE: failed: cannot install build tools: $(tail -3 /tmp/awg-kmod.log | tr '\\n' ' ' | cut -c1-300)"
    fi
    exit 1
fi
rm -rf /tmp/awg-module
if ! git clone --depth 1 --branch v{v} {self.AWG_MODULE_REPO} /tmp/awg-module >>/tmp/awg-kmod.log 2>&1; then
    echo "KERNEL_MODULE: failed: cannot clone the module repo (github.com unreachable?)"
    exit 1
fi
cd /tmp/awg-module/src
sed -i 's/^PACKAGE_VERSION=.*/PACKAGE_VERSION="{v}"/' dkms.conf
if dkms status -m amneziawg -v "{v}" 2>/dev/null | grep -q .; then
    # A stale DKMS tree entry for the target version breaks `dkms add`.
    dkms remove "amneziawg/{v}" --all >/dev/null 2>&1 || true
fi
if ! dkms add . >>/tmp/awg-kmod.log 2>&1; then
    echo "KERNEL_MODULE: failed: dkms add failed: $(tail -3 /tmp/awg-kmod.log | tr '\\n' ' ' | cut -c1-300)"
    exit 1
fi
if ! dkms build amneziawg/{v} >>/tmp/awg-kmod.log 2>&1; then
    REASON=$(tail -5 /var/lib/dkms/amneziawg/{v}/build/make.log 2>/dev/null | tr '\\n' ' ' | cut -c1-300)
    echo "KERNEL_MODULE: failed: dkms build failed: ${{REASON:-see /var/lib/dkms/amneziawg/{v}/build/make.log}}"
    exit 1
fi
if ! dkms install amneziawg/{v} >>/tmp/awg-kmod.log 2>&1; then
    echo "KERNEL_MODULE: failed: dkms install failed: $(tail -3 /tmp/awg-kmod.log | tr '\\n' ' ' | cut -c1-300)"
    exit 1
fi
if ! modprobe amneziawg 2>/tmp/awg-kmod.log; then
    echo "KERNEL_MODULE: failed: module built but modprobe failed: $(tail -2 /tmp/awg-kmod.log | tr '\\n' ' ' | cut -c1-200)"
    exit 1
fi
cd / && rm -rf /tmp/awg-module
echo "KERNEL_MODULE: ok: installed {v}"
"""
        try:
            out, err, code = self.ssh.run_sudo_script(script, timeout=600)
            marker = ''
            for line in (out or '').splitlines():
                if line.startswith('KERNEL_MODULE:'):
                    marker = line.split(':', 1)[1].strip()
                    logger.info(f"setup_kernel_module: {line}")
            if not marker:
                logger.warning(f"setup_kernel_module: no marker, userspace fallback: {err}")
                return 'failed: no result (SSH or script error)'
            return marker
        except Exception as err:
            logger.warning(f"setup_kernel_module warning (userspace fallback): {err}")
            return f'failed: {err}'

    def setup_firewall(self):
        """Setup host firewall (mirrors setup_host_firewall.sh).

        Also raises net.netfilter.nf_conntrack_max: the default on small
        VMs can be as low as ~7680 entries, and every client flow through
        the NAT consumes one entry. A full conntrack table makes the
        kernel silently drop packets ("nf_conntrack: table full"), which
        users see as random connection freezes. 262144 is a safe value
        for a VPN gateway; persisted via /etc/sysctl.d.
        """
        script = ICMP_ECHO_ALLOW_SCRIPT + """
sysctl -w net.ipv4.ip_forward=1
sysctl -w net.ipv6.conf.all.forwarding=1 2>/dev/null || true
iptables -C FORWARD -j DOCKER-USER 2>/dev/null || iptables -A FORWARD -j DOCKER-USER 2>/dev/null
if [ -f /proc/sys/net/netfilter/nf_conntrack_max ]; then
    cur=$(cat /proc/sys/net/netfilter/nf_conntrack_max)
    if [ "$cur" -lt 262144 ] 2>/dev/null; then
        printf '%s\n' 'net.netfilter.nf_conntrack_max = 262144' > /etc/sysctl.d/98-awp-conntrack.conf
        sysctl -w net.netfilter.nf_conntrack_max=262144
    fi
fi
"""
        self.ssh.run_sudo_script(script)
        return True

    def setup_host_tuning(self):
        """Enable persistent BBR and HTTP/2-friendly host TCP tuning.

        BBR is available in all kernels >= 4.9 (any modern Debian/Ubuntu).
        If the tcp_bbr module is not loaded, load it and persist across
        reboots. Falls back silently when the kernel has no BBR support.
        The 64 MiB wmem ceiling follows NaiveProxy's performance guide: it is
        an auto-tuning limit, not memory allocated to every connection. Avoid
        periodic slow-start on persistent HTTP/2 connections as recommended
        there too; do not set tcp_notsent_lowat without a workload benchmark.
        """
        script = """
set -e
if ! sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null | grep -qw bbr; then
    modprobe tcp_bbr 2>/dev/null || true
fi
if sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null | grep -qw bbr; then
    echo tcp_bbr > /etc/modules-load.d/awp-bbr.conf
    printf '%s\\n' \\
        'net.core.default_qdisc = fq' \\
        'net.ipv4.tcp_congestion_control = bbr' \\
        'net.ipv4.tcp_wmem = 4096 131072 67108864' \\
        'net.ipv4.tcp_slow_start_after_idle = 0' \\
        > /etc/sysctl.d/99-awp-bbr.conf
    sysctl -w net.core.default_qdisc=fq
    sysctl -w net.ipv4.tcp_congestion_control=bbr
    sysctl -w 'net.ipv4.tcp_wmem=4096 131072 67108864'
    sysctl -w net.ipv4.tcp_slow_start_after_idle=0
fi
"""
        try:
            self.ssh.run_sudo_script(script)
        except Exception as err:
            logger.warning(f"setup_host_tuning warning: {err}")
        return True

    def get_host_tuning(self):
        """Read live network-tuning state for the whole server (host + all
        AWG containers + xray containers with their core version). Used by
        the server-level "Host tuning" modal.
        """
        script = """
echo "HOST_CC=$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null)"
echo "HOST_QDISC=$(sysctl -n net.core.default_qdisc 2>/dev/null)"
echo "HOST_CONNTRACK=$(cat /proc/sys/net/netfilter/nf_conntrack_max 2>/dev/null)"
echo "HOST_CONNTRACK_COUNT=$(cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null)"
echo "HOST_BACKLOG=$(sysctl -n net.core.netdev_max_backlog 2>/dev/null)"
echo "HOST_SOMAXCONN=$(sysctl -n net.core.somaxconn 2>/dev/null)"
echo "HOST_AWG_MODULE=$(modinfo amneziawg 2>/dev/null | awk '/^version:/{print $2; exit}')"
for c in $(docker ps -a --format '{{.Names}}' | grep -E '^amnezia-(awg|exit|xray)' | sort); do
  echo "CT_NAME=$c"
  if docker ps --format '{{.Names}}' | grep -qx "$c"; then
    echo "CT_RUNNING=1"
    case "$c" in
      amnezia-xray*)
        echo "CT_VERSION=$(docker exec "$c" /usr/bin/xray version 2>/dev/null | awk '/^Xray /{print $2; exit}')"
        ;;
      *)
        docker exec "$c" sh -c 'for p in net.core.rmem_max net.core.wmem_max net.ipv4.tcp_fastopen net.ipv4.tcp_mtu_probing; do echo "CTK_$p=$(sysctl -n $p 2>/dev/null)"; done; echo "CTK_nofile=$(ulimit -n)"' 2>/dev/null
        ;;
    esac
  else
    echo "CT_RUNNING=0"
  fi
done
"""
        # A multi-line script has to go through run_sudo_script: `sudo <script>`
        # only elevates its first line, so every `docker` call below would run
        # unprivileged and the container list would silently come back empty.
        out, err, code = self.ssh.run_sudo_script(script, timeout=60)
        info = {'host': {}, 'containers': []}
        if code != 0 or not out:
            return info
        current = None
        for line in out.splitlines():
            if '=' not in line:
                continue
            key, _, val = line.partition('=')
            key, val = key.strip(), val.strip()
            if key.startswith('HOST_'):
                info['host'][key[5:].lower()] = val
            elif key == 'CT_NAME':
                current = {'name': val, 'running': False, 'ct': {}}
                info['containers'].append(current)
            elif key == 'CT_RUNNING' and current is not None:
                current['running'] = val == '1'
            elif key == 'CT_VERSION' and current is not None:
                current['version'] = val
            elif key.startswith('CTK_') and current is not None:
                current['ct'][key[4:]] = val
        return info

    # A Docker Hub base image cannot be resolved when the host cannot reach
    # auth.docker.io: networks that block Cloudflare time out there even
    # though registry-1.docker.io itself answers. The tunnel needs no
    # registry, so a host that already carries the base image is rebuilt
    # without --pull instead of failing the whole install.
    REGISTRY_FAILURE_MARKERS = (
        'failed to authorize',
        'failed to fetch anonymous token',
        'failed to resolve source metadata',
        'auth.docker.io',
        'deadlineexceeded',
        'i/o timeout',
        'net/http: request canceled',
        'no such host',
        'connection refused',
    )

    @classmethod
    def _looks_like_registry_failure(cls, detail):
        """True when a build log says the base image could not be fetched."""
        text = (detail or '').lower()
        return any(marker in text for marker in cls.REGISTRY_FAILURE_MARKERS)

    def _base_image_present(self, image):
        """True when the base image tag exists locally, so --pull is moot."""
        out, _, code = self.ssh.run_sudo_command(
            f"docker image inspect {image} >/dev/null 2>&1 && echo yes",
            timeout=30)
        return code == 0 and 'yes' in (out or '')

    def _docker_build_once(self, container_name, dockerfile_folder,
                           pull=True, progress=None):
        """Run `docker build` detached and return (exit code, failure tail).

        On flaky links the SSH channel dies seconds into the build while the
        docker daemon keeps building - a synchronous wait then reports a
        false failure for a build that actually succeeded. Detached, the
        build is immune to channel/transport drops; each poll is a fresh
        short channel.
        """
        pull_flag = ' --pull' if pull else ''
        build_log = f"/tmp/docker-build-{container_name}.log"
        code_file = f"{build_log}.code"
        self.ssh.run_sudo_command(f"rm -f {build_log} {code_file}")
        self.ssh.run_sudo_command(
            f"nohup sh -c 'docker build --no-cache{pull_flag} -t {container_name} "
            f"{dockerfile_folder} > {build_log} 2>&1; echo $? > {code_file}' "
            f">/dev/null 2>&1 &",
            timeout=30
        )
        if progress:
            progress('build', f'docker build --no-cache{pull_flag} started', 42)
        build_started = time.time()
        next_tail = build_started + 10
        build_code = None
        deadline = build_started + 900
        while time.time() < deadline:
            time.sleep(5)
            out, err, code = self.ssh.run_sudo_command(
                f"cat {code_file} 2>/dev/null", timeout=30)
            if code == 0 and (out or '').strip().isdigit():
                build_code = int(out.strip())
                break
            if progress and time.time() >= next_tail:
                next_tail = time.time() + 10
                tail, _, _ = self.ssh.run_sudo_command(
                    f"tail -n 1 {build_log} 2>/dev/null", timeout=15)
                line = (tail or '').strip()
                if line:
                    percent = 45 + min(30, int((time.time() - build_started) / 4))
                    progress('build', line[-500:], percent)
        if build_code is None:
            raise RuntimeError(
                f"Build did not finish within 900s; "
                f"full log on the server: {build_log}")
        if build_code == 0:
            return 0, ''
        out, err, _ = self.ssh.run_sudo_command(
            f"tail -c 6000 {build_log}", timeout=30)
        detail = (out or '').strip() or (
            f"no output; full log on the server: {build_log}")
        return build_code, detail

    def _build_container_image(self, container_name, dockerfile_folder, image,
                               progress=None):
        """Build the instance image, falling back to the local base image.

        Returns (exit code, failure tail, fallback note or None). The note is
        shown in the install log so the operator knows the fast path (fresh
        base image) was not available.
        """
        code, detail = self._docker_build_once(
            container_name, dockerfile_folder, pull=True, progress=progress)
        if code == 0:
            return code, detail, None
        if not (self._looks_like_registry_failure(detail)
                and self._base_image_present(image)):
            return code, detail, None
        note = (f"Docker Hub is unreachable from this host; built from the "
                f"local base image {image} without --pull")
        if progress:
            progress('build', 'registry unreachable, rebuilding from the '
                              'local base image', 45)
        code, detail = self._docker_build_once(
            container_name, dockerfile_folder, pull=False, progress=progress)
        if code != 0:
            note += ' (retry failed)'
        return code, detail, note

    def _build_failure_message(self, detail, image):
        """Explain a build failure, naming the registry when that is the cause."""
        if self._looks_like_registry_failure(detail):
            return (
                f"Failed to build container: the host cannot reach Docker Hub "
                f"to fetch the base image {image} (auth.docker.io is "
                f"unreachable). Configure a registry mirror in "
                f"/etc/docker/daemon.json (\"registry-mirrors\") or preload the "
                f"image on the host, then reinstall. Original error: {detail}")
        return f"Failed to build container: {detail}"

    def install_protocol(self, protocol_type, port=None, awg_params=None,
                         mtu=None, dns=None, special_junk=None, dns6=None,
                         progress=None, ipv6_preference=None, warp_ctx=None,
                         i1_domain=None, i1_pool=None):
        """
        Full installation of AWG or AWG-Legacy protocol.
        Steps: install docker -> prepare host -> build container ->
               configure container -> run container -> setup firewall

        mtu/dns end up in the generated client configs; special_junk is an
        {'i1': ..., 'i5': ...} mapping overriding the generated I1-I5.
        i1_domain picks the domain of the generated packet; an explicit
        special_junk wins over it.
        """
        if port is None:
            port = AWG_DEFAULTS['port']
        # Reject anything but 1..65535 before it can reach Docker or a shell:
        # this port is interpolated into `docker run -p` and the start script.
        from managers.port_validation import canonical_port
        port = canonical_port(port)

        base_proto = self._base_protocol(protocol_type)
        if awg_params is None:
            awg_params = generate_awg_params(
                # AWG 2.0: ranged H1-H4 ("min-max"). AWG 3.1: fixed 1,2,3,4
                # per the official docs (custom headers off, Header
                # Protection hides the message type) - same as the native
                # AmneziaVPN client generates.
                use_ranges=(base_proto in (self.AWG, self.AWG2)),
                awg3=(base_proto == self.AWG3),
                # None = pick a domain at random: an install that never
                # touched the I1 UI still must not inherit the public default.
                i1_domain=i1_domain,
                i1_pool=i1_pool,
            )

        if special_junk is not None:
            # An explicit mapping replaces the generated set outright, so
            # clearing I1 in the UI actually clears it.
            for key in SPECIAL_JUNK_KEYS:
                awg_params.pop(key, None)
            awg_params.update(normalize_special_junk(special_junk))

        # Явно заданный из UI MTU побеждает. Иначе выводим его из фактической
        # обфускации: AWG_DEFAULTS['mtu'] (1376) старше ContentPaddingAddition и
        # переполняет линк 1500 на 3.x. На момент установки реальный MTU
        # аплинка неизвестен, поэтому safe_client_mtu остаётся консервативным;
        # mtu_or_fail всё равно стоит здесь, чтобы будущая передача реального
        # линка не превратила unfeasible-бюджет в строку "MTU = None" и не
        # дошла до записи конфига/SSH.
        if mtu:
            mtu = str(mtu).strip()
        else:
            mtu = str(mtu_or_fail(safe_client_mtu(awg_params)))
        dns = (dns or '').strip() or self._default_dns()

        container_name = self._container_name(protocol_type)
        docker_image = self._docker_image(protocol_type)
        config_path = self._config_path(protocol_type)
        wg_bin = self._wg_binary(protocol_type)
        quick_bin = self._quick_binary(protocol_type)
        iface = self._interface_name(protocol_type)

        results = []
        streamed = 0

        def flush(stage, percent=None):
            """Stream every log line produced since the previous checkpoint."""
            nonlocal streamed
            if progress:
                for message in results[streamed:]:
                    progress(stage, message, percent)
            streamed = len(results)

        # Step 1: Install Docker
        if not self.check_docker_installed():
            results.append("Installing Docker...")
            self.install_docker()
            results.append("Docker installed successfully")
        else:
            results.append("Docker already installed")
        flush('docker', 12)

        # Step 2: Prepare host. Docker IPv6 is host-level, but an explicit
        # IPv4-only preference (or AWG_IPV6=off) must not enable it: the
        # install gate and the admin's choice say IPv4-only is intended.
        results.append("Preparing host...")
        env_mode = os.environ.get(AWG_IPV6_ENV, 'auto').strip().lower()
        docker_ipv6 = self.prepare_host(
            protocol_type,
            allow_ipv6=(env_mode not in IPV6_FORCE_OFF
                        and ipv6_preference is not False))
        results.append("Host prepared")
        if docker_ipv6 == 'pending':
            results.append(
                "! Docker IPv6 was enabled in /etc/docker/daemon.json, but Docker "
                "was NOT restarted because other containers are running. Tunnels "
                "stay IPv4-only until you run: systemctl restart docker"
            )
        elif docker_ipv6 == 'restarted':
            results.append("Docker restarted to apply IPv6 config")
        elif docker_ipv6 == 'invalid':
            results.append(
                "! /etc/docker/daemon.json is not valid JSON, so Docker IPv6 was "
                "not enabled and the file was left untouched. Fix the file, then "
                "apply the Docker IPv6 settings from the server page."
            )
        flush('host', 22)

        # Step 2.5: Kernel module (best effort, userspace fallback)
        results.append("Checking amneziawg kernel module...")
        km = self.setup_kernel_module()
        if km.startswith('ok'):
            detail = km.split(':', 1)[1].strip() if ':' in km else ''
            results.append(f"Kernel module ready ({detail})" if detail else "Kernel module ready")
        elif km.startswith('skipped'):
            results.append(f"Kernel module skipped, userspace mode (amneziawg-go): {km.split(':', 1)[-1].strip()}")
        else:
            results.append(f"Kernel module failed, userspace mode (amneziawg-go): {km.split(':', 1)[-1].strip()}")
        flush('host', 28)

        # Step 2.6: warn about sibling AWG containers whose image still carries
        # awg-tools of another version than the host kernel module - such a
        # pair fails setconf with EINVAL and the tunnel silently stays down
        # (the new start.sh self-heals via userspace, but a stale image should
        # be rebuilt by reinstalling that instance).
        module_v = self._host_awg_module_version()
        if module_v and base_proto in (self.AWG, self.AWG2, self.AWG3):
            out, _, _ = self.ssh.run_sudo_command(
                "docker ps --format '{{.Names}}' | grep -E '^amnezia-awg' || true"
            )
            for cname in out.split():
                if cname == self._container_name(protocol_type):
                    continue
                tv, _, _ = self.ssh.run_sudo_command(
                    f"docker exec {cname} sh -c \"awg --version 2>/dev/null | grep -oE '[0-9]+\\.[0-9]+\\.[0-9]+' | head -1\" 2>/dev/null"
                )
                tools_v = tv.strip()
                if tools_v and tools_v != module_v:
                    results.append(
                        f"! {cname}: awg-tools {tools_v} vs kernel module {module_v} mismatch - "
                        f"the tunnel self-heals in userspace mode on restart, but reinstall "
                        f"this instance to rebuild its image and keep the fast kernel datapath."
                    )
        flush('host', 30)

        # Step 3: Remove old container if exists
        if self.check_protocol_installed(protocol_type):
            results.append("Removing old container...")
            # AWG containers keep /opt/amnezia/awg (peers, keys, clientsTable)
            # INSIDE the container - there is no bind mount, so docker rm is
            # irreversible data loss. Snapshot it to the host first.
            self._backup_container_state(container_name, results)
            self.remove_container(protocol_type)
            results.append("Old container removed")
        flush('host', 35)

        # Step 4: Build/Pull container
        if base_proto == self.AWG3:
            module_version = self._host_awg_module_version()
            if module_version and not self._module_supports_awg3(module_version):
                results.append(
                    f"! Host amneziawg kernel module {module_version} predates "
                    f"AWG 3.1, the tunnel will run on userspace amneziawg-go "
                    f"(slower). Upgrade the module to 3.1+ for the kernel "
                    f"datapath."
                )
        results.append("Pulling Docker image...")
        flush('build', 40)
        dockerfile_folder = f"/opt/amnezia/{container_name}"
        old_image_id = docker_image_cleanup.image_id(self.ssh, container_name)

        dockerfile_content = self._dockerfile_content(
            docker_image,
            AWG_QUICK_FORCE_USERSPACE_PATCH if base_proto in (self.AWG, self.AWG2, self.AWG3) else '',
        )
        self.ssh.run_sudo_command(f"mkdir -p {dockerfile_folder}")
        self.ssh.upload_file_sudo(dockerfile_content, f"{dockerfile_folder}/Dockerfile", mode=0o600)

        # Run the build detached (see _docker_build_once) and, if the host
        # cannot reach Docker Hub, retry from the local base image.
        build_code, detail, fallback_note = self._build_container_image(
            container_name, dockerfile_folder, docker_image, progress)
        if fallback_note:
            results.append(f"! {fallback_note}")
        if build_code != 0:
            raise RuntimeError(
                self._build_failure_message(detail, docker_image))
        results.append("Docker image built successfully")
        # Building under the same tag leaves the previous image behind as
        # <none>:<none>; drop exactly the one this build replaced.
        docker_image_cleanup.drop_replaced_image(self.ssh, container_name, old_image_id)
        flush('build', 75)

        # Step 5: Run container
        results.append("Starting container...")
        # Detect host IPv6 BEFORE creating the container: the netns
        # disable_ipv6 flags are fixed at container creation time, see
        # _docker_run_cmd.
        ipv6_enabled = self._detect_server_ipv6(preference=ipv6_preference)
        run_cmd = self._docker_run_cmd(container_name, container_name, port, ipv6_enabled)

        out, err, code = self.ssh.run_sudo_command(run_cmd)
        if code != 0:
            raise RuntimeError(f"Failed to run container: {err}")
        if hasattr(self.ssh, 'docker_ps_invalidate'):
            self.ssh.docker_ps_invalidate()

        # Connect to DNS network
        self.ssh.run_sudo_command(f"docker network connect amnezia-dns-net {container_name}")

        # Wait for container to be fully running
        results.append("Waiting for container to start...")
        self._wait_container_running(container_name)
        results.append("Container started")
        flush('run', 80)

        # Step 6: Configure container (generate server keys and config)
        results.append("Configuring AWG...")
        ipv6_enabled = self._detect_server_ipv6(protocol_type,
                                                preference=ipv6_preference)
        results.append(
            "IPv6 works end-to-end, enabling dual-stack tunnel"
            if ipv6_enabled else
            "No usable IPv6 (host or Docker), tunnel will be IPv4-only"
        )
        self._configure_container(protocol_type, port, awg_params, ipv6=ipv6_enabled,
                                  mtu=mtu, dns=dns, dns6=dns6)
        results.append("AWG configured")
        flush('config', 88)

        # Step 7: Upload and run start script
        results.append("Starting AWG service...")
        self._upload_start_script(protocol_type, warp_ctx=warp_ctx)
        self._verify_interface_up(protocol_type)
        results.append("AWG service started")
        flush('config', 90)

        # Step 8: Setup firewall
        results.append("Setting up firewall...")
        self.setup_firewall()
        results.append("Firewall configured")
        flush('firewall', 94)

        # Step 9: Host network tuning (BBR)
        results.append("Applying host network tuning (BBR)...")
        self.setup_host_tuning()
        results.append("Host network tuning applied")
        flush('firewall', 97)

        return {
            'status': 'success',
            'protocol': protocol_type,
            'port': port,
            'awg_params': awg_params,
            'mtu': mtu,
            'dns': dns,
            'log': results,
        }

    def _wait_container_running(self, container_name, timeout=30):
        """Wait for a container to be in 'running' state."""
        import time
        last_status = 'unknown'
        for i in range(timeout // 2):
            out, _, _ = self.ssh.run_sudo_command(
                f"docker inspect --format='{{{{.State.Status}}}}' {container_name}"
            )
            last_status = out.strip().strip("'\"")
            if last_status == 'running':
                logger.info(f"Container {container_name} is running")
                time.sleep(1)
                return True
            logger.info(f"Container {container_name} status: {last_status}, waiting...")
            time.sleep(2)

        # Container failed to start — fetch logs for diagnostics
        logs_out, _, _ = self.ssh.run_sudo_command(
            f"docker logs --tail 50 {container_name} 2>&1"
        )
        raise RuntimeError(
            f"Container {container_name} did not start within {timeout}s "
            f"(status: {last_status}). Logs:\n{logs_out}"
        )

    def _configure_container(self, protocol_type, port, awg_params, ipv6=False,
                             mtu=None, dns=None, dns6=None):
        """Configure the AWG container (generate keys and server config)."""
        container_name = self._container_name(protocol_type)
        wg_bin = self._wg_binary(protocol_type)
        config_path = self._config_path(protocol_type)
        from managers.port_validation import canonical_port
        port = canonical_port(port)

        subnet_ip = self._get_subnet_ip(protocol_type)
        subnet_cidr = self._get_subnet_cidr(protocol_type)
        ipv6_gateway = AWG_DEFAULTS['subnet_ipv6_ip']
        if not self._config_exists(protocol_type):
            # Fresh install (no server config yet): every instance would
            # otherwise fall back to the same default 10.8.1.0/24 and start
            # handing out client IPs that another instance on this host
            # already gave out. Pick a subnet index no other awg/wireguard
            # container uses, for IPv6 as well (fd42:8:N::/64).
            try:
                subnet_index = first_free_subnet_index(self._used_subnet_indexes())
            except Exception:
                subnet_index = 1
            subnet_ip = f"10.8.{subnet_index}.1"
            subnet_cidr = AWG_DEFAULTS['subnet_cidr']
            ipv6_gateway = f"fd42:8:{subnet_index}::1"

        # AWG 3.1 parameters are written only when the protocol asks for them,
        # so awg/awg2 installations keep byte-identical configs.
        awg3_config_lines = ''.join(
            f"{config_key} = {awg_params[param_key]}\n"
            for param_key, config_key in AWG3_PARAM_MAP
            if awg_params.get(param_key)
        )

        special_junk_lines = ''.join(
            f"{param_key.upper()} = {awg_params[param_key]}\n"
            for param_key in SPECIAL_JUNK_KEYS
            if awg_params.get(param_key)
        )

        # MTU and DNS belong to the generated client configs, not to the
        # server interface, so they are stored as comments: awg-quick would
        # otherwise resize the server tunnel and call resolvconf, which the
        # container does not have. _get_mtu/_get_dns read them back.
        client_defaults_lines = (
            f"# MTU = {mtu or AWG_DEFAULTS['mtu']}\n"
            f"# DNS = {dns or self._default_dns()}\n"
        )
        # IPv6 DNS for dual-stack tunnels, stored the same comment way;
        # _get_dns6 reads it back when building client configs.
        if ipv6:
            client_defaults_lines += f"# DNS6 = {dns6 or AWG_DEFAULTS['dns6']}\n"

        address_line = f"{subnet_ip}/{subnet_cidr}"
        if ipv6:
            address_line += f", {ipv6_gateway}/{AWG_DEFAULTS['subnet_ipv6_cidr']}"
        # Build the server config generation script
        if self._base_protocol(protocol_type) in (self.AWG, self.AWG2, self.AWG3):
            config_script = f"""
mkdir -p /opt/amnezia/awg
cd /opt/amnezia/awg
WIREGUARD_SERVER_PRIVATE_KEY=$({wg_bin} genkey)
echo $WIREGUARD_SERVER_PRIVATE_KEY > /opt/amnezia/awg/wireguard_server_private_key.key

WIREGUARD_SERVER_PUBLIC_KEY=$(echo $WIREGUARD_SERVER_PRIVATE_KEY | {wg_bin} pubkey)
echo $WIREGUARD_SERVER_PUBLIC_KEY > /opt/amnezia/awg/wireguard_server_public_key.key

WIREGUARD_PSK=$({wg_bin} genpsk)
echo $WIREGUARD_PSK > /opt/amnezia/awg/wireguard_psk.key

cat > {config_path} <<EOF
[Interface]
PrivateKey = $WIREGUARD_SERVER_PRIVATE_KEY
Address = {address_line}
ListenPort = {port}
Jc = {awg_params['junk_packet_count']}
Jmin = {awg_params['junk_packet_min_size']}
Jmax = {awg_params['junk_packet_max_size']}
S1 = {awg_params['init_packet_junk_size']}
S2 = {awg_params['response_packet_junk_size']}
S3 = {awg_params['cookie_reply_packet_junk_size']}
S4 = {awg_params['transport_packet_junk_size']}
H1 = {awg_params['init_packet_magic_header']}
H2 = {awg_params['response_packet_magic_header']}
H3 = {awg_params['underload_packet_magic_header']}
H4 = {awg_params['transport_packet_magic_header']}
{special_junk_lines}{awg3_config_lines}{client_defaults_lines}EOF
"""
        else:
            # AWG Legacy uses wg commands
            config_script = f"""
mkdir -p /opt/amnezia/awg
cd /opt/amnezia/awg
WIREGUARD_SERVER_PRIVATE_KEY=$({wg_bin} genkey)
echo $WIREGUARD_SERVER_PRIVATE_KEY > /opt/amnezia/awg/wireguard_server_private_key.key

WIREGUARD_SERVER_PUBLIC_KEY=$(echo $WIREGUARD_SERVER_PRIVATE_KEY | {wg_bin} pubkey)
echo $WIREGUARD_SERVER_PUBLIC_KEY > /opt/amnezia/awg/wireguard_server_public_key.key

WIREGUARD_PSK=$({wg_bin} genpsk)
echo $WIREGUARD_PSK > /opt/amnezia/awg/wireguard_psk.key

cat > {config_path} <<EOF
[Interface]
PrivateKey = $WIREGUARD_SERVER_PRIVATE_KEY
Address = {address_line}
ListenPort = {port}
Jc = {awg_params['junk_packet_count']}
Jmin = {awg_params['junk_packet_min_size']}
Jmax = {awg_params['junk_packet_max_size']}
S1 = {awg_params['init_packet_junk_size']}
S2 = {awg_params['response_packet_junk_size']}
H1 = {awg_params['init_packet_magic_header']}
H2 = {awg_params['response_packet_magic_header']}
H3 = {awg_params['underload_packet_magic_header']}
H4 = {awg_params['transport_packet_magic_header']}
{client_defaults_lines}EOF
"""

        out, err, code = self.ssh.run_sudo_command(
            f"docker exec -i {container_name} bash -c {shlex.quote(config_script)}"
        )
        if code != 0:
            raise RuntimeError(f"Failed to configure container: {err}")

    # ===================== CONTAINER BUILDERS =====================
    # Pure string builders (no SSH), pinned by golden fixtures in
    # tests/test_awg_start_script.py so the generated container files can be
    # changed deliberately, never by accident.

    @staticmethod
    def _dockerfile_content(docker_image, userspace_patch):
        """Dockerfile of a protocol container - matches the original from
        client/server_scripts/awg/. `userspace_patch` is the awg-quick sed
        patch for AWG images or '' for the legacy one (it runs wg-quick
        against the plain WireGuard module, which has nothing to fall back
        to)."""
        return (
            f"FROM {docker_image}\n"
            f"\n"
            f'LABEL maintainer="AmneziaVPN"\n'
            f"\n"
            f"RUN apk add --no-cache bash curl dumb-init iptables iproute2 conntrack-tools\n"
            f"RUN apk --update upgrade --no-cache\n"
            f"\n"
            f"{userspace_patch}"
            f"\n"
            f"RUN mkdir -p /opt/amnezia\n"
            f'RUN echo "#!/bin/bash" > /opt/amnezia/start.sh && '
            f'echo "sysctl -p /etc/sysctl.conf 2>/dev/null || true" >> /opt/amnezia/start.sh && '
            f'echo "tail -f /dev/null" >> /opt/amnezia/start.sh\n'
            f"RUN chmod a+x /opt/amnezia/start.sh\n"
            f"\n"
            f"# Network tuning (mirrors AmneziaVPN container tuning)\n"
            f"RUN printf '%s\\n' \\\n"
            f"'fs.file-max = 51200' \\\n"
            f"'net.core.rmem_max = 67108864' \\\n"
            f"'net.core.wmem_max = 67108864' \\\n"
            f"'net.core.netdev_max_backlog = 250000' \\\n"
            f"'net.core.somaxconn = 4096' \\\n"
            f"'net.ipv4.tcp_syncookies = 1' \\\n"
            f"'net.ipv4.tcp_tw_reuse = 1' \\\n"
            f"'net.ipv4.tcp_fin_timeout = 30' \\\n"
            f"'net.ipv4.tcp_keepalive_time = 1200' \\\n"
            f"'net.ipv4.ip_local_port_range = 10000 65000' \\\n"
            f"'net.ipv4.tcp_max_syn_backlog = 8192' \\\n"
            f"'net.ipv4.tcp_max_tw_buckets = 5000' \\\n"
            f"'net.ipv4.tcp_fastopen = 3' \\\n"
            f"'net.ipv4.tcp_mem = 25600 51200 102400' \\\n"
            f"'net.ipv4.tcp_rmem = 4096 87380 67108864' \\\n"
            f"'net.ipv4.tcp_wmem = 4096 65536 67108864' \\\n"
            f"'net.ipv4.tcp_mtu_probing = 1' \\\n"
            f" >> /etc/sysctl.conf && \\\n"
            f"mkdir -p /etc/security && \\\n"
            f"printf '%s\\n' '* soft nofile 51200' '* hard nofile 51200' >> /etc/security/limits.conf\n"
            f"\n"
            f'ENTRYPOINT [ "dumb-init", "/opt/amnezia/start.sh" ]\n'
        )

    @staticmethod
    def _docker_run_cmd(container_name, image, port, ipv6_enabled, host_ip=None):
        """`docker run` command line of a protocol container.

        The IPv6 sysctls have to be passed at creation time: the netns
        disable_ipv6 flags are fixed then, so a container started without
        them can never add an IPv6 address to a tunnel interface (ip -6
        address add -> RTNETLINK Permission denied, and awg-quick then
        deletes the whole awg0).

        host_ip pins the published UDP port to one address (ingress).
        """
        ipv6_sysctls = (
            '--sysctl="net.ipv6.conf.all.disable_ipv6=0" \\\n'
            '--sysctl="net.ipv6.conf.default.disable_ipv6=0" \\\n'
            if ipv6_enabled else ''
        )
        from managers.port_validation import validate_port
        port = validate_port(port)
        bind = f'{host_ip}:' if host_ip else ''
        mapping = f'{bind}{port}:{port}/udp'
        return f"""docker run -d \
--restart always \
--privileged \
--cap-add=NET_ADMIN \
--cap-add=SYS_MODULE \
-p {shlex.quote(mapping)} \
-v /lib/modules:/lib/modules \
--sysctl="net.ipv4.conf.all.src_valid_mark=1" \
{ipv6_sysctls} --name {container_name} \
--ulimit nofile=51200:51200 \
{image}"""

    @staticmethod
    def _mss_clamp_body(iface):
        """Clamp TCP MSS on a transit link in both directions, so a tunnel
        carried inside another tunnel never depends on PMTU discovery."""
        return (
            f"# Clamp TCP MSS on the transit link so entry->exit->internet never needs fragmentation\n"
            f"iptables -t mangle -A FORWARD -i {iface} -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || true\n"
            f"iptables -t mangle -A FORWARD -o {iface} -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || true\n"
        )

    @staticmethod
    def _start_script_body(config_path, quick_bin, userspace_guard, subnet_default, bwlimits_path,
                           extra_blocks=(), pre_blocks=()):
        """/opt/amnezia/start.sh of a protocol container: brings the tunnel
        up, sets up forwarding/NAT and applies per-peer bandwidth limits.
        `pre_blocks` go in before the tunnel comes up (the exit-node
        kill-switch must exist before awg0 can forward anything),
        `extra_blocks` are appended verbatim before the final `tail -f`."""
        pre = ''.join(f"{block}\n" for block in pre_blocks)
        extra = ''.join(f"{block}\n" for block in extra_blocks)
        return f"""#!/bin/bash
echo "Container startup"

# Apply container network tuning (see Dockerfile)
sysctl -p /etc/sysctl.conf 2>/dev/null || true

# Read subnet from server config dynamically (IPv4 part of the Address line)
SUBNET=$(grep '^Address' {config_path} | head -1 | cut -d'=' -f2 | cut -d',' -f1 | tr -d ' ')
if [ -z "$SUBNET" ]; then
  SUBNET={subnet_default}
fi

# IPv6 subnet, if the tunnel is dual-stack (second part of the Address line)
SUBNET6=$(grep '^Address' {config_path} | head -1 | tr ',' '\n' | grep ':' | sed 's/^[^=]*=//' | tr -d ' ' | head -1)
{pre}{userspace_guard}
# kill daemons in case of restart
{quick_bin} down {config_path} 2>/dev/null

IFACE=$(basename {config_path} .conf)

# start daemons if configured
if [ -f {config_path} ]; then
  {quick_bin} up {config_path}
  # Self-heal: when awg-tools and the host kernel module disagree on the
  # version (e.g. module upgraded to 3.1 while the image still carries old
  # tools), setconf fails with EINVAL and the tunnel silently stays down.
  # Detect the mismatch and retry in userspace mode (amneziawg-go) - slower,
  # but the clients keep their internet.
  if ! ip link show "$IFACE" >/dev/null 2>&1; then
    TOOLS_V=$(awg --version 2>/dev/null | grep -oE '[0-9]+\\.[0-9]+\\.[0-9]+' | head -1)
    MOD_V=$(cat /sys/module/amneziawg/version 2>/dev/null || true)
    if [ -n "$MOD_V" ] && [ -n "$TOOLS_V" ] && [ "$TOOLS_V" != "$MOD_V" ]; then
      echo "! awg-tools $TOOLS_V vs kernel module $MOD_V mismatch"
      if grep -q WG_FORCE_USERSPACE "$(command -v {quick_bin})" 2>/dev/null; then
        echo "! retrying in userspace mode (amneziawg-go)"
        WG_FORCE_USERSPACE=1 {quick_bin} up {config_path}
      fi
    fi
  fi
fi

# Allow traffic on the TUN interface
iptables -A INPUT -i $IFACE -j ACCEPT
iptables -A FORWARD -i $IFACE -j ACCEPT
iptables -A OUTPUT -o $IFACE -j ACCEPT

# Allow forwarding traffic only from the VPN
iptables -A FORWARD -i $IFACE -o eth0 -s $SUBNET -j ACCEPT
iptables -A FORWARD -i $IFACE -o eth1 -s $SUBNET -j ACCEPT

iptables -A FORWARD -m state --state ESTABLISHED,RELATED -j ACCEPT

iptables -t nat -A POSTROUTING -s $SUBNET -o eth0 -j MASQUERADE
iptables -t nat -A POSTROUTING -s $SUBNET -o eth1 -j MASQUERADE

# IPv6 forwarding + NAT66, only when the tunnel has an IPv6 subnet
if [ -n "$SUBNET6" ] && command -v ip6tables >/dev/null 2>&1; then
  sysctl -w net.ipv6.conf.all.forwarding=1 2>/dev/null || true
  ip6tables -A INPUT -i $IFACE -j ACCEPT
  ip6tables -A FORWARD -i $IFACE -j ACCEPT
  ip6tables -A OUTPUT -o $IFACE -j ACCEPT
  ip6tables -A FORWARD -i $IFACE -o eth0 -s $SUBNET6 -j ACCEPT
  ip6tables -A FORWARD -i $IFACE -o eth1 -s $SUBNET6 -j ACCEPT
  ip6tables -A FORWARD -m state --state ESTABLISHED,RELATED -j ACCEPT
  ip6tables -t nat -A POSTROUTING -s $SUBNET6 -o eth0 -j MASQUERADE
  ip6tables -t nat -A POSTROUTING -s $SUBNET6 -o eth1 -j MASQUERADE
fi

# Apply per-peer bandwidth limits (flat file written by the panel)
if [ -f {bwlimits_path} ]; then
(
{AWGManager._tc_apply_body(bwlimits_path, config_path)}
)
fi

# Watchdog: a kernel-module reload (DKMS update) removes every amneziawg
# interface while the container keeps running. Recreate it from the on-disk
# config instead of waiting for the next panel operation or a manual restart.
# One netlink check per interval; "up" runs only when the interface is gone.
(
  while sleep 30; do
    ip link show "$IFACE" >/dev/null 2>&1 || {quick_bin} up {config_path} >/dev/null 2>&1 || true
  done
) &

{extra}tail -f /dev/null
"""

    def _render_start_script(self, protocol_type=None, config_path=None,
                             warp_ctx=None):
        """start.sh for one protocol instance. `config_path` overrides the
        default location - save_server_config passes the resolved path of an
        existing container. The exit-node block is always emitted: it is
        inert without exit0.conf and makes the container restart-safe for a
        link written later. The WARP block is emitted only for an active
        warp_ctx (boot fail-closed: the kill-switch exists before awg0)."""
        config_path = config_path or self._config_path(protocol_type)
        quick_bin = self._quick_binary(protocol_type)
        subnet_default = f"{AWG_DEFAULTS['subnet_ip']}/{AWG_DEFAULTS['subnet_cidr']}"
        functions = self._exit_shell_functions(config_path, quick_bin, subnet_default)
        warp_functions = warp_pre = warp_extra = ''
        if warp_ctx and warp_ctx.get('active'):
            warp_functions = self._warp_shell_functions(
                warp_ctx,
                quick_bin,
                self._wg_binary(protocol_type),
                '$X_SUBNET',
                '$X_IFACE',
                '$X_SUBNET6',
                pref_c2c=warp_logic.WARP_PREF_ENTRY_C2C,
                dns_rules=self._warp_dns_rule_lines(warp_ctx),
                transit_cidr=warp_ctx.get('transit_cidr') or '',
                marker=warp_logic.marker_path(
                    warp_ctx.get('protocol') or self._base_protocol(protocol_type)),
                userspace='amneziawg-go' in self._docker_image(protocol_type),
            )
            warp_pre = 'x_warp_killswitch_on\n'
            warp_extra = (
                '# ---- WARP egress: bring it up now that the client tunnel exists ----\n'
                'x_warp_up || echo "! warp link not applied, clients stay on the kill-switch"\n'
            )
        return self._start_script_body(
            config_path,
            quick_bin,
            self._userspace_guard(protocol_type),
            subnet_default,
            self._bwlimits_path(),
            pre_blocks=(functions + warp_functions
                        + '[ -f "$EXIT_CONF" ] && x_killswitch_on\n'
                        + warp_pre,),
            extra_blocks=('# ---- Exit-node link: bring it up now that the client tunnel exists ----\n'
                          'if [ -f "$EXIT_CONF" ]; then x_link_up || echo "! exit link not applied, clients stay on the kill-switch"; fi\n'
                          + warp_extra,),
        )

    def _write_start_script(self, protocol_type=None, config_path=None,
                            warp_ctx=None):
        """Put a freshly rendered start.sh into the container (no restart).

        The executable bit is set on the host copy before `docker cp`, which
        preserves the source mode. Doing it in the container is not enough:
        `docker exec chmod` fails while the container is stopped and leaves a
        0644 entrypoint behind, so the next `docker start` never comes up.
        """
        container_name = self._container_name(protocol_type)
        self.ssh.upload_file(
            self._render_start_script(protocol_type, config_path, warp_ctx=warp_ctx),
            "/tmp/_amnz_start.sh")
        try:
            _out, err, code = self.ssh.run_sudo_command(
                "chmod 755 /tmp/_amnz_start.sh")
            if code != 0:
                raise RuntimeError(
                    f'cannot mark start.sh executable: {(err or "").strip()}')
            _out, err, code = self.ssh.run_sudo_command(
                f"docker cp /tmp/_amnz_start.sh "
                f"{container_name}:{START_SCRIPT_PATH}")
            if code != 0:
                raise RuntimeError(
                    f'cannot install start.sh into {container_name}: '
                    f'{(err or "").strip()}')
        finally:
            self.ssh.run_command("rm -f /tmp/_amnz_start.sh")
        mode = start_script_mode(self.ssh, container_name)
        if mode is None:
            logger.warning("start.sh mode in %s is unreadable", container_name)
        elif not mode & 0o111:
            raise RuntimeError(
                f'{container_name}:{START_SCRIPT_PATH} is not executable '
                f'(mode {mode:o})')

    def _upload_start_script(self, protocol_type=None, warp_ctx=None):
        """Write the start script and restart the container to run it."""
        self._write_start_script(protocol_type, warp_ctx=warp_ctx)
        self.ssh.run_sudo_command(f"docker restart {self._container_name(protocol_type)}")
        time.sleep(5)

    # ===================== EXIT-NODE LINK (ENTRY SIDE) =====================

    _EXIT_SHELL_TEMPLATE = """# ---- Exit-node link (panel-managed; driven by __EXIT_CONF__) ----
EXIT_CONF=__EXIT_CONF__
EXIT_IF=__EXIT_IF__
EXIT_TABLE=__EXIT_TABLE__
EXIT_PREF=__EXIT_TABLE__      # slot 0: 190/191 exceptions, catch-all at the table number
DNS_NET=__DNS_NET__
X_CONF=__CONF__
X_QUICK=__QUICK__
X_IFACE=$(basename $X_CONF .conf)
X_SUBNET=$(grep '^Address' $X_CONF | head -1 | cut -d'=' -f2 | cut -d',' -f1 | tr -d ' ')
[ -n "$X_SUBNET" ] || X_SUBNET=__SUBNET_DEFAULT__
X_SUBNET6=$(grep '^Address' $X_CONF | head -1 | tr ',' '\\n' | grep ':' | sed 's/^[^=]*=//' | tr -d ' ' | head -1)

__HELPERS__
x_killswitch_on() {
  # Everything from the client subnet is answered by the exit table. Until
  # exit0 is up that table holds only a blackhole, so nothing falls through
  # to eth0 - this runs before the client tunnel comes up on purpose.
  ip -4 route replace blackhole default metric 1000 table $EXIT_TABLE
  x_rule -4 190 from $X_SUBNET to $X_SUBNET lookup main
  if grep -qs '^# DnsViaExit = on' "$EXIT_CONF"; then x_unrule -4 191
  else x_rule -4 191 from $X_SUBNET to $DNS_NET lookup main; fi
  x_rule -4 $EXIT_PREF from $X_SUBNET lookup $EXIT_TABLE
  if [ -n "$X_SUBNET6" ]; then
    # No IPv6 path through the exit yet: refuse fast instead of leaking via eth0
    ip -6 route replace unreachable default table $EXIT_TABLE
    x_rule -6 190 from $X_SUBNET6 to $X_SUBNET6 lookup main
    x_rule -6 $EXIT_PREF from $X_SUBNET6 lookup $EXIT_TABLE
  fi
}
x_killswitch_off() {
  for p in 190 191 $EXIT_PREF; do x_unrule -4 $p; x_unrule -6 $p; done
  ip -4 route flush table $EXIT_TABLE 2>/dev/null
  ip -6 route flush table $EXIT_TABLE 2>/dev/null
}
x_link_up() {
  $X_QUICK down $EXIT_CONF 2>/dev/null
  if ! $X_QUICK up $EXIT_CONF; then
    echo "! $EXIT_IF failed to start; clients stay on the kill-switch until the link is repaired or removed"
    return 3
  fi
  # Loose reverse-path check on the link only: containers inherit rp_filter
  # from the host, and per-client exit tables (later) can make the reverse
  # lookup resolve to another exitN.
  sysctl -w net.ipv4.conf.$EXIT_IF.rp_filter=2 >/dev/null 2>&1 || true
  ip -4 route replace default dev $EXIT_IF table $EXIT_TABLE
  x_ipt_add filter FORWARD -i $X_IFACE -o $EXIT_IF -s $X_SUBNET -j ACCEPT
  # SNAT clients into this node's transit address: the exit sees one /32 per entry
  x_ipt_add nat POSTROUTING -s $X_SUBNET -o $EXIT_IF -j MASQUERADE
  x_ipt_add mangle FORWARD -o $EXIT_IF -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || true
  x_ipt_add mangle FORWARD -i $EXIT_IF -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || true
  # NAT is decided once per flow: flows opened before the link were SNATed to
  # eth0 and would leave exit0 with the wrong source. Drop them so they reopen.
  if command -v conntrack >/dev/null 2>&1; then conntrack -D -s $X_SUBNET >/dev/null 2>&1
  else echo "! conntrack-tools missing: client flows opened before the link keep leaving via eth0 until they end"; fi
  # Never report success while clients could still leave via eth0
  if ! ip -4 rule show | grep -q "^$EXIT_PREF:" \\
     || ! ip -4 route show table $EXIT_TABLE | grep -q "^default dev $EXIT_IF" \\
     || ! iptables -t nat -C POSTROUTING -s $X_SUBNET -o $EXIT_IF -j MASQUERADE 2>/dev/null; then
    echo "! FATAL: policy routing for $EXIT_IF is not in place"
    return 3
  fi
  echo "exit link up: $(ip -4 -o addr show dev $EXIT_IF | awk '{print $4}') -> table $EXIT_TABLE"
}
x_link_down() {
  # Take the interface down first: MASQUERADE forgets the flows NATed through
  # it (device notifier) and the table keeps blackholing until the rules go.
  [ -f "$EXIT_CONF" ] && $X_QUICK down $EXIT_CONF 2>/dev/null
  ip link del $EXIT_IF 2>/dev/null
  x_ipt_del filter FORWARD -i $X_IFACE -o $EXIT_IF -s $X_SUBNET -j ACCEPT
  x_ipt_del nat POSTROUTING -s $X_SUBNET -o $EXIT_IF -j MASQUERADE
  x_ipt_del mangle FORWARD -o $EXIT_IF -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
  x_ipt_del mangle FORWARD -i $EXIT_IF -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
}
x_exit_sync() {
  if [ -f "$EXIT_CONF" ]; then x_killswitch_on && x_link_up
  else x_link_down; x_killswitch_off; fi
}
"""

    @staticmethod
    def _exit_shell_functions(config_path, quick_bin, subnet_default):
        """Shell functions of the entry side of an exit-node link (no
        side effects by themselves): kill-switch, link up/down and the sync
        entry point used both by start.sh and by the live apply."""
        return (AWGManager._EXIT_SHELL_TEMPLATE
                .replace('__HELPERS__', _IP_RULE_HELPERS)
                .replace('__EXIT_CONF__', EXIT_CONF)
                .replace('__EXIT_IF__', EXIT_IFACE)
                .replace('__EXIT_TABLE__', str(EXIT_TABLE))
                .replace('__DNS_NET__', DNS_NET)
                .replace('__CONF__', config_path)
                .replace('__QUICK__', quick_bin)
                .replace('__SUBNET_DEFAULT__', subnet_default))

    _WARP_SHELL_TEMPLATE = """# ---- WARP egress (panel-managed; driven by __WARP_CONF__) ----
WARP_CONF=__WARP_CONF__
WARP_IF=warp0
WARP_TABLE=__WARP_TABLE__
WARP_MARKER=__WARP_MARKER__
WARP_USERSPACE=__WARP_USERSPACE__
WARP_SUBNET=__WARP_SUBNET__
WARP_IFACE=__WARP_IFACE__
WARP_QUICK=__WARP_QUICK__
WARP_WG=__WARP_WG__
WARP_TRANSIT_CIDR=__WARP_TRANSIT_CIDR__
[ -n "$WARP_TRANSIT_CIDR" ] || WARP_TRANSIT_CIDR=$WARP_SUBNET

__HELPERS__
x_warp_killswitch_on() {
  # Everything from the client/transit subnet is answered by the WARP table.
  # Until warp0 is up that table holds only a blackhole, so nothing falls
  # through to eth0 - this runs before the client tunnel comes up on purpose.
  ip -4 route replace blackhole default metric 1000 table $WARP_TABLE
  x_rule -4 __WARP_PREF_C2C__ from $WARP_SUBNET to $WARP_TRANSIT_CIDR lookup main
__WARP_DNS_RULES__  x_rule -4 __WARP_PREF_CATCH_ALL__ from $WARP_SUBNET lookup $WARP_TABLE
  if [ -n "__WARP_SUBNET6__" ]; then
    # No IPv6 path through WARP yet: refuse fast instead of leaking via eth0
    ip -6 route replace unreachable default table $WARP_TABLE
    x_rule -6 __WARP_PREF_C2C__ from __WARP_SUBNET6__ to __WARP_SUBNET6__ lookup main
    x_rule -6 __WARP_PREF_CATCH_ALL__ from __WARP_SUBNET6__ lookup $WARP_TABLE
  fi
}
x_warp_egress() {
  # Probe through the WARP interface from its own address. Binding the
  # probe to the client-subnet address (awg0) is a locally generated flow
  # whose MASQUERADE path can time out even while forwarded client traffic
  # works, so it produced false negatives and delayed the marker by 16 s.
  WARP_ADDR_IP=${WARP_ADDR%%/*}
  [ -n "$WARP_ADDR_IP" ] || return 1
  ip -4 rule add pref 1190 from "$WARP_ADDR_IP" lookup $WARP_TABLE 2>/dev/null || true
  WARP_EGRESS_IP=""
  for u in __WARP_URLS__; do
    r=$(curl -fsS -4 --max-time __WARP_TIMEOUT__ --interface "$WARP_ADDR_IP" "$u" 2>/dev/null | tr -d '[:space:]')
    case "$r" in ""|*[!0-9.]*) ;; *) WARP_EGRESS_IP="$r"; break;; esac
  done
  ip -4 rule del pref 1190 from "$WARP_ADDR_IP" lookup $WARP_TABLE 2>/dev/null || true
  [ -n "$WARP_EGRESS_IP" ] || return 1
  echo "$WARP_EGRESS_IP"
}
x_warp_up() {
  [ -f "$WARP_CONF" ] || { echo "! $WARP_CONF missing; clients stay on the kill-switch"; return 3; }
  x_warp_killswitch_on
  ip link del $WARP_IF 2>/dev/null
  if [ "$WARP_USERSPACE" = "1" ]; then
    # The image ships userspace amneziawg-go, but the host kernel module is
    # preferred when present and compatible: userspace warp0 stopped renewing
    # the Cloudflare handshake after its first session on some hosts.
    if [ -z "$WG_FORCE_USERSPACE" ] && ip link add dev $WARP_IF type amneziawg 2>/dev/null; then
      :
    else
      amneziawg-go $WARP_IF || return 3
    fi
  else
    ip link add dev $WARP_IF type amneziawg || return 3
  fi
  ip link set dev $WARP_IF mtu __WARP_IFACE_MTU__ up
  WARP_ADDR=$(grep '^Address' "$WARP_CONF" | head -1 | cut -d'=' -f2 | cut -d',' -f1 | tr -d ' ')
  [ -n "$WARP_ADDR" ] && ip -4 addr add "$WARP_ADDR" dev $WARP_IF 2>/dev/null
  $WARP_QUICK strip "$WARP_CONF" | $WARP_WG setconf $WARP_IF /dev/stdin || return 3
  # setconf can reset MTU to the interface default; pin the WARP MTU again.
  ip link set dev $WARP_IF mtu __WARP_IFACE_MTU__ up
  sysctl -w net.ipv4.conf.$WARP_IFACE.rp_filter=2 >/dev/null 2>&1 || true
  sysctl -w net.ipv4.conf.$WARP_IF.rp_filter=2 >/dev/null 2>&1 || true
  ip -4 route replace default dev $WARP_IF metric 100 table $WARP_TABLE
  x_ipt_add filter FORWARD -i $WARP_IFACE -o $WARP_IF -s $WARP_SUBNET -j ACCEPT
  x_ipt_add nat POSTROUTING -s $WARP_SUBNET -o $WARP_IF -j MASQUERADE
  x_ipt_add mangle FORWARD -o $WARP_IF -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
  x_ipt_add mangle FORWARD -i $WARP_IF -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
  # NAT is decided once per flow: flows opened before the link were SNATed to
  # eth0 and would leave warp0 with the wrong source. Drop them so they reopen.
  if command -v conntrack >/dev/null 2>&1; then conntrack -D -s $WARP_SUBNET >/dev/null 2>&1
  else echo "! conntrack-tools missing: client flows opened before the link keep leaving via eth0 until they end"; fi
  # Never report success while clients could still leave via eth0
  if ! ip -4 rule show | grep -q "^$WARP_TABLE:" \\
     || ! ip -4 route show table $WARP_TABLE | grep -q "^default dev $WARP_IF" \\
     || ! iptables -t nat -C POSTROUTING -s $WARP_SUBNET -o $WARP_IF -j MASQUERADE 2>/dev/null \\
     || ! iptables -C FORWARD -i $WARP_IFACE -o $WARP_IF -s $WARP_SUBNET -j ACCEPT 2>/dev/null; then
    echo "! FATAL: WARP policy routing is not in place"
    return 3
  fi
  # The marker is the panel's readiness signal: only set it after the
  # egress probe through warp0 proves the tunnel actually carries traffic.
  WARP_EGRESS=$(x_warp_egress || true)
  if [ -z "$WARP_EGRESS" ]; then
    echo "! WARP egress probe failed"
    return 3
  fi
  touch $WARP_MARKER
  echo "warp link up: $WARP_IF -> table $WARP_TABLE"
  echo "warp link up: egress $WARP_EGRESS"
}
"""

    @staticmethod
    def _warp_shell_functions(warp_ctx, quick_bin, wg_bin,
                              subnet_var, iface_var, subnet6_var,
                              pref_c2c=warp_logic.WARP_PREF_ENTRY_C2C,
                              dns_rules='', transit_cidr='', marker='',
                              include_helpers=False, userspace=False):
        """Shell block of the WARP egress. Same style as the exit-link block:
        no side effects by themselves, the render site calls the kill-switch
        before the client tunnel and x_warp_up after it."""
        prefix = ((warp_ctx or {}).get('prefix')
                  or '/opt/amnezia/awg/warp')
        helpers = _IP_RULE_HELPERS if include_helpers else ''
        return (AWGManager._WARP_SHELL_TEMPLATE
                .replace('__HELPERS__', helpers)
                .replace('__WARP_CONF__', f'{prefix}/warp0.conf')
                .replace('__WARP_TABLE__', str(warp_logic.WARP_TABLE))
                .replace('__WARP_MARKER__', marker)
                .replace('__WARP_USERSPACE__', '1' if userspace else '0')
                .replace('__WARP_SUBNET__', subnet_var)
                .replace('__WARP_IFACE__', iface_var)
                .replace('__WARP_QUICK__', quick_bin)
                .replace('__WARP_WG__', wg_bin)
                .replace('__WARP_TRANSIT_CIDR__', transit_cidr)
                .replace('__WARP_PREF_C2C__', str(pref_c2c))
                .replace('__WARP_PREF_CATCH_ALL__', str(warp_logic.WARP_TABLE))
                .replace('__WARP_SUBNET6__', subnet6_var)
                .replace('__WARP_DNS_RULES__', dns_rules)
                .replace('__WARP_URLS__', ' '.join(EGRESS_CHECK_URLS))
                # Keep the startup probe bounded: the panel waits ~8 s for
                # the readiness marker, so a blocked tunnel must fail before.
                .replace('__WARP_TIMEOUT__', str(min(EGRESS_CHECK_TIMEOUT, 3)))
                .replace('__WARP_IFACE_MTU__', str(warp_logic.WARP_IFACE_MTU)))

    @staticmethod
    def _warp_dns_rule_lines(warp_ctx):
        """Direct-DNS exceptions of the entry warp block (prefs 182/183..189).
        With DNS through WARP there is nothing to except."""
        if not warp_ctx or warp_ctx.get('dns_via_warp'):
            return ''
        ips = list(warp_ctx.get('dns_ips') or [])
        try:
            rules = warp_logic.dns_rule_targets(
                ', '.join(ips), dns_via_warp=False, dns_net_cidr=DNS_NET)
        except warp_logic.SrvWarpError:
            rules = warp_logic.dns_rule_targets(
                ', '.join(ips[:warp_logic.WARP_DNS_SLOTS]),
                dns_via_warp=False, dns_net_cidr=DNS_NET)
        return ''.join(
            '  x_rule -4 %d from $WARP_SUBNET to %s lookup main\n'
            % (rule['pref'], rule['to'])
            for rule in rules)

    @staticmethod
    def _exit_conf_body(link):
        """exit0.conf of the entry side. The private key is substituted
        inside the container (it never leaves it); `Table = off` keeps
        awg-quick from touching the routing - the shell block owns it."""
        lines = [
            '[Interface]',
            '# Managed by Amnezia Web Panel - exit node link',
            f"# ExitUid = {link.get('exit_uid', '')}",
            f"# ExitName = {link.get('exit_name', '')}",
            f"# Obfuscation = {'on' if link.get('obfuscation') else 'off'}",
            f"# ProtocolVersion = {'3.1' if is_awg31_params(link.get('awg_params')) else ('2.0' if link.get('obfuscation') else 'wireguard')}",
            f"# DnsViaExit = {'on' if link.get('dns_via_exit') else 'off'}",
            f"PrivateKey = {ENTRY_PRIVATE_KEY_PLACEHOLDER}",
            f"Address = {link['transit_ip']}/{link.get('subnet_cidr', 24)}",
            f"MTU = {link.get('mtu') or mtu_or_fail(transit_mtu(link.get('awg_params')))}",
            'Table = off',
        ]
        if link.get('obfuscation'):
            params = link.get('awg_params') or {}
            lines += transit_param_lines(params).splitlines()
        lines += [
            '',
            '[Peer]',
            f"PublicKey = {link['exit_public_key']}",
            f"PresharedKey = {link['psk']}",
            'AllowedIPs = 0.0.0.0/0',
            f"Endpoint = {link['endpoint_host']}:{link['endpoint_port']}",
            'PersistentKeepalive = 25',
        ]
        return '\n'.join(lines) + '\n'

    def exit_prepare_keys(self, protocol_type):
        """Create the entry-side key pair inside the container (kept if it
        exists) and return the public key."""
        container_name = self._container_name(protocol_type)
        wg_bin = self._wg_binary(protocol_type)
        out, err, code = self.ssh.run_sudo_command(
            f"docker exec -i {container_name} bash -c 'umask 077; mkdir -p {EXIT_DIR}; "
            f"[ -s {EXIT_KEY} ] || {wg_bin} genkey > {EXIT_KEY}; {wg_bin} pubkey < {EXIT_KEY}'"
        )
        if code != 0 or not out.strip():
            raise RuntimeError(f"Failed to prepare the exit link key: {err or out}")
        return out.strip()

    def _exit_apply(self, protocol_type, teardown=False):
        """Run the exit block live inside the container (same snippet as in
        start.sh). Raises when the link could not be brought up, so a caller
        never records a link whose clients would still leave via eth0."""
        container_name = self._container_name(protocol_type)
        config_path = self._resolve_config_path(protocol_type)
        functions = self._exit_shell_functions(
            config_path, self._quick_binary(protocol_type),
            f"{AWG_DEFAULTS['subnet_ip']}/{AWG_DEFAULTS['subnet_cidr']}")
        action = 'x_exit_sync\n'
        if teardown:
            from managers.smartroute_warp import SRWARP_ALIAS, SRWARP_IF, SRWARP_LOCK

            # The selective WARP rule follows the exit table. Remove its
            # interface (and with it the routes) before removing that table,
            # with the same lock that protects WARP's live configuration.
            action = (
                'if command -v flock >/dev/null 2>&1; then\n'
                f'  exec 7>{shlex.quote(SRWARP_LOCK)}\n'
                '  flock -x 7 || exit 3\n'
                'fi\n'
                f'if ip -d -o link show dev {shlex.quote(SRWARP_IF)} 2>/dev/null'
                f' | grep -Eq {shlex.quote(f"alias {SRWARP_ALIAS}([[:space:]]|$)")}; then\n'
                f'  ip link del dev {shlex.quote(SRWARP_IF)} || exit 3\n'
                'fi\n'
                'x_link_down\nx_killswitch_off\nrm -f "$EXIT_CONF"\n')
        # One docker step per sudo call: the sudo prefix covers only the first
        # command of a `&&` chain, the rest would run unprivileged.
        self.ssh.upload_file(functions + action, "/tmp/_amnz_exit.sh")
        out, err, code = self.ssh.run_sudo_command(
            f"docker cp /tmp/_amnz_exit.sh {container_name}:/tmp/_amnz_exit.sh")
        if code != 0:
            self.ssh.run_command("rm -f /tmp/_amnz_exit.sh")
            raise RuntimeError(f"exit link apply failed: {err or out or f'SSH exit code {code}'}")
        out, err, code = self.ssh.run_sudo_command(
            f"docker exec {container_name} bash /tmp/_amnz_exit.sh", timeout=60)
        self.ssh.run_command("rm -f /tmp/_amnz_exit.sh")
        if code != 0:
            raise RuntimeError(f"exit link apply failed: {out or err or f'SSH exit code {code}'}")
        return out

    def exit_link(self, protocol_type, link, warp_ctx=None):
        """Write exit0.conf into the container, refresh start.sh (no restart)
        and bring the link up live. `link` carries transit_ip, subnet_cidr,
        exit_public_key, psk, endpoint_host, endpoint_port, obfuscation,
        awg_params, exit_uid, exit_name, dns_via_exit."""
        container_name = self._container_name(protocol_type)
        self.ssh.upload_file(self._exit_conf_body(link), "/tmp/_amnz_exit0.conf")
        # One docker step per sudo call (the sudo prefix covers only the first
        # command of a `&&` chain).
        steps = (
            f"docker exec -i {container_name} mkdir -p {EXIT_DIR}",
            f"docker cp /tmp/_amnz_exit0.conf {container_name}:{EXIT_CONF}",
            f"docker exec -i {container_name} bash -c 'k=$(cat {EXIT_KEY}) && "
            f"sed -i \"s|{ENTRY_PRIVATE_KEY_PLACEHOLDER}|$k|\" {EXIT_CONF} && chmod 600 {EXIT_CONF}'",
        )
        try:
            for step in steps:
                out, err, code = self.ssh.run_sudo_command(step)
                if code != 0:
                    raise RuntimeError(f"Failed to write exit0.conf: {err or out or f'SSH exit code {code}'}")
        finally:
            self.ssh.run_command("rm -f /tmp/_amnz_exit0.conf")
        # Resolved path: an older legacy install may keep its config at awg0.conf.
        self._write_start_script(protocol_type,
                                 config_path=self._resolve_config_path(protocol_type),
                                 warp_ctx=warp_ctx)
        return self._exit_apply(protocol_type)

    def exit_set_dns_via_exit(self, protocol_type, enabled):
        """Flip the DnsViaExit marker in exit0.conf and re-apply the block.
        With it on, the exception that keeps client DNS on this node is not
        installed, so DNS queries follow the client subnet through the link
        and are answered by the AmneziaDNS of the exit node. Re-applying
        recreates exit0, so flows opened before the change reopen."""
        container_name = self._container_name(protocol_type)
        value = 'on' if enabled else 'off'
        out, err, code = self.ssh.run_sudo_command(
            f"docker exec -i {container_name} sh -c 'test -f {EXIT_CONF} || exit 9; "
            f"sed -i \"s|^# DnsViaExit = .*|# DnsViaExit = {value}|\" {EXIT_CONF}'")
        if code == 9:
            raise RuntimeError('This instance has no exit link file')
        if code != 0:
            raise RuntimeError(f"Failed to update the DNS route of the link: {err or out}")
        return self._exit_apply(protocol_type)

    def exit_update_params(self, protocol_type, awg_params):
        """Switch an existing exit0.conf between the WG / 2.0 / 3.1 param sets.

        Only the obfuscation lines and MTU are rewritten: the private key, the
        address, Table and the [Peer] with its PresharedKey stay as they are,
        so the exit never sees a new peer and the link keeps its keys. Applied
        live with `awg syncconf` (interface and flows keep running); a kernel
        that refuses the change (removing 3.1 keys is not allowed) falls back
        to the recreate path every other link apply already uses.
        """
        container_name = self._container_name(protocol_type)
        out, err, code = self.ssh.run_sudo_command(
            f"docker exec -i {container_name} sh -c 'test -f {EXIT_CONF} && cat {EXIT_CONF}'")
        if code != 0 or not (out or '').strip():
            raise RuntimeError('This instance has no exit link file')
        self.ssh.upload_file(rewrite_transit_conf(out, awg_params), '/tmp/_amnz_exit0.conf')
        # The file carries the entry's private key: keep it 0600 and delete it
        # as soon as docker cp has copied it into the container.
        self.ssh.run_command('chmod 600 /tmp/_amnz_exit0.conf')
        try:
            for step in (
                f"docker cp /tmp/_amnz_exit0.conf {container_name}:{EXIT_CONF}",
                f"docker exec -i {container_name} chmod 600 {EXIT_CONF}",
            ):
                _out, _err, rc = self.ssh.run_sudo_command(step)
                if rc != 0:
                    raise RuntimeError(f"Failed to write exit0.conf: {_err or _out}")
        finally:
            self.ssh.run_command('rm -f /tmp/_amnz_exit0.conf')
        applied = 'syncconf'
        sync = self.ssh.run_sudo_command(
            f"docker exec -i {container_name} bash -c '"
            f"{self._quick_binary(protocol_type)} strip {EXIT_CONF} > /tmp/_amnz_exit0.sync && "
            f"{self._wg_binary(protocol_type)} syncconf {EXIT_IFACE} /tmp/_amnz_exit0.sync'")
        if sync[2] != 0:
            applied = 'recreate'
            self._exit_apply(protocol_type)
        return {'applied': applied,
                'backend': self.exit_link_backend(protocol_type)}

    def exit_unlink(self, protocol_type):
        """Tear the link down live and delete exit0.conf; the key pair stays
        so a re-link reuses the public key already known to the exit."""
        return self._exit_apply(protocol_type, teardown=True)

    def exit_backup_conf(self, protocol_type):
        """Snapshot live exit0.conf so a failed switch can restore routing
        instead of tearing the link down. Raises when there is no link file."""
        container_name = self._container_name(protocol_type)
        out, err, code = self.ssh.run_sudo_command(
            f"docker exec -i {container_name} sh -c 'test -f {EXIT_CONF} || exit 9; "
            f"cp -p {EXIT_CONF} {EXIT_CONF_BACKUP} && chmod 600 {EXIT_CONF_BACKUP}'"
        )
        if code == 9:
            raise RuntimeError('This instance has no exit link file')
        if code != 0:
            raise RuntimeError(f"Failed to snapshot exit0.conf: {err or out or f'SSH exit code {code}'}")
        return True

    def exit_restore_conf(self, protocol_type):
        """Put the failover snapshot back and re-apply routing. Raises if the
        snapshot is missing or apply fails — the caller must not record a
        switch whose clients would still leave via eth0."""
        container_name = self._container_name(protocol_type)
        out, err, code = self.ssh.run_sudo_command(
            f"docker exec -i {container_name} sh -c 'test -f {EXIT_CONF_BACKUP} || exit 9; "
            f"cp -p {EXIT_CONF_BACKUP} {EXIT_CONF} && chmod 600 {EXIT_CONF}'"
        )
        if code == 9:
            raise RuntimeError('No failover snapshot to restore')
        if code != 0:
            raise RuntimeError(f"Failed to restore exit0.conf: {err or out or f'SSH exit code {code}'}")
        return self._exit_apply(protocol_type)

    def _tunnel_backend(self, protocol_type, iface):
        """Which implementation carries an interface: 'kernel', 'userspace', 'down'.

        amneziawg-go creates a plain TUN device, while the kernel module
        creates a link of type `amneziawg` - that is the only reliable
        difference in `ip -d link` output.
        """
        out, _, _ = self.ssh.run_sudo_command(
            f"docker exec {self._container_name(protocol_type)} "
            f"sh -c 'ip -d link show {iface} 2>/dev/null'")
        if not (out or '').strip():
            return 'down'
        return 'kernel' if 'amneziawg' in out else 'userspace'

    def exit_link_backend(self, protocol_type):
        """Backend carrying exit0 (see _tunnel_backend)."""
        return self._tunnel_backend(protocol_type, EXIT_IFACE)

    def exit_link_info(self, protocol_type):
        """What the container believes it is linked to, or None. Reads only
        the panel metadata, the address and the endpoint - never the key."""
        container_name = self._container_name(protocol_type)
        out, err, code = self.ssh.run_sudo_command(
            f"docker exec -i {container_name} sh -c 'test -f {EXIT_CONF} || exit 9; "
            f"grep -E \"^# (ExitUid|ExitName|Obfuscation|DnsViaExit) =|^Address|^Endpoint\" {EXIT_CONF}'"
        )
        if code != 0:
            return None
        return self._parse_exit_link_output(out)

    @staticmethod
    def _parse_wg_peer_lists(text):
        """Parse `wg show <if> latest-handshakes; ---; transfer; ---; endpoints`
        (tab-separated, one peer per line) into per-peer dicts. `dump` is
        avoided on purpose: its first line carries the interface private key."""
        sections = [s.strip() for s in text.split('---')]
        sections += [''] * (3 - len(sections))
        peers = {}

        def rows(section):
            for line in section.split('\n'):
                parts = line.strip().split('\t')
                if len(parts) >= 2 and parts[0]:
                    yield parts

        for parts in rows(sections[0]):
            try:
                peers.setdefault(parts[0], {})['latest_handshake'] = int(parts[1])
            except ValueError:
                peers.setdefault(parts[0], {})['latest_handshake'] = 0
        for parts in rows(sections[1]):
            peer = peers.setdefault(parts[0], {})
            try:
                peer['rx_bytes'] = int(parts[1])
                peer['tx_bytes'] = int(parts[2]) if len(parts) > 2 else 0
            except ValueError:
                peer['rx_bytes'], peer['tx_bytes'] = 0, 0
        for parts in rows(sections[2]):
            peers.setdefault(parts[0], {})['endpoint'] = '' if parts[1] == '(none)' else parts[1]
        return peers

    def exit_link_status(self, protocol_type, now=None):
        """Live state of the link: None when the container has no link file,
        otherwise up/handshake age/transfer/endpoint of the exit peer."""
        container_name = self._container_name(protocol_type)
        # A /check prefetch may already have this instance's exit block; use it
        # instead of spending another SSH round trip.
        batched = self._batched_exit_link(protocol_type, now=now)
        if batched is not _EXIT_MISS:
            return batched
        wg_bin = self._wg_binary(protocol_type)
        out, err, code = self.ssh.run_sudo_command(
            f"docker exec -i {container_name} sh -c 'test -f {EXIT_CONF} || exit 9; "
            f"{wg_bin} show {EXIT_IFACE} latest-handshakes; echo ---; "
            f"{wg_bin} show {EXIT_IFACE} transfer; echo ---; {wg_bin} show {EXIT_IFACE} endpoints'"
        )
        if code == 9:
            return None
        if code != 0:
            return {'up': False, 'handshake_age': None, 'rx_bytes': 0, 'tx_bytes': 0,
                    'endpoint': '', 'error': (err or out).strip()}
        peers = self._parse_wg_peer_lists(out)
        peer = next(iter(peers.values()), {})
        handshake = peer.get('latest_handshake', 0)
        age = int((now or time.time()) - handshake) if handshake else None
        return {
            'up': age is not None and 0 <= age < EXIT_HANDSHAKE_UP_SECONDS,
            'handshake_age': age,
            'rx_bytes': peer.get('rx_bytes', 0),
            'tx_bytes': peer.get('tx_bytes', 0),
            'endpoint': peer.get('endpoint', ''),
        }

    @staticmethod
    def _egress_probe_script(subnet_ip):
        """POSIX sh (single-quoted into `docker exec sh -c`, so no quotes of
        its own) printing the client-path egress IP, `---`, and the container's
        own egress IP."""
        urls = ' '.join(EGRESS_CHECK_URLS)
        probe = (
            'x_ip() { for u in %s; do '
            'r=$(curl -fsS -4 --max-time %d "$@" "$u" 2>/dev/null | tr -d "[:space:]"); '
            'case "$r" in ""|*[!0-9.]*) ;; *) echo "$r"; return 0;; esac; '
            'done; echo ""; }' % (urls, EGRESS_CHECK_TIMEOUT)
        )
        return f'{probe}; x_ip --interface {subnet_ip}; echo ---; x_ip'

    @staticmethod
    def _first_ipv4(text):
        """First line of `text` that is a bare IPv4 address, or ''."""
        for line in (text or '').split('\n'):
            line = line.strip()
            if IPV4_RE.match(line):
                return line
        return ''

    def exit_check_egress(self, protocol_type):
        """Which public IP the clients of this instance leave from, and which
        one this node leaves from. The client probe is bound to the tunnel
        gateway address, so it takes the client path (ip rule -> table 200 ->
        exit0) instead of the container's default route; when no link is up it
        simply reports the node's own address twice."""
        container_name = self._container_name(protocol_type)
        script = self._egress_probe_script(self._get_subnet_ip(protocol_type))
        # both probes may fall through every URL before giving up
        timeout = EGRESS_CHECK_TIMEOUT * len(EGRESS_CHECK_URLS) * 2 + 20
        out, err, code = self.ssh.run_sudo_command(
            f"docker exec -i {container_name} sh -c '{script}'", timeout=timeout)
        if code != 0:
            raise RuntimeError(f"Egress check failed: {(err or out).strip()}")
        via, _, direct = out.partition('---')
        return {'via_exit': self._first_ipv4(via), 'direct': self._first_ipv4(direct)}

    def remove_container(self, protocol_type):
        """Remove AWG container (mirrors remove_container.sh)."""
        container_name = self._container_name(protocol_type)
        try:
            self.ssh.run_sudo_command(f"docker stop {container_name}")
            out, err, code = self.ssh.run_sudo_command(f"docker rm -fv {container_name}")
            detail = ((err or out) or '').strip()
            container_gone = code == 0 or 'no such container' in detail.lower()
            self.ssh.run_sudo_command(f"docker rmi {container_name}")
            # The build context holds a single generated Dockerfile and is recreated
            # by the next install (build uses --no-cache --pull), so a removed
            # instance must not leave /opt/amnezia/<container> behind. Peer state
            # lives elsewhere (/opt/amnezia/awg inside the container, rollbacks in
            # /opt/amnezia/backups) and is untouched. Only drop the directory once
            # the container is really gone, so a failed removal stays retryable.
            if container_gone:
                self.ssh.run_sudo_command(f"rm -rf /opt/amnezia/{container_name}")
            else:
                logger.warning(
                    "remove_container: %s still present (%s); keeping /opt/amnezia/%s",
                    container_name, detail or f'exit code {code}', container_name)
            return True
        finally:
            if hasattr(self.ssh, 'docker_ps_invalidate'):
                self.ssh.docker_ps_invalidate()

    def _backup_container_state(self, container_name, results=None):
        """Snapshot the container's /opt/amnezia/awg to a timestamped host dir.

        AWG containers have no bind mount for their state, so removing the
        container destroys every peer. Called before any destructive remove;
        failures are reported but never block the install (the admin sees the
        warning line in the install log)."""
        ts = time.strftime('%Y%m%d-%H%M%S')
        dest = f"/opt/amnezia/backups/{container_name}-{ts}"
        script = (
            "set -eu\n"
            "umask 077\n"
            f"mkdir -p -m 0700 -- /opt/amnezia/backups\n"
            f"chmod 0700 -- /opt/amnezia/backups\n"
            f"docker cp {shlex.quote(container_name)}:/opt/amnezia/awg {shlex.quote(dest)}\n"
            f"chmod 0700 -- {shlex.quote(dest)}\n"
            f"find {shlex.quote(dest)} -type d -exec chmod 0700 -- {{}} +\n"
            f"find {shlex.quote(dest)} -type f -exec chmod 0600 -- {{}} +\n"
        )
        out, err, code = self.ssh.run_sudo_command(
            'bash -c ' + shlex.quote(script))

        if code == 0:
            msg = f"Peer state backed up to {dest}"
        else:
            msg = (f"! Peer state backup of {container_name} FAILED: "
                   f"{((err or out) or '').strip()[:200]}")
        logger.info(f"_backup_container_state: {msg}")
        if results is not None:
            results.append(msg)
        return code == 0

    # ===================== CLIENT MANAGEMENT =====================

    def _get_clients_table(self, protocol_type):
        """Get the clients table from the server."""
        container_name = self._container_name(protocol_type)
        host = getattr(self.ssh, 'host', '') or 'unknown'
        writing = getattr(_TABLE_WRITE_STATE, 'target', None) == (host, container_name)
        # Poll snapshots are not authoritative input for a read-modify-write.
        batch = None if writing else self._batch_entry(container_name)
        if batch is not None:
            out = batch['clients']
        else:
            # A container known to be stopped has nothing to read: answer
            # empty WITHOUT an exec, instead of failing docker exec on every
            # poll and spamming the log with 'exit code 1'.
            try:
                state_fn = getattr(self.ssh, 'docker_container_state', None)
                st = state_fn(container_name) if state_fn else None
            except Exception:
                st = None
            if st and st[0] and not st[1]:
                if writing:
                    raise RuntimeError(f"Cannot update clientsTable in stopped {container_name}")
                return []
            clients_table_path = self._clients_table_path()
            out, err, code = self.ssh.run_sudo_command(
                f"docker exec -i {container_name} cat {clients_table_path} 2>/dev/null"
            )
            if code != 0:
                # Never let a failed read masquerade as an empty table: that
                # is how a transient docker exec failure once painted every
                # peer as 'External'. Distinguish the honest empty cases.
                state = None
                try:
                    state_fn = getattr(self.ssh, 'docker_container_state', None)
                    if state_fn:
                        state = state_fn(container_name)
                except Exception:
                    state = None
                if state and not state[1]:
                    # Container exists but is stopped: nothing to read, and
                    # the UI already shows the card as stopped.
                    if writing:
                        raise RuntimeError(f"Cannot update clientsTable in stopped {container_name}")
                    return []
                # Running (or state unknown): probe the file itself.
                if clients_table_missing(self.ssh, container_name, clients_table_path):
                    return []  # positively confirmed fresh instance
                raise RuntimeError(f"clientsTable in {container_name} could not be read")

        if not out.strip():
            if batch is not None:
                # The batched prefetch runs one composite SSH command whose
                # exit code is not checked per part: a transient `cat
                # clientsTable` failure inside it yields an EMPTY clients
                # section while the config section above it read fine. An
                # empty table next to a config full of peers is exactly the
                # 'everything became External for one poll' paint — distrust
                # it and re-read directly instead.
                conf_part = batch.get('config') or ''
                if 'PublicKey' in conf_part:
                    logger.warning(
                        f"prefetch gave an empty clientsTable for "
                        f"{container_name} but its config has peers; dropping "
                        f"batch entry and re-reading directly")
                    try:
                        with _awg_batch_lock_of(self.ssh):
                            self.ssh._awg_batch['containers'][container_name] = None
                    except Exception:
                        pass
                    return self._get_clients_table(protocol_type)
            if batch is not None:
                return []
            raise RuntimeError(f"clientsTable in {container_name} is empty (expected JSON array)")

        try:
            data = json.loads(out)
            if isinstance(data, list):
                if batch is not None and data:
                    # Integrity guard against a poisoned prefetch batch: a
                    # batch entry must contain ONE container's files. A mixed
                    # entry (config of container A + clientsTable of container
                    # B) once painted 68 of 71 awg2 peers as 'External' on
                    # host-a: the table pubkeys must exist in the SAME entry's
                    # config; otherwise drop the entry and read directly.
                    conf_text = batch.get('config') or ''
                    pubkeys = set(re.findall(
                        r'^\s*PublicKey\s*=\s*(\S+)', conf_text, re.MULTILINE))
                    # A disabled peer is deliberately absent from awg0.conf
                    # (toggle_client rewrites the file without its [Peer]), so
                    # it must not fail the integrity check for the whole
                    # instance. Strictly `is False`: an absent flag means the
                    # peer is enabled and must still be verified.
                    missing = [c.get('clientId', '') for c in data
                               if c.get('clientId', '') not in pubkeys
                               and (c.get('userData') or {}).get('enabled') is not False]
                    if missing:
                        logger.warning(
                            f"clientsTable {container_name} from prefetch is "
                            f"inconsistent with its own batch config "
                            f"({len(missing)}/{len(data)} table pubkeys absent "
                            f"from config, e.g. {missing[0][:12]}...); dropping "
                            f"batch entry and reading directly")
                        try:
                            with _awg_batch_lock_of(self.ssh):
                                self.ssh._awg_batch['containers'][container_name] = None
                        except Exception:
                            pass
                        return self._get_clients_table(protocol_type)

                logger.info(
                    f"clientsTable {container_name}: {len(data)} records, "
                    f"{len(out)} bytes (via {'prefetch batch' if batch is not None else 'direct read'})")
                return data
            elif isinstance(data, dict):
                # Migration from old format
                result = []
                for client_id, info in data.items():
                    result.append({
                        'clientId': client_id,
                        'userData': dict(info, clientName=info.get('clientName', 'Unknown'))
                    })
                logger.info(
                    f"clientsTable {container_name}: {len(result)} records "
                    f"(legacy dict format, via {'prefetch batch' if batch is not None else 'direct read'})")
                return result
        except json.JSONDecodeError:
            if batch is not None:
                # A truncated/corrupt prefetched read (flaky link, channel
                # drop mid-batch) must not masquerade as "0 peers": drop the
                # batch entry and retry with a direct per-container read.
                logger.warning(
                    f"clientsTable from prefetch for {container_name} did not "
                    f"parse; dropping batch and retrying directly")
                try:
                    with _awg_batch_lock_of(self.ssh):
                        self.ssh._awg_batch['containers'][container_name] = None
                except Exception:
                    pass
                return self._get_clients_table(protocol_type)
            # The direct read itself is corrupt: better to surface an error
            # (get_server_status reports it, UI shows no number) than to
            # silently display 0 connections for a server that has peers.
            raise RuntimeError(
                f"clientsTable in {container_name} is not valid JSON "
                f"(truncated read or corrupt file)")
        raise RuntimeError(f"clientsTable in {container_name} has an unsupported JSON type")

    def _save_clients_table(self, protocol_type, clients_table, apply_bw_limits=True):
        """Save the clients table to the server.

        apply_bw_limits=False persists metadata and invalidates caches but
        leaves tc/bwlimits untouched (used for a pure rename).
        """
        container_name = self._container_name(protocol_type)
        clients_table_path = self._clients_table_path()
        try:
            save_clients_table(self.ssh, container_name, clients_table_path, clients_table)
        finally:
            # A lost reply may follow a committed rename: reread either way.
            with _awg_batch_lock_of(self.ssh):
                if getattr(self.ssh, '_awg_batch', None) is not None:
                    self.ssh._awg_batch = None

        if not apply_bw_limits:
            return None

        # Keep per-peer bandwidth limits in sync (best effort)
        try:
            self._apply_bw_limits(protocol_type, clients_table)
        except Exception as err:
            logger.warning(f"apply bw limits warning: {err}")
            return str(err) or type(err).__name__

    def _bwlimits_path(self):
        """Flat file with per-peer speed limits, next to clientsTable."""
        return '/opt/amnezia/awg/bwlimits'

    @staticmethod
    def _tc_apply_body(bw_path, config_path):
        """Shell snippet applying per-peer limits from a flat file via tc.

        File format (space separated): "<ipv4> <ipv6|-> <mbps>".
        Rebuilds qdiscs from scratch; unclassified traffic is unlimited.
        Limits both download (HTB class on egress) and upload (ingress policer).
        """
        return f"""
BW={bw_path}
IFACE=$(basename {config_path} .conf)
[ -f "$BW" ] || exit 0
command -v tc >/dev/null 2>&1 || exit 0
ip link show dev $IFACE >/dev/null 2>&1 || exit 0
tc qdisc del dev $IFACE root 2>/dev/null
tc qdisc del dev $IFACE ingress 2>/dev/null
tc qdisc add dev $IFACE root handle 1: htb default 0 2>/dev/null || exit 0
tc qdisc add dev $IFACE handle ffff: ingress 2>/dev/null || true
i=0
while read -r ip4 ip6 mbps; do
  [ -z "$ip4" ] && continue
  [ -z "$mbps" ] && continue
  kbit=$(echo "$mbps" | awk '{{printf "%d", $1*1000}}')
  [ "$kbit" -gt 0 ] 2>/dev/null || continue
  i=$((i+1))
  cid=$((100+i))
  tc class add dev $IFACE parent 1: classid 1:$cid htb rate ${{kbit}}kbit ceil ${{kbit}}kbit 2>/dev/null
  tc filter add dev $IFACE parent 1: protocol ip u32 match ip dst $ip4/32 flowid 1:$cid 2>/dev/null
  [ "$ip6" != "-" ] && [ -n "$ip6" ] && tc filter add dev $IFACE parent 1: protocol ipv6 u32 match ip6 dst $ip6/128 flowid 1:$cid 2>/dev/null
  tc filter add dev $IFACE parent ffff: protocol ip u32 match ip src $ip4/32 police rate ${{kbit}}kbit burst 64k drop 2>/dev/null
  [ "$ip6" != "-" ] && [ -n "$ip6" ] && tc filter add dev $IFACE parent ffff: protocol ipv6 u32 match ip6 src $ip6/128 police rate ${{kbit}}kbit burst 64k drop 2>/dev/null
done < "$BW"
# An IPv4-only row leaves the optional IPv6 guard returning 1, so the loop
# can finish with status 1 even though every limit was applied.
exit 0
"""

    @staticmethod
    def _canonical_bwlimit_lines(clients_table):
        """Канонические строки bwlimits для clientsTable.

        Извлечение полностью совпадает с _apply_bw_limits: userData.maxSpeed > 0,
        clientIp, clientIpv6 или '-', скорость через %g. Сортировка делает
        результат независимым от порядка пиров, чтобы сравнивать два состояния.
        """
        lines = []
        for client in clients_table or []:
            ud = client.get('userData', {}) or {}
            try:
                mbps = float(ud.get('maxSpeed') or 0)
            except (TypeError, ValueError):
                continue
            if mbps <= 0:
                continue
            ip4 = ud.get('clientIp') or ''
            ip6 = ud.get('clientIpv6') or '-'
            if not ip4:
                continue
            lines.append(f"{ip4} {ip6} {mbps:g}")
        return tuple(sorted(lines))

    def _apply_bw_limits(self, protocol_type, clients_table):
        """Write the flat bwlimits file into the container and apply via tc."""
        container_name = self._container_name(protocol_type)
        lines = self._canonical_bwlimit_lines(clients_table)
        content = "\n".join(lines) + ("\n" if lines else "")
        # Per-invocation staging names on the host: concurrent applies must not
        # clobber each other's host-side files. Inside the container writes are
        # serialized by _serialized_table_write, so a fixed script path is safe
        # and avoids leaving one stale temp script per invocation.
        token = secrets.token_hex(8)
        bw_tmp = f"/tmp/_amnz_bwlimits.{token}"
        tc_tmp = f"/tmp/_amnz_tc.sh.{token}"
        container_tc = "/tmp/_amnz_tc.sh"
        self.ssh.upload_file(content, bw_tmp)
        try:
            _, err, code = self.ssh.run_sudo_command(
                f"docker cp {bw_tmp} {container_name}:{self._bwlimits_path()}"
            )
            if code != 0:
                raise RuntimeError(f"Failed to save bandwidth limits: {err}")
            if self.check_container_running(protocol_type):
                body = self._tc_apply_body(self._bwlimits_path(), self._resolve_config_path(protocol_type))
                self.ssh.upload_file(body, tc_tmp)
                _, err, code = self.ssh.run_sudo_command(
                    f"docker cp {tc_tmp} {container_name}:{container_tc} && "
                    f"docker exec {container_name} bash {container_tc}",
                    timeout=60
                )
                if code != 0:
                    raise RuntimeError(f"Failed to apply bandwidth limits: {err}")
            else:
                raise RuntimeError('Bandwidth limits deferred: container is not running')
        finally:
            # Best effort only: cleanup must never replace the primary error.
            for path in (bw_tmp, tc_tmp):
                try:
                    self.ssh.run_command(f"rm -f {path}")
                except Exception:
                    pass
    @_serialized_table_write
    def set_speed_limit(self, protocol_type, client_id, max_speed):
        """Set per-peer bandwidth limit in Mbit/s (0 = unlimited).

        Enforced via tc inside the container (HTB on egress + ingress
        policer), per peer IPv4/IPv6. Persisted in clientsTable
        (userData.maxSpeed) and re-applied at container start from the
        bwlimits flat file.
        """
        mbps = round(float(max_speed), 1)
        if mbps < 0:
            raise RuntimeError('max_speed must be >= 0')
        clients_table = self._get_clients_table(protocol_type)
        client = next((c for c in clients_table if c.get('clientId') == client_id), None)
        if client is None:
            raise RuntimeError('Client not found')
        ud = client.setdefault('userData', {})
        if mbps == 0:
            ud.pop('maxSpeed', None)
        else:
            ud['maxSpeed'] = mbps
        warning = self._save_clients_table(protocol_type, clients_table)
        if warning:
            raise RuntimeError(f"Speed limit was not applied: {warning}")
        return {'status': 'success', 'max_speed': mbps}

    def _get_server_config(self, protocol_type, timeout=None):
        """Get the server WireGuard config."""
        cached = self._server_config_cache.get(protocol_type)
        if cached and time.time() - cached[0] < self._CACHE_TTL:
            return cached[1]
        container_name = self._container_name(protocol_type)
        batch = self._batch_entry(container_name)
        if batch is not None and (batch.get('config') or '').strip():
            config = batch['config']
            self._server_config_cache[protocol_type] = (time.time(), config)
            return config
        config_path = self._resolve_config_path(protocol_type)

        if timeout is None:
            out, err, code = self.ssh.run_sudo_command(
                f"docker exec -i {container_name} cat {config_path}"
            )
        else:
            # An attempt that carries a deadline bounds this read too.
            out, err, code = self.ssh.run_sudo_command(
                f"docker exec -i {container_name} cat {config_path}",
                timeout=timeout
            )
        if code != 0:
            raise RuntimeError(f"Failed to get server config: {err}")
        self._server_config_cache[protocol_type] = (time.time(), out)
        return out

    def _invalidate_config_cache(self, protocol_type):
        """Forget the cached server config after the file in the container was
        rewritten. Every writer must call this, otherwise a second read on the
        same manager instance within _CACHE_TTL returns the pre-write content
        (a peer removed and re-added in one go would be resurrected)."""
        self._server_config_cache.pop(protocol_type, None)
        # The /check batch cache holds configs AND clientsTables of every
        # container on this connection - any peer/config write must drop it,
        # or a read within the batch TTL would resurrect pre-write state.
        with _awg_batch_lock_of(self.ssh):
            if getattr(self.ssh, '_awg_batch', None) is not None:
                self.ssh._awg_batch = None

    @staticmethod
    def _normalize_server_config(config_content):
        """Keep appending native [Peer] blocks safe after every config write.

        SSH stdout strips the original EOF newline. Normalize at the write
        boundary without changing keys, addresses or interior whitespace.
        """
        return config_content.replace(chr(13) + '\n', '\n').rstrip('\n') + '\n'

    @staticmethod
    def _sanitize_server_config(config_content):
        """awg-quick chokes on a bare `DNS =` key in the server config (it calls
        resolvconf, which is missing in the container, and the interface goes
        down). Convert active `DNS = ...` lines into `# DNS = ...` comments:
        the panel still reads them via _get_dns(), but quick-tools ignore them."""
        lines = []
        for line in config_content.split('\n'):
            stripped = line.strip()
            if stripped.startswith('DNS') and '=' in stripped and not stripped.startswith('#'):
                indent = line[:len(line) - len(line.lstrip())]
                lines.append(f"{indent}# {stripped}")
            else:
                lines.append(line)
        return '\n'.join(lines)

    def save_server_config(self, protocol_type, config_content, warp_ctx=None):
        """Save the server WireGuard config and restart container."""
        config_content = self._sanitize_server_config(config_content)
        self._server_config_cache.pop(protocol_type, None)
        self._config_path_cache.pop(protocol_type, None)
        container_name = self._container_name(protocol_type)
        config_path = self._resolve_config_path(protocol_type)

        # Upload new config into container via SFTP + docker cp
        self.ssh.upload_file(self._normalize_server_config(config_content), "/tmp/_amnz_edit_config.conf")
        self.ssh.run_sudo_command(f"docker cp /tmp/_amnz_edit_config.conf {container_name}:{config_path}")
        self.ssh.run_command("rm -f /tmp/_amnz_edit_config.conf")

        # Regenerate start script so iptables rules pick up the (possibly changed) subnet
        self._write_start_script(protocol_type, config_path, warp_ctx=warp_ctx)

        # Restart container to apply all changes (including port and interface changes)
        self.ssh.run_sudo_command(f"docker restart {container_name}")

    def _get_server_public_key(self, protocol_type):
        """Get server public key."""
        container_name = self._container_name(protocol_type)
        out, err, code = self.ssh.run_sudo_command(
            f"docker exec -i {container_name} cat /opt/amnezia/awg/wireguard_server_public_key.key"
        )
        if code != 0:
            raise RuntimeError(f"Failed to get server public key: {err}")
        return out.strip()

    def _get_server_psk(self, protocol_type):
        """Get server preshared key."""
        container_name = self._container_name(protocol_type)
        out, err, code = self.ssh.run_sudo_command(
            f"docker exec -i {container_name} cat /opt/amnezia/awg/wireguard_psk.key"
        )
        if code != 0:
            raise RuntimeError(f"Failed to get PSK: {err}")
        return out.strip()

    def _get_awg_params_from_config(self, protocol_type):
        """Extract AWG obfuscation params from server config."""
        config = self._get_server_config(protocol_type)
        params = {}
        # Mapping from server config keys to our param dictionary keys
        param_map = {
            'ListenPort': 'port',
            'Jc': 'junk_packet_count',
            'Jmin': 'junk_packet_min_size',
            'Jmax': 'junk_packet_max_size',
            'S1': 'init_packet_junk_size',
            'S2': 'response_packet_junk_size',
            'S3': 'cookie_reply_packet_junk_size',
            'S4': 'transport_packet_junk_size',
            'H1': 'init_packet_magic_header',
            'H2': 'response_packet_magic_header',
            'H3': 'underload_packet_magic_header',
            'H4': 'transport_packet_magic_header',
            'I1': 'i1',
            'I2': 'i2',
            'I3': 'i3',
            'I4': 'i4',
            'I5': 'i5',
            'CPS': 'cps',
        }
        param_map.update({config_key: param_key for param_key, config_key in AWG3_PARAM_MAP})

        for line in config.split('\n'):
            line = line.strip()
            # Support both 'key=value' and 'key = value'
            if '=' in line and not line.startswith('#') and not line.startswith('['):
                parts = line.split('=', 1)
                key = parts[0].strip()
                val = parts[1].strip()
                if key in param_map:
                    params[param_map[key]] = val

        return params

    def _get_used_ips(self, protocol_type):
        """Get list of IPs already assigned in the config."""
        config = self._get_server_config(protocol_type)
        ips = []
        for line in config.split('\n'):
            line = line.strip()
            if line.startswith('AllowedIPs'):
                ips.extend(self._ipv4_addresses(line.split('=', 1)[-1]))
            elif line.startswith('Address'):
                match = re.search(r'(\d+\.\d+\.\d+\.\d+)', line)
                if match:
                    ips.append(match.group(1))
        return ips

    def _get_reserved_ips(self, protocol_type, clients_table=None):
        """IPv4 addresses reserved in clientsTable by ANY client, disabled included.

        A disabled client keeps its address, so allocation must never hand it
        to someone else. Raises if the table cannot be read at all — silently
        treating the reservation pool as empty would break that guarantee.
        """
        if clients_table is not None:
            entries = clients_table
        else:
            container_name = self._container_name(protocol_type)
            clients_table_path = self._clients_table_path()
            out, err, code = self.ssh.run_sudo_command(
                f"docker exec -i {container_name} cat {clients_table_path} 2>/dev/null"
            )
            if code != 0:
                if clients_table_missing(self.ssh, container_name, clients_table_path):
                    return set()
                raise RuntimeError(f"Cannot read IP reservations from {container_name}")
            if not out.strip():
                raise RuntimeError(f"Clients table in {container_name} is empty (expected JSON)")
            try:
                data = json.loads(out)
            except json.JSONDecodeError:
                raise RuntimeError(f"Clients table in {container_name} is not valid JSON")
            entries = data if isinstance(data, list) else [
                {'clientId': k, 'userData': v} for k, v in data.items()]
        reserved = set()
        for c in entries:
            ud = c.get('userData') or {}
            reserved.update(self._client_ipv4_addresses(ud))
        return reserved

    def _get_next_ip(self, protocol_type, clients_table=None):
        """Return the first free IP in the subnet, filling gaps left by deleted clients.

        The old implementation took the last IP in file order and incremented it,
        which produced duplicate IPs when peers were not sorted by IP and never
        reused addresses freed by deleted clients.

        Occupied = active config peers + reservations in clientsTable (disabled
        clients keep their IPs; only deletion releases an address).
        """
        used_ips = set(self._get_used_ips(protocol_type)) | self._get_reserved_ips(
            protocol_type, clients_table=clients_table)
        base = self._get_subnet_base(protocol_type)
        parts = base.split('.')
        prefix = '.'.join(parts[:3])

        used_octets = set()
        for ip in used_ips:
            ip_parts = ip.split('.')
            if len(ip_parts) != 4 or '.'.join(ip_parts[:3]) != prefix:
                continue
            try:
                used_octets.add(int(ip_parts[3]))
            except ValueError:
                continue

        for octet in range(2, 255):
            if octet not in used_octets:
                parts[3] = str(octet)
                return '.'.join(parts)

        raise RuntimeError("No free IP addresses left in the subnet")

    @staticmethod
    def _peer_block_ip(block):
        """Sort key for a [Peer] config block: its first AllowedIPs IPv4 address."""
        match = re.search(r'AllowedIPs\s*=\s*(\d+)\.(\d+)\.(\d+)\.(\d+)', block)
        if match:
            return tuple(int(match.group(i)) for i in range(1, 5))
        return (255, 255, 255, 255)

    def _insert_peer_sorted(self, protocol_type, peer_section):
        """Insert a new [Peer] section into the server config keeping peers sorted by IP.

        Creates a timestamped backup of the config inside the container before
        overwriting it, then rewrites the file with all [Peer] sections ordered
        by their AllowedIPs address.
        """
        container_name = self._container_name(protocol_type)
        config_path = self._resolve_config_path(protocol_type)

        config = self._get_server_config(protocol_type)

        # Backup current config inside the container before modifying it
        ts = __import__('datetime').datetime.now().strftime('%Y%m%d_%H%M%S')
        _, _, backup_code = self.ssh.run_sudo_command(
            f"docker exec -i {container_name} cp {config_path} {config_path}.bak.{ts}"
        )
        if backup_code != 0:
            raise RuntimeError(f"Could not back up {container_name} config (exit {backup_code})")

        head, _, rest = config.partition('[Peer]')
        blocks = []
        if rest:
            for chunk in rest.split('[Peer]'):
                chunk = chunk.strip()
                if chunk:
                    blocks.append('[Peer]\n' + chunk)

        blocks.append(peer_section.strip())
        blocks.sort(key=self._peer_block_ip)

        new_config = head.rstrip('\n') + '\n\n' + '\n\n'.join(blocks) + '\n'

        try:
            self.ssh.upload_file(self._normalize_server_config(new_config), "/tmp/_amnz_add_peer.conf")
            _, _, write_code = self.ssh.run_sudo_command(
                f"docker cp /tmp/_amnz_add_peer.conf {container_name}:{config_path}"
            )
            if write_code != 0:
                raise RuntimeError(f"Could not write {container_name} config (exit {write_code})")
        finally:
            self._invalidate_config_cache(protocol_type)
            try:
                self.ssh.run_command("rm -f /tmp/_amnz_add_peer.conf")
            except Exception:
                logger.warning("Could not clean up peer config staging")

    def _extract_ipv4(self, value):
        """Extract the first IPv4 address from AllowedIPs/clientIp-like values."""
        if not value:
            return ''
        match = re.search(r'(\d+\.\d+\.\d+\.\d+)', str(value))
        return match.group(1) if match else ''

    @staticmethod
    def _ipv4_addresses(value):
        """Read IPv4 addresses from native string/list and panel address fields."""
        addresses = set()
        for token in re.findall(r'(?<![\w.])\d+\.\d+\.\d+\.\d+(?![\w.])', str(value or '')):
            try:
                addresses.add(str(ipaddress.IPv4Address(token)))
            except ipaddress.AddressValueError:
                continue
        return addresses

    def _client_ipv4_addresses(self, user_data):
        addresses = set()
        for key in ('clientIp', 'allowedIps', 'allowed_ip', 'allowed_ips'):
            addresses.update(self._ipv4_addresses(user_data.get(key)))
        return addresses

    def _enable_reservations(self, clients, configured_ipv4_ids):
        """Map IPv4 reservations and address-based speed limits to their owners.

        Native edits can leave stale addresses and enabled flags in clientsTable.
        Only a readable IPv4 in the server config supersedes a saved reservation;
        callers check configured addresses separately, including external peers.
        """
        reservations, limits, ipv6_limits = {}, {}, {}
        for client in clients:
            owner = client.get('clientId')
            ud = client.get('userData') or {}
            if owner not in configured_ipv4_ids:
                for ip in self._client_ipv4_addresses(ud):
                    reservations.setdefault(ip, set()).add(owner)
            # tc targets the saved addresses regardless of the live peer block.
            if not self._canonical_bwlimit_lines([client]):
                continue
            for ip in self._ipv4_addresses(ud.get('clientIp')):
                limits.setdefault(ip, set()).add(owner)
            if ud.get('clientIpv6'):
                try:
                    address = ipaddress.IPv6Address(str(ud['clientIpv6']).strip())
                except ipaddress.AddressValueError:
                    continue
                ipv6_limits.setdefault(address, set()).add(owner)
        return reservations, limits, ipv6_limits

    @staticmethod
    def _enable_reservation_error(ip, client_id, reservations, limits):
        if reservations.get(ip, set()) - {client_id}:
            return (f'Cannot enable client: IP {ip} is occupied by another reservation; '
                    'resolve the conflict manually.')
        if limits.get(ip, set()) - {client_id}:
            return (f'Cannot enable client: IP {ip} is targeted by another client’s speed limit; '
                    'remove that limit or correct its clientIp before retrying.')
        return None

    @staticmethod
    def _reserve_enable_ipv6(client_ipv6, used_ipv6, client_id, ipv6_limits):
        """Check config, earlier batch plans and other clients' tc targets."""
        try:
            address = ipaddress.IPv6Address(str(client_ipv6).strip())
        except ipaddress.AddressValueError:
            raise RuntimeError('Cannot enable client: invalid IPv6 address; correct it manually.') from None
        if address in used_ipv6:
            raise RuntimeError(
                f'Cannot enable client: IPv6 address {address} is occupied; resolve the conflict manually.')
        if ipv6_limits.get(address, set()) - {client_id}:
            raise RuntimeError(
                f'Cannot enable client: IPv6 address {address} is targeted by another client’s speed limit; '
                'remove that limit or correct its clientIpv6 before retrying.')
        used_ipv6.add(address)

    def _client_ip_from_userdata(self, user_data):
        """Return the saved address only when the record is unambiguous."""
        addresses = self._client_ipv4_addresses(user_data)
        return next(iter(addresses)) if len(addresses) == 1 else ''

    def _parse_peers_from_config(self, protocol_type):
        """Parse [Peer] sections from WireGuard server config and return dict of pubkey -> {allowedIps}."""
        try:
            config = self._get_server_config(protocol_type)
        except Exception:
            return {}

        peers = {}
        current_key = None
        for line in config.split('\n'):
            line = line.strip()
            if line == '[Peer]':
                current_key = None
            elif current_key is None and line.startswith('PublicKey'):
                current_key = line.split('=', 1)[1].strip()
                peers[current_key] = {'allowedIps': ''}
            elif current_key and line.startswith('AllowedIPs'):
                peers[current_key]['allowedIps'] = line.split('=', 1)[1].strip()
        return peers

    def get_traffic_snapshot(self, protocol_type):
        """Exact counters; unlike get_clients, never falls back to clientsTable."""
        from managers.traffic_counters import read_transfer_snapshot
        path = self._resolve_config_path(protocol_type)
        return read_transfer_snapshot(self.ssh, self._container_name(protocol_type),
                                      self._wg_binary(protocol_type),
                                      self._interface_name(protocol_type, path))

    def get_clients_basic(self, protocol_type):
        """Cheap clientsTable projection for ownership/key lists.

        Reads only clientsTable (normally from a prefetch batch) and fills the
        display-only allowedIps when legacy rows lack it. It deliberately does
        not run wg show or connection monitoring. Returned rows still contain
        private key/psk fields, so callers must project only an allow-list.
        """
        clients_table = self._get_clients_table(protocol_type)
        for client in clients_table:
            ud = client.setdefault('userData', {})
            if ud.get('allowedIps'):
                continue
            ip4 = ud.get('clientIp') or ''
            ip6 = ud.get('clientIpv6') or ''
            if ip4:
                ud['allowedIps'] = f'{ip4}/32' + (f', {ip6}/128' if ip6 else '')
            elif ip6:
                ud['allowedIps'] = f'{ip6}/128'
        return clients_table

    def _build_clients(self, protocol_type):
        """Display data with cache fallbacks; accounting uses get_traffic_snapshot."""
        clients_table = self._get_clients_table(protocol_type)

        # Also try to get live data from wg show
        try:
            wg_show_data = self._wg_show(protocol_type)
        except Exception:
            wg_show_data = {}

        # Enrich clients table with wg show data
        known_ids = set()
        for client in clients_table:
            client_id = client.get('clientId', '')
            known_ids.add(client_id)
            if client_id in wg_show_data:
                show_data = wg_show_data[client_id]
                user_data = client.get('userData', {})
                user_data['latestHandshake'] = show_data.get('latestHandshake', '')
                user_data['dataReceived'] = show_data.get('dataReceived', '')
                user_data['dataSent'] = show_data.get('dataSent', '')
                user_data['dataReceivedBytes'] = show_data.get('dataReceivedBytes', 0)
                user_data['dataSentBytes'] = show_data.get('dataSentBytes', 0)
                user_data['allowedIps'] = show_data.get('allowedIps', '')
                user_data['endpoint'] = show_data.get('endpoint', '')
                client['userData'] = user_data

        # Pick up peers from conf that are NOT in clientsTable (created via native Amnezia app)
        conf_peers = {}
        try:
            conf_peers = self._parse_peers_from_config(protocol_type)
            for pub_key, peer_info in conf_peers.items():
                if pub_key in known_ids:
                    continue  # already in table
                show_data = wg_show_data.get(pub_key, {})
                # Derive display name from AllowedIPs (e.g. 10.8.1.5/32 -> peer-10.8.1.5)
                allowed_ip = peer_info.get('allowedIps', '') or show_data.get('allowedIps', '')
                ip_part = ''
                if allowed_ip:
                    import re as _re
                    m = _re.search(r'(\d+\.\d+\.\d+\.\d+)', allowed_ip)
                    if m:
                        ip_part = m.group(1)
                display_name = f'External ({ip_part})' if ip_part else 'External (native app)'
                clients_table.append({
                    'clientId': pub_key,
                    'userData': {
                        'clientName': display_name,
                        'clientPrivateKey': '',   # not available
                        'externalClient': True,
                        'clientIp': ip_part,
                        'latestHandshake': show_data.get('latestHandshake', ''),
                        'dataReceived': show_data.get('dataReceived', ''),
                        'dataSent': show_data.get('dataSent', ''),
                        'dataReceivedBytes': show_data.get('dataReceivedBytes', 0),
                        'dataSentBytes': show_data.get('dataSentBytes', 0),
                        'allowedIps': allowed_ip,
                        'endpoint': show_data.get('endpoint', ''),
                    }
                })
        except Exception as e:
            logger.warning(f'get_clients: failed to parse conf peers: {e}')
        external_added = sum(1 for c in clients_table if c.get('userData', {}).get('externalClient'))
        logger.info(
            f"get_clients({protocol_type}): table={len(known_ids)}, "
            f"conf peers total={len(conf_peers)}, "
            f"conf-only External appended={external_added}")

        return clients_table

    def _legacy_conn_state(self, protocol_type):
        """Read-only state for the old get_clients contract (no writes)."""
        overridden = (
            '_load_conn_counts' in self.__dict__
            or type(self)._load_conn_counts is not AWGManager._load_conn_counts
            or '_load_conn_warnings' in self.__dict__
            or type(self)._load_conn_warnings is not AWGManager._load_conn_warnings)
        if overridden:
            counts = self._load_conn_counts(protocol_type)
            warnings = self._load_conn_warnings(protocol_type)
            if not counts:
                try:
                    counts = self._count_connections_by_ip(protocol_type)
                except ConnMonitorError:
                    counts = None
            return {'status': 'ok' if counts is not None else 'degraded'}, \
                counts, warnings
        snap = self._load_conn_snapshot(protocol_type)
        warnings = dict(snap.warnings or {})
        if snap.valid and snap.status and not snap.stale:
            return (self._monitor_from_snapshot(snap),
                    dict(snap.data or {}), warnings)
        result = self._collect_conn_count_result(protocol_type)
        if result.status == 'ok':
            return self._monitor_from_result(result, snap.status), \
                dict(result.counts or {}), warnings
        return (self._monitor_from_result(result, snap.status), None, warnings)

    def _attach_conn_monitor(self, clients_table, monitor, counts,
                             warnings):
        full_ok = (monitor or {}).get('status') == 'ok' and counts is not None
        warnings = warnings or {}
        for client in clients_table:
            user_data = client.get('userData', {})
            addresses = self._client_addresses(client)
            if not user_data.get('clientIp') and addresses:
                user_data['clientIp'] = addresses[0]
            if full_ok:
                user_data['connCount'] = sum(
                    int(counts.get(addr, 0)) for addr in addresses)
            else:
                user_data['connCount'] = None
            events = []
            address_set = set(addresses)
            seen_keys = set()
            for key, value in warnings.items():
                try:
                    canonical = str(ipaddress.ip_address(key))
                except ValueError:
                    canonical = key
                if canonical in address_set and canonical not in seen_keys:
                    seen_keys.add(canonical)
                    # Never trust stored event shapes: a damaged entry must
                    # not take the whole /connections response down.
                    events.extend(self._sanitize_warning_events(value))
            events.sort(key=lambda ev: ev['ts'])
            if events:
                user_data['connWarnings'] = events
            else:
                user_data.pop('connWarnings', None)
            client['userData'] = user_data
        return clients_table

    def get_clients(self, protocol_type):
        """List contract for recovery/torrent/Telegram; never raises monitor."""
        clients_table = self._build_clients(protocol_type)
        try:
            monitor, counts, warnings = self._legacy_conn_state(protocol_type)
            self._attach_conn_monitor(
                clients_table, monitor, counts, warnings)
        except Exception as e:
            logger.warning(f'get_clients: conn monitoring failed: {e}')
        return clients_table

    def get_clients_with_conn_monitor(self, protocol_type,
                                      allow_refresh=True):
        """(clients, conn_monitor) for /connections only."""
        clients_table = self._build_clients(protocol_type)
        try:
            monitor, counts, warnings = self._conn_monitor_state_for_api(
                protocol_type, allow_refresh=allow_refresh)
        except Exception as e:
            logger.warning(f'get_clients: conn monitor state failed: {e}')
            monitor = {
                'status': 'unknown', 'error_code': 'monitor_not_run',
                'error_stage': None, 'attempted_at': None,
                'last_success_at': None, 'last_source': None,
                'families': [], 'retry_pending': False,
            }
            counts, warnings = None, {}
        self._attach_conn_monitor(
            clients_table, monitor, counts, warnings)
        return clients_table, monitor

    def _parse_bytes(self, size_str):
        """Parse human readable size string like '1.50 MiB' into bytes."""
        try:
            parts = size_str.strip().split()
            if len(parts) != 2: return 0
            val, unit = float(parts[0]), parts[1]
            units = {'B': 1, 'KiB': 1024, 'MiB': 1024**2, 'GiB': 1024**3, 'TiB': 1024**4}
            return int(val * units.get(unit, 1))
        except Exception:
            return 0

    # ---- Connection flood monitoring (P2P/torrent detection) ----

    def _conn_warnings_path(self):
        """Path inside container, next to clientsTable (persisted via volume)."""
        return '/opt/amnezia/awg/conn_warnings.json'

    def _count_connections_by_ip(self, protocol_type):
        """Low-level compatibility wrapper: counts or ConnMonitorError."""
        result = self._collect_conn_count_result(protocol_type)
        if result.status != 'ok':
            raise ConnMonitorError(result.error_code or 'conntrack_unavailable',
                                   result.error_stage, result)
        return dict(result.counts or {})

    def _peer_networks_strict(self, protocol_type, timeout=None):
        """Strict VPN networks from the actual Address line (no defaults)."""
        try:
            config = self._get_server_config(protocol_type, timeout=timeout)
        except (SSHBusy, SSHBackoff, TimeoutError):
            raise
        except ConnMonitorError:
            raise
        except Exception as exc:
            # A busy transport during the config read is a transient busy,
            # never an invalid peer network.
            busy = self._write_transport_busy(exc)
            if busy:
                raise busy from exc
            raise ConnMonitorError('invalid_peer_network', 'network') from exc
        address = None
        for line in (config or '').split('\n'):
            stripped = line.strip()
            if stripped.startswith('Address'):
                _, sep, value = stripped.partition('=')
                if sep:
                    address = value.strip()
                    break
        if not address:
            raise ConnMonitorError('invalid_peer_network', 'network')
        parts = [p.strip() for p in address.split(',')]
        if not parts or not parts[0]:
            raise ConnMonitorError('invalid_peer_network', 'network')
        try:
            if '/' not in parts[0]:
                raise ValueError('missing prefix')
            net4 = ipaddress.ip_network(parts[0], strict=False)
            if net4.version != 4:
                raise ValueError('not IPv4')
        except ValueError as exc:
            raise ConnMonitorError('invalid_peer_network', 'network') from exc
        net6 = None
        if len(parts) > 1 and parts[1]:
            if len([p for p in parts[2:] if p]):
                raise ConnMonitorError('invalid_peer_network', 'network')
            try:
                if '/' not in parts[1] or ':' not in parts[1]:
                    raise ValueError('missing IPv6 prefix')
                net6 = ipaddress.ip_network(parts[1], strict=False)
                if net6.version != 6:
                    raise ValueError('not IPv6')
            except ValueError as exc:
                raise ConnMonitorError('invalid_peer_network', 'network') from exc
        elif len(parts) > 2 and any(parts[2:]):
            raise ConnMonitorError('invalid_peer_network', 'network')
        return net4, net6

    @staticmethod
    def _conn_section_snippet(name, marker, uid, family):
        prefix = f'/tmp/.awp_conn_{uid}_{name}'
        rf = f'{prefix}.producer'
        trf = f'{prefix}.tr'
        gf = f'{prefix}.grep'
        cutf = f'{prefix}.cut'
        sortf = f'{prefix}.sort'
        uniqf = f'{prefix}.uniq'
        if family == 'proc':
            guard = ''
            producer = 'cat /proc/net/nf_conntrack 2>/dev/null'
            timeout_setup = ''
            tmo_init = 'tmo=""; '
        else:
            guard = 'if command -v conntrack >/dev/null 2>&1; then '
            producer = f'$tmo conntrack -L -f {family} 2>/dev/null'
            timeout_setup = (
                'tmo=""; if command -v timeout >/dev/null 2>&1; '
                'then tmo="timeout 55"; fi')
            tmo_init = ''
        all_rc = ('"$rf" "$trf" "$gf" "$cutf" "$sortf" "$uniqf"')
        lines = []
        if guard:
            lines.append(guard)
        if timeout_setup:
            lines.append(timeout_setup)
        lines.extend([
            f'{tmo_init}rf="{rf}"; trf="{trf}"; gf="{gf}"; '
            f'cutf="{cutf}"; sortf="{sortf}"; uniqf="{uniqf}"; rc=0',
            f'rm -f {all_rc} >/dev/null 2>&1',
            f'{{ ( {producer}; echo $? > "$rf" ) '
            '| { tr " " "\\n"; echo $? > "$trf"; } '
            '| { grep "^src="; echo $? > "$gf"; } '
            '| { cut -d= -f2; echo $? > "$cutf"; } '
            '| { sort; echo $? > "$sortf"; } '
            '| { uniq -c; echo $? > "$uniqf"; }; }',
            'prc=$(cat "$rf" 2>/dev/null); trc=$(cat "$trf" 2>/dev/null); '
            'grc=$(cat "$gf" 2>/dev/null); cutrc=$(cat "$cutf" 2>/dev/null); '
            'sortrc=$(cat "$sortf" 2>/dev/null); '
            'uniqrc=$(cat "$uniqf" 2>/dev/null)',
            '[ -n "$prc" ] || prc=1; [ -n "$trc" ] || trc=1; '
            '[ -n "$grc" ] || grc=1; [ -n "$cutrc" ] || cutrc=1; '
            '[ -n "$sortrc" ] || sortrc=1; [ -n "$uniqrc" ] || uniqrc=1',
            'if [ "$prc" = "124" ] && [ -z "$tmo" ]; then prc=1; fi',
            'if [ "$grc" = "1" ]; then grc=0; fi',
            'if [ "$prc" != "0" ]; then rc=$prc; '
            'elif [ "$trc" != "0" ]; then rc=$trc; '
            'elif [ "$grc" != "0" ]; then rc=$grc; '
            'elif [ "$cutrc" != "0" ]; then rc=$cutrc; '
            'elif [ "$sortrc" != "0" ]; then rc=$sortrc; '
            'elif [ "$uniqrc" != "0" ]; then rc=$uniqrc; else rc=0; fi',
            f'if ! rm -f {all_rc} >/dev/null 2>&1; then '
            'if [ "$rc" = "0" ]; then rc=1; fi; fi',
        ])
        if guard:
            lines.append('else rc=127; fi')
        lines.append(f'echo "$p!{name} $rc"')
        return '\n'.join(lines)

    def _build_conn_collect_script(self, container, marker, uid, dual,
                                   fallback_only=False):
        p = f'p="{marker}"'
        sections = []
        if not fallback_only:
            sections.append(self._conn_section_snippet(
                'PROC', marker, uid, 'proc'))
            sections.append('if [ "$rc" != "0" ]; then')
        sections.append(self._conn_section_snippet('V4', marker, uid, 'ipv4'))
        if dual:
            sections.append(self._conn_section_snippet('V6', marker, uid, 'ipv6'))
        if not fallback_only:
            sections.append('fi')
        inner = '\n'.join([p] + sections + ['exit 0'])
        return f'docker exec -i {shlex.quote(container)} sh -c {shlex.quote(inner)}'

    @staticmethod
    def _parse_conn_payload(payload, net4, net6=None):
        """One strict parser for compact `count ip` payloads."""
        if len((payload or '').encode('utf-8')) > CONN_PAYLOAD_LIMIT:
            raise ConnMonitorError('conntrack_output_too_large', 'parser')
        counts = {}
        for raw_line in (payload or '').splitlines():
            line = raw_line.strip()
            if not line:
                continue
            parts = line.split()
            if len(parts) != 2:
                raise ConnMonitorError('conntrack_parse_error', 'parser')
            cnt_s, ip_s = parts
            if not cnt_s.isdigit():
                raise ConnMonitorError('conntrack_parse_error', 'parser')
            try:
                addr = ipaddress.ip_address(ip_s)
            except ValueError:
                continue
            if addr.version == 4:
                if net4 is None or addr not in net4:
                    continue
            else:
                if net6 is None or addr not in net6:
                    continue
            key = str(addr)
            counts[key] = counts.get(key, 0) + int(cnt_s)
        return counts

    def _parse_awg_show_live_ips(self, out):
        """Strict awg/wg show parser: set of live peer IPs or None if malformed."""
        allowed_keys = {
            'public key', 'private key', 'listening port', 'fwmark',
            'address', 'endpoint', 'allowed ips', 'latest handshake',
            'transfer', 'persistent keepalive', 'preshared key',
            'protocol version', 'junk packet count', 'junk packet min size',
            'junk packet max size', 'init packet junk size',
            'response packet junk size', 'cookie reply packet junk size',
            'transport packet junk size', 'init packet magic header',
            'response packet magic header', 'underload packet magic header',
            'transport packet magic header',
            # AWG shows obfuscation parameters with short names
            # (jc/jmin/jmax/s1..s4/i1..i5/h1..h4); AWG 3.0/3.1 also adds
            # header-protection and timing fields. Real `awg show` inside an
            # AWG3 container prints all of them, so rejecting them turned a
            # valid liveness check into liveness_unavailable.
            'jc', 'jmin', 'jmax', 's1', 's2', 's3', 's4',
            'i1', 'i2', 'i3', 'i4', 'i5',
            'h1', 'h2', 'h3', 'h4',
            'header protection key', 'content padding addition',
            'rekey after time', 'rekey timeout', 'reject after time',
            'keepalive timeout', 'max handshake attempts',
            'random trailers', 'disable cookies',
        }
        seen_interface = False
        live = set()
        current = None

        def finish_peer():
            if current is None:
                return True
            if not current['allowed'] and not current['allowed_none']:
                return False
            age = current['age']
            if age is not None and age <= CONN_LIVE_HANDSHAKE_SECONDS:
                live.update(current['allowed'])
            return True

        for raw in (out or '').splitlines():
            line = raw.strip()
            if not line:
                continue
            if raw[:1] not in (' ', '\t'):
                if line.startswith('interface:'):
                    if seen_interface or current is not None:
                        return None
                    name = line.split(':', 1)[1].strip()
                    if not name:
                        return None
                    seen_interface = True
                    continue
                if line.startswith('peer:'):
                    if not seen_interface:
                        return None
                    if not finish_peer():
                        return None
                    key = line.split(':', 1)[1].strip()
                    if not key:
                        return None
                    current = {'allowed': set(), 'age': None,
                               'handshake_seen': False,
                               'allowed_none': False}
                    continue
                return None
            if current is None:
                key, sep, value = line.partition(':')
                if not sep or key.strip() not in allowed_keys:
                    return None
                continue
            key, sep, value = line.partition(':')
            key = key.strip()
            value = value.strip()
            if not sep or key not in allowed_keys:
                return None
            if key == 'allowed ips':
                if current['allowed'] or not value:
                    return None
                if value == '(none)':
                    # An explicitly empty peer is valid output, not truncation.
                    current['allowed_none'] = True
                    continue
                for token in value.split(','):
                    token = token.strip()
                    if not token:
                        return None
                    try:
                        addr = ipaddress.ip_interface(token).ip
                    except ValueError:
                        return None
                    current['allowed'].add(str(addr))
            elif key == 'latest handshake':
                if current['handshake_seen']:
                    return None
                current['handshake_seen'] = True
                if value == '(none)':
                    # Valid output for a peer that never completed a
                    # handshake: it stays offline, the show stays parseable.
                    continue
                age = self._parse_handshake_age(value)
                if age is None:
                    return None
                current['age'] = age
        if not seen_interface:
            return None
        if not finish_peer():
            return None
        return live

    @staticmethod
    def _parse_handshake_age(text):
        """'1 minute, 51 seconds ago' -> 111. None for anything malformed."""
        if not isinstance(text, str):
            return None
        text = text.strip()
        if text == 'Now':
            return 0
        if not re.fullmatch(
                r'\d+ (?:second|minute|hour|day|year)s?'
                r'(?:, \d+ (?:second|minute|hour|day|year)s?)* ago', text):
            return None
        total = 0
        for value, unit in re.findall(
                r'(\d+) (second|minute|hour|day|year)s?', text):
            total += int(value) * {'second': 1, 'minute': 60,
                                   'hour': 3600, 'day': 86400,
                                   'year': 365 * 86400}[unit]
        return total

    @staticmethod
    def _classify_transport_error(ssh, err, code):
        """Busy/timeout/interrupted code for a failed SSH tuple, else None."""
        if code is None or code >= 0:
            return None
        kind = None
        getter = getattr(ssh, 'last_transport_kind', None)
        if callable(getter):
            try:
                kind = getter()
            except Exception:
                kind = None
        err_text = str(err or '')
        if kind == 'busy' or 'still busy' in err_text:
            return 'ssh_busy'
        if 'backing off' in err_text or 'recently failed' in err_text:
            return 'ssh_backoff'
        if (kind == 'timeout' or 'timed out' in err_text.lower()
                or 'no exit status after' in err_text.lower()):
            return 'ssh_timeout'
        return 'ssh_interrupted'

    def _liveness_lookup(self, protocol_type, timeout=None):
        """('ok', live_set) | ('busy', code) | ('unavailable', None)."""
        container = self._container_name(protocol_type)
        iface = self._interface_name(protocol_type)
        wg_bin = self._wg_binary(protocol_type)
        try:
            # Ask for the tunnel interface only: plain `awg show` also prints
            # auxiliary interfaces such as exit0, and the strict parser
            # intentionally accepts one interface per output.
            out, err, code = self.ssh.run_sudo_command(
                f'docker exec -i {container} sh -c "'
                f'{wg_bin} show {iface} 2>/dev/null || '
                f'wg show {iface} 2>/dev/null"',
                timeout=60.0 if timeout is None else timeout
            )
        except SSHBackoff:
            return 'busy', 'ssh_backoff'
        except SSHBusy:
            return 'busy', 'ssh_busy'
        except TimeoutError:
            return 'busy', 'ssh_timeout'
        except Exception:
            return 'busy', 'ssh_interrupted'
        busy_code = self._classify_transport_error(self.ssh, err, code)
        if busy_code:
            return 'busy', busy_code
        if code != 0 or not (out or '').strip():
            return 'unavailable', None
        live = self._parse_awg_show_live_ips(out)
        if live is None:
            return 'unavailable', None
        return 'ok', live

    def _connected_peer_ips(self, protocol_type):
        """IPs of peers whose latest handshake is recent (awg show, in-container).

        Returns canonical addresses of all allowed ips of live peers, or None
        when liveness cannot be proven (tool missing, malformed output).
        """
        kind, value = self._liveness_lookup(protocol_type)
        return value if kind == 'ok' else None

    def _run_collect_script(self, protocol_type, dual, fallback_only,
                            attempted, timeout=None):
        from managers.ssh_manager import SSHBusy, SSHBackoff
        container = self._container_name(protocol_type)
        marker = '@@CONN1_' + uuid.uuid4().hex + '@@'
        uid = uuid.uuid4().hex[:12]
        script = self._build_conn_collect_script(
            container, marker, uid, dual, fallback_only=fallback_only)
        try:
            # The remaining attempt budget, not a fresh fixed one: the
            # deadline is only real if the transport can abort inside it.
            out, err, code = self._run_script(
                script, timeout=60.0 if timeout is None else timeout)
        except SSHBackoff as exc:
            return None, None, ConnCountResult(
                status='busy', error_code='ssh_backoff', error_stage='transport',
                attempted_at=attempted, retry_pending=True)
        except SSHBusy:
            return None, None, ConnCountResult(
                status='busy', error_code='ssh_busy', error_stage='transport',
                attempted_at=attempted, retry_pending=True)
        except TimeoutError:
            return None, None, ConnCountResult(
                status='busy', error_code='ssh_timeout', error_stage='transport',
                attempted_at=attempted, retry_pending=True)
        except Exception:
            return None, None, ConnCountResult(
                status='busy', error_code='ssh_interrupted',
                error_stage='transport', attempted_at=attempted,
                retry_pending=True)
        error_code = self._classify_transport_error(self.ssh, err, code)
        if error_code:
            return None, None, ConnCountResult(
                status='busy', error_code=error_code, error_stage='transport',
                attempted_at=attempted, retry_pending=True)
        allowed = {'V4', 'V6'} if fallback_only else {'PROC', 'V4', 'V6'}
        sections, codes, problem = _parse_conn_sections(out, marker, allowed)
        if problem:
            return None, None, ConnCountResult(
                status='degraded', error_code=problem,
                error_stage='V4' if fallback_only else 'PROC',
                attempted_at=attempted)
        required = ['V4'] if fallback_only else ['PROC']
        if dual and fallback_only:
            required.append('V6')
        if not codes:
            if code != 0:
                return None, None, ConnCountResult(
                    status='degraded', error_code='conntrack_unavailable',
                    error_stage='V4' if fallback_only else 'PROC',
                    attempted_at=attempted)
            return None, None, ConnCountResult(
                status='degraded', error_code='conntrack_output_truncated',
                error_stage='V4' if fallback_only else 'PROC',
                attempted_at=attempted)
        missing = [name for name in required if name not in codes]
        if missing:
            return None, None, ConnCountResult(
                status='degraded', error_code='conntrack_output_truncated',
                error_stage=missing[0], attempted_at=attempted)
        return sections, codes, None

    def _collect_conn_count_result(self, protocol_type):
        """Non-raising structured per-peer count collection."""
        attempted = int(time.time())
        # One wall-clock budget for the whole attempt: config + collect +
        # fallback + liveness. Each stage is bounded on its own, but their
        # sum must still fit one sane attempt.
        deadline = time.monotonic() + CONN_ATTEMPT_DEADLINE_SECONDS
        if self._deadline_blocked(deadline):
            # Even the first stage (the config read) must not open an SSH
            # call when the budget cannot fit one.
            return self._deadline_busy(attempted)
        try:
            net4, net6 = self._peer_networks_strict(
                protocol_type, self._deadline_ssh_timeout(deadline))
        except SSHBackoff:
            return ConnCountResult(
                status='busy', error_code='ssh_backoff',
                error_stage='network', attempted_at=attempted,
                retry_pending=True)
        except SSHBusy:
            return ConnCountResult(
                status='busy', error_code='ssh_busy',
                error_stage='network', attempted_at=attempted,
                retry_pending=True)
        except TimeoutError:
            return ConnCountResult(
                status='busy', error_code='ssh_timeout',
                error_stage='network', attempted_at=attempted,
                retry_pending=True)
        except ConnMonitorError as exc:
            if exc.code in CONN_BUSY_CODES:
                return ConnCountResult(
                    status='busy', error_code=exc.code,
                    error_stage=exc.stage, attempted_at=attempted,
                    retry_pending=True)
            return ConnCountResult(
                status='degraded', error_code=exc.code,
                error_stage=exc.stage, attempted_at=attempted)
        dual = net6 is not None
        if self._deadline_blocked(deadline):
            # The config read itself consumed the budget: no collect stage
            # may open an SSH call now.
            return self._deadline_busy(attempted)
        sections, codes, failed = self._run_collect_script(
            protocol_type, dual, False, attempted,
            timeout=self._deadline_ssh_timeout(deadline))
        if failed is not None:
            return failed
        if self._deadline_blocked(deadline):
            return self._deadline_busy(attempted)
        if codes.get('PROC') == 0:
            try:
                counts = self._parse_conn_payload(
                    sections.get('PROC', ''), net4, net6)
            except ConnMonitorError:
                if self._deadline_blocked(deadline):
                    return self._deadline_busy(attempted)
                fb_attempted = int(time.time())
                fb_sections, fb_codes, fb_failed = self._run_collect_script(
                    protocol_type, dual, True, fb_attempted,
                    timeout=self._deadline_ssh_timeout(deadline))
                if fb_failed is not None:
                    return fb_failed
                return self._finish_cli_result(
                    fb_sections, fb_codes, net4, net6, fb_attempted,
                    protocol_type, deadline)
            if counts:
                if self._deadline_blocked(deadline):
                    return self._deadline_busy(attempted)
                kind, live = self._liveness_lookup(
                    protocol_type, self._deadline_ssh_timeout(deadline))
                if kind == 'busy':
                    return ConnCountResult(
                        status='busy', error_code=live,
                        error_stage='liveness', attempted_at=attempted,
                        retry_pending=True)
                if kind != 'ok':
                    return ConnCountResult(
                        status='degraded', error_code='liveness_unavailable',
                        error_stage='liveness', attempted_at=attempted)
                counts = {ip: cnt for ip, cnt in counts.items()
                          if ip in live}
            # A successful procfs read is a complete measurement of the
            # conntrack table for every configured family: a dual-stack tunnel
            # without IPv6 flow records simply has no IPv6 peers online, so
            # the absence of IPv6 records is not an unavailability signal and
            # the result stays ok with the families actually measured.
            families = ['ipv4'] + (['ipv6'] if dual else [])
            return ConnCountResult(
                status='ok', counts=counts, source='procfs',
                attempted_at=attempted, families=families)
        if 'V4' not in codes:
            return ConnCountResult(
                status='degraded', error_code='conntrack_output_truncated',
                error_stage='V4', attempted_at=attempted)
        return self._finish_cli_result(
            sections, codes, net4, net6, attempted, protocol_type, deadline)

    @staticmethod
    def _deadline_blocked(deadline):
        """No further stage may start: budget spent or too small to fit.

        Even the smallest SSH call still costs 2*CONN_SSH_TIMEOUT_FLOOR
        plus the transport worst-case overhead, so a remaining budget below
        that cannot honour the deadline no matter what timeout is handed
        over. Such an attempt stops before opening any SSH call.
        """
        if deadline is None:
            return False
        remaining = deadline - time.monotonic()
        return remaining < (CONN_SSH_WORST_CASE_OVERHEAD
                            + 2 * CONN_SSH_TIMEOUT_FLOOR)

    @staticmethod
    def _remaining_budget(deadline):
        """Seconds left for one SSH call inside the attempt deadline."""
        if deadline is None:
            return None
        # Never a non-positive timeout, but never a padded one either: the
        # budget that reaches the transport is the budget that is left.
        return max(0.05, deadline - time.monotonic())

    @staticmethod
    def _deadline_ssh_timeout(deadline):
        """Size one SSH timeout so the transport's worst case fits the budget.

        A slow-but-healthy command may run for up to 2*timeout plus the
        kill-switch grace, the stream drain and the exec-lock queue on the
        real transport, so handing over the remaining budget verbatim would
        let one call overshoot the attempt deadline by that overhead.
        """
        if deadline is None:
            return None
        remaining = deadline - time.monotonic()
        return max(CONN_SSH_TIMEOUT_FLOOR,
                   (remaining - CONN_SSH_WORST_CASE_OVERHEAD) / 2.0)

    @staticmethod
    def _deadline_busy(attempted):
        return ConnCountResult(
            status='busy', error_code='attempt_timeout',
            error_stage='deadline', attempted_at=attempted,
            retry_pending=True)

    @staticmethod
    def _producer_rc_code(rc, family):
        if rc == 127:
            return 'conntrack_missing' if family == 'V4' else 'ipv6_unavailable'
        if rc == 124:
            return 'conntrack_timeout' if family == 'V4' else 'ipv6_unavailable'
        if rc in (1, 2):
            return 'conntrack_unavailable' if family == 'V4' else 'ipv6_unavailable'
        return 'conntrack_unavailable' if family == 'V4' else 'ipv6_unavailable'

    def _finish_cli_result(self, sections, codes, net4, net6, attempted,
                           protocol_type, deadline=None):
        v4_rc = codes.get('V4', 1)
        if v4_rc != 0:
            return ConnCountResult(
                status='degraded',
                error_code=self._producer_rc_code(v4_rc, 'V4'),
                error_stage='V4', attempted_at=attempted)
        try:
            v4_counts = self._parse_conn_payload(
                sections.get('V4', ''), net4, None)
        except ConnMonitorError as exc:
            return ConnCountResult(
                status='degraded', error_code=exc.code,
                error_stage='V4', attempted_at=attempted)
        v6_failed = False
        v6_error_code = None
        v6_counts = {}
        if net6 is not None:
            if 'V6' not in codes:
                return ConnCountResult(
                    status='degraded',
                    error_code='conntrack_output_truncated',
                    error_stage='V6', attempted_at=attempted)
            v6_rc = codes.get('V6', 1)
            if v6_rc != 0:
                v6_failed = True
                v6_error_code = 'ipv6_unavailable'
            else:
                try:
                    v6_counts = self._parse_conn_payload(
                        sections.get('V6', ''), None, net6)
                except ConnMonitorError as exc:
                    v6_failed = True
                    v6_error_code = exc.code
        combined = dict(v4_counts)
        for ip, cnt in v6_counts.items():
            combined[ip] = combined.get(ip, 0) + cnt
        if combined:
            if self._deadline_blocked(deadline):
                return self._deadline_busy(attempted)
            kind, live = self._liveness_lookup(
                protocol_type, self._deadline_ssh_timeout(deadline))
            if kind == 'busy':
                return ConnCountResult(
                    status='busy', error_code=live, error_stage='liveness',
                    attempted_at=attempted, retry_pending=True)
            if kind != 'ok':
                if v6_failed:
                    return ConnCountResult(
                        status='degraded',
                        error_code=v6_error_code or 'ipv6_unavailable',
                        error_stage='V6', attempted_at=attempted)
                return ConnCountResult(
                    status='degraded', error_code='liveness_unavailable',
                    error_stage='liveness', attempted_at=attempted)
            combined = {ip: cnt for ip, cnt in combined.items()
                        if ip in live}
        if v6_failed:
            return ConnCountResult(
                status='partial', counts=combined, source='conntrack',
                error_code=v6_error_code or 'ipv6_unavailable',
                error_stage='V6', attempted_at=attempted, families=['ipv4'])
        families = ['ipv4'] + (['ipv6'] if net6 is not None else [])
        return ConnCountResult(
            status='ok', counts=combined, source='conntrack',
            attempted_at=attempted, families=families)

    def _conn_counts_path(self):
        """Path inside container with the latest per-IP connection counts."""
        return '/opt/amnezia/awg/conn_counts.json'

    def _conn_status_path(self):
        return CONN_SNAPSHOT_PATHS['status']

    def _read_conn_snapshots(self, protocol_type):
        """One UUID-marked composite read of counts/warnings/status."""
        container = self._container_name(protocol_type)
        marker = '@@CONNSNAP_' + uuid.uuid4().hex + '@@'
        lines = [f'p="{marker}"']
        for name, kind in (('COUNTS', 'counts'), ('WARNINGS', 'warnings'),
                           ('STATUS', 'status')):
            path = CONN_SNAPSHOT_PATHS[kind]
            lines.append(
                f'cat {path} 2>/dev/null; rc=$?; echo ""; '
                f'echo "$p!{name} $rc"')
        inner = '\n'.join(lines + ['exit 0'])
        script = (f'docker exec -i {shlex.quote(container)} '
                  f'sh -c {shlex.quote(inner)}')
        try:
            out, err, code = self._run_script(script, timeout=30)
        except Exception as exc:
            busy = self._write_transport_busy(exc)
            if busy:
                raise busy
            return {}, {}
        if code is None or code < 0:
            # A busy transport during the composite read is a transient
            # busy, not an empty or unknown snapshot.
            busy_code = self._classify_transport_error(self.ssh, err, code)
            if busy_code:
                raise ConnMonitorError(busy_code, 'snapshot')
            return {}, {}
        sections, codes, problem = _parse_conn_sections(
            out, marker, {'COUNTS', 'WARNINGS', 'STATUS'})
        if problem:
            return {}, {}
        return sections, codes

    @staticmethod
    def _counts_digest(counts):
        """Stable digest tying a persisted status to the counts it describes."""
        return hashlib.sha256(json.dumps(
            counts or {}, sort_keys=True, separators=(',', ':')
        ).encode('utf-8')).hexdigest()

    @staticmethod
    def _validate_warnings_json(text):
        """Strict schema for persisted flood warnings; None when invalid."""
        try:
            data = json.loads(text)
        except Exception:
            return None
        if not isinstance(data, dict):
            return None
        clean = {}
        for key, value in data.items():
            if not isinstance(key, str) or not isinstance(value, list):
                return None
            try:
                canonical = str(ipaddress.ip_address(key))
            except ValueError:
                return None
            events = []
            for event in value:
                if not isinstance(event, dict):
                    return None
                ts = event.get('ts')
                count = event.get('count')
                for number in (ts, count):
                    if isinstance(number, bool) or not isinstance(number, int):
                        return None
                events.append({'ts': ts, 'count': count})
            if events:
                clean[canonical] = events
        return clean

    @staticmethod
    def _sanitize_warning_events(value):
        """Defensive projection: only events with int ts/count survive."""
        if not isinstance(value, list):
            return []
        events = []
        for event in value:
            if not isinstance(event, dict):
                continue
            ts = event.get('ts', 0)
            count = event.get('count', 0)
            if isinstance(ts, bool) or isinstance(count, bool):
                continue
            if not isinstance(ts, int) or not isinstance(count, int):
                continue
            events.append({'ts': ts, 'count': count})
        return events

    @staticmethod
    def _validate_counts_json(text):
        try:
            data = json.loads(text)
        except Exception:
            return None
        if not isinstance(data, dict):
            return None
        clean = {}
        for key, value in data.items():
            if not isinstance(key, str):
                return None
            try:
                addr = ipaddress.ip_address(key)
            except ValueError:
                return None
            if isinstance(value, bool) or not isinstance(value, int):
                return None
            if value < 0:
                return None
            clean[str(addr)] = value
        return clean

    @staticmethod
    def _validate_status_json(text):
        try:
            data = json.loads(text)
        except Exception:
            return None
        if not isinstance(data, dict) or data.get('version') != 1:
            return None
        if data.get('status') not in ('ok', 'partial', 'degraded'):
            return None
        digest = data.get('counts_digest')
        if digest is not None and not isinstance(digest, str):
            return None
        for key in ('attempted_at', 'last_success_at'):
            value = data.get(key)
            if value is not None and (isinstance(value, bool)
                                      or not isinstance(value, int)):
                return None
        if data.get('last_source') not in (None, 'procfs', 'conntrack'):
            return None
        families = data.get('families')
        if not isinstance(families, list) or any(
                not isinstance(f, str) for f in families):
            return None
        if data.get('error_code') is not None and not isinstance(
                data.get('error_code'), str):
            return None
        if data.get('error_stage') is not None and not isinstance(
                data.get('error_stage'), str):
            return None
        return data

    def _snapshot_dual_stack(self, protocol_type):
        """Actual tunnel dual-stack flag, or None when config is unreadable."""
        try:
            _net4, net6 = self._peer_networks_strict(protocol_type)
            return net6 is not None
        except Exception:
            return None

    def _load_conn_snapshot(self, protocol_type):
        """Tri-state loader: present/valid/data/stale/reason + status/warnings."""
        sections, codes = self._read_conn_snapshots(protocol_type)
        snap = ConnSnapshot(warnings={})
        counts_present = codes.get('COUNTS') == 0
        snap.present = counts_present
        if counts_present:
            raw = sections.get('COUNTS', '').strip()
            clean = self._validate_counts_json(raw) if raw else None
            if clean is None:
                snap.valid = False
                snap.reason = 'invalid_counts'
            else:
                snap.data = clean
                snap.valid = True
        if codes.get('STATUS') == 0:
            raw = sections.get('STATUS', '').strip()
            status = self._validate_status_json(raw) if raw else None
            if status is None:
                snap.valid = False
                snap.reason = snap.reason or 'invalid_status'
                snap.stale = True
            else:
                snap.status = status
        if codes.get('WARNINGS') == 0:
            raw = sections.get('WARNINGS', '').strip()
            clean = self._validate_warnings_json(raw) if raw else None
            if clean is not None:
                # A corrupt warnings file is ignored, never fatal: counts and
                # status stay usable and /connections keeps answering.
                snap.warnings = clean
                snap.warnings_present = True
        if not snap.valid:
            snap.stale = True
            if not snap.reason:
                snap.reason = 'counts_missing' if not counts_present else 'invalid'
            return snap
        status = snap.status
        if status is None:
            snap.stale = True
            snap.reason = 'status_missing'
            return snap
        if status.get('status') == 'degraded':
            snap.stale = True
            snap.reason = 'degraded'
            return snap
        if status.get('status') == 'partial':
            if not counts_present:
                snap.valid = False
                snap.data = None
                snap.reason = 'counts_missing'
            snap.stale = True
            snap.reason = snap.reason or 'partial'
            return snap
        if status.get('status') == 'ok' and counts_present:
            dual = self._snapshot_dual_stack(protocol_type)
            if dual and 'ipv6' not in (status.get('families') or []):
                status = dict(status)
                status.update(status='partial',
                              error_code='ipv6_unavailable',
                              error_stage='V6')
                snap.status = status
                # A status persisted with only one measured family on a
                # dual-stack tunnel is demoted, not trusted: it must stay
                # stale so the next read refreshes the persisted status
                # instead of serving the outdated ok until it expires.
                snap.stale = True
                snap.reason = 'families_partial'
                return snap
        if not counts_present:
            snap.valid = False
            snap.data = None
            snap.stale = True
            snap.reason = 'counts_missing'
            return snap
        expected_digest = status.get('counts_digest')
        # The status must describe exactly the counts stored next to it.
        # A counts write that landed while the status write failed (even
        # when the invalidation also failed) can never leave the old ok
        # looking fresh - not even after a panel restart. A status written
        # by an older panel carries no digest at all, and it cannot prove
        # it belongs to these counts either, so it is not trusted as fresh:
        # the next successful write records the digest and self-heals.
        if expected_digest != self._counts_digest(snap.data):
            snap.stale = True
            snap.reason = 'status_counts_mismatch'
            return snap
        now = int(time.time())
        last_success = status.get('last_success_at')
        attempted = status.get('attempted_at')
        if last_success is None:
            snap.stale = True
            snap.reason = 'no_success'
        elif (last_success > now + CONN_STATUS_FUTURE_SKEW
              or (attempted is not None
                  and attempted > now + CONN_STATUS_FUTURE_SKEW)):
            snap.stale = True
            snap.reason = 'future_timestamp'
        elif now - last_success > CONN_STATUS_MAX_AGE:
            snap.stale = True
            snap.reason = 'expired'
        else:
            snap.stale = False
            snap.reason = None
        return snap

    def _load_conn_counts(self, protocol_type):
        """Compatibility: latest valid {ip: count} snapshot or {}."""
        snap = self._load_conn_snapshot(protocol_type)
        if snap.valid and snap.data is not None:
            return dict(snap.data)
        return {}

    @staticmethod
    def _write_transport_busy(exc):
        """Busy ConnMonitorError for a transport exception, else None."""
        if isinstance(exc, SSHBackoff):
            return ConnMonitorError('ssh_backoff', 'transport')
        if isinstance(exc, SSHBusy):
            return ConnMonitorError('ssh_busy', 'transport')
        if isinstance(exc, TimeoutError):
            return ConnMonitorError('ssh_timeout', 'transport')
        text = str(exc or '')
        if 'still busy' in text:
            return ConnMonitorError('ssh_busy', 'transport')
        if 'backing off' in text or 'recently failed' in text:
            return ConnMonitorError('ssh_backoff', 'transport')
        return None

    def _write_transport_failure(self, ssh, err, code, kind):
        busy = self._classify_transport_error(ssh, err, code)
        if busy:
            return ConnMonitorError(busy, 'transport')
        return ConnMonitorError('snapshot_write_failed', kind)

    def _write_container_json(self, protocol_type, kind, content):
        """Checked unique-temp write: upload -> cp -> mv -> finally rm."""
        target = CONN_SNAPSHOT_PATHS[kind]
        container = self._container_name(protocol_type)
        base = target.rsplit('/', 1)[-1]
        uid = uuid.uuid4().hex
        host_tmp = f'/tmp/_amnz_{kind}_{uid}.json'
        cont_tmp = f'/opt/amnezia/awg/.{base}.{uid}.tmp'
        primary = None
        try:
            try:
                uploaded = self.ssh.upload_file(content, host_tmp)
            except Exception as exc:
                busy = self._write_transport_busy(exc)
                if busy:
                    raise busy from exc
                raise ConnMonitorError(
                    'snapshot_write_failed', kind) from exc
            if uploaded is not True:
                raise ConnMonitorError('snapshot_write_failed', kind)
            try:
                _out, cp_err, cp_rc = self.ssh.run_sudo_command(
                    f'docker cp {shlex.quote(host_tmp)} '
                    f'{shlex.quote(container + ":" + cont_tmp)}')
            except Exception as exc:
                busy = self._write_transport_busy(exc)
                if busy:
                    raise busy from exc
                raise ConnMonitorError(
                    'snapshot_write_failed', kind) from exc
            if cp_rc != 0:
                raise self._write_transport_failure(
                    self.ssh, cp_err, cp_rc, kind)
            try:
                _out, mv_err, mv_rc = self.ssh.run_sudo_command(
                    f'docker exec -i {shlex.quote(container)} mv '
                    f'{shlex.quote(cont_tmp)} {shlex.quote(target)}')
            except Exception as exc:
                busy = self._write_transport_busy(exc)
                if busy:
                    raise busy from exc
                raise ConnMonitorError(
                    'snapshot_write_failed', kind) from exc
            if mv_rc != 0:
                raise self._write_transport_failure(
                    self.ssh, mv_err, mv_rc, kind)
        except ConnMonitorError as exc:
            primary = exc
        cleanup_failed = False
        try:
            _out, _err, rm_rc = self.ssh.run_command(
                f'rm -f {shlex.quote(host_tmp)}')
            cleanup_failed = rm_rc != 0
        except Exception:
            cleanup_failed = True
        if primary is not None:
            raise primary
        if cleanup_failed:
            raise ConnMonitorError(
                'snapshot_cleanup_failed', f'{kind}_cleanup')

    def _invalidate_conn_status(self, protocol_type):
        """Remove the persisted status so a failed update cannot look fresh."""
        container = self._container_name(protocol_type)
        target = CONN_SNAPSHOT_PATHS['status']
        try:
            _out, _err, rc = self.ssh.run_sudo_command(
                f'docker exec -i {shlex.quote(container)} rm -f '
                f'{shlex.quote(target)}')
            return rc == 0
        except Exception:
            return False

    def _write_status_checked(self, protocol_type, result, previous_status):
        """Write status; on any failure invalidate the old persisted one."""
        try:
            self._save_conn_status(protocol_type, result, previous_status)
            return None
        except ConnMonitorError as exc:
            if not self._invalidate_conn_status(protocol_type):
                logger.warning(
                    'conn monitor %s %s: status invalidation failed after '
                    '%s/%s; forcing stale state',
                    protocol_type, self._container_name(protocol_type),
                    exc.code, exc.stage)
            return exc

    def _save_conn_counts(self, protocol_type, counts):
        self._write_container_json(
            protocol_type, 'counts', json.dumps(counts))

    @staticmethod
    def _build_status_payload(result, previous_status):
        prev = previous_status or {}
        if result.status in ('ok', 'partial'):
            counts_digest = AWGManager._counts_digest(result.counts)
        else:
            counts_digest = prev.get('counts_digest')
        if result.status == 'ok':
            last_success = result.attempted_at
            last_source = result.source
        else:
            last_success = prev.get('last_success_at')
            last_source = prev.get('last_source')
        return {
            'version': 1,
            'status': result.status,
            'error_code': result.error_code,
            'error_stage': result.error_stage,
            'attempted_at': result.attempted_at,
            'last_success_at': last_success,
            'last_source': last_source,
            'families': list(result.families or []),
            'counts_digest': counts_digest,
        }

    def _save_conn_status(self, protocol_type, result, previous_status):
        payload = self._build_status_payload(result, previous_status)
        self._write_container_json(
            protocol_type, 'status', json.dumps(payload))

    def _monitor_lock(self, protocol_type):
        return _conn_monitor_lock(
            getattr(self.ssh, 'host', '') or '',
            self._container_name(protocol_type))

    def _refresh_state(self, protocol_type):
        key = (getattr(self.ssh, 'host', '') or '',
               self._container_name(protocol_type))
        with _CONN_MONITOR_REGISTRY_GUARD:
            return dict(_CONN_REFRESH_STATE.get(key) or {})

    def _record_refresh_state(self, protocol_type, **values):
        key = (getattr(self.ssh, 'host', '') or '',
               self._container_name(protocol_type))
        with _CONN_MONITOR_REGISTRY_GUARD:
            entry = dict(_CONN_REFRESH_STATE.get(key) or {})
            entry.update(values)
            _CONN_REFRESH_STATE[key] = entry

    @staticmethod
    def _monitor_from_snapshot(snap, retry_pending=False):
        status = snap.status
        if not status:
            return {
                'status': 'unknown', 'error_code': 'monitor_not_run',
                'error_stage': None, 'attempted_at': None,
                'last_success_at': None, 'last_source': None,
                'families': [], 'retry_pending': bool(retry_pending),
            }
        return {
            'status': status.get('status'),
            'error_code': status.get('error_code'),
            'error_stage': status.get('error_stage'),
            'attempted_at': status.get('attempted_at'),
            'last_success_at': status.get('last_success_at'),
            'last_source': status.get('last_source'),
            'families': list(status.get('families') or []),
            'retry_pending': bool(retry_pending),
        }

    @staticmethod
    def _monitor_from_result(result, previous_status):
        prev = previous_status or {}
        last_success = (result.attempted_at if result.status == 'ok'
                        else prev.get('last_success_at'))
        last_source = (result.source if result.status == 'ok'
                       else prev.get('last_source'))
        return {
            'status': result.status,
            'error_code': result.error_code,
            'error_stage': result.error_stage,
            'attempted_at': result.attempted_at,
            'last_success_at': last_success,
            'last_source': last_source,
            'families': list(result.families or []),
            'retry_pending': bool(result.retry_pending),
        }

    def _log_conn_result(self, protocol_type, result):
        state = self._refresh_state(protocol_type)
        signature = (result.status, result.error_code, result.error_stage)
        now = int(time.time())
        if (state.get('logged_signature') == signature
                and now - int(state.get('logged_at') or 0) < 600):
            return
        self._record_refresh_state(
            protocol_type, logged_signature=signature, logged_at=now)
        message = (f"conn monitor {protocol_type} "
                   f"{self._container_name(protocol_type)}: "
                   f"status={result.status} code={result.error_code} "
                   f"stage={result.error_stage}")
        if result.status == 'busy':
            logger.info('%s (attempt deferred)', message)
        elif result.status == 'ok':
            logger.info('%s source=%s', message, result.source)
        else:
            logger.warning(message)

    def _conn_monitor_state_for_api(self, protocol_type, allow_refresh=True):
        """Return (conn_monitor dict, counts_when_full_ok, warnings)."""
        lock = self._monitor_lock(protocol_type)
        if not lock.acquire(timeout=CONN_LOCK_WAIT_SECONDS):
            return ({
                'status': 'busy', 'error_code': 'monitor_not_run',
                'error_stage': 'lock', 'attempted_at': None,
                'last_success_at': None, 'last_source': None,
                'families': [], 'retry_pending': True,
            }, None, {})
        try:
            try:
                snap = self._load_conn_snapshot(protocol_type)
            except ConnMonitorError as exc:
                if exc.code in CONN_BUSY_CODES:
                    return ({
                        'status': 'busy', 'error_code': exc.code,
                        'error_stage': exc.stage or 'snapshot',
                        'attempted_at': None, 'last_success_at': None,
                        'last_source': None, 'families': [],
                        'retry_pending': True,
                    }, None, {})
                raise
            warnings = dict(snap.warnings or {})
            state = self._refresh_state(protocol_type)
            force_stale = bool(state.get('force_stale'))
            stale = snap.stale or force_stale
            if not stale:
                monitor = self._monitor_from_snapshot(snap)
                counts = (dict(snap.data or {})
                          if monitor.get('status') == 'ok' else None)
                return monitor, counts, warnings
            if not allow_refresh:
                monitor = self._monitor_from_snapshot(snap)
                if ((force_stale or snap.stale or not snap.valid)
                        and monitor.get('status') == 'ok'):
                    monitor = dict(monitor)
                    monitor.update({
                        'status': 'unknown',
                        'error_code': ('snapshot_write_failed' if force_stale
                                       else 'monitor_not_run'),
                        'error_stage': 'status' if force_stale else None,
                        'retry_pending': False,
                    })
                return monitor, None, warnings
            now = int(time.time())
            last_attempt = int(state.get('attempted_at') or 0)
            if last_attempt and now - last_attempt < CONN_REFRESH_BACKOFF_SECONDS:
                monitor = self._monitor_from_snapshot(snap, retry_pending=True)
                if force_stale or monitor['status'] in ('unknown', 'ok'):
                    prev = snap.status or {}
                    monitor = {
                        'status': 'busy',
                        'error_code': ('snapshot_write_failed' if force_stale
                                       else 'ssh_backoff'),
                        'error_stage': 'status' if force_stale else 'transport',
                        'attempted_at': last_attempt,
                        'last_success_at': prev.get('last_success_at'),
                        'last_source': prev.get('last_source'),
                        'families': [], 'retry_pending': True,
                    }
                return monitor, None, warnings
            result = self._refresh_conn_monitor_locked(protocol_type, snap, now)
            self._record_refresh_state(
                protocol_type, attempted_at=now,
                force_stale=self._next_force_stale(protocol_type, result))
            self._log_conn_result(protocol_type, result)
            counts = (dict(result.counts or {})
                      if result.status == 'ok' else None)
            if result.warnings is not None:
                warnings = dict(result.warnings)
            return (self._monitor_from_result(result, snap.status), counts,
                    warnings)
        finally:
            lock.release()

    def collect_conn_stats(self, protocol_type):
        """Background collector under the per-container monitor lock."""
        lock = self._monitor_lock(protocol_type)
        if not lock.acquire(timeout=CONN_LOCK_WAIT_SECONDS):
            return False
        try:
            try:
                snap = self._load_conn_snapshot(protocol_type)
            except ConnMonitorError as exc:
                if exc.code in CONN_BUSY_CODES:
                    # A busy snapshot read is transient: nothing to refresh.
                    return False
                raise
            state = self._refresh_state(protocol_type)
            now = int(time.time())
            last_attempt = int(state.get('attempted_at') or 0)
            if last_attempt and now - last_attempt < CONN_REFRESH_BACKOFF_SECONDS:
                return False
            result = self._refresh_conn_monitor_locked(protocol_type, snap, now)
            self._record_refresh_state(
                protocol_type, attempted_at=now,
                force_stale=self._next_force_stale(protocol_type, result))
            self._log_conn_result(protocol_type, result)
            return result.status in ('ok', 'partial')
        finally:
            lock.release()

    @staticmethod
    def _write_failure_result(exc, attempted, counts=None, source=None,
                              families=None, partial=False):
        return ConnCountResult(
            status='partial' if partial else 'degraded',
            counts=counts if partial else None, source=source,
            error_code=exc.code, error_stage=exc.stage,
            attempted_at=attempted, families=list(families or []))

    @staticmethod
    def _busy_result(protocol_type, code, attempted, stage='transport'):
        return ConnCountResult(
            status='busy', error_code=code, error_stage=stage,
            attempted_at=attempted, retry_pending=True)

    @staticmethod
    def _result_force_stale(result):
        return bool(getattr(result, 'force_stale', False)) or (
            result.error_stage in ('status', 'status_cleanup')
            and result.error_code in (
                'snapshot_write_failed', 'snapshot_cleanup_failed'))

    def _next_force_stale(self, protocol_type, result):
        """Sticky force_stale: cleared only after a successful ok write.

        A busy or degraded attempt must never resurrect a persisted ok that
        this refresh failed to replace, so the flag survives every failed or
        transient outcome until an actual ok write lands.
        """
        if result.status == 'ok':
            return False
        if self._result_force_stale(result):
            return True
        return bool(self._refresh_state(protocol_type).get('force_stale'))

    def _write_secondary_status(self, protocol_type, failed, previous_status):
        """Write failure status; log/attach a secondary status write error."""
        exc = self._write_status_checked(protocol_type, failed, previous_status)
        if exc is not None:
            failed.force_stale = True
            failed.secondary_error_code = exc.code
            failed.secondary_error_stage = exc.stage
            logger.warning(
                'conn monitor %s %s: secondary status write failed: '
                '%s/%s (primary %s/%s)',
                protocol_type, self._container_name(protocol_type),
                exc.code, exc.stage,
                failed.error_code, failed.error_stage)
        return exc

    def _refresh_conn_monitor_locked(self, protocol_type, snapshot, now):
        result = self._collect_conn_count_result(protocol_type)
        if result.status == 'busy':
            return result
        previous_status = snapshot.status
        attempted = result.attempted_at
        if result.status == 'degraded':
            exc = self._write_status_checked(
                protocol_type, result, previous_status)
            if exc:
                if exc.code in CONN_BUSY_CODES:
                    busy = self._busy_result(
                        protocol_type, exc.code, attempted, exc.stage)
                    busy.force_stale = True
                    return busy
                failed = self._write_failure_result(exc, attempted)
                failed.force_stale = True
                return failed
            return result
        if result.status == 'partial':
            try:
                self._save_conn_counts(protocol_type, result.counts or {})
            except ConnMonitorError as exc:
                if exc.code in CONN_BUSY_CODES:
                    busy = self._busy_result(
                        protocol_type, exc.code, attempted, exc.stage)
                    busy.force_stale = True
                    return busy
                failed = self._write_failure_result(
                    exc, attempted, counts=result.counts,
                    source=result.source, families=result.families,
                    partial=(exc.code == 'snapshot_cleanup_failed'))
                self._write_secondary_status(
                    protocol_type, failed, previous_status)
                return failed
            exc = self._write_status_checked(
                protocol_type, result, previous_status)
            if exc:
                if exc.code in CONN_BUSY_CODES:
                    busy = self._busy_result(
                        protocol_type, exc.code, attempted, exc.stage)
                    busy.force_stale = True
                    return busy
                failed = self._write_failure_result(exc, attempted)
                failed.force_stale = True
                return failed
            return result
        try:
            self._save_conn_counts(protocol_type, result.counts or {})
        except ConnMonitorError as exc:
            if exc.code in CONN_BUSY_CODES:
                busy = self._busy_result(
                    protocol_type, exc.code, attempted, exc.stage)
                busy.force_stale = True
                return busy
            failed = self._write_failure_result(
                exc, attempted, counts=result.counts,
                source=result.source, families=result.families,
                partial=(exc.code == 'snapshot_cleanup_failed'))
            self._write_secondary_status(
                protocol_type, failed, previous_status)
            return failed
        warnings = dict(snapshot.warnings or {})
        updated, changed = self._compute_warning_events(
            warnings, result.counts or {}, now)
        if changed:
            try:
                self._save_conn_warnings(protocol_type, updated)
            except ConnMonitorError as exc:
                if exc.code in CONN_BUSY_CODES:
                    busy = self._busy_result(
                        protocol_type, exc.code, attempted, exc.stage)
                    busy.force_stale = True
                    return busy
                failed = self._write_failure_result(
                    exc, attempted, counts=result.counts,
                    source=result.source, families=result.families,
                    partial=True)
                self._write_secondary_status(
                    protocol_type, failed, previous_status)
                return failed
        # The refreshed flood warnings travel with the result so the API
        # shows what was just recorded instead of the pre-refresh snapshot.
        result.warnings = updated
        exc = self._write_status_checked(
            protocol_type, result, previous_status)
        if exc:
            if exc.code in CONN_BUSY_CODES:
                busy = self._busy_result(
                    protocol_type, exc.code, attempted, exc.stage)
                busy.force_stale = True
                return busy
            failed = self._write_failure_result(exc, attempted)
            failed.force_stale = True
            return failed
        return result

    def _load_conn_warnings(self, protocol_type):
        """Load recorded warnings {ip: [{ts, count}, ...]} from the container."""
        snap = self._load_conn_snapshot(protocol_type)
        return dict(snap.warnings or {})

    def _save_conn_warnings(self, protocol_type, warnings):
        self._write_container_json(
            protocol_type, 'warnings', json.dumps(warnings))

    @staticmethod
    def _compute_warning_events(warnings, counts, now=None):
        now = int(time.time()) if now is None else int(now)
        changed = False
        for ip, count in counts.items():
            if count < CONN_WARN_THRESHOLD:
                continue
            events = warnings.get(ip, [])
            if events and now - int(events[-1].get('ts', 0)) < CONN_WARN_COOLDOWN:
                continue
            events.append({'ts': now, 'count': count})
            warnings[ip] = events[-CONN_WARN_MAX_EVENTS:]
            changed = True
        return warnings, changed

    def _update_conn_warnings_checked(self, protocol_type, counts,
                                      warnings=None):
        if warnings is None:
            warnings = self._load_conn_warnings(protocol_type)
        warnings, changed = self._compute_warning_events(warnings, counts)
        if changed:
            self._save_conn_warnings(protocol_type, warnings)
        return warnings

    def _update_conn_warnings(self, protocol_type, counts):
        """Compatibility wrapper: log a write error instead of raising."""
        try:
            return self._update_conn_warnings_checked(protocol_type, counts)
        except Exception as exc:
            logger.warning('failed to save conn warnings: %s', exc)
            return {}

    @staticmethod
    def _client_addresses(client):
        """Canonical unique addresses from clientIp/clientIpv6/allowedIps."""
        user_data = (client or {}).get('userData', {}) or {}
        raw = [user_data.get('clientIp'), user_data.get('clientIpv6')]
        raw.extend(str(user_data.get('allowedIps') or '').split(','))
        result = []
        for token in raw:
            token = str(token or '').strip().split('/')[0].strip()
            if not token:
                continue
            try:
                canonical = str(ipaddress.ip_address(token))
            except ValueError:
                continue
            if canonical not in result:
                result.append(canonical)
        return result

    def clear_conn_warnings(self, protocol_type, client_id):
        """Clear all recorded connection-flood warnings for one peer."""
        lock = self._monitor_lock(protocol_type)
        if not lock.acquire(timeout=CONN_LOCK_WAIT_SECONDS):
            raise RuntimeError('Connection monitor is busy')
        try:
            clients_table = self._get_clients_table(protocol_type)
            client = next((c for c in clients_table
                           if c.get('clientId') == client_id), None)
            addresses = self._client_addresses(client)
            if not addresses:
                raise RuntimeError('Client IP not found')
            remove = set(addresses)
            warnings = self._load_conn_warnings(protocol_type)
            changed = False
            for key in list(warnings):
                try:
                    canonical = str(ipaddress.ip_address(key))
                except ValueError:
                    canonical = key
                if key in remove or canonical in remove:
                    warnings.pop(key, None)
                    changed = True
            if changed:
                self._save_conn_warnings(protocol_type, warnings)
            return {'status': 'success', 'cleared_ip': addresses[0]}
        finally:
            lock.release()

    # ---- Torrent guard: DPI-сигнатуры торрентов на интерфейсе туннеля ----

    def torrent_guard(self, protocol_type=None):
        """Правила торрент-фильтра этого инстанса (awg0/wg0 внутри контейнера).

        Протокол по умолчанию — самый первый AWG: вызывающий обычно передаёт
        конкретный ключ протокола, но обёртка не должна падать без него.
        """
        proto = protocol_type or self.AWG
        return TorrentGuard(
            self.ssh,
            container=self._container_name(proto),
            iface=self._interface_name(proto),
            show_cmd='awg show 2>/dev/null || wg show 2>/dev/null',
            host_key=getattr(self.ssh, 'host', '') or '',
        )
    def _parse_wg_show(self, out):
        """Parse `wg/awg show all` output into {public_key: fields}."""
        result = {}
        current_peer = None

        for line in (out or '').split('\n'):
            line = line.strip()
            if line.startswith('peer:'):
                current_peer = line.split(':', 1)[1].strip()
                result[current_peer] = {}
            elif current_peer and ':' in line:
                key, value = line.split(':', 1)
                key = key.strip()
                value = value.strip()
                if key == 'latest handshake':
                    result[current_peer]['latestHandshake'] = value
                elif key == 'transfer':
                    parts = value.split(',')
                    if len(parts) == 2:
                        received = parts[0].strip().replace(' received', '')
                        sent = parts[1].strip().replace(' sent', '')
                        result[current_peer]['dataReceived'] = received
                        result[current_peer]['dataSent'] = sent
                        result[current_peer]['dataReceivedBytes'] = self._parse_bytes(received)
                        result[current_peer]['dataSentBytes'] = self._parse_bytes(sent)
                elif key == 'allowed ips':
                    result[current_peer]['allowedIps'] = value
                elif key == 'endpoint':
                    result[current_peer]['endpoint'] = '' if value in ('', '(none)') else value

        return result

    def _wg_show(self, protocol_type):
        """Run 'wg show all' and parse output."""
        container_name = self._container_name(protocol_type)
        wg_bin = self._wg_binary(protocol_type)

        out, err, code = self.ssh.run_sudo_command(
            f"docker exec -i {container_name} bash -c '{wg_bin} show all'"
        )
        if code != 0 or not out.strip():
            return {}
        return self._parse_wg_show(out)

    def peer_is_active(self, protocol_type, client_id):
        """Read the live interface, not the clientsTable enabled cache."""
        container = self._container_name(protocol_type)
        binary = self._wg_binary(protocol_type)
        path = self._resolve_config_path(protocol_type)
        iface = self._interface_name(protocol_type, path)
        out, err, code = self.ssh.run_sudo_command(
            f'docker exec {container} {binary} show {iface} peers')
        if code != 0:
            raise RuntimeError('Unable to verify live peer state')
        return client_id in out.split()

    @_serialized_table_write
    def prepare_client(self, protocol_type, operation_id, client_name,
                       private_key, public_key, server_host, port, public_port=None,
                       warp_ctx=None):
        """Idempotently reserve an INACTIVE peer before publishing ownership.

        The caller journals operation_id and the keypair before calling SSH.
        Never writes a [Peer] or syncs the interface. A failed local commit or
        uncertain SSH response can only leave a disabled, identifiable record.
        """
        # Validate the supplied pair before it can reach remote metadata.
        private = X25519PrivateKey.from_private_bytes(b64decode(private_key, validate=True))
        derived = b64encode(private.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()
        if derived != public_key or str(__import__('uuid').UUID(operation_id)) != operation_id:
            raise ValueError('Invalid prepared peer identity')
        clients = self._get_clients_table(protocol_type)
        matches = [c for c in clients if c.get('clientId') == public_key
                   or (c.get('userData') or {}).get('panelCreateOperation') == operation_id]
        if matches:
            if len(matches) != 1:
                raise RuntimeError('Conflicting prepared peer ownership')
            client = matches[0]
            ud = client.get('userData') or {}
            if (client.get('clientId') != public_key
                    or ud.get('panelCreateOperation') != operation_id
                    or ud.get('clientPrivateKey') != private_key):
                raise RuntimeError('Prepared peer ownership does not match')
        else:
            self._invalidate_config_cache(protocol_type)
            if (public_key in self._parse_peers_from_config(protocol_type)
                    or self.peer_is_active(protocol_type, public_key)):
                raise RuntimeError('Prepared peer already exists without operation ownership')
            ip = self._get_next_ip(protocol_type, clients_table=clients)
            ipv6 = self._get_client_ipv6(protocol_type, ip)
            ud = {'clientName': client_name, 'clientPrivateKey': private_key,
                  'clientIp': ip, 'psk': self._get_server_psk(protocol_type),
                  'enabled': False, 'panelCreateOperation': operation_id,
                  'creationDate': __import__('datetime').datetime.now().isoformat()}
            if ipv6:
                ud['clientIpv6'] = ipv6
            clients.append({'clientId': public_key, 'userData': ud})
            # Unlimited reservation on an unlimited table changes no tc rules.
            # With existing limits, keep applying tc so a failed previous
            # apply can still be repaired (the table is the only source).
            apply_limits = bool(self._canonical_bwlimit_lines(clients))
            self._save_clients_table(
                protocol_type, clients, apply_bw_limits=apply_limits)
        return {'client_id': public_key, 'config': self.get_client_config(
            protocol_type, public_key, server_host, port, public_port=public_port,
            warp_ctx=warp_ctx, clients_table=clients)}

    @_serialized_table_write
    def add_client(self, protocol_type, client_name, server_host, port, public_port=None,
                   warp_ctx=None):
        """
        Add a new client/peer to the AWG config.
        Returns the client config as a string for the .conf file.

        `public_port` is the port clients dial when it differs from the
        listen port (instance published on another address, port forward);
        the interface keeps listening on `port`.
        """
        container_name = self._container_name(protocol_type)
        wg_bin = self._wg_binary(protocol_type)
        config_path = self._resolve_config_path(protocol_type)
        iface = self._interface_name(protocol_type, config_path)

        # Generate client keys
        client_priv_key, client_pub_key = generate_wg_keypair()

        # Get server info
        server_pub_key = self._get_server_public_key(protocol_type)
        psk = self._get_server_psk(protocol_type)

        # Read the table once: _get_next_ip reuses this snapshot for its
        # reservations and the same table is updated after syncconf.
        clients_table = self._get_clients_table(protocol_type)
        self._invalidate_config_cache(protocol_type)

        # Get next available IP
        client_ip = self._get_next_ip(protocol_type, clients_table=clients_table)
        # Dual-stack: derive the client's IPv6 when the tunnel has an IPv6 gateway
        client_ipv6 = self._get_client_ipv6(protocol_type, client_ip)
        allowed_ips = f"{client_ip}/32" + (f", {client_ipv6}/128" if client_ipv6 else "")

        # Get AWG params from server config
        awg_params = self._get_awg_params_from_config(protocol_type)
        if awg_params.get('port'):
            port = awg_params['port']
        # Read DNS/MTU while the pre-insert config is still cached; inserting
        # a [Peer] only changes peer blocks, not interface parameters.
        dns = self._get_dns(protocol_type)
        mtu = self._get_mtu(protocol_type)
        dns6 = self._get_dns6(protocol_type) if client_ipv6 else ""
        if warp_ctx and warp_ctx.get('active'):
            # The warp budget overrides the server-wide MTU and any per-client
            # resolver. IPv6 resolvers are unreachable through warp0, and the
            # DNS toggle decides whether the client keeps direct DNS rules.
            budget = warp_ctx.get('client_mtu')
            if budget:
                mtu = int(budget)
            if warp_ctx.get('dns_via_warp'):
                dns = '1.1.1.1'
            dns6 = ""

        # Add peer to server config
        peer_section = f"""
[Peer]
PublicKey = {client_pub_key}
PresharedKey = {psk}
AllowedIPs = {allowed_ips}

"""
        # Insert peer into server config, keeping peers sorted by IP (with backup)
        self._insert_peer_sorted(protocol_type, peer_section)

        # Sync config without restart
        _, _, sync_code = self._syncconf_with_heal(protocol_type)
        if sync_code != 0:
            raise RuntimeError(
                f"syncconf failed for {container_name} (exit {sync_code}); "
                f"the clients table was not updated")

        # Update clients table — store keys for config reconstruction
        new_client = {
            'clientId': client_pub_key,
            'userData': {
                'clientName': client_name,
                'creationDate': __import__('datetime').datetime.now().isoformat(),
                'clientPrivateKey': client_priv_key,
                'clientIp': client_ip,
                'psk': psk,
                'enabled': True,
            }
        }
        if client_ipv6:
            new_client['userData']['clientIpv6'] = client_ipv6
        clients_table.append(new_client)
        # Skip tc only for an unlimited table. Existing limits keep being
        # applied so a previously failed tc apply is repaired on the next
        # write instead of being declared successful.
        apply_limits = bool(self._canonical_bwlimit_lines(clients_table))
        self._save_clients_table(
            protocol_type, clients_table, apply_bw_limits=apply_limits)

        # Build client config (awg_params/dns/mtu were read before the peer
        # insert; inserting a [Peer] does not change interface parameters)
        # Standard fields (dual-stack when the client has an IPv6 address)
        address_line = f"{client_ip}/32" + (f", {client_ipv6}/128" if client_ipv6 else "")
        # Guard against duplicates: a manually saved client config may
        # already carry the v6 resolver inside userData.dns.
        dns_line = dns + (", " + dns6 if dns6 and dns6 not in dns else "")
        config_lines = [
            f"Address = {address_line}",
            f"DNS = {dns_line}",
            f"PrivateKey = {client_priv_key}",
            f"MTU = {mtu}"
        ]

        # Conditional obfuscation fields
        for param_key, config_key in AWG_CLIENT_CONFIG_FIELDS:
            val = awg_params.get(param_key)
            if val:
                # Basic compatibility filtering
                if self._base_protocol(protocol_type) == self.AWG_LEGACY and config_key in AWG_LEGACY_SKIP_CLIENT_KEYS:
                    continue
                config_lines.append(f"{config_key} = {val}")

        # Always advertise both default routes in the *client* config unless
        # the warp budget is too small for IPv6; see warp_peer_allowed_ips.
        # This does not assign the client an IPv6 address or enable AWG_IPV6;
        # server-side peer AllowedIPs stay IPv4-only unless client_ipv6 is set.
        peer_allowed_ips = warp_peer_allowed_ips(warp_ctx)

        client_config = "[Interface]\n" + "\n".join(config_lines) + f"""

[Peer]
PublicKey = {server_pub_key}
PresharedKey = {psk}
AllowedIPs = {peer_allowed_ips}
Endpoint = {server_host}:{public_port or port}
PersistentKeepalive = 25
"""

        return {
            'client_name': client_name,
            'client_id': client_pub_key,
            'client_ip': client_ip,
            'config': split_tunnel.apply_to_config(client_config),
        }

    def get_client_config(self, protocol_type, client_id, server_host, port, public_port=None,
                          warp_ctx=None, clients_table=None):
        """Reconstruct client config from stored data.

        `public_port` overrides the Endpoint port the same way it does in
        add_client, so a reissued config matches the one handed out first.
        `clients_table` lets a locked mutation reuse the table it just wrote.
        """
        if clients_table is None:
            clients_table = self._get_clients_table(protocol_type)
        client = None
        for c in clients_table:
            if c.get('clientId') == client_id:
                client = c
                break

        if not client:
            raise RuntimeError(f"Client {client_id} not found")

        ud = client.get('userData', {})
        if ud.get('customConfig'):
            # Old saved configs keep server-owned fields stale after the
            # instance changes. Keep each profile's packet templates and
            # forwarded port unless an instance-wide public port is set.
            legacy = self._base_protocol(protocol_type) == self.AWG_LEGACY
            awg_params = None
            try:
                awg_params = self._get_awg_params_from_config(protocol_type)
            except Exception:
                awg_params = None
            if awg_params and awg_params.get('port'):
                port = awg_params['port']
            awg_fields = None
            if awg_params is not None:
                awg_fields = []
                for param_key, config_key in AWG_CLIENT_CONFIG_FIELDS:
                    val = awg_params.get(param_key)
                    if not val:
                        continue
                    if legacy and config_key in AWG_LEGACY_SKIP_CLIENT_KEYS:
                        continue
                    awg_fields.append((config_key, val))
            server_pub_key = None
            try:
                server_pub_key = self._get_server_public_key(protocol_type)
            except Exception:
                server_pub_key = None
            psk = ud.get('psk', '') or None
            if psk is None:
                try:
                    psk = self._get_server_psk(protocol_type)
                except Exception:
                    psk = None
            endpoint = (f'{server_host}:{public_port or port}'
                        if server_host else None)
            synced = sync_saved_client_config(
                ud['customConfig'], endpoint=endpoint,
                server_pub_key=server_pub_key, psk=psk,
                awg_fields=awg_fields,
                awg_managed_keys=AWG_CLIENT_CONFIG_MANAGED,
                preserve_awg_keys=() if legacy else SPECIAL_JUNK_KEYS,
                preserve_endpoint_port=not public_port)
            return split_tunnel.apply_to_config(
                warp_fix_saved_config(synced, warp_ctx))
        client_priv_key = ud.get('clientPrivateKey', '')
        client_ip = ud.get('clientIp', '')
        psk = ud.get('psk', '')
        # A stored IPv6 address is only valid while the instance still has an
        # IPv6 gateway. A downgraded instance must not hand out an unroutable
        # v6 address or DNS6. A derived address is already gated by
        # `_get_client_ipv6`.
        stored_ipv6 = ud.get('clientIpv6', '')
        if stored_ipv6:
            client_ipv6 = (stored_ipv6
                           if self._get_subnet_ipv6_ip(protocol_type) else '')
        else:
            client_ipv6 = self._get_client_ipv6(protocol_type, client_ip)

        if not client_priv_key:
            raise RuntimeError("Client private key not stored. Config cannot be reconstructed.")

        server_pub_key = self._get_server_public_key(protocol_type)
        if not psk:
            psk = self._get_server_psk(protocol_type)

        awg_params = self._get_awg_params_from_config(protocol_type)
        if awg_params.get('port'):
            port = awg_params['port']

        dns = self._get_dns(protocol_type, ud)
        mtu = self._get_mtu(protocol_type, ud)

        # Standard fields (dual-stack when the client has an IPv6 address)
        address_line = f"{client_ip}/32" + (f", {client_ipv6}/128" if client_ipv6 else "")
        dns6 = self._get_dns6(protocol_type, ud) if client_ipv6 else ""
        if warp_ctx and warp_ctx.get('active'):
            # warp_ctx wins over userData overrides: the client packet must fit
            # the warp0 budget, and warp0 cannot carry IPv6 resolvers.
            budget = warp_ctx.get('client_mtu')
            mtu = int(budget) if budget else self._get_mtu(protocol_type)
            dns = '1.1.1.1' if warp_ctx.get('dns_via_warp') \
                else self._get_dns(protocol_type)
            dns6 = ""
        # Guard against duplicates: a manually saved client config may
        # already carry the v6 resolver inside userData.dns.
        dns_line = dns + (", " + dns6 if dns6 and dns6 not in dns else "")
        config_lines = [
            f"Address = {address_line}",
            f"DNS = {dns_line}",
            f"PrivateKey = {client_priv_key}",
            f"MTU = {mtu}"
        ]

        # Conditional obfuscation fields
        for param_key, config_key in AWG_CLIENT_CONFIG_FIELDS:
            val = awg_params.get(param_key)
            if val:
                # Basic compatibility filtering
                if self._base_protocol(protocol_type) == self.AWG_LEGACY and config_key in AWG_LEGACY_SKIP_CLIENT_KEYS:
                    continue
                config_lines.append(f"{config_key} = {val}")

        # See the client-creation path: both default routes for Amnezia split
        # tunneling, IPv4 only once the warp budget drops under the IPv6 floor.
        peer_allowed_ips = warp_peer_allowed_ips(warp_ctx)

        config = "[Interface]\n" + "\n".join(config_lines) + f"""

[Peer]
PublicKey = {server_pub_key}
PresharedKey = {psk}
AllowedIPs = {peer_allowed_ips}
Endpoint = {server_host}:{public_port or port}
PersistentKeepalive = 25
"""
        return split_tunnel.apply_to_config(config)

    @staticmethod
    def _config_without_peer(config, client_id):
        sections = re.split(
            r'(?=^[ \t]*\[(?:Interface|Peer)\][ \t]*(?:#[^\r\n]*)?\r?$)',
            config, flags=re.MULTILINE | re.IGNORECASE,
        )
        kept = []
        for section in sections:
            if re.match(r'[ \t]*\[Peer\]', section, re.IGNORECASE):
                key = re.search(
                    r'^[ \t]*PublicKey[ \t]*=[ \t]*([^\s#]+)', section,
                    re.MULTILINE | re.IGNORECASE,
                )
                if key and key.group(1) == client_id:
                    continue
            kept.append(section)
        return ''.join(kept)

    @_serialized_table_write
    def toggle_client(self, protocol_type, client_id, enable):
        """Enable or disable a client by adding/removing their [Peer] from server config."""
        container_name = self._container_name(protocol_type)
        wg_bin = self._wg_binary(protocol_type)
        config_path = self._resolve_config_path(protocol_type)
        iface = self._interface_name(protocol_type, config_path)
        clients_table = self._get_clients_table(protocol_type)
        # Snapshot before mutations: an unchanged limit set does not
        # deserve a tc rebuild.
        limits_before = self._canonical_bwlimit_lines(clients_table)
        table_changed = False

        if enable:
            # Restore native addresses without silently replacing issued configs.
            from managers.awg_batch import _enable_config_addresses, _index_client_rows, _split_sections

            rows_by_id, duplicate_ids = _index_client_rows(clients_table)
            if client_id in duplicate_ids:
                raise RuntimeError('Cannot enable client: ambiguous client ID in clientsTable')
            client = rows_by_id.get(client_id)
            if not client:
                raise RuntimeError(f"Client {client_id} not found")

            ud = client.setdefault('userData', {})
            psk = ud.get('psk', '')
            addresses = self._client_ipv4_addresses(ud)
            if len(addresses) > 1:
                raise RuntimeError('Cannot enable client: IP address is ambiguous; resolve it manually')
            client_ip = next(iter(addresses)) if addresses else ''
            if not client_ip:
                if not ud.get('clientPrivateKey') or any(
                        ud.get(k) for k in ('clientIp', 'allowedIps', 'allowed_ip', 'allowed_ips')):
                    raise RuntimeError('Cannot enable client: IP address is unavailable; cannot safely reassign it')
                # Legacy panel clients can still receive a new configuration.
                client_ip = self._get_next_ip(protocol_type, clients_table=clients_table)

            # Validate before any config, metadata, or live-interface mutation.
            # A fresh read reduces stale-cache conflicts, but is not a transaction
            # with the official app or another panel process.
            self._invalidate_config_cache(protocol_type)
            sections = _split_sections(self._get_server_config(protocol_type))
            _, used_ipv6, gateway = _enable_config_addresses(sections)
            if any(client_ip in s['ipv4s'] for s in sections):
                raise RuntimeError(
                    f'Cannot enable client: IP {client_ip} is occupied in the active server config; '
                    'resolve the conflict manually')
            if any(s['key'] == client_id for s in sections):
                raise RuntimeError(
                    'Cannot enable client: peer is already present with a different address; '
                    'resolve the conflict manually')
            configured = {s['key'] for s in sections if s['key'] and s['ipv4s']}
            reservations, limits, ipv6_limits = self._enable_reservations(
                clients_table, configured - duplicate_ids)
            conflict = self._enable_reservation_error(client_ip, client_id, reservations, limits)
            if conflict:
                raise RuntimeError(conflict)

            client_ipv6 = ud.get('clientIpv6', '') or self._derive_client_ipv6(
                protocol_type, client_ip, gateway)
            if client_ipv6:
                self._reserve_enable_ipv6(client_ipv6, used_ipv6, client_id, ipv6_limits)
            ud['clientIp'] = client_ip
            allowed_ips = f'{client_ip}/32' + (f', {client_ipv6}/128' if client_ipv6 else '')
            ud['allowedIps'] = allowed_ips
            if client_ipv6:
                ud['clientIpv6'] = client_ipv6
            table_changed = True

            if 'psk' not in ud:
                if not ud.get('clientPrivateKey'):
                    raise RuntimeError(
                        'Cannot enable client: preshared key (PSK) is unknown; '
                        'restore the original key or explicitly record no PSK')
                # Only legacy panel-generated clients used the global PSK.
                psk = self._get_server_psk(protocol_type)
                ud['psk'] = psk
                table_changed = True

            psk_line = f'PresharedKey = {psk}\n' if psk else ''
            peer_section = (
                f'\n[Peer]\nPublicKey = {client_id}\n'
                f'{psk_line}AllowedIPs = {allowed_ips}\n\n'
            )
            self._insert_peer_sorted(protocol_type, peer_section)
            self._invalidate_config_cache(protocol_type)
        else:
            # Remove peer from server config, but first persist its current
            # AllowedIPs so native/external clients can be enabled later.
            config = self._get_server_config(protocol_type)
            conf_peers = self._parse_peers_from_config(protocol_type)
            allowed_ips = conf_peers.get(client_id, {}).get('allowedIps', '')
            client_ip = self._extract_ipv4(allowed_ips)
            client = None
            for c in clients_table:
                if c.get('clientId') == client_id:
                    client = c
                    break
            if client is None:
                client = {
                    'clientId': client_id,
                    'userData': {
                        'clientName': f'External ({client_ip})' if client_ip else 'External (native app)',
                        'externalClient': True,
                    }
                }
                clients_table.append(client)
                table_changed = True

            ud = client.setdefault('userData', {})
            if client_ip:
                ud['clientIp'] = client_ip
                ud['allowedIps'] = allowed_ips or f'{client_ip}/32'
                table_changed = True
            for block in config.split('[Peer]')[1:]:
                key = re.search(r'^\s*PublicKey\s*=\s*(\S+)', block, re.MULTILINE)
                if key and key.group(1) == client_id:
                    saved_psk = re.search(
                        r'^[ \t]*PresharedKey[ \t]*=[ \t]*([^\s#]+)', block, re.MULTILINE)
                    # An observed peer without a PSK is known no-PSK mode,
                    # not missing metadata eligible for the global fallback.
                    ud['psk'] = saved_psk.group(1) if saved_psk else ''
                    table_changed = True
                    break

            new_config = self._config_without_peer(config, client_id)
            self.ssh.upload_file(self._normalize_server_config(new_config), "/tmp/_amnz_config.conf")
            self.ssh.run_sudo_command(
                f"docker cp /tmp/_amnz_config.conf {container_name}:{config_path}"
            )
            self.ssh.run_command("rm -f /tmp/_amnz_config.conf")
            self._invalidate_config_cache(protocol_type)

        # Sync config
        _, sync_err, sync_code = self._syncconf_with_heal(protocol_type)
        if sync_code != 0:
            # A failed sync with an already-updated clients table is exactly
            # how a peer ends up half-toggled (working in wg but shown off, or
            # vice versa) — refuse to persist the new state instead.
            raise RuntimeError(
                f"syncconf failed for {container_name} (exit {sync_code}): "
                f"{sync_err or 'no output'}. The clients table was NOT updated; "
                f"retry the toggle.")

        # Verify the toggle actually landed before persisting enabled=... .
        # Read the config DIRECTLY from the container — not via
        # _get_server_config, which may consume a freshly prefetched batch
        # (built a request-moment ago) and misjudge the peer's presence.
        # Rapid successive toggles (two requests racing the same config file)
        # can make the first read-back see a pre-write state: retry a couple
        # of times on a presence mismatch before raising.
        self._invalidate_config_cache(protocol_type)
        peer_present = None
        for attempt in range(3):
            applied_config, _, vcode = self.ssh.run_sudo_command(
                f"docker exec -i {container_name} cat {config_path}")
            if vcode != 0 or not (applied_config or '').strip():
                # Unreadable config must not be mistaken for a successful toggle.
                if attempt == 2:
                    raise RuntimeError(
                        f"Could not read back {container_name} config after syncconf "
                        f"— NOT updating the clients table (verification impossible).")
                time.sleep(0.6)
                continue
            peer_present = client_id in applied_config
            if peer_present == enable:
                break
            if attempt < 2:
                time.sleep(0.6)
        if enable and not peer_present:
            raise RuntimeError(
                f"Peer {client_id[:12]}... is absent from {container_name} "
                f"config right after enable — NOT updating the clients table "
                f"(the enable did not land). Investigate the container state.")
        if not enable and peer_present:
            raise RuntimeError(
                f"Peer {client_id[:12]}... is still present in "
                f"{container_name} config right after disable — NOT marking "
                f"it disabled in the clients table (a half-applied disable "
                f"once left a working peer shown as off and un-re-enablable).")

        # The file check above proves the config landed; the live interface
        # is what clients actually talk to — verify the kernel state too
        # before persisting (thanks Cr0Nos for flagging the gap).
        if not self._verify_peer_on_interface(
                container_name, wg_bin, iface, client_id, enable):
            raise RuntimeError(
                f"Interface {iface} in {container_name} does not reflect the "
                f"requested {'enable' if enable else 'disable'} for peer "
                f"{client_id[:12]}... — NOT updating the clients table "
                f"(config file and running interface disagree).")

        # Update enabled status in clients table
        for c in clients_table:
            if c.get('clientId') == client_id:
                c.setdefault('userData', {})['enabled'] = enable
                table_changed = True
                break
        if table_changed:
            limits_after = self._canonical_bwlimit_lines(clients_table)
            self._save_clients_table(
                protocol_type, clients_table,
                apply_bw_limits=limits_after != limits_before)

    @_serialized_table_write
    def remove_client(self, protocol_type, client_id):
        """Remove a client from AWG config (mirrors revokeWireGuard)."""
        container_name = self._container_name(protocol_type)
        wg_bin = self._wg_binary(protocol_type)
        config_path = self._resolve_config_path(protocol_type)
        iface = self._interface_name(protocol_type, config_path)

        # Get current config
        config = self._get_server_config(protocol_type)

        new_config = self._config_without_peer(config, client_id)

        # Upload new config into container via SFTP + docker cp
        self.ssh.upload_file(self._normalize_server_config(new_config), "/tmp/_amnz_config.conf")
        self.ssh.run_sudo_command(
            f"docker cp /tmp/_amnz_config.conf {container_name}:{config_path}"
        )
        self.ssh.run_command("rm -f /tmp/_amnz_config.conf")
        self._invalidate_config_cache(protocol_type)

        # Sync config
        _, rm_err, rm_code = self._syncconf_with_heal(protocol_type)
        if rm_code != 0:
            raise RuntimeError(
                f"syncconf failed for {container_name} (exit {rm_code}): "
                f"{rm_err or 'no output'}. The clients table was NOT updated.")

        # Read back directly from the container (no cache) and require the
        # peer to be gone before dropping it from the clients table.
        self._invalidate_config_cache(protocol_type)
        applied_config, _, vcode = self.ssh.run_sudo_command(
            f"docker exec -i {container_name} cat {config_path}")
        if vcode != 0 or not (applied_config or '').strip():
            raise RuntimeError(
                f"Could not read back {container_name} config after removal "
                f"— NOT dropping the peer from the clients table "
                f"(verification impossible).")
        if client_id in applied_config:
            raise RuntimeError(
                f"Peer {client_id[:12]}... is still present in {container_name} "
                f"config after removal — NOT dropping it from the clients table "
                f"(removal did not land).")
        # File is clean; make sure the kernel actually dropped the peer too.
        if not self._verify_peer_on_interface(
                container_name, wg_bin, iface, client_id, False):
            raise RuntimeError(
                f"Peer {client_id[:12]}... is still live on interface {iface} "
                f"in {container_name} after removal — NOT dropping it from the "
                f"clients table (running interface still serves the peer).")

        # Update clients table
        clients_table = self._get_clients_table(protocol_type)
        limits_before = self._canonical_bwlimit_lines(clients_table)
        clients_table = [c for c in clients_table if c.get('clientId') != client_id]
        limits_after = self._canonical_bwlimit_lines(clients_table)
        self._save_clients_table(
            protocol_type, clients_table,
            apply_bw_limits=limits_after != limits_before)

        return True

    def _verify_peer_on_interface(self, container_name, wg_bin, iface,
                                  client_id, should_be_present):
        """Confirm via the LIVE interface (`wg show`) that the peer is in the
        kernel state we just synced.

        The config-file read-back only proves the file landed; the running
        interface is what clients actually talk to, and the two can disagree
        (stale file, failed reload, mid-race overwrite). Checking both keeps
        a verified file from masking a kernel state that never updated.
        Same race window as the file read-back, so retry before giving up.
        """
        for attempt in range(3):
            show_out, _, scode = self.ssh.run_sudo_command(
                f"docker exec -i {container_name} {wg_bin} show {iface}")
            if scode == 0:
                peer_present = client_id in (show_out or '')
                if peer_present == should_be_present:
                    return True
            if attempt < 2:
                time.sleep(0.6)
        return False

    def _default_dns(self):
        """Fallback DNS pair: the AmneziaDNS container when it is installed,
        otherwise the built-in resolvers."""
        dns1 = AWG_DEFAULTS['dns1']
        dns2 = AWG_DEFAULTS['dns2']
        try:
            state_fn = getattr(self.ssh, 'docker_container_state', None)
            state = state_fn('amnezia-dns') if state_fn else None
            if state is not None:
                if state[0]:
                    dns1 = '172.29.172.254'
            else:
                out, _, _ = self.ssh.run_sudo_command(
                    "docker ps -a --filter name=^amnezia-dns$ --format '{{.Names}}'"
                )
                if 'amnezia-dns' in out:
                    dns1 = '172.29.172.254'
        except Exception:
            pass
        return f"{dns1}, {dns2}"

    def _read_config_key(self, protocol_type, key):
        """Read a key from the server config, comment or not.

        MTU and DNS are stored commented out on purpose (see
        _configure_container), so both forms have to be accepted.
        """
        try:
            server_config = self._get_server_config(protocol_type)
        except Exception:
            return None
        for line in server_config.split('\n'):
            stripped = line.strip()
            if stripped.startswith('#'):
                stripped = stripped.lstrip('#').strip()
            if '=' not in stripped:
                continue
            name, _, value = stripped.partition('=')
            if name.strip() == key:
                value = value.strip()
                if value:
                    return value
        return None

    def _read_config_key_live(self, protocol, key):
        """Numeric value of the LAST `key = N` line in the live config.

        Reads the file straight out of the container on every call: the budget
        must follow what is actually on disk, so neither _get_server_config
        (TTL cache) nor _batch_entry (poll snapshot) is allowed here. Both the
        plain and the commented form are accepted; MTU lives commented out.
        """
        container_name = self._container_name(protocol)
        config_path = self._resolve_config_path(protocol)
        out, err, code = self.ssh.run_sudo_command(
            f"docker exec -i {container_name} cat {config_path}")
        if code != 0:
            return None
        value = None
        for line in (out or '').split('\n'):
            stripped = line.strip()
            if stripped.startswith('#'):
                stripped = stripped.lstrip('#').strip()
            if '=' not in stripped:
                continue
            name, _, raw = stripped.partition('=')
            if name.strip() != key:
                continue
            try:
                value = int(raw.strip())
            except (TypeError, ValueError):
                continue
        return value

    def _get_dns(self, protocol_type, user_data=None):
        """DNS servers for generated client configs.

        Priority: per-client override (userData.dns, set by saving an edited
        config) > `DNS = ...` line in the server config (wg-quick-style key,
        stripped by awg-quick so it does not affect syncconf) > AmneziaDNS
        container address > built-in defaults.
        """
        if user_data and user_data.get('dns'):
            return user_data['dns']
        return self._read_config_key(protocol_type, 'DNS') or self._default_dns()

    def _get_dns6(self, protocol_type, user_data=None):
        """IPv6 DNS appended to client configs on dual-stack tunnels.

        Priority: per-client override (userData.dns6) > `# DNS6 = ...` line in
        the server config > built-in default. An IPv4-only instance has no
        IPv6 gateway, so it returns '' before reading any stored value.
        """
        if not self._get_subnet_ipv6_ip(protocol_type):
            return ''
        if user_data and user_data.get('dns6'):
            return user_data['dns6']
        value = self._read_config_key(protocol_type, 'DNS6')
        if value:
            return value
        return AWG_DEFAULTS['dns6']

    def get_awg_settings(self, protocol_type):
        """Client-facing AWG settings currently stored in the server config."""
        params = self._get_awg_params_from_config(protocol_type)
        link_info = self.exit_link_info(protocol_type)
        settings = {
            'mtu': self._get_mtu(protocol_type),
            'dns': self._get_dns(protocol_type),
            'dns6': self._get_dns6(protocol_type),
            'ipv6_enabled': bool(self._get_subnet_ipv6_ip(protocol_type)),
            'default_i1': AWG_DEFAULT_I1,
            # What the stored packet actually is: domain/address/ttl, whether
            # it still equals the shared client default, and the picker data.
            'i1_parsed': parse_i1(params.get('i1', '')),
            'i1_is_default': is_legacy_default(params.get('i1', '')),
            'device_profiles': [{'key': key, 'domains': list(domains)}
                                for key, domains in DEVICE_PROFILES],
            'domain_catalog': junk_catalog(),
            'supports_special_junk': self._base_protocol(protocol_type) != self.AWG_LEGACY,
            # an instance behind an exit link cannot carry more than the link
            'exit_linked': bool(link_info),
            'exit_mtu': EXIT_MTU,
            # server_uplink_mtu (1500 - константа, а не измеренный аплинк) и
            # exit_tunnel_mtu (считался от клиентских параметров и мог занижать
            # или завышать значение) убраны: корректного источника в этой
            # функции сейчас нет, поля вернутся вместе с реальным линком.
            # Что текущая обфускация стоит на пакет, чтобы UI мог пометить MTU,
            # не влезающий в стандартный линк 1500. Путь здесь неизвестен,
            # поэтому значение остаётся консервативным бюджетом.
            'safe_mtu': mtu_or_fail(safe_client_mtu(params)),
            'transport_overhead': transport_overhead(params),
        }
        for key in SPECIAL_JUNK_KEYS:
            settings[key] = params.get(key, '')
        return settings

    def _validate_dns_value(self, value):
        """Validate a DNS/DNS6 value.

        None -> unchanged (caller should skip validation).
        Empty string -> valid (means clear the setting).
        Comma/whitespace separated tokens, each must be a valid IPv4 or IPv6 address.
        Raises RuntimeError('bad_request') on invalid input.
        """
        if value is None:
            return None
        text = str(value).strip()
        if not text:
            return text  # empty string means clear
        # Split on comma and/or whitespace
        tokens = [t.strip() for t in re.split(r'[,\s]+', text) if t.strip()]
        for token in tokens:
            try:
                ipaddress.ip_address(token)
            except ValueError:
                raise RuntimeError('bad_request')
        return text

    def update_awg_settings(self, protocol_type, mtu=None, dns=None,
                            special_junk=None, dns6=None, i1_value=None):
        """Rewrite MTU/DNS/I1-I5 in the server config and apply them live.

        I1-I5 go to the kernel through `awg syncconf`, so peers stay up; MTU
        and DNS only matter when a client config is generated. Existing
        clients pick the new values up on their next config export -- the
        config they already imported keeps the old ones.
        DNS and DNS6 values are validated as IP addresses.
        """
        if self._base_protocol(protocol_type) == self.AWG_LEGACY:
            special_junk = None
            i1_value = None
        current = self._get_awg_params_from_config(protocol_type)
        junk = None
        if special_junk is not None:
            # None = field not sent, leave it alone; '' = clear it. A value
            # equal to the stored one is carried over verbatim: an instance
            # saved before <c> was rejected must still allow an MTU change.
            junk = {}
            for key in SPECIAL_JUNK_KEYS:
                provided = special_junk.get(key)
                if provided is None:
                    continue
                raw = str(provided).strip()
                if not raw:
                    junk[key] = None
                    continue
                if raw != (current.get(key) or ''):
                    try:
                        validate_special_junk(raw)
                    except ValueError as exc:
                        raise ValueError(f"{key.upper()}: {exc}") from exc
                junk[key] = raw
        elif i1_value is not None:
            # Replace only I1 and keep I2-I5 as they are.
            validate_special_junk(i1_value.strip())
            junk = {key: current[key] for key in SPECIAL_JUNK_KEYS
                    if current.get(key)}
            junk['i1'] = i1_value.strip()

        # Validate DNS and DNS6 before writing
        if dns is not None:
            self._validate_dns_value(dns)
        if dns6 is not None:
            self._validate_dns_value(dns6)

        current_junk = current
        config = self._get_server_config(protocol_type)
        lines = config.split('\n')

        def key_of(line):
            stripped = line.strip()
            if stripped.startswith('#'):
                stripped = stripped.lstrip('#').strip()
            if '=' not in stripped:
                return None
            return stripped.partition('=')[0].strip()

        # A None means "leave this alone"; an empty string means "clear it",
        # which drops the line so the built-in default applies again.
        replaced = {}
        if mtu is not None:
            value = str(mtu).strip()
            replaced['MTU'] = f"# MTU = {value}" if value else None
        if dns is not None:
            value = str(dns).strip()
            replaced['DNS'] = f"# DNS = {value}" if value else None
        if dns6 is not None:
            value = str(dns6).strip()
            replaced['DNS6'] = f"# DNS6 = {value}" if value else None
        if junk is not None:
            # Only the keys the caller touched: a key missing from `junk`
            # means "leave as is", not "clear".
            for key, value in junk.items():
                replaced[key.upper()] = f"{key.upper()} = {value}" if value else None

        # Everything lives in [Interface]; drop the old occurrences first so a
        # cleared field really disappears instead of being shadowed.
        interface_end = len(lines)
        for idx, line in enumerate(lines):
            if idx and line.strip().startswith('['):
                interface_end = idx
                break

        head = [line for line in lines[:interface_end] if key_of(line) not in replaced]
        while head and not head[-1].strip():
            head.pop()
        head.extend(value for value in replaced.values() if value)

        tail = lines[interface_end:]
        if tail:
            head.append('')  # keep [Interface] and [Peer] visually apart
        self._write_server_config(protocol_type, '\n'.join(head + tail))

        if junk is not None:
            # There is no way to spell an empty I1-I5 in a config file
            # (get_value in amneziawg-tools rejects `I1 =`), so a dropped
            # packet cannot be pushed through syncconf -- the kernel would
            # keep sending the old one. Recreating the interface is the only
            # way to make a removal take effect.
            dropped = any(current_junk.get(key) and key in junk and not junk.get(key)
                          for key in SPECIAL_JUNK_KEYS)
            if dropped:
                self._restart_container(protocol_type)
            else:
                self._sync_server_config(protocol_type)
        return self.get_awg_settings(protocol_type)

    def _write_server_config(self, protocol_type, config_content):
        """Upload the server config into the container without restarting it."""
        container_name = self._container_name(protocol_type)
        config_path = self._resolve_config_path(protocol_type)
        self.ssh.upload_file(self._normalize_server_config(config_content), "/tmp/_amnz_settings.conf")
        out, err, code = self.ssh.run_sudo_command(
            f"docker cp /tmp/_amnz_settings.conf {container_name}:{config_path}"
        )
        self.ssh.run_command("rm -f /tmp/_amnz_settings.conf")
        self._invalidate_config_cache(protocol_type)
        if code != 0:
            raise RuntimeError(f"Failed to write server config: {err or out}")

    def _restart_container(self, protocol_type):
        """Restart the container so its start script recreates the interface."""
        container_name = self._container_name(protocol_type)
        out, err, code = self.ssh.run_sudo_command(f"docker restart {container_name}")
        if code != 0:
            raise RuntimeError(f"Failed to restart {container_name}: {err or out}")

    def _syncconf_with_heal(self, protocol_type):
        """Apply the on-disk config, recreating the interface if it vanished.

        A kernel-module reload (DKMS update) removes every amneziawg interface
        while the container keeps running, so `syncconf` then fails with
        "No such device". Bring the interface back up from the on-disk config
        first; that also heals an interface lost after a host reboot.

        Every live-config call site goes through here: add_client, client
        toggle, remove_client and _sync_server_config. Returns the SSH tuple.
        """
        container_name = self._container_name(protocol_type)
        wg_bin = self._wg_binary(protocol_type)
        quick_bin = self._quick_binary(protocol_type)
        config_path = self._resolve_config_path(protocol_type)
        iface = self._interface_name(protocol_type, config_path)
        return self.ssh.run_sudo_command(
            f"docker exec -i {container_name} bash -c "
            f"'chmod 600 {config_path} 2>/dev/null || true; "
            f"ip link show {iface} >/dev/null 2>&1 || {quick_bin} up {config_path}; "
            f"{wg_bin} syncconf {iface} <({quick_bin} strip {config_path})'"
        )

    def _sync_server_config(self, protocol_type):
        """Apply the on-disk server config to the running interface."""
        out, err, code = self._syncconf_with_heal(protocol_type)
        if code != 0:
            raise RuntimeError(f"Failed to apply config: {err or out}")

    def _get_mtu(self, protocol_type, user_data=None):
        """MTU for generated client configs.

        Priority: per-client override > `MTU = ...` line in the server config
        > built-in default. Amnezia's own clients use 1376; the 1280 this
        panel used to hardcode is itself a usable fingerprint.
        """
        if user_data and user_data.get('mtu'):
            return str(user_data['mtu'])
        return self._read_config_key(protocol_type, 'MTU') or AWG_DEFAULTS['mtu']

    @_serialized_table_write
    def save_client_config(self, protocol_type, client_id, config_text, warp_ctx=None):
        """Persist a manually edited client config. Stored verbatim in
        clientsTable (userData.customConfig) and returned by get_client_config
        from now on; the DNS and MTU lines are indexed into userData as the
        per-client overrides _get_dns/_get_mtu read on future regenerations.

        While a WARP link is active the client MTU must fit ``warp0``: a saved
        config above the budget is rejected instead of silently breaking the
        tunnel. A config without an ``MTU`` line is left to pre-flight
        detection and stored as is."""
        config_text = (config_text or '').strip()
        if not config_text:
            raise RuntimeError('Config is empty')
        if warp_ctx and warp_ctx.get('active'):
            budget = warp_ctx.get('client_mtu')
            if budget:
                from warp_service import SrvWarpError
                for line in config_text.split('\n'):
                    stripped = line.strip()
                    if not stripped or stripped.startswith('#') or '=' not in stripped:
                        continue
                    name, _, value = stripped.partition('=')
                    if name.strip() != 'MTU':
                        continue
                    try:
                        requested = int(value.strip())
                    except (TypeError, ValueError):
                        continue
                    if requested > int(budget):
                        raise SrvWarpError('srv_warp_budget_mismatch', 409)
        clients_table = self._get_clients_table(protocol_type)
        client = next((c for c in clients_table if c.get('clientId') == client_id), None)
        if client is None:
            raise RuntimeError('Client not found')
        ud = client.setdefault('userData', {})
        ud['customConfig'] = config_text
        ud.pop('dns', None)
        ud.pop('mtu', None)
        indexed = {'DNS': 'dns', 'MTU': 'mtu'}
        for line in config_text.split('\n'):
            stripped = line.strip()
            if stripped.startswith('#') or '=' not in stripped:
                continue
            name, _, value = stripped.partition('=')
            field = indexed.get(name.strip())
            if field and value.strip():
                ud[field] = value.strip()
        # No limits to restore -> keep tc untouched. With active limits, keep
        # applying them so a failed previous apply can still recover.
        apply_limits = bool(self._canonical_bwlimit_lines(clients_table))
        self._save_clients_table(
            protocol_type, clients_table, apply_bw_limits=apply_limits)
        return {'status': 'success'}

    @_serialized_table_write
    def rename_client(self, protocol_type, client_id, new_name, max_speed=None):
        """Rename a client, optionally updating its speed in the same write.

        The name lives only in the clientsTable (userData.clientName); keys,
        IPs and the WireGuard config itself are untouched. tc/bwlimits are
        re-applied whenever a speed is requested (idempotent retry); a
        pure rename leaves them untouched.
        """
        clients_table = self._get_clients_table(protocol_type)
        client = next((c for c in clients_table if c.get('clientId') == client_id), None)
        if client is None:
            # Peer added via the native Amnezia app is not in the table yet —
            # persist a minimal entry so the chosen name sticks.
            conf_peers = self._parse_peers_from_config(protocol_type)
            if client_id not in conf_peers:
                raise RuntimeError('Client not found')
            client = {
                'clientId': client_id,
                'userData': {
                    'clientName': new_name,
                    'clientPrivateKey': '',
                    'externalClient': True,
                }
            }
            clients_table.append(client)
        ud = client.setdefault('userData', {})
        ud['clientName'] = new_name

        try:
            current_speed = round(float(ud.get('maxSpeed') or 0), 1)
        except (TypeError, ValueError):
            current_speed = 0.0
        speed_changed = False
        if max_speed is not None:
            try:
                requested = float(max_speed)
            except (TypeError, ValueError):
                raise RuntimeError('max_speed must be finite, 0..1000000 Mbit/s, in steps of 0.1')
            if (not math.isfinite(requested) or not 0 <= requested <= 1000000
                    or round(requested, 1) != requested):
                raise RuntimeError('max_speed must be finite, 0..1000000 Mbit/s, in steps of 0.1')
            normalized = round(requested, 1)
            speed_changed = normalized != current_speed
            if speed_changed:
                if normalized == 0:
                    ud.pop('maxSpeed', None)
                else:
                    ud['maxSpeed'] = normalized
            current_speed = normalized

        # An explicit speed request always re-applies the limits, even when
        # the stored value is unchanged: a retry after a failed apply must be
        # able to repair tc, and re-applying the same set is idempotent.
        apply_limits = max_speed is not None or speed_changed
        warning = self._save_clients_table(
            protocol_type, clients_table, apply_bw_limits=apply_limits)
        result = {
            'status': 'partial' if warning else 'success',
            'name': new_name,
            'max_speed': current_speed,
            'limits_applied': bool(apply_limits and not warning),
        }
        if warning:
            result['speed_warning'] = warning
        return result
    def get_server_status(self, protocol_type):
        """Get detailed status of the AWG server."""
        container_name = self._container_name(protocol_type)

        info = {
            'container_exists': self.check_protocol_installed(protocol_type),
            'container_running': False,
            'protocol': protocol_type,
        }

        if info['container_exists']:
            info['container_running'] = self.check_container_running(protocol_type)

            if info['container_running']:
                try:
                    config = self._get_server_config(protocol_type)
                    # Extract port
                    for line in config.split('\n'):
                        if 'ListenPort' in line:
                            info['port'] = line.split('=')[1].strip()
                            break
                    info['awg_params'] = self._get_awg_params_from_config(protocol_type)
                    # The official Amnezia client installs AWG 3.x into the
                    # amnezia-awg2 container, so only the config tells 2.0 and 3.x apart.
                    info['header_protection'] = bool(info['awg_params'].get('header_protection_key'))
                    # HeaderProtectionKey alone only proves 3.x. RandomTrailers
                    # and DisableCookies were added in 3.1; explicit "off" also
                    # identifies that config format. Do not use the container
                    # name or the tools/daemon build number as a protocol version.
                    if any(str(info['awg_params'].get(key, '')).strip()
                           for key in ('random_trailers', 'disable_cookies')):
                        info['protocol_version'] = '3.1'
                    elif info['header_protection']:
                        info['protocol_version'] = '3.x'
                    elif self._base_protocol(protocol_type) == self.AWG2:
                        info['protocol_version'] = '2.0'
                    # Count ALL peers, not only clientsTable rows: peers that
                    # exist in awg0.conf but not in the table (shown as
                    # 'External' in the list) are still real connections.
                    known = {c.get('clientId')
                             for c in self._get_clients_table(protocol_type)}
                    conf_peers = self._parse_peers_from_config(protocol_type)
                    info['clients_count'] = len(known | set(conf_peers))
                    info['external_count'] = len(set(conf_peers) - known)
                except Exception as e:
                    info['error'] = str(e)

        return info
