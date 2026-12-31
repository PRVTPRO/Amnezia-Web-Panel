"""Selective IPv4 WARP dataplane inside Smart Route (isolated layer).

The manager owns a private tunnel interface (``srwarp0``), private policy
tables (211 for client traffic after Smart Route's table 200, 212 for probes
bound to ``srwarp0``) and NAT/MSS rules scoped to that interface. It never
changes table 200, the main table, IPv6, DNS or the full-tunnel ``warp0``
interface. Traffic only reaches this layer after a Smart Route ``throw`` in
table 200, so forced-exit and exit kill-switch decisions stay intact.

No state files are written to the WARP profile directory: the profile is read
in place and the layer is discovered from its own interface/rules/tables, so
``clear()`` also works after the WARP profile or exit-link config is gone.
"""

import ipaddress
import logging
import os
import re
import shlex

import warp_service as warp_logic

logger = logging.getLogger(__name__)

SRWARP_IF = 'srwarp0'
SRWARP_ALIAS = 'awp-smartroute-warp'
SRWARP_TABLE = 211
SRWARP_PROBE_TABLE = 212
SRWARP_LOCK = '/tmp/smartroute-warp.lock'
SRWARP_PROFILE_MARKER = '/tmp/smartroute-warp.conf.sha256'
# Separate from the Cloudflare WARP identity (warp0.conf): a special exit
# node tunnel has its own WireGuard/AWG peer profile.
SRWARP_SPECIAL_PROFILE = 'special-exit.conf'
SRWARP_EXIT_CONF = '/opt/amnezia/awg/exit/exit0.conf'
SRWARP_EXIT_IF = 'exit0'
SRWARP_PREF_FIRST = 201
SRWARP_PREF_LAST = 209
SRWARP_PREF_CLIENT = 209
SRWARP_PREF_PROBE = 208
SRWARP_IFACE_MTU = int(warp_logic.WARP_IFACE_MTU)
SRWARP_PROBE_URLS = ('https://api.ipify.org', 'https://ifconfig.me/ip')
SRWARP_PROBE_CONNECT_TIMEOUT = 3
SRWARP_PROBE_MAX_TIME = 5
SRWARP_SAMPLE_CONNECT_TIMEOUT = 2
SRWARP_SAMPLE_DIRECT_MAX_TIME = 4
SRWARP_SAMPLE_WARP_MAX_TIME = 5
SRWARP_SAMPLE_DEADLINE = 45
SRWARP_SAMPLE_MAX_DOMAINS = 8
SRWARP_SAMPLE_MAX_A = 2
SRWARP_SUPPORTED_PROTOCOLS = ('awg', 'awg2', 'awg3', 'awg_legacy')

_DOMAIN_LABEL_RE = re.compile(r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$')
_LOCAL_DOMAIN_SUFFIXES = (
    '.localhost', '.local', '.internal', '.lan', '.home', '.arpa', '.invalid',
)
# Local/special IPv4 ranges. The documentation networks (192.0.2.0/24,
# 198.51.100.0/24, 203.0.113.0/24) are intentionally not listed here: they are
# never local destinations and let tests use non-routable fixtures. Owner
# policy (smartroute_warp_policy) additionally restricts approved CIDRs and
# sampled addresses to globally routable IPv4.
_NON_PUBLIC_V4 = tuple(ipaddress.ip_network(n) for n in (
    '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8',
    '169.254.0.0/16', '172.16.0.0/12', '192.0.0.0/24',
    '192.168.0.0/16', '198.18.0.0/15',
    '224.0.0.0/4', '240.0.0.0/4',
))
_SAFE_IFACE_RE = re.compile(r'^[A-Za-z0-9_.-]{1,15}$')
_SAFE_PATH_RE = re.compile(r'^/[A-Za-z0-9_./-]+$')


def _protocol_base(protocol):
    return str(protocol or '').split('__', 1)[0]


def _protocol_supported(protocol):
    base = _protocol_base(protocol)
    return (base in SRWARP_SUPPORTED_PROTOCOLS
            and re.fullmatch(r'[a-z0-9_]+(?:__[0-9]+)?', str(protocol or '')) is not None)


def _warp_profile_path(protocol):
    if not _protocol_supported(protocol):
        raise ValueError(f'unsupported protocol: {protocol!r}')
    return warp_logic.container_warp_prefix(protocol) + '/warp0.conf'


def special_exit_profile_path(protocol):
    """Profile of the selective tunnel to a chosen panel exit node."""
    if not _protocol_supported(protocol):
        raise ValueError(f'unsupported protocol: {protocol!r}')
    return (warp_logic.container_warp_prefix(protocol) + '/'
            + SRWARP_SPECIAL_PROFILE)


def _exit_conf_path():
    return SRWARP_EXIT_CONF


def _full_warp_marker(protocol):
    if not _protocol_supported(protocol):
        raise ValueError(f'unsupported protocol: {protocol!r}')
    return warp_logic.marker_path(protocol)


_IPT_HELPERS = r'''
x_ipt_add() {
  tbl=$1; shift
  iptables -w -t "$tbl" -C "$@" 2>/dev/null || iptables -w -t "$tbl" -A "$@" || return 1
}
'''


def is_public_ipv4(text):
    """IPv4 usable for a public HTTP probe (never local/private/special).

    Documentation ranges are intentionally not classified as local here:
    tests and examples can use them without naming a real host, while the
    kernel still cannot mistake them for a local or RFC1918 destination.
    """
    try:
        addr = ipaddress.ip_address(str(text).strip())
    except ValueError:
        return False
    if addr.version != 4:
        return False
    if (addr.is_loopback or addr.is_multicast or addr.is_link_local
            or addr.is_unspecified or addr.is_reserved):
        return False
    return not any(addr in net for net in _NON_PUBLIC_V4)


def normalize_domain(raw):
    """Return a lowercase ASCII hostname or ``''`` when it is unsafe.

    Defence in depth for shell/curl arguments: only LDH hostnames with at
    least two labels are accepted; schemes, paths, credentials, IP literals,
    whitespace, non-ASCII and local-only suffixes are rejected.
    """
    if not isinstance(raw, str):
        return ''
    value = raw.strip()
    if not value or any(ch.isspace() for ch in value) or not value.isascii():
        return ''
    value = value.lower()
    if value.endswith('.'):
        value = value[:-1]
    if not value or value.endswith('.') or len(value) > 253:
        return ''
    if any(token in value for token in (
            '://', '/', '\\', ':', '@', '?', '#', '[', ']', '%')):
        return ''
    if value == 'localhost' or any(value.endswith(sfx) for sfx in _LOCAL_DOMAIN_SUFFIXES):
        return ''
    labels = value.split('.')
    if len(labels) < 2:
        return ''
    for label in labels:
        if not _DOMAIN_LABEL_RE.fullmatch(label):
            return ''
    if not labels[-1][0].isalpha():
        return ''
    try:
        ipaddress.ip_address(value)
    except ValueError:
        pass
    else:
        return ''
    return value


def normalize_domains(domains, limit=SRWARP_SAMPLE_MAX_DOMAINS):
    """Clean, deduplicate and bound a candidate domain list."""
    if isinstance(domains, str):
        items = [domains]
    else:
        try:
            items = list(domains or [])
        except TypeError:
            return []
    result = []
    seen = set()
    for raw in items:
        domain = normalize_domain(raw)
        if not domain or domain in seen:
            continue
        seen.add(domain)
        result.append(domain)
        if len(result) >= int(limit):
            break
    return result


def normalize_warp_cidrs(cidrs, direct_dns=None):
    """Validate IPv4 CIDRs, collapse them and carve out direct DNS.

    The list is intentionally restricted to IPv4 networks no wider than /8.
    ``direct_dns`` is always removed as a single /32, even when it sits in
    the middle of a broad approved prefix.
    """
    if cidrs is None:
        items = []
    elif isinstance(cidrs, str):
        items = cidrs.replace(',', '\n').splitlines()
    else:
        try:
            items = list(cidrs)
        except TypeError as exc:
            raise ValueError('cidrs must be an iterable of IPv4 CIDRs') from exc
    nets = []
    for raw in items:
        line = str(raw or '').strip()
        if not line or line.startswith('#'):
            continue
        try:
            net = ipaddress.ip_network(line, strict=False)
        except ValueError as exc:
            raise ValueError(f'invalid IPv4 CIDR: {line!r}') from exc
        if net.version != 4:
            raise ValueError(f'IPv6 is not supported: {line!r}')
        if net.prefixlen < 8:
            raise ValueError(f'prefix wider than /8 is not allowed: {net}')
        if (net.is_multicast or net.is_unspecified
                or any(net.overlaps(local) for local in _NON_PUBLIC_V4)):
            raise ValueError(f'local or special IPv4 network is not allowed: {net}')
        nets.append(net)
    nets = list(ipaddress.collapse_addresses(nets))

    dns_net = None
    if direct_dns is not None and str(direct_dns).strip():
        try:
            dns_addr = ipaddress.IPv4Address(str(direct_dns).strip())
        except ValueError as exc:
            raise ValueError('direct_dns must be an IPv4 address') from exc
        dns_net = ipaddress.ip_network(f'{dns_addr}/32')

    if dns_net is not None:
        remaining = []
        for net in nets:
            if not net.overlaps(dns_net):
                remaining.append(net)
            elif net.prefixlen == 32:
                continue
            else:
                remaining.extend(net.address_exclude(dns_net))
        nets = list(ipaddress.collapse_addresses(remaining))
    return [str(net) for net in nets]


def _parse_subnet(value):
    text = str(value or '').strip()
    if not text:
        return ''
    try:
        iface = ipaddress.ip_interface(text)
    except ValueError:
        return ''
    if iface.version != 4:
        return ''
    return str(iface.network)


def parse_inspect_output(text):
    """Parse the read-only container probe into a typed dictionary."""
    raw = {}
    for line in str(text or '').splitlines():
        line = line.strip()
        if not line.startswith('SRWARP_') or '=' not in line:
            continue
        key, _, value = line.partition('=')
        raw[key[len('SRWARP_'):].lower()] = value.strip()

    def _flag(name):
        return raw.get(name, '0').lower() in ('1', 'yes', 'true', 'up')

    def _int(name):
        try:
            return int(raw.get(name, '0') or 0)
        except ValueError:
            return 0

    waddr = raw.get('waddr', '').strip()
    waddr_ok = False
    if waddr:
        try:
            iface = ipaddress.ip_interface(waddr)
            addr = iface.ip
            waddr_ok = (iface.version == 4 and 1 <= iface.network.prefixlen <= 32
                        and not addr.is_unspecified and not addr.is_loopback
                        and not addr.is_multicast and not addr.is_link_local)
        except ValueError:
            waddr_ok = False
    return {
        'profile': _flag('profile') and waddr_ok,
        'waddr': waddr if waddr_ok else '',
        'exit_conf': _flag('exit_conf'),
        'exit_if_up': raw.get('exit_if', '').lower() == 'up',
        'throws': _int('throws'),
        'smart_rule': _flag('smart_rule'),
        'smart_disabled': _flag('smart_disabled'),
        'full_warp': _flag('full_warp'),
        'subnet_raw': raw.get('subnet', ''),
        'backend': raw.get('backend', 'down') or 'down',
        'iface_up': raw.get('if', '').lower() == 'up',
    }


def _assert_script_value(name, value, pattern=_SAFE_PATH_RE):
    text = str(value or '')
    if not pattern.fullmatch(text) or '..' in text:
        raise ValueError(f'unsafe {name}: {text!r}')
    return text


def build_inspect_script(protocol, config_path='/opt/amnezia/awg/awg0.conf',
                         client_iface='awg0', profile_path=None):
    """Read-only live probe of profile, exit-link, Smart Route and tools."""
    config_path = _assert_script_value('config_path', config_path)
    client_iface = _assert_script_value('client_iface', client_iface, _SAFE_IFACE_RE)
    wconf = _assert_script_value(
        'warp profile path', profile_path or _warp_profile_path(protocol))
    exit_conf = _assert_script_value('exit conf path', _exit_conf_path())
    marker = _assert_script_value('full warp marker', _full_warp_marker(protocol))
    return (
        '# smartroute-warp: inspect\n'
        'set -u\n'
        f'WCONF={shlex.quote(wconf)}\n'
        f'CONF={shlex.quote(config_path)}\n'
        f'CLIENT_IF={shlex.quote(client_iface)}\n'
        f'EXIT_CONF={shlex.quote(exit_conf)}\n'
        f'EXIT_IF={shlex.quote(SRWARP_EXIT_IF)}\n'
        f'SRWARP_IF={shlex.quote(SRWARP_IF)}\n'
        f'FULL_MARKER={shlex.quote(marker)}\n'
        'PROFILE=0\n'
        'WADDR=""\n'
        '_link_is_up() {\n'
        '  ip link show "$1" 2>/dev/null | grep -Eq \'<([^>]*,)?UP(,|>)\'\n'
        '}\n'
        'if [ -f "$WCONF" ] && [ -r "$WCONF" ] '
        "&& grep -Eqi '^[[:space:]]*\\[Interface\\]' \"$WCONF\" "
        "&& grep -Eqi '^[[:space:]]*\\[Peer\\]' \"$WCONF\" "
        "&& grep -Eqi '^[[:space:]]*PrivateKey[[:space:]]*=[[:space:]]*[^[:space:]]' \"$WCONF\" "
        "&& grep -Eqi '^[[:space:]]*PublicKey[[:space:]]*=[[:space:]]*[^[:space:]]' \"$WCONF\" "
        "&& grep -Eqi '^[[:space:]]*Endpoint[[:space:]]*=[[:space:]]*[^[:space:]]' \"$WCONF\" "
        "&& grep -Eqi '^[[:space:]]*Address[[:space:]]*=[[:space:]]*[^[:space:]]' \"$WCONF\" "
        "&& grep -Eqi '^[[:space:]]*Table[[:space:]]*=[[:space:]]*off[[:space:]]*$' \"$WCONF\" "
        "&& grep -Eqi '^[[:space:]]*AllowedIPs[[:space:]]*=[[:space:]]*0\\.0\\.0\\.0/0[[:space:]]*$' \"$WCONF\" "
        "&& ! grep -Eqi '^[[:space:]]*(DNS[[:space:]]*=|Address[[:space:]]*=.*:|AllowedIPs[[:space:]]*=.*:)' \"$WCONF\"; then\n"
        '  WADDR=$(grep -Eim1 \'^[[:space:]]*Address[[:space:]]*=\' "$WCONF" 2>/dev/null '
        '| cut -d= -f2- | cut -d, -f1 | tr -d \' \')\n'
        "  case \"$WADDR\" in */*) ;; '') ;; *) WADDR=\"$WADDR/32\" ;; esac\n"
        "  if printf '%s\\n' \"$WADDR\" | grep -Eq '^([0-9]{1,3}\\.){3}[0-9]{1,3}(/[0-9]+)?$'; then\n"
        '    PROFILE=1\n'
        '  fi\n'
        'fi\n'
        'echo "SRWARP_PROFILE=$PROFILE"\n'
        'echo "SRWARP_WADDR=$WADDR"\n'
        'if [ -f "$EXIT_CONF" ]; then echo "SRWARP_EXIT_CONF=1"; else echo "SRWARP_EXIT_CONF=0"; fi\n'
        'if _link_is_up "$EXIT_IF"; then echo "SRWARP_EXIT_IF=up"; else echo "SRWARP_EXIT_IF=down"; fi\n'
        'THROWS=$(ip -4 route show table 200 2>/dev/null | awk \'$1=="throw"{n++} END{print n+0}\')\n'
        'echo "SRWARP_THROWS=$THROWS"\n'
        'if ip -4 rule show 2>/dev/null | grep -q \'^200:.*lookup 200\'; then echo "SRWARP_SMART_RULE=1"; '
        'else echo "SRWARP_SMART_RULE=0"; fi\n'
        'if [ -f /tmp/smartroute.disabled ]; then echo "SRWARP_SMART_DISABLED=1"; '
        'else echo "SRWARP_SMART_DISABLED=0"; fi\n'
        'if ip link show warp0 >/dev/null 2>&1 '
        '|| ip -4 route show table 210 2>/dev/null | grep -q \'^default dev warp0\'; then\n'
        '  echo "SRWARP_FULL_WARP=1"\n'
        'else\n'
        '  echo "SRWARP_FULL_WARP=0"\n'
        'fi\n'
        'SUBNET=$(grep -Eim1 \'^[[:space:]]*Address[[:space:]]*=\' "$CONF" 2>/dev/null '
        '| head -1 | cut -d= -f2- | cut -d, -f1 | tr -d \' \')\n'
        'echo "SRWARP_SUBNET=$SUBNET"\n'
        'AWG_LINK=$(ip -d link show "$CLIENT_IF" 2>/dev/null || true)\n'
        'if [ -z "$AWG_LINK" ]; then\n'
        '  echo "SRWARP_BACKEND=down"\n'
        'elif printf \'%s\\n\' "$AWG_LINK" | grep -q \'amneziawg\'; then\n'
        '  echo "SRWARP_BACKEND=kernel"\n'
        'else\n'
        '  echo "SRWARP_BACKEND=userspace"\n'
        'fi\n'
        'if ip link show "$SRWARP_IF" >/dev/null 2>&1; then echo "SRWARP_IF=up"; '
        'else echo "SRWARP_IF=down"; fi\n'
    )


_PUBLIC_IPV4_SH = r'''
is_public_v4() {
  ip=$1
  printf '%s\n' "$ip" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}$' || return 1
  o1=$(printf '%s' "$ip" | cut -d. -f1)
  o2=$(printf '%s' "$ip" | cut -d. -f2)
  o3=$(printf '%s' "$ip" | cut -d. -f3)
  o4=$(printf '%s' "$ip" | cut -d. -f4)
  for o in "$o1" "$o2" "$o3" "$o4"; do
    case "$o" in ''|*[!0-9]*) return 1 ;; esac
    case "$o" in 0|[1-9]*) ;; *) return 1 ;; esac
    [ "$o" -le 255 ] || return 1
  done
  [ "$o1" -eq 0 ] && return 1
  [ "$o1" -eq 10 ] && return 1
  [ "$o1" -eq 127 ] && return 1
  [ "$o1" -ge 224 ] && return 1
  [ "$o1" -eq 169 ] && [ "$o2" -eq 254 ] && return 1
  [ "$o1" -eq 172 ] && [ "$o2" -ge 16 ] && [ "$o2" -le 31 ] && return 1
  [ "$o1" -eq 192 ] && [ "$o2" -eq 0 ] && [ "$o3" -eq 0 ] && return 1
  [ "$o1" -eq 192 ] && [ "$o2" -eq 168 ] && return 1
  [ "$o1" -eq 198 ] && [ "$o2" -ge 18 ] && [ "$o2" -le 19 ] && return 1
  [ "$o1" -eq 100 ] && [ "$o2" -ge 64 ] && [ "$o2" -le 127 ] && return 1
  return 0
}
'''

_CLEAR_FUNCTIONS = r'''
_link_is_owned() {
  ip -d -o link show dev "$IF" 2>/dev/null | grep -Eq "alias $ALIAS([[:space:]]|$)"
}
_owned_rule_preferences() {
  ip -4 rule show 2>/dev/null | awk -v t="$1" -v probe="$PROBE_TABLE" \
    -v ifc="$IF" -v client="$CLIENT_IF" -v subnet="$SUBNET" '
    {
      pref=$1; sub(/:$/, "", pref)
      if (pref < __PREF_FIRST__ || pref > __PREF_LAST__) next
      has=0; from=""; iif=""; oif=""
      for (i=1; i<=NF; i++) {
        if ($i=="lookup" && i<NF && $(i+1)==t) has=1
        if ($i=="from" && i<NF) from=$(i+1)
        if ($i=="iif" && i<NF) iif=$(i+1)
        if ($i=="oif" && i<NF) oif=$(i+1)
      }
      if (!has) next
      if (t==probe && oif==ifc) print pref
      if (t!=probe && client!="" && subnet!="" && from==subnet && iif==client) print pref
    }'
}
_del_table_rules() {
  local table=$1
  for pref in $(_owned_rule_preferences "$table"); do
    if [ "$table" = "$PROBE_TABLE" ]; then
      ip -4 rule del pref "$pref" oif "$IF" lookup "$table" 2>/dev/null || true
    else
      ip -4 rule del pref "$pref" from "$SUBNET" iif "$CLIENT_IF" lookup "$table" 2>/dev/null || true
    fi
  done
}
_own_ipt_left() {
  local table chain rules
  for spec in "filter FORWARD" "nat POSTROUTING" "mangle FORWARD"; do
    read -r table chain <<< "$spec"
    rules=$(iptables -w -t "$table" -S "$chain" 2>/dev/null) || return 2
    # The comment is our ownership tag. It also catches a leftover rule when
    # the legacy config path (and therefore CLIENT_IF/SUBNET) is unavailable.
    printf '%s\n' "$rules" | grep -Eq -- "--comment (\"?)$ALIAS(\"?)([[:space:]]|$)" && return 0
  done
  return 1
}
_delete_tagged_ipt() {
  local tbl=$1 chain=$2 rules line
  local -a spec
  rules=$(iptables -w -t "$tbl" -S "$chain" 2>/dev/null) || return 1
  while IFS= read -r line; do
    [ "${line#-A }" != "$line" ] || continue
    printf '%s\n' "$line" | grep -Eq -- "--comment (\"?)$ALIAS(\"?)([[:space:]]|$)" || continue
    line=${line//"\"$ALIAS\""/$ALIAS}
    read -r -a spec <<< "$line"
    iptables -w -t "$tbl" -D "$chain" "${spec[@]:2}" 2>/dev/null || return 1
  done <<< "$rules"
  return 0
}
_own_ipt() {
  local action=$1 n=0
  [ "$action" = delete ] || return 1
  if [ -n "$CLIENT_IF" ] && [ -n "$SUBNET" ]; then
    while [ "$n" -lt 16 ] && iptables -w -t filter -D FORWARD -i "$CLIENT_IF" -o "$IF" -s "$SUBNET" -m comment --comment "$ALIAS" -j ACCEPT >/dev/null 2>&1; do n=$((n+1)); done
    n=0
    while [ "$n" -lt 16 ] && iptables -w -t nat -D POSTROUTING -s "$SUBNET" -o "$IF" -m comment --comment "$ALIAS" -j MASQUERADE >/dev/null 2>&1; do n=$((n+1)); done
  fi
  n=0
  while [ "$n" -lt 16 ] && iptables -w -t mangle -D FORWARD -o "$IF" -p tcp --tcp-flags SYN,RST SYN -m comment --comment "$ALIAS" -j TCPMSS --clamp-mss-to-pmtu >/dev/null 2>&1; do n=$((n+1)); done
  n=0
  while [ "$n" -lt 16 ] && iptables -w -t mangle -D FORWARD -i "$IF" -p tcp --tcp-flags SYN,RST SYN -m comment --comment "$ALIAS" -j TCPMSS --clamp-mss-to-pmtu >/dev/null 2>&1; do n=$((n+1)); done
  # Recover rules whose client subnet/interface context was lost from the
  # marker; the unique ownership comment is enough to remove them safely.
  _delete_tagged_ipt filter FORWARD || return 1
  _delete_tagged_ipt nat POSTROUTING || return 1
  _delete_tagged_ipt mangle FORWARD || return 1
  return 0
}
_clear_layer() {
  local rc=0
  if ip link show dev "$IF" >/dev/null 2>&1 && ! _link_is_owned; then return 1; fi
  if ! _link_is_owned && [ ! -f "$PMARK" ]; then return 0; fi
  ip -4 route show table "$TABLE" 2>/dev/null | awk -v ifc="$IF" '$1!="default" && $2=="dev" && $3==ifc {p=$1; if(p !~ "/") p=p "/32"; print p}' > "$WORK/clear_routes.cidr" 2>/dev/null || true
  if [ -n "${SUBNET:-}" ] && command -v conntrack >/dev/null 2>&1 && [ -s "$WORK/clear_routes.cidr" ]; then
    while read -r pfx; do
      [ -n "$pfx" ] && conntrack -D -s "$SUBNET" -d "$pfx" >/dev/null 2>&1 || true
    done < "$WORK/clear_routes.cidr"
  fi
  _del_table_rules "$TABLE"
  _del_table_rules "$PROBE_TABLE"
  _own_ipt delete
  ip -4 route flush table "$TABLE" dev "$IF" 2>/dev/null || true
  ip -4 route flush table "$PROBE_TABLE" dev "$IF" 2>/dev/null || true
  ip link del "$IF" 2>/dev/null || true
  _own_ipt_left
  rc=$?
  [ "$rc" -eq 1 ] && return 0
  return 1
}
'''


def build_clear_script(interface=SRWARP_IF, client_iface='', subnet='', *,
                       acquire_lock=True, remove_profile=False, protocol=''):
    """Idempotent cleanup of the isolated layer; needs neither profile nor exit.

    With ``remove_profile`` the same locked transaction also removes the
    protocol's WARP directory and marker, so a concurrent ``sync`` cannot
    recreate the layer between cleanup and profile removal.
    """
    interface = _assert_script_value('interface', interface, _SAFE_IFACE_RE)
    if client_iface:
        client_iface = _assert_script_value(
            'client_iface', client_iface, _SAFE_IFACE_RE)
    if subnet:
        subnet = _parse_subnet(subnet)
        if not subnet:
            raise ValueError('unsafe subnet')
    remove_block = ''
    if remove_profile:
        protocol = str(protocol or '')
        if not _protocol_supported(protocol):
            raise ValueError('unsupported protocol for profile removal')
        warp_dir = os.path.dirname(_assert_script_value(
            'warp profile path', _warp_profile_path(protocol)))
        marker_path = _assert_script_value(
            'warp marker', _full_warp_marker(protocol))
        remove_block = (
            f'rm -rf -- {shlex.quote(warp_dir)} || fail profile_remove_failed\n'
            f'rm -f -- {shlex.quote(marker_path)} || fail marker_remove_failed\n')
    lock = f'''
exec 9>{shlex.quote(SRWARP_LOCK)} || fail lock_open_failed
n=0
while ! flock -n 9; do
  n=$((n + 1))
  [ "$n" -lt 20 ] || fail lock_busy
  sleep 1
done
''' if acquire_lock else ''
    template = r'''
# smartroute-warp: clear
set -u
umask 077
IF=__IF__
ALIAS=__ALIAS__
CLIENT_IF=__CLIENT_IF__
SUBNET=__SUBNET__
TABLE=__TABLE__
PROBE_TABLE=__PROBE_TABLE__
PMARK=__PMARK__
WORK=$(mktemp -d /tmp/smartroute-warp-clear.XXXXXX) || exit 1
trap 'rc=$?; rm -rf "$WORK"; trap - EXIT; exit "$rc"' EXIT
fail() {
  echo "SRWARP_ERROR=$1"
  exit 1
}
__IPT_HELPERS__
__CLEAR_FUNCTIONS__
_derive_ctx() {
  if [ -f "$PMARK" ]; then
    read -r saved_iface saved_subnet < <(sed -n '2p' "$PMARK") || true
    CLIENT_IF=${saved_iface:-$CLIENT_IF}
    SUBNET=${saved_subnet:-$SUBNET}
  fi
  case "$CLIENT_IF" in
    ''|*[!A-Za-z0-9_.-]*) CLIENT_IF="" ;;
  esac
  [ "${#CLIENT_IF}" -le 15 ] || CLIENT_IF=""
  printf '%s\n' "$SUBNET" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}/([0-9]|[12][0-9]|3[0-2])$' \
    || SUBNET=""
}
_verify_clean() {
  local rc=0
  if ip link show "$IF" >/dev/null 2>&1; then fail interface_left; fi
  if [ -n "$(_owned_rule_preferences "$TABLE")$(_owned_rule_preferences "$PROBE_TABLE")" ]; then
    fail rule_left
  fi
  if [ -n "$(ip -4 route show table "$TABLE" dev "$IF" 2>/dev/null)" ]; then fail route_left; fi
  if [ -n "$(ip -4 route show table "$PROBE_TABLE" dev "$IF" 2>/dev/null)" ]; then fail route_left; fi
  _own_ipt_left
  rc=$?
  [ "$rc" -eq 1 ] || { [ "$rc" -eq 0 ] && fail iptables_left; fail iptables_unreadable; }
}
__LOCK_BLOCK__
if _link_is_owned || [ -f "$PMARK" ]; then
  _derive_ctx
  _clear_layer || fail cleanup_failed
  _verify_clean
  rm -f "$PMARK" || fail marker_left
fi
__REMOVE_PROFILE_BLOCK__
echo "SRWARP_CLEARED=1"
'''
    replacements = {
        '__IF__': shlex.quote(interface),
        '__ALIAS__': shlex.quote(SRWARP_ALIAS),
        '__CLIENT_IF__': shlex.quote(client_iface),
        '__SUBNET__': shlex.quote(subnet),
        '__TABLE__': str(int(SRWARP_TABLE)),
        '__PROBE_TABLE__': str(int(SRWARP_PROBE_TABLE)),
        '__PMARK__': shlex.quote(SRWARP_PROFILE_MARKER),
        '__LOCK_BLOCK__': lock,
        '__REMOVE_PROFILE_BLOCK__': remove_block,
        '__IPT_HELPERS__': _IPT_HELPERS,
        '__CLEAR_FUNCTIONS__': _CLEAR_FUNCTIONS,
        '__PREF_FIRST__': str(SRWARP_PREF_FIRST),
        '__PREF_LAST__': str(SRWARP_PREF_LAST),
    }
    for key, value in replacements.items():
        template = template.replace(key, value)
    return template


def _build_apply_script(protocol, config_path, client_iface, subnet, cidrs,
                        *, backend='down', probe=False, profile_path=None):
    config_path = _assert_script_value('config_path', config_path)
    client_iface = _assert_script_value('client_iface', client_iface, _SAFE_IFACE_RE)
    subnet = _parse_subnet(subnet)
    if not subnet:
        raise ValueError('unsafe subnet')
    cidrs = normalize_warp_cidrs(cidrs)
    wconf = _assert_script_value(
        'warp profile path', profile_path or _warp_profile_path(protocol))
    exit_conf = _assert_script_value('exit conf path', _exit_conf_path())
    marker = _assert_script_value('full warp marker', _full_warp_marker(protocol))
    backend = backend if backend in ('kernel', 'userspace') else 'down'
    want_lines = ''.join(f'{cidr}\n' for cidr in cidrs)
    probe_urls = ' '.join(shlex.quote(url) for url in SRWARP_PROBE_URLS)
    template = r'''
# smartroute-warp: apply
set -u
umask 077
IF=__IF__
ALIAS=__ALIAS__
CLIENT_IF=__CLIENT_IF__
SUBNET=__SUBNET__
TABLE=__TABLE__
PROBE_TABLE=__PROBE_TABLE__
WCONF=__WCONF__
EXIT_CONF=__EXIT_CONF__
FULL_MARKER=__FULL_MARKER__
PMARK=__PMARK__
BACKEND=__BACKEND__
PROBES="__PROBES__"
WORK=$(mktemp -d /tmp/smartroute-warp-apply.XXXXXX) || exit 1
TOUCHED=0
fail() {
  echo "SRWARP_ERROR=$1"
  exit 1
}
__IPT_HELPERS__
__PUBLIC_IPV4_SH__
__CLEAR_FUNCTIONS__
cleanup() {
  rc=$?
  if [ "$rc" -ne 0 ] && [ "$TOUCHED" = 1 ]; then
    if command -v conntrack >/dev/null 2>&1 && [ -n "${SUBNET:-}" ] && [ -s "$WORK/lkg.cidr" ]; then
      while read -r pfx; do
        [ -n "$pfx" ] && conntrack -D -s "$SUBNET" -d "$pfx" >/dev/null 2>&1 || true
      done < "$WORK/lkg.cidr"
    fi
    _clear_layer >/dev/null 2>&1 || true
  fi
  rm -rf "$WORK"
  trap - EXIT
  exit "$rc"
}
trap cleanup EXIT
exec 9>__LOCK__ || fail lock_open_failed
lock_tries=0
while ! flock -n 9; do
  lock_tries=$((lock_tries + 1))
  [ "$lock_tries" -lt 20 ] || fail lock_busy
  sleep 1
done
if ip link show dev "$IF" >/dev/null 2>&1 && ! _link_is_owned; then fail interface_in_use; fi
TOUCHED=1

check_prereqs() {
  [ -f "$WCONF" ] && [ -r "$WCONF" ] || fail profile_missing
  [ -f "$EXIT_CONF" ] || fail exit_link_missing
  [ ! -f /tmp/smartroute.disabled ] || fail smartroute_disabled
  THROW_N=$(ip -4 route show table 200 2>/dev/null | awk '$1=="throw"{n++} END{print n+0}')
  [ "$THROW_N" -gt 0 ] || fail smartroute_not_active
  ip -4 rule show 2>/dev/null | grep -q '^200:.*lookup 200' || fail smartroute_rule_missing
  if ip link show warp0 >/dev/null 2>&1 \
     || ip -4 route show table 210 2>/dev/null | grep -q '^default dev warp0'; then
    fail full_warp_active
  fi
}
check_prereqs

cat > "$WORK/want.cidr" <<'__SRWARP_WANT__'
__WANT_LINES____SRWARP_WANT__
awk 'NF{print $1}' "$WORK/want.cidr" | LC_ALL=C sort -u > "$WORK/want.sorted.cidr" || fail want_failed
mv "$WORK/want.sorted.cidr" "$WORK/want.cidr" || fail want_failed
WANT_COUNT=$(wc -l < "$WORK/want.cidr" | tr -d ' ')

WADDR=$(grep -Eim1 '^[[:space:]]*Address[[:space:]]*=' "$WCONF" 2>/dev/null | cut -d= -f2- | cut -d, -f1 | tr -d ' ')
[ -n "$WADDR" ] || fail profile_address_missing
case "$WADDR" in */*) ;; *) WADDR="$WADDR/32" ;; esac
WIP=${WADDR%/*}
printf '%s\n' "$WIP" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}$' || fail profile_address_invalid
printf '%s\n' "$WADDR" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}/([0-9]|[12][0-9]|3[0-2])$' || fail profile_address_invalid
[ -f "$WCONF" ] && grep -Eqi '^[[:space:]]*PrivateKey[[:space:]]*=[[:space:]]*[^[:space:]]' "$WCONF" || fail profile_incomplete

create_wg_iface() {
  if [ "$BACKEND" = "userspace" ] && command -v amneziawg-go >/dev/null 2>&1; then
    amneziawg-go "$IF" >/dev/null 2>&1 && return 0
  fi
  ip link add dev "$IF" type amneziawg 2>/dev/null && return 0
  ip link add dev "$IF" type wireguard 2>/dev/null && return 0
  if command -v amneziawg-go >/dev/null 2>&1; then
    amneziawg-go "$IF" >/dev/null 2>&1 && return 0
  fi
  return 1
}
strip_conf() {
  out_file=$1
  q=awg-quick
  command -v "$q" >/dev/null 2>&1 || q=wg-quick
  if command -v "$q" >/dev/null 2>&1 \
     && "$q" strip "$WCONF" > "$out_file" 2>/dev/null \
     && [ -s "$out_file" ]; then
    return 0
  fi
  # Older/minimal containers without awg-quick still get a wg-setconf-safe
  # profile: drop quick-only keys, never copy the file into the profile dir.
  awk '
    /^[[:space:]]*\[/ { section=tolower($0); print; next }
    {
      line=$0
      key=line
      sub(/[[:space:]]*=.*/, "", key)
      key=tolower(key)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", key)
      if (section ~ /^\[interface\]/ \
          && key ~ /^(address|dns|mtu|table|preup|postup|predown|postdown|saveconfig)$/) next
      print line
    }' "$WCONF" > "$out_file" || return 1
  [ -s "$out_file" ]
}
set_conf() {
  w=awg
  command -v "$w" >/dev/null 2>&1 || w=wg
  command -v "$w" >/dev/null 2>&1 || return 1
  strip_conf "$WORK/stripped.conf" || return 1
  "$w" setconf "$IF" "$WORK/stripped.conf" >/dev/null 2>&1
}
_rule_lines_for_table() {
  ip -4 rule show 2>/dev/null | awk -v t="$1" '$0 ~ ("lookup " t "($| )")'
}
_pref_of_rule() {
  printf '%s\n' "$1" | awk '{gsub(/:$/,"",$1); print $1}' | head -1
}
_pref_valid() {
  case "$1" in ''|*[!0-9]*) return 1 ;; esac
  [ "$1" -ge __PREF_FIRST__ ] && [ "$1" -le __PREF_LAST__ ]
}
_pref_in_use() {
  ip -4 rule show 2>/dev/null | grep -q "^$1:"
}
_pick_pref() {
  excl=$1
  for p in __PREF_CLIENT__ __PREF_PROBE__ __PREF_FIRST__ 202 203 204 205 206 207; do
    [ "$p" = "$excl" ] && continue
    _pref_in_use "$p" || { echo "$p"; return 0; }
  done
  return 1
}
_sr_routes() {
  ip -4 route show table "$TABLE" 2>/dev/null | awk -v ifc="$IF" '$1!="default" && $2=="dev" && $3==ifc {p=$1; if(p !~ "/") p=p "/32"; print p}' | LC_ALL=C sort -u
}

HAVE211=0
HAVE212=0
P211=""
P212=""
LINES211=$(_rule_lines_for_table "$TABLE")
COUNT211=$(printf '%s\n' "$LINES211" | awk 'NF{n++} END{print n+0}')
[ "$COUNT211" -eq "$(_owned_rule_preferences "$TABLE" | wc -l)" ] || fail table_in_use
LINE211=$(printf '%s\n' "$LINES211" | head -1)
if [ "$COUNT211" -eq 1 ] && [ -n "$LINE211" ]; then
  P211=$(_pref_of_rule "$LINE211")
  if _pref_valid "$P211" && printf '%s\n' "$LINE211" | grep -Fq "iif $CLIENT_IF" \
     && printf '%s\n' "$LINE211" | grep -Fq "from $SUBNET" \
     && printf '%s\n' "$LINE211" | grep -Fq "lookup $TABLE" \
     && ! printf '%s\n' "$LINE211" | grep -Fq '[detached]'; then
    HAVE211=1
  else
    P211=""
  fi
fi
LINES212=$(_rule_lines_for_table "$PROBE_TABLE")
COUNT212=$(printf '%s\n' "$LINES212" | awk 'NF{n++} END{print n+0}')
[ "$COUNT212" -eq "$(_owned_rule_preferences "$PROBE_TABLE" | wc -l)" ] || fail probe_table_in_use
LINE212=$(printf '%s\n' "$LINES212" | head -1)
if [ "$COUNT212" -eq 1 ] && [ -n "$LINE212" ]; then
  P212=$(_pref_of_rule "$LINE212")
  if _pref_valid "$P212" && printf '%s\n' "$LINE212" | grep -Fq "oif $IF" \
     && printf '%s\n' "$LINE212" | grep -Fq "lookup $PROBE_TABLE" \
     && ! printf '%s\n' "$LINE212" | grep -Fq '[detached]'; then
    HAVE212=1
  else
    P212=""
  fi
fi
if [ "$HAVE211" != 1 ]; then
  _del_table_rules "$TABLE" || true
  P211=$(_pick_pref "$P212") || fail no_rule_slot
fi
if [ "$HAVE212" != 1 ]; then
  _del_table_rules "$PROBE_TABLE" || true
  P212=$(_pick_pref "$P211") || fail no_rule_slot
fi

_sr_routes > "$WORK/lkg.cidr" || fail lkg_failed
BAD_ROUTES=$(ip -4 route show table "$TABLE" 2>/dev/null | awk -v ifc="$IF" '
  $1=="default" || $1=="blackhole" || $1=="unreachable" || $1=="prohibit" \
  || $2!="dev" || $3!=ifc {n++}
  END {print n+0}')
[ "${BAD_ROUTES:-0}" -eq 0 ] || fail table_in_use
BAD_PROBE=$(ip -4 route show table "$PROBE_TABLE" 2>/dev/null | awk -v ifc="$IF" '
  $1!="default" || $2!="dev" || $3!=ifc {n++}
  END {print n+0}')
[ "${BAD_PROBE:-0}" -eq 0 ] || fail probe_table_in_use

IF_REUSED=0
if ip link show "$IF" >/dev/null 2>&1; then
  if ip -4 -o addr show dev "$IF" 2>/dev/null \
     | awk '{print $4}' | cut -d/ -f1 | grep -Fqx "$WIP"; then
    IF_REUSED=1
  fi
fi
CONF_HASH=""
if command -v sha256sum >/dev/null 2>&1; then
  CONF_HASH=$(sha256sum "$WCONF" 2>/dev/null | awk '{print $1}')
fi
REGISTERED=""
[ -f "$PMARK" ] && REGISTERED=$(head -n 1 "$PMARK" 2>/dev/null | tr -d '[:space:]')
TOUCHED=1
if [ "$IF_REUSED" = 1 ]; then
  ip link set dev "$IF" mtu __MTU__ up 2>/dev/null || fail link_up_failed
  if [ -z "$CONF_HASH" ] || [ ! -s "$PMARK" ] || [ "$REGISTERED" != "$CONF_HASH" ]; then
    set_conf || fail setconf_failed
  fi
else
  ip link del "$IF" 2>/dev/null || true
  create_wg_iface || fail link_create_failed
  if ! ip link set dev "$IF" alias "$ALIAS"; then
    ip link del dev "$IF" 2>/dev/null || true
    fail link_alias_failed
  fi
  ip link set dev "$IF" mtu __MTU__ up 2>/dev/null || fail link_mtu_failed
  ip -4 addr add "$WADDR" dev "$IF" 2>/dev/null || fail addr_failed
  set_conf || fail setconf_failed
fi
printf '%s\n%s %s\n' "$CONF_HASH" "$CLIENT_IF" "$SUBNET" > "$WORK/profile.sha256" \
  && mv "$WORK/profile.sha256" "$PMARK" || fail profile_state_failed

sysctl -w "net.ipv4.conf.${IF}.rp_filter=2" >/dev/null 2>&1 || true
sysctl -w "net.ipv4.conf.${IF}.ignore_routes_with_linkdown=1" >/dev/null 2>&1 || true
if [ "$WANT_COUNT" -gt 0 ]; then
  x_ipt_add filter FORWARD -i "$CLIENT_IF" -o "$IF" -s "$SUBNET" -m comment --comment "$ALIAS" -j ACCEPT || fail forward_rule_failed
  x_ipt_add nat POSTROUTING -s "$SUBNET" -o "$IF" -m comment --comment "$ALIAS" -j MASQUERADE || fail nat_rule_failed
  x_ipt_add mangle FORWARD -o "$IF" -p tcp --tcp-flags SYN,RST SYN -m comment --comment "$ALIAS" -j TCPMSS --clamp-mss-to-pmtu || fail mss_out_rule_failed
  x_ipt_add mangle FORWARD -i "$IF" -p tcp --tcp-flags SYN,RST SYN -m comment --comment "$ALIAS" -j TCPMSS --clamp-mss-to-pmtu || fail mss_in_rule_failed
else
  _own_ipt delete || fail cleanup_failed
fi

if [ "$HAVE212" != 1 ]; then
  ip -4 rule add pref "$P212" oif "$IF" lookup "$PROBE_TABLE" || fail probe_rule_failed
fi
ip -4 route replace default dev "$IF" metric 100 table "$PROBE_TABLE" || fail probe_route_failed
PROBE_RULE=$(printf '%s\n' "$(_rule_lines_for_table "$PROBE_TABLE")" \
  | awk -v p="$P212" 'index($0, p ":")==1' | head -1)
[ -n "$PROBE_RULE" ] || fail probe_rule_missing
printf '%s\n' "$PROBE_RULE" | grep -Fq "oif $IF" || fail probe_rule_missing
printf '%s\n' "$PROBE_RULE" | grep -Fq "lookup $PROBE_TABLE" || fail probe_rule_missing
ip -4 route show table "$PROBE_TABLE" 2>/dev/null \
  | grep -q "^default dev $IF" || fail probe_route_missing

command -v curl >/dev/null 2>&1 || fail curl_missing
EGRESS=""
try=0
while [ "$try" -lt 3 ]; do
  for u in $PROBES; do
    R=$(curl -q -4 -fsS --noproxy '*' --connect-timeout __PROBE_CONNECT__ --max-time __PROBE_MAX__ --interface "$IF" "$u" 2>/dev/null)
    rc=$?
    R=$(printf '%s' "$R" | tr -d '[:space:]')
    if [ "$rc" -eq 0 ] && is_public_v4 "$R"; then
      EGRESS="$R"
      break
    fi
  done
  [ -n "$EGRESS" ] && break
  try=$((try + 1))
  [ "$try" -lt 3 ] && sleep 1
done
[ -n "$EGRESS" ] || fail egress_probe_failed

if [ "$WANT_COUNT" -gt 0 ]; then
  awk -v ifc="$IF" -v tbl="$TABLE" 'NF{print "route replace "$1" dev "ifc" table "tbl}' "$WORK/want.cidr" > "$WORK/add.batch" || fail batch_failed
  ip -4 -batch "$WORK/add.batch" 2>/dev/null || fail route_apply_failed
  _sr_routes > "$WORK/current.cidr" || fail current_failed
  comm -23 "$WORK/current.cidr" "$WORK/want.cidr" > "$WORK/stale.cidr" 2>/dev/null || true
  if [ -s "$WORK/stale.cidr" ]; then
    awk -v ifc="$IF" -v tbl="$TABLE" 'NF{print "route del "$1" dev "ifc" table "tbl}' "$WORK/stale.cidr" > "$WORK/del.batch" || fail batch_failed
    ip -4 -batch "$WORK/del.batch" 2>/dev/null || fail route_delete_failed
  fi
  _sr_routes > "$WORK/current.cidr" || fail verify_failed
  if [ -n "$(comm -23 "$WORK/want.cidr" "$WORK/current.cidr" 2>/dev/null)" ] \
     || [ -n "$(comm -13 "$WORK/want.cidr" "$WORK/current.cidr" 2>/dev/null)" ]; then
    fail route_verify_failed
  fi
else
  while read -r pfx; do
    [ -n "$pfx" ] && ip -4 route del "$pfx" dev "$IF" table "$TABLE" 2>/dev/null || true
  done < "$WORK/lkg.cidr"
  _del_table_rules "$TABLE" || true
  HAVE211=0
fi
BAD_AFTER=$(ip -4 route show table "$TABLE" 2>/dev/null | awk -v ifc="$IF" '
  $1=="default" || $1=="blackhole" || $1=="unreachable" || $1=="prohibit" \
  || $2!="dev" || $3!=ifc {n++}
  END {print n+0}')
[ "${BAD_AFTER:-0}" -eq 0 ] || fail table_unsafe
if [ "$WANT_COUNT" -gt 0 ] && [ "$HAVE211" != 1 ]; then
  check_prereqs
  ip -4 rule add pref "$P211" from "$SUBNET" iif "$CLIENT_IF" lookup "$TABLE" || fail client_rule_failed
fi
if [ "$WANT_COUNT" -gt 0 ]; then
  _pref_valid "$P211" || fail client_rule_missing
  CLIENT_RULE=$(printf '%s\n' "$(_rule_lines_for_table "$TABLE")" \
    | awk -v p="$P211" 'index($0, p ":")==1' | head -1)
  [ -n "$CLIENT_RULE" ] || fail client_rule_missing
  printf '%s\n' "$CLIENT_RULE" | grep -Fq "from $SUBNET" || fail client_rule_missing
  printf '%s\n' "$CLIENT_RULE" | grep -Fq "iif $CLIENT_IF" || fail client_rule_missing
  printf '%s\n' "$CLIENT_RULE" | grep -Fq "lookup $TABLE" || fail client_rule_missing
fi

if [ "$IF_REUSED" = 0 ]; then
  cat "$WORK/lkg.cidr" "$WORK/want.cidr" 2>/dev/null | LC_ALL=C sort -u > "$WORK/changed.cidr" || true
else
  comm -23 "$WORK/lkg.cidr" "$WORK/want.cidr" > "$WORK/changed.cidr" 2>/dev/null || true
  comm -13 "$WORK/lkg.cidr" "$WORK/want.cidr" >> "$WORK/changed.cidr" 2>/dev/null || true
  LC_ALL=C sort -u "$WORK/changed.cidr" -o "$WORK/changed.cidr" 2>/dev/null || true
fi
if [ -s "$WORK/changed.cidr" ]; then
  if command -v conntrack >/dev/null 2>&1; then
    while read -r pfx; do
      [ -n "$pfx" ] && conntrack -D -s "$SUBNET" -d "$pfx" >/dev/null 2>&1 || true
    done < "$WORK/changed.cidr"
  else
    echo "SRWARP_WARN=conntrack_missing"
  fi
fi

# Re-check after the external probe: a full-WARP link may have appeared while
# this apply was running. Failure rolls back only our selective layer.
check_prereqs
echo "SRWARP_OK=1"
echo "SRWARP_EGRESS=$EGRESS"
echo "SRWARP_REUSED=$IF_REUSED"
echo "SRWARP_ROUTES=$WANT_COUNT"
exit 0
'''
    replacements = {
        '__LOCK__': shlex.quote(SRWARP_LOCK),
        '__PUBLIC_IPV4_SH__': _PUBLIC_IPV4_SH,
        '__IF__': shlex.quote(SRWARP_IF),
        '__ALIAS__': shlex.quote(SRWARP_ALIAS),
        '__CLIENT_IF__': shlex.quote(client_iface),
        '__SUBNET__': shlex.quote(subnet),
        '__TABLE__': str(int(SRWARP_TABLE)),
        '__PROBE_TABLE__': str(int(SRWARP_PROBE_TABLE)),
        '__WCONF__': shlex.quote(wconf),
        '__EXIT_CONF__': shlex.quote(exit_conf),
        '__FULL_MARKER__': shlex.quote(marker),
        '__PMARK__': shlex.quote(SRWARP_PROFILE_MARKER),
        '__BACKEND__': shlex.quote(backend),
        '__PROBES__': probe_urls,
        '__IPT_HELPERS__': _IPT_HELPERS,
        '__CLEAR_FUNCTIONS__': _CLEAR_FUNCTIONS,
        '__WANT_LINES__': want_lines,
        '__MTU__': str(SRWARP_IFACE_MTU),
        '__PREF_FIRST__': str(SRWARP_PREF_FIRST),
        '__PREF_LAST__': str(SRWARP_PREF_LAST),
        '__PREF_CLIENT__': str(SRWARP_PREF_CLIENT),
        '__PREF_PROBE__': str(SRWARP_PREF_PROBE),
        '__PROBE_CONNECT__': str(SRWARP_PROBE_CONNECT_TIMEOUT),
        '__PROBE_MAX__': str(SRWARP_PROBE_MAX_TIME),
    }
    for key, value in replacements.items():
        template = template.replace(key, value)
    return template


def build_apply_script(protocol, config_path, client_iface, subnet, cidrs,
                       *, backend='down', probe=False, profile_path=None):
    """Pure generator for the transactional activation script."""
    return _build_apply_script(
        protocol, config_path, client_iface, subnet, cidrs,
        backend=backend, probe=probe, profile_path=profile_path)


def build_sample_script(domains, interface=SRWARP_IF):
    """Read-only probe of direct-vs-WARP HTTPS for already-normalized domains."""
    interface = _assert_script_value('interface', interface, _SAFE_IFACE_RE)
    clean = normalize_domains(domains)
    domain_lines = ''.join(f'{d}\n' for d in clean)
    template = r'''
# smartroute-warp: sample
set -u
IF=__IF__
PROBE_TABLE=__PROBE_TABLE__
DEADLINE=$(( $(date +%s) + __DEADLINE__ ))
if ! ip link show "$IF" >/dev/null 2>&1; then exit 0; fi
if ! ip -4 route show table "$PROBE_TABLE" 2>/dev/null | grep -q "^default dev $IF"; then exit 0; fi
if ! ip -4 rule show 2>/dev/null \
     | grep -Eq "oif $IF.*lookup $PROBE_TABLE|lookup $PROBE_TABLE.*oif $IF"; then
  exit 0
fi
command -v curl >/dev/null 2>&1 || exit 0

__PUBLIC_IPV4_SH__
resolve_a() {
  d=$1
  out=""
  if command -v getent >/dev/null 2>&1; then
    out=$(getent ahostsv4 "$d" 2>/dev/null | awk '{print $1}' \
      | grep -E '^([0-9]{1,3}\.){3}[0-9]{1,3}$' \
      | awk '!seen[$0]++' | head -n __MAX_A__)
  fi
  if [ -z "$out" ] && command -v dig >/dev/null 2>&1; then
    out=$(dig +short +time=2 +tries=1 A "$d" 2>/dev/null \
      | grep -E '^([0-9]{1,3}\.){3}[0-9]{1,3}$' \
      | awk '!seen[$0]++' | head -n __MAX_A__)
  fi
  if [ -z "$out" ] && command -v nslookup >/dev/null 2>&1; then
    out=$(nslookup "$d" 2>/dev/null | awk '/^Name:/{on=1; next} on {print}' \
      | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' \
      | awk '!seen[$0]++' | head -n __MAX_A__)
  fi
  printf '%s\n' "$out" | awk 'NF'
}
while IFS= read -r d; do
  [ -n "$d" ] || continue
  [ "$(date +%s)" -lt "$DEADLINE" ] || exit 0
  ips=$(resolve_a "$d")
  [ -n "$ips" ] || continue
  count=0
  for ip in $ips; do
    [ "$count" -lt __MAX_A__ ] || break
    count=$((count + 1))
    is_public_v4 "$ip" || continue
    [ "$(date +%s)" -lt "$DEADLINE" ] || exit 0
    DINFO=$(curl -q -4 -sS -o /dev/null -w '%{http_code} %{time_appconnect}' \
      --noproxy '*' --connect-timeout __CONNECT__ --max-time __DIRECT_MAX__ \
      --proto '=https' --max-redirs 0 --resolve "$d:443:$ip" "https://$d/" 2>/dev/null)
    DRC=$?
    if [ "$DRC" -eq 0 ]; then continue; fi
    case "$DRC" in 6|7|28|35|52|55|56) ;; *) continue ;; esac
    DCODE=${DINFO%% *}
    DAPPCONN=${DINFO##* }
    case "$DCODE" in ''|'000') ;; *) continue ;; esac
    # A timeout/abort after a successful TLS handshake is not a direct-TLS failure.
    printf '%s\n' "$DAPPCONN" | grep -Eq '^0(\.0+)?$' || continue
    [ "$(date +%s)" -lt "$DEADLINE" ] || exit 0
    WCODE=$(curl -q -4 -sS -o /dev/null -w '%{http_code}' \
      --noproxy '*' --connect-timeout __CONNECT__ --max-time __WARP_MAX__ \
      --proto '=https' --max-redirs 0 --interface "$IF" --resolve "$d:443:$ip" \
      "https://$d/" 2>/dev/null)
    WRC=$?
    if [ "$WRC" -eq 0 ]; then
      case "$WCODE" in 2[0-9][0-9]) printf 'SAMPLE %s %s\n' "$d" "$ip" ;; esac
    fi
  done
done <<'__SRWARP_DOMAINS__'
__DOMAIN_LINES____SRWARP_DOMAINS__
'''
    replacements = {
        '__IF__': shlex.quote(interface),
        '__PROBE_TABLE__': str(int(SRWARP_PROBE_TABLE)),
        '__DEADLINE__': str(int(SRWARP_SAMPLE_DEADLINE)),
        '__MAX_A__': str(int(SRWARP_SAMPLE_MAX_A)),
        '__CONNECT__': str(SRWARP_SAMPLE_CONNECT_TIMEOUT),
        '__DIRECT_MAX__': str(SRWARP_SAMPLE_DIRECT_MAX_TIME),
        '__WARP_MAX__': str(SRWARP_SAMPLE_WARP_MAX_TIME),
        '__PUBLIC_IPV4_SH__': _PUBLIC_IPV4_SH,
        '__DOMAIN_LINES__': domain_lines,
    }
    for key, value in replacements.items():
        template = template.replace(key, value)
    return template


def parse_sample_output(text, allowed_domains):
    """Accept only tested/validated pairs; ignore every other output line."""
    allowed = set(normalize_domains(allowed_domains))
    seen = set()
    counts = {}
    result = []
    for line in str(text or '').splitlines():
        parts = line.strip().split()
        if len(parts) != 3 or parts[0] != 'SAMPLE':
            continue
        domain, ip = parts[1], parts[2]
        if domain not in allowed or normalize_domain(domain) != domain:
            continue
        if not is_public_ipv4(ip):
            continue
        if counts.get(domain, 0) >= SRWARP_SAMPLE_MAX_A:
            continue
        pair = (domain, ip)
        if pair in seen:
            continue
        seen.add(pair)
        counts[domain] = counts.get(domain, 0) + 1
        result.append(pair)
        if len(result) >= SRWARP_SAMPLE_MAX_DOMAINS * SRWARP_SAMPLE_MAX_A:
            break
    return result


class SmartRouteWarpManager:
    """Selective IPv4 WARP layer bound to one already connected AWGManager."""

    def __init__(self, awg):
        self.awg = awg
        self.ssh = getattr(awg, 'ssh', None)

    # ----- private plumbing -----

    def _container(self, protocol):
        container = self.awg._container_name(protocol)
        if not isinstance(container, str) or not container.strip():
            raise RuntimeError('container name is unavailable')
        return container

    def _context(self, protocol):
        container = self._container(protocol)
        config_path = ''
        resolver = getattr(self.awg, '_resolve_config_path', None)
        if callable(resolver):
            try:
                config_path = resolver(protocol)
            except Exception:
                config_path = ''
        if not config_path:
            try:
                config_path = self.awg._config_path(protocol)
            except Exception:
                config_path = ''
        if not isinstance(config_path, str) or not _SAFE_PATH_RE.fullmatch(config_path):
            config_path = '/opt/amnezia/awg/awg0.conf'
        client_iface = os.path.splitext(os.path.basename(config_path))[0] or 'awg0'
        if not _SAFE_IFACE_RE.fullmatch(client_iface):
            raise ValueError('unsafe client interface name')
        return container, config_path, client_iface

    def _exec(self, container, script, timeout=90):
        if self.ssh is None:
            raise RuntimeError('AWGManager has no SSH transport')
        command = (f'docker exec -i {shlex.quote(container)} '
                   f'bash -c {shlex.quote(script)}')
        return self.ssh.run_sudo_command(command, timeout=timeout)

    def _inspect(self, protocol, container, config_path, client_iface,
                  profile_path=None):
        script = build_inspect_script(
            protocol, config_path, client_iface, profile_path=profile_path)
        out, err, code = self._exec(container, script, timeout=45)
        if code != 0:
            raise RuntimeError((err or out or f'SSH exit code {code}').strip())
        return parse_inspect_output(out)

    @staticmethod
    def _parse_markers(text):
        out = {}
        for line in str(text or '').splitlines():
            line = line.strip()
            if line.startswith('SRWARP_') and '=' in line:
                key, _, value = line.partition('=')
                out[key[len('SRWARP_'):]] = value.strip()
        return out

    def _empty(self, profile=False, *, cleanup_failed=False):
        result = {'profile': bool(profile), 'healthy': False, 'active': []}
        if cleanup_failed:
            result['cleanup_failed'] = True
        return result

    # ----- public contract -----

    def _clear(self, protocol, *, remove_profile=False):
        if not _protocol_supported(protocol):
            return False
        try:
            container = self._container(protocol)
            client_iface = ''
            try:
                _container, config_path, client_iface = self._context(protocol)
                client_iface = client_iface if _SAFE_IFACE_RE.fullmatch(client_iface) else ''
            except Exception:
                # The saved context marker in /tmp is authoritative when the
                # legacy config path cannot be resolved after a restore.
                client_iface = ''
            script = build_clear_script(
                client_iface=client_iface, remove_profile=remove_profile,
                protocol=protocol if remove_profile else '')
            out, err, code = self._exec(container, script, timeout=60)
            markers = self._parse_markers(out)
            if code != 0 or markers.get('CLEARED') != '1':
                logger.warning("smartroute-warp clear failed for %s: %s",
                               protocol, (err or out or code))
                return False
            return True
        except Exception as exc:
            logger.warning("smartroute-warp clear failed for %s: %s", protocol, exc)
            return False

    def clear(self, protocol):
        """Remove ONLY srwarp0/rules/tables owned by this module, idempotently."""
        return self._clear(protocol)

    def remove_profile(self, protocol):
        """Clear the layer and remove the WARP profile in one locked transaction."""
        return self._clear(protocol, remove_profile=True)

    def sync(self, protocol, cidrs, direct_dns, *, probe=False,
              profile_path=None):
        """Apply approved IPv4 prefixes after Smart Route throws.

        Returns ``{'profile': bool, 'healthy': bool, 'active': list[str]}``.
        Any profile/state/activation/probe failure tears down only this
        module's layer and preserves Smart Route table 200 and exit0. The
        optional ``cleanup_failed`` flag says the teardown could not be
        verified, so the caller must not show an authoritative empty list.
        """
        if not _protocol_supported(protocol):
            return self._empty(False)
        try:
            norm = normalize_warp_cidrs(cidrs, direct_dns=direct_dns)
        except ValueError as exc:
            logger.warning("smartroute-warp invalid input for %s: %s", protocol, exc)
            return self._empty(False, cleanup_failed=not self.clear(protocol))
        try:
            container, config_path, client_iface = self._context(protocol)
            info = self._inspect(protocol, container, config_path, client_iface,
                                  profile_path=profile_path)
        except Exception as exc:
            logger.warning("smartroute-warp inspect failed for %s: %s", protocol, exc)
            return self._empty(False, cleanup_failed=not self.clear(protocol))

        profile = bool(info.get('profile'))
        subnet = _parse_subnet(info.get('subnet_raw'))
        state_ok = (
            profile and bool(info.get('exit_conf'))
            and int(info.get('throws') or 0) > 0
            and bool(info.get('smart_rule'))
            and not bool(info.get('smart_disabled'))
            and not bool(info.get('full_warp'))
            and bool(subnet)
            and info.get('backend') in ('kernel', 'userspace')
        )
        if (not norm and not probe) or not state_ok:
            return self._empty(profile, cleanup_failed=not self.clear(protocol))

        try:
            script = build_apply_script(
                protocol, config_path, client_iface, subnet, norm,
                backend=info.get('backend') or 'down', probe=probe,
                profile_path=profile_path)
            out, err, code = self._exec(container, script, timeout=120)
            markers = self._parse_markers(out)
            egress = markers.get('EGRESS', '')
            if (code != 0 or markers.get('OK') != '1'
                    or not is_public_ipv4(egress)):
                raise RuntimeError((err or out or
                                    f'activation failed (SSH exit code {code})').strip())
        except Exception as exc:
            logger.warning("smartroute-warp sync failed for %s: %s", protocol, exc)
            return self._empty(profile, cleanup_failed=not self.clear(protocol))
        return {
            'profile': True,
            'healthy': True,
            'active': list(norm),
        }

    def sample(self, protocol, domains):
        """Return (domain, verified public IPv4) pairs for direct-fail/WARP-2xx."""
        if not _protocol_supported(protocol):
            return []
        clean = normalize_domains(domains)
        if not clean:
            return []
        try:
            container = self._container(protocol)
            script = build_sample_script(clean)
            out, _err, code = self._exec(container, script, timeout=90)
            if code != 0:
                return []
            return parse_sample_output(out, clean)
        except Exception as exc:
            logger.warning("smartroute-warp sample failed for %s: %s", protocol, exc)
            return []
