"""Smart Route: split egress for exit-linked instances by destination country.

Host-level marketplace app. The host side is a prefix list
(/etc/smartroute/ru_v4.cidr + ru_v6.cidr) refreshed hourly by a systemd
timer from a prioritized source list with fallback and a <N guard. The
routing side lives INSIDE the AWG container netns (same place the exit
table lives): RU prefixes are loaded into the exit table as throw routes
BEFORE the default dev exit0, so a lookup that hits a throw aborts that
table and falls through to the main table - the traffic leaves directly
via eth0. Kill-switch semantics are unchanged: RU goes direct always,
non-RU is still blackholed when the link is down.

Coexistence with amnezia-blocker/rkn-extra-block: this module only touches
ip rule/route table 200 (per-container netns) and its own SMARTR_ACCT
mangle chain - never FORWARD/OUTPUT, never ipset. Blocker chains sit at
FORWARD position 1 and keep filtering both paths regardless.
"""

import ipaddress
import json
import re
import shlex
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

# Host-side layout (all panel-managed, no docker on the host side)
SMARTR_DIR = '/etc/smartroute'
SMARTR_BIN = '/usr/local/sbin/smartroute-update.sh'
SMARTR_V4 = f'{SMARTR_DIR}/ru_v4.cidr'
SMARTR_V6 = f'{SMARTR_DIR}/ru_v6.cidr'
SMARTR_ASN = f'{SMARTR_DIR}/asn_v4.cidr'
SMARTR_ASN_DIR = f'{SMARTR_DIR}/asn.d'
SMARTR_OWN = f'{SMARTR_DIR}/own.cidr'
SMARTR_EXIT = f'{SMARTR_DIR}/exit.cidr'
SMARTR_MERGED = f'{SMARTR_DIR}/merged_v4.cidr'
SMARTR_FORCED = f'{SMARTR_DIR}/forced_exit_v4.cidr'
SMARTR_STATUS = f'{SMARTR_DIR}/status.json'
SMARTR_SOURCES_DIR = f'{SMARTR_DIR}/sources'
SMARTR_SOURCE_STATUS = f'{SMARTR_SOURCES_DIR}/source-status.json'
SMARTR_AGG_PY = f'{SMARTR_DIR}/aggregate.py'
SMARTR_AGG_BIN = '/usr/local/sbin/smartroute-update-aggregate.sh'
SMARTR_AGG_SERVICE_UNIT = '/etc/systemd/system/smartroute-aggregate.service'
SMARTR_AGG_TIMER_UNIT = '/etc/systemd/system/smartroute-aggregate.timer'
SMARTR_INSTANCES = f'{SMARTR_DIR}/instances'
SMARTR_MIN_PREFIXES = 1000
# Bumped whenever the generated host payload changes shape; ensure_updater()
# compares this exact marker, so a new ASNS list only reaches installed hosts
# after the version moves (v9: the updater now renders all 155 curated ASNs;
# v10: status.json always ends with a newline and a successful --apply-only
# refreshes counts and clears a stale apply error; v11: two optional
# IPv4/IPv6-mixed sources and plugin parameters exposed to the panel).
SMARTR_SCRIPT_VERSION = 11
# Автоматический список не должен незаметно потерять заметную часть адресов.
SMARTR_MIN_COVERAGE = 0.95

# BusyBox flock (for example on host-a) supports -n/-x/-u/-s but not -w. Keep the
# host-side wait bounded without relying on util-linux-only options or seq.
HOST_FLOCK_WAIT_FN = """\
_smartroute_flock_wait() {
  _tries=0
  while [ "$_tries" -lt 120 ]; do
    if flock -n 9; then
      return 0
    fi
    _tries=$((_tries + 1))
    if [ "$_tries" -ge 120 ]; then
      return 1
    fi
    sleep 1
  done
  return 1
}
"""

# The same BusyBox-safe wait for the container netns. Keep the previous
# 60-second bound, but express it as 60 non-blocking attempts.
CONTAINER_FLOCK_WAIT_FN = """\
_smartroute_flock_wait() {
  _tries=0
  while [ "$_tries" -lt 60 ]; do
    if flock -n 9; then
      return 0
    fi
    _tries=$((_tries + 1))
    if [ "$_tries" -ge 60 ]; then
      return 1
    fi
    sleep 1
  done
  return 1
}
"""

# Российские провайдеры, чьи сети могут быть оформлены на иностранную
# головную аллокацию RIPE. Объединяем их анонсы с country=RU, а не выбираем
# один источник: иначе часть российских сетей уходит через выходную ноду.
RU_PROVIDER_ASNS = {
    49505: 'Selectel',
    50340: 'Selectel MSK',
    9123: 'Timeweb',
    197695: 'REG.RU',
    198610: 'Beget',
    13238: 'Yandex',
    200350: 'Yandex Cloud',
    47541: 'VK',
    12389: 'Rostelecom',
    8359: 'MTS',
    31133: 'MegaFon',
    3216: 'Beeline',
    42610: 'ER-Telecom',
}

# Проверка реального решения ядра, а не только числа маршрутов.
ROUTE_CANARIES = ('77.88.8.8', '95.213.144.1', '45.196.110.1')

# Единый реестр источников базы RU. Роль `prefixes` участвует в union,
# `metadata` даёт только описания ASN (RIPE aut-num), `manual` читается с
# хоста (own.cidr / exit.cidr) и никогда не скачивается. `required` означает,
# что без этого источника и без его LKG сборка обязана провалиться (fail-closed).
REGISTRY_SOURCES = (
    {
        'name': 'ripe-delegated',
        'role': 'prefixes',
        'kind': 'ripe-delegated-v4',
        'required': True,
        'urls': ('https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-latest',),
    },
    {
        'name': 'ripe-country-ru',
        'role': 'prefixes',
        'kind': 'ripe-country-list',
        'required': False,
        'urls': ('https://stat.ripe.net/data/country-resource-list/data.json'
                 '?resource=RU&v4_format=prefix',),
    },
    {
        'name': 'ipverse-ru',
        'role': 'prefixes',
        'kind': 'cidr-lines',
        'required': False,
        'urls': (
            'https://raw.githubusercontent.com/ipverse/country-ip-blocks/master/'
            'country/ru/ipv4-aggregated.txt',
        ),
    },
    {
        'name': 'ipdeny-ru',
        'role': 'prefixes',
        'kind': 'cidr-lines',
        'required': False,
        'urls': ('https://www.ipdeny.com/ipblocks/data/aggregated/ru-aggregated.zone',),
    },
    {
        'name': 'geoip-sapics-ru',
        'role': 'prefixes',
        'kind': 'csv-country',
        'required': False,
        'urls': (
            'https://raw.githubusercontent.com/sapics/ip-location-db/main/'
            'dbip-country/dbip-country-ipv4.csv',
            'https://raw.githubusercontent.com/sapics/ip-location-db/main/'
            'geolite2-country/geolite2-country-ipv4.csv',
        ),
    },
    {
        'name': 'geoip-countrydb-ru',
        'role': 'prefixes',
        'kind': 'cidr-lines',
        'required': False,
        'urls': (
            'https://raw.githubusercontent.com/hydraponique/countrydb/main/'
            'output/dbip-country-ipv4/ru.lst',
            'https://raw.githubusercontent.com/hydraponique/countrydb/main/'
            'output/geo-whois-asn-country-ipv4/ru.lst',
        ),
    },
    {
        'name': 'ru-direct-full',
        'role': 'prefixes',
        'kind': 'cidr-lines',
        'required': False,
        'urls': ('https://raw.githubusercontent.com/kyoresuas/ru-direct/release/'
                 'ru-full.ipv4.txt',),
    },
    {
        'name': 'ru-direct-standard',
        'role': 'prefixes',
        'kind': 'cidr-lines',
        'required': False,
        'urls': ('https://raw.githubusercontent.com/kyoresuas/ru-direct/release/'
                 'ru-standard.ipv4.txt',),
    },
    {
        'name': 'ru-direct-lite',
        'role': 'prefixes',
        'kind': 'cidr-lines',
        'required': False,
        'urls': ('https://raw.githubusercontent.com/kyoresuas/ru-direct/release/'
                 'ru-lite.ipv4.txt',),
    },
    {
        'name': 'tolkonepiu-ru-ipranges',
        'role': 'prefixes',
        'kind': 'cidr-lines',
        'required': False,
        'urls': ('https://raw.githubusercontent.com/tolkonepiu/ru-ipranges/main/'
                 'ipv4-all-merged.txt',),
    },
    {
        # Mixed IPv4/IPv6 source (RU + BY); IPv6 lines are skipped.
        'name': 'mihomo-ru-direct',
        'role': 'prefixes',
        'kind': 'cidr-lines-mixed',
        'required': False,
        'urls': ('https://raw.githubusercontent.com/Davoyan/mihomo-rule-sets/main/'
                 'ip-for-ru/lists/ips-for-ru.lst',),
    },
    {
        # Mixed IPv4/IPv6 source (RU + BY); IPv6 lines are skipped.
        'name': 'roscomvpn-geoip-direct',
        'role': 'prefixes',
        'kind': 'cidr-lines-mixed',
        'required': False,
        'urls': ('https://raw.githubusercontent.com/hydraponique/roscomvpn-geoip/'
                 'release/text/direct.txt',),
    },
    {
        # Независимый BGP-источник: все announced-префиксы курируемых ASN.
        # Стримится построчно (таблица ~77 МБ), поэтому это единственный
        # bulk-источник с увеличенным timeout.
        'name': 'bgp-tools',
        'role': 'prefixes',
        'kind': 'bgp-tools',
        'required': False,
        'urls': ('https://bgp.tools/table.jsonl',),
    },
    {
        # RIPE inetnum через RDAP: точечная проверка префиксов, которые не
        # покрыты базой, с реальным CIDR-разбором startAddress/endAddress.
        # Полный ripe.db.inetnum.gz (224 МБ) для ночного прогона не годится.
        'name': 'rdap-inetnum',
        'role': 'prefixes',
        'kind': 'rdap-inetnum',
        'required': False,
        'probe_limit': 200,
        'min_probes': 20,
        'urls': ('https://rdap.db.ripe.net/ip/',),
    },
    {
        # RIPE aut-num удалён из скачивания: в объекте нет country, и он не
        # даёт префиксов. Описания RU-хостеров берутся из curated asns.json;
        # парсер parse_ripe_autnum оставлен только для совместимости/тестов
        # и в ночном registry не используется.
        'name': 'asn-announced',
        'role': 'prefixes',
        'kind': 'ripe-announced',
        'required': True,
        'urls': (),
    },
    {
        'name': 'manual-direct',
        'role': 'manual',
        'kind': 'local-cidr',
        'required': True,
        'path': SMARTR_OWN,
        'urls': (),
    },
    {
        'name': 'manual-exit',
        'role': 'manual',
        'kind': 'local-cidr',
        'required': True,
        'path': SMARTR_EXIT,
        'urls': (),
    },
)

# Ночная сборка: 02:00 MSK == 23:00 UTC. Без RandomizedDelaySec, чтобы
# владелец получал ровно 02:00, а не «около двух».
SMARTR_NIGHTLY_CALENDAR = '*-*-* 23:00:00 UTC'
SMARTR_AGG_VERSION = 5

# Plugin parameters shown in the panel: data-source projects and version
# history. Note/changelog strings are translation keys resolved by the UI.
SMARTR_PLUGIN_SOURCES = (
    {'id': 'ripe', 'name': 'RIPE NCC', 'url': 'https://www.ripe.net/',
     'note_key': 'smartroute_source_ripe'},
    {'id': 'ipdeny', 'name': 'ipdeny.com', 'url': 'https://www.ipdeny.com/',
     'note_key': 'smartroute_source_ipdeny'},
    {'id': 'ipverse', 'name': 'ipverse/country-ip-blocks',
     'url': 'https://github.com/ipverse/country-ip-blocks',
     'note_key': 'smartroute_source_ipverse'},
    {'id': 'herrbischoff', 'name': 'herrbischoff/country-ip-blocks',
     'url': 'https://github.com/herrbischoff/country-ip-blocks',
     'note_key': 'smartroute_source_herrbischoff'},
    {'id': 'sapics', 'name': 'sapics/ip-location-db',
     'url': 'https://github.com/sapics/ip-location-db',
     'note_key': 'smartroute_source_sapics'},
    {'id': 'countrydb', 'name': 'hydraponique/countrydb',
     'url': 'https://github.com/hydraponique/countrydb',
     'note_key': 'smartroute_source_countrydb'},
    {'id': 'kyoresuas', 'name': 'kyoresuas/ru-direct',
     'url': 'https://github.com/kyoresuas/ru-direct',
     'note_key': 'smartroute_source_kyoresuas'},
    {'id': 'tolkonepiu', 'name': 'tolkonepiu/ru-ipranges',
     'url': 'https://github.com/tolkonepiu/ru-ipranges',
     'note_key': 'smartroute_source_tolkonepiu'},
    {'id': 'davoyan', 'name': 'Davoyan/mihomo-rule-sets',
     'url': 'https://github.com/Davoyan/mihomo-rule-sets',
     'note_key': 'smartroute_source_davoyan'},
    {'id': 'roscomvpn', 'name': 'hydraponique/roscomvpn-geoip',
     'url': 'https://github.com/hydraponique/roscomvpn-geoip',
     'note_key': 'smartroute_source_roscomvpn'},
    {'id': 'bgp-tools', 'name': 'bgp.tools', 'url': 'https://bgp.tools/',
     'note_key': 'smartroute_source_bgp_tools'},
)

SMARTR_PLUGIN_CHANGELOG = (
    {'version': 11, 'aggregator_version': 5, 'date': '2027-01-02',
     'changes': ('smartroute_changelog_11_1', 'smartroute_changelog_11_2',
                 'smartroute_changelog_11_3')},
    {'version': 10, 'aggregator_version': 4, 'date': '2026-12-26',
     'changes': ('smartroute_changelog_10_1', 'smartroute_changelog_10_2')},
    {'version': 9, 'aggregator_version': 3, 'date': '2026-11-30',
     'changes': ('smartroute_changelog_9_1',)},
)


def plugin_params():
    """Plugin parameters for the panel: versions, data sources, changelog."""
    return {
        'name': 'Smart Route',
        'version': SMARTR_SCRIPT_VERSION,
        'aggregator_version': SMARTR_AGG_VERSION,
        'sources': [dict(row) for row in SMARTR_PLUGIN_SOURCES],
        'changelog': [
            {'version': row['version'],
             'aggregator_version': row['aggregator_version'],
             'date': row['date'], 'changes': list(row['changes'])}
            for row in SMARTR_PLUGIN_CHANGELOG
        ],
    }

_ASN_REGISTRY_PATH = (Path(__file__).resolve().parent.parent
                      / 'reports' / 'ru-hosting-150' / 'asns.json')


def load_asn_registry(path=None):
    """150 курируемых хостеров + базовые RU-провайдеры, без потери ASN.

    Файл ``reports/ru-hosting-150/asns.json`` — источник истины. Если его нет
    (установка панели без репозитория), остаётся встроенный RU_PROVIDER_ASNS:
    молча терять весь список нельзя.
    """
    rows = {}
    for asn, holder in RU_PROVIDER_ASNS.items():
        rows[int(asn)] = {'asn': int(asn), 'holder': holder, 'desc': ''}
    source = Path(path) if path else _ASN_REGISTRY_PATH
    try:
        data = json.loads(source.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        data = []
    if isinstance(data, list):
        for row in data:
            if not isinstance(row, dict):
                continue
            try:
                asn = int(row.get('asn'))
            except (TypeError, ValueError):
                continue
            if asn <= 0:
                continue
            rows.setdefault(asn, {
                'asn': asn,
                'holder': str(row.get('holder') or ''),
                'desc': str(row.get('desc') or ''),
            })
    return [rows[asn] for asn in sorted(rows)]

# A healthy hourly timer must have run within this window; two hours catches a
# single missed hour without flagging a normal jitter.
SMARTR_TIMER_STALE_SEC = 2 * 60 * 60

# Inside the container netns (mirrors managers.awg_manager EXIT_*)
SMARTR_TABLE = 200          # == awg_manager.EXIT_TABLE
SMARTR_EXIT_IF = 'exit0'    # == awg_manager.EXIT_IFACE
SMARTR_ACCT_CHAIN = 'SMARTR_ACCT'
SMARTR_ACCT_CHAIN_IN = f'{SMARTR_ACCT_CHAIN}_IN'

# Prioritized sources with fallback. RIPE delegated covers both families in
# one file and is parsed (start+count -> CIDR), the others are plain lists.
SOURCES_V4 = [
    'https://www.ipdeny.com/ipblocks/data/aggregated/ru-aggregated.zone',
    'https://raw.githubusercontent.com/herrbischoff/country-ip-blocks/master/ipv4/ru.cidr',
    'https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-latest',
]
SOURCES_V6 = [
    'https://www.ipdeny.com/ipv6/ipaddresses/aggregated/ru-aggregated.zone',
    'https://raw.githubusercontent.com/herrbischoff/country-ip-blocks/master/ipv6/ru.cidr',
    'https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-latest',
]

_CIDR_V4_RE = re.compile(r'^(\d{1,3}\.){3}\d{1,3}/\d{1,2}$')

# Formats of `iptables -t mangle -L SMARTR_ACCT[_IN] -vnx` data rows:
#   " 123 456 RETURN all -- * exit0 10.8.0.0/24 0.0.0.0/0"   (egress: out-iface)
#   " 123 456 RETURN all -- exit0 * 0.0.0.0/0 10.8.0.0/24"   (ingress: in-iface)
# fields[0]=pkts fields[1]=bytes fields[5]=in-iface fields[6]=out-iface
_ACCT_ROW_RE = re.compile(
    r'^\s*(\d+)\s+(\d+)\s+RETURN\s+\S+\s+\S+\s+(\S+)\s+(\S+)')


# ======================== Pure parsing helpers ========================

def parse_ripe_delegated(text, family='ipv4', country='RU'):
    """delegated-ripencc-latest -> sorted list of CIDR strings.

    Rows look like: ripencc|RU|ipv4|83.172.0.0|131072|20130912|allocated|...
    IPv4 start+count is folded to CIDRs via summarize_address_range.
    """
    nets = set()
    for line in (text or '').splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        parts = line.split('|')
        if len(parts) < 7 or parts[1] != country or parts[2] != family:
            continue
        if parts[6] not in ('allocated', 'assigned'):
            continue
        try:
            if family == 'ipv4':
                first = ipaddress.IPv4Address(parts[3])
                last = first + int(parts[4]) - 1
                nets.update(str(n) for n in ipaddress.summarize_address_range(first, last))
            else:
                nets.add(str(ipaddress.IPv6Network(f'{parts[3]}/{parts[4]}')))
        except (ValueError, IndexError):
            continue
    return sorted(nets)


def normalize_cidrs(lines, family='ipv4'):
    """Validate/normalize a list of CIDR strings: strict-parse, dedupe, sort.

    Raises ValueError on the first garbage line (used for own subnets input).
    """
    nets = set()
    for raw in lines:
        line = (raw or '').strip()
        if not line or line.startswith('#'):
            continue
        net = ipaddress.ip_network(line, strict=False)
        if (family == 'ipv4' and net.version != 4) or (family == 'ipv6' and net.version != 6):
            raise ValueError(f'{line}: expected an IPv{family[-1]} CIDR')
        nets.add(str(net))
    return sorted(nets, key=lambda c: (ipaddress.ip_network(c).version,
                                       int(ipaddress.ip_network(c).network_address),
                                       ipaddress.ip_network(c).prefixlen))


def _sorted_networks(networks):
    return sorted(networks, key=lambda n: (n.version, int(n.network_address), n.prefixlen))


def _as_strings(networks):
    return [str(n) for n in _sorted_networks(networks)]


def validate_custom_routes(direct=(), forced_exit=()):
    """Проверить два экспертных списка и вернуть их нормализованные копии.

    Широкие префиксы запрещены: одна опечатка не должна превратить весь
    интернет в direct/exit. Пересечения между списками запрещены полностью,
    включая вложенность: иначе один и тот же адрес получил бы два разных
    правила. Внутри одного списка пересечения безопасно схлопываются.
    """
    def prepare(lines, label):
        nets = []
        for line in normalize_cidrs(lines, family='ipv4'):
            net = ipaddress.ip_network(line)
            if net.prefixlen < 8:
                raise ValueError(f'{label}: {net}: префикс шире /8 запрещён')
            if net.is_multicast or net.is_unspecified:
                raise ValueError(f'{label}: {net}: недопустимая сеть')
            nets.append(net)
        return list(ipaddress.collapse_addresses(nets))

    direct_nets = prepare(direct, 'входная нода')
    exit_nets = prepare(forced_exit, 'выходная нода')
    for direct_net in direct_nets:
        for exit_net in exit_nets:
            if direct_net.overlaps(exit_net):
                raise ValueError(
                    f'конфликт: {direct_net} (входная) пересекается с '
                    f'{exit_net} (выходная)')
    return _as_strings(direct_nets), _as_strings(exit_nets)


def build_route_sets(base=(), direct=(), forced_exit=()):
    """Построить throw-маршруты и принудительные маршруты через exit0.

    forced_exit вырезается из объединения base+direct через address_exclude:
    оставшаяся российская адресация не теряется, а более конкретный маршрут
    ``<prefix> dev exit0`` выигрывает у throw для вырезанной части.
    """
    def parse(lines):
        nets = []
        for raw in lines:
            line = (raw or '').strip()
            if not line or line.startswith('#'):
                continue
            net = ipaddress.ip_network(line, strict=False)
            if net.version != 4:
                raise ValueError(f'{line}: expected an IPv4 CIDR')
            nets.append(net)
        return nets

    direct_nets = list(ipaddress.collapse_addresses(parse(base) + parse(direct)))
    exit_nets = list(ipaddress.collapse_addresses(parse(forced_exit)))
    for exit_net in exit_nets:
        remaining = []
        for net in direct_nets:
            if not net.overlaps(exit_net):
                remaining.append(net)
            elif net.subnet_of(exit_net):
                continue
            else:
                remaining.extend(net.address_exclude(exit_net))
        direct_nets = list(ipaddress.collapse_addresses(remaining))
    return _as_strings(direct_nets), _as_strings(exit_nets)


def route_address_count(lines):
    """Число адресов в списке CIDR; используется защитой от усадки списка."""
    return sum(ipaddress.ip_network(line.strip()).num_addresses
               for line in lines if line.strip() and not line.startswith('#'))


def parse_cidr_text(text):
    """Строгий разбор plain-CIDR списка: каждая непустая строка — IPv4 CIDR.

    Мусор и IPv6 отклоняют источник целиком (ТЗ §6.1), а не выкидываются
    молча: иначе подменённый/HTML-ответ выглядел бы как частичный успех.
    """
    nets = []
    for lineno, raw in enumerate((text or '').splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith('#') or line.startswith(';'):
            continue
        token = line.split()[0].rstrip(',')
        try:
            net = ipaddress.IPv4Network(token, strict=False)
        except (ipaddress.AddressValueError, ValueError) as exc:
            raise ValueError(f'line {lineno}: invalid IPv4 CIDR {token!r}') from exc
        nets.append(net)
    return nets


def parse_mixed_cidr_text(text):
    """Plain CIDR list that may mix IPv4 and IPv6; IPv4 entries are kept.

    IPv6 lines are skipped (the Smart Route base is IPv4-only). Any other
    non-CIDR line rejects the source, so an HTML error page is never mistaken
    for a partial success.
    """
    nets = []
    for lineno, raw in enumerate((text or '').splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith('#') or line.startswith(';'):
            continue
        token = line.split()[0].rstrip(',')
        try:
            net = ipaddress.ip_network(token, strict=False)
        except ValueError as exc:
            raise ValueError(f'line {lineno}: invalid CIDR {token!r}') from exc
        if net.version == 4:
            nets.append(net)
    return nets


def parse_country_resource_list(text):
    """RIPEstat country-resource-list -> IPv4 networks of the country."""
    doc = json.loads(text)
    resources = ((doc or {}).get('data') or {}).get('resources') or {}
    values = resources.get('ipv4') or []
    nets = []
    for value in values:
        if isinstance(value, dict):
            value = value.get('prefix') or value.get('cidr')
        if not value:
            continue
        nets.append(ipaddress.IPv4Network(str(value).strip(), strict=False))
    return nets


def parse_geoip_country(text, country='RU'):
    """GeoIP CSV/TSV (sapics, countrydb) -> IPv4 networks of one country.

    Поддерживаются оба распространённых формата строки: ``start,end,CC``
    (диапазон адресов) и ``prefix,CC`` / ``prefix CC``. Строки других стран
    пропускаются, а битая строка нужной страны отклоняет источник.
    """
    country = country.upper()
    nets = []
    for lineno, raw in enumerate((text or '').splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith('#') or line.startswith(';'):
            continue
        fields = [f.strip().strip('"') for f in re.split(r'[,\t;]+', line) if f.strip()]
        if not fields:
            continue
        upper = [f.upper() for f in fields]
        if country not in upper:
            continue  # другая страна / заголовок
        candidates = [f for f in fields if '/' in f]
        try:
            if candidates:
                nets.append(ipaddress.IPv4Network(candidates[0], strict=False))
                continue
            addresses = []
            for field in fields:
                try:
                    addresses.append(ipaddress.IPv4Address(field))
                except (ipaddress.AddressValueError, ValueError):
                    continue
                if len(addresses) == 2:
                    break
            if len(addresses) != 2:
                raise ValueError('no CIDR or address range')
            first, last = addresses
            if int(last) < int(first):
                raise ValueError('reversed address range')
            nets.extend(ipaddress.summarize_address_range(first, last))
        except (ipaddress.AddressValueError, ValueError) as exc:
            raise ValueError(f'line {lineno}: invalid RU range: {line}') from exc
    return nets


def parse_ripe_autnum(text, country='RU'):
    """RIPE aut-num dump -> {asn: {as_name, descr, country}}.

    ``country=None`` keeps every object: the aut-num object has no country
    attribute (country lives on inetnum), so RU attribution for descriptions
    comes from intersecting the dump with the curated ASN list instead.
    """
    out = {}
    current = {}

    def wanted():
        return (country is None or current.get('country') == country) \
            and current.get('asn')

    def flush():
        if wanted():
            out[current['asn']] = {
                'as_name': current.get('as_name', ''),
                'descr': current.get('descr', ''),
                'country': current.get('country', ''),
            }
        current.clear()

    for raw in (text or '').splitlines():
        line = raw.rstrip('\n')
        if not line.strip():
            flush()
            continue
        if line.startswith((' ', '\t', '%', '#')):
            continue
        key, _, value = line.partition(':')
        key = key.strip().lower()
        value = value.strip()
        if key == 'aut-num' and value.upper().startswith('AS'):
            try:
                current['asn'] = int(value[2:])
            except ValueError:
                current['asn'] = None
        elif key == 'as-name':
            current.setdefault('as_name', value)
        elif key == 'descr':
            current.setdefault('descr', value)
        elif key == 'country':
            current['country'] = value.upper()
    flush()
    return out


def parse_bgp_tools(text, asns=None):
    """bgp.tools table.jsonl -> IPv4 prefixes of the curated ASNs.

    Rows look like {"CIDR":"5.8.0.0/16","ASN":12345,"Hits":10}. The real
    table is streamed by the host aggregator; this parser is also used for
    unit tests on a sample.
    """
    wanted = {int(asn) for asn in asns} if asns is not None else None
    nets = []
    for line in (text or '').splitlines():
        line = line.strip()
        if not line:
            continue
        doc = json.loads(line)
        try:
            asn = int(doc.get('ASN'))
        except (TypeError, ValueError):
            continue
        if wanted is not None and asn not in wanted:
            continue
        cidr = doc.get('CIDR')
        if not cidr:
            continue
        try:
            net = ipaddress.IPv4Network(str(cidr), strict=False)
        except ValueError:
            continue
        nets.append(net)
    return nets


def parse_rdap_inetnum(payload, country='RU'):
    """RDAP inetnum object -> IPv4 networks (startAddress..endAddress).

    Only objects whose ``country`` matches are accepted; a foreign range must
    not be pulled in by an RDAP probe of a shared/foreign allocation.
    """
    doc = json.loads(payload)
    if not isinstance(doc, dict):
        return []
    if country and str(doc.get('country') or '').upper() != country:
        return []
    try:
        first = ipaddress.IPv4Address(str(doc['startAddress']))
        last = ipaddress.IPv4Address(str(doc['endAddress']))
    except (KeyError, ValueError):
        return []
    if int(last) < int(first):
        return []
    return list(ipaddress.summarize_address_range(first, last))


def source_parse(kind, text):
    """Разобрать payload источника по его kind (единая точка для тестов)."""
    if kind == 'ripe-delegated-v4':
        return [ipaddress.IPv4Network(cidr)
                for cidr in parse_ripe_delegated(text, 'ipv4', 'RU')]
    if kind == 'ripe-country-list':
        return parse_country_resource_list(text)
    if kind == 'csv-country':
        return parse_geoip_country(text, 'RU')
    if kind == 'cidr-lines':
        return parse_cidr_text(text)
    if kind == 'cidr-lines-mixed':
        return parse_mixed_cidr_text(text)
    if kind == 'bgp-tools':
        return parse_bgp_tools(text, {row['asn'] for row in load_asn_registry()})
    if kind == 'rdap-inetnum':
        return parse_rdap_inetnum(text, 'RU')
    if kind == 'ripe-autnum':
        return parse_ripe_autnum(text, None)
    raise ValueError(f'unknown source kind: {kind}')


def union_cidrs(*groups):
    """Union + collapse; дубликаты не доходят до ``ip -batch``."""
    nets = []
    for group in groups:
        for net in group:
            if isinstance(net, str):
                net = ipaddress.IPv4Network(net.strip(), strict=False)
            if net.version != 4:
                raise ValueError(f'{net}: IPv6 is not allowed')
            nets.append(net)
    return sorted(ipaddress.collapse_addresses(nets),
                  key=lambda n: (int(n.network_address), n.prefixlen))


def subtract_forced(direct, forced):
    """address_exclude каждого forced-exit из direct с сохранением остатка."""
    remaining = list(ipaddress.collapse_addresses(direct))
    for exit_net in ipaddress.collapse_addresses(forced):
        kept = []
        for net in remaining:
            if not net.overlaps(exit_net):
                kept.append(net)
            elif net.subnet_of(exit_net):
                continue
            else:
                kept.extend(net.address_exclude(exit_net))
        remaining = list(ipaddress.collapse_addresses(kept))
    return sorted(remaining, key=lambda n: (int(n.network_address), n.prefixlen))


def coverage_ratio(old, new):
    """addresses(old ∩ new) / addresses(old); 1.0 для пустого old (fresh)."""
    def intervals(nets):
        merged = []
        for net in sorted(nets, key=lambda n: (int(n.network_address), n.prefixlen)):
            start, end = int(net.network_address), int(net.broadcast_address) + 1
            if merged and start <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], end)
            else:
                merged.append([start, end])
        return merged

    old_i, new_i = intervals(list(old)), intervals(list(new))
    old_count = sum(end - start for start, end in old_i)
    if not old_count:
        return 1.0
    total = 0
    i = j = 0
    while i < len(old_i) and j < len(new_i):
        start = max(old_i[i][0], new_i[j][0])
        end = min(old_i[i][1], new_i[j][1])
        if start < end:
            total += end - start
        if old_i[i][1] <= new_i[j][1]:
            i += 1
        else:
            j += 1
    return total / old_count


def validate_ru_prefixes(nets, label='source'):
    """Fail-closed проверка набора: IPv4, не пусто, не шире /8."""
    nets = list(nets)
    if not nets:
        raise ValueError(f'{label}: no IPv4 prefixes')
    for net in nets:
        if net.version != 4:
            raise ValueError(f'{label}: {net} is not IPv4')
        if net.prefixlen < 8:
            raise ValueError(f'{label}: {net} is wider than /8')
    return nets


def parse_acct_counters(text):
    """`iptables -t mangle -L SMARTR_ACCT[_IN] -vnx` -> counter dict.

    Egress rows carry the path in the OUT-iface (chain on POSTROUTING),
    ingress rows in the IN-iface (chain on PREROUTING). Anything else in
    the chains (nothing should be) is ignored. Missing chains -> zeros.

    Returns {'via_exit': {pkts, bytes}, 'direct': {pkts, bytes},      # totals
            'via_exit_out'/'direct_out', 'via_exit_in'/'direct_in'}   # split
    """
    def bucket():
        return {'pkts': 0, 'bytes': 0}

    out = {k: bucket() for k in (
        'via_exit', 'direct', 'via_exit_out', 'direct_out', 'via_exit_in', 'direct_in')}
    for line in (text or '').splitlines():
        m = _ACCT_ROW_RE.match(line)
        if not m:
            continue
        pkts, bytez, in_if, out_if = int(m.group(1)), int(m.group(2)), m.group(3), m.group(4)
        if out_if == SMARTR_EXIT_IF or out_if.startswith('eth'):  # egress row
            path, direction = ('via_exit' if out_if == SMARTR_EXIT_IF else 'direct'), 'out'
        elif in_if == SMARTR_EXIT_IF or in_if.startswith('eth'):  # ingress row
            path, direction = ('via_exit' if in_if == SMARTR_EXIT_IF else 'direct'), 'in'
        else:
            continue
        for key in (path, f'{path}_{direction}'):
            out[key]['pkts'] += pkts
            out[key]['bytes'] += bytez
    return out


# ======================== Shell script builders ========================

# Runs INSIDE the container: refresh throw routes only. The default/blackhole
# routes of the exit table are untouched. The merged prefix list must already
# be at /tmp/smartr_v4.cidr (docker cp'd by the caller).
#
# Hardened against partial application (review feedback): the previous throw
# set is snapshotted first; a failed or incomplete add restores it, so the
# kernel never sits in a half-applied state the panel does not know about.
# APPLY_RC: 0 = applied and verified, 2 = apply failed but last-known-good
# restored, 1 = apply failed AND restore incomplete (routing state unknown).
CONTAINER_APPLY_SCRIPT = """\
set -u -o pipefail
""" + CONTAINER_FLOCK_WAIT_FN + """\
TABLE=__TABLE__
EXIT_IF=__EXIT_IF__
MIN_PREFIXES=__MIN_PREFIXES__
DIRECT=/tmp/smartr_v4.cidr
FORCED=/tmp/smartr_exit_v4.cidr
APPLY_RC=0
# Панель (reconcile) и хостовый таймер не должны применять списки одновременно.
exec 9>/tmp/smartroute.apply.lock
_smartroute_flock_wait || { echo "smartroute: another apply is running"; exit 1; }
trap 'flock -u 9 2>/dev/null || true' EXIT
if [ -f /tmp/smartroute.disabled ]; then
  echo "smartroute: split is disabled; apply refused"
  exit 1
fi
X_SUBNET=$(grep '^Address' __CONF__ | head -1 | cut -d= -f2 | cut -d, -f1 | tr -d ' ')
[ -n "$X_SUBNET" ] || X_SUBNET=__SUBNET_DEFAULT__

# iproute2 печатает host route как 1.1.1.1, хотя файл и batch содержат
# 1.1.1.1/32. Нормализуем каждый snapshot до comm, иначе свежий /32
# считается stale, удаляется и apply завершается ложным mismatch.
throw_routes() {
  ip -4 route show table "$TABLE" | awk '$1=="throw"{p=$2; if(p !~ "/") p=p "/32"; print p}' | sort -u
}
exit_routes() {
  ip -4 route show table "$TABLE" | awk '$1!="default" && $2=="dev" && $3=="'$EXIT_IF'"{p=$1; if(p !~ "/") p=p "/32"; print p}' | sort -u
}
flush_all_flows() {
  if [ -n "$X_SUBNET" ]; then
    conntrack -D -s "$X_SUBNET" >/dev/null 2>&1 || echo "smartroute: warning - conntrack source flush failed"
  else
    while read -r prefix; do
      [ -n "$prefix" ] || continue
      conntrack -D -d "$prefix" >/dev/null 2>&1 || true
    done < /tmp/smartr_changed.cidr
  fi
}
flush_conntrack() {
  local mode=$1
  if [ "$mode" != restore ] && { [ -s /tmp/smartr_lkg.cidr ] || [ -s /tmp/smartr_lkg_exit.cidr ]; } && [ ! -s /tmp/smartr_changed.cidr ]; then
    return 0
  fi
  if ! command -v conntrack >/dev/null 2>&1; then
    echo "! conntrack-tools missing: existing flows may keep their old path"
    return 0
  fi
  if [ "$mode" = restore ] || { [ ! -s /tmp/smartr_lkg.cidr ] && [ ! -s /tmp/smartr_lkg_exit.cidr ]; }; then
    flush_all_flows
  else
    # Nonempty LKG: только diff, даже при большом числе изменений.
    while read -r prefix; do
      [ -n "$prefix" ] || continue
      conntrack -D -d "$prefix" >/dev/null 2>&1 || true
    done < /tmp/smartr_changed.cidr
  fi
}

# Снимок делается до любых изменений. Отдельно учитываются принудительные
# маршруты через exit0: default и blackhole здесь никогда не трогаются.
if ! throw_routes > /tmp/smartr_lkg.cidr; then
  echo "smartroute: failed to snapshot throw routes; existing routes kept"
  exit 1
fi
if ! exit_routes > /tmp/smartr_lkg_exit.cidr; then
  echo "smartroute: failed to snapshot forced-exit routes; existing routes kept"
  exit 1
fi

if [ ! -s "$DIRECT" ]; then
  echo "smartroute: prefix list is empty; existing routes kept"
  exit 1
fi
if [ ! -f "$FORCED" ]; then
  echo "smartroute: forced-exit prefix list is missing; existing routes kept"
  exit 1
fi
awk 'NF && $1 !~ /^#/{print $1}' "$DIRECT" | sort -u > /tmp/smartr_want.cidr
awk 'NF && $1 !~ /^#/{print $1}' "$FORCED" | sort -u > /tmp/smartr_want_exit.cidr
WANT=$(wc -l < /tmp/smartr_want.cidr)
WANT_EXIT=$(wc -l < /tmp/smartr_want_exit.cidr)
if [ "$WANT" -eq 0 ]; then
  echo "smartroute: prefix list has no valid CIDRs; existing routes kept"
  exit 1
fi
if [ "$WANT" -lt "$MIN_PREFIXES" ]; then
  echo "smartroute: direct prefix list $WANT is below minimum $MIN_PREFIXES; existing routes kept"
  exit 1
fi

# Сначала replace новых маршрутов, потом удаление устаревших: окна, в котором
# российский трафик проваливается в default dev exit0, не возникает.
awk 'NF{print \"route replace throw \"$1\" table '$TABLE'\"}' /tmp/smartr_want.cidr > /tmp/smartr_add.batch
awk 'NF{print \"route replace \"$1\" dev '$EXIT_IF' table '$TABLE'\"}' /tmp/smartr_want_exit.cidr >> /tmp/smartr_add.batch
ip -4 -batch /tmp/smartr_add.batch 2>/dev/null || APPLY_RC=1

# При ошибке добавления старое не удаляем: восстановление ниже начнётся с
# replace LKG и не откроет окно для утечки в exit0.
if [ "$APPLY_RC" = 0 ]; then
  throw_routes > /tmp/smartr_current.cidr
  exit_routes > /tmp/smartr_current_exit.cidr
  comm -23 /tmp/smartr_current.cidr /tmp/smartr_want.cidr > /tmp/smartr_stale.cidr
  comm -23 /tmp/smartr_current_exit.cidr /tmp/smartr_want_exit.cidr > /tmp/smartr_stale_exit.cidr
  awk 'NF{print \"route del throw \"$1\" table '$TABLE'\"}' /tmp/smartr_stale.cidr > /tmp/smartr_del.batch
  awk 'NF{print \"route del \"$1\" dev '$EXIT_IF' table '$TABLE'\"}' /tmp/smartr_stale_exit.cidr >> /tmp/smartr_del.batch
  [ ! -s /tmp/smartr_del.batch ] || ip -4 -batch /tmp/smartr_del.batch 2>/dev/null || APPLY_RC=1
fi

GOT=$(ip -4 route show table $TABLE | awk '$1==\"throw\"{n++} END{print n+0}')
GOT_EXIT=$(ip -4 route show table $TABLE | awk '$1!=\"default\" && $2==\"dev\" && $3==\"'$EXIT_IF'\"{n++} END{print n+0}')
if [ "$APPLY_RC" != 0 ] || [ "$WANT" != "$GOT" ] || [ "$WANT_EXIT" != "$GOT_EXIT" ]; then
  echo "smartroute: apply mismatch (direct $WANT/$GOT, exit $WANT_EXIT/$GOT_EXIT) - restoring last-known-good"
  awk 'NF{print \"route replace throw \"$1\" table '$TABLE'\"}' /tmp/smartr_lkg.cidr > /tmp/smartr_restore.batch
  awk 'NF{print \"route replace \"$1\" dev '$EXIT_IF' table '$TABLE'\"}' /tmp/smartr_lkg_exit.cidr >> /tmp/smartr_restore.batch
  [ ! -s /tmp/smartr_restore.batch ] || ip -4 -batch /tmp/smartr_restore.batch 2>/dev/null || true
  throw_routes > /tmp/smartr_current.cidr
  exit_routes > /tmp/smartr_current_exit.cidr
  comm -23 /tmp/smartr_current.cidr /tmp/smartr_lkg.cidr > /tmp/smartr_stale.cidr
  comm -23 /tmp/smartr_current_exit.cidr /tmp/smartr_lkg_exit.cidr > /tmp/smartr_stale_exit.cidr
  awk 'NF{print \"route del throw \"$1\" table '$TABLE'\"}' /tmp/smartr_stale.cidr > /tmp/smartr_del.batch
  awk 'NF{print \"route del \"$1\" dev '$EXIT_IF' table '$TABLE'\"}' /tmp/smartr_stale_exit.cidr >> /tmp/smartr_del.batch
  [ ! -s /tmp/smartr_del.batch ] || ip -4 -batch /tmp/smartr_del.batch 2>/dev/null || true
  # Restore может затронуть и старые, и частично добавленные новые префиксы.
  # Полный source flush допустим здесь, в том числе при пустом исходном LKG.
  cat /tmp/smartr_lkg.cidr /tmp/smartr_lkg_exit.cidr /tmp/smartr_want.cidr /tmp/smartr_want_exit.cidr /tmp/smartr_current.cidr /tmp/smartr_current_exit.cidr 2>/dev/null | awk 'NF' | sort -u > /tmp/smartr_changed.cidr
  flush_conntrack restore
  RESTORED=$(ip -4 route show table $TABLE | awk '$1==\"throw\"{n++} END{print n+0}')
  RESTORED_EXIT=$(ip -4 route show table $TABLE | awk '$1!=\"default\" && $2==\"dev\" && $3==\"'$EXIT_IF'\"{n++} END{print n+0}')
  LKG=$(wc -l < /tmp/smartr_lkg.cidr)
  LKG_EXIT=$(wc -l < /tmp/smartr_lkg_exit.cidr)
  if [ "$RESTORED" != "$LKG" ] || [ "$RESTORED_EXIT" != "$LKG_EXIT" ]; then
    echo "smartroute: CRITICAL - restore incomplete (direct $RESTORED/$LKG, exit $RESTORED_EXIT/$LKG_EXIT)"
    APPLY_RC=1
  else
    echo "smartroute: restored $RESTORED direct and $RESTORED_EXIT exit routes"
    APPLY_RC=2
  fi
else
  # Изменённые префиксы: старые потоки не должны остаться на прежнем пути.
  comm -23 /tmp/smartr_lkg.cidr /tmp/smartr_want.cidr > /tmp/smartr_changed.cidr
  comm -13 /tmp/smartr_lkg.cidr /tmp/smartr_want.cidr >> /tmp/smartr_changed.cidr
  comm -23 /tmp/smartr_lkg_exit.cidr /tmp/smartr_want_exit.cidr >> /tmp/smartr_changed.cidr
  comm -13 /tmp/smartr_lkg_exit.cidr /tmp/smartr_want_exit.cidr >> /tmp/smartr_changed.cidr
  # Пустой LKG означает initial enable или пересозданный netns: только в этом
  # случае повторный apply может сбросить все потоки. Обычный repair ограничен
  # изменившимися префиксами и не рвёт соединения каждые несколько минут.
  flush_conntrack apply
  echo "smartroute: $GOT direct and $GOT_EXIT forced-exit routes in table $TABLE"
fi
"""

# Standalone variant: propagate the apply verdict to the caller's exit code
# so docker exec reports failure and the panel does not record success.
CONTAINER_APPLY_FINAL = CONTAINER_APPLY_SCRIPT + """\
exit $APPLY_RC
"""

# Runs INSIDE the container when split routing is enabled: the accounting
# chain (mangle/POSTROUTING, never FORWARD/OUTPUT - blockers own those) and
# a conntrack flush so flows reopen on the new path (same rationale as
# x_link_up). X_SUBNET is read from the instance config, like the x_ block.
CONTAINER_ENABLE_SCRIPT = """\
rm -f /tmp/smartroute.disabled || { echo "smartroute: failed to clear disabled flag"; exit 1; }
""" + CONTAINER_APPLY_SCRIPT + """\
[ "$APPLY_RC" = 0 ] || exit $APPLY_RC
# После успешного apply любой сбой accounting должен дойти до manager и
# запустить rollback, а не оставить частично установленные chains.
set -e
X_SUBNET=$(grep '^Address' __CONF__ | head -1 | cut -d= -f2 | cut -d, -f1 | tr -d ' ' || true)
[ -n "$X_SUBNET" ] || X_SUBNET=__SUBNET_DEFAULT__
CH=__CHAIN__
CHI=__CHAIN_IN__
# egress: client -> internet (upload per path)
iptables -t mangle -N $CH 2>/dev/null || true
iptables -t mangle -F $CH
iptables -t mangle -A $CH -s "$X_SUBNET" -o __EXIT_IF__ -j RETURN
iptables -t mangle -A $CH -s "$X_SUBNET" -o eth0 -j RETURN
iptables -t mangle -A $CH -s "$X_SUBNET" -o eth1 -j RETURN
iptables -t mangle -C POSTROUTING -j $CH 2>/dev/null || iptables -t mangle -A POSTROUTING -j $CH
# ingress: internet -> client (download per path)
iptables -t mangle -N $CHI 2>/dev/null || true
iptables -t mangle -F $CHI
# PREROUTING runs before reverse DNAT; conntrack still exposes the client source.
iptables -t mangle -A $CHI -i __EXIT_IF__ -m conntrack --ctorigsrc "$X_SUBNET" -j RETURN || { echo "smartroute: conntrack ingress accounting failed"; exit 1; }
iptables -t mangle -A $CHI -i eth0 -m conntrack --ctorigsrc "$X_SUBNET" -j RETURN || { echo "smartroute: conntrack ingress accounting failed"; exit 1; }
iptables -t mangle -A $CHI -i eth1 -m conntrack --ctorigsrc "$X_SUBNET" -j RETURN || { echo "smartroute: conntrack ingress accounting failed"; exit 1; }
iptables -t mangle -A $CHI -i __EXIT_IF__ -d "$X_SUBNET" -j RETURN
iptables -t mangle -A $CHI -i eth0 -d "$X_SUBNET" -j RETURN
iptables -t mangle -A $CHI -i eth1 -d "$X_SUBNET" -j RETURN
iptables -t mangle -C PREROUTING -j $CHI 2>/dev/null || iptables -t mangle -A PREROUTING -j $CHI
# Conntrack уже обработан apply: full flush только для пустого LKG, иначе diff.
echo "smartroute: accounting on for $X_SUBNET"
"""

# Runs INSIDE the container when split routing is disabled or the app is
# removed: drop throw routes (traffic falls back to default dev exit0 - NOT
# to eth0), tear the accounting chain down, flush flows.
CONTAINER_DISABLE_SCRIPT = """\
set -u -o pipefail
""" + CONTAINER_FLOCK_WAIT_FN + """\
# Тот же lock, что и apply: flag ставится только после чистой очистки и до
# освобождения lock, поэтому updater не может вернуть маршруты в середине.
exec 9>/tmp/smartroute.apply.lock
_smartroute_flock_wait || { echo "smartroute: another apply/disable is running"; exit 1; }
trap 'flock -u 9 2>/dev/null || true' EXIT
rm -f /tmp/smartroute.disabled || { echo "smartroute: failed to clear disabled flag"; exit 1; }
TABLE=__TABLE__
EXIT_IF=__EXIT_IF__
X_SUBNET=$(grep '^Address' __CONF__ | head -1 | cut -d= -f2 | cut -d, -f1 | tr -d ' ')
[ -n "$X_SUBNET" ] || X_SUBNET=__SUBNET_DEFAULT__
if ! ip -4 route show table $TABLE | awk '$1==\"throw\"{print \"route del throw \"$2\" table '$TABLE'\"}' > /tmp/smartr_del.batch; then
  echo "smartroute: failed to snapshot throw routes; disable incomplete"
  exit 1
fi
if ! ip -4 route show table $TABLE | awk '$1!=\"default\" && $2==\"dev\" && $3==\"'$EXIT_IF'\"{print \"route del \"$1\" dev '$EXIT_IF' table '$TABLE'\"}' > /tmp/smartr_del_exit.batch; then
  echo "smartroute: failed to snapshot forced-exit routes; disable incomplete"
  exit 1
fi
[ -s /tmp/smartr_del.batch ] && ip -4 -batch /tmp/smartr_del.batch 2>/dev/null || true
[ -s /tmp/smartr_del_exit.batch ] && ip -4 -batch /tmp/smartr_del_exit.batch 2>/dev/null || true
CH=__CHAIN__
CHI=__CHAIN_IN__
iptables -t mangle -D POSTROUTING -j $CH 2>/dev/null || true
iptables -t mangle -F $CH 2>/dev/null || true
iptables -t mangle -X $CH 2>/dev/null || true
iptables -t mangle -D PREROUTING -j $CHI 2>/dev/null || true
iptables -t mangle -F $CHI 2>/dev/null || true
iptables -t mangle -X $CHI 2>/dev/null || true
if [ -n "$X_SUBNET" ] && command -v conntrack >/dev/null 2>&1; then conntrack -D -s "$X_SUBNET" >/dev/null 2>&1; fi
# Probe failures are not a clean disable: the marker must remain retryable.
if ! THROWS_LEFT=$(ip -4 route show table $TABLE | awk '$1==\"throw\"{n++} END{print n+0}'); then
  echo "smartroute: failed to verify throw cleanup; disable incomplete"
  exit 1
fi
if ! EXIT_LEFT=$(ip -4 route show table $TABLE | awk '$1!=\"default\" && $2==\"dev\" && $3==\"'$EXIT_IF'\"{n++} END{print n+0}'); then
  echo "smartroute: failed to verify forced-exit cleanup; disable incomplete"
  exit 1
fi
if ! POSTROUTING_RULES=$(iptables -t mangle -S POSTROUTING 2>/dev/null); then
  echo "smartroute: failed to verify egress accounting cleanup; disable incomplete"
  exit 1
fi
if ! PREROUTING_RULES=$(iptables -t mangle -S PREROUTING 2>/dev/null); then
  echo "smartroute: failed to verify ingress accounting cleanup; disable incomplete"
  exit 1
fi
CHAINS_LEFT=$(printf '%s\\n' "$POSTROUTING_RULES" | awk -v chain="$CH" '{for(i=1;i<NF;i++) if($i=="-j" && $(i+1)==chain) n++} END{print n+0}')
CHAINS_LEFT=$((CHAINS_LEFT + $(printf '%s\\n' "$PREROUTING_RULES" | awk -v chain="$CHI" '{for(i=1;i<NF;i++) if($i=="-j" && $(i+1)==chain) n++} END{print n+0}')))
if [ "$THROWS_LEFT" != 0 ] || [ "$EXIT_LEFT" != 0 ] || [ "$CHAINS_LEFT" != 0 ]; then
  echo "smartroute: disable incomplete (throws=$THROWS_LEFT forced_exit=$EXIT_LEFT chains=$CHAINS_LEFT)"
  exit 1
fi
if ! : > /tmp/smartroute.disabled; then
  echo "smartroute: failed to write disabled flag; marker kept"
  exit 1
fi
echo "smartroute: split off"
"""

# NB: the parser reads the delegated file from argv[2], NOT stdin - `python3
# -` would consume the whole heredoc as the program and leave sys.stdin at
# EOF, silently yielding zero CIDRs.
_RIPE_PARSE_PY = '''import sys, ipaddress
family, src = sys.argv[1], sys.argv[2]
out = set()
with open(src, encoding="utf-8", errors="replace") as fh:
    for line in fh:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        p = line.split("|")
        if len(p) < 7 or p[1] != "RU" or p[2] != family or p[6] not in ("allocated", "assigned"):
            continue
        try:
            if family == "ipv4":
                first = ipaddress.IPv4Address(p[3])
                last = first + int(p[4]) - 1
                out.update(str(n) for n in ipaddress.summarize_address_range(first, last))
            else:
                out.add(str(ipaddress.IPv6Network(p[3] + "/" + p[4])))
        except Exception:
            continue
print("\\n".join(sorted(out)))
'''


_ASN_PARSE_PY = '''import sys, json, ipaddress
try:
    doc = json.load(sys.stdin)
    prefixes = doc.get("data", {}).get("prefixes", [])
except Exception:
    sys.exit(1)
out = set()
for row in prefixes:
    try:
        net = ipaddress.ip_network(row.get("prefix", ""), strict=False)
        if net.version == 4:
            out.add(str(net))
    except Exception:
        continue
print("\\n".join(sorted(out)))
'''

_COVERAGE_PY = '''import sys, ipaddress
old_path, new_path, min_ratio = sys.argv[1], sys.argv[2], float(sys.argv[3])
def read(path):
    nets = []
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                try:
                    net = ipaddress.ip_network(line, strict=False)
                    if net.version == 4:
                        nets.append(net)
                except Exception:
                    pass
    except FileNotFoundError:
        pass
    return list(ipaddress.collapse_addresses(nets))
def intervals(nets):
    merged = []
    for net in sorted(nets, key=lambda n: (int(n.network_address), n.prefixlen)):
        start = int(net.network_address)
        end = int(net.broadcast_address) + 1
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    return merged
def intersection_count(left, right):
    total = 0
    i = j = 0
    while i < len(left) and j < len(right):
        start = max(left[i][0], right[j][0])
        end = min(left[i][1], right[j][1])
        if start < end:
            total += end - start
        if left[i][1] <= right[j][1]:
            i += 1
        else:
            j += 1
    return total
old = intervals(read(old_path))
new = intervals(read(new_path))
old_count = sum(end - start for start, end in old)
if not old_count:
    print("1.0000")
    sys.exit(0)
ratio = intersection_count(old, new) / old_count
print(f"{ratio:.4f}")
sys.exit(0 if ratio >= min_ratio else 1)
'''

_ROUTE_BUILD_PY = '''import sys, os, ipaddress
base_path, asn_path, own_path, exit_path, out_direct, out_exit, min_prefixes = sys.argv[1:8]
min_prefixes = int(min_prefixes)
def read(path, manual=False, required=False):
    nets = []
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                try:
                    net = ipaddress.ip_network(line, strict=False)
                except Exception:
                    raise SystemExit(f"invalid CIDR in {path}: {line}")
                if net.version != 4:
                    raise SystemExit(f"IPv6 is not allowed in {path}: {line}")
                if manual and net.prefixlen < 8:
                    raise SystemExit(f"prefix wider than /8 in {path}: {net}")
                nets.append(net)
    except FileNotFoundError:
        if path == base_path:
            raise SystemExit("base RU list is not ready")
        if required:
            raise SystemExit(f"required prefix list is missing: {path}")
    return nets
base = read(base_path)
if len(base) < min_prefixes:
    raise SystemExit(f"base RU list is not ready: {len(base)} prefixes")
own = read(own_path, manual=True, required=True)
forced = read(exit_path, manual=True, required=True)
for a in own:
    for b in forced:
        if a.overlaps(b):
            raise SystemExit(f"manual conflict: {a} overlaps {b}")
direct = list(ipaddress.collapse_addresses(base + read(asn_path) + own))
for net in direct:
    if net.prefixlen < 8:
        raise SystemExit(f"prefix wider than /8 in merged input: {net}")
forced = list(ipaddress.collapse_addresses(forced))

# Coverage guard: новый union не должен незаметно потерять адреса LKG.
def _intervals(nets):
    merged = []
    for net in sorted(nets, key=lambda n: (int(n.network_address), n.prefixlen)):
        start, end = int(net.network_address), int(net.broadcast_address) + 1
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    return merged
def _coverage(old, new):
    old_i, new_i = _intervals(old), _intervals(new)
    old_count = sum(end - start for start, end in old_i)
    if not old_count:
        return 1.0
    total = i = j = 0
    while i < len(old_i) and j < len(new_i):
        start, end = max(old_i[i][0], new_i[j][0]), min(old_i[i][1], new_i[j][1])
        if start < end:
            total += end - start
        if old_i[i][1] <= new_i[j][1]:
            i += 1
        else:
            j += 1
    return total / old_count
old_direct = []
if os.path.exists(out_direct):
    try:
        old_direct = read(out_direct)
    except SystemExit:
        old_direct = []  # нечитаемый LKG не блокирует свежую сборку
min_coverage = float(sys.argv[8]) if len(sys.argv) > 8 else 0.95
if old_direct:
    kept = _coverage(old_direct, direct)
    if kept < min_coverage:
        raise SystemExit(f"coverage guard: new base keeps only {kept:.4f} of LKG")
for ex in forced:
    remaining = []
    for net in direct:
        if not net.overlaps(ex):
            remaining.append(net)
        elif net.subnet_of(ex):
            continue
        else:
            remaining.extend(net.address_exclude(ex))
    direct = list(ipaddress.collapse_addresses(remaining))
if not direct:
    raise SystemExit("merged direct list is empty; refusing to replace outputs")
if len(direct) < min_prefixes:
    raise SystemExit(f"merged direct list is too small: {len(direct)} prefixes (minimum {min_prefixes})")
def stage(path, nets):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        for net in sorted(nets, key=lambda n: (int(n.network_address), n.prefixlen)):
            fh.write(str(net) + "\\n")
        fh.flush()
        os.fsync(fh.fileno())
    return tmp
tmp_direct = stage(out_direct, direct)
tmp_exit = stage(out_exit, forced)
os.replace(tmp_direct, out_direct)
os.replace(tmp_exit, out_exit)
print(f"direct={len(direct)} forced_exit={len(forced)}")
'''


_AGG_PART1 = r'''#!/usr/bin/env python3
"""Smart Route RU base aggregator (host-side, panel-managed).

Downloads the registry, keeps per-source provenance and LKG, builds
merged_v4.cidr / forced_exit_v4.cidr atomically and refuses to replace a
working base with an empty, partial or shrunken snapshot. External content is
parsed as CIDR only; nothing from a source is ever executed.
"""
import argparse
import glob
import gzip
import hashlib
import ipaddress
import json
import os
import re
import shutil
import sys
import time
import urllib.request

ROOT = "__SMARTR_DIR__"
MIN_PREFIXES = __MIN_PREFIXES__
MIN_COVERAGE = __MIN_COVERAGE__
AGG_VERSION = __AGG_VERSION__
SOURCE_TIMEOUT = 90
ASN_TIMEOUT = 90
REGISTRY = json.loads(r"""__REGISTRY_JSON__""")
ASNS = __ASNS_JSON__
CURATED_ASNS = {int(row["asn"]) for row in ASNS}
BACKUP_KEEP = 7


def log(msg):
    print(time.strftime("%Y-%m-%d %H:%M:%S") + " " + str(msg), flush=True)


def now_utc():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def sha256_bytes(raw):
    return hashlib.sha256(raw).hexdigest()


def read_url(url, timeout=SOURCE_TIMEOUT):
    req = urllib.request.Request(
        url, headers={"User-Agent": "smartroute-aggregator/1"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        code = getattr(resp, "status", None) or resp.getcode()
        if code != 200:
            raise RuntimeError("HTTP %s" % code)
        raw = resp.read(64 * 1024 * 1024)
    if url.endswith(".gz"):
        raw = gzip.decompress(raw)
    return raw


def parse_cidr_text(text):
    nets = []
    for lineno, raw in enumerate((text or "").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        token = line.split()[0].rstrip(",")
        try:
            nets.append(ipaddress.IPv4Network(token, strict=False))
        except Exception as exc:
            raise ValueError("line %d: invalid IPv4 CIDR %r" % (lineno, token)) from exc
    return nets


def parse_mixed_cidr_text(text):
    nets = []
    for lineno, raw in enumerate((text or "").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        token = line.split()[0].rstrip(",")
        try:
            net = ipaddress.ip_network(token, strict=False)
        except Exception as exc:
            raise ValueError("line %d: invalid CIDR %r" % (lineno, token)) from exc
        if net.version == 4:
            nets.append(net)
    return nets


def parse_ripe_delegated(text):
    nets = set()
    for line in (text or "").splitlines():
        parts = line.strip().split("|")
        if len(parts) < 7 or parts[1] != "RU" or parts[2] != "ipv4":
            continue
        if parts[6] not in ("allocated", "assigned"):
            continue
        try:
            first = ipaddress.IPv4Address(parts[3])
            last = first + int(parts[4]) - 1
            nets.update(ipaddress.summarize_address_range(first, last))
        except Exception:
            continue
    return list(nets)


def parse_country_resource_list(text):
    doc = json.loads(text)
    resources = ((doc or {}).get("data") or {}).get("resources") or {}
    nets = []
    for value in resources.get("ipv4") or []:
        if isinstance(value, dict):
            value = value.get("prefix") or value.get("cidr")
        if value:
            nets.append(ipaddress.IPv4Network(str(value).strip(), strict=False))
    return nets


def parse_geoip_country(text, country="RU"):
    country = country.upper()
    nets = []
    for lineno, raw in enumerate((text or "").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        fields = [f.strip().strip('"') for f in re.split(r"[,\t;]+", line) if f.strip()]
        if not fields or country not in [f.upper() for f in fields]:
            continue
        candidates = [f for f in fields if "/" in f]
        try:
            if candidates:
                nets.append(ipaddress.IPv4Network(candidates[0], strict=False))
                continue
            addresses = []
            for field in fields:
                try:
                    addresses.append(ipaddress.IPv4Address(field))
                except Exception:
                    continue
                if len(addresses) == 2:
                    break
            if len(addresses) != 2:
                raise ValueError("no CIDR or address range")
            first, last = addresses
            if int(last) < int(first):
                raise ValueError("reversed address range")
            nets.extend(ipaddress.summarize_address_range(first, last))
        except Exception as exc:
            raise ValueError("line %d: invalid RU range: %s" % (lineno, line)) from exc
    return nets


def parse_ripe_autnum(text, country=None):
    """aut-num has no country attribute; country=None keeps every object,
    then CURATED_ASNS filters RU-hosting descriptions."""
    out, current = {}, {}

    def wanted():
        return (country is None or current.get("country") == country) \
            and current.get("asn")

    def flush():
        if wanted():
            out[current["asn"]] = {
                "as_name": current.get("as_name", ""),
                "descr": current.get("descr", ""),
                "country": current.get("country", ""),
            }
        current.clear()

    for raw in (text or "").splitlines():
        line = raw.rstrip()
        if not line.strip():
            flush()
            continue
        if line.startswith((" ", "\t", "%", "#")):
            continue
        key, _, value = line.partition(":")
        key, value = key.strip().lower(), value.strip()
        if key == "aut-num" and value.upper().startswith("AS"):
            try:
                current["asn"] = int(value[2:])
            except ValueError:
                current["asn"] = None
        elif key == "as-name":
            current.setdefault("as_name", value)
        elif key == "descr":
            current.setdefault("descr", value)
        elif key == "country":
            current["country"] = value.upper()
    flush()
    return out


def parse_bgp_tools(text, asns=None):
    wanted = {int(asn) for asn in asns} if asns is not None else None
    nets = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            doc = json.loads(line)
            asn = int(doc.get("ASN"))
        except Exception:
            continue
        if wanted is not None and asn not in wanted:
            continue
        cidr = doc.get("CIDR")
        if not cidr:
            continue
        try:
            nets.append(ipaddress.IPv4Network(str(cidr), strict=False))
        except Exception:
            continue
    return nets


def parse_rdap_inetnum(payload, country="RU"):
    try:
        doc = json.loads(payload)
    except Exception:
        return []
    if not isinstance(doc, dict):
        return []
    if country and str(doc.get("country") or "").upper() != country:
        return []
    try:
        first = ipaddress.IPv4Address(str(doc["startAddress"]))
        last = ipaddress.IPv4Address(str(doc["endAddress"]))
    except Exception:
        return []
    if int(last) < int(first):
        return []
    return list(ipaddress.summarize_address_range(first, last))


def source_parse(kind, text):
    if kind == "ripe-delegated-v4":
        return parse_ripe_delegated(text)
    if kind == "ripe-country-list":
        return parse_country_resource_list(text)
    if kind == "csv-country":
        return parse_geoip_country(text, "RU")
    if kind == "cidr-lines":
        return parse_cidr_text(text)
    if kind == "cidr-lines-mixed":
        return parse_mixed_cidr_text(text)
    if kind == "bgp-tools":
        return parse_bgp_tools(text, CURATED_ASNS)
    if kind == "rdap-inetnum":
        return parse_rdap_inetnum(text, "RU")
    if kind == "ripe-autnum":
        return parse_ripe_autnum(text, None)
    raise ValueError("unknown source kind: %s" % kind)
'''


_AGG_PART2 = r'''

def read_nets(path):
    nets = []
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                net = ipaddress.IPv4Network(line, strict=False)
                if net.version != 4:
                    raise ValueError("IPv6 is not allowed: %s" % line)
                nets.append(net)
    except FileNotFoundError:
        return []
    return list(ipaddress.collapse_addresses(nets))


def read_json(path, default=None):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {} if default is None else default


def write_json_atomic(path, doc):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, ensure_ascii=False, indent=2, sort_keys=True)
        fh.write("\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def write_nets_atomic(path, nets):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        for net in sorted(nets, key=lambda n: (int(n.network_address), n.prefixlen)):
            fh.write(str(net) + "\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def backup(path):
    """Timestamped copy next to the file; keeps the newest BACKUP_KEEP."""
    if not os.path.exists(path):
        return None
    stamp = time.strftime("%Y%m%d-%H%M%S")
    target = "%s.bak.%s" % (path, stamp)
    shutil.copy2(path, target)
    old = sorted(glob.glob(path + ".bak.*"))
    for extra in old[:-BACKUP_KEEP]:
        try:
            os.remove(extra)
        except OSError:
            pass
    return target


def union_cidrs(*groups):
    nets = []
    for group in groups:
        for net in group:
            if isinstance(net, str):
                net = ipaddress.IPv4Network(net.strip(), strict=False)
            if net.version != 4:
                raise ValueError("%s: IPv6 is not allowed" % net)
            nets.append(net)
    return sorted(ipaddress.collapse_addresses(nets),
                  key=lambda n: (int(n.network_address), n.prefixlen))


def subtract_forced(direct, forced):
    remaining = list(ipaddress.collapse_addresses(direct))
    for exit_net in ipaddress.collapse_addresses(forced):
        kept = []
        for net in remaining:
            if not net.overlaps(exit_net):
                kept.append(net)
            elif net.subnet_of(exit_net):
                continue
            else:
                kept.extend(net.address_exclude(exit_net))
        remaining = list(ipaddress.collapse_addresses(kept))
    return sorted(remaining, key=lambda n: (int(n.network_address), n.prefixlen))


def coverage_ratio(old, new):
    def intervals(nets):
        merged = []
        for net in sorted(nets, key=lambda n: (int(n.network_address), n.prefixlen)):
            start, end = int(net.network_address), int(net.broadcast_address) + 1
            if merged and start <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], end)
            else:
                merged.append([start, end])
        return merged
    old_i, new_i = intervals(list(old)), intervals(list(new))
    old_count = sum(end - start for start, end in old_i)
    if not old_count:
        return 1.0
    total = i = j = 0
    while i < len(old_i) and j < len(new_i):
        start = max(old_i[i][0], new_i[j][0])
        end = min(old_i[i][1], new_i[j][1])
        if start < end:
            total += end - start
        if old_i[i][1] <= new_i[j][1]:
            i += 1
        else:
            j += 1
    return total / old_count


def validate_prefixes(nets, label):
    nets = list(nets)
    if not nets:
        raise ValueError("%s: no IPv4 prefixes" % label)
    for net in nets:
        if net.version != 4:
            raise ValueError("%s: %s is not IPv4" % (label, net))
        if net.prefixlen < 8:
            raise ValueError("%s: %s is wider than /8" % (label, net))
    return nets


def record_source(states, name, url, count, status, error, fetched_at=None):
    states[name] = {
        "url": url,
        "fetched_at": fetched_at or now_utc(),
        "sha256": states.get(name, {}).get("sha256"),
        "count": count,
        "status": status,
        "error": error or None,
    }


def fetch_source(entry, root, states):
    name, kind = entry["name"], entry["kind"]
    target = os.path.join(root, "sources", name + ".cidr")
    if kind == "ripe-autnum":
        target = os.path.join(root, "sources", name + ".json")
    old = [] if kind == "ripe-autnum" else read_nets(target)
    errors = []
    for url in entry.get("urls") or []:
        try:
            raw = read_url(url, max(SOURCE_TIMEOUT, 120))
            text = raw.decode("utf-8", "replace")
            parsed = source_parse(kind, text)
            if kind == "ripe-autnum":
                parsed = {asn: info for asn, info in parsed.items()
                          if asn in CURATED_ASNS}
                backup(target)
                write_json_atomic(target, {"fetched_at": now_utc(), "asns": parsed})
                record_source(states, name, url, len(parsed), "ok", None)
                states[name]["sha256"] = sha256_bytes(raw)
                return True
            nets = validate_prefixes(parsed, name)
            if old:
                ratio = coverage_ratio(old, nets)
                if ratio < MIN_COVERAGE:
                    raise ValueError("shrank to %.4f of LKG" % ratio)
            nets = union_cidrs(nets)
            backup(target)
            write_nets_atomic(target, nets)
            record_source(states, name, url, len(nets), "ok", None)
            states[name]["sha256"] = sha256_bytes(raw)
            log("source %s: %d prefixes from %s" % (name, len(nets), url))
            return True
        except Exception as exc:
            errors.append("%s: %s" % (url, exc))
    error = "; ".join(errors) or "no url configured"
    if old:
        record_source(states, name, entry.get("urls", [""])[0], len(old), "lkg", error)
        try:
            with open(target, "rb") as fh:
                states[name]["sha256"] = sha256_bytes(fh.read())
        except OSError:
            pass
        log("WARNING: source %s failed (%s); using LKG %d prefixes"
            % (name, error, len(old)))
    else:
        record_source(states, name, entry.get("urls", [""])[0], 0, "error", error)
        log("WARNING: source %s failed (%s); no LKG" % (name, error))
    return False


def iter_url_lines(url, timeout):
    req = urllib.request.Request(
        url, headers={"User-Agent": "smartroute-aggregator/1"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        code = getattr(resp, "status", None) or resp.getcode()
        if code != 200:
            raise RuntimeError("HTTP %s" % code)
        if url.endswith(".gz"):
            with gzip.GzipFile(fileobj=resp) as stream:
                for line in stream:
                    yield line
        else:
            for line in resp:
                yield line


def cover_index(nets):
    index = {}
    for net in nets:
        index.setdefault(net.prefixlen, set()).add(int(net.network_address))
    return index


def covered_by(index, net):
    addr = int(net.network_address)
    for plen in range(net.prefixlen, -1, -1):
        if ((addr >> (32 - plen)) << (32 - plen)) in index.get(plen, ()):
            return True
    return False


def fetch_bgp_tools(entry, root, states):
    """Stream bgp.tools table.jsonl; keep IPv4 of the curated ASNs only."""
    name = entry["name"]
    target = os.path.join(root, "sources", name + ".cidr")
    old = read_nets(target)
    errors = []
    for url in entry.get("urls") or []:
        try:
            nets = []
            digest = hashlib.sha256()
            for raw in iter_url_lines(url, max(SOURCE_TIMEOUT, 300)):
                digest.update(raw)
                try:
                    doc = json.loads(raw.decode("utf-8", "replace"))
                    asn = int(doc.get("ASN"))
                except Exception:
                    continue
                if asn not in CURATED_ASNS:
                    continue
                try:
                    net = ipaddress.IPv4Network(str(doc.get("CIDR")), strict=False)
                except Exception:
                    continue
                nets.append(net)
            nets = validate_prefixes(union_cidrs(nets), name)
            if old:
                ratio = coverage_ratio(old, nets)
                if ratio < MIN_COVERAGE:
                    raise ValueError("shrank to %.4f of LKG" % ratio)
            backup(target)
            write_nets_atomic(target, nets)
            record_source(states, name, url, len(nets), "ok", None)
            states[name]["sha256"] = digest.hexdigest()
            log("source %s: %d prefixes from %s" % (name, len(nets), url))
            return True
        except Exception as exc:
            errors.append("%s: %s" % (url, exc))
    error = "; ".join(errors) or "no url configured"
    if old:
        record_source(states, name, entry.get("urls", [""])[0], len(old), "lkg", error)
        log("WARNING: source %s failed (%s); using LKG %d prefixes"
            % (name, error, len(old)))
    else:
        record_source(states, name, entry.get("urls", [""])[0], 0, "error", error)
        log("WARNING: source %s failed (%s); no LKG" % (name, error))
    return False


def fetch_rdap(root, states):
    """Probe uncovered curated prefixes via RIPE RDAP (inetnum start/end).

    Bounded by probe_limit and a wall-clock budget. Discovered RU ranges are
    unioned with the LKG, so a partial run never shrinks the source. This is
    a real inetnum source (RDAP startAddress/endAddress -> CIDR), not a
    metadata-only download.
    """
    entries = [e for e in REGISTRY if e.get("kind") == "rdap-inetnum"]
    if not entries:
        return 0
    entry = entries[0]
    name = entry["name"]
    target = os.path.join(root, "sources", name + ".cidr")
    old = read_nets(target)
    merged = []
    try:
        merged = read_nets(os.path.join(root, "merged_v4.cidr"))
    except ValueError:
        merged = []
    forced = read_nets(os.path.join(root, "exit.cidr"))
    index = cover_index(merged)
    candidates = []
    all_nets = []
    for path in sorted(glob.glob(os.path.join(root, "asn.d", "AS*.cidr"))):
        for net in read_nets(path):
            all_nets.append(net)
            if covered_by(index, net):
                continue
            if any(net.overlaps(f) for f in forced):
                continue
            candidates.append(net)
    candidates = sorted(set(candidates),
                        key=lambda n: (int(n.network_address), n.prefixlen))
    limit = int(entry.get("probe_limit") or 200)
    min_probes = int(entry.get("min_probes") or 0)
    if len(candidates) < min_probes:
        # Даже когда база покрывает всё, делаем детерминированную выборку:
        # источник должен реально работать каждую ночь, а не только при дырах.
        chosen = set(candidates)
        for net in sorted(set(all_nets),
                          key=lambda n: (int(n.network_address), n.prefixlen)):
            if len(chosen) >= min_probes:
                break
            chosen.add(net)
        candidates = sorted(chosen, key=lambda n: (int(n.network_address), n.prefixlen))
    deadline = time.monotonic() + 240
    discovered = set(old)
    checked = added = errors = 0
    last_error = None
    for net in candidates[:limit]:
        if time.monotonic() > deadline:
            last_error = "wall-clock budget exhausted after %d probes" % checked
            break
        probe = net.network_address + (1 if net.num_addresses > 1 else 0)
        checked += 1
        try:
            raw = read_url((entry.get("urls") or [""])[0] + str(probe), 12)
            found = parse_rdap_inetnum(raw.decode("utf-8", "replace"), "RU")
            new = [n for n in found if n not in discovered]
            if new:
                discovered.update(new)
                added += len(new)
        except Exception as exc:
            errors += 1
            last_error = str(exc)
    if discovered:
        nets = union_cidrs(discovered)
        try:
            backup(target)
            write_nets_atomic(target, nets)
        except OSError as exc:
            last_error = str(exc)
    status = "ok"
    if errors and not added and not old:
        status = "error"
    elif last_error:
        status = "lkg" if old else "ok"
    record_source(states, name, (entry.get("urls") or [""])[0], len(discovered),
                  status, last_error)
    try:
        with open(target, "rb") as fh:
            states[name]["sha256"] = sha256_bytes(fh.read())
    except OSError:
        states[name]["sha256"] = sha256_bytes(b"")
    states[name]["checked"] = checked
    states[name]["added"] = added
    log("source %s: checked=%d added=%d total=%d (status %s)"
        % (name, checked, added, len(discovered), status))
    return 1 if status == "error" else 0
'''


_AGG_PART3 = r'''

def fetch_asns(root, states):
    asn_dir = os.path.join(root, "asn.d")
    os.makedirs(asn_dir, exist_ok=True)
    ok = failed = 0
    for row in ASNS:
        asn = int(row["asn"])
        cache = os.path.join(asn_dir, "AS%d.cidr" % asn)
        old = read_nets(cache)
        url = ("https://stat.ripe.net/data/announced-prefixes/data.json"
               "?resource=AS%d" % asn)
        errors = []
        try:
            raw = read_url(url, ASN_TIMEOUT)
            doc = json.loads(raw.decode("utf-8", "replace"))
            nets = []
            for item in (doc.get("data") or {}).get("prefixes") or []:
                prefix = item.get("prefix") if isinstance(item, dict) else item
                if not prefix:
                    continue
                net = ipaddress.ip_network(str(prefix), strict=False)
                if net.version == 4:
                    nets.append(net)
            nets = validate_prefixes(nets, "AS%d" % asn)
            if old:
                ratio = coverage_ratio(old, nets)
                if ratio < MIN_COVERAGE:
                    raise ValueError("shrank to %.4f of LKG" % ratio)
            nets = union_cidrs(nets)
            backup(cache)
            write_nets_atomic(cache, nets)
            record_source(states, "AS%d" % asn, url, len(nets), "ok", None)
            states["AS%d" % asn]["sha256"] = sha256_bytes(raw)
            ok += 1
        except Exception as exc:
            errors.append(str(exc))
            record_source(states, "AS%d" % asn, url, len(old),
                          "lkg" if old else "error", "; ".join(errors))
            failed += 1
            log("WARNING: AS%d announced prefixes failed (%s); LKG=%d"
                % (asn, exc, len(old)))
    log("ASN sources: %d updated, %d kept from LKG/empty" % (ok, failed))
    return ok


def fetch_all(root):
    fromstatus = {"version": AGG_VERSION, "fetched_at": now_utc(), "sources": {}}
    states = fromstatus["sources"]
    os.makedirs(os.path.join(root, "sources"), exist_ok=True)
    os.makedirs(os.path.join(root, "asn.d"), exist_ok=True)
    for path in (os.path.join(root, "own.cidr"), os.path.join(root, "exit.cidr")):
        if not os.path.exists(path):
            with open(path, "w", encoding="utf-8"):
                pass
    failures = 0
    for entry in REGISTRY:
        role = entry.get("role")
        if role == "manual":
            path = os.path.join(root, "own.cidr" if entry["name"].endswith("direct")
                                else "exit.cidr")
            try:
                nets = read_nets(path)
                record_source(states, entry["name"], "local:" + path, len(nets), "ok", None)
                with open(path, "rb") as fh:
                    states[entry["name"]]["sha256"] = sha256_bytes(fh.read())
            except Exception as exc:
                record_source(states, entry["name"], "local:" + path, 0, "error", str(exc))
                failures += 1
            continue
        if entry.get("kind") == "ripe-announced":
            continue
        if entry.get("kind") == "rdap-inetnum":
            continue
        if entry.get("kind") == "bgp-tools":
            if not fetch_bgp_tools(entry, root, states) and entry.get("required"):
                if states.get(entry["name"], {}).get("status") == "error":
                    failures += 1
            continue
        if not fetch_source(entry, root, states) and entry.get("required"):
            if states.get(entry["name"], {}).get("status") == "error":
                failures += 1
    fetch_asns(root, states)
    failures += fetch_rdap(root, states)
    write_json_atomic(os.path.join(root, "sources", "source-status.json"), fromstatus)
    return failures


def reviewed_networks(root, refresh):
    # Panel-verified leases; no host inventory or network calls on the node.
    try:
        with open(os.path.join(root, "reviewed-v1.json"), encoding="utf-8") as f:
            rows = json.load(f)
        if not isinstance(rows, dict) or len(rows) > 16:
            raise ValueError("unexpected review list")
        nets = []
        now = time.time()
        for prefix, verified in rows.items():
            net = ipaddress.IPv4Network(prefix)
            if (str(net) != prefix or net.prefixlen != 24
                    or type(verified) is not int):
                raise ValueError("unexpected review network")
            if (not net.is_global or net.is_multicast
                    or net.is_reserved):
                continue
            if 0 <= now - verified < 36 * 3600:
                nets.append(net)
        return nets
    except FileNotFoundError:
        return []
    except Exception as exc:
        log("review excluded: " + type(exc).__name__)
        return []


def build(root, write_status=True):
    warnings = []
    groups = []
    missing_required = []
    for entry in REGISTRY:
        if entry.get("role") != "prefixes" or entry.get("kind") in (
                "ripe-announced", "local-cidr"):
            continue
        path = os.path.join(root, "sources", entry["name"] + ".cidr")
        if not os.path.exists(path):
            warnings.append("source %s has no LKG snapshot" % entry["name"])
            if entry.get("required"):
                missing_required.append(entry["name"])
            continue
        groups.append(read_nets(path))
    asn_files = sorted(glob.glob(os.path.join(root, "asn.d", "AS*.cidr")))
    for path in asn_files:
        groups.append(read_nets(path))
    if not asn_files:
        warnings.append("no per-ASN cache yet")
        if any(e.get("kind") == "ripe-announced" and e.get("required")
               for e in REGISTRY):
            missing_required.append("asn-announced")
    own = read_nets(os.path.join(root, "own.cidr"))
    forced = read_nets(os.path.join(root, "exit.cidr"))
    if missing_required:
        raise SystemExit("required sources without LKG: %s"
                         % ", ".join(sorted(set(missing_required))))
    groups.append(reviewed_networks(root, False))
    direct_pre = validate_prefixes(union_cidrs(*groups, own), "union")
    if len(direct_pre) < MIN_PREFIXES:
        raise SystemExit("union is too small: %d prefixes (minimum %d)"
                         % (len(direct_pre), MIN_PREFIXES))
    merged_path = os.path.join(root, "merged_v4.cidr")
    forced_path = os.path.join(root, "forced_exit_v4.cidr")
    try:
        old_merged = read_nets(merged_path)
    except ValueError:
        warnings.append("existing merged_v4.cidr is unreadable; guard skipped")
        old_merged = []
    if old_merged:
        ratio = coverage_ratio(old_merged, direct_pre)
        if ratio < MIN_COVERAGE:
            raise SystemExit("coverage guard: new base keeps only %.4f of LKG"
                             % ratio)
    merged = subtract_forced(direct_pre, forced)
    merged = validate_prefixes(merged, "merged")
    if len(merged) < MIN_PREFIXES:
        raise SystemExit("merged direct list is too small: %d prefixes"
                         % len(merged))
    backup(merged_path)
    backup(forced_path)
    write_nets_atomic(merged_path, merged)
    write_nets_atomic(forced_path, union_cidrs(forced))
    log("built merged=%d forced_exit=%d from %d source groups"
        % (len(merged), len(forced), len(groups)))
    if write_status:
        status_path = os.path.join(root, "status.json")
        status = read_json(status_path, {})
        status.update({
            "aggregator_version": AGG_VERSION,
            "last_aggregate_at": now_utc(),
            "source_status": "sources/source-status.json",
            "source_warnings": warnings,
            "merged_v4": len(merged),
            "forced_exit_v4": len(forced),
        })
        status.pop("aggregate_error", None)
        write_json_atomic(status_path, status)
    return {"merged": len(merged), "forced_exit": len(forced),
            "warnings": warnings}


def mark_error(root, message):
    status_path = os.path.join(root, "status.json")
    status = read_json(status_path, {})
    status["aggregator_version"] = AGG_VERSION
    status["last_aggregate_attempt"] = now_utc()
    status["aggregate_error"] = message
    write_json_atomic(status_path, status)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Smart Route RU base aggregator")
    parser.add_argument("--root", default=ROOT)
    parser.add_argument("--parse", nargs=2, metavar=("KIND", "FILE"))
    parser.add_argument("--fetch", action="store_true")
    parser.add_argument("--build", action="store_true")
    # The panel-managed wrapper runs the nightly job as `--run`; keep it an
    # explicit alias of the default fetch+build pass instead of letting the
    # systemd unit die on an unrecognized argument.
    parser.add_argument("--run", action="store_true",
                        help="fetch and rebuild in one pass (default action)")
    args = parser.parse_args(argv)
    if args.parse:
        kind, path = args.parse
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        parsed = source_parse(kind, text)
        if isinstance(parsed, dict):
            print(json.dumps(parsed, ensure_ascii=False, sort_keys=True))
        else:
            for net in sorted(parsed, key=lambda n: (int(n.network_address), n.prefixlen)):
                print(net)
        return 0
    root = args.root
    os.makedirs(os.path.join(root, "sources"), exist_ok=True)
    os.makedirs(os.path.join(root, "asn.d"), exist_ok=True)
    try:
        if args.build:
            build(root)
            return 0
        if args.fetch:
            failures = fetch_all(root)
            return 1 if failures else 0
        failures = fetch_all(root)
        build(root)
        return 1 if failures else 0
    except SystemExit as exc:
        if exc.code not in (0, None):
            mark_error(root, str(exc))
        raise
    except Exception as exc:
        mark_error(root, str(exc))
        log("ERROR: %s" % exc)
        return 1


if __name__ == "__main__":
    sys.exit(main())
'''


def build_aggregate_py():
    """Standalone host-side aggregator payload (no panel code needed)."""
    registry = []
    for entry in REGISTRY_SOURCES:
        row = {key: value for key, value in entry.items() if key != 'path'}
        row['urls'] = list(row.get('urls') or ())
        registry.append(row)
    source = _AGG_PART1 + _AGG_PART2 + _AGG_PART3
    return (source
            .replace('__SMARTR_DIR__', SMARTR_DIR)
            .replace('__MIN_PREFIXES__', str(SMARTR_MIN_PREFIXES))
            .replace('__MIN_COVERAGE__', repr(SMARTR_MIN_COVERAGE))
            .replace('__AGG_VERSION__', str(SMARTR_AGG_VERSION))
            .replace('__REGISTRY_JSON__',
                     json.dumps(registry, ensure_ascii=False,
                                separators=(',', ':')))
            .replace('__ASNS_JSON__',
                     json.dumps(load_asn_registry(), ensure_ascii=False,
                                separators=(',', ':'))))


_AGG_WRAPPER_TEMPLATE = '''#!/bin/bash
# Smart Route RU base aggregator (panel-managed): full nightly rebuild.
# 02:00 MSK == 23:00 UTC. The hourly apply timer stays untouched; this
# wrapper only refreshes the base and then reuses the existing apply path.
SMARTR_AGG_VERSION=__AGG_VERSION__
set -u -o pipefail
DIR="${SMARTR_ROOT:-__SMARTR_DIR__}"
PY="$DIR/aggregate.py"
UPDATER="__SMARTR_BIN__"
LOCK="${SMARTR_LOCK:-/run/smartroute.lock}"
MODE=run
case "${1:-}" in
  --build-only) MODE=build ;;
  --fetch-only) MODE=fetch ;;
  --apply-only) MODE=apply ;;
  "") ;;
  *) echo "usage: $0 [--build-only|--fetch-only|--apply-only]" >&2; exit 2 ;;
esac
__FLOCK_FN__
command -v flock >/dev/null 2>&1 || { echo "smartroute: flock not found; refusing to run without the host lock" >&2; exit 1; }
# Хостовый lock общий с hourly updater: два полных прохода не идут параллельно.
exec 9>"$LOCK" || { echo "smartroute: cannot open lock $LOCK" >&2; exit 1; }
_smartroute_flock_wait || { echo "smartroute: another update is running" >&2; exit 1; }
trap 'flock -u 9 2>/dev/null || true' EXIT
mkdir -p "$DIR/sources" "$DIR/asn.d" "$DIR/instances"
if [ "$MODE" = apply ]; then
  # apply-only ничего не трогает: touch сделал бы own/exit новее merged.
  flock -u 9 2>/dev/null || true
  trap - EXIT
  exec "$UPDATER" --apply-only
fi
[ -e "$DIR/own.cidr" ] || : > "$DIR/own.cidr"
[ -e "$DIR/exit.cidr" ] || : > "$DIR/exit.cidr"
if ! timeout 1500s python3 "$PY" --"$MODE" --root "$DIR"; then
  echo "smartroute: aggregate failed; previous base kept" >&2
  exit 1
fi
flock -u 9 2>/dev/null || true
trap - EXIT
case "$MODE" in
  build) echo "smartroute: aggregate build-only done"; exit 0 ;;
  fetch) echo "smartroute: aggregate fetch-only done"; exit 0 ;;
esac
"$UPDATER" --apply-only
'''


def build_aggregate_script():
    """Host-side /usr/local/sbin/smartroute-update-aggregate.sh."""
    return (_AGG_WRAPPER_TEMPLATE
            .replace('__AGG_VERSION__', str(SMARTR_AGG_VERSION))
            .replace('__SMARTR_DIR__', SMARTR_DIR)
            .replace('__SMARTR_BIN__', SMARTR_BIN)
            .replace('__FLOCK_FN__', HOST_FLOCK_WAIT_FN.rstrip()))


_SMARP_AGG_SERVICE = '''[Unit]
Description=Smart Route RU base nightly aggregator

[Service]
Type=oneshot
ExecStart=__AGG_BIN__
TimeoutStartSec=1800
Nice=10
'''

_SMARP_AGG_TIMER = '''[Unit]
Description=Smart Route RU base nightly aggregator timer

[Timer]
# 02:00 MSK == 23:00 UTC. The UTC suffix is mandatory: OnCalendar without a
# timezone uses the host's local zone (host-a is Asia/Kolkata), which shifted the
# run to 20:30 MSK / 07:00 MSK instead of 02:00. No RandomizedDelaySec: the
# owner asked for exactly 02:00, not "around two". Persistent=true catches a
# run missed while the host was down; OnBootSec keeps a fresh host from
# waiting a whole day.
OnCalendar=__NIGHTLY_CALENDAR__
Persistent=true
OnBootSec=10min
Unit=smartroute-aggregate.service

[Install]
WantedBy=timers.target
'''


def build_aggregate_units():
    return {
        'service': _SMARP_AGG_SERVICE.replace('__AGG_BIN__', SMARTR_AGG_BIN),
        'timer': _SMARP_AGG_TIMER.replace('__NIGHTLY_CALENDAR__',
                                          SMARTR_NIGHTLY_CALENDAR),
    }


_AGG_SYNC_TEMPLATE = '''#!/bin/bash
# Idempotent Smart Route aggregator install/upgrade (panel-managed).
set -eu
__FLOCK_FN__
exec 9>/run/smartroute.lock
_smartroute_flock_wait || { echo "smartroute-aggregator: another host operation is running"; exit 1; }
if ! command -v systemctl >/dev/null 2>&1; then
  echo "smartroute-aggregator: unsupported no-systemd"; exit 0
fi
DIR=__SMARTR_DIR__
WRAP=__AGG_BIN__
PY=__AGG_PY_PATH__
AGG_TIMER=__AGG_TIMER_PATH__
AGG_SVC=__AGG_SERVICE_PATH__
TS=$(date +%Y%m%d-%H%M%S)
if [ -f "$WRAP" ] && ! grep -q 'Smart Route RU base aggregator (panel-managed' "$WRAP"; then
  echo "smartroute-aggregator: foreign"; exit 3
fi
NEED=no
grep -qxF 'SMARTR_AGG_VERSION=__AGG_VERSION__' "$WRAP" 2>/dev/null || NEED=yes
test -f "$PY" || NEED=yes
grep -qF 'reviewed-v1.json' "$PY" 2>/dev/null || NEED=yes
grep -qxF 'OnCalendar=__NIGHTLY_CALENDAR__' "$AGG_TIMER" 2>/dev/null || NEED=yes
grep -qxF 'Unit=smartroute-aggregate.service' "$AGG_TIMER" 2>/dev/null || NEED=yes
grep -qxF 'ExecStart=__AGG_BIN__' "$AGG_SVC" 2>/dev/null || NEED=yes
if [ "$NEED" = no ]; then
  echo "smartroute-aggregator: unchanged"; exit 0
fi
mkdir -p "$DIR/sources" "$DIR/asn.d" "$DIR/instances"
# create-if-missing: touch существующих own/exit сделал бы их новее merged и
# следующий hourly --apply-only отказал бы freshness guard-ом.
[ -e "$DIR/own.cidr" ] || : > "$DIR/own.cidr"
[ -e "$DIR/exit.cidr" ] || : > "$DIR/exit.cidr"
TMPD=$(mktemp -d) || { echo "smartroute-aggregator: failed no-tmp"; exit 1; }
BAKS=""
cleanup() { rm -rf "$TMPD"; }
trap cleanup EXIT
cat > "$TMPD/aggregate.py" <<'SMARTPY2'
__AGG_PY__SMARTPY2
cat > "$TMPD/aggregate.sh" <<'SMARPAGG2'
__AGG_SH__SMARPAGG2
cat > "$TMPD/agg.timer" <<'SMARPAGGTMR2'
__AGG_TIMER_UNIT__SMARPAGGTMR2
cat > "$TMPD/agg.service" <<'SMARPAGGSVC2'
__AGG_SERVICE_UNIT__SMARPAGGSVC2
bash -n "$TMPD/aggregate.sh" || { echo "smartroute-aggregator: failed bash-n"; exit 1; }
python3 -m py_compile "$TMPD/aggregate.py" || { echo "smartroute-aggregator: failed py-compile"; exit 1; }
backup() {
  if [ -f "$1" ]; then
    cp -a "$1" "$1.bak.$TS" || { echo "smartroute-aggregator: failed backup $1"; exit 1; }
    cmp -s "$1" "$1.bak.$TS" || { echo "smartroute-aggregator: failed backup verification"; exit 1; }
    BAKS="${BAKS:+$BAKS,}$1.bak.$TS"
    ls -1t "$1".bak.* 2>/dev/null | tail -n +6 | while IFS= read -r old; do rm -f "$old"; done
  fi
}
install_file() {
  backup "$2"
  cat "$1" > "$2.tmp.$$" && chmod "$3" "$2.tmp.$$" && mv -f "$2.tmp.$$" "$2" \
    || { echo "smartroute-aggregator: failed write $2"; exit 1; }
}
install_file "$TMPD/aggregate.py" "$PY" 0644
install_file "$TMPD/aggregate.sh" "$WRAP" 0755
install_file "$TMPD/agg.timer" "$AGG_TIMER" 0644
install_file "$TMPD/agg.service" "$AGG_SVC" 0644
systemctl daemon-reload
systemctl enable smartroute-aggregate.service >/dev/null 2>&1
systemctl enable --now smartroute-aggregate.timer >/dev/null 2>&1
systemctl restart smartroute-aggregate.timer
sleep 1
if ! systemctl list-timers smartroute-aggregate.timer --no-legend 2>/dev/null | grep -q .; then
  echo "smartroute-aggregator: failed not-armed backup=${BAKS:-none}"; exit 1
fi
echo "smartroute-aggregator: installed backup=${BAKS:-none}"
'''


def build_aggregator_sync_script():
    """Install/upgrade the aggregator and its units on an existing host."""
    return (_AGG_SYNC_TEMPLATE
            .replace('__FLOCK_FN__', HOST_FLOCK_WAIT_FN.rstrip())
            .replace('__SMARTR_DIR__', SMARTR_DIR)
            .replace('__AGG_BIN__', SMARTR_AGG_BIN)
            .replace('__AGG_PY_PATH__', SMARTR_AGG_PY)
            .replace('__AGG_TIMER_PATH__', SMARTR_AGG_TIMER_UNIT)
            .replace('__AGG_SERVICE_PATH__', SMARTR_AGG_SERVICE_UNIT)
            .replace('__AGG_VERSION__', str(SMARTR_AGG_VERSION))
            .replace('__NIGHTLY_CALENDAR__', SMARTR_NIGHTLY_CALENDAR)
            .replace('__AGG_PY__', build_aggregate_py())
            .replace('__AGG_SH__', build_aggregate_script())
            .replace('__AGG_SERVICE_UNIT__', build_aggregate_units()['service'])
            .replace('__AGG_TIMER_UNIT__', build_aggregate_units()['timer']))


def build_update_script():
    """The host-side /usr/local/sbin/smartroute-update.sh."""
    sources_v4 = ' '.join(SOURCES_V4)
    sources_v6 = ' '.join(SOURCES_V6)
    asns = ' '.join(str(row['asn']) for row in load_asn_registry())
    apply = render_container_script(
        CONTAINER_APPLY_FINAL, config_path='/opt/amnezia/awg/awg0.conf',
        subnet_default='')
    return f'''#!/bin/bash
# Smart Route prefix updater (panel-managed, host-level).
# Country sources and RU-provider ASNs are UNIONED, not first-success. The
# downloaded list is coverage-checked before replacing the last known good.
SMARTR_SCRIPT_VERSION={SMARTR_SCRIPT_VERSION}
set -u -o pipefail
SMARTR_DIR="{SMARTR_DIR}"
V4_FILE="{SMARTR_V4}"
V6_FILE="{SMARTR_V6}"
ASN_FILE="{SMARTR_ASN}"
ASN_DIR="{SMARTR_ASN_DIR}"
OWN_FILE="{SMARTR_OWN}"
EXIT_FILE="{SMARTR_EXIT}"
MERGED_FILE="{SMARTR_MERGED}"
FORCED_FILE="{SMARTR_FORCED}"
STATUS_FILE="{SMARTR_STATUS}"
SOURCES_DIR="{SMARTR_SOURCES_DIR}"
SOURCE_STATUS_FILE="{SMARTR_SOURCE_STATUS}"
INSTANCES_DIR="{SMARTR_INSTANCES}"
MIN_PREFIXES={SMARTR_MIN_PREFIXES}
MIN_COVERAGE={SMARTR_MIN_COVERAGE}
ASNS="{asns}"
SOURCES_V4="{sources_v4}"
SOURCES_V6="{sources_v6}"
LOCK_FILE="/run/smartroute.lock"
SRC4=""; SRC6=""; ERR=""

log() {{ echo "$(date '+%F %T') $1"; }}

{HOST_FLOCK_WAIT_FN}
ripe_parse() {{ # $1 = family; reads stdin (delegated file), prints CIDRs
  local prog
  prog=$(mktemp)
  cat > "$prog" <<'PYEOF'
{_RIPE_PARSE_PY}PYEOF
  python3 "$prog" "$1" /dev/stdin
  rm -f "$prog"
}}

coverage_ok() {{ # $1 = old file, $2 = candidate; never accept a silent shrink
  local prog ratio rc
  prog=$(mktemp)
  cat > "$prog" <<'PYEOF'
{_COVERAGE_PY}PYEOF
  ratio=$(python3 "$prog" "$1" "$2" "$MIN_COVERAGE")
  rc=$?
  rm -f "$prog"
  log "coverage $2 vs $1: $ratio (required $MIN_COVERAGE)"
  return $rc
}}

fetch_base() {{ # union of every usable country source
  local out tmp n url
  out=$(mktemp "$SMARTR_DIR/.ru_v4.XXXXXX") || return 1
  for url in $SOURCES_V4; do
    tmp=$(mktemp)
    case $url in
      *delegated-ripencc*)
        curl -fsSL --max-time 180 "$url" 2>/dev/null | ripe_parse ipv4 > "$tmp" 2>/dev/null || true ;;
      *)
        curl -fsSL --max-time 90 "$url" 2>/dev/null | grep -E '^([0-9]{{1,3}}\\.){{3}}[0-9]{{1,3}}/[0-9]{{1,2}}$' > "$tmp" 2>/dev/null || true ;;
    esac
    n=$(awk 'NF{{c++}} END{{print c+0}}' "$tmp")
    if [ "$n" -ge "$MIN_PREFIXES" ]; then
      cat "$tmp" >> "$out"
      SRC4="${{SRC4:+$SRC4,}}$url"
    else
      log "source $url gave $n prefixes - skipped"
    fi
    rm -f "$tmp"
  done
  # Ночной агрегатор ведёт расширенный реестр (RIPE/GeoIP/ASN/сервисы) и его
  # LKG-снимки; hourly-пересборка обязана их сохранять, а не откатывать базу
  # к трём legacy-источникам.
  for cache in "$SOURCES_DIR"/*.cidr; do
    [ -f "$cache" ] || continue
    if ! cat "$cache" >> "$out"; then
      rm -f "$out"
      log "registry source union failed - old base kept"
      return 1
    fi
  done
  sort -u "$out" -o "$out"
  n=$(awk 'NF{{c++}} END{{print c+0}}' "$out")
  if [ "$n" -lt "$MIN_PREFIXES" ]; then
    rm -f "$out"
    return 1
  fi
  if ! coverage_ok "$V4_FILE" "$out"; then
    rm -f "$out"
    return 1
  fi
  mv "$out" "$V4_FILE"
}}

fetch_asns() {{ # independent per-ASN last-known-good caches
  local prog out tmp n asn cache
  prog=$(mktemp)
  cat > "$prog" <<'PYEOF'
{_ASN_PARSE_PY}PYEOF
  out=$(mktemp "$SMARTR_DIR/.asn_v4.XXXXXX") || {{ rm -f "$prog"; return 1; }}
  mkdir -p "$ASN_DIR" || {{ rm -f "$prog" "$out"; return 1; }}
  for asn in $ASNS; do
    cache="$ASN_DIR/AS$asn.cidr"
    tmp=$(mktemp "$ASN_DIR/.AS$asn.XXXXXX") || {{ rm -f "$prog" "$out"; return 1; }}
    if curl -fsSL --max-time 60 "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS$asn" 2>/dev/null | python3 "$prog" > "$tmp" 2>/dev/null; then
      n=$(awk 'NF{{c++}} END{{print c+0}}' "$tmp")
      if [ "$n" -gt 0 ] && coverage_ok "$cache" "$tmp"; then
        if mv "$tmp" "$cache"; then tmp=""; else log "AS$asn cache write failed - old cache kept"; fi
      else
        log "AS$asn candidate empty or shrunk - old cache kept"
      fi
    else
      log "AS$asn download failed - old cache kept"
    fi
    [ -z "$tmp" ] || rm -f "$tmp"
  done
  rm -f "$prog"
  # Объединение строится из ВСЕХ cache-файлов: рост одного ASN не может
  # замаскировать потерю другого и вытеснить его старый список.
  for cache in "$ASN_DIR"/AS*.cidr; do
    [ -f "$cache" ] || continue
    if ! cat "$cache" >> "$out"; then
      rm -f "$out"
      log "ASN cache union failed - old aggregate kept"
      return 1
    fi
  done
  sort -u "$out" -o "$out"
  n=$(awk 'NF{{c++}} END{{print c+0}}' "$out")
  if [ "$n" -eq 0 ]; then
    rm -f "$out"
    if [ -s "$ASN_FILE" ]; then
      log "no per-ASN cache yet - legacy aggregate kept"
      return 0
    fi
    return 1
  fi
  mv "$out" "$ASN_FILE"
}}

fetch_v6() {{ # IPv6 stays blocked on exit links; the list is informational
  local tmp n url
  for url in $SOURCES_V6; do
    tmp=$(mktemp "$SMARTR_DIR/.ru_v6.XXXXXX") || return 1
    case $url in
      *delegated-ripencc*)
        curl -fsSL --max-time 180 "$url" 2>/dev/null | ripe_parse ipv6 > "$tmp" 2>/dev/null || true ;;
      *)
        curl -fsSL --max-time 90 "$url" 2>/dev/null | grep -E '^[0-9a-fA-F:]{{2,}}/[0-9]{{1,3}}$' > "$tmp" 2>/dev/null || true ;;
    esac
    sort -u "$tmp" -o "$tmp" 2>/dev/null
    n=$(awk 'NF{{c++}} END{{print c+0}}' "$tmp")
    if [ "$n" -ge 100 ]; then
      mv "$tmp" "$V6_FILE"
      SRC6="$url"
      return 0
    fi
    rm -f "$tmp"
  done
  return 1
}}

build_merged() {{
  local prog
  prog=$(mktemp)
  cat > "$prog" <<'PYEOF'
{_ROUTE_BUILD_PY}PYEOF
  timeout 120s python3 "$prog" "$V4_FILE" "$ASN_FILE" "$OWN_FILE" "$EXIT_FILE" "$MERGED_FILE" "$FORCED_FILE" "$MIN_PREFIXES" "$MIN_COVERAGE"
  local rc=$?
  rm -f "$prog"
  return $rc
}}

write_status() {{
python3 - "$SRC4" "$SRC6" "$ERR" "${{1:-}}" <<'PYEOF'
import json, sys, os, time
src4, src6, err = sys.argv[1:4]
mode = sys.argv[4] if len(sys.argv) > 4 else ""
def count(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return sum(1 for line in fh if line.strip() and not line.startswith("#"))
    except OSError:
        return 0
base = count("{SMARTR_V4}")
merged = count("{SMARTR_MERGED}")
try:
    with open("{SMARTR_STATUS}", encoding="utf-8") as fh:
        doc = json.load(fh)
    if not isinstance(doc, dict):
        doc = {{}}
except Exception:
    doc = {{}}
# Merge, never replace: nightly aggregate_error/source_warnings must survive
# a manual "update now" that only refreshes the legacy lists.
update = {{
    "prefixes_v4": merged or base,
    "prefixes_v6": count("{SMARTR_V6}"),
    "base_prefixes_v4": base,
    "asn_prefixes_v4": count("{SMARTR_ASN}"),
    "merged_v4": merged,
    "forced_exit_v4": count("{SMARTR_FORCED}"),
    "error": err or None,
}}
if mode != "apply":
    # apply-only does not fetch a list: keep the last list update timestamp.
    update.update({{
        "source_v4": src4 or "cached union",
        "source_v6": src6 or "cached",
        "updated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
    }})
doc.update(update)
with open("{SMARTR_STATUS}", "w", encoding="utf-8") as fh:
    json.dump(doc, fh)
    fh.write("\\n")
PYEOF
}}

apply_lists() {{ # применить уже собранную пару merged/forced, без пересборки
  local c failed=0 containers
  if [ ! -s "$MERGED_FILE" ] || [ ! -f "$FORCED_FILE" ]; then
    log "apply: merged/forced prefix list is missing or empty; existing routes kept"
    return 1
  fi
  # Явный freshness guard: если ручные списки новее собранной базы, молча
  # применять старую базу нельзя. Нужен --build-only, иначе apply падает.
  if [ "$OWN_FILE" -nt "$MERGED_FILE" ] || [ "$EXIT_FILE" -nt "$MERGED_FILE" ]; then
    log "apply: manual lists are newer than merged_v4.cidr; run --build-only first"
    return 1
  fi
  if ! containers=$(timeout 30s docker ps --format '{{{{.Names}}}}' 2>/dev/null); then
    log "apply: docker is unavailable; existing routes kept"
    return 1
  fi
  for marker in "$INSTANCES_DIR"/*; do
    [ -f "$marker" ] || continue
    c=$(basename "$marker")
    printf '%s\\n' "$containers" | grep -Fx "$c" >/dev/null || continue
    timeout 60s docker cp "$MERGED_FILE" "$c:/tmp/smartr_v4.cidr" 2>/dev/null || {{ log "apply: $c merged copy failed, skipped"; failed=1; continue; }}
    timeout 60s docker cp "$FORCED_FILE" "$c:/tmp/smartr_exit_v4.cidr" 2>/dev/null || {{ log "apply: $c forced-exit copy failed, skipped"; failed=1; continue; }}
    if ! timeout 120s docker exec -i "$c" bash -s <<'APPEOF'
{apply}APPEOF
    then
      log "apply: $c failed - last-known-good restored, retrying on the next update"
      failed=1
    fi
  done
  return "$failed"
}}

apply_instances() {{ # rebuild path: default hourly/manual "update now"
  if ! build_merged; then
    log "apply: no valid prefix list; existing routes kept"
    return 1
  fi
  apply_lists
}}

exec 9>"$LOCK_FILE" || exit 1
_smartroute_flock_wait || {{ log "another update is running"; exit 1; }}
mkdir -p "$SMARTR_DIR" "$INSTANCES_DIR" "$ASN_DIR"
ensure_inputs() {{ # создать manual-файлы только если их нет
  [ -e "$OWN_FILE" ] || : > "$OWN_FILE"
  [ -e "$EXIT_FILE" ] || : > "$EXIT_FILE"
}}

case "${{1:-}}" in
  --build-only)
    ensure_inputs
    build_merged
    exit $?
    ;;
  --apply-only)
    # Не трогаем own/exit: touch сделал бы их новее merged и валил бы
    # freshness guard на каждом штатном применении.
    if apply_lists; then
      write_status apply
      exit 0
    fi
    ERR="apply-only failed"
    write_status apply
    log "$ERR"
    exit 1
    ;;
esac

ensure_inputs

if ! fetch_base; then
  ERR="no complete RU base list; old list kept"
  log "$ERR"
fi
if ! fetch_asns; then
  log "WARNING: ASN list not updated (old file kept if any)"
fi
if ! fetch_v6; then
  log "WARNING: v6 list not updated (old file kept if any)"
fi
if ! apply_instances; then
  ERR="${{ERR:+$ERR; }}apply failed"
fi
write_status
log "update done"
[ -z "$ERR" ] || exit 1
'''


_SMARP_UNIT = '''[Unit]
Description=Smart Route prefix updater

[Service]
Type=oneshot
ExecStart={bin} --apply-only
'''

# NB: OnCalendar (not OnUnitActiveSec) on purpose. A monotonic
# OnUnitActiveSec timer is derived from the *service's* last activation and
# silently stops arming when that stamp is lost or stale (observed on host-a on
# 2026-11-19: ActiveState=active, Trigger=n/a, last trigger 9 days back, so
# the hourly re-apply never ran again). OnCalendar is absolute, and
# Persistent=true actually applies to it: a run missed while the host was
# down or the unit was rewritten is caught up instead of skipped.
_SMARP_TIMER = '''[Unit]
Description=Smart Route prefix updater timer

[Timer]
OnBootSec=2min
OnCalendar=*-*-* *:15:00
RandomizedDelaySec=300
Persistent=true
Unit=smartroute.service

[Install]
WantedBy=timers.target
'''


SMARTR_INSTALL_PHASES = ('prepare', 'script', 'units', 'activate',
                         'download', 'verify')

SMARTR_TIMER_UNIT = '/etc/systemd/system/smartroute.timer'
SMARTR_SERVICE_UNIT = '/etc/systemd/system/smartroute.service'

# One-shot repair of the timer/service units installed by panels up to
# v1.8.14. The rewritten unit is compared with the current template, not with a
# marker: a host that already carries the right file and is armed is a no-op,
# while a stale template from a future release is fixed too. Only units that
# still carry the panel's own Description are touched; a customised, masked or
# deliberately disabled timer is reported and left alone so the panel never
# fights the owner of the host.
_TIMER_MIGRATION_TEMPLATE = """#!/bin/bash
set -u
UNIT=__UNIT_PATH__
SVC=__SERVICE_PATH__
if ! command -v systemctl >/dev/null 2>&1; then
  echo "smartroute-timer: unsupported no-systemd"; exit 0
fi
if [ ! -f "$UNIT" ]; then
  echo "smartroute-timer: unsupported no-unit"; exit 0
fi
if ! grep -qx 'Description=Smart Route prefix updater timer' "$UNIT"; then
  echo "smartroute-timer: unsupported foreign-unit"; exit 0
fi
ENABLED=$(systemctl is-enabled smartroute.timer 2>/dev/null || true)
case "$ENABLED" in
  enabled|enabled-runtime|static|indirect|generated) ;;
  *) echo "smartroute-timer: unsupported disabled-${ENABLED:-unknown}"; exit 0 ;;
esac
TS=$(date +%Y%m%d-%H%M%S)
CHANGED=no
BAKS=""
# Assigned unconditionally: with `set -u` the arm check at the end reads
# AGG_TIMER even when the aggregator wrapper is not installed yet.
AGG_TIMER=__AGG_TIMER_PATH__
AGG_SVC=__AGG_SERVICE_PATH__
TMP=$(mktemp -d) || { echo "smartroute-timer: failed no-tmp"; exit 1; }
trap 'rm -rf "$TMP"' EXIT
cat > "$TMP/timer" <<'UNITEOF'
__TIMER_UNIT__UNITEOF
if ! cmp -s "$TMP/timer" "$UNIT"; then
  cp -a "$UNIT" "$UNIT.bak.$TS" || { echo "smartroute-timer: failed backup-failed"; exit 1; }
  BAKS="$UNIT.bak.$TS"
  cat "$TMP/timer" > "$UNIT" || { echo "smartroute-timer: failed write-failed"; exit 1; }
  CHANGED=yes
fi
if [ -f "$SVC" ] && grep -qx 'Description=Smart Route prefix updater' "$SVC"; then
  cat > "$TMP/service" <<'SVCEOF'
__SERVICE_UNIT__SVCEOF
  if ! cmp -s "$TMP/service" "$SVC"; then
    cp -a "$SVC" "$SVC.bak.$TS" || { echo "smartroute-timer: failed backup-failed"; exit 1; }
    BAKS="${BAKS:+$BAKS,}$SVC.bak.$TS"
    cat "$TMP/service" > "$SVC" || { echo "smartroute-timer: failed write-failed"; exit 1; }
    CHANGED=yes
  fi
fi
if [ -x __AGG_BIN__ ]; then
if [ -f "$AGG_TIMER" ] && ! grep -qx 'Description=Smart Route RU base nightly aggregator timer' "$AGG_TIMER"; then
  echo "smartroute-timer: aggregate timer is foreign; left alone"
else
  cat > "$TMP/agg_timer" <<'AGGTE'
__AGG_TIMER_UNIT__AGGTE
  cat > "$TMP/agg_svc" <<'AGGSE'
__AGG_SERVICE_UNIT__AGGSE
  if ! cmp -s "$TMP/agg_timer" "$AGG_TIMER"; then
    if [ -f "$AGG_TIMER" ]; then cp -a "$AGG_TIMER" "$AGG_TIMER.bak.$TS" || { echo "smartroute-timer: failed backup-failed"; exit 1; }; BAKS="${BAKS:+$BAKS,}$AGG_TIMER.bak.$TS"; fi
    cat "$TMP/agg_timer" > "$AGG_TIMER" || { echo "smartroute-timer: failed write-failed"; exit 1; }
    CHANGED=yes
  fi
  if ! cmp -s "$TMP/agg_svc" "$AGG_SVC"; then
    if [ -f "$AGG_SVC" ]; then cp -a "$AGG_SVC" "$AGG_SVC.bak.$TS" || { echo "smartroute-timer: failed backup-failed"; exit 1; }; BAKS="${BAKS:+$BAKS,}$AGG_SVC.bak.$TS"; fi
    cat "$TMP/agg_svc" > "$AGG_SVC" || { echo "smartroute-timer: failed write-failed"; exit 1; }
    CHANGED=yes
  fi
fi
fi
if [ "$CHANGED" = yes ]; then
  systemctl daemon-reload || { echo "smartroute-timer: failed daemon-reload backup=${BAKS:-none}"; exit 1; }
fi
ARMED=no
systemctl list-timers smartroute.timer --no-legend 2>/dev/null | grep -q . && ARMED=yes
if [ "$CHANGED" = no ] && [ "$ARMED" = yes ]; then
  echo "smartroute-timer: unchanged"; exit 0
fi
systemctl enable smartroute.timer >/dev/null 2>&1
systemctl restart smartroute.timer || { echo "smartroute-timer: failed restart backup=${BAKS:-none}"; exit 1; }
if [ -f "$AGG_TIMER" ] && [ -x __AGG_BIN__ ] && grep -qx 'Description=Smart Route RU base nightly aggregator timer' "$AGG_TIMER"; then
  systemctl enable smartroute-aggregate.timer >/dev/null 2>&1
  systemctl restart smartroute-aggregate.timer 2>/dev/null || true
fi
sleep 1
if systemctl list-timers smartroute.timer --no-legend 2>/dev/null | grep -q .; then
  echo "smartroute-timer: migrated backup=${BAKS:-none}"
else
  echo "smartroute-timer: failed not-armed backup=${BAKS:-none}"
  exit 1
fi
"""


def build_timer_migration_script():
    """Rewrite the panel-managed timer/service units once, idempotently."""
    return (_TIMER_MIGRATION_TEMPLATE
            .replace('__UNIT_PATH__', SMARTR_TIMER_UNIT)
            .replace('__SERVICE_PATH__', SMARTR_SERVICE_UNIT)
            .replace('__AGG_TIMER_PATH__', SMARTR_AGG_TIMER_UNIT)
            .replace('__AGG_SERVICE_PATH__', SMARTR_AGG_SERVICE_UNIT)
            .replace('__AGG_BIN__', SMARTR_AGG_BIN)
            .replace('__TIMER_UNIT__', _SMARP_TIMER)
            .replace('__SERVICE_UNIT__', _SMARP_UNIT.format(bin=SMARTR_BIN))
            .replace('__AGG_TIMER_UNIT__', build_aggregate_units()['timer'])
            .replace('__AGG_SERVICE_UNIT__', build_aggregate_units()['service']))


_review_folder = None


def configure_review(folder):
    global _review_folder
    _review_folder = Path(folder)


def _review_seed(path=None):
    """Seed only a fresh installation; the next scheduled pass refreshes it."""
    if path is None:
        if _review_folder is None:
            return ""
        path = _review_folder / "verified.json"
    try:
        rows = json.loads(path.read_bytes())
        if not isinstance(rows, dict) or len(rows) > 16:
            return ''
        safe = {}
        for key, stamp in rows.items():
            net = ipaddress.IPv4Network(key)
            if (str(net) == key and net.is_global and net.prefixlen == 24
                    and not net.is_multicast and not net.is_reserved
                    and type(stamp) is int and 0 <= time.time() - stamp < 36 * 3600):
                safe[key] = stamp
        if not safe:
            return ''
        target = SMARTR_DIR + '/reviewed-v1.json'
        return (f'if [ ! -e {target} ]; then (umask 077; set -C; '
                f'printf "%s" {shlex.quote(json.dumps(safe))} > {target}); fi\n')
    except (OSError, ValueError, TypeError):
        return ''


def _install_phase_body(phase):
    """One install phase. Every action echoes one line the panel logs."""
    if phase == 'prepare':
        return f'''mkdir -p {SMARTR_DIR} {SMARTR_INSTANCES} {SMARTR_SOURCES_DIR} {SMARTR_ASN_DIR}
echo "smartroute: prepare: directories ready ({SMARTR_DIR}, {SMARTR_INSTANCES}, {SMARTR_SOURCES_DIR})"
[ -e {SMARTR_OWN} ] || : > {SMARTR_OWN}
[ -e {SMARTR_EXIT} ] || : > {SMARTR_EXIT}
echo "smartroute: prepare: ownership and forced-exit files ready ({SMARTR_OWN}, {SMARTR_EXIT})"
'''
    if phase == 'script':
        return f'''cat > {SMARTR_BIN} <<'SMARPBIN'
{build_update_script()}SMARPBIN
chmod +x {SMARTR_BIN}
echo "smartroute: script: updater written to {SMARTR_BIN}"
cat > {SMARTR_AGG_BIN} <<'SMARPAGG'
{build_aggregate_script()}SMARPAGG
chmod +x {SMARTR_AGG_BIN}
echo "smartroute: script: base aggregator written to {SMARTR_AGG_BIN}"
cat > {SMARTR_AGG_PY} <<'SMARTPY'
{build_aggregate_py()}SMARTPY
chmod 0644 {SMARTR_AGG_PY}
python3 -m py_compile {SMARTR_AGG_PY}
{_review_seed()}
echo "smartroute: script: aggregator program written to {SMARTR_AGG_PY}"
'''
    if phase == 'units':
        return f'''cat > /etc/systemd/system/smartroute.service <<'SMARPSVC'
{_SMARP_UNIT.format(bin=SMARTR_BIN)}SMARPSVC
echo "smartroute: units: service unit written"
cat > /etc/systemd/system/smartroute.timer <<'SMARPTMR'
{_SMARP_TIMER}SMARPTMR
echo "smartroute: units: timer unit written"
cat > {SMARTR_AGG_SERVICE_UNIT} <<'SMARPAGGSVC'
{build_aggregate_units()['service']}SMARPAGGSVC
echo "smartroute: units: nightly aggregator service unit written"
cat > {SMARTR_AGG_TIMER_UNIT} <<'SMARPAGGTMR'
{build_aggregate_units()['timer']}SMARPAGGTMR
echo "smartroute: units: nightly aggregator timer written (02:00 MSK / 23:00 UTC)"
'''
    if phase == 'activate':
        return '''systemctl daemon-reload
echo "smartroute: activate: systemd reloaded"
systemctl enable --now smartroute.timer >/dev/null 2>&1
echo "smartroute: activate: timer enabled and started"
systemctl restart smartroute.timer
echo "smartroute: activate: timer restarted (fresh next-elapse)"
systemctl enable --now smartroute-aggregate.timer >/dev/null 2>&1
echo "smartroute: activate: nightly aggregator timer enabled and started"
systemctl restart smartroute-aggregate.timer
echo "smartroute: activate: nightly aggregator timer armed for 23:00 UTC"
systemctl enable smartroute.service >/dev/null 2>&1
echo "smartroute: activate: service enabled"
systemctl enable smartroute-aggregate.service >/dev/null 2>&1
echo "smartroute: activate: nightly aggregator service enabled"
if systemctl list-timers smartroute.timer --no-legend 2>/dev/null | grep -q .; then
  echo "smartroute: activate: timer is armed (next run scheduled)"
else
  echo "ERROR: smartroute.timer is active but has no scheduled run" >&2
  exit 1
fi
if systemctl list-timers smartroute-aggregate.timer --no-legend 2>/dev/null | grep -q .; then
  echo "smartroute: activate: nightly aggregator timer is armed"
else
  echo "ERROR: smartroute-aggregate.timer is active but has no scheduled run" >&2
  exit 1
fi
'''
    if phase == 'download':
        # First list download runs in the background: the full registry can
        # take well over any SSH timeout. The timers (hourly apply, nightly
        # aggregate, OnBootSec) are the safety net; status.json reports progress.
        return f'''nohup {SMARTR_AGG_BIN} > /var/log/smartroute-install.log 2>&1 &
echo "smartroute: download: first registry download started in background"
'''
    if phase == 'verify':
        return f'''test -x {SMARTR_BIN}
echo "smartroute: verify: updater is executable"
if systemctl is-enabled --quiet smartroute.timer; then
  echo "smartroute: verify: timer is enabled"
else
  echo "ERROR: smartroute.timer is not enabled after install" >&2
  exit 1
fi
if systemctl list-timers smartroute.timer --no-legend 2>/dev/null | grep -q .; then
  echo "smartroute: verify: timer is armed"
else
  echo "ERROR: smartroute.timer has no next run scheduled" >&2
  exit 1
fi
test -x {SMARTR_AGG_BIN}
echo "smartroute: verify: base aggregator is executable"
test -f {SMARTR_AGG_PY}
python3 -m py_compile {SMARTR_AGG_PY}
echo "smartroute: verify: base aggregator program compiles"
if systemctl is-enabled --quiet smartroute-aggregate.timer; then
  echo "smartroute: verify: nightly aggregator timer is enabled"
else
  echo "ERROR: smartroute-aggregate.timer is not enabled after install" >&2
  exit 1
fi
if systemctl list-timers smartroute-aggregate.timer --no-legend 2>/dev/null | grep -q .; then
  echo "smartroute: verify: nightly aggregator timer is armed"
else
  echo "ERROR: smartroute-aggregate.timer has no next run scheduled" >&2
  exit 1
fi
echo "smartroute: installed, first registry download running in background"
'''
    raise SmartRouteError(f'unknown install phase: {phase}')


def build_install_script(phase='all'):
    """Host install split into phases so the panel can show live progress.

    ``all`` keeps the one-shot script (used by tests and manual repair); the
    manager normally runs each phase over its own short SSH call.
    """
    phases = SMARTR_INSTALL_PHASES if phase == 'all' else (phase,)
    if phase != 'all' and phase not in SMARTR_INSTALL_PHASES:
        raise SmartRouteError(f'unknown install phase: {phase}')
    body = ''.join(_install_phase_body(p) for p in phases)
    return f'''#!/bin/bash
set -eu
{body}'''


def build_remove_script():
    """Full cleanup: throw routes + counters out of every marked container,
    markers, files, timer and service. Never touches FORWARD/OUTPUT/ipset."""
    disable = render_container_script(
        CONTAINER_DISABLE_SCRIPT, config_path='/opt/amnezia/awg/awg0.conf',
        subnet_default='')
    return f'''#!/bin/bash
set -u -o pipefail
CLEANUP_FAILED=0
if [ -d {SMARTR_INSTANCES} ]; then
  for marker in {SMARTR_INSTANCES}/*; do
    [ -f "$marker" ] || continue
    c=$(basename "$marker")
    if ! containers=$(docker ps --format '{{{{.Names}}}}' 2>/dev/null); then
      echo "smartroute: WARNING - docker ps failed; markers and files kept"
      CLEANUP_FAILED=1
      break
    fi
    printf '%s\\n' "$containers" | grep -qx "$c" || continue
    if docker exec -i "$c" bash -s <<'DISEOF'
{disable}DISEOF
    then
      :
    else
      rc=$?
      echo "smartroute: WARNING - cleanup of $c failed (exit $rc)"
      CLEANUP_FAILED=1
    fi
  done
fi
# A failed container cleanup must NOT be masked by the host cleanup below:
# markers, timer and files stay in place so the next uninstall can retry
# instead of stranding throw routes nobody manages.
if [ "$CLEANUP_FAILED" != 0 ]; then
  echo "smartroute: container cleanup incomplete - markers kept, retry uninstall"
  exit 1
fi
if ! systemctl disable --now smartroute.timer smartroute.service >/dev/null 2>&1; then
  echo "smartroute: WARNING - could not disable the timer/service"
fi
if ! systemctl disable --now smartroute-aggregate.timer smartroute-aggregate.service >/dev/null 2>&1; then
  echo "smartroute: WARNING - could not disable the nightly aggregator timer/service"
fi
rm -f /etc/systemd/system/smartroute.timer /etc/systemd/system/smartroute.service
rm -f /etc/systemd/system/smartroute-aggregate.timer /etc/systemd/system/smartroute-aggregate.service
systemctl daemon-reload
rm -rf {SMARTR_DIR}
echo "smartroute: removed"
'''


def render_container_script(template, *, config_path, subnet_default,
                           min_prefixes=SMARTR_MIN_PREFIXES):
    return (template
            .replace('__TABLE__', str(SMARTR_TABLE))
            .replace('__MIN_PREFIXES__', str(min_prefixes))
            .replace('__CHAIN__', SMARTR_ACCT_CHAIN)
            .replace('__CHAIN_IN__', SMARTR_ACCT_CHAIN_IN)
            .replace('__CONF__', config_path)
            .replace('__SUBNET_DEFAULT__', subnet_default)
            .replace('__EXIT_IF__', SMARTR_EXIT_IF))


# Версии берутся только с хоста: маркер установленного updater'а и
# AGG_VERSION установленного aggregate.py. Нет файла/строки — пустой вывод,
# а не константа панели.
_UPDATER_VERSION_SED = r's/^SMARTR_SCRIPT_VERSION=\([0-9][0-9]*\)$/\1/p'
_AGG_VERSION_SED = (
    r's/^AGG_VERSION[[:space:]]*=[[:space:]]*\([0-9][0-9]*\)$/\1/p')


def _section_version(sections, codes, name):
    """Положительная целая версия из секции пробы; иначе None (unknown)."""
    if name not in sections or codes.get(name) != 0:
        return None
    raw = (sections.get(name) or '').strip()
    if not re.fullmatch(r'[0-9]{1,9}', raw):
        return None
    value = int(raw)
    return value if value > 0 else None


def _status_version(value):
    """Положительная целая версия из status.json; bool/строки — не версия."""
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if value > 0 else None


def build_host_status_script(marker):
    """Одна compound-команда host_status: все пробы, терминатор и rc на секцию.

    Секция — вывод пробы до строки ``<marker>!ИМЯ rc``. Усечённый вывод не
    создаёт секцию: отсутствующая секция — unknown, а не пустой успех.
    """
    stamp_probe = (
        'TS=$(stat -c %Y /var/lib/systemd/timers/stamp-smartroute.timer '
        '2>/dev/null || true); '
        'if [ -z "$TS" ]; then '
        'RAW=$(systemctl show smartroute.timer -p LastTriggerUSec --value 2>/dev/null); '
        'SET=${RAW#* }; SET=${SET% *}; '
        'case "$SET" in [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]*) '
        'TS=$(date -d "$SET" +%s 2>/dev/null || true) ;; esac; fi; '
        'echo "${TS:-0}"; date +%s')
    return (
        f'p="{marker}"; '
        f'cat {SMARTR_STATUS} 2>/dev/null; rc=$?; '
        'printf "\\n%s!STATUS %s\\n" "$p" "$rc"; '
        "systemctl list-timers smartroute.timer --no-legend 2>/dev/null | "
        # rc снимаем у systemctl (PIPESTATUS[0]), а не у awk в конце pipeline.
        "awk '{print $2, $3}'; rc=${PIPESTATUS[0]}; echo \"$p!NEXT $rc\"; "
        f'ls {SMARTR_INSTANCES} 2>/dev/null; echo "$p!INSTANCES $?"; '
        f'{stamp_probe}; echo "$p!STAMP $?"; '
        f'for f in {SMARTR_V4} {SMARTR_MERGED} {SMARTR_FORCED} {SMARTR_ASN}; do '
        'if [ -r "$f" ]; then wc -l < "$f" || echo ERROR; else echo ERROR; fi; '
        'done; echo "$p!COUNTS $?"; '
        f'cat {SMARTR_SOURCE_STATUS} 2>/dev/null; rc=$?; '
        'printf "\\n%s!SOURCE %s\\n" "$p" "$rc"; '
        f'test -f {SMARTR_BIN} && echo yes; echo "$p!INSTALLED $?"; '
        f'v=$(sed -n {shlex.quote(_UPDATER_VERSION_SED)} {SMARTR_BIN} '
        '2>/dev/null | head -n 1); echo "$v"; echo "$p!SCRIPT_VERSION 0"; '
        f'a=$(sed -n {shlex.quote(_AGG_VERSION_SED)} {SMARTR_AGG_PY} '
        '2>/dev/null | head -n 1); echo "$a"; echo "$p!AGG_VERSION 0"')


def _parse_marked_sections(out, marker):
    """Разбор размеченного вывода; секция без терминатора не появляется."""
    token = marker + '!'
    sections, codes, buffer = {}, {}, []
    for line in (out or '').splitlines():
        pos = line.find(token)
        if pos >= 0:
            prefix = line[:pos]
            if prefix:
                buffer.append(prefix)
            name, _, raw_code = line[pos + len(token):].partition(' ')
            name = name.strip()
            if name:
                sections[name] = '\n'.join(buffer)
                codes[name] = (int(raw_code)
                               if raw_code.strip().lstrip('-').isdigit() else 1)
            buffer = []
        elif not line.startswith(marker):
            buffer.append(line)
    return sections, codes


# ======================== Manager (SSH-bound) ========================

class SmartRouteError(RuntimeError):
    pass


class SmartRouteManager:
    """Host-level operations over SSH. All methods raise SmartRouteError on
    a failed step, so the panel never records state the server does not have."""

    def __init__(self, ssh):
        self.ssh = ssh

    def _run_script(self, script, timeout=420, on_line=None):
        self.ssh.upload_file(script, '/tmp/_smartr.sh')
        try:
            out, err, code = self.ssh.run_sudo_command('bash /tmp/_smartr.sh', timeout=timeout)
        finally:
            self.ssh.run_command('rm -f /tmp/_smartr.sh')
        # The callback runs on the SSH worker thread, so it may only append to
        # an in-memory buffer owned by the caller - never file or asyncio IO.
        if on_line is not None:
            for chunk in (out or '', err or ''):
                for line in chunk.splitlines():
                    if line.strip():
                        on_line(line)
        if code != 0:
            raise SmartRouteError((err or out or f'SSH exit code {code}').strip())
        return out

    def install(self, phase='all', on_line=None):
        return self._run_script(build_install_script(phase), on_line=on_line)

    def migrate_timer(self):
        """One-shot: replace a legacy OnUnitActiveSec timer with OnCalendar.

        Returns {'state': ..., 'detail': ..., 'log': ...}. Raises
        SmartRouteError on a real failure (the caller keeps the server pending
        and retries on the next panel start).
        """
        out = self._run_script(build_timer_migration_script(), timeout=120)
        state, detail = 'unknown', ''
        for line in (out or '').splitlines():
            if line.startswith('smartroute-timer: '):
                body = line[len('smartroute-timer: '):].strip()
                state, _, detail = body.partition(' ')
        return {'state': state, 'detail': detail.strip(), 'log': (out or '').strip()}

    def uninstall(self):
        return self._run_script(build_remove_script())

    def ensure_updater(self):
        """Идемпотентно обновить host-side updater до текущей версии.

        Изменение ``build_update_script()`` само по себе не доезжает до уже
        установленных хостов. Перед записью делается timestamped backup;
        чужой скрипт без panel-managed маркера не перезаписывается.
        """
        marker = f'SMARTR_SCRIPT_VERSION={SMARTR_SCRIPT_VERSION}'
        out, err, code = self.ssh.run_sudo_command(
            f'if [ ! -f {SMARTR_BIN} ]; then echo missing; '
            f'elif grep -q "^{marker}$" {SMARTR_BIN}; then echo current; '
            f'else echo outdated; fi')
        if code != 0:
            raise SmartRouteError(
                (err or out or 'failed to inspect the smartroute updater').strip())
        state = (out or '').strip()
        if state not in ('missing', 'current', 'outdated'):
            raise SmartRouteError(f'smartroute: unknown updater state: {state or "empty"}')
        if state == 'current':
            timer = self.migrate_timer()
            aggregator = self._ensure_aggregator()
            return {'state': 'unchanged', 'timer': timer, 'aggregator': aggregator}
        if state == 'outdated':
            out, err, code = self.ssh.run_sudo_command(
                f'grep -q "Smart Route prefix updater (panel-managed" {SMARTR_BIN} '
                f'&& echo panel || echo foreign')
            if code != 0:
                raise SmartRouteError(
                    (err or out or 'failed to inspect updater ownership').strip())
            if out.strip() != 'panel':
                raise SmartRouteError('smartroute: updater is foreign; refusing to overwrite')
        self.ssh.upload_file(build_update_script(), '/tmp/_smartr_update.sh')
        try:
            command = (
                f'set -eu; {HOST_FLOCK_WAIT_FN}'
                'exec 9>/run/smartroute.lock; '
                '_smartroute_flock_wait || { echo "smartroute: another host operation is running" >&2; exit 1; }; '
                'TS=$(date +%Y%m%d-%H%M%S); '
                f'mkdir -p {SMARTR_DIR} "$(dirname {SMARTR_BIN})"; '
                f'TMP=$(mktemp "$(dirname {SMARTR_BIN})/.smartroute-update.XXXXXX"); '
                'trap \'rm -f "$TMP"\' EXIT; '
                'cp /tmp/_smartr_update.sh "$TMP"; '
                'bash -n "$TMP"; '
                f'if [ -f {SMARTR_BIN} ]; then cp -a {SMARTR_BIN} {SMARTR_BIN}.bak.$TS; fi; '
                'chmod +x "$TMP"; '
                f'mv -f "$TMP" {SMARTR_BIN}; trap - EXIT; '
                # Сам updater берёт этот же lock: освобождаем дескриптор перед
                # полным запуском, иначе два независимых flock конфликтуют.
                'flock -u 9; '
                # Upgrading the script must not rebuild the legacy base over
                # the nightly aggregate: apply the existing pair instead.
                f'if [ -x {SMARTR_AGG_BIN} ]; then {SMARTR_BIN} --apply-only; '
                f'else {SMARTR_BIN}; fi')
            out, err, code = self.ssh.run_sudo_command(
                f'bash -c {shlex.quote(command)}', timeout=1800)
        finally:
            self.ssh.run_command('rm -f /tmp/_smartr_update.sh')
        if code != 0:
            raise SmartRouteError((err or out or f'SSH exit code {code}').strip())
        timer = self.migrate_timer()
        aggregator = self._ensure_aggregator()
        return {'state': 'migrated', 'log': out, 'timer': timer,
                'aggregator': aggregator}

    def _ensure_aggregator(self):
        """Установить/обновить ночной агрегатор и units на существующем хосте.

        Идемпотентно: версия wrapper, наличие aggregate.py и точный UTC
        OnCalendar проверяются на хосте; при совпадении скрипт ничего не
        пишет. Перед записью делается timestamped backup, затем bash -n,
        py_compile, daemon-reload и проверка, что таймер действительно armed.
        """
        out = self._run_script(build_aggregator_sync_script(), timeout=180)
        state, detail = 'unknown', ''
        for line in (out or '').splitlines():
            if line.startswith('smartroute-aggregator: '):
                body = line[len('smartroute-aggregator: '):].strip()
                state, _, detail = body.partition(' ')
        return {'state': state, 'detail': detail.strip(), 'log': (out or '').strip()}

    def list_ready(self):
        """Есть ли RU-список достаточного размера для включения split.

        v3-хосты применяют merged_v4.cidr; легаси ru_v4.cidr на свежей
        установке может отсутствовать. Годится любой из двух файлов.
        """
        out, _, code = self.ssh.run_sudo_command(
            f'best=0; for f in {SMARTR_V4} {SMARTR_MERGED}; do '
            '[ -f "$f" ] || continue; '
            'n=$(wc -l < "$f" 2>/dev/null || echo 0); '
            'case "$n" in ""|*[!0-9]*) n=0;; esac; '
            'if [ "$n" -gt "$best" ]; then best=$n; fi; done; echo "$best"')
        try:
            count = int(out.strip())
        except (TypeError, ValueError):
            count = 0
        return code == 0 and count >= SMARTR_MIN_PREFIXES

    def run_update(self):
        migration = self.ensure_updater()
        if migration['state'] == 'migrated':
            return migration['log']
        out, err, code = self.ssh.run_sudo_command(SMARTR_BIN, timeout=1800)
        if code != 0:
            raise SmartRouteError((err or out or f'SSH exit code {code}').strip())
        return out

    def is_installed(self):
        out, _, code = self.ssh.run_command(f'test -f {SMARTR_BIN} && echo yes')
        return code == 0 and out.strip() == 'yes'

    def host_status(self):
        """status.json + timer state + markers. All reads are best-effort.

        Все пробы идут ОДНИМ compound-вызовом через privilege dispatch
        (``run_sudo_command`` + ``bash -c``): ``_run_script`` здесь не годится
        (upload+run+delete = три SSH-действия). Секции отделены терминаторами
        с per-call nonce; отсутствующая секция — unknown + degraded-причина,
        а не выдуманный ноль.
        """
        marker = '@@SMARTR_' + uuid.uuid4().hex + '@@'
        script = build_host_status_script(marker)
        out, _err, _code = self.ssh.run_sudo_command(
            f'bash -c {shlex.quote(script)}', timeout=60)
        sections, codes = _parse_marked_sections(out, marker)
        section_degraded = []
        if 'STATUS' not in sections:
            # Секции нет вообще — проба прервалась (потерян терминатор), а не
            # «файла нет»: отсутствующий файл даёт присутствующую секцию с
            # rc!=0 и пустым выводом, это прежняя ветка status={} ниже.
            status = {'error': 'status probe interrupted (section missing)'}
        elif codes.get('STATUS') == 0 and sections['STATUS'].strip():
            try:
                status = json.loads(sections['STATUS'])
            except ValueError:
                status = {'error': 'status file is not valid JSON'}
            if not isinstance(status, dict):
                status = {'error': 'status file is not a JSON object'}
        elif codes.get('STATUS') != 0 and sections['STATUS'].strip():
            # Непустой частичный вывод с ошибкой — прерванная проба, а не
            # честный пустой статус (пустое отсутствие файла — ветка ниже).
            status = {'error': 'status probe interrupted (partial output, rc=%s)'
                      % codes.get('STATUS')}
        else:
            status = {}
        # The legacy smartroute-update.sh writes updated_at when it rebuilds
        # the old base lists, while the nightly aggregator rebuilds the live
        # merged RU list and records last_aggregate_at.  Prefer the aggregator
        # timestamp so the UI's "Updated" line reflects the live list.
        aggregate_updated_at = status.get('last_aggregate_at')
        if (isinstance(aggregate_updated_at, str)
                and aggregate_updated_at.strip()):
            status['updated_at'] = aggregate_updated_at.strip()
        # Версии установленного плагина — только факты хоста. AGG_VERSION
        # из aggregate.py важнее aggregator_version в status.json (файл
        # мог отстать от установленного агрегатора); без обоих — None.
        script_version = _section_version(sections, codes, 'SCRIPT_VERSION')
        aggregator_version = _section_version(sections, codes, 'AGG_VERSION')
        if aggregator_version is None:
            aggregator_version = _status_version(
                status.get('aggregator_version'))
        status['script_version'] = script_version
        status['aggregator_version'] = aggregator_version
        next_run = ''
        if 'NEXT' in sections and codes.get('NEXT') == 0 \
                and sections['NEXT'].strip():
            # `list-timers` prints WEEKDAY DATE TIME; awk keeps DATE TIME, and
            # the regex rejects anything that is not that exact shape (e.g. an
            # "n/a" placeholder) so the UI never shows a bare weekday.
            candidate = sections['NEXT'].strip().splitlines()[0].strip()
            if re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}', candidate):
                next_run = candidate
        if 'NEXT' in sections and codes.get('NEXT') != 0:
            # Сбой systemctl (rc снят PIPESTATUS-ом): частичный/пустой вывод
            # не должен выглядеть как «таймера нет».
            section_degraded.append('next timer run is unavailable')
        if 'INSTANCES' not in sections:
            # Неизвестность видна по degraded-причине; сама форма поля —
            # прежний список [] (совместимость JSON), а не null.
            instances = []
            section_degraded.append('smartroute instance markers are unavailable')
        elif codes.get('INSTANCES') == 0 and sections['INSTANCES'].strip():
            instances = sorted(sections['INSTANCES'].split())
        else:
            instances = sorted(sections['INSTANCES'].split()) \
                if sections['INSTANCES'].strip() else []
            if codes.get('INSTANCES') != 0:
                # Прерванная проба: имена (если есть) показываем, но пустой
                # список больше не притворяется честно пустым.
                section_degraded.append(
                    'smartroute instance markers are unavailable')
        # Timer health. An "active" timer with no next elapse (host-a 2026-11-19)
        # or a last trigger hours old means nothing re-applies the list while
        # the card still shows green. The age is computed here so the UI never
        # parses dates or guesses the server's time zone.
        # ``--timestamp=unix`` does not apply to the USec properties on the
        # systemd versions we meet (252 on Debian 12, 257 on Debian 13): the
        # value stays human-readable, so an epoch has to come from somewhere
        # else. Persistent timers keep their last activation in a stamp file,
        # which is exactly the "last run" the UI needs; the parsed property is
        # only a fallback. Both numbers come from the host in one command, so a
        # skewed panel clock cannot invent a stale timer.
        # Секция STAMP несёт две строки: TS таймера и часы хоста. TS=0 при
        # успешной пробе — «таймер не срабатывал»; отсутствующая строка TS —
        # unknown, часы панели как замену не подставляем.
        last_trigger_ts = None
        host_now = None
        if 'STAMP' not in sections or codes.get('STAMP') != 0:
            # rc!=0 — проба неуспешна: частичный вывод (в том числе TS=0)
            # нельзя читать как «таймер ещё не срабатывал».
            section_degraded.append('timer stamp is unavailable')
        else:
            parts = [p.strip() for p in sections['STAMP'].splitlines()
                     if p.strip()]
            timestamps = []
            for part in parts:
                try:
                    timestamps.append(int(part))
                except ValueError:
                    timestamps.append(None)
            if timestamps and timestamps[0] is not None:
                last_trigger_ts = timestamps[0]
            else:
                section_degraded.append('timer stamp is unavailable')
            if len(timestamps) >= 2:
                host_now = timestamps[1]
        # 0 means "never triggered" (no stamp file and no property value): a
        # fresh install must not be painted as hours-old.
        if not last_trigger_ts:
            last_trigger_ts = None
        timer_age_sec = None
        last_trigger = ''
        if last_trigger_ts:
            last_trigger = datetime.fromtimestamp(
                last_trigger_ts, timezone.utc).isoformat(timespec='seconds')
            if host_now is not None:
                # Age is measured against the host clock: a skewed panel must
                # not invent a multi-hour delay out of a few minutes of drift.
                timer_age_sec = max(0, host_now - last_trigger_ts)
            else:
                # TS известен, а часы хоста потеряны: возраст честно unknown,
                # и это деградация, а не здоровый таймер.
                section_degraded.append('timer age unknown')
        timer_armed = bool(next_run)
        timer_stale = bool(
            not timer_armed
            or (timer_age_sec is not None and timer_age_sec > SMARTR_TIMER_STALE_SEC))
        # Фактические файлы важнее status.json: панель могла только что
        # пересобрать merged/forced через --build-only.
        if 'COUNTS' not in sections:
            raw_counts = []
            counts = [None, None, None, None]
        else:
            raw_counts = sections['COUNTS'].splitlines()
            counts = []
            for index in range(4):
                value = raw_counts[index].strip() if index < len(raw_counts) else ''
                try:
                    counts.append(int(value))
                except ValueError:
                    counts.append(None)
        base_count, merged_count, forced_count, asn_count = counts
        # На v3-хосте свежей установки ru_v4.cidr/asn_v4.cidr (легаси-файлы
        # старого updater'а) отсутствуют; активный список — merged_v4.cidr.
        # Ошибка счётчиков — только когда неизвестны активный список или
        # forced-exit; отсутствие легаси-файлов деградацией не считается.
        active_count = merged_count if merged_count is not None else base_count
        counts_error = (codes.get('COUNTS') != 0 or len(raw_counts) != 4
                        or active_count is None or forced_count is None)
        status['base_prefixes_v4'] = base_count
        status['merged_v4'] = merged_count
        status['forced_exit_v4'] = forced_count
        status['asn_prefixes_v4'] = asn_count
        status['counts_error'] = counts_error
        status['base_ready'] = (active_count is not None
                                and active_count >= SMARTR_MIN_PREFIXES)
        # Ночной агрегатор: provenance всех источников и warnings. Битый файл
        # не должен ронять status — он сам становится degraded-причиной.
        aggregator = {'available': False}
        if 'SOURCE' not in sections:
            # Прерванное чтение нельзя выдавать за здоровый available=False.
            aggregator = {'available': False,
                          'error': 'source status is unavailable'}
            section_degraded.append('source status is unavailable')
        elif codes.get('SOURCE') != 0 and sections['SOURCE'].strip():
            # Непустой обрыв с ошибкой — не здоровый available=False;
            # пустое отсутствие файла (rc!=0, пусто) остаётся веткой ниже.
            aggregator = {'available': False,
                          'error': 'source status probe interrupted (partial output)'}
            section_degraded.append('source status probe interrupted')
        elif codes.get('SOURCE') == 0 and sections['SOURCE'].strip():
            try:
                doc = json.loads(sections['SOURCE'])
            except ValueError:
                doc = None
            if isinstance(doc, dict) and isinstance(doc.get('sources'), dict):
                entries = doc['sources'].values()
                aggregator = {
                    'available': True,
                    'version': doc.get('version'),
                    'fetched_at': doc.get('fetched_at'),
                    'sources': len(doc['sources']),
                    'ok': sum(1 for e in entries if e.get('status') == 'ok'),
                    'lkg': sum(1 for e in entries if e.get('status') == 'lkg'),
                    'failed': sum(1 for e in entries if e.get('status') == 'error'),
                }
            else:
                aggregator = {'available': False, 'error': 'source status is not valid JSON'}
        status['aggregator'] = aggregator
        degraded = []
        if status.get('error'):
            degraded.append(str(status['error']))
        if status.get('aggregate_error'):
            degraded.append(str(status['aggregate_error']))
        warnings = status.get('source_warnings')
        if isinstance(warnings, list):
            for warning in warnings:
                if warning:
                    degraded.append(str(warning))
        if timer_stale:
            degraded.append('prefix update timer is stale')
        if counts_error:
            degraded.append('prefix list counts are unavailable')
        elif not status['base_ready']:
            degraded.append('base RU list is not ready')
        degraded.extend(section_degraded)
        if aggregator.get('lkg'):
            degraded.append(f"{aggregator['lkg']} source(s) served from LKG")
        if aggregator.get('failed'):
            degraded.append(f"{aggregator['failed']} source(s) have no data")
        if 'INSTALLED' not in sections:
            installed = False
            degraded.append('smartroute installation state is unavailable')
        else:
            installed = 'yes' in sections['INSTALLED'].split()
            if codes.get('INSTALLED') not in (0, 1):
                # rc=1 — честное «файла нет»; прочий rc — проба не состоялась.
                degraded.append('smartroute installation check failed')
        status['degraded_reasons'] = degraded
        return {
            **status,
            'installed': installed,
            'status': status,
            'next_run': next_run,
            'next_update': next_run,
            'timer_armed': timer_armed,
            'timer_stale': timer_stale,
            'timer_age_sec': timer_age_sec,
            'last_trigger': last_trigger,
            'instances': instances,
        }

    def _make_private_temp_dir(self):
        """Allocate validated, per-call remote staging owned by the SSH user."""
        prefix = '/tmp/smartroute-private.'
        out, err, code = self.ssh.run_command(
            f'mktemp -d {prefix}XXXXXXXXXX')
        path = (out or '').strip()
        if (code != 0 or not path.startswith(prefix)
                or len(path) == len(prefix) or '/' in path[len(prefix):]
                or '\n' in path):
            raise SmartRouteError(
                (err or 'failed to create a private remote staging directory').strip())
        return path

    def set_custom_routes(self, direct, forced_exit):
        """Записать оба экспертных списка на хост одной транзакцией."""
        tmp_dir = self._make_private_temp_dir()
        own_stage = f'{tmp_dir}/own.cidr'
        exit_stage = f'{tmp_dir}/exit.cidr'
        try:
            self.ssh.upload_file('\n'.join(direct) + ('\n' if direct else ''),
                                 own_stage)
            self.ssh.upload_file('\n'.join(forced_exit) + ('\n' if forced_exit else ''),
                                 exit_stage)
            command = (
                f'set -eu; {HOST_FLOCK_WAIT_FN}'
                'exec 9>/run/smartroute.lock; '
                '_smartroute_flock_wait || { echo "smartroute: another host operation is running" >&2; exit 1; }; '
                f'mkdir -p {SMARTR_DIR}; TS=$(date +%Y%m%d-%H%M%S); '
                'OWN_TMP=""; EXIT_TMP=""; OWN_BAK=""; EXIT_BAK=""; OWN_CHANGED=0; EXIT_CHANGED=0; '
                'cleanup() { rc=$?; '
                '[ -z "$OWN_TMP" ] || rm -f "$OWN_TMP"; '
                '[ -z "$EXIT_TMP" ] || rm -f "$EXIT_TMP"; '
                'if [ "$rc" -ne 0 ] && [ "$OWN_CHANGED" = 1 ]; then '
                f'if [ -n "$OWN_BAK" ]; then cp -a "$OWN_BAK" "{SMARTR_DIR}/.own.rollback.$$" && mv -f "{SMARTR_DIR}/.own.rollback.$$" {SMARTR_OWN} || echo "smartroute: own rollback failed"; '
                f'else rm -f {SMARTR_OWN}; fi; fi; '
                'if [ "$rc" -ne 0 ] && [ "$EXIT_CHANGED" = 1 ]; then '
                f'if [ -n "$EXIT_BAK" ]; then cp -a "$EXIT_BAK" "{SMARTR_DIR}/.exit.rollback.$$" && mv -f "{SMARTR_DIR}/.exit.rollback.$$" {SMARTR_EXIT} || echo "smartroute: exit rollback failed"; '
                f'else rm -f {SMARTR_EXIT}; fi; fi; exit "$rc"; }}; '
                'trap cleanup EXIT; '
                f'OWN_TMP=$(mktemp "{SMARTR_DIR}/.own.XXXXXX"); '
                f'EXIT_TMP=$(mktemp "{SMARTR_DIR}/.exit.XXXXXX"); '
                f'cat {shlex.quote(own_stage)} > "$OWN_TMP"; '
                f'cat {shlex.quote(exit_stage)} > "$EXIT_TMP"; '
                f'if [ -f {SMARTR_OWN} ]; then cp -a {SMARTR_OWN} {SMARTR_OWN}.bak.$TS; OWN_BAK={SMARTR_OWN}.bak.$TS; fi; '
                f'if [ -f {SMARTR_EXIT} ]; then cp -a {SMARTR_EXIT} {SMARTR_EXIT}.bak.$TS; EXIT_BAK={SMARTR_EXIT}.bak.$TS; fi; '
                f'mv -f "$OWN_TMP" {SMARTR_OWN}; OWN_TMP=""; OWN_CHANGED=1; '
                f'mv -f "$EXIT_TMP" {SMARTR_EXIT}; EXIT_TMP=""; EXIT_CHANGED=1; '
                'trap - EXIT')
            _, err, code = self.ssh.run_sudo_command(
                f'bash -c {shlex.quote(command)}', timeout=120)
        finally:
            self.ssh.run_command(f'rm -rf -- {shlex.quote(tmp_dir)}')
        if code != 0:
            raise SmartRouteError((err or f'SSH exit code {code}').strip())

    def set_own_subnets(self, cidrs):
        """Обратная совместимость: меняется только direct-список."""
        body = '\n'.join(cidrs) + ('\n' if cidrs else '')
        tmp_dir = self._make_private_temp_dir()
        own_stage = f'{tmp_dir}/own.cidr'
        try:
            self.ssh.upload_file(body, own_stage)
            command = (
                f'set -eu; {HOST_FLOCK_WAIT_FN}'
                'exec 9>/run/smartroute.lock; '
                '_smartroute_flock_wait || { echo "smartroute: another host operation is running" >&2; exit 1; }; '
                f'mkdir -p {SMARTR_DIR}; TS=$(date +%Y%m%d-%H%M%S); '
                f'TMP=$(mktemp "{SMARTR_DIR}/.own.XXXXXX"); '
                'trap \'rm -f "$TMP"\' EXIT; '
                f'cat {shlex.quote(own_stage)} > "$TMP"; '
                f'if [ -f {SMARTR_OWN} ]; then cp -a {SMARTR_OWN} {SMARTR_OWN}.bak.$TS; fi; '
                f'mv -f "$TMP" {SMARTR_OWN}; trap - EXIT')
            _, err, code = self.ssh.run_sudo_command(
                f'bash -c {shlex.quote(command)}', timeout=120)
        finally:
            self.ssh.run_command(f'rm -rf -- {shlex.quote(tmp_dir)}')
        if code != 0:
            raise SmartRouteError((err or f'SSH exit code {code}').strip())

    # ----- per-instance (container netns) -----

    def _container_run(self, container, script, timeout=120):
        tmp_dir = self._make_private_temp_dir()
        token = tmp_dir[len('/tmp/smartroute-private.'):]
        host_script = f'{tmp_dir}/container.sh'
        container_script = f'/tmp/smartr-{token}.sh'
        quoted_container = shlex.quote(container)
        quoted_container_script = shlex.quote(container_script)
        quoted_target = shlex.quote(f'{container}:{container_script}')
        result = ''
        failure = None
        try:
            self.ssh.upload_file(script, host_script)
            steps = (
                f'docker cp {shlex.quote(host_script)} {quoted_target}',
                f'docker exec {quoted_container} bash {quoted_container_script}',
            )
            for step in steps:
                out, err, code = self.ssh.run_sudo_command(step, timeout=timeout)
                result = out or err
                if code != 0:
                    raise SmartRouteError((err or out or f'SSH exit code {code}').strip())
        except Exception as exc:
            failure = exc
        finally:
            try:
                _, err, code = self.ssh.run_sudo_command(
                    f'docker exec {quoted_container} rm -f -- {quoted_container_script}',
                    timeout=timeout)
                if failure is None and code != 0:
                    failure = SmartRouteError(
                        (err or f'failed to remove container script (SSH exit code {code})').strip())
            except Exception as exc:
                if failure is None:
                    failure = exc
            finally:
                try:
                    self.ssh.run_command(f'rm -rf -- {shlex.quote(tmp_dir)}')
                except Exception as exc:
                    if failure is None:
                        failure = exc
        if failure is not None:
            raise failure
        return result

    def _push_merged_list(self, container):
        """Пересобрать direct/forced списки и положить оба в контейнер."""
        self.ensure_updater()
        # Updater строит оба файла под своим lock. Затем копирование пары снова
        # берёт тот же host lock, поэтому между direct и forced нельзя проникнуть
        # другому поколению от set_custom_routes или updater.
        direct_target = shlex.quote(f'{container}:/tmp/smartr_v4.cidr')
        forced_target = shlex.quote(f'{container}:/tmp/smartr_exit_v4.cidr')
        command = (
            f'set -eu; {HOST_FLOCK_WAIT_FN}'
            # v2: the nightly aggregator owns the base. The legacy build merges
            # only ru_v4+asn and silently drops the aggregate extras (11904 ->
            # 8873), so it is used only on hosts without the aggregator.
            f'if [ -x {SMARTR_AGG_BIN} ]; then '
            f'if ! timeout 150s {SMARTR_AGG_BIN} --build-only; then '
            'echo "failed to build the aggregate prefix list" >&2; exit 1; fi; '
            'else '
            f'if ! timeout 150s {SMARTR_BIN} --build-only; then '
            'echo "failed to build the merged prefix list" >&2; exit 1; fi; '
            'fi; '
            'exec 9>/run/smartroute.lock; '
            '_smartroute_flock_wait || { echo "smartroute: another host operation is running" >&2; exit 1; }; '
            f'if ! timeout 60s docker cp {SMARTR_MERGED} {direct_target}; then '
            'echo "merged copy failed" >&2; exit 1; fi; '
            f'if ! timeout 60s docker cp {SMARTR_FORCED} {forced_target}; then '
            'echo "forced copy failed" >&2; exit 1; fi')
        out, err, code = self.ssh.run_sudo_command(
            f'bash -c {shlex.quote(command)}', timeout=180)
        if code != 0:
            raise SmartRouteError(
                (err or out or 'failed to build or push the prefix lists').strip())

    def enable_instance(self, container, config_path, subnet_default):
        """Marker on the host + throws + accounting inside the container.

        The marker is written BEFORE the apply so the updater can repair it.
        If any later step fails, best-effort disable removes the marker and
        partially enabled split while preserving the original enable error.

        """
        marker = shlex.quote(f'{SMARTR_INSTANCES}/{container}')
        command = f'mkdir -p {SMARTR_INSTANCES} && echo {SMARTR_TABLE} > {marker}'
        _, err, code = self.ssh.run_sudo_command(f'bash -c {shlex.quote(command)}')
        if code != 0:
            raise SmartRouteError((err or 'failed to write the instance marker').strip())
        try:
            self._push_merged_list(container)
            script = render_container_script(
                CONTAINER_ENABLE_SCRIPT, config_path=config_path,
                subnet_default=subnet_default)
            return self._container_run(container, script)
        except Exception:
            try:
                self.disable_instance(container, config_path, subnet_default)
            except Exception:
                pass
            raise

    def disable_instance(self, container, config_path, subnet_default):
        """Drop throws + accounting; traffic falls back to the exit. The
        marker goes only after a successful cleanup: while it exists, the
        hourly update keeps refreshing the (still-applied) routes and a retry
        remains possible. Removing it first would strand a failed container
        in a state nothing manages. The same transient divergence between
        host/container state and the panel flag is safe here and self-heals
        on the next successful disable or enable."""
        script = render_container_script(
            CONTAINER_DISABLE_SCRIPT, config_path=config_path, subnet_default=subnet_default)
        result = self._container_run(container, script)
        marker = shlex.quote(f'{SMARTR_INSTANCES}/{container}')
        _, err, code = self.ssh.run_sudo_command(f'rm -f {marker}')
        if code != 0:
            raise SmartRouteError(
                (err or 'failed to remove the instance marker').strip())
        return result

    def refresh_instance(self, container, config_path='/opt/amnezia/awg/awg0.conf',
                         subnet_default=''):
        """Re-apply the current lists to one container (after list edits)."""
        self._push_merged_list(container)
        script = render_container_script(
            CONTAINER_APPLY_FINAL, config_path=config_path,
            subnet_default=subnet_default)
        return self._container_run(container, script)

    def instance_counters(self, container, config_path, subnet_default):
        """Read-only probe: accounting chains (egress + ingress) + throw count."""
        # `grep -c` exits 1 on zero matches, and a container whose split routes
        # were wiped has exactly zero - the read must report 0, not fail with
        # an SSH error (that is the state the self-heal has to detect).
        script = render_container_script(
            'iptables -t mangle -L __CHAIN__ -vnx 2>/dev/null\n'
            'iptables -t mangle -L __CHAIN_IN__ -vnx 2>/dev/null\n'
            'echo ---\n'
            'ip -4 route show table __TABLE__ | grep -c "^throw" || true\n'
            'echo ---\n'
            'ip -4 route show table __TABLE__ | grep " dev __EXIT_IF__ " | '
            'grep -v "^default" | grep -c . || true\n',
            config_path=config_path, subnet_default=subnet_default)
        out, err, code = self.ssh.run_sudo_command(
            f"docker exec -i {container} sh -c '{script}'", timeout=60)
        if code != 0:
            raise SmartRouteError((err or out or f'SSH exit code {code}').strip())
        parts = out.split('---')
        counters_text = parts[0]
        throws = parts[1].strip() if len(parts) > 1 else '0'
        forced = parts[2].strip() if len(parts) > 2 else '0'
        return {
            **parse_acct_counters(counters_text),
            'throw_routes': int(throws or 0),
            'forced_exit_routes': int(forced or 0),
        }

    def _read_prefix_list(self, path, label, *, strict=False):
        """Read a root-owned prefix list, optionally rejecting malformed rows."""
        out, err, code = self.ssh.run_sudo_command(
            f'cat {shlex.quote(path)} 2>/dev/null')
        if code != 0:
            detail = (err or f'SSH exit code {code}').strip()
            raise SmartRouteError(f'failed to read {label}: {detail}')
        nets = []
        for line_number, line in enumerate((out or '').splitlines(), 1):
            value = line.strip()
            if not value or value.startswith('#'):
                continue
            try:
                nets.append(ipaddress.ip_network(value, strict=False))
            except ValueError as exc:
                if strict:
                    raise SmartRouteError(
                        f'failed to parse {label} line {line_number}: {value}') from exc
                continue
        return nets

    def route_path_for_ip(self, ip):
        """Classify an IP against the generated direct/forced-exit lists.

        Forced-exit wins when both lists cover the address. Unreadable or
        malformed lists fail closed instead of guessing a route.
        """
        try:
            address = ipaddress.ip_address(str(ip).strip())
        except ValueError as exc:
            raise SmartRouteError(f'failed to parse IP address {ip!r}: {exc}') from exc
        merged_nets = self._read_prefix_list(
            SMARTR_MERGED, 'merged prefix list', strict=True)
        forced_nets = self._read_prefix_list(
            SMARTR_FORCED, 'forced-exit prefix list', strict=True)
        if any(address in net for net in forced_nets):
            return 'exit'
        if any(address in net for net in merged_nets):
            return 'direct'
        return 'unknown'

    def instance_route_check(self, container, config_path, subnet_default):
        """Canary: ядро обязано выбирать eth0/eth1, а не exit0.

        Адрес, явно занесённый администратором в forced-exit, из проверки
        исключается. Canary вне merged-списка возвращает ``not_covered:<ip>``:
        repair маршрутов не сможет исправить отсутствие префикса в самом списке.
        Проверяется именно решение маршрутизации, поэтому частичный/неправильный
        список не маскируется ненулевым throw count.
        """
        forced_nets = self._read_prefix_list(SMARTR_EXIT, 'forced-exit prefix list')
        candidates = []
        for ip in ROUTE_CANARIES:
            addr = ipaddress.ip_address(ip)
            if not any(addr in net for net in forced_nets):
                candidates.append(ip)
        if not candidates:
            return []

        merged_nets = self._read_prefix_list(SMARTR_MERGED, 'merged prefix list')
        canaries = []
        not_covered = []
        for ip in candidates:
            addr = ipaddress.ip_address(ip)
            if any(addr in net for net in merged_nets):
                canaries.append(ip)
            else:
                not_covered.append(f'not_covered:{ip}')
        if not canaries:
            return not_covered

        script = render_container_script(
            'X_SRC=$(grep "^Address" __CONF__ | head -1 | cut -d= -f2 | '
            'cut -d, -f1 | tr -d " " | cut -d/ -f1)\n'
            '[ -n "$X_SRC" ] || X_SRC=$(echo "__SUBNET_DEFAULT__" | cut -d/ -f1)\n'
            '[ -n "$X_SRC" ] || exit 0\n'
            + ''.join(
                f'line=$(ip -4 route get {ip} from "$X_SRC" 2>/dev/null | head -1)\n'
                'case "$line" in *" dev eth0 "*|*" dev eth1 "*) ;; '
                f'*) echo "{ip}:$line" ;; esac\n'
                for ip in canaries),
            config_path=config_path, subnet_default=subnet_default)
        out = self._container_run(container, script, timeout=60)
        failures = [line.strip() for line in (out or '').splitlines() if line.strip()]
        return not_covered + failures
