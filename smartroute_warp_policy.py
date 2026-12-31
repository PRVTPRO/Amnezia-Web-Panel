"""Site checks and manually approved WARP prefixes are independent policies."""

import ipaddress
from datetime import datetime, timezone

from managers.smartroute_warp import (
    SRWARP_SAMPLE_MAX_DOMAINS, normalize_domain, normalize_warp_cidrs)
from warp_service import is_public_ipv4

MAX_PREFIXES = 64
MAX_DOMAINS = SRWARP_SAMPLE_MAX_DOMAINS
MAX_CANDIDATES = 64
PROBE_INTERVAL = 30 * 60


def normalize_warp_prefixes(values):
    if len(values) > MAX_PREFIXES:
        raise ValueError(f'At most {MAX_PREFIXES} WARP networks are allowed')
    networks = normalize_warp_cidrs(values)
    for value in networks:
        net = ipaddress.IPv4Network(value)
        if (net.prefixlen < 8 or not is_public_ipv4(str(net.network_address))
                or not is_public_ipv4(str(net.broadcast_address))):
            raise ValueError(f'{net}: expected a public IPv4 network at least as specific as /8')
    return networks


def normalize_probe_domains(values):
    if len(values) > MAX_DOMAINS:
        raise ValueError(f'At most {MAX_DOMAINS} probe sites are allowed')
    domains = set()
    for value in values:
        try:
            host = normalize_domain(value.strip().encode('idna').decode('ascii'))
        except UnicodeError as exc:
            raise ValueError('Invalid domain name') from exc
        if not host:
            raise ValueError('Enter public domain names without a scheme, port or path')
        domains.add(host)
    return sorted(domains)


def merge_candidates(previous, samples, direct, approved, resolver, now):
    """Keep evidence, never turn a probe result into a routing instruction."""
    approved = [ipaddress.IPv4Network(value) for value in approved]
    direct_dns = ipaddress.IPv4Address(resolver)
    candidates = {}
    for item in previous:
        net = ipaddress.IPv4Network(item['cidr'])
        if not any(net.subnet_of(parent) for parent in direct):
            continue
        if net.network_address == net.broadcast_address == direct_dns:
            continue
        if not any(net.overlaps(parent) for parent in approved):
            candidates[str(net)] = item

    stamp = datetime.fromtimestamp(now, timezone.utc).isoformat(timespec='seconds')
    for site, value in samples:
        address = ipaddress.IPv4Address(value)
        if (not is_public_ipv4(value) or address == direct_dns
                or any(address in net for net in approved)):
            continue
        parent = next((net for net in direct if address in net), None)
        if parent is None:
            continue
        # A large routing aggregate is not evidence that all its sites fail.
        network = ipaddress.IPv4Network((address, max(24, parent.prefixlen)), strict=False)
        if direct_dns in network or any(network.overlaps(net) for net in approved):
            network = ipaddress.IPv4Network(address)
        cidr = str(network)
        item = candidates.get(cidr, {})
        sites = dict(item.get('sites', {}))
        sites[site] = value
        candidates[cidr] = {'cidr': cidr, 'sites': dict(sorted(sites.items())[:MAX_DOMAINS]),
                            'last_seen': stamp}

    return sorted(candidates.values(), key=lambda item: (item['last_seen'], item['cidr']),
                  reverse=True)[:MAX_CANDIDATES]
