"""Cloudflare WARP bindings for sing-box cores.

Identity parsing stays in warp_service, whose Xray-shaped outbound is the
common validated representation. This module only translates that value and
applies sing-box's route/inbound schema.
"""

import warp_service as ws


WARP_DNS_TAG = 'warp-dns'
WARP_ENDPOINT_DNS_TAG = 'warp-endpoint-dns'


def warp_outbound(xray_outbound):
    """Translate the validated common WARP outbound to a sing-box endpoint.

    WireGuard moved from outbounds to endpoints in sing-box 1.12. The adapter
    keeps its established name for the core-manager interface, but returns the
    current endpoint schema accepted by sing-box 1.14.
    """
    settings = xray_outbound['settings']
    peer = settings['peers'][0]
    endpoint = str(peer['endpoint'])
    try:
        if endpoint.startswith('['):
            host, port = endpoint[1:].rsplit(']:', 1)
        else:
            host, port = endpoint.rsplit(':', 1)
        port = int(port)
        if not host or not 1 <= port <= 65535:
            raise ValueError
    except (TypeError, ValueError) as exc:
        raise ws.SrvWarpError('srv_warp_profile_invalid', 502) from exc

    singbox_peer = {
        'address': host,
        'port': port,
        'public_key': peer['publicKey'],
        'allowed_ips': ['0.0.0.0/0'],
        'persistent_keepalive_interval': int(peer.get('keepAlive') or 25),
    }
    if peer.get('preSharedKey'):
        singbox_peer['pre_shared_key'] = peer['preSharedKey']
    if settings.get('reserved'):
        singbox_peer['reserved'] = list(settings['reserved'])
    return {
        'type': 'wireguard',
        'tag': ws.WARP_OUTBOUND_TAG,
        'address': list(settings['address']),
        'private_key': settings['secretKey'],
        'peers': [singbox_peer],
        'mtu': int(settings['mtu']),
        # The tunnel cannot resolve its own endpoint through itself. Cloudflare
        # publishes A and AAAA records, so restrict resolution to IPv4 instead
        # of randomly choosing an address that a host without IPv6 cannot reach.
        'domain_resolver': {
            'server': WARP_ENDPOINT_DNS_TAG,
            'strategy': 'ipv4_only',
        },
    }


def _operator_rules(config):
    """Original rules, without the panel's WARP rules or block copies."""
    rules = list((config.get('route') or {}).get('rules') or [])
    mine = [index for index, rule in enumerate(rules)
            if rule.get('outbound') == ws.WARP_OUTBOUND_TAG]
    if not mine:
        return rules
    opening = rules[:mine[0]]
    rest = rules[mine[-1] + 1:]
    # Copies ahead of the tunnel mirror non-route rules behind it. Match from
    # the end so an identical operator rule at the original opening survives.
    for rule in rest:
        if rule.get('action', 'route') in ('route', 'route-options'):
            continue
        for index in range(len(opening) - 1, -1, -1):
            if opening[index] == rule:
                del opening[index]
                break
    return opening + rest


def apply_warp_binding(config, endpoint, probe_port=ws.WARP_PROBE_PORT):
    """Route every client inbound and the private probe through WARP.

    Non-route rules stay effective ahead of the tunnel, and the original rule
    list remains behind the panel's fail-closed rules. No direct-route rule
    can bypass WARP while the binding is active. Removing it restores the
    operator's rules and outbound order.
    """
    config['endpoints'] = [endpoint] + [
        item for item in config.get('endpoints') or []
        if not ws.is_warp_outbound(item)
    ]
    # Also replace a binding written by the obsolete outbound implementation.
    config['outbounds'] = [
        item for item in config.get('outbounds') or []
        if not ws.is_warp_outbound(item)
    ]
    inbounds = config.setdefault('inbounds', [])
    inbounds[:] = [item for item in inbounds
                   if item.get('tag') != ws.WARP_PROBE_TAG]
    inbounds.append({
        'type': 'http',
        'tag': ws.WARP_PROBE_TAG,
        'listen': '127.0.0.1',
        'listen_port': int(probe_port),
        'users': [],
    })
    rules = _operator_rules(config)
    carried = [item['tag'] for item in inbounds
               if item.get('tag') and item.get('tag') != ws.WARP_PROBE_TAG]
    mine = [{
        'inbound': [ws.WARP_PROBE_TAG],
        'action': 'route',
        'outbound': ws.WARP_OUTBOUND_TAG,
    }]
    if carried:
        mine.append({
            'inbound': carried,
            'action': 'route',
            'outbound': ws.WARP_OUTBOUND_TAG,
        })
    # Reject/hijack rules must keep winning. The originals also remain in the
    # rest of the list, which makes unbind a simple removal of panel rules.
    split = 0
    while split < len(rules) and rules[split].get(
            'action', 'route') not in ('route', 'route-options'):
        split += 1
    opening, rest = rules[:split], rules[split:]
    copies = [rule for rule in rest
              if rule.get('action', 'route') not in ('route', 'route-options')]
    route = config.setdefault('route', {})
    route['rules'] = opening + copies + mine + rest
    route.setdefault('default_domain_resolver', {
        'server': WARP_ENDPOINT_DNS_TAG,
        'strategy': 'ipv4_only',
    })

    dns = config.setdefault('dns', {})
    servers = [item for item in dns.get('servers') or []
               if item.get('tag') not in (WARP_DNS_TAG, WARP_ENDPOINT_DNS_TAG)]
    dns['servers'] = [{
        'type': 'https',
        'tag': WARP_DNS_TAG,
        'server': '1.1.1.1',
        'server_port': 443,
        'path': '/dns-query',
        'detour': ws.WARP_OUTBOUND_TAG,
    }, {
        'type': 'local',
        'tag': WARP_ENDPOINT_DNS_TAG,
    }] + servers
    dns_rules = [rule for rule in dns.get('rules') or []
                 if rule.get('server') != WARP_DNS_TAG]
    dns['rules'] = [{'action': 'route', 'server': WARP_DNS_TAG}] + dns_rules
    return config


def remove_warp_binding(config):
    """Remove only the panel's endpoint, probe and WARP route rules."""
    changed = False
    for key, is_panel_item in (
            ('endpoints', ws.is_warp_outbound),
            ('outbounds', ws.is_warp_outbound),
            ('inbounds', lambda item: item.get('tag') == ws.WARP_PROBE_TAG)):
        items = config.get(key) or []
        kept = [item for item in items if not is_panel_item(item)]
        if len(kept) != len(items):
            config[key] = kept
            if key == 'endpoints' and not kept:
                config.pop(key)
            changed = True
    route = config.setdefault('route', {})
    rules = route.get('rules') or []
    kept = _operator_rules(config)
    if kept != rules:
        route['rules'] = kept
        changed = True
    if route.get('default_domain_resolver') == {
            'server': WARP_ENDPOINT_DNS_TAG, 'strategy': 'ipv4_only'}:
        route.pop('default_domain_resolver')
        changed = True
    dns = config.setdefault('dns', {})
    servers = dns.get('servers') or []
    kept = [item for item in servers
            if item.get('tag') not in (WARP_DNS_TAG, WARP_ENDPOINT_DNS_TAG)]
    if len(kept) != len(servers):
        dns['servers'] = kept
        changed = True
    dns_rules = dns.get('rules') or []
    kept = [rule for rule in dns_rules if rule.get('server') != WARP_DNS_TAG]
    if len(kept) != len(dns_rules):
        dns['rules'] = kept
        changed = True
    if not dns.get('servers'):
        dns.pop('servers', None)
    if not dns.get('rules'):
        dns.pop('rules', None)
    if not dns:
        config.pop('dns', None)
    if route.get('rules') == [] and len(route) == 1:
        config.pop('route', None)
    return changed
