#!/usr/bin/env python3
"""Discover geo-covered global IPv4 /24 assignments outside direct routes.

Pure Python standard library; performs no network or filesystem access.
All address-space checks use merged integer intervals, never address loops.
"""
from __future__ import annotations

import ipaddress

__all__ = ["discover"]


def _parse_ipv4(text, label):
    if not isinstance(text, str):
        raise TypeError(f"{label} entries must be strings")
    try:
        network = ipaddress.IPv4Network(text.strip(), strict=True)
    except ValueError:
        raise ValueError(f"invalid IPv4 CIDR in {label}") from None
    return network


def _merge_intervals(networks):
    if not networks:
        return []
    intervals = sorted(
        (int(network.network_address), int(network.broadcast_address))
        for network in networks
    )
    merged = []
    for start, end in intervals:
        if merged and start <= merged[-1][1] + 1:
            if end > merged[-1][1]:
                merged[-1][1] = end
        else:
            merged.append([start, end])
    return [(start, end) for start, end in merged]


def discover(direct, geo, assignments, limit=8, cursor=0):
    """Return (rows, next_cursor) of qualifying canonical IPv4 /24 strings."""
    if not isinstance(limit, int) or isinstance(limit, bool):
        raise TypeError("limit must be an int")
    if limit < 1:
        raise ValueError("limit must be positive")
    if not isinstance(cursor, int) or isinstance(cursor, bool):
        raise TypeError("cursor must be an int")
    if cursor < 0:
        raise ValueError("cursor must be non-negative")

    direct_networks = [_parse_ipv4(item, "direct") for item in direct]
    geo_networks = [_parse_ipv4(item, "geo") for item in geo]

    candidates = {}
    for item in assignments:
        network = _parse_ipv4(item, "assignments")
        if network.prefixlen != 24:
            continue
        candidates[network.network_address] = network

    if not candidates:
        return [], 0

    geo_merged = _merge_intervals(geo_networks)
    direct_merged = _merge_intervals(direct_networks)
    geo_index = 0
    direct_index = 0
    geo_count = len(geo_merged)
    direct_count = len(direct_merged)
    accepted = []

    for network_address in sorted(candidates):
        network = candidates[network_address]
        start = int(network_address)
        end = start + 255

        while geo_index < geo_count and geo_merged[geo_index][1] < start:
            geo_index += 1
        if geo_index >= geo_count:
            break
        if (
            geo_merged[geo_index][0] > start
            or geo_merged[geo_index][1] < end
        ):
            continue

        while (
            direct_index < direct_count
            and direct_merged[direct_index][1] < start
        ):
            direct_index += 1
        if direct_index < direct_count:
            direct_start, direct_end = direct_merged[direct_index]
            if direct_start <= end and direct_end >= start:
                continue

        if not network.is_global:
            continue
        accepted.append(str(network))

    total = len(accepted)
    if total == 0:
        return [], 0

    start_index = cursor % total
    page = accepted[start_index:start_index + limit]
    end_index = start_index + len(page)
    next_cursor = 0 if end_index >= total else end_index
    return page, next_cursor
