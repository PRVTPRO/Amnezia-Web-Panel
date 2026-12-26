#!/usr/bin/env python3
"""Strict revalidation of pinned IPv4 /24 candidates against RIPEstat and RIPE DB REST.

No network, filesystem, subprocess or logging access is performed here.  All
HTTP retrieval is delegated to the caller-supplied ``fetch`` callable.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Callable

from managers.sr_review.sources import REST, STAT

__all__ = ["check"]

OK = "ok"
_ORG_RE = re.compile(r"ORG-[A-Z0-9][A-Z0-9-]*-RIPE")


def _validate_inputs(prefix, asn, org, fetch):
    if not isinstance(prefix, str):
        raise TypeError("prefix must be a string")
    try:
        network = ipaddress.IPv4Network(prefix, strict=True)
    except ValueError:
        raise ValueError("prefix must be a canonical IPv4 /24") from None
    if network.prefixlen != 24 or str(network) != prefix:
        raise ValueError("prefix must be a canonical IPv4 /24")
    if not isinstance(asn, int) or isinstance(asn, bool):
        raise TypeError("asn must be an int")
    if asn < 1 or asn > 4294967295:
        raise ValueError("asn is outside the 32-bit range")
    if not isinstance(org, str):
        raise TypeError("org must be a string")
    if len(org) > 80 or _ORG_RE.fullmatch(org) is None:
        raise ValueError("org must be a valid RIPE organisation id")
    if not callable(fetch):
        raise TypeError("fetch must be callable")
    return str(network.network_address), str(network.broadcast_address)


def _ripestat_data(payload):
    if not isinstance(payload, dict):
        raise ValueError("RIPEstat response must be an object")
    if payload.get("status") != "ok":
        raise ValueError("RIPEstat response status is not ok")
    data = payload.get("data")
    if not isinstance(data, dict):
        raise ValueError("RIPEstat response data must be an object")
    return data


def _ripestat_overview(payload, prefix, asn):
    data = _ripestat_data(payload)
    if data.get("resource") != prefix:
        raise ValueError("prefix-overview resource mismatch")
    announced = data.get("announced")
    if not isinstance(announced, bool):
        raise ValueError("prefix-overview announced must be a boolean")
    if not announced:
        return "not_announced"
    asns = data.get("asns")
    if not isinstance(asns, list):
        raise ValueError("prefix-overview asns must be a list")
    origins = []
    for item in asns:
        if not isinstance(item, dict):
            raise ValueError("prefix-overview ASN entry must be an object")
        value = item.get("asn")
        if not isinstance(value, int) or isinstance(value, bool):
            raise ValueError("prefix-overview ASN must be an int")
        origins.append(value)
    if not origins:
        return "no_origin"
    if len(origins) != 1:
        return "multiple_origins"
    if origins[0] != asn:
        return "asn_mismatch"
    return OK


def _ripestat_rpki(payload, prefix, asn):
    data = _ripestat_data(payload)
    if data.get("resource") not in (str(asn), f"AS{asn}"):
        raise ValueError("rpki-validation resource mismatch")
    if data.get("prefix") != prefix:
        raise ValueError("rpki-validation prefix mismatch")
    status = data.get("status")
    if not isinstance(status, str) or not status:
        raise ValueError("rpki-validation status must be a non-empty string")
    if status == "valid":
        rows = data["validating_roas"]
        if not isinstance(rows, list):
            raise ValueError("invalid ROA list")
        if len(rows) != 1:
            return "rpki_ambiguous"
        row = rows[0]
        if (row["origin"] not in (str(asn), f"AS{asn}") or
                row["prefix"] != prefix or row["max_length"] != 24 or
                row["validity"] != "valid"):
            return "rpki_mismatch"
        return OK
    if status == "invalid":
        return "rpki_invalid"
    if status == "unknown":
        return "rpki_unknown"
    return "rpki_not_valid"


def _attribute_list(container, label):
    if not isinstance(container, dict):
        raise ValueError(f"RIPE {label} must be an object")
    raw_items = container.get("attribute")
    if not isinstance(raw_items, list) or not raw_items:
        raise ValueError(f"RIPE {label} attribute list is invalid")
    items = []
    for item in raw_items:
        if not isinstance(item, dict):
            raise ValueError(f"RIPE {label} attribute entry must be an object")
        name = item.get("name")
        value = item.get("value")
        if not isinstance(name, str) or not name or not isinstance(value, str):
            raise ValueError(f"RIPE {label} attribute name/value is invalid")
        items.append((name, value))
    return items


def _ripe_attributes(payload, expected_type, pk_name, pk_value):
    if not isinstance(payload, dict):
        raise ValueError("RIPE response must be an object")
    objects = payload.get("objects")
    if not isinstance(objects, dict):
        raise ValueError("RIPE response objects field is missing")
    raw_objects = objects.get("object")
    if not isinstance(raw_objects, list) or len(raw_objects) != 1:
        raise ValueError("RIPE response must contain exactly one object")
    obj = raw_objects[0]
    if not isinstance(obj, dict):
        raise ValueError("RIPE object must be an object")
    if obj.get("type") != expected_type:
        raise ValueError("RIPE object type mismatch")
    primary = _attribute_list(obj.get("primary-key"), "primary-key")
    if primary != [(pk_name, pk_value)]:
        raise ValueError("RIPE object primary key mismatch")
    attributes = _attribute_list(obj.get("attributes"), "attributes")
    grouped = {}
    for name, value in attributes:
        grouped.setdefault(name, []).append(value)
    identity = grouped.get(pk_name)
    if not identity or any(value != pk_value for value in identity):
        raise ValueError("RIPE object identity attribute mismatch")
    return grouped


def check(prefix: str, asn: int, org: str, fetch: Callable[[str], dict]) -> str:
    """Return 'ok' or a short refusal reason; invalid data raises ValueError."""
    start, end = _validate_inputs(prefix, asn, org, fetch)

    overview_url = (
        f"{STAT}prefix-overview/data.json?resource=" + prefix
    )
    result = _ripestat_overview(fetch(overview_url), prefix, asn)
    if result != OK:
        return result

    rpki_url = (
        f"{STAT}rpki-validation/data.json"
        f"?resource=AS{asn}&prefix={prefix}"
    )
    result = _ripestat_rpki(fetch(rpki_url), prefix, asn)
    if result != OK:
        return result

    autnum_url = f"{REST}ripe/aut-num/AS{asn}.json"
    autnum_attributes = _ripe_attributes(
        fetch(autnum_url), "aut-num", "aut-num", f"AS{asn}"
    )
    if autnum_attributes.get("org", []) != [org]:
        return "org_mismatch"

    organisation_url = (
        f"{REST}ripe/organisation/{org}.json"
    )
    organisation_attributes = _ripe_attributes(
        fetch(organisation_url), "organisation", "organisation", org
    )
    if organisation_attributes.get("country", []) != ["RU"]:
        return "country_not_ru"

    inetnum_url = (
        f"{REST}ripe/inetnum/{start}%20-%20{end}.json"
    )
    inetnum_attributes = _ripe_attributes(
        fetch(inetnum_url), "inetnum", "inetnum", f"{start} - {end}"
    )
    if inetnum_attributes.get("country", []) != ["RU"]:
        return "country_not_ru"
    if inetnum_attributes.get("org", []) != [org]:
        return "org_mismatch"
    statuses = inetnum_attributes.get("status", [])
    if len(statuses) != 1 or statuses[0] not in ("ASSIGNED PA", "ASSIGNED PI"):
        return "status_not_allowed"
    return OK
