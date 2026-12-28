"""Shared, review-only daily job. No network configuration writes."""
import json
from collections import Counter
from functools import lru_cache
import re
import time

from .discover import discover
from .inventory import geo_feed, subnets
from .nightly import download, open_source, save, signals
from .sources import REST, STAT, DELEGATED_URL
from .revalidate import _ripe_attributes


def registrations():
    result = set()
    with open_source(DELEGATED_URL, 40) as response:
        if response.status != 200:
            raise ValueError("incomplete registry response")
        for line in response:
            parts = line.decode().strip().split("|")
            if (parts[:3] == ["ripencc", "RU", "asn"] and
                    parts[6] in ("allocated", "assigned")):
                start, size = map(int, parts[3:5])
                if not 0 < size < 65536:
                    raise ValueError("invalid delegation")
                result.update(range(start, start + size))
    if len(result) < 1000:
        raise ValueError("incomplete registry")
    return result


def inspect(prefix, registered, fetch, now):
    overview = fetch(STAT + "prefix-overview/data.json?resource=" + prefix)
    if overview["status"] != "ok":
        raise ValueError("invalid overview")
    data = overview["data"]
    if (data["resource"] != prefix or data["announced"] is not True or
            data["is_less_specific"] is not False or data["num_filtered_out"] != 0
            or len(data["asns"]) != 1):
        return "ambiguous", None
    asn = data["asns"][0]["asn"]
    if type(asn) is not int or asn not in registered:
        return "registration", None
    key = f"AS{asn}"
    attrs = _ripe_attributes(fetch(
        f"{REST}ripe/aut-num/{key}.json"), "aut-num", "aut-num", key)
    orgs = attrs.get("org", [])
    if len(orgs) != 1 or not re.fullmatch("ORG-[A-Z0-9]+-RIPE", orgs[0]):
        return "owner", None
    row = [prefix, asn, orgs[0]]
    if signals(*row, fetch, now) != "ok":
        return "rejected", None
    result = fetch(f"{REST}search.json?source=ripe"
                   "&type-filter=route&flags=exact&flags=no-referenced"
                   "&query-string=" + prefix)
    objects = result["objects"]["object"]
    if len(objects) != 1 or objects[0]["type"] != "route":
        return "irr", None
    values = objects[0]["attributes"]["attribute"]
    for field, expected in (("route", prefix), ("origin", key)):
        if [x["value"] for x in values if x["name"] == field] != [expected]:
            return "irr", None
    return "review", row


def run(folder, hosts):
    path = folder / "report.json"
    old = json.loads(path.read_bytes()) if path.exists() else {}
    if not hosts:
        return
    blocked = set().union(*(nets for _, nets in hosts))
    policy = folder / "policy.json"
    if policy.exists():
        blocked.update(row[0] for row in json.loads(policy.read_bytes()))
    geo = geo_feed(folder)
    rows, cursor = discover(blocked, geo, subnets(geo), limit=8,
                            cursor=old.get("cursor", 0))
    registered = registrations()
    fetch = lru_cache(maxsize=80)(lambda url: download(url, timeout=18))
    counts, review, unavailable = Counter(), [], set()
    for prefix in rows:
        try:
            decision, row = inspect(prefix, registered, fetch, time.time())
        except Exception:
            decision, row = "unavailable", None
        counts[decision] += 1
        if decision == "unavailable":
            unavailable.add(prefix)
        if row:
            review.append(row)
    if rows and counts["unavailable"] == len(rows):
        raise RuntimeError("no usable responses")
    pending = old.get("pending", {})
    for prefix in rows:
        if prefix not in unavailable:
            pending.pop(prefix, None)
    now = int(time.time())
    for row in review:
        pending[row[0]] = {"row": row, "checked": now}
    pending = {key: item for key, item in pending.items()
               if key not in blocked and 0 <= now - item["checked"] < 86400 * 7}
    save(path, {"checked": now, "cursor": cursor, "counts": counts, "nodes": len(hosts),
                "pending": pending, "review_only": True})
