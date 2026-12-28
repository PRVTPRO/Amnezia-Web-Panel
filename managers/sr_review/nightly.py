"""Refresh a fixed list of reviewed networks. Never discover new networks."""
import datetime as dt
import hashlib
import ipaddress
import json
import os
import re
import tempfile
import time
import urllib.request

from .sources import STAT, ALLOWED, FEEDS
from .revalidate import check

TTL = 36 * 3600


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise ValueError("unexpected redirect")


def open_source(url, timeout, headers=None):
    req = urllib.request.Request(url, headers={"User-Agent": "SmartRoute/1.0", **(headers or {})})
    if req.type != "https" or (req.host not in ALLOWED and url not in FEEDS):
        raise ValueError("unexpected source")
    return urllib.request.build_opener(NoRedirect()).open(req, timeout=timeout)


def download(url, timeout=7):
    with open_source(url, timeout, {"Accept": "application/json"}) as r:
        data = r.read(524289)
        if r.status != 200 or len(data) > 524288:
            raise ValueError("invalid response")
        return json.loads(data)


def signals(prefix, asn, org, fetch, now):
    verdict = check(prefix, asn, org, fetch)
    if verdict != "ok":
        return "rejected"
    response = fetch(STAT + "routing-status/data.json?resource=" + prefix)
    if response["status"] != "ok":
        raise ValueError("routing status unavailable")
    data = response["data"]
    if data["resource"] != prefix or data["more_specifics"] != []:
        return "rejected"
    origins = data["origins"]
    if len(origins) != 1 or str(origins[0]["origin"]) != str(asn):
        return "rejected"
    if "RIPE" not in origins[0]["route_objects"]:
        return "rejected"
    stamp = dt.datetime.fromisoformat(data["query_time"])
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=dt.timezone.utc)
    if not -300 <= now - stamp.timestamp() <= 86400:
        raise ValueError("stale routing data")
    return "ok"


def validate(policy):
    if not isinstance(policy, list) or len(policy) > 16:
        raise ValueError("invalid policy")
    seen = set()
    for prefix, asn, org in policy:
        net = ipaddress.IPv4Network(prefix)
        if (str(net) != prefix or net.prefixlen != 24 or prefix in seen
                or not net.is_global or net.is_multicast or net.is_reserved):
            raise ValueError("invalid prefix")
        if type(asn) is not int or not 0 < asn < 4200000000:
            raise ValueError("invalid ASN")
        if not re.fullmatch(r"ORG-[A-Z0-9]+-RIPE", org):
            raise ValueError("invalid organization")
        seen.add(prefix)


def evaluate(policy, previous, refresh, fetch=download, now=None):
    validate(policy)
    if now is None:
        now = int(time.time())
    state, allowed, cache = {}, [], {}

    def cached(url):
        if url not in cache:
            cache[url] = fetch(url)
        return cache[url]

    for row in policy:
        prefix, asn, org = row
        key = hashlib.sha256(json.dumps(row).encode()).hexdigest()
        last = previous.get(key, {}).get("verified")
        if type(last) is not int or not 0 <= now - last < TTL:
            last = None
        status = "cached"
        if refresh:
            try:
                status = signals(prefix, asn, org, cached, now)
            except Exception:
                status = "unavailable"
            if status == "ok":
                last = now
            elif status == "rejected":
                last = None
        if last is not None:
            allowed.append(prefix)
        state[key] = {"status": status, "verified": last, "checked": now}
    return allowed, state


def save(path, state):
    encoded = json.dumps(state, sort_keys=True).encode()
    if path.exists():
        raw = path.read_bytes()
        if raw == encoded:
            return
        backup = path.with_name(path.name + ".bak." + str(time.time_ns()))
        atomic_write(backup, raw)
        if backup.read_bytes() != raw:
            raise OSError("state backup failed")
    atomic_write(path, encoded)
    for old in sorted(path.parent.glob(path.name + ".bak.*"))[:-5]:
        if old.name.rsplit(".", 1)[-1].isdigit():
            old.unlink(missing_ok=True)


def atomic_write(path, raw):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name, path)
