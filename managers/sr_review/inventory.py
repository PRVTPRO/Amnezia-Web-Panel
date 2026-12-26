"""Read-only panel inventory and country feed for the shared discovery job."""
import ipaddress as ip
import json
import urllib.error
import urllib.request

from .nightly import save

_END_MARKER = "__SR_INVENTORY_END__"
_SNAPSHOT_COMMAND = (
    "set -e\n"
    "cat /etc/smartroute/merged_v4.cidr\n"
    "printf '\\n'\n"
    "cat /etc/smartroute/forced_exit_v4.cidr\n"
    f"printf '\\n{_END_MARKER}\\n'\n"
)


def active_servers(servers):
    for index, server in enumerate(servers):
        if not isinstance(server, dict):
            continue
        smartroute = server.get("smartroute")
        if not isinstance(smartroute, dict):
            continue
        if smartroute.get("enabled", True) is not True:
            continue
        if smartroute.get("installed") is not True:
            continue
        yield index, server


def _parse_snapshot(output, returncode):
    if returncode != 0 or not isinstance(output, str):
        raise ValueError("invalid snapshot")
    normalized = output.replace("\r\n", "\n")
    suffix = _END_MARKER + "\n"
    if normalized.endswith(suffix):
        body = normalized[:-len(suffix)]
    elif normalized.endswith(_END_MARKER):
        body = normalized[:-len(_END_MARKER)]
    else:
        raise ValueError("truncated snapshot")
    if _END_MARKER in body:
        raise ValueError("invalid snapshot marker")
    if body and not body.endswith("\n"):
        raise ValueError("truncated snapshot")
    networks = set()
    for raw_line in body.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        try:
            network = ip.IPv4Network(line, strict=True)
        except ValueError:
            raise ValueError("invalid CIDR in snapshot") from None
        networks.add(str(network))
    return networks


def parse_geo(lines):
    nets = []
    for line in lines:
        start, end, cc = line.decode("ascii").strip().split(",")
        if cc == "RU":
            nets.extend(ip.summarize_address_range(ip.IPv4Address(start), ip.IPv4Address(end)))
    return [str(n) for n in ip.collapse_addresses(nets)]


def geo_feed(folder):
    from managers.smartroute_manager import REGISTRY_SOURCES
    url, = (u for e in REGISTRY_SOURCES if e["name"] == "geoip-sapics-ru"
            for u in e["urls"] if "geolite2-country" in u)
    path = folder / "geo.json"
    old = json.loads(path.read_bytes()) if path.exists() else {}
    headers = {"If-None-Match": old["etag"]} if old.get("etag") else {}
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=headers),
                                    timeout=45) as response:
            rows = parse_geo(response)
            if not 30000000 <= sum(ip.IPv4Network(n).num_addresses for n in rows) <= 65000000:
                raise ValueError("unexpected country feed size")
            save(path, {"etag": response.headers.get("ETag"), "rows": rows})
            return rows
    except urllib.error.HTTPError as error:
        if error.code == 304 and headers:
            return old["rows"]
        raise


def subnets(geo):
    for row in geo:
        net = ip.IPv4Network(row)
        if net.prefixlen <= 24:
            yield from map(str, net.subnets(new_prefix=24))
