"""Panel lifecycle jobs for Smart Route. All network work runs off-loop."""
import asyncio
import hashlib
import json
import logging
import os
from pathlib import Path
import time

from managers import smartroute_manager
from . import nightly, node, scout
from .inventory import active_servers

log = logging.getLogger(__name__)
_folder = None


def configure(data_file):
    global _folder
    override = os.environ.get("SMARTR_REVIEW_DIR")
    _folder = Path(override or (str(data_file) + ".smartroute")).expanduser()
    smartroute_manager.configure_review(_folder)


def initialize(folder):
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    policy = folder / "policy.json"
    if not policy.exists():
        with policy.open("x", encoding="utf-8") as f:
            f.write("[]\n")


def fetch(url):
    try:
        return nightly.download(url)
    except TimeoutError:
        return nightly.download(url, timeout=18)


def refresh(folder):
    policy = json.loads((folder / "policy.json").read_bytes())
    path = folder / "state.json"
    previous = json.loads(path.read_bytes()) if path.exists() else {}
    allowed, state = nightly.evaluate(policy, previous, True, fetch=fetch)
    leases = {}
    for row in policy:
        if row[0] in allowed:
            key = hashlib.sha256(json.dumps(row).encode()).hexdigest()
            leases[row[0]] = state[key]["verified"]
    nightly.save(path, state)
    nightly.save(folder / "verified.json", leases)
    return leases


def run_job(service, folder, job, now):
    hosts = list(active_servers(service.load_data()["servers"]))
    if not hosts:
        return
    initialize(folder)
    # One catch-up per UTC window, including immediately after an upgrade.
    offset = {"review": 22 * 3600, "discovery": 1800}[job]
    window = (now - offset) // 86400
    marker = folder / (job + ".json")
    signature = {"window": window}
    if job == "review":
        ids = [
            [
                str(server.get("uid") or index),
                server.get("host"),
                server.get("ssh_port"),
                server.get("username"),
            ]
            for index, server in hosts
        ]
        signature["inventory"] = hashlib.sha256(json.dumps(ids).encode()).hexdigest()
        signature["policy"] = hashlib.sha256((folder / "policy.json").read_bytes()).hexdigest()
    previous = json.loads(marker.read_bytes()) if marker.exists() else {}
    if previous == signature:
        return
    completed = set()
    if job == "review":
        cache_path = folder / "review-leases.json"
        cached = {}
        if cache_path.exists():
            try:
                cached = json.loads(cache_path.read_bytes())
            except (OSError, ValueError, TypeError):
                cached = {}
        if (isinstance(cached, dict)
                and cached.get("window") == window
                and cached.get("policy") == signature["policy"]
                and isinstance(cached.get("leases"), dict)):
            leases = cached["leases"]
            if previous.get("pending") == signature:
                completed.update(previous.get("completed", []))
        else:
            leases = refresh(folder)
            nightly.save(cache_path, {
                "window": window,
                "policy": signature["policy"],
                "leases": leases,
            })
    else:
        leases = None
    snapshots = []
    failures = 0
    for index, server in hosts:
        if index in completed:
            continue
        try:
            ssh = service.get_ssh(server)
            if leases is not None:
                node.publish(ssh, leases)
                completed.add(index)
            else:
                snapshots.append((index, node.snapshot(ssh)))
        except Exception as exc:
            failures += 1
            log.warning("Smart Route %s: node %d: %s", job, index, type(exc).__name__)
    if snapshots:
        scout.run(folder, snapshots)
    if leases is not None and failures:
        nightly.save(marker, {"pending": signature, "completed": sorted(completed)})
        raise RuntimeError("incomplete Smart Route synchronization")
    if failures == len(hosts):
        raise RuntimeError("incomplete Smart Route synchronization")
    nightly.save(marker, signature)
    log.info("Smart Route %s: completed on %d/%d nodes", job, len(hosts) - failures, len(hosts))


async def loop(service):
    """Keep long registry reads separate from the existing reconciliation task."""
    await asyncio.sleep(90)
    while True:
        for job in ("review", "discovery"):
            try:
                await asyncio.to_thread(run_job, service, _folder, job, int(time.time()))
            except Exception as exc:
                log.warning("Smart Route %s failed: %s", job, type(exc).__name__)
        await asyncio.sleep(900)
