"""Use the panel's authenticated SSH transport for managed installations."""
import json
import shlex

from managers import smartroute_manager as sr
from .inventory import _parse_snapshot, _SNAPSHOT_COMMAND


_PUBLISH = '''
import fcntl, json, os, pathlib, sys, tempfile, time
os.umask(0o077)
root = pathlib.Path(sys.argv[1])
target = root / "reviewed-v1.json"
lock = open("/run/smartroute.lock", "a+")
fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
if root.is_symlink() or target.is_symlink():
    raise ValueError("unexpected symlink")
if "reviewed-v1.json" not in (root / "aggregate.py").read_text():
    raise ValueError("aggregator upgrade required")
raw = sys.argv[2].encode()
if target.exists() and target.read_bytes() != raw:
    backup = root / (target.name + ".bak." + str(time.time_ns()))
    with backup.open("xb") as f:
        f.write(target.read_bytes())
    if backup.read_bytes() != target.read_bytes():
        raise IOError("backup verification failed")
if not target.exists() or target.read_bytes() != raw:
    with tempfile.NamedTemporaryFile(dir=root, delete=False) as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name, target)
if target.read_bytes() != raw:
    raise IOError("lease verification failed")
for old in sorted(root.glob(target.name + ".bak.*"))[:-5]:
    if old.name.rsplit(".", 1)[-1].isdigit():
        old.unlink()
print("verified", len(json.loads(raw)))
'''


def publish(ssh, leases):
    # Use the same idempotent migration as reconcile, including host locking
    # and panel ownership checks. Avoid the shared temporary upload path.
    probe = ("grep -qF 'Smart Route prefix updater (panel-managed' "
             + shlex.quote(sr.SMARTR_BIN) + " || exit 3\n"
             + "grep -qF 'reviewed-v1.json' " + shlex.quote(sr.SMARTR_AGG_PY)
             + " 2>/dev/null || exit 4")
    _, _, rc = ssh.run_sudo_command("bash -c " + shlex.quote(probe), timeout=30)
    if rc == 4:
        script = sr.build_aggregator_sync_script()
        _, _, rc = ssh.run_sudo_command("bash -c " + shlex.quote(script), timeout=180)
    if rc:
        raise RuntimeError("unmanaged updater or aggregator migration failed")
    cmd = "python3 -B -c " + shlex.quote(_PUBLISH) + " " + shlex.quote(sr.SMARTR_DIR)
    out, _, rc = ssh.run_sudo_command(
        cmd + " " + shlex.quote(json.dumps(leases, sort_keys=True)), timeout=35)
    if rc or "verified %d" % len(leases) not in out.splitlines():
        raise RuntimeError("lease write failed")


def snapshot(ssh):
    out, _, rc = ssh.run_sudo_command(
        "bash -c " + shlex.quote(_SNAPSHOT_COMMAND), timeout=30)
    rows = _parse_snapshot(out, rc)
    if not rows:
        raise ValueError("empty snapshot")
    return rows
