# Docker Worker

[README](../README.md) · [Install over SSH](#automatic-installation-over-ssh) · [Install manually](#manual-installation) · [SSH host keys](SSH_HOST_KEYS.md)

Worker is an optional, read-only Docker inventory service for Linux nodes. It
shows Compose projects, containers, images, networks, volumes, recent Docker
events and Docker Engine information. Only panel administrators can connect or
browse a Worker.

## Automatic installation over SSH

Open the Linux node → **Templates → Worker → Install via SSH**. Enter the
node's IPv4 address reachable from the panel and a free HTTPS port
(default `19443`). SSH trust is taken from the node's existing **SSH Trust**
status in the panel; no second fingerprint is required here. If the node is
not trusted yet, open its SSH Trust control, inspect the key, verify it out of
band, and confirm it there first. The saved SSH host can differ from the
private Worker address. The SSH account must be root or have sudo access; the node
must already have a running Docker Engine, OpenSSL, `flock`, `iproute2`, and access
to the image registry for the base image. Restrict the port to the panel at
the network firewall before starting the installation.

If your panel build lacks the bundled Worker files, use the [manual installation](#manual-installation) below.

The panel uploads its bundled Worker, builds it on the node, and saves the
connection only after a successful HTTPS readiness check. If verification
fails after starting the container, fix network access and retry with the
same address and port; the installer reuses the container and its credentials
without resetting the SQLite volume. It does not replace a manually installed
container with the same name.

## Manual installation

Run the following on the Linux node from a checkout of this repository, as a
user permitted to use Docker. Set `NODE_HOST` to the exact IP address or DNS
name registered for the node in the panel, `SAN` to the matching OpenSSL entry,
and `BIND_IP` to the node's private or VPN interface address. Restrict access to
the published TCP port to the panel at the network firewall; do not expose it
to the public Internet.

```bash
NODE_HOST=192.168.1.3
SAN="IP:$NODE_HOST"  # for a DNS endpoint use SAN="DNS:$NODE_HOST"
BIND_IP=192.168.1.3
WORKER_PORT=19443    # pick another free port if necessary
SOCKET=/var/run/docker.sock
CONFIG="$HOME/.amnezia-worker"

umask 077
mkdir "$CONFIG" || exit 1  # stop rather than overwriting an existing identity
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -nodes -days 365 -subj "/CN=$NODE_HOST" -addext "subjectAltName=$SAN" \
  -addext 'basicConstraints=critical,CA:FALSE' \
  -keyout "$CONFIG/key.pem" -out "$CONFIG/cert.pem"
openssl rand -hex 32 > "$CONFIG/token"

docker build -f worker/Dockerfile -t amnezia-worker:local .
WORKER_UID=$(id -u)
WORKER_GID=$(id -g)
if [ "$WORKER_UID" = 0 ]; then
  WORKER_UID=65534; WORKER_GID=65534
  chown "$WORKER_UID:$WORKER_GID" "$CONFIG" "$CONFIG/key.pem" "$CONFIG/cert.pem" "$CONFIG/token"
fi
docker volume create amnezia_worker_data
docker run --rm --user 0:0 --entrypoint chown \
  --mount type=volume,src=amnezia_worker_data,dst=/data \
  amnezia-worker:local "$WORKER_UID:$WORKER_GID" /data
docker run -d --name amnezia-worker --restart unless-stopped \
  --user "$WORKER_UID:$WORKER_GID" --group-add "$(stat -c '%g' "$SOCKET")" \
  --cap-drop ALL --security-opt no-new-privileges --read-only \
  -p "$BIND_IP:$WORKER_PORT:8443" \
  --mount "type=bind,src=$SOCKET,dst=/var/run/docker.sock,readonly" \
  --mount "type=bind,src=$CONFIG,dst=/config,readonly" \
  --mount type=volume,src=amnezia_worker_data,dst=/data \
  amnezia-worker:local
```

In the panel, open the matching node → **Templates → Worker** and enter the
published port, `cert.pem` (the public certificate, never `key.pem`), and the
contents of `token`. Transfer them over a trusted channel. The panel verifies
TLS and saves the connection only when Worker responds successfully. The panel
data and administrator exports contain connection secrets; protect them.

Keep `amnezia_worker_data` when recreating the container to retain the SQLite
event history. Preserve the certificate and token across normal upgrades. The
Docker socket itself is privileged, even when bind-mounted read-only; the
Worker API exposes only fixed inspection endpoints. It does not mount host `/`
or the Docker volumes directory. Deployment of app services and backup/restore
of Docker volumes are not part of this version.
