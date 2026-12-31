# Install and secure the panel

[README](../README.md) · [Docker](#docker) · [Binaries](#standalone-binaries) · [Source](#from-source) · [Environment](#environment-variables) · [Backups](#persistent-state-and-backups) · [Security](#security-recommendations)

## Prerequisites

Run **one panel process** per state directory. Choose one installation method below. You only need a local Python installation if you run from source.

The machines you manage over SSH are separate from the panel host. Target servers run Ubuntu 20.04, 22.04 or 24.04 on x86_64 or ARM64. Have an SSH username and private key (preferred) or password ready, and use an independent console to [verify the host key](SSH_HOST_KEYS.md).

> [!IMPORTANT]
> Keep the panel private until you [create the first administrator](../README.md#initial-login). There are no default credentials. Use HTTPS for remote access.

## Docker

The panel images use Python 3.14. The [bundled Compose file](../docker-compose.yml) pulls from [Docker Hub](https://hub.docker.com/r/prvtpro/amnezia-panel). The [build workflow](../.github/workflows/build.yml) also publishes to GitHub Container Registry on pushes to `main` and `v*` tags:

```bash
# Standard panel (linux/amd64, linux/arm64)
docker pull ghcr.io/prvtpro/amnezia-panel:latest

# Cloudflare WARP inside the container (linux/amd64)
docker pull ghcr.io/prvtpro/amnezia-panel:latest-warp
```

For local use, follow the [Docker quickstart](../README.md#quickstart). The panel listens on all interfaces **inside** the container, while Docker publishes port 5000 only on the host's loopback address. For a persistent session signing key, export `SECRET_KEY` securely in the host shell and pass it with `-e`:

```bash
docker run -d \
  -p 127.0.0.1:5000:5000 \
  -e PANEL_BIND_ALL_INTERFACES=1 \
  -e SECRET_KEY \
  -e DATA_FILE=/state/data.json \
  -v panel_state:/state \
  ghcr.io/prvtpro/amnezia-panel:latest
```

### Docker Compose

Run these commands from a [repository checkout](#from-source). The bundled mapping publishes plain HTTP on **all host interfaces** by default. For local access only, change the `ports` entry in `docker-compose.yml` to `"127.0.0.1:${APP_PORT:-5000}:5000"` **before** starting. Otherwise restrict access at the network firewall.

```bash
docker compose up -d
```

To build with Cloudflare WARP instead, use the [WARP override](../docker-compose.warp.yml). It adds `/dev/net/tun`, `NET_ADMIN` and `SYS_MODULE`, and keeps WARP data on the `cloudflare_warp` volume.

```bash
docker compose -f docker-compose.yml -f docker-compose.warp.yml up -d --build
```

Compose reads `APP_PORT` (host port, default `5000`) and `PANEL_BIND_ALL_INTERFACES` (default `1`) from the shell or a `.env` next to `docker-compose.yml`. Setting `PANEL_BIND_ALL_INTERFACES=0` binds to **container** loopback, so the published port normally stops working. Restrict the host binding with `ports` instead.

Compose sets `DATA_FILE=/app/data/data.json` explicitly. Keep it under `/app/data` so the `amnezia_data` volume survives container rebuilds. To change it or pass other [runtime variables](#environment-variables) such as `SECRET_KEY`, edit the service's `environment` mapping. A `.env` entry alone won't forward them. Compose normally prefixes volume names with the project name. If switching from `docker run`, check which volume holds your state before starting Compose.

## Standalone binaries

Download the file for your panel host from [GitHub Releases](https://github.com/PRVTPRO/Amnezia-Web-Panel/releases). Place it in a writable, private directory. The binaries use local storage only. For S3, use Docker or run from source.

| System | Run from the download directory |
| --- | --- |
| Windows (PowerShell) | `.\Amnezia-Web-Panel-Windows.exe` |
| Linux | `chmod +x Amnezia-Web-Panel-Linux && ./Amnezia-Web-Panel-Linux` |
| macOS | `chmod +x Amnezia-Web-Panel-macOS && ./Amnezia-Web-Panel-macOS` |

## From source

Use **Python 3.13**. The [full CI test suite](../.github/workflows/test.yml) and [standalone builds](../.github/workflows/build.yml) use this version. The panel has also been run on Debian 13 (trixie). The Python 3.14 base in the panel Dockerfiles is separate from the test runtime.

```bash
git clone https://github.com/PRVTPRO/Amnezia-Web-Panel.git
cd Amnezia-Web-Panel
```

On Linux or macOS:

```bash
python3.13 -m venv venv
source venv/bin/activate
python -m pip install -r requirements.txt
python app.py
```

On Windows (PowerShell):

```powershell
py -3.13 -m venv venv
.\venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python app.py
```

Open [http://localhost:5000/login](http://localhost:5000/login) and [finish setup](../README.md#initial-login).

## Environment variables

Local storage works without overrides. `<app dir>` means the directory containing `app.py` or the standalone executable.

| Variable | Default | Purpose |
| --- | --- | --- |
| `SECRET_KEY` | random on each start | Key used to sign session cookies. Without it a fresh key is generated at every start, which logs all admins out on restart — set a long random value in production. |
| `DATA_FILE` | `<app dir>/data.json` | Path to the JSON state file (servers, users, API tokens, settings). `~` is expanded and missing parent directories are created on first save. |
| `PANEL_BIND_ALL_INTERFACES` | unset (`1` in bundled Compose) | Overrides `settings.ssl.bind_all_interfaces` without rewriting `data.json`. `1`, `true`, `yes` or `on` binds `0.0.0.0`. `0`, `false`, `no`, `off` and unrecognized values bind `127.0.0.1`. When unset, the Settings checkbox controls binding (loopback by default). |
| `CREDENTIAL_KEY_FILE` | `<DATA_FILE>.credential.key` | AES-256 key used to encrypt managed-server SSH passwords/private keys and recovery snapshots. It is created automatically on first migration, must be readable only by the panel user, and is required to decrypt state. The complete admin backup includes it for portability; protect that archive like a root password. |
| `SSH_KNOWN_HOSTS_FILE` | `ssh_known_hosts` beside `DATA_FILE` | Stores [trusted SSH host keys](SSH_HOST_KEYS.md). Persist this file across upgrades. |
| `TUNNEL_STATE_FILE` | `<app dir>/tunnels_state.json` | Path where Cloudflare/ngrok tunnel runtime state (PID, public URL) is persisted between restarts. |
| `TUNNEL_BIN_DIR` | `<app dir>/bin` | Directory holding the panel-managed `cloudflared` / `ngrok` binaries downloaded from the **Settings** page. |
| `AWG_IPV6` | `auto` | Dual-stack policy for AWG tunnels: `auto` probes the host and the protocol container, `off` keeps every tunnel IPv4-only, `on` forces dual-stack. |
| `PANEL_STORAGE` | `local` | Use disk only, or set `PANEL_STORAGE=s3` to restore and mirror the state directory as encrypted snapshots. S3 requires an explicit `DATA_FILE` and the S3 settings below. |
| `PANEL_S3_*` | unset | [Bucket, endpoint, region, access keys, encryption key and sync timing](S3_STORAGE.md). Ignored in local mode. |

Set the panel's own listening port and TLS certificate in **Settings → SSL**, not through `APP_PORT`. These settings live in the state file. If you change the internal port, update Docker's mapping and the Compose health check too. The ngrok authtoken in **Settings** overrides an inherited `NGROK_AUTHTOKEN`.

For example, with the virtual environment active and a writable private state directory, run:

```bash
export SECRET_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
export DATA_FILE=/var/lib/amnezia-panel/data.json
python app.py
```

Generate the key **once** and save it in your secret manager. Reuse it across restarts rather than running the first line again. The same variables apply to standalone builds: launch the executable instead of `python app.py`.

## Persistent state and backups

Run only one process because the panel uses in-process locks for data writes and peer changes. Keep `DATA_FILE`, the credential key, SSH trust file and recovery files on persistent storage. The admin-only **Download backup** ZIP includes private material, including the credential key when present. Encrypt the archive and protect it like a root password. Back up deployment secrets, external certificates and remote nodes separately. See [complete panel backup and offline recovery](PANEL_BACKUP.md).

AWG connections created through the admin user-connection endpoint also use
`<DATA_FILE>.peer-creates.json`. Keep this mode-0600 operation journal on the
same persistent volume and include it in filesystem backups alongside `data.json`.
It contains private key material. Never publish it. If a response is uncertain, retry with the same `operation_id`. The standard user-connection dialog keeps it until success. See [peer recovery](PEER_RECOVERY.md).

A JSON settings export is **not** a complete backup. The panel can restore compatible JSON, but the legacy plaintext download is disabled. Protocol backup and migration (Alpha) move protocol configurations between nodes, not the panel state.

Without a persistent volume (for example, Kubernetes with `emptyDir`), [S3 storage](S3_STORAGE.md) restores the directory containing `DATA_FILE` before the panel reads it, then mirrors encrypted snapshots to an S3-compatible bucket. This is a live mirror, not a backup or a way to run multiple replicas.

## Security recommendations

- Use Nginx or Apache with a trusted TLS certificate in front of the panel, or [configure HTTPS](ADMINISTRATION.md#https-requirement) in the panel. Keep the admin UI off user-reachable VPN routes unless you intend to expose it. Restrict access with firewall rules and client `AllowedIPs`.
- Prefer SSH keys over passwords. The panel automatically migrates legacy plaintext SSH passwords and private keys to AES-256-GCM in `data.json`. Only the panel user should be able to read the state and key files. Use the complete admin archive to back up `<DATA_FILE>.credential.key`, or copy it with `data.json` during a private manual migration.
- Set a long, stable `SECRET_KEY` for session signing. It is separate from the encryption key in `CREDENTIAL_KEY_FILE`.
- If the host has global IPv6 but Docker is IPv4-only, leave [AWG IPv6 detection](ADMINISTRATION.md#ipv6) on automatic or use `AWG_IPV6=off`. Forcing dual-stack without a container route can drop IPv6 traffic.
- Use a dedicated SMTP mailbox or app password, not a personal account. The panel stores mail credentials in `data.json`.
- Treat [API tokens](API.md#bearer-tokens) like passwords. Store them in a secret manager, rotate them periodically and revoke leaked or unused tokens in `/settings`.
