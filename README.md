# Amnezia Web Panel

A modern, high-performance web interface for managing **AmneziaWG**, **Classic WireGuard**, **Xray (XTLS-Reality)**, **Telemt (Telegram MTProxy)**, **Cloudflare WARP**, **AmneziaDNS**, **AdGuard Home**, **SOCKS5**, **NGINX + Let's Encrypt** and **exit nodes** (entry ≠ egress) services on remote Ubuntu servers — from a single dashboard. Designed to provide a premium user experience with robust administrative capabilities.

> ### 🔄 Compatibility with Official Amnezia Client
> 
> This panel is fully compatible with the official **Amnezia** applications!
> 
> **How to connect an existing server:**
> 1. Add your pre-configured server by entering its **IP address**, **login** and **password**
> 2. Go to the "Added Servers" section
> 3. Wait for the automatic server verification
> 4. The panel will automatically detect:
>    - ✅ Installed protocols
>    - ✅ Existing users
>    - ✅ Current configuration
>
> ⚡ **After verification, you can manage the server directly from the panel!**

## ⚠️ Legal Notice

> **This project is created solely for educational and research purposes.**
>
> **This project has never been intended for use in jurisdictions where the technologies employed are prohibited.** The author bears no responsibility for any unlawful use of this software.

**This project merely adds an abstraction layer for managing publicly available applications.** All applications belong to their respective owners. This project does not claim ownership over, nor does it modify, any third-party applications.

The use of traffic obfuscation tools may violate the laws of your country. Only use this software for lawful purposes, such as:

- **Penetration testing and security research**
- **CTF (Capture The Flag) competitions**
- **Academic and scientific research**
- **Testing and securing your own networks**
- **Improving defensive security measures**
- **Educational training in cybersecurity**

> **Nothing in this project constitutes an incitement to violate any applicable laws.**
![Servers Dashboard](https://raw.githubusercontent.com/PRVTPRO/Amnezia-Web-Panel/refs/heads/main/screen/panel1.png)


### Additional Sections

<details>
<summary><b>👥 Users Management</b> (click to expand)</summary>
<br>
User management interface with permissions and access controls:

![Users Management](https://github.com/PRVTPRO/Amnezia-Web-Panel/blob/main/screen/panel1-2.png)
</details>

<details>
<summary><b>⚙️ System Settings</b> (click to expand)</summary>
<br>
Configuration panel for system parameters and preferences:

![Settings Panel](https://github.com/PRVTPRO/Amnezia-Web-Panel/blob/main/screen/panel1-3.png)
</details>

## 🚀 Key Features

*   **⚡ Protocols**:
    *   **AmneziaWG (AWG 3.1 / AWG 2.0 / AWG Legacy)**: Advanced WireGuard-based protocol with S3/S4 obfuscation to bypass deep packet inspection (DPI). Three coexisting variants — modern AWG 2.0 with full junk-packet masking, and a legacy variant for older clients.
    *   **Dual-stack (IPv6)**: enabled automatically only when IPv6 works end-to-end — a global address on the host *and* an IPv6 default route inside the protocol container. Docker networks are IPv4-only unless the daemon is configured for IPv6, so a host-only check would hand clients an IPv6 address with no route out. Override with the `AWG_IPV6` environment variable: `auto` (default), `off` to keep every tunnel IPv4-only, `on` to force dual-stack.
    *   **Classic WireGuard**: Standard, high-performance WireGuard protocol for unmatched speed and broad device compatibility with traffic monitoring support.
    *   **Xray (XTLS-Reality)**: Stealthy protocol that masks VPN traffic as standard HTTPS browsing. Pinned to **Xray-core v26.x**; transparently reads both the **panel layout** (`meta.json` + `clientsTable.json`) and the **native Amnezia client layout** (`xray_*.key` files + `clientsTable`), so a node first installed via the official mobile/desktop app can be attached to the panel without re-installation.
    *   **Telemt (Telegram MTProxy)**: High-performance Telegram MTProxy with TLS emulation and comprehensive management (quotas, IP limits, real-time session tracking). Robust install path that auto-configures Docker's official apt/yum repository when needed.
    *   **Cloudflare WARP**: Add and manage WARP-powered connectivity from the panel for routing and network flexibility.
    *   **Exit nodes (entry ≠ egress)**: install the **Exit Node** service on the server that should be the egress (`amnezia-exit`, an AmneziaWG listener on `55520/udp` with a private transit subnet, optional obfuscation for hops crossing DPI), then link any AmneziaWG instance on another server to it from its card. The entry keeps its clients and their configs, SNATs them into its transit address and routes them through a second interface (`exit0`) inside the same container; a kill-switch is installed before the client tunnel comes up, so a dead exit blocks traffic instead of leaking the entry's IP. Links survive container restarts, server reorder and reinstalls of either side; the exit's Peers page shows handshake and transfer per entry. Open the transit UDP port for the entry nodes in the exit server's firewall. Settings can name a **default exit node**, which every AmneziaWG instance installed afterwards is linked to automatically. Restoring a protocol backup re-establishes the links the archive touched (and drops a link the panel does not track). Client DNS stays on the entry node by default; a switch on the link routes it through the exit instead, so a resolver never sees the entry's country (requires AmneziaDNS on the exit node). **Automatic failover** (off by default) lets an entry keep an ordered list of backup exits: the panel checks the active link on a timer (handshake age plus an optional curl probe through `exit0`) and, after N consecutive failures, switches to the next healthy backup without touching client peers; it can fail back to the primary after a configurable healthy period. A failed switch restores the previous `exit0.conf` instead of tearing the link down. State and a short event log are stored on the instance. MTU chain: client 1376 → `exit0` 1420 → +60 bytes (IPv4 endpoint) ≤ 1500. IPv4 only for now: while linked, client IPv6 is refused rather than leaking.
*   **🛠 Services**:
    *   **AmneziaDNS**: Internal DNS resolver on a private docker network (`amnezia-dns-net`, IP `172.29.172.254`) to prevent DNS leaks and blockings.
    *   **AdGuard Home**: DNS-based ad blocker with a web admin UI. Two install modes: **Replace AmneziaDNS** (takes its IP, all VPN clients use AdGuard immediately) or **Side-by-side** (parallel deployment on `172.29.172.253`, web UI accessible only over the VPN by default). Optional opt-in checkboxes to expose the web UI / DoT / DoH on the host.
    *   **SOCKS5 Proxy**: Single-account 3proxy-based SOCKS5 server modelled after the official Amnezia client. Auto-generated 16-character password on install, port and credentials editable later from the panel without re-install.
    *   **NGINX + Let's Encrypt**: Reverse-proxy and HTTPS automation with certificate management for secure public endpoints.
*   **⚙️ Core Server Management**:
    *   **Add / Edit / Delete / Reorder** server entries — drag-and-drop reorder updates `server_id` references in saved connections automatically.
    *   Every server carries a stable `uid` (assigned on add and backfilled for existing records at startup) for cross-server references that must survive reorder and delete.
    *   **Live ping indicator** next to each server name — non-blocking TCP-connect probe to the SSH port, runs on the asyncio loop in parallel for all servers.
    *   **Public address per protocol instance**: by default a client dials the same address the panel opens SSH to. When an instance answers somewhere else — a second IP on the box, a port forward, a domain name — set its own **public address** (🌐 on the instance card) and every config, `vless://` and `tg://` link the panel issues points there instead. Telemt prints its own links, so the address is written into its `config.toml` and applied without a restart. The setting belongs to the instance, not to the install: reinstalling the protocol keeps it, and re-issuing a config for an existing client yields the new address with the same keys.
    *   **Clear server** wipes every Amnezia-related container, image and `/opt/amnezia` directory in a single sudo script — works for any current or future `amnezia-*` protocol.
    *   **Reboot** the server directly from the UI.
    *   Strictly concurrent protocol status polling — all supported protocols/services checked in parallel for immediate feedback.
    *   **Asynchronous Processing**: Resilient, non-blocking background architecture prevents the UI panel from freezing, even if remote endpoints hang.
*   **🧩 Marketplace & Templates**:
    *   Market templates provide quick presets for installing and configuring supported protocols and services.
    *   Multi-protocol management lets you run and control multiple protocol instances on the same server.
*   **🌐 Internationalization (i18n)**:
    *   Full support for **English**, **Russian**, **French**, **Chinese**, and **Persian**.
    *   Native **RTL (Right-to-Left)** support for Persian language.
*   **👥 Advanced User Management**:
    *   Role-based access (Admin, Support, Regular User).
    *   Traffic limits, status monitoring, and account expiration.
    *   One-click user enabling/disabling.
*   **🎨 Premium UI/UX**:
    *   Stunning glassmorphism design.
    *   Dynamic **Dark/Light** mode transition.
    *   Fully responsive for mobile and desktop.
*   **🤖 Telegram Bot Integration**:
    *   Notify users about new connections or limits.
    *   Integrated management via Telegram commands.
    *   Start/Stop persists the bot's enabled state: enabled bots start again after a panel/container restart; manually stopped bots stay stopped. Saving other settings does not change this choice.
    *   Temporary initialization failures retry after 5, 10, 20, 40, then 60 seconds (capped). Stop cancels pending retries; invalid tokens require correction and a new Start.
    *   API clients should use `POST /api/settings/telegram/toggle` with `{"enabled": true}` or `{"enabled": false}`. Empty POSTs toggle saved intent for compatibility. The general settings save preserves the existing `telegram.enabled` value, even if an older client submits it.
    *   Admin-role workflows for managing servers, protocols, users, and connections directly from Telegram.
*   **🔄 Built-in Update Checker**:
    *   View your current panel version directly in Settings.
    *   One-click check for fresh GitHub releases to stay up to date.
*   **📤 Data Interoperability**:
    *   **Remnawave Sync**: Automatically import and sync users from Remnawave.
    *   **Simple Backup**: Effortless JSON-based export and restore of all panel data.
    *   **Backup / Migrate protocols (Alpha)**: Move protocol configurations between nodes for maintenance, recovery, and migration workflows.
*   **📧 Email Delivery of Configurations**:
    *   Send one user their configuration files and proxy links straight from their card, or mail every user that has an address in a single run.
    *   AmneziaWG / WireGuard peers travel as `.conf` attachments plus the `vpn://` key; Xray and Telemt travel as links, since their config *is* the link. Files and links are independent switches — send either or both.
    *   SMTP is configured in `/settings` (host, port, none/STARTTLS/SSL, credentials, sender name and address, Reply-To, timeout) with a one-click test message. The stored password is never echoed back to the page: leaving the field empty on save keeps it.
    *   A mass send runs in the background over a single SMTP session and reports progress per user — sent, skipped (no address, disabled, no connections yet) or failed, with the reason next to each name. One unreachable node costs that one connection, not the message and not the run.
    *   Messages are text plus an HTML alternative dressed in the panel's own appearance (title, logo, colours) — no third-party branding anywhere.
*   **🧭 Networks Outside the VPN (client-side split tunneling)**:
    *   A list of IPv4 networks in `/settings` that clients reach directly instead of through the tunnel. With a nonempty list enabled, every WireGuard / AmneziaWG config the panel hands out — download, `vpn://` key, share link, self-service page, Telegram bot, email — gets `AllowedIPs = 0.0.0.0/0` minus the list and local ranges. A list containing only a LAN subnet such as `192.168.0.0/16` also works. Clearing or disabling the list restores the default routes.
    *   To avoid triggering LAN route capture in AmneziaVPN on Windows, the panel replaces an existing `::/0` with `::/1, 8000::/1` while the list is active. These routes cover the same IPv6 addresses. Servers are not touched. Re-export and re-import existing profiles to pick up the change.
    *   Type the list, load it from a file (plain CIDRs, `a-b` ranges, AmneziaVPN site lists, ipset dumps, JSON), or press **Load Russian networks** to fetch the current list from RIPEstat (fallbacks: ipdeny.com, country-ip-blocks); the fetched list is saved and switched on at once.
    *   **Shorten the list** is on by default. The full Russian list is ~8.7k networks, ~22k AllowedIPs entries; on Windows every entry becomes a route (plus a broadcast route Windows adds), connecting takes minutes and the Network List Service keeps a CPU core busy. The shortened list keeps /16-and-larger networks plus the networks of popular Russian services (~1.1k entries) and does not load the CPU; anything left out simply stays in the tunnel.
    *   A hand-edited config keeps following the list as long as its AllowedIPs still contains `0.0.0.0/0`; a deliberately narrowed line is left alone. AmneziaVPN's own site-based split tunneling is disabled for such configs (it needs `0.0.0.0/0, ::/0`).

*   **🔗 Public Sharing**:
    *   Generate password-protected links for users to download their configurations without panel access.
*   **🔐 Self-Service Security**:
    *   Self-service users receive VPN peer access to the configured VPN subnet. Keep the panel/admin UI off user-reachable VPN routes unless intended, or constrain access with firewall rules and client `AllowedIPs`.
*   **🌍 One-click Public Tunnels**:
    *   Open the local panel to the internet from `/settings` using **Cloudflare Quick Tunnel** or **ngrok**.
    *   Shows the local server URL, installation state, running state, and issued public HTTPS URLs directly in the UI.
    *   Supports one-click install, enable, stop, and delete for panel-managed tunnel binaries.
    *   Persists tunnel PID/public URL state across panel restarts and can detect already running tunnel processes.
    *   Works on Windows, Linux, and Docker-friendly environments; `TUNNEL_BIN_DIR` and `TUNNEL_STATE_FILE` can override binary/state locations.
*   **🔑 API Tokens for External Integrations**:
    *   Issue bearer tokens from `/settings` for CI bots, monitoring, or any third-party service.
    *   Panel never stores the raw token — only its SHA-256 hash. The full value is shown **once** at creation; lose it and you must rotate.
    *   Tokens inherit the role of the admin who created them and are revoked automatically if that user is disabled or demoted.
    *   Send `Authorization: Bearer <token>` with any admin endpoint — every endpoint that accepts a session also accepts a token, no other changes.

## 💡 Need Additional Functionality?

If you require any custom features not currently available in the panel, **let us know – we'll implement them quickly!** 

* **Database Support**: PostgreSQL, MySQL/MariaDB, SQLite, Oracle, and MS SQL Server
* **In-Panel File Editor**: Edit configuration files inside containers directly from the web interface
* **Advanced backup automation**: Scheduled backups, external storage, and richer recovery workflows
* **Advanced protocol migration**: Extended migration tooling for complex multi-node setups
* **Xray Self-Steal Mode**: Advanced Xray configuration with self-steal functionality
* **And much more!**

**Or better yet, contribute!**


## 🏗 Prerequisites

*   **Python 3.11–3.13** (CI: 3.11 и 3.13; проверено на Debian 13/trixie)
*   Target servers: **Ubuntu 20.04/22.04/24.04** (Architecture: x86_64 or ARM64).
*   SSH access to target servers (Password or Private Key).

## 📦 Installation 

1.  **Clone the repository**:
    ```bash
    git clone https://github.com/PRVTPRO/Amnezia-Web-Panel.git
    cd Amnezia-Web-Panel
    ```

2.  **Set up Virtual Environment**:
    ```bash
    python -m venv venv
    source venv/bin/activate  # Windows: venv\Scripts\activate
    ```

3.  **Install Dependencies**:
    ```bash
    pip install -r requirements.txt
    ```
## 🚀 Getting Started

Launch the application:

```bash
python app.py
```

The panel will be accessible at `http://localhost:5000`.

## 📦 Installation Method 2

Download and run the executable file for your system.
```
Windows
Linux
Mac
```

## 🐳 Docker Image

https://hub.docker.com/r/prvtpro/amnezia-panel

Images are also published to GitHub Container Registry on every push to `main` and on every `v*` tag:

```bash
# Panel
docker pull ghcr.io/prvtpro/amnezia-panel:latest

# Panel with Cloudflare WARP inside the container
docker pull ghcr.io/prvtpro/amnezia-panel:latest-warp
```

The bundled `docker-compose.yml` sets `DATA_FILE=/app/data/data.json` so panel state lands on the
`amnezia_data` volume and survives container rebuilds — see [Environment Variables](#-environment-variables)
for the full list of knobs. Where no persistent volume is available (for example Kubernetes with an
`emptyDir`), `PANEL_STORAGE=s3` restores the folder holding `DATA_FILE` from an S3-compatible bucket at
startup and keeps mirroring it back as encrypted snapshots — see [docs/S3_STORAGE.md](docs/S3_STORAGE.md).



AWG connections created through the admin user-connection endpoint also use
`<DATA_FILE>.peer-creates.json`. Keep this mode-0600 operation journal on the
same persistent volume and include it in filesystem backups alongside `data.json`.
It contains private key material; do not publish it. The JSON settings export is
not a substitute for this backup. Run one panel process, as required by the
in-process mutation/data locks. Retry the same `operation_id` after an uncertain
response; the standard user-connection dialog retains it until success.


### Docker Worker

Worker is an optional, read-only Docker inventory service for Linux nodes. It
shows Compose projects, containers, images, networks, volumes, recent Docker
events and Docker Engine information. Only panel administrators can connect or
browse a Worker.

#### Automatic installation over SSH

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

The panel uploads its bundled Worker, builds it on the node, and saves the
connection only after a successful HTTPS readiness check. If verification
fails after starting the container, fix network access and retry with the
same address and port; the installer reuses the container and its credentials
without resetting the SQLite volume. It does not replace a manually installed
container with the same name.

#### Manual installation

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

### Initial Login
On a fresh installation no account is created automatically. Open `/login`, choose a unique username and a password of at least 12 characters, and create the first administrator. The setup form disappears as soon as any user record exists; there is no default `admin/admin` account. Existing installations keep their current users and password hashes unchanged.

## 🧰 Environment Variables

Every variable is optional — the panel starts with working defaults. Paths marked `<app dir>` resolve
next to `app.py`, or next to the executable in the standalone builds from *Installation Method 2*.

| Variable | Default | Purpose |
| --- | --- | --- |
| `SECRET_KEY` | random on each start | Key used to sign session cookies. Without it a fresh key is generated at every start, which logs all admins out on restart — set a long random value in production. |
| `DATA_FILE` | `<app dir>/data.json` | Path to the JSON state file (servers, users, API tokens, settings). `~` is expanded and missing parent directories are created on first save. |
| `PANEL_BIND_ALL_INTERFACES` | unset (`1` in bundled Compose) | Runtime override for `settings.ssl.bind_all_interfaces`, without rewriting `data.json`. `1`, `true`, `yes` or `on` binds `0.0.0.0`; `0`, `false`, `no`, `off` (and unrecognized values) binds `127.0.0.1`. When unset, the Settings-page checkbox controls binding. The bundled Compose files enable it by default so the published container port is reachable; set `PANEL_BIND_ALL_INTERFACES=0` in `.env` to force loopback. |
| `CREDENTIAL_KEY_FILE` | `<DATA_FILE>.credential.key` | AES-256 key used to encrypt managed-server SSH passwords/private keys and recovery snapshots. It is created automatically on first migration, must be readable only by the panel user, and is required to decrypt state. The complete admin backup includes it for portability; protect that archive like a root password. |
| `TUNNEL_STATE_FILE` | `<app dir>/tunnels_state.json` | Path where Cloudflare/ngrok tunnel runtime state (PID, public URL) is persisted between restarts. |
| `TUNNEL_BIN_DIR` | `<app dir>/bin` | Directory holding the panel-managed `cloudflared` / `ngrok` binaries downloaded from the **Settings** page. |
| `AWG_IPV6` | `auto` | Dual-stack policy for AWG tunnels: `auto` probes the host and the protocol container, `off` keeps every tunnel IPv4-only, `on` forces dual-stack. |
| `PANEL_STORAGE` | `local` | Where the state directory (the folder holding `DATA_FILE`) is kept. `local` uses the disk only. `s3` restores the directory from an S3-compatible bucket before the panel reads it and mirrors it back as encrypted snapshots, for deployments without a persistent volume; it requires `DATA_FILE` to be set explicitly and the `PANEL_S3_*` variables below, and is not available in the standalone builds from *Installation Method 2*. |
| `PANEL_S3_*` | unset | Bucket, endpoint, region, access keys, encryption key and sync timing for `PANEL_STORAGE=s3`. They are ignored in `local` mode and are documented in [docs/S3_STORAGE.md](docs/S3_STORAGE.md). |

Two things that are deliberately *not* environment variables: the port the panel listens on and its SSL
certificates, both configured in **Settings → SSL** and stored in the state file. For ngrok, the authtoken
comes from **Settings** as well and overrides an inherited `NGROK_AUTHTOKEN`.

Running from source or from a binary:

```bash
export SECRET_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
export DATA_FILE=/var/lib/amnezia-panel/data.json
python app.py
```

With Docker, pass the same variables through `-e`:

```bash
docker run -d \
  -p 5000:5000 \
  -e SECRET_KEY=change-me \
  -e DATA_FILE=/state/data.json \
  -v panel_state:/state \
  ghcr.io/prvtpro/amnezia-panel:latest
```

Docker Compose additionally reads these from your shell or from an `.env` file next to
`docker-compose.yml`. They configure Compose itself rather than the panel process:

| Variable | Default | Purpose |
| --- | --- | --- |
| `APP_PORT` | `5000` | Host port published for the panel container. |
| `DATA_FILE` | `/app/data/data.json` | Forwarded into the container; keep it under `/app/data` so state stays on the `amnezia_data` volume. |
| `PANEL_BIND_ALL_INTERFACES` | `1` | Forwarded into the container and enabled by default in both Compose files so `APP_PORT` is reachable from outside Docker. Set it to `0` in `.env` to override the published container back to `127.0.0.1` without editing `data.json`. |

## 🔧 Project Details

### API Documentation

The project includes self-documenting API endpoints, organised into clear tag groups:

*   **Swagger UI**: `/docs`
*   **ReDoc**: `/redoc` (pinned to a stable bundle, Google Fonts disabled — works on networks where they're blocked)

Routes are grouped in the docs as:

| Group | Purpose |
| --- | --- |
| **System Templates** | HTML pages served to browsers (login, server detail, settings, /share). Not part of the JSON API. |
| **Authentication** | Login, captcha, session lifecycle. |
| **Servers** | Server inventory & host-level operations (add/edit/delete, ping, reorder, reboot, clear, stats). |
| **Protocols** | Install / uninstall / container / raw-config editing for every protocol & service on a server. |
| **Connections** | Per-protocol VPN client connections (CRUD, enable/disable, fetch config). |
| **Users** | Panel user accounts and the connections assigned to them. |
| **Self-service** | Endpoints called by a regular user for their own data (`/api/my/*`). |
| **Sharing** | Public, token-protected configuration sharing — no panel session required. |
| **Settings** | Panel-wide settings, Telegram bot, Remnawave sync, JSON backup/restore. |
| **API Tokens** | Create and revoke bearer tokens for external integrations. |

**Authentication for external integrations** — both session cookies and `Authorization: Bearer <token>` are accepted on every admin endpoint. Example:

```bash
TOKEN="awp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"

# List panel users
curl -H "Authorization: Bearer $TOKEN" http://your-panel:5000/api/users

# Add a server
curl -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"host":"1.2.3.4","username":"root","password":"...","name":"new-srv"}' \
  http://your-panel:5000/api/servers/add

# Cheap reachability probe for monitoring
curl -H "Authorization: Bearer $TOKEN" http://your-panel:5000/api/servers/0/ping

# Publish an instance on another address (empty fields reset it to the server's own)
curl -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"protocol":"telemt","public_host":"203.0.113.9","public_port":"443"}' \
  http://your-panel:5000/api/servers/0/protocol/public-endpoint
```

### Technology Stack
*   **Backend**: FastAPI (Python), `asyncio` for concurrent SSH/probe work
*   **Frontend**: Vanilla JS, Jinja2, Custom CSS (Glassmorphism, full set of CSS animations for promo blocks)
*   **Database**: Local JSON storage (`data.json`, path overridable via the `DATA_FILE` environment variable) with an `asyncio.Lock` for thread-safe writes; optionally mirrored to S3-compatible object storage via botocore with client-side AES-256-GCM (`PANEL_STORAGE=s3`)
*   **SSH Engine**: Paramiko

### Project Structure

```
web-panel/
├── app.py                    # FastAPI entry point + all routes
├── exit_link_service.py      # Link / unlink / failover between entry and exit nodes
├── exit_failover.py          # Health, thresholds and failback policy (no SSH)
├── telegram_bot.py           # Optional Telegram bot integration
├── mail_service.py           # SMTP delivery of configs/links (single and bulk)
├── panel_storage.py          # Optional S3 mirror of the state directory (PANEL_STORAGE=s3) + CLI
├── managers/                 # Protocol & service managers (one file per protocol)
│   ├── ssh_manager.py        # SSH abstraction (Paramiko wrapper)
│   ├── awg_manager.py        # AmneziaWG / AWG 2.0 / AWG Legacy
│   ├── wireguard_manager.py  # Classic WireGuard
│   ├── xray_manager.py       # Xray-core (VLESS-Reality)
│   ├── telemt_manager.py     # Telegram MTProxy
│   ├── dns_manager.py        # AmneziaDNS (Unbound)
│   ├── adguard_manager.py    # AdGuard Home
│   ├── socks5_manager.py     # 3proxy-based SOCKS5
│   └── exit_manager.py       # Exit-node transit endpoint (amnezia-exit)
├── static/                   # CSS / favicon / PWA icons / SW / vendored JS
├── templates/                # Jinja2 templates
├── translations/             # en / ru / fr / zh / fa
├── pwa.py                    # Web app manifest builder
└── data.json                 # Panel state (servers, users, tokens, settings)
```

## 🛡 Security Recommendations

*   **Reverse Proxy**: It is highly recommended to run the panel behind Nginx/Apache with an SSL certificate.
*   **SSH Keys**: Use SSH keys rather than passwords for connecting to your VPN servers. Both SSH passwords and private keys are sealed with AES-256-GCM in `data.json`; legacy plaintext fields are migrated automatically. Keep `<DATA_FILE>.credential.key` private and back it up only through the admin-only complete archive (or copy it together with `data.json` for a manual migration). The legacy plaintext JSON download is disabled.
*   **Secret Key**: Set a custom `SECRET_KEY` environment variable for secure session management (see [Environment Variables](#-environment-variables)).
*   **IPv6**: if your servers have global IPv6 but Docker is IPv4-only, leave `AWG_IPV6` at `auto` — the panel probes the container and keeps tunnels IPv4-only rather than blackholing client IPv6. Set `AWG_IPV6=off` to disable dual-stack everywhere.
*   **SMTP Password**: stored in `data.json` next to the other credentials. Use a mailbox dedicated to the panel (or an app password), not your personal account, and keep `data.json` readable only by the user the panel runs as.
*   **API Tokens**: Treat each token like a password — store it in your integration's secret manager. Revoke it from `/settings` if it leaks or the integration is decommissioned. Rotate periodically; tokens inherit admin rights.

## 📱 Progressive Web App (PWA)

The panel is installable as a Progressive Web App on phones and desktops. On mobile (≤768px) you get a compact sticky header, a role-gated bottom tab bar, and touch-friendly controls; QR codes and forms adapt to narrow viewports.

### Install

*   **Android (Chrome / Edge)**: open the panel over HTTPS, then use the browser menu → **Install app** / **Add to Home screen**.
*   **iOS (Safari)**: Share → **Add to Home Screen**. Standalone mode uses a translucent status bar; safe-area insets keep controls clear of the notch.
*   After install, the app opens in standalone chrome with shortcuts to **Connections** (`/my`) and **Users** (`/users`).

### HTTPS requirement

Service workers (and therefore installability) require a **secure context**: HTTPS or `localhost`. The default `docker-compose.yml` exposes plain HTTP on port **5000**, which is fine for local development but **not** installable on a remote phone.

To make the PWA installable in production, terminate TLS in one of these ways:

*   Enable **HTTPS** in **Settings → SSL** (`settings.ssl`) with a certificate and key (or paste PEM text).
*   Put the panel behind a reverse proxy with a real certificate.
*   Use the built-in **Cloudflare Quick Tunnel** or **ngrok** tunnels from Settings — they provide public HTTPS URLs suitable for install and for sharing the panel.

The service worker caches **only** `/static/*` assets. HTML pages and `/api/*` always hit the network so session-authenticated content is never shared across users on the same device.

## 🤝 Contributing

Contributions are welcome! Please feel free to submit Pull Requests or open Issues for feature requests and bug reports.

## 📄 License

This project is licensed under the **GNU General Public License v3.0** - see the [LICENSE](../LICENSE) file for details.


---
*Built with ❤️ for the Amnezia community.*
