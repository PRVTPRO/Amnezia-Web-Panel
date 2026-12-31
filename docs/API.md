# API and project reference

[README](../README.md) · [API documentation](#api-documentation) · [Bearer tokens](#bearer-tokens) · [Examples](#examples) · [Technology stack](#technology-stack) · [Project structure](#project-structure)

## API documentation

Sign in to the panel as an administrator to browse Swagger UI at `/docs`, ReDoc at `/redoc` or the OpenAPI schema at `/openapi.json`. The panel serves a pinned, stable ReDoc bundle without Google Fonts, so it works on networks that block them.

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
| **Settings** | Panel settings, Telegram bot, Remnawave sync, backup archives and JSON restore. |
| **Email** | Send configurations and proxy links to one user or a group. |
| **API Tokens** | Create and revoke bearer tokens for external integrations. |

## Bearer tokens

Create a token in `/settings` for each CI bot, monitoring client or external integration. The full `awp_` value appears **once**. The panel stores a SHA-256 hash and a short identifying prefix, not the raw token. Save it in a secret manager. Rotate periodically and revoke lost, leaked or unused tokens in `/settings`.

Admin API endpoints accept a session cookie or an `Authorization` header with the value `Bearer <token>`. Tokens inherit the owner's current permissions. They stop working if the account is disabled, deleted or loses both Admin and Support access. Changing an Admin to Support makes their tokens read-only.

For inventory that excludes credentials, use [`GET /api/integration/inventory`](INTEGRATION_INVENTORY.md) instead of a backup export. It requires an admin or support session or a token belonging to one of those roles. For Telegram state, see [bot controls](ADMINISTRATION.md#telegram-bot). If an admin request to create an AWG user connection returns an uncertain result, [reuse its operation ID](DEPLOYMENT.md#persistent-state-and-backups).

## Examples

These Bash examples use a panel on the same host. For remote calls, set `PANEL` to an HTTPS URL. Supply `TOKEN` from your secret manager. Replace server index `0` with the current index of the intended node. Reordering servers can change it.

```bash
PANEL=http://localhost:5000
: "${TOKEN:?Set TOKEN before calling the API}"

# List panel users
curl -H "Authorization: Bearer $TOKEN" "$PANEL/api/users"

# Check TCP reachability of the SSH port (not SSH authentication)
curl -H "Authorization: Bearer $TOKEN" "$PANEL/api/servers/0/ping"
```

### Add a server

First [verify and trust the SSH host key](SSH_HOST_KEYS.md) for the exact host and port. The panel saves the server only after SSH authentication succeeds. The example uses a documentation address and placeholder password. Supply real credentials from a protected JSON file using `--data-binary @file` rather than typing them into shell history. You can use `private_key` instead of `password`.

```bash
curl -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"host":"192.0.2.10","ssh_port":22,"username":"root","password":"...","name":"new-srv"}' \
  "$PANEL/api/servers/add"
```

### Change a public endpoint

This changes the [address clients dial](ADMINISTRATION.md#public-address-per-instance) for an installed Telemt instance. Set `public_host` and `public_port` to empty strings to reset them to the server's own address and the instance's listening port.

```bash
curl -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"protocol":"telemt","public_host":"203.0.113.9","public_port":"443"}' \
  "$PANEL/api/servers/0/protocol/public-endpoint"
```

## Technology stack

- FastAPI (Python) uses `asyncio` for concurrent probes and SSH work. Paramiko handles SSH.
- Jinja2 renders HTML with vanilla JavaScript and custom CSS for the glassmorphism theme and animated promo blocks.
- A single panel process coordinates local JSON writes with `asyncio.Lock`. Set [`DATA_FILE`](DEPLOYMENT.md#environment-variables) to change the path. Optional [S3 storage](S3_STORAGE.md) uses botocore with client-side AES-256-GCM encryption.

## Project structure

```
Amnezia-Web-Panel/
├── app.py                    # FastAPI entry point and routes
├── exit_link_service.py      # Link / unlink / failover between entry and exit nodes
├── exit_failover.py          # Health, thresholds and failback policy (no SSH)
├── telegram_bot.py           # Optional Telegram bot integration
├── mail_service.py           # SMTP delivery of configs/links (single and bulk)
├── panel_storage.py          # Optional S3 mirror of the state directory (PANEL_STORAGE=s3) + CLI
├── managers/                 # Protocol and service managers (selected files)
│   ├── ssh_manager.py        # SSH abstraction (Paramiko wrapper)
│   ├── awg_manager.py        # AWG 3.1 / AWG 2.0 / AWG Legacy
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
├── worker/                   # Optional read-only Docker inventory service
├── pwa.py                    # Web app manifest builder
└── data.json                 # Runtime state (default path, not in Git)
```
