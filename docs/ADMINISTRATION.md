# Administration guide

[README](../README.md) · [Servers](#servers-and-templates) · [Protocols](#protocols-and-services) · [Exit nodes](#exit-nodes) · [Split tunneling](#networks-outside-the-vpn) · [Users](#users-and-sharing) · [Telegram](#telegram-bot) · [Email](#email-delivery) · [Tunnels](#public-tunnels) · [PWA](#progressive-web-app)

## Servers and templates

[Connect an existing server](../README.md#initial-login) or use a Marketplace template to install a protocol or service with preset options. You can run multiple instances on one server.

- Add, edit, delete or drag servers to reorder them. The panel updates `server_id` references in saved connections. Each server also gets a stable `uid` when added, or at startup for older records, so cross-server references don't shift when you reorder or remove servers.
- The live ping indicator checks whether the SSH port accepts a TCP connection. It does **not** verify the [host key](SSH_HOST_KEYS.md) or authenticate. The panel probes all servers concurrently on the asyncio loop and checks protocols and services in parallel so a slow node doesn't block the UI.
- Reboot the host from the server page. **Clear server** is destructive: one sudo script removes all Amnezia containers, images and `/opt/amnezia`, including any `amnezia-*` protocol. Deleting a panel entry is a different action.
- For a read-only inventory of a Linux node's Docker resources and events, install [Docker Worker](DOCKER_WORKER.md).

In **Settings**, check the installed panel version and look for new GitHub releases. Use [complete panel backups](DEPLOYMENT.md#persistent-state-and-backups) for recovery. **Backup / Migrate protocols** (Alpha) moves configurations between nodes for maintenance or recovery. See also [copying an instance](INSTANCE_COPY.md).

### Public address per instance

By default, clients dial the host the panel uses for SSH. If clients need a second IP, a forwarded port or a domain name, open the globe control on the instance card and set its **public address**. Clear the fields to restore the server address and instance port.

New configurations, `vless://` links and `tg://` links use this address. Telemt generates its own links, so the panel updates `config.toml` without restarting it. Reinstalling the protocol preserves the setting. Reissue an existing client's configuration to deliver the new endpoint with the same keys. See the [API example](API.md#change-a-public-endpoint).

## Protocols and services

| Protocol | What the panel manages |
| --- | --- |
| AmneziaWG | AWG 3.1, AWG 2.0 and AWG Legacy can coexist. The newer variants support S3/S4 obfuscation against deep packet inspection (DPI). AWG 2.0 supports full junk-packet masking. Use Legacy for older clients. |
| Classic WireGuard | Standard WireGuard connections across devices, with traffic monitoring. |
| NaiveProxy | HTTP/2 over TLS with a configurable fallback site, per-user traffic accounting and quotas. HTTP/3 is disabled. |
| Xray (XTLS-Reality) | HTTPS-like traffic with Xray-core pinned to v26.x. The panel reads both its own layout (`meta.json` + `clientsTable.json`) and the native Amnezia layout (`xray_*.key` + `clientsTable`). You can attach a node installed from the official desktop or mobile app without reinstalling. |
| Telemt (Telegram MTProxy) | TLS emulation, quotas, IP limits and live sessions. The installer configures Docker's official apt/yum repository when needed. |
| Cloudflare WARP | WARP connectivity and routing. To run WARP inside the panel container, use the [Compose override](DEPLOYMENT.md#docker-compose). |

- **AmneziaDNS** runs an internal resolver at `172.29.172.254` on the private `amnezia-dns-net` Docker network to help prevent DNS leaks and blocking.
- **AdGuard Home** adds DNS-based ad blocking. **Replace AmneziaDNS** takes over its IP, so VPN clients use AdGuard immediately. **Side-by-side** runs at `172.29.172.253`, with the web UI available only over the VPN by default. You can opt in to exposing the web UI, DoT or DoH on the host.
- **SOCKS5** uses a single 3proxy account like the official Amnezia client. Installation generates a 16-character password. Change the port or credentials later without reinstalling.
- **NGINX + Let's Encrypt** manages reverse proxy settings and HTTPS certificates for public endpoints.

### IPv6

In automatic mode the panel checks the host for IPv6 (a default route or a global address) and the protocol container for an IPv6 default route. A host address alone isn't enough: Docker networks can be IPv4-only unless the daemon is configured for IPv6. In that case automatic detection keeps the tunnel IPv4-only rather than giving clients an unusable route.

Leave `AWG_IPV6=auto` (default) for the panel's per-server preference and detection. Set `AWG_IPV6=off` to keep all AWG tunnels IPv4-only, or `AWG_IPV6=on` to force dual-stack. See [environment variables](DEPLOYMENT.md#environment-variables).

## Exit nodes

An entry accepts clients while a second server handles egress. Clients keep their existing configurations. **Exit links are IPv4-only**: disable IPv6 on the entry instance before linking. The panel refuses client IPv6 while linked rather than leaking it.

1. Install **Exit Node** on the egress server. The `amnezia-exit` AmneziaWG listener uses a private transit subnet and `55520/udp` by default. Obfuscation is optional for hops across DPI.
2. Allow the entry nodes to reach the transit UDP port in the exit's firewall.
3. Link an AmneziaWG instance on a different server from its card. In Settings you can select a **default exit node** for all subsequently installed AmneziaWG instances.
4. Check the exit's **Peers** page for handshakes and transfer totals per entry. Client DNS stays on the entry by default. To send it through the exit instead, install AmneziaDNS on the exit and enable the link's DNS switch. The resolver then sees the exit's location instead of the entry's.

The entry uses SNAT to translate client traffic to its transit address and routes it over `exit0` in the same container. A kill switch goes in before the client tunnel starts. If the exit fails, traffic stops instead of exposing the entry IP. The default MTU chain is client 1376 → `exit0` 1420 → 60 bytes of IPv4 endpoint overhead, within 1500 bytes.

Links survive container restarts, server reordering and reinstalls on either side. A protocol restore re-establishes the tracked links affected by the archive and drops untracked links.

### Automatic failover

Failover is off by default. Give the entry an ordered list of backup exits and set the consecutive-failure threshold. The panel periodically checks handshake age and can also run a curl probe through `exit0`. At the threshold it switches to the next healthy backup without changing client peers. You can also configure how long the primary must stay healthy before switching back.

If a switch fails, the panel restores the previous `exit0.conf` rather than removing the link. The instance stores the current state and a short event log.

## Networks outside the VPN

Use **Settings → Networks outside the VPN** (`/settings`) for client-side split tunneling. Selected IPv4 networks go directly through the client's ISP. This setting does not change the server.

1. Type networks or load a file with plain CIDRs, `a-b` ranges, AmneziaVPN site lists, ipset dumps or JSON. A single LAN subnet such as `192.168.0.0/16` works too. Alternatively, **Load Russian networks** fetches from RIPEstat, falling back to ipdeny.com and country-ip-blocks. The panel saves and enables the fetched list immediately.
2. Leave **Shorten the list** on (default) to reduce route count on Windows. The full Russian list can contain about 8,700 networks and produce about 22,000 `AllowedIPs` entries. Windows adds a route and a broadcast route per entry. Connecting can take minutes and the Network List Service can keep a CPU core busy. The shorter list keeps /16 and larger networks plus popular Russian services (about 1,100 entries). Omitted networks stay in the tunnel.
3. Enable the nonempty list and re-export and re-import existing profiles. Clear or disable the list to restore the default routes on subsequent exports.

Every WireGuard and AmneziaWG export uses `AllowedIPs = 0.0.0.0/0` minus the list and local ranges. This applies to downloads, `vpn://` keys, share links, self-service, Telegram and email. While the list is active, the panel replaces an existing `::/0` with `::/1, 8000::/1`. These cover the same IPv6 addresses without triggering LAN route capture in AmneziaVPN on Windows.

Hand-edited configurations follow the list while `AllowedIPs` still includes `0.0.0.0/0`. The panel leaves deliberately narrower routes alone. AmneziaVPN's own site-based split tunneling needs `0.0.0.0/0, ::/0`, so it is unavailable in profiles with these exclusions.

## Users and sharing

Admins manage accounts and connections. Support has read-only access. Regular users can access their own connections. Set traffic limits and expiration dates, monitor status and [traffic](TRAFFIC_ACCOUNTING.md), or enable and disable accounts from the user list. Remnawave Sync automatically imports and synchronizes users.

Use password-protected share links for users who need to download configurations without signing in to the panel. For external services, issue [API tokens](API.md#bearer-tokens) instead.

For recurring client updates, open **Settings → Subscriptions** and select an NGINX server with an HTTPS domain. The panel publishes individual subscription files for eligible Xray, NaiveProxy and AmneziaWG connections. Treat each URL and its QR code as private. Rebuilding refreshes the contents; reset the link if it has been exposed.

> [!WARNING]
> Self-service users receive VPN peer access to the configured subnet. Keep the admin UI off user-reachable VPN routes unless you intend to allow access. Restrict it with firewall rules and client `AllowedIPs`.

## Telegram bot

The bot notifies users about connections and limits. Admins can manage servers, protocols, users and connections through Telegram commands.

**Start** and **Stop** persist across panel and container restarts. Saving other settings leaves the choice alone. After a temporary initialization failure the bot retries after 5, 10, 20, 40 and then 60 seconds, capped at 60. Stop cancels pending retries. Correct an invalid token and press Start again.

API clients should send `POST /api/settings/telegram/toggle` with `{"enabled": true}` or `{"enabled": false}`. An empty POST toggles the saved intent for older clients. The general settings endpoint preserves `telegram.enabled` even if an older client submits it.

## Email delivery

Configure SMTP in `/settings`: host, port, security (none, STARTTLS or SSL), credentials, sender name and address, Reply-To and timeout. Send a test message. The page never displays the saved password. Leave it blank on save to keep it.

Send from a user's card or mail all users with an address. Select files, links or both. AmneziaWG and WireGuard peers have `.conf` attachments and `vpn://` keys. Xray and Telemt configurations are links. Messages include plain text and an HTML alternative with the panel's title, logo and colors, without third-party branding.

Bulk delivery runs in the background over one SMTP session. Progress shows sent, skipped (no address, disabled or no connections) or failed, with a reason beside each name. An unreachable node affects only that connection, not the rest of the message or the batch.

## Public tunnels

Cloudflare Quick Tunnel and ngrok expose the local panel to the internet over HTTPS. [Secure the panel](DEPLOYMENT.md#security-recommendations) first. In `/settings`, install, enable, stop or delete the panel-managed binaries. The page shows the local URL, installation and running status, and public HTTPS URLs.

The panel saves process IDs and public URLs across restarts and can detect running tunnels. On Windows, Linux and Docker deployments, override the binary and state paths with [`TUNNEL_BIN_DIR` and `TUNNEL_STATE_FILE`](DEPLOYMENT.md#environment-variables).

## Progressive web app

The panel works on desktops and phones. It uses a glassmorphism design with animated dark/light mode transitions. The interface supports English, Russian, French, Chinese and Persian, including right-to-left layout for Persian. At widths up to 768px, a compact sticky header, role-based bottom tabs, touch controls, QR codes and forms fit narrow screens.

### Install

- **Android (Chrome or Edge):** open the panel over HTTPS, then choose **Install app** or **Add to Home screen** from the browser menu.
- **iOS (Safari):** choose **Share → Add to Home Screen**. Standalone mode uses a translucent status bar and keeps controls clear of the notch.
- **Desktop:** use the browser's install option where available.

The app opens in a standalone window. The manifest provides shortcuts to **Connections** (`/my`) and **Users** (`/users`).

### HTTPS requirement

Service workers need a secure context: HTTPS or `localhost`. The bundled Compose file uses plain HTTP on port 5000. That works locally, but a phone connecting to a remote host needs HTTPS to install the app.

Enable HTTPS under **Settings → SSL** (`settings.ssl`) with a certificate and key or pasted PEM text, put the panel behind a reverse proxy with a trusted certificate, or use a [public tunnel](#public-tunnels) if you intend to make it public.

The service worker caches only `/static/*`. HTML and `/api/*` requests always go to the network so shared devices don't serve another user's cached session content.
