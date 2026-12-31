# Amnezia Web Panel

Manage VPN servers, users and connections on remote Ubuntu hosts from one dashboard. Run the panel locally, connect over SSH and issue client configurations without giving users access to the admin panel.

[Quickstart](#quickstart) · [Documentation](#documentation) · [Screenshots](#screenshots) · [Releases](https://github.com/PRVTPRO/Amnezia-Web-Panel/releases) · [Legal notice](#legal-notice)

> ### 🔄 Compatibility with Official Amnezia Client
>
> This panel is fully compatible with the official **Amnezia** applications! [Connect an existing server](#initial-login) to detect installed protocols, existing users and the current configuration without reinstalling.

> [!WARNING]
> **For educational and research purposes only.** Do not use this software where the technologies it uses are prohibited. Read the [legal notice](#legal-notice) before installation.

<a name="-prerequisites"></a>
<a name="-installation"></a>
<a name="-getting-started"></a>
<a name="-docker-image"></a>

## Quickstart

Run this on the computer where you want to open the panel. You need Docker and a free local port `5000`. The named volume keeps panel data across container replacements. Only the local host can reach the published port.

```bash
docker run -d --name amnezia_panel \
  -p 127.0.0.1:5000:5000 \
  -e PANEL_BIND_ALL_INTERFACES=1 \
  -e DATA_FILE=/app/data/data.json \
  -v amnezia_data:/app/data \
  ghcr.io/prvtpro/amnezia-panel:latest
```

<a name="-installation-method-2"></a>

Other options: [Windows, Linux and macOS binaries](docs/DEPLOYMENT.md#standalone-binaries) · [Python 3.13 source install](docs/DEPLOYMENT.md#from-source) · [Docker Compose and WARP](docs/DEPLOYMENT.md#docker-compose) · [Docker Hub](https://hub.docker.com/r/prvtpro/amnezia-panel)

### Initial Login

1. Open [http://localhost:5000/login](http://localhost:5000/login) and create the first administrator with a unique username and a password of 12–256 characters. **There is no default `admin/admin` account.** Setup closes as soon as any user record exists. Existing installations keep their users and password hashes.
2. For an Ubuntu 20.04, 22.04 or 24.04 server (x86_64 or ARM64), open **Servers → Add Server**. Enter its IP address or hostname and SSH port. [Verify the SSH fingerprint](docs/SSH_HOST_KEYS.md) through an independent console before trusting it.
3. Enter the SSH username and private key or password. Choose **Connect and save**, then open the added server under **Servers**. Wait for automatic verification and discovery before managing its protocols, users and configuration.

<a name="-security-recommendations"></a>

**Before remote access:** keep setup private, configure HTTPS and a stable `SECRET_KEY`, and restrict admin access from user VPN routes. Run only one panel process per state directory. Protect the credential key and peer journal alongside `data.json`. JSON alone is not a backup. See [security recommendations](docs/DEPLOYMENT.md#security-recommendations) and [persistent state and backups](docs/DEPLOYMENT.md#persistent-state-and-backups).

## 🚀 Key Features

- Manage **AmneziaWG** (3.1, 2.0 and Legacy), **Classic WireGuard**, **Xray (XTLS-Reality)**, **NaiveProxy** and **Telemt (Telegram MTProxy)**. Configure Cloudflare WARP, split tunneling or exit nodes with automatic failover.
- Install AmneziaDNS, AdGuard Home, SOCKS5 and NGINX + Let's Encrypt from templates. Monitor servers and manage their public endpoints.
- Assign roles, set traffic limits and expiration dates, sync Remnawave users and share configurations by protected link, email or Telegram. The desktop and mobile UI supports English, Russian, French, Chinese and Persian (RTL).

## Documentation

| Task | Guides |
| --- | --- |
| <a name="-environment-variables"></a>Configure the panel | [Environment variables](docs/DEPLOYMENT.md#environment-variables) · [Docker](docs/DEPLOYMENT.md#docker) · [S3 storage](docs/S3_STORAGE.md) |
| Manage servers | [Administration](docs/ADMINISTRATION.md) · [Protocols and services](docs/ADMINISTRATION.md#protocols-and-services) · [SSH host keys](docs/SSH_HOST_KEYS.md) |
| Route traffic | [IPv6](docs/ADMINISTRATION.md#ipv6) · [Exit nodes](docs/ADMINISTRATION.md#exit-nodes) · [Split tunneling](docs/ADMINISTRATION.md#networks-outside-the-vpn) |
| Manage access | [Users and sharing](docs/ADMINISTRATION.md#users-and-sharing) · [Telegram](docs/ADMINISTRATION.md#telegram-bot) · [Email](docs/ADMINISTRATION.md#email-delivery) · [Public tunnels](docs/ADMINISTRATION.md#public-tunnels) |
| <a name="-progressive-web-app-pwa"></a><a name="install"></a><a name="https-requirement"></a>Install the web app | [Mobile and desktop PWA](docs/ADMINISTRATION.md#progressive-web-app) · [HTTPS](docs/ADMINISTRATION.md#https-requirement) |
| Back up or recover | [Panel backup](docs/PANEL_BACKUP.md) · [Peer recovery](docs/PEER_RECOVERY.md) · [Copy an instance](docs/INSTANCE_COPY.md) · [Traffic accounting](docs/TRAFFIC_ACCOUNTING.md) |
| <a name="-project-details"></a><a name="api-documentation"></a>Integrate | [API documentation and examples](docs/API.md) · [Bearer tokens](docs/API.md#bearer-tokens) · [Integration inventory](docs/INTEGRATION_INVENTORY.md) |
| <a name="technology-stack"></a><a name="project-structure"></a>Explore the code | [Technology stack](docs/API.md#technology-stack) · [Project structure](docs/API.md#project-structure) |
| Maintain a release | [Builds, test requirements and missing assets](docs/RELEASING.md) |

### Docker Worker

<a name="automatic-installation-over-ssh"></a>
<a name="manual-installation"></a>

Administrators can inspect Docker resources and events on Linux nodes with this optional read-only service. [Install over SSH](docs/DOCKER_WORKER.md#automatic-installation-over-ssh) or follow the [manual installation guide](docs/DOCKER_WORKER.md#manual-installation). Restrict the Worker port to the panel.

## Screenshots

![Servers Dashboard](https://raw.githubusercontent.com/PRVTPRO/Amnezia-Web-Panel/refs/heads/main/screen/panel1.png)

<a name="additional-sections"></a>

<details>
<summary><b>👥 Users Management</b> — permissions and access controls</summary>

![Users Management](https://github.com/PRVTPRO/Amnezia-Web-Panel/blob/main/screen/panel1-2.png)

</details>

<details>
<summary><b>⚙️ System Settings</b> — system parameters and preferences</summary>

![Settings Panel](https://github.com/PRVTPRO/Amnezia-Web-Panel/blob/main/screen/panel1-3.png)

</details>

<a name="legal-notice"></a>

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

## 💡 Need Additional Functionality?

If you require any custom features not currently available in the panel, **let us know – we'll implement them quickly!**

Examples of custom feature requests:

* **Database Support**: PostgreSQL, MySQL/MariaDB, SQLite, Oracle, and MS SQL Server
* **In-Panel File Editor**: Edit configuration files inside containers directly from the web interface
* **Advanced backup automation**: Scheduled backups, external storage, and richer recovery workflows
* **Advanced protocol migration**: Extended migration tooling for complex multi-node setups
* **Xray Self-Steal Mode**: Advanced Xray configuration with self-steal functionality
* **And much more!**

**Or better yet, contribute!**

## 🤝 Contributing

[Open an issue](https://github.com/PRVTPRO/Amnezia-Web-Panel/issues) to report bugs or request features, or [submit a pull request](https://github.com/PRVTPRO/Amnezia-Web-Panel/pulls). Never attach private keys, live credentials or backup archives.

## 📄 License

This project is licensed under the [GNU General Public License v3.0](LICENSE).

---

*Built with ❤️ for the Amnezia community.*
