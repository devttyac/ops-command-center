<div align="center">

# Ops Command Center

Self-hosted operations dashboard and scheduled digest hub that unites workstation status, to-dos, Markdown notes, and RSS feeds behind loopback secret proxies.

[![License](https://img.shields.io/badge/license-MIT-059669.svg?style=flat-square)](LICENSE)
[![CI](https://img.shields.io/github/actions/workflow/status/devttyac/ops-command-center/ci.yml?branch=main&style=flat-square)](.github/workflows/ci.yml)

[Quick Start](#quick-start) · [Views](#views--admin-screens) · [Architecture](#architecture) · [Security](SECURITY.md) · [Contributing](#contributing)

<br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/screenshot-overview-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="assets/screenshot-overview-light.png">
  <img alt="Ops Command Center overview dashboard showing host pulse, active projects, reminders, and pending items in dark and light themes" src="assets/screenshot-overview-light.png" width="840">
</picture>

</div>

## Why Ops Command Center?

Managing multiple workstations, git checkouts, reminders, notes, and news feeds usually splits attention across terminals, tabs, and ad-hoc tools. Ops Command Center consolidates them into one private, MFA-protected web dashboard and scheduled morning digest — keeping bot tokens out of the web app environment and running entirely on your own infrastructure with zero external CDNs.

## Highlights

<table>
  <tr>
    <td width="50%"><strong>Unified Daily Overview</strong><br>Track workstation pulse, active projects, recurring to-dos, and pending reviews in one responsive dark/light workspace.</td>
    <td width="50%"><strong>Automated Morning Digests</strong><br>Receive scheduled summaries over Slack, Telegram, email, or HTTPS webhooks with interactive setup helpers.</td>
  </tr>
  <tr>
    <td width="50%"><strong>Built-In Feeds &amp; Notes</strong><br>Subscribe to public HTTPS RSS/Atom feeds with SSRF/XXE protection alongside read-only local Markdown folders.</td>
    <td width="50%"><strong>Isolated Credential Proxies</strong><br>Dedicated loopback proxies hold messaging tokens and host keys separately from the web interface, paired with hash-chained audits.</td>
  </tr>
</table>

## Views & Admin Screens

Built-in admin pages manage feed subscriptions, retention policies, online backups, dependency health, and audit verification without editing database files by hand.

<table>
  <tr>
    <td width="50%" align="center">
      <img alt="RSS and Atom Feeds admin page showing configured feeds, destination sections, and poll controls" src="assets/screenshot-feeds-dark.png" width="400"><br>
      <sub><strong>RSS &amp; Atom Feeds</strong> — add, poll, pause, or remove public HTTPS feeds</sub>
    </td>
    <td width="50%" align="center">
      <img alt="Maintenance and Housekeeping admin page showing dependency health, SQLite backup status, audit chain validation, and service controls" src="assets/screenshot-maintenance-dark.png" width="400"><br>
      <sub><strong>Maintenance &amp; Housekeeping</strong> — live retention, backups, and audit chain status</sub>
    </td>
  </tr>
</table>

## Quick Start

Requires Docker Compose v2. The setup script generates `0600` credentials, seeds sample Markdown notes, writes `.env`, and guides optional channel configuration.

1. **Clone the repository:**

   ```bash
   git clone https://github.com/devttyac/ops-command-center.git && cd ops-command-center
   ```

2. **Initialize and start the stack:**

   ```bash
   ./setup.sh init
   ```

   Use `./setup.sh init --pull` to pull the container image from `ghcr.io/devttyac/ops-command-center:latest` instead of building locally. Pass `--non-interactive` or `--no-up` for scripted setup.

3. **Complete first-run admin setup:**

   Open `http://127.0.0.1:8440/setup`, enter the bootstrap token stored in `data/creds/setup_bootstrap_token`, and enroll your admin password plus TOTP authenticator.

> [!TIP]
> Run `./setup.sh channels` at any time to configure automated **1-way outbound digests** for Telegram, Slack (using [deploy/slack-app-manifest.yaml](deploy/slack-app-manifest.yaml)), or an HTTPS alerts webhook. Optional 2-way interactive webhooks (`/webhooks/slack/*`, `/webhooks/telegram`) require manual signing secrets and actor allowlists.

Optional commands:

- **HTTPS with Caddy auto-TLS:** `./setup.sh https` (enables the `https` Compose profile using [deploy/Caddyfile](deploy/Caddyfile)).
- **Workstation collector guide:** `./setup.sh host` (Linux `systemd` and macOS `launchd` templates live under `deploy/`).

## Architecture

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/architecture-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/architecture-light.svg">
  <img alt="Three-zone Ops Command Center architecture showing inputs, hardened Docker Compose stack, and isolated loopback credential proxy" src="assets/architecture-light.svg" width="840">
</picture>

Outbound notifications never place bot tokens or webhook URLs inside `ops-hub`. Instead, `ops-hub` and `occ-scheduler` call `occ-keyproxy` strictly over loopback (`127.0.0.1:4197`):

```mermaid
sequenceDiagram
  accDescr: Scheduled digest or manual trigger calls the loopback keyproxy, which reads isolated channel credentials and delivers to Slack or Telegram while redacting responses.
  participant Sched as occ-scheduler / ops-hub
  participant Proxy as occ-keyproxy (UID 1001)
  participant Keys as data/keyproxy/ (:ro)
  participant API as Slack / Telegram API
  Sched->>Proxy: POST 127.0.0.1:4197/v1/telegram/send
  Proxy->>Keys: Read scoped token (O_NOFOLLOW)
  Keys-->>Proxy: Credential
  Proxy->>API: Pinned-IP HTTPS request
  API-->>Proxy: Delivery status
  Proxy-->>Sched: Redacted JSON result
```

<details>
<summary>Configuration, CLI tools, and engineering safeguards</summary>

### Core Environment Variables

| Variable | Default | Purpose |
|---|---|---|
| `OCC_IMAGE` | `ghcr.io/devttyac/ops-command-center:latest` | Container image reference |
| `OCC_BIND_IP` / `OCC_PORT` | `127.0.0.1` / `8440` | Host interface and port binding |
| `OCC_APP_BASE_URL` | `http://127.0.0.1:8440` | Canonical dashboard URL |
| `OCC_COOKIE_SECURE` | `true` (`false` for local HTTP in `.env.example`) | Secure cookies and HSTS |
| `OCC_TZ` | `UTC` | Timezone for built-in scheduler |
| `OCC_DIGEST_TIME` | `08:00` | Daily digest send time |
| `OCC_HOUSEKEEPING_TIME` | `03:30` | Daily backup and retention time |
| `OCC_FEED_POLL_MINUTES` | `60` | RSS/Atom polling interval |
| `OCC_CONTENT_RETAIN_DAYS` | `90` | SQLite content retention window |
| `OCC_BACKUP_KEEP_COUNT` | `10` | Rotated online SQLite backups kept |
| `OCC_FORWARDED_ALLOW_IPS` | `127.0.0.1` | Trusted reverse-proxy CIDRs (no `*` or `/0`) |

### Workstation Collector & CLI

- `python3 collector/host_collector.py` — collects git pulse, project JSON, checkpoints, optional local agents (`OCC_AGENT_LIST_CMD`), and pinned items using `~/.config/ops-cc/config.json` (`0600`).
- `python3 collector/occ_cli.py pin-session "Check rollout"` — pins resume reminders locally (`list-pins` and `push-content --kind news|concept|briefing|inbox` also included).
- `python3 scripts/channel_setup.py [telegram|slack|alerts|all|menu]` — zero-dependency wizard writing channel tokens to `data/keyproxy/`.

### Hardening Highlights

- **Container posture:** `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, tmpfs `/tmp`, dedicated proxy UID (`1001`), and hash-pinned Python lockfiles (`requirements.lock`).
- **Auth & audit:** Single-admin scrypt (`N=32768`), TOTP MFA with replay protection, HMAC recovery codes, strict CSP (`no-inline-scripts`), and append-only SHA-256 hash-chained `audit_log`.
- **Safe ingestion:** Pinned-IP SSRF and `DOCTYPE`/`ENTITY` XXE blocking on RSS/Atom feeds, `256 KiB` API payload caps, secret redaction before storage, and zero inline script rendering.

</details>

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Before opening a pull request, run:

```bash
python3 -I -B scripts/check_static_leaks.py
pytest -q tests
node --test tests/test_ui_client_js.mjs
```

## License & Security

Released under the [MIT License](LICENSE) (`Copyright (c) 2026 devttyac`). Report security issues privately following [SECURITY.md](SECURITY.md).

<!-- readme-craft:style=product-gallery palette=forest-emerald layout=gallery-first diagram=architecture-3zone-and-mermaid -->
