# Docker Deployment Guide

Ops Command Center runs as a hardened multi-container Compose stack with zero exposed proxy ports and read-only container filesystems.

## Services

| Service | Default | Purpose |
| --- | --- | --- |
| `ops-hub` | Always on | FastAPI web PWA, REST API, SQLite database, and host ingest |
| `occ-keyproxy` | Always on | Loopback-only (`127.0.0.1:4197`) secret proxy for Slack, Telegram, and alerts |
| `occ-scheduler` | Always on | Built-in timezone-aware scheduler (`OCC_TZ`) for daily digest, housekeeping, and RSS polling |
| `caddy` | `--profile https` | Optional reverse proxy with automatic TLS certificates |
| `ops-digest` | `--profile digest` | One-shot manual digest trigger |
| `ops-housekeeping` | `--profile housekeeping` | One-shot manual housekeeping trigger |

## Automated Setup

```bash
./setup.sh init
```

The wizard generates `0600` secrets, seeds starter notes into `data/content/`, configures your timezone and schedules, optionally runs the automated **Telegram / Slack** setup wizard, and starts the stack.

## Automated Channel Setup (Anytime)

```bash
./setup.sh channels telegram
./setup.sh channels slack
./setup.sh channels alerts
```

- **Telegram:** Validates your `@BotFather` token via `getMe`, auto-detects your Chat ID via `getUpdates`, stores the token in `data/keyproxy/telegram__bot.key`, and optionally sends a live test message.
- **Slack:** Imports `deploy/slack-app-manifest.yaml`, validates your `xoxb-` token via `auth.test`, lists joined channels via `conversations.list`, stores the token in `data/keyproxy/slack__bot.key`, and optionally sends a live test message.

## Enable Automatic HTTPS

```bash
./setup.sh https
```

## Rootless vs Root Mode

- Running `./setup.sh init` as a regular user sets `OCC_UID`, `OCC_GID`, `OCC_PROXY_UID`, and `OCC_PROXY_GID` to your user ID (`0600` key files; container mount isolation still prevents `ops-hub` from reading `data/keyproxy/`).
- Running `./setup.sh init` as `root` isolates `ops-hub` (`1000`) and `occ-keyproxy` (`1001`) across separate UIDs (`0640` credential files in `data/creds/`, `0600` key files in `data/keyproxy/` owned by UID/GID `1001`).
