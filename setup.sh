#!/usr/bin/env bash
# Ops Command Center — Automated Setup & Operations Wizard
# Usage:
#   ./setup.sh init [--non-interactive] [--pull] [--no-up]
#   ./setup.sh channels [telegram|slack|alerts|all|menu]
#   ./setup.sh host
#   ./setup.sh https

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENV_FILE="${ROOT_DIR}/.env"
DATA_DIR="${ROOT_DIR}/data"
CREDS_DIR="${DATA_DIR}/creds"
KEYPROXY_DIR="${DATA_DIR}/keyproxy"
CONTENT_DIR="${DATA_DIR}/content"
SEEDS_DIR="${ROOT_DIR}/seeds"

say() { printf '%s\n' "$*"; }
err() { printf 'ERROR: %s\n' "$*" >&2; }

gen_hex_secret() {
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import secrets; print(secrets.token_hex(32))'
  elif command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 32
  else
    err "python3 or openssl is required to generate secrets."
    exit 1
  fi
}

write_secret_if_missing() {
  local target="$1"
  local mode="${2:-0600}"
  if [ -L "$target" ]; then
    err "Refusing symlinked secret file: $target"
    exit 1
  fi
  if [ ! -f "$target" ]; then
    local val
    val="$(gen_hex_secret)"
    umask 077
    printf '%s\n' "$val" > "$target"
    chmod "$mode" "$target"
    say "Generated secret: ${target#"${ROOT_DIR}/"}"
  fi
}

upsert_env() {
  local key="$1"
  local val="$2"
  python3 -I -B - "$ENV_FILE" "$key" "$val" <<'PY'
import os, pathlib, re, sys, tempfile
env_path = pathlib.Path(sys.argv[1])
key, val = sys.argv[2], sys.argv[3]
if not re.fullmatch(r"[A-Z_][A-Z0-9_]*", key):
    raise SystemExit(f"Invalid env key name: {key!r}")
if any(ch in val for ch in ("\r", "\n", "\x00")):
    raise SystemExit(f"Refusing control/newline characters in value for {key}")
if env_path.is_symlink():
    raise SystemExit("Refusing symlinked .env")
lines = env_path.read_text(encoding="utf-8").splitlines() if env_path.exists() else []
lines = [ln for ln in lines if not ln.lstrip().startswith(f"{key}=")]
lines.append(f"{key}={val}")
fd, tmp = tempfile.mkstemp(prefix=".env.", dir=str(env_path.parent))
try:
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, env_path)
except Exception:
    try: os.unlink(tmp)
    except OSError: pass
    raise
PY
}

read_env_var() {
  local key="$1"
  python3 -I -B - "$ENV_FILE" "$key" <<'PY'
import pathlib, re, sys
env_path = pathlib.Path(sys.argv[1])
key = sys.argv[2]
if not re.fullmatch(r"[A-Z_][A-Z0-9_]*", key) or not env_path.is_file() or env_path.is_symlink():
    raise SystemExit(1)
val = ""
for ln in env_path.read_text(encoding="utf-8").splitlines():
    stripped = ln.lstrip()
    if stripped.startswith(f"{key}="):
        val = stripped.split("=", 1)[1].strip()
if not re.fullmatch(r"[0-9]{1,10}", val):
    raise SystemExit(1)
print(val)
PY
}

seed_folder() {
  local name="$1"
  local dst="${CONTENT_DIR}/${name}"
  local src="${SEEDS_DIR}/${name}"
  mkdir -p "$dst"
  if [ -d "$src" ] && [ -z "$(ls -A "$dst" 2>/dev/null || true)" ]; then
    cp -n "${src}/"*.md "$dst/" 2>/dev/null || true
    say "Seeded starter notes into data/content/${name}/"
  fi
}

cmd_init() {
  local non_interactive=0
  local do_pull=0
  local no_up=0
  while [ $# -gt 0 ]; do
    case "$1" in
      --non-interactive) non_interactive=1 ;;
      --pull) do_pull=1 ;;
      --no-up) no_up=1 ;;
      *) err "Unknown flag: $1"; exit 2 ;;
    esac
    shift
  done

  if [ "$no_up" -eq 0 ] && ! command -v docker >/dev/null 2>&1; then
    err "Docker is not installed. Install Docker Engine + Compose plugin, or pass --no-up to prepare files only."
    exit 1
  fi

  local occ_uid occ_gid proxy_uid proxy_gid
  if [ "$(id -u)" -eq 0 ]; then
    occ_uid=1000
    occ_gid=1000
    proxy_uid=1001
    proxy_gid=1001
  else
    occ_uid="$(id -u)"
    occ_gid="$(id -g)"
    proxy_uid="$(id -u)"
    proxy_gid="$(id -g)"
  fi

  mkdir -p "${DATA_DIR}/hub" "$CREDS_DIR" "$KEYPROXY_DIR" "$CONTENT_DIR"
  chmod 0700 "${DATA_DIR}/hub" "$CREDS_DIR" "$KEYPROXY_DIR"
  chmod 0755 "$CONTENT_DIR"

  for f in news concepts briefings inbox; do
    seed_folder "$f"
  done

  write_secret_if_missing "${CREDS_DIR}/session_secret" 0600
  write_secret_if_missing "${CREDS_DIR}/totp_enc_key" 0600
  write_secret_if_missing "${CREDS_DIR}/setup_bootstrap_token" 0600

  local tz="UTC"
  local base_url="http://127.0.0.1:8440"
  local digest_time="08:00"
  local hk_time="03:30"
  local feed_poll="60"
  local cookie_secure="false"

  if [ "$non_interactive" -eq 0 ]; then
    say "=== Ops Command Center Setup ==="
    read -r -p "Timezone (IANA, e.g. UTC, America/New_York, Asia/Singapore) [${tz}]: " ans || true
    tz="${ans:-$tz}"
    read -r -p "Dashboard Base URL [${base_url}]: " ans || true
    base_url="${ans:-$base_url}"
    read -r -p "Daily digest time HH:MM or 'disabled' [${digest_time}]: " ans || true
    digest_time="${ans:-$digest_time}"
    read -r -p "Daily housekeeping time HH:MM or 'disabled' [${hk_time}]: " ans || true
    hk_time="${ans:-$hk_time}"
    read -r -p "RSS/Atom feed poll interval in minutes (0 disables) [${feed_poll}]: " ans || true
    feed_poll="${ans:-$feed_poll}"
    if [[ "$base_url" == https://* ]]; then
      cookie_secure="true"
    fi
  fi

  upsert_env "OCC_UID" "$occ_uid"
  upsert_env "OCC_GID" "$occ_gid"
  upsert_env "OCC_PROXY_UID" "$proxy_uid"
  upsert_env "OCC_PROXY_GID" "$proxy_gid"
  upsert_env "OCC_TZ" "$tz"
  upsert_env "OCC_APP_BASE_URL" "$base_url"
  upsert_env "OCC_DIGEST_TIME" "$digest_time"
  upsert_env "OCC_HOUSEKEEPING_TIME" "$hk_time"
  upsert_env "OCC_FEED_POLL_MINUTES" "$feed_poll"
  upsert_env "OCC_COOKIE_SECURE" "$cookie_secure"

  if [ "$(id -u)" -eq 0 ]; then
    chown -R "${occ_uid}:${occ_gid}" "${DATA_DIR}/hub" "$CREDS_DIR"
    chown -R "${proxy_uid}:${proxy_gid}" "$KEYPROXY_DIR"
    chmod 0640 "${CREDS_DIR}/"*
  fi

  if [ "$non_interactive" -eq 0 ] && command -v python3 >/dev/null 2>&1; then
    python3 -I -B "${ROOT_DIR}/scripts/channel_setup.py" menu \
      --env-file "$ENV_FILE" \
      --key-dir "$KEYPROXY_DIR" || true
    if [ "$(id -u)" -eq 0 ]; then
      chown -R "${proxy_uid}:${proxy_gid}" "$KEYPROXY_DIR"
      find "$KEYPROXY_DIR" -maxdepth 1 -type f -exec chmod 0600 {} +
    fi
  fi

  say "Prepared .env (0600) and data/ directories."
  say "First-run setup bootstrap token is stored at: data/creds/setup_bootstrap_token"

  if [ "$no_up" -eq 0 ]; then
    if [ "$do_pull" -eq 1 ]; then
      upsert_env "OCC_PULL_POLICY" "missing"
      docker compose -f "${ROOT_DIR}/docker-compose.yml" pull
      docker compose -f "${ROOT_DIR}/docker-compose.yml" up -d
    else
      upsert_env "OCC_PULL_POLICY" "never"
      docker compose -f "${ROOT_DIR}/docker-compose.yml" build ops-hub
      docker compose -f "${ROOT_DIR}/docker-compose.yml" up -d
    fi
    say "Ops Command Center is starting at ${base_url}"
    say "Open ${base_url}/setup to create your admin account + TOTP MFA."
  fi
}

cmd_channels() {
  local target="${1:-menu}"
  mkdir -p "$KEYPROXY_DIR"
  chmod 0700 "$KEYPROXY_DIR"
  local rc=0
  python3 -I -B "${ROOT_DIR}/scripts/channel_setup.py" "$target" \
    --env-file "$ENV_FILE" \
    --key-dir "$KEYPROXY_DIR" || rc=$?
  if [ "$(id -u)" -eq 0 ]; then
    local proxy_uid proxy_gid
    proxy_uid="$(read_env_var OCC_PROXY_UID || true)"
    proxy_gid="$(read_env_var OCC_PROXY_GID || true)"
    proxy_uid="${proxy_uid:-1001}"
    proxy_gid="${proxy_gid:-1001}"
    chown -R "${proxy_uid}:${proxy_gid}" "$KEYPROXY_DIR"
    find "$KEYPROXY_DIR" -maxdepth 1 -type f -exec chmod 0600 {} +
  fi
  if [ "$rc" -ne 0 ]; then
    return "$rc"
  fi
  if command -v docker >/dev/null 2>&1 && docker compose -f "${ROOT_DIR}/docker-compose.yml" ps -q ops-hub 2>/dev/null | grep -q .; then
    say "Refreshing running containers to pick up updated channel settings..."
    docker compose -f "${ROOT_DIR}/docker-compose.yml" up -d --force-recreate ops-hub occ-scheduler
  fi
}

cmd_https() {
  read -r -p "Enter your public domain name (e.g. ops.example.com): " domain
  if [ -z "$domain" ]; then
    err "Domain name cannot be empty."
    exit 1
  fi
  if ! printf '%s' "$domain" | grep -Eq '^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$'; then
    err "Invalid domain name. Enter a bare DNS hostname such as ops.example.com."
    exit 1
  fi
  upsert_env "OCC_DOMAIN" "$domain"
  upsert_env "OCC_APP_BASE_URL" "https://${domain}"
  upsert_env "OCC_COOKIE_SECURE" "true"
  upsert_env "OCC_BIND_IP" "127.0.0.1"
  upsert_env "OCC_FORWARDED_ALLOW_IPS" "127.0.0.1,172.16.0.0/12"
  docker compose -f "${ROOT_DIR}/docker-compose.yml" --profile https up -d
  say "HTTPS enabled via Caddy for https://${domain}"
}

cmd_host() {
  say "=== Host Collector Setup Guide ==="
  say "1. In the web UI, go to Account -> Hosts & MFA and enroll a host."
  say "2. Save the one-time API key safely (recommended: inside occ-host-keygate on the workstation)."
  say "3. Create ~/.config/ops-cc/config.json (chmod 0600) with:"
  cat <<'EOF'
{
  "hub_url": "https://ops.example.com",
  "host_id": "workstation-01",
  "api_key": "occ_host_replace_me",
  "git_repos": []
}
EOF
  say "4. Test a sync: python3 -I -B collector/host_collector.py"
  say "5. Optional templates are ready under deploy/linux-host/ and deploy/macos/."
}

usage() {
  cat <<'EOF'
Ops Command Center Setup Wizard

Usage:
  ./setup.sh init [--non-interactive] [--pull] [--no-up]
      Generate secrets, seed sample content, configure timezone/schedules,
      optionally run automated Telegram/Slack setup, and start Docker Compose.

  ./setup.sh channels [telegram|slack|alerts|all|menu]
      Run automated Telegram BotFather / Slack manifest & channel discovery wizard.

  ./setup.sh https
      Enable automatic HTTPS via the Caddy reverse-proxy profile.

  ./setup.sh host
      Show guided setup instructions for remote workstation collectors.
EOF
}

CMD="${1:-}"
shift || true
case "$CMD" in
  init) cmd_init "$@" ;;
  channels) cmd_channels "$@" ;;
  https) cmd_https "$@" ;;
  host) cmd_host "$@" ;;
  ""|-h|--help|help) usage ;;
  *) err "Unknown command: $CMD"; usage; exit 2 ;;
esac
