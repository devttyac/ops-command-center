#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
install -d -m 0755 "${HOME}/.local/libexec/ops-cc"
install -m 0755 "${REPO_ROOT}/collector/host_collector.py" "${HOME}/.local/libexec/ops-cc/host_collector.py"
PLIST_DST="${HOME}/Library/LaunchAgents/com.example.occ-collector.plist"
mkdir -p "${HOME}/Library/LaunchAgents"
sed "s|__HOME__|${HOME}|g" "${SCRIPT_DIR}/com.example.occ-collector.plist" > "${PLIST_DST}"
chmod 0644 "${PLIST_DST}"
launchctl unload "${PLIST_DST}" 2>/dev/null || true
launchctl load "${PLIST_DST}"
echo "Installed ${PLIST_DST}"
