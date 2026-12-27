#!/usr/bin/env bash
# Thin wrapper delegating to the automated channel setup wizard.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
exec "${REPO_ROOT}/setup.sh" channels "$@"
