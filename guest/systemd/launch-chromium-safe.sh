#!/usr/bin/env bash
# Hardened persistent Chromium launcher for the NOCA guest.
# Omits NOCA v0.0.1's hardcoded --no-sandbox, --disable-features=NetworkServiceSandbox,
# and --remote-allow-origins=* so Chrome keeps its renderer sandbox and CDP rejects
# cross-origin browser WebSocket connections. Selected via BROWSER_CDP_LAUNCHER.
set -euo pipefail

PROFILE_DIR="${BROWSER_USER_DATA_DIR:-${NOCA_BROWSER_ROOT:-$HOME/.noca-browsers}/profile/default}"
CHROME_BIN="${BROWSER_EXECUTABLE_PATH:-}"
if [ -z "$CHROME_BIN" ] || [ ! -x "$CHROME_BIN" ]; then
  CHROME_BIN=""
  for candidate in /usr/bin/google-chrome-stable /usr/bin/google-chrome /usr/bin/chromium /usr/bin/chromium-browser; do
    if [ -x "$candidate" ]; then
      CHROME_BIN="$candidate"
      break
    fi
  done
fi
if [ -z "$CHROME_BIN" ]; then
  echo "No Chrome/Chromium executable found" >&2
  exit 1
fi

mkdir -p "$PROFILE_DIR"
exec "$CHROME_BIN" \
  --user-data-dir="$PROFILE_DIR" \
  --no-first-run \
  --force-renderer-accessibility=complete \
  --disable-gpu \
  --disable-dev-shm-usage \
  --disable-crash-reporter \
  --password-store=basic \
  --enable-clipboard-read \
  --enable-clipboard-write \
  "$@"
