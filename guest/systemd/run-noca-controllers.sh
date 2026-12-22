#!/usr/bin/env bash
set -euo pipefail

cd "${NOCA_CONTROLLER_ROOT:-/opt/noca-controllers}"
mkdir -p logs

# Locate the Xfce session D-Bus for this display (the unit's EnvironmentFile
# only carries DISPLAY/XAUTHORITY; xstartup starts its own session bus).
DBUS_ADDR=""
for envfile in /proc/[0-9]*/environ; do
  [ -O "$envfile" ] || continue
  d="$({ tr '\0' '\n' <"$envfile" || true; } 2>/dev/null | sed -n 's/^DISPLAY=//p' | head -n1 || true)"
  [ -n "$d" ] || continue
  if [ "${d%.0}" = "${DISPLAY%.0}" ]; then
    a="$({ tr '\0' '\n' <"$envfile" || true; } 2>/dev/null | sed -n 's/^DBUS_SESSION_BUS_ADDRESS=//p' | head -n1 || true)"
    if [ -n "$a" ]; then
      DBUS_ADDR="$a"
      break
    fi
  fi
done
if [ -z "$DBUS_ADDR" ]; then
  echo "no Xfce session D-Bus found for DISPLAY=${DISPLAY:-unset}" >&2
  exit 1
fi
export DBUS_SESSION_BUS_ADDRESS="$DBUS_ADDR"

unset http_proxy https_proxy all_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY
export NO_PROXY="127.0.0.1,localhost"
export no_proxy="127.0.0.1,localhost"

if ! curl -fsS http://127.0.0.1:35427/json/version >/dev/null 2>&1; then
  CHROME_LAUNCHER="${BROWSER_CDP_LAUNCHER:-/opt/noca-controllers/launch-chromium-safe.sh}"
  "$CHROME_LAUNCHER" --remote-debugging-address=127.0.0.1 --remote-debugging-port=35427 about:blank >logs/chromium.log 2>&1 &
  for _ in $(seq 1 30); do
    curl -fsS http://127.0.0.1:35427/json/version >/dev/null 2>&1 && break
    sleep 1
  done
fi

BROWSER_TOK="${NOCA_BROWSER_AUTH_TOKEN_FILE:-/etc/noca-controllers/browser-token}"
if [ ! -f "$BROWSER_TOK" ]; then
  echo "ERROR: Missing browser verifier file: $BROWSER_TOK" >&2
  exit 1
fi
NOCA_SERVICE_AUTH_TOKEN_FILE="$BROWSER_TOK" ./browser_controller >logs/browser_controller.log 2>&1 &
PIDS="$!"

./computer_controller >logs/computer_controller.log 2>&1 &
PIDS="$PIDS $!"

if [ "${ENABLE_TERMINAL_CONTROLLER:-0}" = "1" ]; then
  TERMINAL_TOK="${NOCA_TERMINAL_AUTH_TOKEN_FILE:-/etc/noca-controllers/terminal-token}"
  NOCA_SERVICE_AUTH_TOKEN_FILE="$TERMINAL_TOK" ./terminal_controller >logs/terminal_controller.log 2>&1 &
  PIDS="$PIDS $!"
fi

cleanup() {
  # shellcheck disable=SC2086
  kill $PIDS 2>/dev/null || true
  wait 2>/dev/null || true
}
trap 'exit 0' TERM INT
trap cleanup EXIT

# Any managed child exiting (including browser_controller after the shared
# Chrome window is closed) must take the whole stack down with a non-zero
# status so systemd Restart=on-failure relaunches Chrome and both controllers.
# Previously `wait -n` returned the child's exit code (0 on a graceful browser
# controller shutdown), leaving the unit inactive with both controllers down.
set +e
wait -n
rc=$?
set -e
printf '%s noca-controllers: child exited (rc=%s); exiting non-zero for systemd restart\n' \
  "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$rc" >>logs/supervisor.log 2>&1 || true
exit 1
