#!/usr/bin/env bash
set -euo pipefail

# Run from the trusted HOST to verify all layers of the NOCA guest controllers.
# Never passes bearer tokens in curl argv (uses a 0600 header temp file).
#
# Usage:
#   ./verify-guest.sh <VM_IP> <HOST_CERTS_DIR> [--with-terminal]

VM_IP="${1:?Usage: $0 <VM_IP> <HOST_CERTS_DIR> [--with-terminal]}"
CERTS_DIR="${2:?Usage: $0 <VM_IP> <HOST_CERTS_DIR> [--with-terminal]}"
WITH_TERMINAL="${3:-}"

CA_FILE="${CERTS_DIR}/ca.pem"
COMP_TOKEN_FILE="${CERTS_DIR}/computer-observe.token"
BROWSER_TOKEN_FILE="${CERTS_DIR}/browser.token"

if [[ ! -f "$CA_FILE" || ! -f "$COMP_TOKEN_FILE" || ! -f "$BROWSER_TOKEN_FILE" ]]; then
  echo "ERROR: Missing ca.pem or token files in $CERTS_DIR" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
chmod 700 "$TMP_DIR"
trap 'rm -rf "$TMP_DIR"' EXIT

umask 077
printf 'Authorization: Bearer %s\n' "$(tr -d '\r\n' <"$COMP_TOKEN_FILE")" >"${TMP_DIR}/comp.hdr"
printf 'Authorization: Bearer %s\n' "$(tr -d '\r\n' <"$BROWSER_TOKEN_FILE")" >"${TMP_DIR}/browser.hdr"
printf 'Authorization: Bearer invalid-token-probe\n' >"${TMP_DIR}/bad.hdr"

CURL_COMMON=(curl -fsS --max-time 15 --cacert "$CA_FILE")

echo "[1/7] Checking fail-closed auth (invalid bearer must be rejected)..."
BAD_CODE="$(curl -sS --max-time 10 --cacert "$CA_FILE" -o /dev/null -w '%{http_code}' \
  -H "@${TMP_DIR}/bad.hdr" \
  "https://${VM_IP}:8000/health/ready")"
if [[ "$BAD_CODE" != "401" && "$BAD_CODE" != "403" ]]; then
  echo "ERROR: Expected 401/403 on invalid token, got HTTP $BAD_CODE" >&2
  exit 1
fi
echo "  OK (HTTP $BAD_CODE on invalid token)"

echo "[2/7] Checking computer_controller readiness (:8000/health/ready)..."
"${CURL_COMMON[@]}" -H "@${TMP_DIR}/comp.hdr" "https://${VM_IP}:8000/health/ready" | jq -c '.'

echo "[3/7] Checking browser_controller health (:8001/health)..."
"${CURL_COMMON[@]}" -H "@${TMP_DIR}/browser.hdr" "https://${VM_IP}:8001/health" | jq -c '.'

echo "[4/7] Checking terminal_controller (:8002) posture..."
if [[ "$WITH_TERMINAL" == "--with-terminal" && -f "${CERTS_DIR}/terminal.token" ]]; then
  printf 'Authorization: Bearer %s\n' "$(tr -d '\r\n' <"${CERTS_DIR}/terminal.token")" >"${TMP_DIR}/term.hdr"
  "${CURL_COMMON[@]}" -H "@${TMP_DIR}/term.hdr" "https://${VM_IP}:8002/health" | jq -c '.'
else
  TERM_CODE="$(curl -sS --max-time 3 --cacert "$CA_FILE" -o /dev/null -w '%{http_code}' "https://${VM_IP}:8002/health" || true)"
  if [[ "$TERM_CODE" == "000" ]]; then
    echo "  OK (:8002 unreachable / disabled as expected in v1)"
  else
    echo "  WARN: :8002 answered HTTP $TERM_CODE even though --with-terminal was not passed" >&2
  fi
fi

echo "[5/7] Discovering desktop roots (:8000/accessibility/roots)..."
ROOTS_JSON="$("${CURL_COMMON[@]}" -H "@${TMP_DIR}/comp.hdr" "https://${VM_IP}:8000/accessibility/roots")"
echo "$ROOTS_JSON" | jq -c '{ok, root_count: (.data.roots | length), sample: (.data.roots[0:3] | map({root_id, kind, title, capabilities}))}'

echo "[6/7] Capturing live screen geometry & visual screenshot (:8000/screenshot/)..."
SCREEN_JSON="$("${CURL_COMMON[@]}" -H "@${TMP_DIR}/comp.hdr" "https://${VM_IP}:8000/screenshot/screen")"
DISPLAY_ID="$(echo "$SCREEN_JSON" | jq -r '.data.displays[0].display_id // empty')"
STATE_ID=""
if [[ -n "$DISPLAY_ID" ]]; then
  SHOT_JSON="$("${CURL_COMMON[@]}" -H "@${TMP_DIR}/comp.hdr" "https://${VM_IP}:8000/screenshot/?display_id=${DISPLAY_ID}")"
  STATE_ID="$(echo "$SHOT_JSON" | jq -r '.data.state.header.state_id // empty')"
  echo "$SHOT_JSON" | jq -c '{ok, state_id: .data.state.header.state_id, root_id: .data.state.header.root_id, width: .data.state.geometry.image_width_px, height: .data.state.geometry.image_height_px}'
else
  echo "  NOTE: /screenshot/screen returned no displays[0].display_id; inspect raw payload:"
  echo "$SCREEN_JSON" | jq -c '.'
fi

echo "[7/7] Checking observe token scope isolation (POST /actions must be refused)..."
if [[ -z "$STATE_ID" ]]; then
  echo "ERROR: No state_id captured for action scope probe" >&2
  exit 1
fi
ACTION_CODE="$(curl -sS --max-time 15 --cacert "$CA_FILE" -o "${TMP_DIR}/action-probe.json" -w '%{http_code}' \
  -H "@${TMP_DIR}/comp.hdr" -H 'Content-Type: application/json' -X POST \
  --data "{\"state_id\":\"${STATE_ID}\",\"actions\":[{\"action\":\"click\",\"target\":{\"point\":{\"space\":\"capture_px\",\"x\":10,\"y\":10}}}]}" \
  "https://${VM_IP}:8000/actions" || true)"
if [[ "$ACTION_CODE" == "403" ]]; then
  echo "  OK (HTTP 403 SCOPE_REQUIRED on observe token)"
else
  echo "ERROR: Observe token POST /actions returned HTTP $ACTION_CODE (expected 403)" >&2
  jq -c '.' "${TMP_DIR}/action-probe.json" >&2 || true
  exit 1
fi

echo "GUEST VERIFICATION PASSED."
