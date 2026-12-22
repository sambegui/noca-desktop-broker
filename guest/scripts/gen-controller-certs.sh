#!/usr/bin/env bash
set -euo pipefail

# Generate a private local CA, SAN-bound server certificate for the NOCA guest VM,
# controller bearer tokens (raw host-side files), and a sha256-v1 verifier bundle
# for the guest so raw bearer tokens are not stored at rest inside the guest.
#
# Usage:
#   ./gen-controller-certs.sh <VM_IP> [VM_DNS_NAME] [OUT_DIR]
#
# Security:
#   - umask 077 enforced throughout; no secrets echoed to stdout.
#   - Copy ONLY guest-bundle/ contents to the guest (/etc/noca-controllers/).
#   - Keep ca-private/ca-key.pem and *.token strictly on the host (root:root 0700/0600).

VM_IP="${1:?Usage: $0 <VM_IP> [VM_DNS_NAME] [OUT_DIR]}"
VM_DNS="${2:-noca-desk-01}"
OUT_DIR="${3:-./noca-certs}"

for cmd in openssl python3; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: Missing required command: $cmd" >&2
    exit 1
  fi
done

umask 077
mkdir -p "$OUT_DIR/guest-bundle" "$OUT_DIR/ca-private"
chmod 700 "$OUT_DIR" "$OUT_DIR/guest-bundle" "$OUT_DIR/ca-private"

# 1. Local CA (host-owned; private key stays isolated in ca-private/)
if [[ ! -f "$OUT_DIR/ca-private/ca-key.pem" || ! -f "$OUT_DIR/ca.pem" ]]; then
  openssl req -x509 -newkey rsa:3072 -noenc -sha256 -days 365 \
    -keyout "$OUT_DIR/ca-private/ca-key.pem" \
    -out "$OUT_DIR/ca.pem" \
    -subj "/CN=noca-local-ca-${VM_DNS}" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    >/dev/null 2>&1
fi

# 2. Guest controller server cert with exact IP + DNS SANs
EXT_FILE="$OUT_DIR/server-ext.cnf"
cat >"$EXT_FILE" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=IP:${VM_IP},DNS:${VM_DNS},IP:127.0.0.1,DNS:localhost
EOF

openssl req -newkey rsa:3072 -noenc \
  -keyout "$OUT_DIR/guest-bundle/server-key.pem" \
  -out "$OUT_DIR/server.csr" \
  -subj "/CN=${VM_DNS}" \
  >/dev/null 2>&1

openssl x509 -req -sha256 -days 180 \
  -in "$OUT_DIR/server.csr" \
  -CA "$OUT_DIR/ca.pem" \
  -CAkey "$OUT_DIR/ca-private/ca-key.pem" \
  -CAcreateserial -CAserial "$OUT_DIR/ca-private/ca.srl" \
  -out "$OUT_DIR/guest-bundle/server-cert.pem" \
  -extfile "$EXT_FILE" \
  >/dev/null 2>&1

rm -f "$OUT_DIR/server.csr" "$EXT_FILE"
cp "$OUT_DIR/ca.pem" "$OUT_DIR/guest-bundle/ca.pem"

# 3. Generate distinct host tokens + sha256-v1 guest verifiers (never printed to stdout)
# - guest computer-tokens holds scoped sha256:<hex> verifiers for computer_controller;
#   browser-token holds a separate dedicated verifier for browser_controller (NOCA v0.0.1
#   NOCA_SERVICE_CREDENTIAL_FORMAT=sha256-v1).
# - computer-observe.token carries ONLY computer.observe.* + computer.debug scopes.
# - computer-full.token adds computer.act.* scopes (kept off browser/terminal).
# - browser.token carries a literal verifier line with NO tab-scope so browser_controller's
#   whole-line matcher accepts it while computer_controller ignores it only because the
#   broker sends computer-*.token to :8000 and browser.token to :8001. To prevent
#   browser.token from granting full computer scopes even if misused, keep browser.token
#   in a separate guest file and pass BROKER_BROWSER_TOKEN_FILE / BROKER_COMPUTER_TOKEN_FILE.
python3 - "$OUT_DIR" <<'PY'
import hashlib, os, secrets, sys
from pathlib import Path

out = Path(sys.argv[1])
guest = out / "guest-bundle"

def write_secret(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8")
    os.chmod(path, 0o600)

def sha_line(tok: str) -> str:
    return "sha256:" + hashlib.sha256(tok.encode("utf-8")).hexdigest()

obs_token = secrets.token_urlsafe(36)
full_token = secrets.token_urlsafe(36)
browser_token = secrets.token_urlsafe(36)
terminal_token = secrets.token_urlsafe(36)

# Split sha256-v1 guest verifiers
write_secret(
    guest / "computer-tokens",
    f"{sha_line(obs_token)}\tcomputer.observe.visual,computer.observe.semantic,computer.debug\n"
    f"{sha_line(full_token)}\tcomputer.observe.visual,computer.observe.semantic,"
    f"computer.act.visual,computer.act.semantic,computer.debug\n",
)
write_secret(guest / "browser-token", f"{sha_line(browser_token)}\n")
write_secret(guest / "terminal-token", f"{sha_line(terminal_token)}\n")

# Raw tokens stay ONLY on the host
write_secret(out / "computer-observe.token", obs_token + "\n")
write_secret(out / "computer-full.token", full_token + "\n")
write_secret(out / "browser.token", browser_token + "\n")
write_secret(out / "terminal.token", terminal_token + "\n")
PY

chmod 600 "$OUT_DIR"/*.pem "$OUT_DIR"/*.token "$OUT_DIR/ca-private"/* "$OUT_DIR/guest-bundle"/*

echo "Generated TLS CA, SAN server cert (IP:${VM_IP}, DNS:${VM_DNS}), and sha256-v1 guest verifiers in: $OUT_DIR"
echo "Copy ONLY '$OUT_DIR/guest-bundle/*' to guest '/etc/noca-controllers/' (chmod 600)."
echo "Keep '$OUT_DIR/ca-private/ca-key.pem' and '$OUT_DIR/*.token' strictly on the host."
