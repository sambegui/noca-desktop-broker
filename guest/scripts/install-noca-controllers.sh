#!/usr/bin/env bash
set -euo pipefail

# Run INSIDE the Ubuntu 24.04 X11 guest VM as user `agentdesk` (with sudo for noca-host-setup.sh).
# Downloads NVIDIA/NOCA v0.0.1 standalone controllers, verifies exact pinned SHA-256 digests
# AND NVIDIA's Ed25519 package manifest signature, runs host prerequisite setup once,
# and writes /etc/noca-controllers/env.

NOCA_VERSION="v0.0.1"
INSTALL_DIR="${INSTALL_DIR:-/opt/noca-controllers}"
CRED_DIR="${CRED_DIR:-/etc/noca-controllers}"
RELEASE_BASE="https://github.com/NVIDIA/NOCA/releases/download/${NOCA_VERSION}"
# Pinned from NVIDIA/NOCA security/service-package-signing-public.pub (v0.0.1)
NVIDIA_SIGNING_PUBKEY_PEM=$'-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA9TBbuQpfpaO2wdItqGfxe3Q88shqgPD0wSCEMd0DQyw=\n-----END PUBLIC KEY-----'
ENABLE_TERMINAL_CONTROLLER="${ENABLE_TERMINAL_CONTROLLER:-0}"

ARCH_RAW="$(uname -m)"
case "$ARCH_RAW" in
x86_64 | amd64)
  PKG_ARCH="x86_64"
  EXPECTED_TAR_SHA="710a855a3c067919b55aab12bb177e19fdf2fe4d86b60ee439f481ca99a0c012"
  EXPECTED_MAN_SHA="332846393a8bb6a1ca01e6fed0f2c089ed65b436a0179b6ac1ea9455c9cddac8"
  ;;
aarch64 | arm64)
  PKG_ARCH="arm64"
  EXPECTED_TAR_SHA="7c95b7f645734ce7fa41940b741baae31adf52d85876af49b8fee0231841c844"
  EXPECTED_MAN_SHA="3f0f54ed79a5458644b8264fbca783698bbf6cb58fc7b3bf36b9c2879cf96b3a"
  ;;
*)
  echo "ERROR: Unsupported architecture: $ARCH_RAW" >&2
  exit 1
  ;;
esac

TAR_NAME="noca-controllers-linux-${PKG_ARCH}-${NOCA_VERSION}.tar.gz"
MAN_NAME="${TAR_NAME}.manifest.json"

for f in ca.pem server-cert.pem server-key.pem computer-tokens browser-token terminal-token; do
  if [[ ! -f "${CRED_DIR}/${f}" ]]; then
    echo "ERROR: Missing ${CRED_DIR}/${f}. Copy guest-bundle/* from gen-controller-certs.sh first." >&2
    exit 1
  fi
done

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "[1/5] Downloading NOCA ${NOCA_VERSION} controller archive (${PKG_ARCH})..."
curl -fsSL "${RELEASE_BASE}/${TAR_NAME}" -o "${TMP_DIR}/${TAR_NAME}"
curl -fsSL "${RELEASE_BASE}/${MAN_NAME}" -o "${TMP_DIR}/${MAN_NAME}"

echo "[2/5] Verifying pinned SHA-256 digests..."
printf '%s  %s\n%s  %s\n' \
  "$EXPECTED_TAR_SHA" "${TMP_DIR}/${TAR_NAME}" \
  "$EXPECTED_MAN_SHA" "${TMP_DIR}/${MAN_NAME}" |
  sha256sum -c -

echo "[3/5] Verifying NVIDIA Ed25519 manifest signature..."
printf '%s\n' "$NVIDIA_SIGNING_PUBKEY_PEM" >"${TMP_DIR}/nvidia-signing.pub"
python3 - "${TMP_DIR}/${TAR_NAME}" "${TMP_DIR}/${MAN_NAME}" "${TMP_DIR}/nvidia-signing.pub" "$TMP_DIR" <<'PY'
import base64, hashlib, json, subprocess, sys
from pathlib import Path

tar_path, man_path, pub_path, tmp = map(Path, sys.argv[1:5])
man = json.loads(man_path.read_text(encoding="utf-8"))
dec = lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
hdr = json.loads(dec(man["protected"]))
if hdr.get("alg") != "EdDSA":
    raise SystemExit(f"Unexpected manifest alg: {hdr.get('alg')}")
payload = json.loads(dec(man["payload"]))
msg = tmp / "manifest.msg"
sig = tmp / "manifest.sig"
msg.write_bytes((man["protected"] + "." + man["payload"]).encode("ascii"))
sig.write_bytes(dec(man["signature"]))
subprocess.run(
    ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(pub_path), "-rawin", "-in", str(msg), "-sigfile", str(sig)],
    check=True,
)
actual_sha = hashlib.sha256(tar_path.read_bytes()).hexdigest()
if payload["artifact"]["sha256"] != actual_sha or payload["artifact"]["name"] != tar_path.name:
    raise SystemExit("Manifest artifact metadata mismatch")
print("  Ed25519 manifest signature OK (source_ref=" + payload["build"].get("source_ref", "") + ")")
PY

echo "[4/5] Extracting into ${INSTALL_DIR}..."
mkdir -p "$INSTALL_DIR"
tar -xzf "${TMP_DIR}/${TAR_NAME}" -C "$INSTALL_DIR"
cp "${TMP_DIR}/${MAN_NAME}" "${INSTALL_DIR}/${MAN_NAME}"

# Locate package root (some release tarballs wrap in a single top-level dir)
PKG_ROOT="$INSTALL_DIR"
if [[ ! -f "${PKG_ROOT}/run_executables.sh" ]]; then
  FOUND="$(find "$INSTALL_DIR" -maxdepth 2 -name run_executables.sh -print -quit)"
  if [[ -z "$FOUND" ]]; then
    echo "ERROR: run_executables.sh not found after extraction under $INSTALL_DIR" >&2
    exit 1
  fi
  PKG_ROOT="$(dirname "$FOUND")"
fi

if [[ -x "${PKG_ROOT}/noca-host-setup.sh" || -f "${PKG_ROOT}/noca-host-setup.sh" ]]; then
  echo "[5/5] Running noca-host-setup.sh once (installs X11/Chromium/AT-SPI runtime prerequisites)..."
  chmod +x "${PKG_ROOT}/noca-host-setup.sh" "${PKG_ROOT}/run_executables.sh"
  (cd "$PKG_ROOT" && sudo -E ./noca-host-setup.sh)
fi

umask 077
# Default: use computer-tokens on :8000 and browser-token on :8001. The systemd unit
# runs computer_controller and browser_controller directly unless
# ENABLE_TERMINAL_CONTROLLER=1.
COMP_TOK="${CRED_DIR}/computer-tokens"
if [[ ! -f "${COMP_TOK}" ]]; then
  echo "ERROR: Missing ${COMP_TOK}; refusing to fall back to the shared verifier file." >&2
  exit 1
fi
BROWSER_TOK="${CRED_DIR}/browser-token"
if [[ ! -f "${BROWSER_TOK}" ]]; then
  echo "ERROR: Missing ${BROWSER_TOK}." >&2
  exit 1
fi

cat >"${CRED_DIR}/env" <<EOF
NOCA_CONTROLLER_ROOT=${PKG_ROOT}
DISPLAY=:1
XAUTHORITY=/home/agentdesk/.Xauthority
NOCA_SERVICE_TLS_CA_FILE=${CRED_DIR}/ca.pem
NOCA_SERVICE_TLS_CERT_FILE=${CRED_DIR}/server-cert.pem
NOCA_SERVICE_TLS_KEY_FILE=${CRED_DIR}/server-key.pem
NOCA_SERVICE_AUTH_TOKEN_FILE=${COMP_TOK}
NOCA_BROWSER_AUTH_TOKEN_FILE=${BROWSER_TOK}
BROWSER_CDP_LAUNCHER=${PKG_ROOT}/launch-chromium-safe.sh
NOCA_SERVICE_CREDENTIAL_FORMAT=sha256-v1
NOCA_SERVICE_AUTH_PUBLIC_DOCS=false
COMPUTER_INTERACTION_HOST=0.0.0.0
COMPUTER_INTERACTION_PORT=8000
BROWSER_DISABLE_SECURITY=false
BROWSER_BYPASS_CSP=false
BROWSER_CDP_URL=http://127.0.0.1:35427
NOCA_BROWSER_ROOT=/home/agentdesk/.noca-browsers
BROWSER_USER_DATA_DIR=/home/agentdesk/.noca-browsers/profile/default
ENABLE_TERMINAL_CONTROLLER=${ENABLE_TERMINAL_CONTROLLER}
TERMINAL_HOST=0.0.0.0
TERMINAL_PORT=8002
TERMINAL_USE_RELOAD=false
EOF
chmod 600 "${CRED_DIR}/env"

echo "Installed NOCA controllers at: ${PKG_ROOT}"
echo "Wrote controller env file: ${CRED_DIR}/env (mode 0600)"
echo "Next: install guest/systemd units, verify from host, revoke guest NOPASSWD sudo, then snapshot clean-base."
