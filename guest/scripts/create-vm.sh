#!/usr/bin/env bash
set -euo pipefail

# Provision a disposable Ubuntu 24.04 X11 KVM VM on the NixOS host via libvirt.
# Requires: virsh, virt-install, qemu-img, cloud-localds, curl, gpg.

VM_NAME="${VM_NAME:-noca-desk-01}"
VM_VCPUS="${VM_VCPUS:-4}"
VM_RAM_MB="${VM_RAM_MB:-8192}"
VM_DISK_SIZE="${VM_DISK_SIZE:-40G}"
VM_NET="${VM_NET:-noca-isolated}"
VM_MAC="${VM_MAC:-52:54:00:4e:4f:01}"
# Store under /var/lib/libvirt/images/noca (readable by qemu-libvirtd when runAsRoot=false);
# fallback for non-system tests can override VM_POOL_DIR.
VM_POOL_DIR="${VM_POOL_DIR:-/var/lib/libvirt/images/noca}"
UBUNTU_BASE_URL="${UBUNTU_BASE_URL:-https://cloud-images.ubuntu.com/noble/current}"
UBUNTU_IMG_NAME="noble-server-cloudimg-amd64.img"
# Ubuntu Cloud Image Builder signing key (fingerprint D2EB44626FDDC30B513D5BB71A5D6C4C7DB87C81)
UBUNTU_CLOUD_GPG_FPR="${UBUNTU_CLOUD_GPG_FPR:-D2EB44626FDDC30B513D5BB71A5D6C4C7DB87C81}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
USER_DATA="${USER_DATA:-$SCRIPT_DIR/../cloud-init/user-data.yaml}"

if grep -q "REPLACE_WITH_YOUR_SSH_PUBLIC_KEY" "$USER_DATA"; then
  echo "ERROR: Replace REPLACE_WITH_YOUR_SSH_PUBLIC_KEY in $USER_DATA before creating the VM." >&2
  exit 1
fi

for cmd in virsh virt-install qemu-img cloud-localds curl gpg sha256sum; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: Missing required host command: $cmd" >&2
    exit 1
  fi
done

if ! virsh --connect qemu:///system net-info "$VM_NET" >/dev/null 2>&1; then
  echo "ERROR: libvirt network '$VM_NET' is not defined. See docs/DEPLOYMENT.md." >&2
  exit 1
fi

mkdir -p "$VM_POOL_DIR"
BASE_IMG="$VM_POOL_DIR/ubuntu-24.04-noble-cloudimg-amd64.img"
VM_DISK="$VM_POOL_DIR/${VM_NAME}.qcow2"
SEED_ISO="$VM_POOL_DIR/${VM_NAME}-seed.iso"
META_DATA="$VM_POOL_DIR/${VM_NAME}-meta-data.yaml"

if [[ ! -f "$BASE_IMG" ]]; then
  echo "[1/5] Downloading and verifying Ubuntu 24.04 (noble) cloud image..."
  TMP_DL="$(mktemp -d)"
  trap 'rm -rf "$TMP_DL"' EXIT
  curl -fsSL "${UBUNTU_BASE_URL}/SHA256SUMS" -o "${TMP_DL}/SHA256SUMS"
  curl -fsSL "${UBUNTU_BASE_URL}/SHA256SUMS.gpg" -o "${TMP_DL}/SHA256SUMS.gpg"
  GNUPGHOME="${TMP_DL}/gnupg"
  mkdir -p "$GNUPGHOME" && chmod 700 "$GNUPGHOME"
  export GNUPGHOME
  gpg --batch --keyserver hkps://keyserver.ubuntu.com --recv-keys "$UBUNTU_CLOUD_GPG_FPR"
  gpg --batch --status-fd 1 --verify "${TMP_DL}/SHA256SUMS.gpg" "${TMP_DL}/SHA256SUMS" \
    >"${TMP_DL}/gpg-status.txt"
  grep -q "VALIDSIG ${UBUNTU_CLOUD_GPG_FPR}" "${TMP_DL}/gpg-status.txt"
  curl -fSL "${UBUNTU_BASE_URL}/${UBUNTU_IMG_NAME}" -o "${BASE_IMG}.part"
  EXPECTED_SHA="$(awk -v f="$UBUNTU_IMG_NAME" '$2=="*"f || $2==f {print $1; exit}' "${TMP_DL}/SHA256SUMS")"
  [[ -n "$EXPECTED_SHA" ]] || {
    echo "ERROR: Missing hash for ${UBUNTU_IMG_NAME}" >&2; exit 1
  }
  printf '%s  %s\n' "$EXPECTED_SHA" "${BASE_IMG}.part" | sha256sum -c -
  mv "${BASE_IMG}.part" "$BASE_IMG"
else
  echo "[1/5] Reusing cached verified base image: $BASE_IMG"
fi

if virsh --connect qemu:///system dominfo "$VM_NAME" >/dev/null 2>&1; then
  echo "ERROR: VM '$VM_NAME' already exists in libvirt. Destroy/undefine it first or pick another VM_NAME." >&2
  exit 1
fi

echo "[2/5] Creating copy-on-write qcow2 overlay ($VM_DISK_SIZE)..."
qemu-img create -f qcow2 -F qcow2 -b "$BASE_IMG" "$VM_DISK" "$VM_DISK_SIZE"

echo "[3/5] Building cloud-init seed ISO..."
cat >"$META_DATA" <<EOF
instance-id: ${VM_NAME}
local-hostname: ${VM_NAME}
EOF
cloud-localds "$SEED_ISO" "$USER_DATA" "$META_DATA"

echo "[4/5] Defining and booting VM '$VM_NAME' on isolated network '$VM_NET' (SPICE on 127.0.0.1 only)..."
virt-install \
  --connect qemu:///system \
  --name "$VM_NAME" \
  --vcpus "$VM_VCPUS" \
  --memory "$VM_RAM_MB" \
  --cpu host-passthrough \
  --os-variant ubuntu24.04 \
  --disk "path=${VM_DISK},format=qcow2,bus=virtio" \
  --disk "path=${SEED_ISO},device=cdrom" \
  --network "network=${VM_NET},model=virtio,mac=${VM_MAC}" \
  --graphics spice,listen=127.0.0.1 \
  --video qxl \
  --channel spicevmc \
  --import \
  --noautoconsole

echo "[5/5] Waiting for DHCP lease on libvirt network '$VM_NET'..."
VM_IP=""
for _ in $(seq 1 45); do
  VM_IP="$(virsh --connect qemu:///system domifaddr "$VM_NAME" 2>/dev/null | awk '/ipv4/ {split($4,a,"/"); print a[1]; exit}')"
  if [[ -n "$VM_IP" ]]; then
    break
  fi
  sleep 2
done

if [[ -z "$VM_IP" ]]; then
  echo "VM booted, but no IPv4 lease reported yet. Check: virsh --connect qemu:///system domifaddr $VM_NAME"
  exit 0
fi

echo "VM '$VM_NAME' is up at: $VM_IP"
echo "Next steps:"
echo "  1. Wait for cloud-init: ssh agentdesk@${VM_IP} 'cloud-init status --wait'"
echo "  2. View on Hyprland workspace 9: install noca-xvnc + noca-novnc, run 'ssh -L 16080:127.0.0.1:6080 agentdesk@${VM_IP}', open http://127.0.0.1:16080/vnc.html"
echo "  3. Generate TLS certs/tokens: $SCRIPT_DIR/gen-controller-certs.sh ${VM_IP} ${VM_NAME} /etc/noca-desktop-broker/certs"
