#!/usr/bin/env bash
set -euo pipefail

# Instantly revert the disposable NOCA desktop VM back to its clean-base snapshot.

VM_NAME="${1:-noca-desk-01}"
SNAP_NAME="${2:-clean-base}"

if ! command -v virsh >/dev/null 2>&1; then
  echo "ERROR: virsh not found" >&2
  exit 1
fi

echo "Reverting VM '${VM_NAME}' to snapshot '${SNAP_NAME}'..."
virsh --connect qemu:///system snapshot-revert --domain "$VM_NAME" --snapshotname "$SNAP_NAME" --running
echo "Done. Verify controllers with guest/scripts/verify-guest.sh once services settle (~5s)."
