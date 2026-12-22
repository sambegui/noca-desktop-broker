# Deployment Guide (Generic Reference)

Replace every `<PLACEHOLDER>` and example network value for your environment.
This guide describes the reference flow; review it against your threat model and
current NOCA/Hermes/OpenShell versions before changing a live host.

## 0. Prerequisites

- Linux host with KVM/libvirt (the reference uses NixOS; non-NixOS steps use
  systemd and libvirt directly).
- A private network path (e.g. WireGuard/tailnet) between the cell host and the
  MCP broker, with an ACL restricting TCP `:18782` to the intended cell host.
- Python 3.11+ (broker uses standard library only).
- Ubuntu 24.04 cloud image and NOCA v0.0.1 controller release access.
- A local host-only directory for TLS material and raw controller/client
  tokens, mode `0700`/`0600`, never in git or cell workspaces.

## 1. Host network and isolation

1. Copy `nixos/noca-isolated-net.xml` to a temp path, adjust subnet/gateway/MAC
   if needed, and define/start it with libvirt (`virsh net-define`,
   `net-start`, `net-autostart`).
2. Copy `nixos/libvirt-agent-vm.nix` into your NixOS configuration, adjust the
   `CHANGE ME` values (`brokerBindHost`, `operatorUser`, SSH key/known_hosts
   paths), place `broker/server.py` at `noca/server.py` next to the module, and
   import it from `configuration.nix`.
3. Build the configuration before switching and review the diff. The module
   installs a priority `-20` `inet noca_vm_isolation` nftables table, an
   unprivileged `noca-broker` service using `LoadCredential`, and a loopback
   noVNC SSH tunnel.

## 2. Generate controller credentials

On the host, choose a host-only cert directory (for example
`/etc/noca-desktop-broker/certs`, mode `0700` root):

```bash
./guest/scripts/gen-controller-certs.sh <VM_IP> <VM_NAME> /etc/noca-desktop-broker/certs
```

This produces:

- `guest-bundle/{ca.pem,server-cert.pem,server-key.pem,computer-tokens,browser-token,terminal-token}`
- host-only `computer-observe.token`, `computer-full.token`, `browser.token`,
  `terminal.token`
- host-only `ca-private/ca-key.pem` (never copy to the guest or broker)

Copy only `guest-bundle/*` to the guest `/etc/noca-controllers/` with mode
`0600`, owned by `agentdesk`; keep `ca-private/` and raw tokens strictly on the
host.

## 3. Create and provision the guest

1. Replace `REPLACE_WITH_YOUR_SSH_PUBLIC_KEY` in
   `guest/cloud-init/user-data.yaml` (never commit the populated copy).
2. Run `guest/scripts/create-vm.sh` (environment overrides allow different VM
   name/resources/network). It verifies the Ubuntu cloud image with Ubuntu's
   GPG key and SHA256SUMS, creates a qcow2 overlay, and boots the VM on the
   isolated network.
3. Wait for cloud-init and copy `guest/systemd/*.service` plus
   `run-noca-controllers.sh` and `launch-chromium-safe.sh` into the guest as
   documented in their comments; install the systemd units and generate the
   VNC password file (`0600`) on the guest via `tigervncpasswd -f`.
4. Run `guest/scripts/install-noca-controllers.sh` inside the guest. It checks
   pinned SHA-256 digests and NVIDIA's Ed25519 manifest signature, extracts the
   standalone controllers, and writes `/etc/noca-controllers/env` with
   `NOCA_BROWSER_AUTH_TOKEN_FILE` pointing to the dedicated browser verifier and
   `BROWSER_CDP_LAUNCHER` pointing to `launch-chromium-safe.sh`.
5. From the host, run `guest/scripts/verify-guest.sh <VM_IP> <HOST_CA_DIR>` as
   root (the cert directory is root-only). It checks invalid-token failure,
   controller readiness, browser health, `:8002` posture, roots, screenshot
   capture, and the observe-token `POST /actions` 403 scope probe.
6. Remove the guest bootstrap sudo rule (`/etc/sudoers.d/90-cloud-init-users`)
   and verify `sudo -n true` fails. Create the `clean-base` snapshot only after
   this step. Use `guest/scripts/snapshot-reset.sh <VM_NAME> clean-base` to
   reset between tasks.

## 4. Configure the broker

Create `/etc/noca-desktop-broker/broker.env` from `broker/broker.env.example`
(mode `0600` root). Mint a per-cell token, compute its SHA-256 digest without
including a trailing newline (`printf '%s' "$TOKEN" | sha256sum`), and add
`cell-name:<digest>@YYYY-MM-DD` with expiry within 30 days. Keep
`BROKER_ALLOW_MUTATIONS=0` and `BROKER_ENABLE_TERMINAL=0` initially.

For the NixOS module, `LoadCredential` supplies `ca.pem`, `computer.token`
(normally `computer-observe.token`), and `browser.token`; do not set those
paths in `broker.env` in that mode. Verify:

- `systemctl is-active noca-vm-isolation noca-desktop-broker`;
- `curl http://<BROKER_HOST>:18782/healthz` returns only
  `{"ok":true,"service":"noca-desktop-broker","version":"..."}`;
- `GET /mcp` returns 405; missing/wrong bearer token returns 401; hostile
  Origin returns 403;
- audit log has expected records and no raw token/typed text;
- host loopback noVNC endpoint works and is not listening on external
  interfaces.

## 5. Wire agent cells

For each cell, use its own short-lived client token and its own OpenShell
provider credential. Prefer a provider profile so the cell holds only a
resolved placeholder such as `openshell:resolve:env:..._NOCA_DESKTOP_BROKER_TOKEN`,
never a literal secret in `.env` or `config.yaml`.

- Restrict the cell's egress policy to the broker host/port and the resolved
  Python/Hermes binaries (see `hermes/openshell-egress-snippet.yaml`).
- Add the sanitized MCP stanza from `hermes/mcp-config-snippet.yaml`
  (`url: http://<DESKTOP_TAILNET_ADDRESS>:18782/mcp`,
  `Authorization: Bearer ${NOCA_DESKTOP_BROKER_TOKEN}`, `timeout: 140`).
- Install `hermes/noca-desktop-SKILL.md` into the cell's skills directory.
- Restart only the affected cell gateway, confirm the unit is active and one
  gateway process is running, and run the cell's MCP test
  (`hermes mcp test noca_desktop` in Hermes) to confirm all 13 tools.
- Verify direct access from inside the cell to guest controller ports and the
  guest IP is blocked; only the broker health endpoint should answer.

## 6. Test and restore

1. Start in observe-only mode. Ask one cell for `desktop_health`,
   `desktop_list_windows`, and `desktop_screenshot`; while it holds the lease,
   ask another cell for an observation and verify it receives `lease_busy` with
   the holder/retry delay and does not dispatch.
2. For a mutation test, temporarily swap in the full computer token and set
   `BROKER_ALLOW_MUTATIONS=1`, restart the broker, test clicking/typing in a
   disposable editor, confirm the resulting file independently on the guest,
   then restore the observer token and `BROKER_ALLOW_MUTATIONS=0`, restart the
   broker, and confirm `desktop_act` returns `mutation_disabled`.
3. Keep terminal disabled (`BROKER_ENABLE_TERMINAL=0` and no guest `:8002`
   listener) unless explicitly required.

## 7. Rotation and rebuild notes

- Rotate client tokens before expiry: update broker digest/expiry and provider
  credential, restart broker and cell gateway, verify `hermes mcp test`.
- Re-run `gen-controller-certs.sh` to rotate controller tokens/certs; copy
  `guest-bundle/` to the guest and restart controllers/broker; never place raw
  tokens or the CA private key in the guest.
- After rebuilding/re-imaging the VM, delete the dedicated tunnel known_hosts
  file so the tunnel pins the new guest host key, and regenerate/rotate the VNC
  password file.
- Refresh the `clean-base` snapshot after intentional guest changes.
