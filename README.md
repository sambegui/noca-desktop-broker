# NOCA Desktop Broker

A small, zero-dependency reference implementation for sharing one disposable
**NVIDIA Labs Open Computer Agent (NOCA) v0.0.1** X11 desktop VM between
multiple agent cells without collisions.

The repository contains:

- a host-side **Streamable HTTP MCP broker** in Python 3 (standard library only),
  with an exclusive desktop lease, lease-epoch ownership of observations and
  browser sessions/tabs, per-client SHA-256 bearer tokens, mutation/terminal
  gates, lease-free `desktop_capabilities`, bounded workspace file
  upload/download, and a structured audit log;
- **guest provisioning and hardening scripts** for a disposable Ubuntu 24.04
  X11 (Xfce) KVM VM running NOCA's standalone HTTPS controllers;
- **NixOS, libvirt/nftables and Hyprland reference examples** for isolating the
  guest network and exposing a loopback-only, password-protected noVNC view;
- **Hermes / OpenShell integration examples** (MCP client stanza, provider/egress
  snippets, and a skill document); and
- documentation of the threat model, tradeoffs, independent review findings, and
  upstream NOCA API/security observations.

> This is an independent downstream project, not an official NVIDIA release.
> See [`NOTICE`](NOTICE) for upstream attribution and third-party naming.

## Why this exists

A full desktop agent needs observation and input primitives that are often
missing from headless tool sandboxes. Running multiple agents against one GUI
desktop is useful for sharing human logins, 2FA prompts and live oversight, but
naive sharing creates races: two agents can type into each other's windows, act
on stale screenshots, switch or close each other's browser tabs, or collide on
the same X11 focus.

This reference architecture isolates the risky desktop in a dedicated KVM guest
and puts a narrow broker in front of it:

- the broker takes an **exclusive lease** before touching the screen (default
  90s idle TTL; never expires while a call is in flight; explicit
  `desktop_release`);
- the lease **epoch** is part of every `state_id` and browser `session_id`/
  tab ownership record, so a screenshot taken by one cell cannot be replayed
  after another cell has held the desktop;
- competing cells receive a deterministic `lease_busy` error (holder and
  retry delay) without dispatching anything to the guest;
- clients never receive guest TLS keys or controller tokens — they talk only
  to the broker, which holds controller credentials via systemd
  `LoadCredential=`; and
- screen content is treated as untrusted data, with human gates for logins,
  2FA and irreversible actions.

## Topology

```text
                   +-----------------------------------------------+
                   | Disposable Ubuntu 24.04 X11 guest VM          |
                   |  Xfce + AT-SPI + native Chrome                |
                   |  NOCA v0.0.1 standalone controllers (:8000    |
                   |  computer, :8001 browser; :8002 off by default)|
                   |  TigerVNC/noVNC on loopback only              |
                   +----------------------^------------------------+
                                          | HTTPS, pinned local CA,
                                          | scoped sha256-v1 verifiers
                   +----------------------+------------------------+
                   | Host MCP broker (Python 3 stdlib)             |
                   |  exclusive lease + epoch ownership            |
                   |  per-client SHA-256 auth + audit JSONL        |
                   |  mutation/terminal gates, fail-closed         |
                   |  noVNC view via SSH tunnel to host loopback   |
                   +----------------------^------------------------+
                                          | narrow tailnet endpoint
                                          | (:18782/mcp), no guest ports
                   +----------------------+------------------------+
                   | Agent cells (e.g. Hermes/OpenShell)           |
                   |  hold only ${NOCA_DESKTOP_BROKER_TOKEN}       |
                   +-----------------------------------------------+
```

The host module (`nixos/libvirt-agent-vm.nix`) includes an order-independent
nftables isolation table at priority `-20`, a dedicated libvirt network
(`nixos/noca-isolated-net.xml`), an unprivileged broker user with
`LoadCredential=`, and a hardened SSH tunnel for the noVNC view. The guest
scripts and units harden Ubuntu, verify NOCA's signed controller release, split
controller verifiers by service, revoke bootstrap sudo before snapshotting, and
launch Chromium without upstream's `--no-sandbox`/`--remote-allow-origins=*`
flags.

## Repository layout

- `broker/server.py` — MCP broker + NOCA HTTPS client (Python 3 stdlib only).
- `broker/tests/test_broker.py` — end-to-end security and lease/ownership tests
  against a mock NOCA controller.
- `broker/broker.env.example` — environment template (no live secrets).
- `broker/noca-desktop-broker.service` — hardened non-NixOS systemd unit example.
- `guest/cloud-init/user-data.yaml` — Ubuntu cloud-init template (replace SSH key).
- `guest/scripts/` — VM creation (`create-vm.sh`), snapshot reset, controller
  certificate/verifier generation, signed NOCA controller installation, and
  layered `verify-guest.sh` checks.
- `guest/systemd/` — Xfce/TigerVNC, loopback noVNC, controller supervisor, and
  the sandbox-preserving Chromium launcher.
- `nixos/libvirt-agent-vm.nix` — reference NixOS module (replace placeholders).
- `nixos/noca-isolated-net.xml` — example isolated libvirt network.
- `nixos/hyprland-workspace-rules.lua` — optional Hyprland window rule for a
  dedicated co-pilot workspace.
- `ops/` — optional operational helpers (`noca-status`, `noca-vnc`,
  `noca-reset`, `noca-mutations`, `noca-audit`, `noca-marker`, `noca-editor`)
  with environment overrides and no live secrets.
- `hermes/mcp-config-snippet.yaml`, `hermes/openshell-egress-snippet.yaml`,
  `hermes/noca-desktop-SKILL.md` — sanitized client/provider/skill examples.
- `docs/ARCHITECTURE.md` — protocol and design details.
- `docs/TRUST_MODEL.md` — controls, evidence labels, and threat boundaries.
- `docs/TRADEOFFS.md` — design tradeoffs and known limitations.
- `docs/DEPLOYMENT.md` — generic deployment checklist with placeholders.
- `docs/REVIEW_FINDINGS.md` — independent security/code-quality review summary.
- `docs/UPSTREAM_NOTES.md` — concrete NOCA v0.0.1 observations and upstream
  follow-up candidates.
- `docs/CASE_STUDY.md` — the "many cells, one disposable desktop VM" story.

## Quick checks

```bash
# Broker tests: should pass 17/17 with no external services (mock controller).
python3 -m unittest discover -s broker/tests -v

# Shell syntax check for the guest helpers.
bash -n guest/scripts/*.sh guest/systemd/*.sh
```

The broker tests exercise lease exclusivity/expiry/in-flight protection,
per-epoch `state_id`/browser-session/tab ownership, full-ID normalization,
scope/mutation/terminal gates, auth/expiry/Origin handling, redirect/SSRF
rejection, malformed upstream fail-closed behavior, and audit redaction. See
`docs/REVIEW_FINDINGS.md` for the review history and evidence labels.

## Using it in a real deployment

Read `docs/DEPLOYMENT.md` before changing a live host. In short:

1. Create the dedicated libvirt network and NixOS host module; use placeholders
   in this repository as a starting point and adjust IPs, user names, and tailnet
   ACLs for your environment.
2. Build the guest, install the signed NOCA v0.0.1 controllers, install the
   systemd units, generate split verifiers (`computer-tokens`, `browser-token`,
   `terminal-token`) and keep raw tokens/CA private keys host-side.
3. Revoke bootstrap guest sudo, take a `clean-base` snapshot, and verify the
   guest with `guest/scripts/verify-guest.sh`.
4. Mint per-cell client tokens (SHA-256 digests with ≤30-day expiry), configure
   the broker and each cell's MCP server/provider credential, and restart only
   the affected cell gateway.
5. Leave `BROKER_ALLOW_MUTATIONS=0` and `BROKER_ENABLE_TERMINAL=0` by default;
   enable mutations only for explicit tests and restore observe-only afterward.

## Observed reference behavior

In the reference two-cell deployment (anonymized), the first cell acquired the
lease, captured a live 1920×1080 screenshot, and described the VM screen. The
second cell queried health and `desktop_list_windows` while the lease was held
and received `lease_busy` with the holder name and remaining retry delay; it
stopped without dispatching, and its `desktop_release` returned
`lease_not_held`. A subsequent mutation test typed a distinct random line into
each cell's own editor window and confirmed both files by an independent guest
read. See `docs/CASE_STUDY.md` for the full story and `docs/TRUST_MODEL.md` for
what was verified by tests versus observed in that deployment.

## Upstream references

- NVIDIA/NOCA: <https://github.com/NVIDIA/NOCA> (NOCA `v0.0.1`, Apache-2.0)
- NOCA paper: <https://arxiv.org/abs/2612.29645>
- Hermes Agent: <https://github.com/NousResearch/hermes-agent>
- NVIDIA OpenShell: <https://github.com/NVIDIA/OpenShell>
- Hermes/OpenShell integration examples are provided as deployment examples;
  verify version-specific config keys in your own deployment.

See `docs/UPSTREAM_NOTES.md` for concrete NOCA v0.0.1 tab-ID, browser-focus,
browser-sandbox launch, and verifier-scoping observations that may be worth
upstream issue reports or pull requests.

## License and attribution

This project is licensed under the Apache License, Version 2.0 (`LICENSE`).
See `NOTICE` for NVIDIA/NOCA attribution, trademark non-endorsement, and the
statement that no NVIDIA binaries are redistributed. All hostnames, IPs, agent
names, tokens, screenshots, and personal identifiers in this public repository
have been replaced with placeholders or generic test labels; do not add live
secrets or private deployment details to commits.
