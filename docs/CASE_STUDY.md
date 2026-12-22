# Case Study: Many Agent Cells, One Disposable Desktop VM, Zero Collisions

## The problem

Two or more agent cells need to observe and operate the same X11 desktop from
time to time. Giving every cell a full VM is expensive and operationally noisy;
letting cells talk directly to one set of desktop controllers creates races:

- one cell captures a screenshot while another cell changes focus;
- a stale `state_id` is replayed after control has passed to another cell;
- one cell switches to or closes another cell's browser tab;
- a cell that receives a `lease_busy`-like error retries blindly and corrupts a
  batch.

The reference architecture moves those collision rules into a small broker in
front of NOCA's standalone HTTPS controllers, and isolates the desktop itself in
a disposable KVM guest.

## Design in one page

1. **Disposable VM:** Ubuntu 24.04 + Xfce X11 + NOCA v0.0.1 standalone
   controllers + native Chrome, behind a dedicated libvirt bridge and nftables
   isolation rules. A `clean-base` snapshot restores the desktop in seconds.
2. **Narrow broker:** an unprivileged host MCP broker exposes thirteen tools, including lease-free capabilities discovery and bounded workspace file transfer. Cells
   talk only to `:18782/mcp`; they never see guest TLS keys, controller tokens,
   SSH, or VNC credentials.
3. **Lease + epoch:** every screen-touching call takes/renews an exclusive 90s
   idle lease (never expiring in flight; explicit `desktop_release`). Each
   acquisition increments an epoch bound to returned `state_id`, browser
   `session_id`, and browser tabs. Competing cells get a structured
   `lease_busy` error with holder and retry delay without dispatch.
4. **Least privilege by default:** observer/full-action/browser/terminal
   credentials are split; mutations and terminal stay disabled by default;
   audit records are structured and omit tokens and typed screen text.
5. **Human view:** a host-loopback-only, password-protected noVNC view is
   reachable through an SSH tunnel on a dedicated desktop workspace so the
   operator can watch, log in, handle 2FA, or take over.

## Observed reference run (anonymized)

In the reference deployment, two cells shared one VM. The exact prompts and
screenshots are omitted here because they contained private chat content; the
observable behavior was:

### Observe-only contention

- **Cell A** called `desktop_health`, then `desktop_list_windows`, then
  `desktop_screenshot`, and described the live 1920×1080 Xfce desktop including
  window titles and visible screen contents. It then called `desktop_release`.
- **Cell B** started while Cell A held the lease. Its `desktop_health` reported
  the broker lease holder as Cell A and showed `allow_mutations=false` and
  `terminal` disabled. Its `desktop_list_windows` returned:

  ```json
  {
    "error": {"code": "lease_busy", "details": {"holder": "cell-a", "retry_after_s": 43.8}}
  }
  ```

  Cell B did not retry and did not modify the desktop. Its `desktop_release`
  returned `lease_not_held`.
- After Cell A released (or its idle lease expired), Cell B could take over on
  a fresh observation/epoch.

### Mutation test

With mutations temporarily enabled (`BROKER_ALLOW_MUTATIONS=1`, full computer
token, terminal still off), each cell was asked to type a distinct random line
into its own editor window:

- Cell A clicked inside its own nano/xterm window, typed its line, saved with
  `Ctrl+O`/`Enter`, took a fresh screenshot, and released the lease.
- Cell B did the same in its own editor window on a later turn.
- An independent guest file read confirmed both exact lines. No cross-cell
  window focus collision, no wrong tab, and no stale state was accepted.

These are observations from a private deployment, not a benchmark; the
public repository tests cover the deterministic broker invariants using a mock
NOCA controller.

## What made the demo safe

- The broker refused a second cell before **dispatching** anything to NOCA.
- Lease epochs made old screenshots/sessions fail closed instead of becoming
  cross-cell credentials.
- Browser tab ownership was enforced with verified full IDs and filtered tab
  lists, not just agent instructions.
- The guest ran with the bootstrap sudo rule removed and the CA private key kept
  host-side; the broker ran under a dedicated unprivileged systemd user with
  `LoadCredential=`.
- The noVNC view bound only to host loopback behind an SSH tunnel and required
  VncAuth.

## What to improve next

- **Multiple VMs / per-client routing:** route different clients to separate VM
  profiles (and use a dedicated VM for multi-user/group cells).
- **Bridge-family guest-to-guest isolation:** verify/enable `br_netfilter` or a
  bridge-family hook before putting a second VM on the same bridge.
- **Per-cell browser profiles:** the current VM shares one persistent Chrome
  profile; snapshot reset is the hygiene boundary for now.
- **Token/credential lifecycle automation:** simplify rotation of client
  digests, controller verifiers, certificates, and VNC passwords.
- **Upstream NOCA fixes:** canonical full tab IDs, exact-match tab operations,
  real `current_target_id`, safe Chromium defaults, and complete session tab
  cleanup. See `docs/UPSTREAM_NOTES.md`.
