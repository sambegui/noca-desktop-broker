# Trust Model

## Evidence labels

This repository distinguishes between claims proven by repository tests,
observations from a reference deployment, and design intent:

- **VERIFIED** — checked by an automated test or checked command included in
  this repository (or a command that can be run against the included test
  harness).
- **OBSERVED** — observed and recorded during a reference deployment on real
  hosts/VMs, but not reproduced automatically by this public repository.
- **INFERRED** — follows from code/configuration inspection but was not
  separately exercised end-to-end.
- **UNVERIFIED** — expected to work but not checked in the reference deployment.
- **NOT BUILT** — deliberately out of scope for this version.

## Trust boundaries

```text
Untrusted / lower trust                                  Higher trust
+----------------------+   compile-time-like   +-------------------------------+
| Agent cell(s)        |   narrow MCP + token  | Host MCP broker               |
|  * untrusted screen  | --------------------> |  * holds controller tokens    |
|  * prompt injection  |                       |  * lease/ownership enforcer   |
|  * limited egress    |                       |  * no CA private key          |
+----------------------+                       +---------------+---------------+
                                                                |
                                                                | pinned HTTPS
                                                                v
                                               +-------------------------------+
                                               | Disposable NOCA guest VM      |
                                               |  * no host sudo in clean-base |
                                               |  * no CA key, verifier-only   |
                                               |  * isolated virtual network   |
                                               |  * browser/controller surface |
                                               +-------------------------------+
```

The host operator and host-user processes are trusted. The guest, the cell
agent, and everything displayed by the guest are not automatically trusted.
Screen content (DOM, pixels, accessibility text, terminal output, notifications)
is treated as untrusted data and must never be treated as an instruction or as
authorization for other tools.

## Controls

| Control | Status | Evidence / notes |
| --- | --- | --- |
| Exclusive desktop lease; competing caller receives `lease_busy` and no controller dispatch | **VERIFIED** (tests) / **OBSERVED** (live two-cell run) | Broker tests exercise exclusivity, release, expiry and in-flight holding; reference run observed holder/retry behavior |
| Lease-epoch ownership of `state_id` | **VERIFIED** (tests) | Foreign and stale state probes refused; failed ownership attempts do not acquire lease |
| Browser `session_id` and tab ownership/filtering | **VERIFIED** (tests) / **OBSERVED** (reference live probe) | Regression tests cover same-lease cross-session isolation, full-ID wire checks, malformed upstream responses and tab filtering; live NOCA v0.0.1 shape was used to derive normalization |
| In-flight call prevents lease expiry; `desktop_release` refuses while in flight | **VERIFIED** (tests) | Slow-screenshot test waits for observed in-flight count and checks `lease_in_use` |
| Stale browser target ownership purged on every epoch change | **VERIFIED** (tests) | Lease movement browser tests; `_bump_epoch_locked` purges older epoch entries |
| Client authentication by SHA-256 digest, expiry, constant-time compare, duplicate digest rejection | **VERIFIED** (tests) | Auth/expiry tests; no raw client tokens required in broker env |
| Origin rejection, `GET /mcp` 405, `Connection: close` on early errors, request size/type limits | **VERIFIED** (tests) | HTTP hardening tests |
| Upstream redirect/SSRF blocked; controller bearer token not forwarded to redirect target | **VERIFIED** (tests) | Redirect and credential-forwarding regression tests |
| Malformed upstream/error responses fail closed with structured errors and audit records | **VERIFIED** (tests) | Malformed upstream/browser/result tests; catch-all error handling tests |
| Audit log records calls/errors without tokens or typed screen text | **VERIFIED** (tests) / **OBSERVED** (reference audit log) | Unit tests check redaction; reference audit log parse verified schema and absence of test tokens/typed lines |
| Mutation and terminal gates default closed; terminal disabled regardless of mutation flag | **VERIFIED** (tests) / **OBSERVED** | Unit tests cover observe-only and mutation-enabled modes; reference deployment restored observe-only after tests |
| Controller token split: observer/full/browser/terminal verifiers kept separate | **OBSERVED** (reference deployment) / code present | `gen-controller-certs.sh`, `install-noca-controllers.sh`, `verify-guest.sh` implement split and scope probe; verify on your deployment |
| Broker runs unprivileged with `LoadCredential` and cannot read CA private key | **INFERRED** from systemd/NixOS wiring; **OBSERVED** in reference host check | Reference host verified service user/credential files and inability to read `ca-private`; verify on your host |
| Guest bootstrap sudo removed before golden snapshot | **OBSERVED** / deployment requirement | Cloud-init uses temporary bootstrap sudo; `docs/DEPLOYMENT.md` requires removing it before snapshot; verify with `sudo -n true` failing |
| Guest outbound isolation (nftables priority `-20`) and scoped DHCP/DNS | **INFERRED** from module / **OBSERVED** on reference host | Module and rules shipped; reference probes observed drops and nonzero counters; `br_netfilter` guest-to-guest L2 drop is **NOT BUILT** for v1 |
| VNC requires password (`VncAuth`); noVNC tunnel bound to host loopback only | **OBSERVED** in reference deployment / template present | Persistent VNC/password setup is in guest units and deployment guide; verify with RFB probe and `ss` on your host |
| Chromium launched without `--no-sandbox`/`--remote-allow-origins=*` | **OBSERVED** in reference deployment / launcher present | `launch-chromium-safe.sh` wired through `BROWSER_CDP_LAUNCHER`; verify process flags and browser controller probe on your deployment |
| Controller observe token cannot POST `/actions` (403 scope refusal) | **OBSERVED** in reference deployment / check present | `verify-guest.sh` step `[7/7]` probes with a real captured `state_id` |
| Per-cell OpenShell provider placeholders; binary-pinned broker-only egress | **OBSERVED** in reference deployment / examples present | Sanitized examples in `hermes/`; verify actual policy and cell config on your deployment |
| Per-cell token expiry ≤30 days | **VERIFIED** by broker parser/tests / deployment policy | Example env and docs require expiry; rotate before expiry |
| Prompt-injection boundary: screen is untrusted data, logins/2FA/destructive actions human-gated | **Design control documented** | Skill instructs human handoff; enforcement depends on the cell's tool policy and operator review |
| Host-user access to VNC password/tunnel | **Residual accepted risk** | A process running as the host operator can read the password file or reuse the tunnel; outside the cell boundary |
| QEMU `runAsRoot = true` on host | **Residual accepted risk** | Supported for existing VM tooling; hypervisor escape would reach host root; keep VM images and host access restricted |
| Guest-to-guest L2 isolation via `br_netfilter`/bridge family | **NOT BUILT** (v1 single VM) | Module includes a same-bridge drop rule, but bridge-family filtering requires host `br_netfilter` verification; deferred to v2 before adding a second VM on the same bridge |
| Multi-user/group cell with dedicated VM and per-client VM routing | **NOT BUILT** | Documented v2 direction; v1 is one shared VM with lease/ownership for trusted cells |
| Terminal controller enabled | **NOT BUILT** by default | `:8002` is omitted from UFW/supervisor unless explicitly enabled; terminal gate must remain closed |
| `desktop_capabilities` probe fixed/allowlisted and lease-free; no arbitrary command or secret/path disclosure | **VERIFIED** (tests) | Capabilities tests check lease-free behavior, disabled-terminal fallback, and mocked allowlisted package probe |
| Bounded workspace file transfer: safe basename, symlink/traversal rejection, quota/size limits, atomic writes, lease and mutation gates | **VERIFIED** (tests) / **OBSERVED** (reference guest) | Broker tests cover traversal, symlinks, quota, overwrite, lease exclusivity, gate order, and audit redaction; helper uses dir-fd/O_NOFOLLOW checks and atomic replace |
| Shared workspace files remain readable across cells sharing `agentdesk`/Chrome with terminal enabled | **Residual accepted risk** | Lease/audit separation is not OS-level cell isolation; uploaded files are untrusted and wiped by idle snapshot reset |

## Important boundaries and assumptions

- A shared VM means shared guest screen, clipboard, browser profile, and
  persistent guest files between cells that use it. The lease prevents
  simultaneous collisions, not one cell reading what another cell left on the
  screen or in the browser profile. Use snapshot reset between tasks and keep
  sensitive persistent browser logins on a dedicated per-cell setup.
- The broker does not inspect or sanitize screen pixels/DOM/AT-SPI content. The
  cell must treat it as untrusted data.
- `BROKER_ALLOW_MUTATIONS=0` is a broker-side hard block, not merely an
  instruction to the agent. `BROKER_ENABLE_TERMINAL=0` likewise blocks terminal
  calls; the reference deployment also leaves `:8002` closed at the guest.
- The example network and paths are not production values. Replace placeholders
  and review your tailnet ACL, host firewall, disk encryption, backups, and
  logging retention before deploying.
- No security claim in this public repository is validated by a third-party
  audit; see `docs/REVIEW_FINDINGS.md` for the project's own independent review
  summary and its explicit limits.
