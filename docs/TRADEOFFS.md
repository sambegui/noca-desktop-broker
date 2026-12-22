# Design Tradeoffs and Limitations

## One shared VM with a broker lease vs one VM per cell

**Chosen for v1:** one disposable desktop VM shared by multiple trusted cells,
with an exclusive lease and epoch-scoped ownership.

- **Pros:** low RAM/disk cost; one desktop for human oversight and shared
  logins/2FA; one place to reset with a snapshot; simple ops.
- **Cons:** guest screen, clipboard, browser profile, and filesystem are shared
  across cells; the lease prevents concurrent collisions but does not isolate
  persistent data between cells. Untrusted or multi-user groups should use a
  dedicated VM, not the shared personal VM.
- **Upgrade path:** per-client routing to separate VM profiles (v2) and a
  dedicated VM per security boundary.

## Shared persistent browser profile

NOCA's browser controller is built around a persistent shared-CDP browser, not
per-cell profiles. The broker isolates tabs by session/epoch and hides other
sessions' tab lists, but cookies and storage remain shared in the VM profile.
Snapshot reset is the intended hygiene boundary between unrelated tasks.

## Broker in front of NOCA vs direct controller access

**Chosen:** cells talk only to the host MCP broker; they never receive guest
TLS keys, controller tokens, SSH, or VNC credentials.

- **Pros:** narrow network surface; central policy/audit/lease enforcement; no
  secrets in cell config; can rotate controller credentials without rebuilding
  cells.
- **Cons:** the broker is a single trust-enforcement point and must be
  maintained/audited carefully; cell-to-broker transport may be plain HTTP on a
  private WireGuard/tailnet link rather than application TLS.
- **Mitigation:** bind loopback by default, expose only the broker port on the
  tailnet interface, restrict tailnet ACLs to the intended cell host, use
  per-cell digest tokens with expiry, and keep the broker unprivileged with
  `LoadCredential`.

## Loopback noVNC + SSH tunnel vs direct remote display

**Chosen:** host `127.0.0.1:16080` -> SSH tunnel -> guest loopback websockify
`:6080` -> TigerVNC `VncAuth` password.

- **Pros:** noVNC/VNC never listens on an external interface; the host user can
  watch and take over in a browser on a dedicated workspace.
- **Cons:** host-user processes are trusted (they can read the VNC password file
  or reuse the tunnel); an SSH tunnel is one more moving part; the guest host
  key must be rotated in the dedicated known_hosts file after VM rebuild.

## Separate observer, full-action, browser, and terminal credentials

**Chosen:** split `sha256-v1` verifier files and host-side tokens instead of one
shared token.

- **Pros:** observe-only mode is enforced at the guest with a narrowly scoped
  observer token; enabling mutations requires temporarily swapping in the full
  token; browser and terminal credentials remain separate; a browser credential
  cannot silently grant computer action scopes.
- **Cons:** more files and rotation steps; an administrator must keep the guest
  verifier files and host raw-token files aligned; misconfiguring
  `NOCA_BROWSER_AUTH_TOKEN_FILE` can accidentally grant computer scopes, so the
  install script fails closed and the broker keeps tokens per service.

## Safe Chromium launcher

NOCA v0.0.1's upstream launcher uses `--no-sandbox`,
`--disable-features=NetworkServiceSandbox`, and `--remote-allow-origins=*`.
This project ships a launcher that omits those flags and verifies that
browser_controller still works over CDP. If you use a different browser build
or a newer NOCA release, re-verify controller compatibility.

## Terminal controller disabled by default

`:8002` is omitted from firewall rules and the supervisor unless explicitly
enabled. The broker also refuses `desktop_terminal_exec` when
`BROKER_ENABLE_TERMINAL=0` (checked before the mutation gate). This is a
deliberate least-privilege default, not a claim that terminal execution is
never useful.

## Isolation strength and `br_netfilter`

The nftables table drops guest traffic to RFC1918/CGNAT/loopback/link-local,
special-use ranges, IPv6, and tailnet interfaces. It also includes a
same-bridge drop rule, but a bridge-family same-bridge drop requires host
`br_netfilter`/bridge-family hook verification; v1 only runs one VM on the
bridge. **Before adding a second VM on the same bridge, verify/enable
bridge-family filtering or use a separate bridge per security boundary.**

## Host QEMU privilege

The reference NixOS module leaves libvirt's QEMU run-as-root setting at its
host default so existing VM tooling keeps working. A QEMU hypervisor escape
would therefore reach host root; treat the VM image and host as security
boundaries and review `runAsRoot`/`qemu` user options for your host.

## Deliberately not covered

- Multi-user/group cell with a dedicated VM and per-client VM routing (v2)
- Per-cell persistent browser profiles inside the shared VM
- Automatic secret storage/rotation service; tokens and credentials are managed
  by the operator/OpenShell provider store
- Full production-grade IdP/OIDC on the broker
- Windows/macOS host modules; this reference targets Linux/KVM and NixOS examples
