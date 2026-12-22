# Architecture

## Components

### 1. Disposable guest VM

`guest/cloud-init/user-data.yaml` provisions Ubuntu 24.04 with Xfce, X11,
AT-SPI, TigerVNC, noVNC and a native Google Chrome package. The guest runs
NOCA v0.0.1 standalone HTTPS controllers under the unprivileged `agentdesk`
user:

- `computer_controller` on `:8000` (visual + semantic observation and actions)
- `browser_controller` on `:8001` (persistent Chromium/Chrome over CDP)
- `terminal_controller` optional on `:8002`, disabled by default

`guest/systemd/noca-xvnc.service` runs TigerVNC bound to `127.0.0.1:5901` with
`VncAuth` and a password file. `guest/systemd/noca-novnc.service` bridges
noVNC strictly on guest loopback `127.0.0.1:6080`. There is no direct inbound
guest port exposure to cells.

The guest is snapshotted after hardening (`clean-base`); `snapshot-reset.sh`
returns to that point for disposable tasks.

### 2. Host MCP broker

`broker/server.py` is a Python 3 standard-library MCP server over Streamable
HTTP. It exposes thirteen tools:

- `desktop_health`, `desktop_capabilities`, `desktop_release`
- `desktop_list_roots`, `desktop_list_windows`, `desktop_screenshot`,
  `desktop_a11y_snapshot`, `desktop_a11y_search`
- `desktop_act`, `desktop_browser`, `desktop_terminal_exec`
- `desktop_file_upload`, `desktop_file_download`

The broker holds the guest CA and controller bearer tokens through systemd
`LoadCredential=` files and does not expose them to clients. It rejects
upstream redirects, blocks token forwarding, validates inputs, and writes one
JSONL audit record per call (client id, tool, outcome/error code, browser
operation, filename/direction/size/sha256 for file transfers, never tokens,
typed text, or file contents).

`desktop_capabilities` is lease-free and read-only: it reports broker gates,
configured snapshot name/idle-reset TTL, workspace/limits, terminal health, and
a fixed allowlist of installed package versions. It accepts no client input and
executes no arbitrary command.

#### Bounded workspace file transfer

`desktop_file_upload` and `desktop_file_download` operate only inside the
disposable guest workspace (`/home/agentdesk/work`; configurable on the host)
through an embedded guest-side Python helper run via the NOCA terminal
controller. Both tools are lease-gated and require
`BROKER_ENABLE_TERMINAL=1`; uploads also require `BROKER_ALLOW_MUTATIONS=1`.

- filenames are safe basenames (`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`), never
  paths; traversal, absolute paths, hidden dotfiles, and separators are
  rejected before any guest call;
- content is transferred as base64, bounded by `BROKER_FILE_MAX_BYTES`
  (default 2 MiB raw) and a workspace quota (`BROKER_FILE_QUOTA_BYTES`, default
  64 MiB); quota and free-space checks run before the final write;
- the guest helper opens the workspace and target with `O_NOFOLLOW`/dir-fd
  checks, rejects symlinks and non-regular files, rejects overwrite unless
  `overwrite=true`, writes a new `0600` temp file, `fsync`s, and atomically
  replaces the target;
- uploaded content is untrusted input and is wiped by the next idle snapshot
  reset; shared workspace files are not a confidentiality boundary between
  cells that share `agentdesk`.

#### Exclusive desktop lease

Every screen-touching call must hold the desktop lease:

- default idle TTL: 90 seconds (`BROKER_LEASE_TTL_S`);
- active calls increment an in-flight counter, so a lease never expires while a
  call is in progress;
- `desktop_release` ends the lease early;
- `desktop_health`, `desktop_capabilities`, and `desktop_release` do not
  acquire the lease.

A competing client receives a structured `lease_busy` error with the current
holder and `retry_after_s`; no request is dispatched to NOCA.

Each acquisition increments a lease **epoch**. The broker binds:

- `state_id` values returned by screenshot/accessibility calls to
  `(client_id, lease_epoch)`;
- browser `session_id` values to `(client_id, lease_epoch)`;
- browser tab ownership to `(client_id, lease_epoch, session_id)`.

Using a state/session/tab from another client or an earlier epoch is refused
(`state_not_owned`, `state_stale`, `session_not_owned`, `session_stale`,
`target_not_owned`). The browser tab layer additionally stores verified full
controller IDs for tabs created through `create_new_tab`, normalizes NOCA's
mixed short/full target IDs, filters all returned tab lists, and fails closed
on malformed upstream responses.

#### Policy gates

- `BROKER_ALLOW_MUTATIONS=0` (default): read-only tools work; `desktop_act`,
  mutating browser operations, and `desktop_file_upload` return
  `mutation_disabled`.
- `BROKER_ENABLE_TERMINAL=0` (default): `desktop_terminal_exec` and the
  terminal-backed file tools return `terminal_disabled` regardless of the
  mutation flag.
- The terminal controller port is also omitted from the guest UFW rules and
  controller supervisor unless explicitly enabled.

#### Authentication and audit

`BROKER_ALLOWED_CLIENT_HASHES` accepts comma-separated
`name:sha256_hex[@YYYY-MM-DD]` entries. Tokens are authenticated by SHA-256
digest in constant time; expiry is enforced; raw tokens are never stored in
the broker env file. Non-browser clients do not send `Origin`; an explicit
allowlist (`BROKER_ALLOWED_ORIGINS`) can permit browser origins. `POST /mcp` is
the only MCP method endpoint; `GET /mcp` returns 405 with `Connection: close`.

### 3. Host isolation and display path

`nixos/libvirt-agent-vm.nix` (reference module; replace placeholders) provides:

- a dedicated libvirt bridge (`virbr-noca`) with a `192.168.123.0/24` example
  network (`nixos/noca-isolated-net.xml`);
- an independent nftables table `inet noca_vm_isolation` at priority `-20`
  with scoped DHCP/DNS accepts and drops for RFC1918, CGNAT, loopback,
  link-local, special-use ranges, IPv6, and guest-to-guest traffic;
- an unprivileged `noca-broker` system user with `LoadCredential=` and
  systemd sandboxing;
- a tailnet TCP port (`:18782`) exposed only on `tailscale0` and intended to be
  restricted further by a tailnet ACL;
- an SSH tunnel from host loopback `127.0.0.1:16080` to guest loopback `:6080`
  using a dedicated key, hardcoded SSH options, and a dedicated known_hosts
  file.

`nixos/hyprland-workspace-rules.lua` is an optional window rule that places the
co-pilot browser view on a dedicated workspace with a distinctive border.

### 4. Agent-cell integration

`hermes/mcp-config-snippet.yaml` configures a Hermes cell with a Streamable
HTTP MCP server URL, a bearer token resolved from an OpenShell provider
placeholder, and a 140-second timeout (above the broker's 120-second maximum
action deadline). `hermes/openshell-egress-snippet.yaml` shows the binary-pinned
egress rule to the broker endpoint and nowhere else. `hermes/noca-desktop-SKILL.md`
documents the safe operating loop, trust boundaries, lease behavior, and error
codes for an agent.

The intended provider pattern is:

1. each cell gets its own short-lived client token digest in the broker and its
   own OpenShell provider credential;
2. the cell sees only a resolved placeholder such as
   `openshell:resolve:env:..._NOCA_DESKTOP_BROKER_TOKEN`, never a raw token;
3. the cell's Egress policy allows only the broker host/port and only the
   resolved Python/Hermes binaries used by the MCP client.

## Controller credential split

`guest/scripts/gen-controller-certs.sh` creates:

- a local CA and SAN server certificate for the guest (`ca.pem`,
  `server-cert.pem`, `server-key.pem`; CA private key stays host-only in
  `ca-private/`);
- host-only raw tokens: `computer-observe.token`, `computer-full.token`,
  `browser.token`, `terminal.token`;
- guest-side `sha256-v1` verifier files:
  - `computer-tokens` with separate scoped lines for observer
    (`computer.observe.*`, `computer.debug`) and full action
    (`+ computer.act.*`);
  - `browser-token` with a dedicated browser verifier line (separate file so a
    browser credential cannot be misused as a computer action credential);
  - `terminal-token` for the optional terminal controller.

The broker normally loads `computer-observe.token` as `computer.token` and
`browser.token` as `browser.token` through `LoadCredential=`. Promoting a
deployment to mutation testing temporarily substitutes `computer-full.token`.
