# Upstream NOCA v0.0.1 Observations

These observations came from reading NVIDIA/NOCA v0.0.1 controller source and
from live testing the standalone HTTPS controllers in a disposable Ubuntu VM.
They are candidates for upstream issue reports or pull requests; re-check
against the current upstream revision before filing. This project is independent
and not affiliated with NVIDIA.

## 1. Browser tab target-ID contract is inconsistent and `close_tab` matches by substring

- `get_current_state` serializes `tabs[]` entries with **4-character
  `target_id` suffixes** (for example `A1B2`) and returns
  `current_target_id: null` in v0.0.1.
- `create_new_tab` returns a **full 32-character target ID** and its `all_tabs`
  list contains full target IDs.
- `switch_tab` accepts either a suffix or a full ID and returns the full ID.
- `close_tab` resolves a requested target using substring matching
  (`target_id in tab.target_id` / equality) and iterates through available tabs
  without breaking at the first match; the response `closed_tab.target_id`
  echoes the requested input rather than necessarily proving the resolved full
  ID.

**Risk:** a short suffix can match inside another tab's 32-character ID
(roughly 1/65536 per pair for a 4-hex suffix), causing a client that trusts a
suffix to switch to or close the wrong tab. The inconsistent short/full-ID
representation also makes client-side ownership enforcement fragile.

**Suggested upstream direction:** return the same canonical full target IDs in
`get_current_state`/`all_tabs`/switch/close responses, document exact-match
semantics, and require exact target-ID equality for `switch_tab`/`close_tab`.

**Reference implementation mitigation:** the broker normalizes target IDs to a
canonical suffix, stores verified full IDs for tabs created via
`create_new_tab`, sends full IDs for switch/close, rejects unresolved
suffix-only targets, verifies responses, and fails closed on mismatches.

## 2. `current_target_id` is null in `get_current_state`

In v0.0.1, `browser_controller` computes:

```python
agent_focus = getattr(browser, "agent_focus", None)
current_target_id = agent_focus.target_id if agent_focus else None
```

The browser session exposes the active target via a different attribute
(`agent_focus_target_id` or equivalent), so the field is `None` in live
responses. Clients cannot tell which tab is the active target from the
documented state envelope.

**Suggested upstream direction:** populate `current_target_id` with the actual
active target ID (and keep the IDs consistent with item 1).

**Reference implementation mitigation:** the broker identifies a session's own
current tab from the session's `result.url` plus tab entries, claims only a sole
unowned matching suffix, and never trusts `current_target_id` as proof of
ownership.

## 3. Default persistent Chromium launcher uses weak sandbox/CDP flags

`controllers/browser_controller/launch-persistent-chromium.sh` (v0.0.1) starts
Chromium with flags including `--no-sandbox`,
`--disable-features=NetworkServiceSandbox`, and `--remote-allow-origins=*` on a
local CDP port. This weakens renderer containment and permits cross-origin
browser WebSocket clients to connect to the CDP endpoint.

**Suggested upstream direction:** default to sandbox-enabled Chromium without
`--remote-allow-origins=*`, and make any relaxation explicit opt-in for
debugging.

**Reference implementation mitigation:** `guest/systemd/launch-chromium-safe.sh`
omits those flags and is selected via `BROWSER_CDP_LAUNCHER`; browser_controller
was verified to connect and navigate with the safer launcher.

## 4. Session cleanup leaves orphan tabs in shared-CDP mode

When a browser session changes its active target (for example by creating or
switching tabs), NOCA's cleanup closes only the current `session_target_id`.
Earlier tabs allocated for the same session remain in the shared browser
profile. In the reference deployment, tabs persisted after session cleanup when
the session target was changed or closed separately.

**Suggested upstream direction:** track all target IDs allocated to a browser
session and close all session-owned targets on `session_cleanup` (or document a
strict one-tab-per-session lifecycle and close the old tab on replacement).

**Reference implementation mitigation:** clients are told to call
`desktop_browser session_cleanup`; snapshot reset is the eventual hygiene
boundary. The broker's ownership map is per session/epoch and never assumes
orphan tabs are owned by a future session.

## 5. Verifier-file scoping can cross-grant scopes if files are shared

NOCA's generic HTTP auth middleware loads each non-empty line from the token
file and compares it; `computer_controller` parses tab-separated `sha256-v1`
lines with scopes. A single unscoped verifier line (e.g. a browser verifier)
can therefore mean different scope grants depending on which controller loads
it. Sharing one verifier bundle between browser and computer controllers risks
accidentally granting computer action scopes to a browser credential.

**Suggested upstream direction:** document per-service verifier files and the
exact scope semantics prominently in deployment/auth docs, and consider
rejecting unscoped lines or requiring scope fields for controllers that support
scoped auth.

**Reference implementation mitigation:** `gen-controller-certs.sh` emits
separate `computer-tokens`, `browser-token`, and `terminal-token` files;
`install-noca-controllers.sh` fails closed if `computer-tokens` or
`browser-token` is missing; `verify-guest.sh` checks that an observe token gets
HTTP 403 on `POST /actions`.

## 6. Documentation/example gaps

- No explicit warning in the browser launcher/example about the security impact
  of `--no-sandbox` and `--remote-allow-origins=*`.
- Limited guidance on `browser_use` shared-CDP target semantics (short vs full
  IDs; tab allocation per session; cleanup ownership).
- Per-service verifier separation and minimal-scope examples should be called
  out in the controller setup docs.

All code references are from the NVIDIA/NOCA `v0.0.1` release; check upstream
paths and behavior before reporting.
