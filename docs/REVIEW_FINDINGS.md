# Independent Review Findings and Final States

Reviewed 2026-12-22 against the reference implementation (broker, guest
hardening, host module, and Hermes/OpenShell examples). Two read-only reviewers
ran independently: a security review and a code-quality/QA review. Findings were
then re-reviewed after fixes. Final states are:

- **Fixed** — code/config changed and covered by tests or observed checks.
- **Fixed (doc)** — documentation/example corrected.
- **Partially fixed** — major risk fixed; low-risk follow-up explicitly noted.
- **Deferred (v2)** — accepted for the single-VM v1 scope and recorded.

All live observations below are anonymized and came from the reference
deployment, not from the automated mock tests.

## Security review

| ID | Severity | Finding | Final state and evidence |
| --- | --- | --- | --- |
| S1 | High | Cross-cell browser tab leak/hijack through the shared Chromium tab namespace (`get_current_state` listed all tabs; `switch_tab`/`close_tab` accepted any target). | **Fixed.** Broker binds tab suffixes and verified full controller IDs to `(client_id, lease_epoch, session_id)`, filters every tab list (`tabs`, `all_tabs`, `available_tabs`, `remaining_tabs`), rejects foreign/partial targets, and refuses unresolved suffix-only targets for switch/close. Regression tests: `test_browser_tab_ownership_and_filtering`, `test_state_and_session_ownership_across_cells_and_lease_moves`. |
| S2 | High/Medium | Guest Chromium launched with `--no-sandbox`, `--disable-features=NetworkServiceSandbox`, and `--remote-allow-origins=*`. | **Fixed.** `guest/systemd/launch-chromium-safe.sh` omits those flags; `run-noca-controllers.sh` selects it through `BROWSER_CDP_LAUNCHER`. Reference deployment verified Chrome main process lacked those flags and the browser controller connected over CDP. |
| S3 | Medium | Unauthenticated loopback noVNC/VNC tunnel; tunnel SSH used personal config/known_hosts without pinning options. | **Fixed.** TigerVNC requires `VncAuth` with a host-held password; guest `noca-novnc` and host tunnel are loopback-only. The tunnel uses `-F /dev/null`, `IdentitiesOnly=yes`, `BatchMode=yes`, `PasswordAuthentication=no`, `ForwardAgent=no`, and a dedicated known_hosts file. **Residual accepted:** a process running as the host user can read the password file or reuse the tunnel; it is treated as host-trusted. |
| S4 | Medium | Uncaught broker exceptions could drop the socket without a JSON-RPC response or audit line; unvalidated `artifact_id`; audit write failures could fail calls. | **Fixed.** Token/request/upstream/artifact validation raises structured `BrokerError`; catch-alls return safe errors; audit writes are non-fatal. Tests cover malformed upstream/input and audit failure behavior. |
| S5 | Low/Medium | Failed validation/ownership calls acquired and held the desktop lease for the TTL. | **Fixed.** Argument validation and ownership checks run before `_acquire_lease`; invalid/foreign/stale calls return without taking the lease. Test: `test_failed_unauthorized_calls_do_not_acquire_lease`. |
| S6 | Low | nftables input DNS/DHCP accepts were not destination-scoped; special-use IPv4 ranges missing; guest-to-guest L2 drop depends on `br_netfilter`. | **Fixed in v1 / deferred for v2.** DNS/DHCP accepts are scoped to the example guest subnet/gateway; special-use ranges (`0.0.0.0/8`, `192.0.0.0/24`, `198.18.0.0/15`, `224.0.0.0/4`, `240.0.0.0/4`) added. `br_netfilter`/bridge-family guest-to-guest filtering is **NOT BUILT**; v1 carries only one VM on the bridge. Verify/enable before adding a second VM. |
| S7 | Low | Fail-open scope default if `computer-tokens` missing; browser verifier bundle shared with computer observe/full hashes. | **Fixed.** `install-noca-controllers.sh` fails closed if `computer-tokens` or `browser-token` is missing; `NOCA_BROWSER_AUTH_TOKEN_FILE` points to the dedicated browser verifier. Legacy shared verifier is no longer generated/referenced. |
| S8 | Low | `broker.env.example` explicit cert paths conflicted with NixOS `LoadCredential`; `create-vm.sh` printed stale cert path; reference unit stale. | **Fixed.** Example paths are commented for standalone mode; NixOS mode documents `LoadCredential` and the cert directory; `create-vm.sh` and the reference unit comments align. |
| S9 | Low | Hermes MCP client timeout (60s) shorter than broker `desktop_act` deadline (120s). | **Fixed.** `hermes/mcp-config-snippet.yaml` uses `timeout: 140` with an explanatory comment. |
| S10 | Low | `/healthz` exposed mutation/terminal flags; ownership errors distinguished other-cell vs unknown/stale; predictable NOCA session IDs. | **Fixed.** `/healthz` returns only `ok`, `service`, `version`; ownership errors are stable while still refusing foreign/stale IDs; session-ID predictability is neutralized by broker ownership binding. Test: `test_snapshot_state_id_per_service_tokens_and_healthz`. |

## Code-quality / QA review

| ID | Severity | Finding | Final state and evidence |
| --- | --- | --- | --- |
| C1 | High/Medium | `close_tab` used only a 4-char suffix with NOCA substring matching and did not verify what closed. | **Fixed.** `_target_owners` stores verified full controller `target_id` (from `create_new_tab`); `switch_tab`/`close_tab` send the stored full ID; switch response must equal it; close response must match the target suffix/full ID; unresolved suffix-only tabs are refused (`target_unresolved`); ownership is forgotten only after verification. |
| C2 | Medium/Low | Stale target suffixes stayed reserved across lease epochs until FIFO eviction. | **Fixed.** `_bump_epoch_locked()` purges target entries from older epochs on every lease epoch change (acquire/release/expiry); `_remember_target` replaces stale-epoch entries and upgrades missing full IDs. Covered across lease moves in browser tests. |
| C3 | Medium | Browser verifier bundle accepted computer-observe token on `:8001`. | **Fixed.** Separate `guest-bundle/browser-token` is used for `NOCA_BROWSER_AUTH_TOKEN_FILE`; install script requires it. |
| C4 | Low/Medium | Shared verifier file had no guest verifier; `verify-guest.sh` fell back to it and would fail auth. | **Fixed.** Shared token removed from `gen-controller-certs.sh`; `verify-guest.sh` requires `computer-observe.token` and `browser.token` explicitly. |
| C5 | Medium | NixOS module did not declare `virt-install`, `qemu-img`, `gpg`, or libvirt CLI required by `create-vm.sh`. | **Fixed.** `nixos/libvirt-agent-vm.nix` `environment.systemPackages` includes `virt-manager` (provides `virt-install`), `libvirt`, `qemu`, and `gnupg`. |
| C6 | Medium | Snippet claimed `trust: untrusted` gates every call including reads, and cited non-existent Hermes paths. | **Fixed (doc).** Snippet states `trust: untrusted` gates non-read-only calls by `readOnlyHint` and cites existing local Hermes source paths (`hermes_cli/mcp_config.py`, `tools/mcp_tool_common.py`, `tools/mcp_tool_registration.py`, `tools/mcp_tool_handlers.py`); live v1.0.3 registration confirmed all 10 tools. |
| C7 | Low | Skill said `desktop_browser` was read-only; omitted NOCA `execution.status` values. | **Fixed (doc).** Skill states `desktop_browser` is read-write annotated and lists `dispatched/refused/not_dispatched/failed/unknown/not_run`. |
| C8 | Medium | Lease tests used sub-second wall-clock timing and could flake under load. | **Fixed.** Test uses a 2s TTL and 3s slow screenshot, waits for observed `in_flight > 0` instead of a fixed sleep, and asserts `lease_in_use` during the in-flight call. |
| C9 | Low | `verify-guest.sh` did not test observe-token scope isolation. | **Fixed.** Added `[7/7]` POST `/actions` probe using a real captured `state_id`; expects HTTP 403 (SCOPE_REQUIRED). |
| C10 | Low | Cloud-init sed on main `sshd_config` could be shadowed by `sshd_config.d/50-cloud-init.conf`. | **Fixed (template).** `user-data.yaml` writes `/etc/ssh/sshd_config.d/00-noca-hardening.conf` (`PasswordAuthentication no`, `PermitRootLogin no`, `KbdInteractiveAuthentication no`) and runs `sshd -t` before restart. |
| C11 | Low | GPG status piped to `grep -q` under `pipefail` could fail with SIGPIPE after successful verification. | **Fixed.** `create-vm.sh` writes `gpg --status-fd 1` output to `${TMP_DL}/gpg-status.txt`, then greps the file. |
| C12 | Low | Test coverage gaps (`lease_in_use`, `/healthz`, per-service token files, snapshot state registration, notifications/protocol negotiation). | **Partially fixed.** Added tests for `lease_in_use`, minimal `/healthz`, per-service token files with missing shared token, snapshot-derived `state_id` search, same-lease cross-session tab isolation, full-ID switch/close wire assertions, mismatched controller responses, and non-dict browser/session_list fail-closed results (17 tests total). Notification `202` and protocol-version negotiation tests remain not added (low risk; no protocol changes in broker). |
| C13 | Low | Dedicated tunnel known_hosts breaks after guest re-provisioning (new host key). | **Fixed (doc).** `docs/DEPLOYMENT.md` requires deleting the known_hosts file after rebuilding/re-imaging the VM. |

## Final-diff re-review

A second focused review confirmed S1-S10 and C1-C13 fixed or documented and found
the following residual issues, all fixed before the final deployment:

| ID | Axis | Severity | Finding | Final state |
| --- | --- | --- | --- | --- |
| F1 | Security / QA | Medium | `_tool_release` cleared the lease and bumped epoch outside `self._lock`, racing an in-flight/concurrent request. | **Fixed.** Lease clear, epoch bump, and renew-time reset execute inside `with self._lock:`; tests pass. |
| F2 | Security / QA | Low | `_filter_browser_result` returned silently on non-dict `result` for state/tab ops, and `session_list` failed open on malformed `sessions`. | **Fixed.** Those operations raise `upstream_invalid_response`; `close_tab` rejects a full-ID mismatch with a colliding suffix; tests added. |
| F3 | Security / QA | Low | Guest launcher default still fell back to a retired verifier file if env omitted. | **Fixed.** Default is `/etc/noca-controllers/browser-token` with a fail-closed existence check; stale comments updated. |
| F4 | QA | Medium | Skill claimed every `desktop_browser` op needs `BROKER_ALLOW_MUTATIONS=1`. | **Fixed (doc).** Skill separates `readOnlyHint=false` Hermes trust gating from broker mutation gating (read ops allowed observe-only; mutation ops blocked). |
| F5 | QA | Medium | Docs still described pre-fix Hermes `trust: untrusted` behavior and non-existent `tools/mcp/*` paths. | **Fixed (doc).** Snippet and docs match live v1.0.3 registration and local Hermes source paths. |
| F6 | QA | Low | Tests did not assert full-ID wire payloads, mismatched browser responses, or malformed browser result shapes. | **Fixed.** Added full-ID assertions, `browser_state_conflict` mismatch cases, and non-dict result/session_list fail-closed test; suite is 17 tests. |
| F7 | QA | Low | `verify-guest.sh` printed mixed `[1/6]..[5/6]` and `[6/7]..[7/7]` step labels. | **Fixed.** All labels are `[1/7]..[7/7]`. |

## Verification summary

- Repository test suite: **17/17 pass** using a mock NOCA controller.
- Temporary-copy mutation checks: removing/altering the lease check, state
  ownership check, session ownership check, or verified target ownership check
  each causes the relevant test(s) to fail.
- Live observations in the reference deployment are labeled **OBSERVED** in
  `docs/TRUST_MODEL.md`; they are not claimed to be reproduced by the public
  unit tests.
