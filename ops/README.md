# Operational helpers

Small host-side wrappers used with the reference deployment. They are optional
conveniences; review and adapt paths/URLs for your host before installing.
All scripts are standalone Bash and use environment overrides for site-specific
values.

| Script | Purpose | Main overrides |
| --- | --- | --- |
| `noca-status` | Show broker/isolation/tunnel unit state, healthz, VM/network state, mutation/terminal mode, noVNC URL and password path | `NOCA_BROKER_URL`, `NOCA_VM_NAME`, `NOCA_NET_NAME`, `NOCA_BROKER_ENV_FILE`, `NOCA_NOVNC_URL`, `NOCA_VNC_PASSWORD_FILE` |
| `noca-vnc` | Print noVNC URL/password path and open it in the desktop browser | `NOCA_NOVNC_URL`, `NOCA_VNC_PASSWORD_FILE` |
| `noca-reset` | Revert the guest VM to its snapshot (`clean-base` by default) | `NOCA_VM_NAME` |
| `noca-mutations` | Temporarily enable mutations with the full computer token, or restore observe-only mode (backs up and restores observer files) | `NOCA_BROKER_ENV_FILE`, `NOCA_CERT_DIR` |
| `noca-audit` | Tail the broker's JSONL audit log (`noca-audit 40` or `noca-audit -f`) | `NOCA_AUDIT_LOG` |
| `noca-marker` | Open a visible marker window on the guest desktop for verification tests | `NOCA_VM_HOST`, `NOCA_VM_USER`, `NOCA_VM_SSH_KEY`, `NOCA_VM_KNOWN_HOSTS` |
| `noca-editor` | Open a `nano` editor window on the guest (`cell-a`/`cell-b`/`all` or a custom name) | `NOCA_VM_HOST`, `NOCA_VM_USER`, `NOCA_VM_SSH_KEY`, `NOCA_VM_KNOWN_HOSTS` |

Defaults match the example deployment in this repository (`127.0.0.1` broker,
`noca-desk-01` VM, `noca-isolated` network, `192.168.123.50` example guest IP
for the SSH helpers). No script contains live tokens or passwords.
