#!/usr/bin/env python3
"""Host-side Streamable HTTP MCP broker for NVIDIA/NOCA v0.0.1 standalone controllers.

Security architecture:
- Zero third-party dependencies (Python 3.11+ stdlib only).
- Authenticates MCP clients by constant-time SHA-256 digest of Bearer token, with
  optional `@YYYY-MM-DD` expiry bounds (`name:sha256hex@YYYY-MM-DD`).
- Keeps guest CA certificates and controller Bearer tokens strictly on the host.
- Disables HTTP redirects and env proxies on upstream controller requests so a
  compromised guest cannot redirect broker tokens onto host-loopback or tailnet
  services.
- Enforces fail-closed mutation (BROKER_ALLOW_MUTATIONS=0) and terminal
  (BROKER_ENABLE_TERMINAL=0) kill switches independent of the agent prompt.
- Enforces an exclusive per-VM desktop lease (BROKER_LEASE_TTL_S, default 90s)
  across screen-touching tools so multiple cells sharing one VM never collide,
  and binds returned state_id / browser session_id values to the owning client
  and lease epoch.
- Writes structured JSONL audit logs (including auth failures and browser
  operations) without ever recording credentials or typed text.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import date, datetime, timezone
import hashlib
import hmac
from http import HTTPStatus
from http.client import HTTPException as HTTPClientError
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import ssl
import sys
import threading
import time
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import HTTPRedirectHandler, HTTPSHandler, HTTPHandler, ProxyHandler, Request, build_opener
import uuid

SERVER_NAME = "noca-desktop-broker"
SERVER_VERSION = "0.2.0"
SUPPORTED_MCP_PROTOCOLS = ("2025-03-26", "2024-11-05")
DEFAULT_MCP_PROTOCOL = SUPPORTED_MCP_PROTOCOLS[0]
MAX_REQUEST_BYTES = 4 * 1024 * 1024
MAX_ARTIFACT_BYTES = 12 * 1024 * 1024
ARTIFACT_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")

BROWSER_READ_OPS = {"session_list", "get_current_state", "get_page_content"}
BROWSER_MUTATION_OPS = {
    "session_initiate",
    "session_cleanup",
    "go_to_url",
    "click_element",
    "input_text",
    "scroll",
    "create_new_tab",
    "switch_tab",
    "close_tab",
}
SCREEN_TOOLS = frozenset(
    {
        "desktop_list_roots",
        "desktop_list_windows",
        "desktop_screenshot",
        "desktop_a11y_snapshot",
        "desktop_a11y_search",
        "desktop_act",
        "desktop_browser",
        "desktop_terminal_exec",
    }
)
NON_LEASE_TOOLS = frozenset({"desktop_health", "desktop_release"})
ALL_TOOLS = SCREEN_TOOLS | NON_LEASE_TOOLS
MAX_TRACKED_IDS = 4096


class BrokerError(Exception):
    def __init__(self, code: str, message: str, status: int = 400, details: Any = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status
        self.details = details


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req: Request, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        del msg, newurl
        raise HTTPError(req.full_url, code, f"Upstream HTTP redirect ({code}) blocked by broker", headers, fp)


@dataclass(frozen=True)
class ClientEntry:
    name: str
    digest: str
    expires_on: date | None = None


def _parse_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _parse_int(value: Any, name: str, *, minimum: int | None = None, maximum: int | None = None) -> int:
    if isinstance(value, bool):
        raise BrokerError("invalid_request", f"{name} must be an integer, got boolean", 400)
    try:
        num = int(value)
    except (TypeError, ValueError) as exc:
        raise BrokerError("invalid_request", f"{name} must be an integer", 400) from exc
    if minimum is not None and num < minimum:
        raise BrokerError("invalid_request", f"{name} must be >= {minimum}", 400)
    if maximum is not None and num > maximum:
        raise BrokerError("invalid_request", f"{name} must be <= {maximum}", 400)
    return num


def _short_target_id(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    tid = value.strip()
    return tid[-4:] if len(tid) > 4 else tid


def _parse_client_hashes(raw: str) -> tuple[ClientEntry, ...]:
    """Parse 'name:<64hex>[@YYYY-MM-DD],...' into ClientEntry records."""
    entries: list[ClientEntry] = []
    seen_digests: set[str] = set()
    for item in raw.split(","):
        item = item.strip()
        if not item:
            continue
        if ":" not in item:
            raise ValueError(f"Invalid client hash entry (expected name:sha256[@YYYY-MM-DD]): {item!r}")
        name, rest = item.split(":", 1)
        name = name.strip()
        expires_on: date | None = None
        if "@" in rest:
            digest_raw, exp_raw = rest.split("@", 1)
            try:
                expires_on = date.fromisoformat(exp_raw.strip())
            except ValueError as exc:
                raise ValueError(f"Invalid expiry date for client {name!r} (expected YYYY-MM-DD): {exp_raw!r}") from exc
        else:
            digest_raw = rest
        digest = digest_raw.strip().lower()
        if not name or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise ValueError(f"Invalid SHA-256 digest for client {name!r}")
        if digest in seen_digests:
            raise ValueError(f"Duplicate SHA-256 digest in BROKER_ALLOWED_CLIENT_HASHES for {name!r}")
        seen_digests.add(digest)
        entries.append(ClientEntry(name=name, digest=digest, expires_on=expires_on))
    if not entries:
        raise ValueError("BROKER_ALLOWED_CLIENT_HASHES must define at least one client")
    return tuple(entries)


def _read_token_file(path: str | None) -> str | None:
    if not path:
        return None
    text = Path(path).read_text(encoding="utf-8").strip()
    if not text:
        raise ValueError(f"Token file is empty: {path}")
    # Only read first non-empty line; strip optional tab-delimited scope annotation if present
    first = next((ln.strip() for ln in text.splitlines() if ln.strip()), "")
    return first.split("\t", 1)[0].strip()


@dataclass(frozen=True)
class BrokerConfig:
    bind_host: str
    bind_port: int
    client_entries: tuple[ClientEntry, ...]
    computer_url: str
    browser_url: str | None
    terminal_url: str | None
    ca_file: str | None
    computer_token_file: str | None
    browser_token_file: str | None
    terminal_token_file: str | None
    shared_token_file: str | None
    allow_mutations: bool
    enable_terminal: bool
    allow_insecure_http: bool
    request_timeout_s: float
    audit_log_path: str | None
    allowed_origins: tuple[str, ...]
    lease_ttl_s: float = 90.0

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> "BrokerConfig":
        e = env if env is not None else dict(os.environ)
        computer_url = (e.get("BROKER_COMPUTER_URL") or "").strip().rstrip("/")
        if not computer_url:
            raise ValueError("BROKER_COMPUTER_URL is required (e.g. https://guest-vm.example.test:8000)")
        browser_url = (e.get("BROKER_BROWSER_URL") or "").strip().rstrip("/") or None
        terminal_url = (e.get("BROKER_TERMINAL_URL") or "").strip().rstrip("/") or None
        allow_insecure_http = _parse_bool(e.get("BROKER_ALLOW_INSECURE_HTTP"), False)

        for label, url in (
            ("BROKER_COMPUTER_URL", computer_url),
            ("BROKER_BROWSER_URL", browser_url),
            ("BROKER_TERMINAL_URL", terminal_url),
        ):
            if not url:
                continue
            if url.startswith("https://"):
                continue
            if url.startswith("http://") and allow_insecure_http:
                continue
            raise ValueError(f"{label} must use https:// (got {url!r})")

        creds_dir = (e.get("CREDENTIALS_DIRECTORY") or "").strip()

        def _cred_or_env(env_key: str, cred_name: str) -> str | None:
            explicit = (e.get(env_key) or "").strip() or None
            if explicit:
                return explicit
            if creds_dir:
                candidate = Path(creds_dir) / cred_name
                if candidate.is_file():
                    return str(candidate)
            return None

        ca_file = _cred_or_env("BROKER_CA_FILE", "ca.pem")
        if computer_url.startswith("https://") and not ca_file:
            raise ValueError("BROKER_CA_FILE (or CREDENTIALS_DIRECTORY/ca.pem) is required for HTTPS controllers")
        if ca_file and not Path(ca_file).is_file():
            raise ValueError(f"BROKER_CA_FILE does not exist: {ca_file}")

        origins_raw = (e.get("BROKER_ALLOWED_ORIGINS") or "").strip()
        allowed_origins = tuple(o.strip() for o in origins_raw.split(",") if o.strip())
        try:
            lease_ttl_s = float((e.get("BROKER_LEASE_TTL_S") or "90").strip())
        except ValueError as exc:
            raise ValueError("BROKER_LEASE_TTL_S must be a number") from exc
        if not (0 < lease_ttl_s <= 3600):
            raise ValueError("BROKER_LEASE_TTL_S must be in (0, 3600]")

        return cls(
            bind_host=(e.get("BROKER_BIND_HOST") or "127.0.0.1").strip(),
            bind_port=int((e.get("BROKER_BIND_PORT") or "18782").strip()),
            client_entries=_parse_client_hashes(e.get("BROKER_ALLOWED_CLIENT_HASHES") or ""),
            computer_url=computer_url,
            browser_url=browser_url,
            terminal_url=terminal_url,
            ca_file=ca_file,
            computer_token_file=_cred_or_env("BROKER_COMPUTER_TOKEN_FILE", "computer.token"),
            browser_token_file=_cred_or_env("BROKER_BROWSER_TOKEN_FILE", "browser.token"),
            terminal_token_file=_cred_or_env("BROKER_TERMINAL_TOKEN_FILE", "terminal.token"),
            shared_token_file=_cred_or_env("BROKER_SHARED_TOKEN_FILE", "shared.token"),
            allow_mutations=_parse_bool(e.get("BROKER_ALLOW_MUTATIONS"), False),
            enable_terminal=_parse_bool(e.get("BROKER_ENABLE_TERMINAL"), False),
            allow_insecure_http=allow_insecure_http,
            request_timeout_s=float((e.get("BROKER_REQUEST_TIMEOUT_S") or "45").strip()),
            audit_log_path=(e.get("BROKER_AUDIT_LOG") or "").strip() or None,
            allowed_origins=allowed_origins,
            lease_ttl_s=lease_ttl_s,
        )

    def token_for(self, service: str) -> str:
        specific = {
            "computer": self.computer_token_file,
            "browser": self.browser_token_file,
            "terminal": self.terminal_token_file,
        }.get(service)
        try:
            tok = _read_token_file(specific) or _read_token_file(self.shared_token_file)
        except (OSError, ValueError) as exc:
            raise BrokerError(
                "broker_misconfigured",
                f"Controller bearer token file could not be read for {service}",
                500,
            ) from exc
        if not tok:
            raise BrokerError(
                "broker_misconfigured",
                f"No bearer token file configured for {service} controller",
                500,
            )
        return tok


class AuditLogger:
    def __init__(self, path: str | None):
        self._path = Path(path) if path else None
        self._lock = threading.Lock()
        if self._path:
            self._path.parent.mkdir(parents=True, exist_ok=True)

    def log(self, record: dict[str, Any]) -> None:
        entry = {"ts": round(time.time(), 3), **record}
        line = json.dumps(entry, separators=(",", ":"), sort_keys=True)
        with self._lock:
            if self._path:
                try:
                    with self._path.open("a", encoding="utf-8") as f:
                        f.write(line + "\n")
                except OSError as exc:
                    sys.stderr.write(f"audit write failed: {exc}\n")
            else:
                sys.stderr.write(line + "\n")
                sys.stderr.flush()


class NocaControllerClient:
    """Thin HTTPS client for NVIDIA/NOCA v0.0.1 standalone controllers."""

    def __init__(self, config: BrokerConfig):
        self.config = config
        self._ssl_ctx: ssl.SSLContext | None = None
        if config.ca_file:
            self._ssl_ctx = ssl.create_default_context(cafile=config.ca_file)
        # Never follow upstream redirects (prevents compromised guest from reflecting
        # controller bearer tokens to host loopback/tailnet) and ignore proxy env vars.
        self._https_opener = build_opener(
            ProxyHandler({}),
            _NoRedirectHandler(),
            HTTPSHandler(context=self._ssl_ctx),
        )
        self._http_opener = build_opener(
            ProxyHandler({}),
            _NoRedirectHandler(),
            HTTPHandler(),
        )

    def _base_url(self, service: str) -> str:
        url = {
            "computer": self.config.computer_url,
            "browser": self.config.browser_url,
            "terminal": self.config.terminal_url,
        }.get(service)
        if not url:
            raise BrokerError(
                "service_not_configured",
                f"Controller service '{service}' is not configured on this broker",
                400,
            )
        return url

    def request_bytes(
        self,
        service: str,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        timeout: float | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        base = self._base_url(service)
        qs = ""
        if params:
            clean = {k: v for k, v in params.items() if v is not None}
            if clean:
                qs = "?" + urlencode(clean)
        full_url = f"{base}{path}{qs}"

        token = self.config.token_for(service)
        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/json, image/png, image/jpeg, */*",
        }
        data: bytes | None = None
        if json_body is not None:
            data = json.dumps(json_body).encode("utf-8")
            headers["Content-Type"] = "application/json"

        opener = self._https_opener if full_url.startswith("https://") else self._http_opener
        try:
            req = Request(full_url, data=data, headers=headers, method=method.upper())
            with opener.open(req, timeout=timeout or self.config.request_timeout_s) as resp:
                body = resp.read(MAX_ARTIFACT_BYTES + 1)
                if len(body) > MAX_ARTIFACT_BYTES:
                    raise BrokerError(
                        "upstream_payload_too_large",
                        f"Controller response exceeded {MAX_ARTIFACT_BYTES} bytes",
                        502,
                    )
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                return resp.status, resp_headers, body
        except HTTPError as exc:
            try:
                err_raw = exc.read(65536)
            finally:
                exc.close()
            try:
                err_json = json.loads(err_raw.decode("utf-8", errors="replace"))
            except json.JSONDecodeError:
                err_json = {"raw": err_raw.decode("utf-8", errors="replace")[:500]}
            code = "upstream_redirect_blocked" if 300 <= exc.code < 400 else "upstream_http_error"
            raise BrokerError(
                code,
                f"{service} controller returned HTTP {exc.code} on {method} {path}",
                502,
                details={"http_status": exc.code, "body": err_json},
            ) from exc
        except URLError as exc:
            raise BrokerError(
                "upstream_unreachable",
                f"{service} controller unreachable: {exc.reason}",
                503,
            ) from exc
        except TimeoutError as exc:
            raise BrokerError(
                "upstream_timeout",
                f"{service} controller timed out on {method} {path}",
                504,
            ) from exc
        except ValueError as exc:
            raise BrokerError(
                "broker_misconfigured",
                f"Invalid controller URL configured for {service}",
                500,
            ) from exc
        except (HTTPClientError, OSError) as exc:
            raise BrokerError(
                "upstream_transport_error",
                f"{service} controller transport failure on {method} {path}: {exc}",
                502,
            ) from exc

    def request_json(
        self,
        service: str,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        timeout: float | None = None,
    ) -> Any:
        _, _, raw = self.request_bytes(
            service,
            method,
            path,
            params=params,
            json_body=json_body,
            timeout=timeout,
        )
        try:
            return json.loads(raw.decode("utf-8"))
        except json.JSONDecodeError as exc:
            raise BrokerError(
                "upstream_invalid_json",
                f"{service} controller returned non-JSON body on {method} {path}",
                502,
            ) from exc


def _ro_annotations() -> dict[str, bool]:
    return {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}


def _rw_annotations() -> dict[str, bool]:
    return {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": True}


TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "desktop_health",
        "description": "Check readiness of the guest NOCA standalone controllers (computer :8000, browser :8001, and terminal :8002 if enabled) plus active broker policy gates and current desktop lease holder.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "annotations": _ro_annotations(),
    },
    {
        "name": "desktop_list_roots",
        "description": "List discovered visual/semantic desktop roots from NOCA computer_controller (GET /accessibility/roots).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "app": {"type": "string", "description": "Optional application name filter."},
                "query": {"type": "string", "description": "Optional title/text filter (mapped to NOCA `query`)."},
            },
            "additionalProperties": False,
        },
        "annotations": _ro_annotations(),
    },
    {
        "name": "desktop_list_windows",
        "description": "List discovered windows with focus and capability metadata from NOCA computer_controller (GET /accessibility/windows).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "app": {"type": "string", "description": "Optional application name filter."},
                "query": {"type": "string", "description": "Optional title/text filter (mapped to NOCA `query`)."},
            },
            "additionalProperties": False,
        },
        "annotations": _ro_annotations(),
    },
    {
        "name": "desktop_screenshot",
        "description": "Capture an observation-bound screenshot (GET /screenshot/) returning state_id, capture geometry, and optional MCP image block. Provide root_id OR display_id (never both); if omitted, resolves the primary display via /screenshot/screen.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "root_id": {"type": "string", "description": "Opaque root_id from desktop_list_windows/roots."},
                "display_id": {"type": "string", "description": "Display identifier from /screenshot/screen."},
                "format": {"type": "string", "enum": ["png", "jpeg"], "default": "png"},
                "include_image": {"type": "boolean", "default": True},
            },
            "additionalProperties": False,
        },
        "annotations": _ro_annotations(),
    },
    {
        "name": "desktop_a11y_snapshot",
        "description": "Take a retained AT-SPI semantic accessibility snapshot (POST /accessibility/snapshot) returning state_id and actionable element summary.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "scope_type": {
                    "type": "string",
                    "enum": ["root", "active_window", "desktop"],
                    "default": "active_window",
                },
                "root_id": {
                    "type": "string",
                    "description": "Required when scope_type='root'.",
                },
                "view": {"type": "string", "default": "actionable"},
                "max_nodes": {"type": "integer", "minimum": 1, "maximum": 5000, "default": 1000},
                "max_depth": {"type": "integer", "minimum": 1, "maximum": 100, "default": 25},
            },
            "additionalProperties": False,
        },
        "annotations": _ro_annotations(),
    },
    {
        "name": "desktop_a11y_search",
        "description": "Search a retained accessibility snapshot by query string (POST /accessibility/search).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "state_id": {"type": "string"},
                "query": {"type": "string"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 20},
            },
            "required": ["state_id", "query"],
            "additionalProperties": False,
        },
        "annotations": _ro_annotations(),
    },
    {
        "name": "desktop_act",
        "description": "Submit an observation-bound NOCA action transaction (POST /actions) anchored to an exact state_id. Gated by BROKER_ALLOW_MUTATIONS=1. Returns exact per-action execution/cleanup/stop_reason and successor state.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "state_id": {"type": "string", "description": "Observed state_id from desktop_screenshot or desktop_a11y_snapshot."},
                "actions": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 20,
                    "items": {"type": "object"},
                    "description": "Ordered NOCA action items matching computer_controller POST /actions schema.",
                },
                "idempotency_key": {
                    "type": "string",
                    "description": "Optional stable idempotency key; broker generates a UUIDv4 if omitted.",
                },
                "deadline_ms": {"type": "integer", "minimum": 100, "maximum": 120000, "default": 30000},
            },
            "required": ["state_id", "actions"],
            "additionalProperties": False,
        },
        "annotations": _rw_annotations(),
    },
    {
        "name": "desktop_browser",
        "description": "Operate NOCA browser_controller (:8001). Read operations work anytime; mutating operations require BROKER_ALLOW_MUTATIONS=1.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "operation": {
                    "type": "string",
                    "enum": sorted(BROWSER_READ_OPS | BROWSER_MUTATION_OPS),
                },
                "session_id": {"type": "string"},
                "url": {"type": "string"},
                "index": {"type": "integer"},
                "text": {"type": "string"},
                "target_id": {"type": "string"},
                "x": {"type": "integer"},
                "y": {"type": "integer"},
            },
            "required": ["operation"],
            "additionalProperties": False,
        },
        "annotations": _rw_annotations(),
    },
    {
        "name": "desktop_terminal_exec",
        "description": "Execute a synchronous command on NOCA terminal_controller (:8002). Disabled by default; requires BOTH BROKER_ALLOW_MUTATIONS=1 and BROKER_ENABLE_TERMINAL=1.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {"type": "string"},
                "timeout": {"type": "integer", "minimum": 1, "maximum": 120, "default": 30},
                "working_directory": {"type": "string"},
            },
            "required": ["command"],
            "additionalProperties": False,
        },
        "annotations": _rw_annotations(),
    },
    {
        "name": "desktop_release",
        "description": "Release the shared desktop lease held by this cell so another cell can use the VM. Screen-touching tools take or renew the exclusive lease automatically (BROKER_LEASE_TTL_S idle timeout, default 90s) and return lease_busy while another cell holds it.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
]


class BrokerRuntime:
    def __init__(self, config: BrokerConfig):
        self.config = config
        self.client = NocaControllerClient(config)
        self.audit = AuditLogger(config.audit_log_path)
        self._lock = threading.RLock()
        self._lease_holder: str | None = None
        self._lease_epoch = 0
        self._lease_in_flight = 0
        self._lease_renew_at = 0.0
        self._state_owners: dict[str, tuple[str, int]] = {}
        self._session_owners: dict[str, tuple[str, int]] = {}
        self._target_owners: dict[str, tuple[str, int, str, str]] = {}

    def lease_status(self) -> dict[str, Any]:
        now = time.monotonic()
        with self._lock:
            active = self._lease_holder is not None and (
                self._lease_in_flight > 0 or now < self._lease_renew_at
            )
            return {
                "holder": self._lease_holder if active else None,
                "in_flight": self._lease_in_flight,
                "idle_ttl_s": self.config.lease_ttl_s,
            }

    def _raise_lease_busy(self, now: float) -> None:
        retry_after = max(0.0, self._lease_renew_at - now)
        raise BrokerError(
            "lease_busy",
            f"Desktop lease is held by '{self._lease_holder}'. Retry after it releases or its idle lease expires.",
            409,
            details={"holder": self._lease_holder, "retry_after_s": round(retry_after, 1)},
        )

    def _purge_stale_targets_locked(self) -> None:
        epoch = self._lease_epoch
        for target_id in [k for k, v in self._target_owners.items() if v[1] != epoch]:
            del self._target_owners[target_id]

    def _bump_epoch_locked(self) -> None:
        self._lease_epoch += 1
        self._purge_stale_targets_locked()

    def _acquire_lease(self, client_id: str) -> int:
        now = time.monotonic()
        with self._lock:
            if self._lease_holder is not None and self._lease_holder != client_id:
                if self._lease_in_flight == 0 and now >= self._lease_renew_at:
                    self._lease_holder = None
                    self._bump_epoch_locked()
                else:
                    self._raise_lease_busy(now)
            if self._lease_holder is None:
                self._lease_holder = client_id
                self._bump_epoch_locked()
            self._lease_in_flight += 1
            self._lease_renew_at = now + self.config.lease_ttl_s
            return self._lease_epoch

    def _release_in_flight(self, client_id: str, epoch: int) -> None:
        with self._lock:
            if self._lease_in_flight > 0:
                self._lease_in_flight -= 1
            if self._lease_holder == client_id and self._lease_epoch == epoch:
                self._lease_renew_at = time.monotonic() + self.config.lease_ttl_s

    def _remember(self, table: dict[str, tuple[str, int]], key: str, client_id: str, epoch: int) -> None:
        with self._lock:
            table.pop(key, None)
            table[key] = (client_id, epoch)
            while len(table) > MAX_TRACKED_IDS:
                table.pop(next(iter(table)))

    def _forget(self, table: dict[str, tuple[str, int]], key: str) -> None:
        with self._lock:
            table.pop(key, None)

    def _allowed_sessions(self, client_id: str, epoch: int) -> set[str]:
        with self._lock:
            return {
                sid
                for sid, (owner, recorded_epoch) in self._session_owners.items()
                if owner == client_id and recorded_epoch == epoch
            }

    def _owned_targets(self, client_id: str, epoch: int, session_id: str) -> set[str]:
        with self._lock:
            return {
                tid
                for tid, (owner, recorded_epoch, sess, _full_id) in self._target_owners.items()
                if owner == client_id and recorded_epoch == epoch and sess == session_id
            }

    def _remember_target(
        self,
        target_id: str,
        full_id: str,
        client_id: str,
        epoch: int,
        session_id: str,
    ) -> bool:
        identity = (client_id, epoch, session_id)
        with self._lock:
            record = self._target_owners.get(target_id)
            if record is not None:
                if record[:3] == identity:
                    if record[3] or not full_id:
                        return True
                elif record[1] == epoch:
                    return False
            self._target_owners.pop(target_id, None)
            self._target_owners[target_id] = (client_id, epoch, session_id, full_id)
            while len(self._target_owners) > MAX_TRACKED_IDS:
                self._target_owners.pop(next(iter(self._target_owners)))
            return True

    def _claim_unowned_target(
        self, target_id: str, client_id: str, epoch: int, session_id: str
    ) -> bool:
        with self._lock:
            record = self._target_owners.get(target_id)
            if record is not None and record[1] == self._lease_epoch:
                return False
            self._target_owners[target_id] = (client_id, epoch, session_id, "")
            while len(self._target_owners) > MAX_TRACKED_IDS:
                self._target_owners.pop(next(iter(self._target_owners)))
            return True

    def _forget_target(self, target_id: str, client_id: str, epoch: int, session_id: str) -> None:
        identity = (client_id, epoch, session_id)
        with self._lock:
            record = self._target_owners.get(target_id)
            if record is not None and record[:3] == identity:
                del self._target_owners[target_id]

    def _forget_session_targets(self, session_id: str) -> None:
        with self._lock:
            for target_id in [k for k, v in self._target_owners.items() if v[2] == session_id]:
                del self._target_owners[target_id]

    def _target_full_id(
        self, target_id: str, client_id: str, epoch: int, session_id: str
    ) -> str:
        with self._lock:
            record = self._target_owners.get(target_id)
        if record is None or record[:3] != (client_id, epoch, session_id):
            raise BrokerError(
                "target_not_owned",
                "target_id is not owned by this browser session; use only exact target IDs returned by this session's tab operations.",
                409,
            )
        if not record[3]:
            raise BrokerError(
                "target_unresolved",
                "target_id has no verified full controller ID; call create_new_tab to obtain a switchable/closable tab.",
                409,
            )
        return record[3]

    def _require_target(
        self, args: dict[str, Any], client_id: str, epoch: int, session_id: str
    ) -> None:
        target_id = _short_target_id(args.get("target_id"))
        if not target_id:
            raise BrokerError("invalid_request", "target_id is required for this browser operation", 400)
        self._target_full_id(target_id, client_id, epoch, session_id)

    def _require_owned(
        self,
        code_kind: str,
        noun: str,
        table: dict[str, tuple[str, int]],
        key: str,
        client_id: str,
        epoch: int,
    ) -> None:
        with self._lock:
            record = table.get(key)
        if record is None:
            raise BrokerError(
                f"{code_kind}_not_owned",
                f"{noun} is not owned by this client; observe or initiate again under this client.",
                409,
            )
        owner, recorded_epoch = record
        if owner != client_id:
            raise BrokerError(
                f"{code_kind}_not_owned",
                f"{noun} is not owned by this client; observe or initiate again under this client.",
                409,
            )
        if recorded_epoch != epoch:
            raise BrokerError(
                f"{code_kind}_stale",
                f"{noun} was captured before the current desktop lease; observe or initiate again.",
                409,
            )

    def _precheck_policy(self, name: str, args: dict[str, Any]) -> None:
        if name not in ALL_TOOLS:
            raise BrokerError("unknown_tool", f"Unknown tool: {name}", 404)
        if name == "desktop_act":
            self._require_mutations(name)
        elif name == "desktop_terminal_exec":
            if not self.config.enable_terminal:
                raise BrokerError(
                    "terminal_disabled",
                    "desktop_terminal_exec is blocked because BROKER_ENABLE_TERMINAL=0.",
                    403,
                )
            self._require_mutations(name)
        elif name == "desktop_browser":
            op = str(args.get("operation") or "")
            if op not in (BROWSER_READ_OPS | BROWSER_MUTATION_OPS):
                raise BrokerError("invalid_request", f"Unsupported browser operation: {op!r}", 400)
            if op in BROWSER_MUTATION_OPS:
                self._require_mutations(f"desktop_browser:{op}")

    def _precheck_args(self, name: str, args: dict[str, Any]) -> None:
        if name == "desktop_screenshot":
            if args.get("root_id") and args.get("display_id"):
                raise BrokerError("invalid_request", "Provide root_id OR display_id, never both.", 400)
            fmt = str(args.get("format", "png")).lower()
            if fmt not in {"png", "jpeg"}:
                raise BrokerError("invalid_request", "format must be 'png' or 'jpeg'", 400)
        elif name == "desktop_a11y_snapshot":
            scope_type = str(args.get("scope_type", "active_window"))
            if scope_type not in {"root", "active_window", "desktop"}:
                raise BrokerError("invalid_request", "scope_type must be 'root', 'active_window', or 'desktop'", 400)
            if scope_type == "root" and not args.get("root_id"):
                raise BrokerError("invalid_request", "root_id is required when scope_type='root'", 400)
            _parse_int(args.get("max_nodes", 1000), "max_nodes", minimum=1, maximum=5000)
            _parse_int(args.get("max_depth", 25), "max_depth", minimum=1, maximum=100)
        elif name == "desktop_a11y_search":
            if not str(args.get("state_id") or "").strip() or not str(args.get("query") or "").strip():
                raise BrokerError("invalid_request", "state_id and query are required", 400)
            _parse_int(args.get("limit", 20), "limit", minimum=1, maximum=200)
        elif name == "desktop_act":
            if not str(args.get("state_id") or "").strip():
                raise BrokerError("invalid_request", "state_id is required for observation-bound actions", 400)
            actions = args.get("actions")
            if not isinstance(actions, list) or not (1 <= len(actions) <= 20):
                raise BrokerError("invalid_request", "actions must be a list of 1..20 action objects", 400)
            _parse_int(args.get("deadline_ms", 30000), "deadline_ms", minimum=100, maximum=120000)
        elif name == "desktop_browser":
            op = str(args.get("operation") or "")
            if op not in {"session_list", "session_initiate"}:
                if not str(args.get("session_id") or "").strip():
                    raise BrokerError(
                        "invalid_request",
                        f"session_id is required for browser operation '{op}'",
                        400,
                    )
                if op in {"switch_tab", "close_tab"} and not str(args.get("target_id") or "").strip():
                    raise BrokerError("invalid_request", "target_id is required for this browser operation", 400)
            if args.get("index") is not None:
                _parse_int(args["index"], "index", minimum=0)
            _parse_int(args.get("x", 0), "x")
            _parse_int(args.get("y", 500), "y")
        elif name == "desktop_terminal_exec":
            if not str(args.get("command") or "").strip():
                raise BrokerError("invalid_request", "command must be non-empty", 400)
            _parse_int(args.get("timeout", 30), "timeout", minimum=1, maximum=120)

    def _check_ownership(self, name: str, args: dict[str, Any], client_id: str, epoch: int) -> None:
        if name in {"desktop_act", "desktop_a11y_search"}:
            state_id = str(args.get("state_id") or "").strip()
            if not state_id:
                raise BrokerError("invalid_request", "state_id is required", 400)
            self._require_owned("state", "state_id", self._state_owners, state_id, client_id, epoch)
        elif name == "desktop_browser":
            op = str(args.get("operation") or "")
            if op not in {"session_list", "session_initiate"}:
                session_id = str(args.get("session_id") or "").strip()
                if not session_id:
                    raise BrokerError(
                        "invalid_request",
                        f"session_id is required for browser operation '{op}'",
                        400,
                    )
                self._require_owned(
                    "session", "session_id", self._session_owners, session_id, client_id, epoch
                )
                if op in {"switch_tab", "close_tab"}:
                    self._require_target(args, client_id, epoch, session_id)
        elif name == "desktop_terminal_exec":
            if not str(args.get("command") or "").strip():
                raise BrokerError("invalid_request", "command must be non-empty", 400)

    def _precheck_ownership_before_lease(
        self, client_id: str, name: str, args: dict[str, Any]
    ) -> None:
        with self._lock:
            now = time.monotonic()
            holder = self._lease_holder
            active = holder is not None and (
                self._lease_in_flight > 0 or now < self._lease_renew_at
            )
            if active and holder != client_id:
                self._raise_lease_busy(now)
            if holder == client_id:
                target_epoch = self._lease_epoch
            elif holder is None:
                target_epoch = self._lease_epoch + 1
            elif self._lease_in_flight == 0 and now >= self._lease_renew_at:
                target_epoch = self._lease_epoch + 2
            else:
                self._raise_lease_busy(now)
                return
        self._check_ownership(name, args, client_id, target_epoch)

    def authenticate(self, auth_header: str | None) -> tuple[str | None, str]:
        if not auth_header or not auth_header.startswith("Bearer "):
            return None, "missing_bearer"
        raw_token = auth_header[7:].strip()
        if not raw_token:
            return None, "empty_bearer"
        presented = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        matched: ClientEntry | None = None
        for entry in self.config.client_entries:
            if hmac.compare_digest(presented, entry.digest):
                matched = entry
        if matched is None:
            return None, "unknown_token"
        if matched.expires_on is not None:
            today = datetime.now(timezone.utc).date()
            if today > matched.expires_on:
                return None, f"expired_token:{matched.name}"
        return matched.name, "ok"

    def call_tool(self, client_id: str, name: str, args: dict[str, Any]) -> dict[str, Any]:
        started = time.monotonic()
        audit_extra: dict[str, Any] = {}
        if name == "desktop_browser" and isinstance(args.get("operation"), str):
            audit_extra["op"] = args["operation"]
        try:
            self._precheck_policy(name, args)
            if name == "desktop_health":
                content = self._tool_health()
            elif name == "desktop_release":
                content = self._tool_release(client_id)
            else:
                self._precheck_args(name, args)
                self._precheck_ownership_before_lease(client_id, name, args)
                epoch = self._acquire_lease(client_id)
                try:
                    self._check_ownership(name, args, client_id, epoch)
                    content = self._dispatch_tool(name, args, client_id=client_id, lease_epoch=epoch)
                finally:
                    self._release_in_flight(client_id, epoch)
            self.audit.log(
                {
                    "client": client_id,
                    "tool": name,
                    **audit_extra,
                    "ok": True,
                    "duration_ms": round((time.monotonic() - started) * 1000, 1),
                }
            )
            return {"content": content, "isError": False}
        except BrokerError as exc:
            self.audit.log(
                {
                    "client": client_id,
                    "tool": name,
                    **audit_extra,
                    "ok": False,
                    "error_code": exc.code,
                    "duration_ms": round((time.monotonic() - started) * 1000, 1),
                }
            )
            payload: dict[str, Any] = {"ok": False, "error": {"code": exc.code, "message": exc.message}}
            if exc.details is not None:
                payload["error"]["details"] = exc.details
            return {
                "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
                "isError": True,
            }
        except Exception:
            self.audit.log(
                {
                    "client": client_id,
                    "tool": name,
                    **audit_extra,
                    "ok": False,
                    "error_code": "internal_error",
                    "duration_ms": round((time.monotonic() - started) * 1000, 1),
                }
            )
            payload = {"ok": False, "error": {"code": "internal_error", "message": "Internal broker error"}}
            return {
                "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
                "isError": True,
            }

    def _require_mutations(self, tool_name: str) -> None:
        if not self.config.allow_mutations:
            raise BrokerError(
                "mutation_disabled",
                f"{tool_name} is blocked because BROKER_ALLOW_MUTATIONS=0 (observe-only mode).",
                403,
            )

    def _dispatch_tool(
        self, name: str, args: dict[str, Any], *, client_id: str, lease_epoch: int
    ) -> list[dict[str, Any]]:
        if name == "desktop_list_roots":
            q = args.get("query") if args.get("query") is not None else args.get("text")
            res = self.client.request_json(
                "computer",
                "GET",
                "/accessibility/roots",
                params={"app": args.get("app"), "query": q},
            )
            return [{"type": "text", "text": json.dumps(res, indent=2)}]
        if name == "desktop_list_windows":
            q = args.get("query") if args.get("query") is not None else args.get("text")
            res = self.client.request_json(
                "computer",
                "GET",
                "/accessibility/windows",
                params={"app": args.get("app"), "query": q},
            )
            return [{"type": "text", "text": json.dumps(res, indent=2)}]
        if name == "desktop_screenshot":
            return self._tool_screenshot(args, client_id=client_id, lease_epoch=lease_epoch)
        if name == "desktop_a11y_snapshot":
            return self._tool_a11y_snapshot(args, client_id=client_id, lease_epoch=lease_epoch)
        if name == "desktop_a11y_search":
            state_id = str(args.get("state_id") or "").strip()
            query = str(args.get("query") or "").strip()
            if not state_id or not query:
                raise BrokerError("invalid_request", "state_id and query are required", 400)
            limit = _parse_int(args.get("limit", 20), "limit", minimum=1, maximum=200)
            res = self.client.request_json(
                "computer",
                "POST",
                "/accessibility/search",
                json_body={"state_id": state_id, "query": query, "limit": limit},
            )
            return [{"type": "text", "text": json.dumps(res, indent=2)}]
        if name == "desktop_act":
            return self._tool_act(args, client_id=client_id, lease_epoch=lease_epoch)
        if name == "desktop_browser":
            return self._tool_browser(args, client_id=client_id, lease_epoch=lease_epoch)
        if name == "desktop_terminal_exec":
            return self._tool_terminal_exec(args)
        raise BrokerError("unknown_tool", f"Unknown tool: {name}", 404)

    def _tool_health(self) -> list[dict[str, Any]]:
        report: dict[str, Any] = {
            "broker": {
                "service": SERVER_NAME,
                "version": SERVER_VERSION,
                "allow_mutations": self.config.allow_mutations,
                "enable_terminal": self.config.enable_terminal,
                "lease": self.lease_status(),
            },
            "controllers": {},
        }
        for svc, path, enabled in (
            ("computer", "/health/ready", True),
            ("browser", "/health", self.config.browser_url is not None),
            ("terminal", "/health", self.config.terminal_url is not None and self.config.enable_terminal),
        ):
            if not enabled:
                report["controllers"][svc] = {"enabled": False}
                continue
            try:
                data = self.client.request_json(svc, "GET", path, timeout=10)
                report["controllers"][svc] = {"enabled": True, "ok": True, "response": data}
            except BrokerError as exc:
                report["controllers"][svc] = {
                    "enabled": True,
                    "ok": False,
                    "error": {"code": exc.code, "message": exc.message},
                }
        return [{"type": "text", "text": json.dumps(report, indent=2)}]

    def _tool_release(self, client_id: str) -> list[dict[str, Any]]:
        now = time.monotonic()
        with self._lock:
            if (
                self._lease_holder is not None
                and self._lease_in_flight == 0
                and now >= self._lease_renew_at
            ):
                self._lease_holder = None
                self._bump_epoch_locked()
                self._lease_renew_at = 0.0
            if self._lease_holder is None:
                return [
                    {
                        "type": "text",
                        "text": json.dumps(
                            {"released": False, "holder": None, "reason": "no_active_lease"},
                            indent=2,
                        ),
                    }
                ]
            if self._lease_holder != client_id:
                raise BrokerError(
                    "lease_not_held",
                    f"Desktop lease is held by '{self._lease_holder}', not this client.",
                    409,
                    details={"holder": self._lease_holder},
                )
            if self._lease_in_flight > 0:
                raise BrokerError(
                    "lease_in_use",
                    "A call from this client is still in flight; retry desktop_release.",
                    409,
                )
            self._lease_holder = None
            self._bump_epoch_locked()
            self._lease_renew_at = 0.0
        return [
            {
                "type": "text",
                "text": json.dumps({"released": True, "holder": None}, indent=2),
            }
        ]

    def _tool_screenshot(
        self, args: dict[str, Any], *, client_id: str, lease_epoch: int
    ) -> list[dict[str, Any]]:
        root_id = args.get("root_id")
        display_id = args.get("display_id")
        if root_id and display_id:
            raise BrokerError("invalid_request", "Provide root_id OR display_id, never both.", 400)
        if not root_id and not display_id:
            screen = self.client.request_json("computer", "GET", "/screenshot/screen")
            displays = (screen.get("data") or {}).get("displays") or []
            if displays and displays[0].get("display_id"):
                display_id = displays[0]["display_id"]

        fmt = str(args.get("format", "png")).lower()
        if fmt not in {"png", "jpeg"}:
            raise BrokerError("invalid_request", "format must be 'png' or 'jpeg'", 400)
        media_type = "image/jpeg" if fmt == "jpeg" else "image/png"
        params: dict[str, Any] = {"media_type": media_type}
        if root_id:
            params["root_id"] = root_id
        elif display_id:
            params["display_id"] = display_id

        res = self.client.request_json("computer", "GET", "/screenshot/", params=params)
        if not isinstance(res, dict):
            raise BrokerError("upstream_invalid_response", "computer controller returned malformed screenshot payload", 502)
        data = res.get("data")
        if data is not None and not isinstance(data, dict):
            raise BrokerError("upstream_invalid_response", "computer controller returned malformed screenshot data", 502)
        state = (data or {}).get("state") or {}
        if not isinstance(state, dict):
            raise BrokerError("upstream_invalid_response", "computer controller returned malformed screenshot state", 502)
        header = state.get("header")
        state_id = header.get("state_id") if isinstance(header, dict) else None
        if isinstance(state_id, str) and state_id:
            self._remember(self._state_owners, state_id, client_id, lease_epoch)
        include_image = bool(args.get("include_image", True))

        image_b64: str | None = None
        mime_type = media_type

        # Inspect inline payload or bounded artifact reference
        img_obj = state.get("image") or {}
        if isinstance(img_obj, dict):
            if img_obj.get("media_type"):
                mime_type = str(img_obj["media_type"])
            if include_image and img_obj.get("data_base64"):
                image_b64 = str(img_obj["data_base64"])
            elif include_image and img_obj.get("base64"):
                image_b64 = str(img_obj["base64"])
            elif include_image and img_obj.get("artifact_id"):
                art_id = str(img_obj["artifact_id"])
                if not ARTIFACT_ID_RE.match(art_id):
                    raise BrokerError("upstream_invalid_response", "computer controller returned an invalid artifact_id", 502)
                _, headers, raw_img = self.client.request_bytes("computer", "GET", f"/artifacts/{quote(art_id, safe='')}")
                if headers.get("content-type"):
                    mime_type = headers["content-type"].split(";", 1)[0].strip()
                image_b64 = base64.b64encode(raw_img).decode("ascii")

        # Build compact text metadata (strip raw base64 so context is not flooded twice)
        compact_state = dict(state)
        if isinstance(compact_state.get("image"), dict):
            compact_state["image"] = {
                k: v for k, v in compact_state["image"].items() if k not in {"data_base64", "base64"}
            }
        summary = {
            "ok": res.get("ok"),
            "request_id": res.get("request_id"),
            "warnings": res.get("warnings"),
            "state": compact_state,
        }
        blocks: list[dict[str, Any]] = [{"type": "text", "text": json.dumps(summary, indent=2)}]
        if include_image and image_b64:
            blocks.append({"type": "image", "data": image_b64, "mimeType": mime_type})
        return blocks

    def _tool_a11y_snapshot(
        self, args: dict[str, Any], *, client_id: str, lease_epoch: int
    ) -> list[dict[str, Any]]:
        scope_type = str(args.get("scope_type", "active_window"))
        if scope_type not in {"root", "active_window", "desktop"}:
            raise BrokerError("invalid_request", "scope_type must be 'root', 'active_window', or 'desktop'", 400)
        scope: dict[str, Any] = {"type": scope_type}
        if scope_type == "root":
            if not args.get("root_id"):
                raise BrokerError("invalid_request", "root_id is required when scope_type='root'", 400)
            scope["root_id"] = str(args["root_id"])
        body = {
            "scope": scope,
            "view": str(args.get("view", "actionable")),
            "retain": True,
            "max_nodes": _parse_int(args.get("max_nodes", 1000), "max_nodes", minimum=1, maximum=5000),
            "max_depth": _parse_int(args.get("max_depth", 25), "max_depth", minimum=1, maximum=100),
        }
        res = self.client.request_json("computer", "POST", "/accessibility/snapshot", json_body=body)
        if not isinstance(res, dict):
            raise BrokerError("upstream_invalid_response", "computer controller returned malformed accessibility snapshot payload", 502)
        data = res.get("data")
        state = data.get("state") if isinstance(data, dict) else None
        header = state.get("header") if isinstance(state, dict) else None
        state_id = header.get("state_id") if isinstance(header, dict) else None
        if isinstance(state_id, str) and state_id:
            self._remember(self._state_owners, state_id, client_id, lease_epoch)
        return [{"type": "text", "text": json.dumps(res, indent=2)}]

    def _tool_act(
        self, args: dict[str, Any], *, client_id: str, lease_epoch: int
    ) -> list[dict[str, Any]]:
        state_id = str(args.get("state_id") or "").strip()
        actions = args.get("actions")
        if not state_id:
            raise BrokerError("invalid_request", "state_id is required for observation-bound actions", 400)
        if not isinstance(actions, list) or not (1 <= len(actions) <= 20):
            raise BrokerError("invalid_request", "actions must be a list of 1..20 action objects", 400)
        deadline_ms = _parse_int(args.get("deadline_ms", 30000), "deadline_ms", minimum=100, maximum=120000)
        body = {
            "state_id": state_id,
            "idempotency_key": str(args.get("idempotency_key") or uuid.uuid4()),
            "deadline_ms": deadline_ms,
            "actions": actions,
        }
        http_timeout = max(self.config.request_timeout_s, deadline_ms / 1000.0 + 10.0)
        res = self.client.request_json("computer", "POST", "/actions", json_body=body, timeout=http_timeout)
        if not isinstance(res, dict):
            raise BrokerError("upstream_invalid_response", "computer controller returned malformed actions payload", 502)
        data = res.get("data")
        if data is not None and not isinstance(data, dict):
            raise BrokerError("upstream_invalid_response", "computer controller returned malformed actions data", 502)
        successor = data.get("final_successor_state_id") if isinstance(data, dict) else None
        if isinstance(successor, str) and successor:
            self._remember(self._state_owners, successor, client_id, lease_epoch)
        return [{"type": "text", "text": json.dumps(res, indent=2)}]

    def _filter_tab_entries(
        self, entries: Any, client_id: str, epoch: int, session_id: str
    ) -> list[Any]:
        if not isinstance(entries, list):
            return []
        owned = self._owned_targets(client_id, epoch, session_id)
        filtered: list[Any] = []
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            tid = _short_target_id(entry.get("target_id"))
            if tid and tid in owned:
                clean = dict(entry)
                clean["target_id"] = tid
                filtered.append(clean)
        return filtered

    def _filter_browser_result(
        self,
        op: str,
        res: Any,
        args: dict[str, Any],
        client_id: str,
        epoch: int,
        session_id: str,
    ) -> None:
        if not isinstance(res, dict):
            raise BrokerError("upstream_invalid_response", f"browser controller returned malformed {op} payload", 502)
        result = res.get("result")
        if not isinstance(result, dict):
            if op in {"get_current_state", "create_new_tab", "switch_tab", "close_tab"}:
                raise BrokerError(
                    "upstream_invalid_response",
                    f"browser controller returned malformed {op} result",
                    502,
                )
            return
        if op == "get_current_state":
            state_tabs = result.get("tabs")
            if not isinstance(state_tabs, list):
                raise BrokerError("upstream_invalid_response", "browser state is missing tab list", 502)
            # Owned tabs are recorded as 4-char NOCA suffixes; full IDs are kept separately.
            tabs = state_tabs
            cur_url = result.get("url") if isinstance(result.get("url"), str) else ""
            owned = self._owned_targets(client_id, epoch, session_id)
            owned_current: str | None = None
            for entry in tabs:
                if not isinstance(entry, dict):
                    continue
                tid = _short_target_id(entry.get("target_id"))
                if tid and tid in owned and entry.get("url") == cur_url:
                    owned_current = tid
                    break
            if owned_current is None and cur_url:
                with self._lock:
                    unowned_matches = []
                    for entry in tabs:
                        if not isinstance(entry, dict) or entry.get("url") != cur_url:
                            continue
                        tid = _short_target_id(entry.get("target_id"))
                        if tid and tid not in self._target_owners:
                            unowned_matches.append(tid)
                if len(unowned_matches) == 1 and self._claim_unowned_target(
                    unowned_matches[0], client_id, epoch, session_id
                ):
                    owned_current = unowned_matches[0]
            result["current_target_id"] = owned_current
            filtered = self._filter_tab_entries(tabs, client_id, epoch, session_id)
            result["tabs"] = filtered
            result["tab_count"] = len(filtered)
        elif op == "create_new_tab":
            raw_new = result.get("target_id")
            raw_tabs = result.get("all_tabs")
            new_tab_list = raw_tabs if isinstance(raw_tabs, list) else []
            tab_suffixes = [
                _short_target_id(entry.get("target_id"))
                for entry in new_tab_list
                if isinstance(entry, dict) and _short_target_id(entry.get("target_id"))
            ]
            raw_new_str = raw_new.strip() if isinstance(raw_new, str) else ""
            new_target = _short_target_id(raw_new_str)
            if not new_target or len(raw_new_str) <= 4 or tab_suffixes.count(new_target) != 1:
                raise BrokerError(
                    "upstream_invalid_response",
                    "browser controller did not return a resolvable full new target_id",
                    502,
                )
            if not self._remember_target(
                new_target, raw_new_str, client_id, epoch, session_id
            ):
                raise BrokerError(
                    "browser_state_conflict",
                    "browser controller returned a target_id owned by another session",
                    409,
                )
            result["target_id"] = new_target
            filtered = self._filter_tab_entries(new_tab_list, client_id, epoch, session_id)
            result["all_tabs"] = filtered
            result["current_tab_count"] = len(filtered)
            result["initial_tab_count"] = max(0, len(filtered) - 1)
        elif op == "switch_tab":
            wanted = _short_target_id(args.get("target_id"))
            full_id = self._target_full_id(wanted, client_id, epoch, session_id) if wanted else ""
            switched = result.get("switched_to_target_id")
            if not full_id or not isinstance(switched, str) or switched != full_id:
                raise BrokerError(
                    "browser_state_conflict",
                    "browser controller switched a different tab than requested",
                    409,
                )
            result["switched_to_target_id"] = wanted
            current_tab = result.get("current_tab")
            if isinstance(current_tab, dict) and _short_target_id(current_tab.get("target_id")) == wanted:
                current_tab["target_id"] = wanted
            result["available_tabs"] = self._filter_tab_entries(
                result.get("available_tabs"), client_id, epoch, session_id
            )
        elif op == "close_tab":
            wanted = _short_target_id(args.get("target_id"))
            full_id = self._target_full_id(wanted, client_id, epoch, session_id) if wanted else ""
            closed_tab = result.get("closed_tab")
            closed_id = closed_tab.get("target_id") if isinstance(closed_tab, dict) else None
            closed_id_str = closed_id.strip() if isinstance(closed_id, str) else ""
            if (
                not full_id
                or not isinstance(closed_id, str)
                or _short_target_id(closed_id_str) != wanted
                or (len(closed_id_str) > 4 and closed_id_str != full_id)
            ):
                raise BrokerError(
                    "browser_state_conflict",
                    "browser controller closed a different tab than requested",
                    409,
                )
            self._forget_target(wanted, client_id, epoch, session_id)
            if isinstance(closed_tab, dict):
                closed_tab["target_id"] = wanted
            filtered = self._filter_tab_entries(result.get("remaining_tabs"), client_id, epoch, session_id)
            result["remaining_tabs"] = filtered
            result["remaining_tab_count"] = len(filtered)

    def _tool_browser(
        self, args: dict[str, Any], *, client_id: str, lease_epoch: int
    ) -> list[dict[str, Any]]:
        op = str(args.get("operation") or "")
        if op not in (BROWSER_READ_OPS | BROWSER_MUTATION_OPS):
            raise BrokerError("invalid_request", f"Unsupported browser operation: {op!r}", 400)

        if op == "session_list":
            res = self.client.request_json("browser", "GET", "/session/list")
            if not isinstance(res, dict) or not isinstance(res.get("sessions"), list):
                raise BrokerError(
                    "upstream_invalid_response",
                    "browser controller returned malformed session_list payload",
                    502,
                )
            allowed = self._allowed_sessions(client_id, lease_epoch)
            filtered = [
                s
                for s in res["sessions"]
                if isinstance(s, dict) and s.get("session_id") in allowed
            ]
            res = {**res, "sessions": filtered, "total_sessions": len(filtered)}
            return [{"type": "text", "text": json.dumps(res, indent=2)}]
        if op == "session_initiate":
            res = self.client.request_json("browser", "POST", "/session/initiate", json_body={})
            sid_new = res.get("session_id") if isinstance(res, dict) else None
            if not isinstance(sid_new, str) or not sid_new:
                raise BrokerError("upstream_invalid_response", "browser controller did not return a session_id", 502)
            self._remember(self._session_owners, sid_new, client_id, lease_epoch)
            return [{"type": "text", "text": json.dumps(res, indent=2)}]

        sid = str(args.get("session_id") or "").strip()
        if not sid:
            raise BrokerError("invalid_request", f"session_id is required for browser operation '{op}'", 400)

        index_val = _parse_int(args["index"], "index", minimum=0) if args.get("index") is not None else None
        x_val = _parse_int(args.get("x", 0), "x")
        y_val = _parse_int(args.get("y", 500), "y")

        switch_full_id = ""
        if op in {"switch_tab", "close_tab"}:
            switch_full_id = self._target_full_id(
                _short_target_id(args.get("target_id")), client_id, lease_epoch, sid
            )
        route_map: dict[str, tuple[str, dict[str, Any]]] = {
            "session_cleanup": ("/session/cleanup", {"session_id": sid}),
            "get_page_content": ("/state/get_page_content", {"session_id": sid}),
            "get_current_state": ("/state/get_current_state", {"session_id": sid}),
            "go_to_url": ("/navigation/go_to_url", {"session_id": sid, "url": args.get("url")}),
            "click_element": ("/interaction/click_element", {"session_id": sid, "index": index_val}),
            "input_text": (
                "/interaction/input_text",
                {"session_id": sid, "index": index_val, "text": args.get("text")},
            ),
            "scroll": (
                "/interaction/scroll",
                {"session_id": sid, "x": x_val, "y": y_val},
            ),
            "create_new_tab": ("/navigation/create_new_tab", {"session_id": sid, "url": args.get("url")}),
            "switch_tab": (
                "/navigation/switch_tab",
                {"session_id": sid, "target_id": switch_full_id},
            ),
            "close_tab": (
                "/navigation/close_tab",
                {"session_id": sid, "target_id": switch_full_id},
            ),
        }
        path, body = route_map[op]
        clean_body = {k: v for k, v in body.items() if v is not None}
        res = self.client.request_json("browser", "POST", path, json_body=clean_body)
        self._filter_browser_result(op, res, args, client_id, lease_epoch, sid)
        if op == "session_cleanup":
            self._forget(self._session_owners, sid)
            self._forget_session_targets(sid)

        blocks: list[dict[str, Any]] = []
        if op == "get_current_state" and isinstance(res, dict) and res.get("screenshot"):
            shot_b64 = str(res["screenshot"])
            compact = {k: v for k, v in res.items() if k != "screenshot"}
            blocks.append({"type": "text", "text": json.dumps(compact, indent=2)})
            blocks.append({"type": "image", "data": shot_b64, "mimeType": "image/png"})
            return blocks
        return [{"type": "text", "text": json.dumps(res, indent=2)}]

    def _tool_terminal_exec(self, args: dict[str, Any]) -> list[dict[str, Any]]:
        cmd = str(args.get("command") or "")
        if not cmd.strip():
            raise BrokerError("invalid_request", "command must be non-empty", 400)
        timeout_s = _parse_int(args.get("timeout", 30), "timeout", minimum=1, maximum=120)
        body: dict[str, Any] = {"command": cmd, "timeout": timeout_s}
        if args.get("working_directory"):
            body["working_directory"] = str(args["working_directory"])
        res = self.client.request_json(
            "terminal",
            "POST",
            "/command/execute",
            json_body=body,
            timeout=timeout_s + 15,
        )
        return [{"type": "text", "text": json.dumps(res, indent=2)}]


def make_handler(runtime: BrokerRuntime) -> type[BaseHTTPRequestHandler]:
    class BrokerHTTPHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 30.0

        def log_message(self, format: str, *args: Any) -> None:
            # Suppress noisy default stderr access logs (structured JSONL audit handles logging)
            del format, args
            return

        def _send_json(
            self,
            status: int,
            payload: dict[str, Any] | None,
            *,
            extra_headers: dict[str, str] | None = None,
            close: bool = False,
        ) -> None:
            if close:
                self.close_connection = True
            if payload is None:
                self.send_response(status)
                self.send_header("Content-Length", "0")
                if extra_headers:
                    for k, v in extra_headers.items():
                        self.send_header(k, v)
                if close:
                    self.send_header("Connection", "close")
                self.end_headers()
                return
            body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            if close:
                self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def _origin_allowed(self) -> bool:
            origin = self.headers.get("Origin")
            if not origin:
                return True
            if origin in runtime.config.allowed_origins:
                return True
            return False

        def do_GET(self) -> None:
            path = self.path.split("?", 1)[0]
            if path == "/healthz":
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "service": SERVER_NAME,
                        "version": SERVER_VERSION,
                    },
                )
                return
            if path == "/mcp":
                self._send_json(
                    HTTPStatus.METHOD_NOT_ALLOWED,
                    {"error": "method_not_allowed"},
                    extra_headers={"Allow": "POST"},
                    close=True,
                )
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

        def do_DELETE(self) -> None:
            if self.path.split("?", 1)[0] == "/mcp":
                self._send_json(
                    HTTPStatus.METHOD_NOT_ALLOWED,
                    {"error": "method_not_allowed"},
                    extra_headers={"Allow": "POST"},
                    close=True,
                )
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

        def do_POST(self) -> None:
            try:
                self._handle_post()
            except Exception:
                runtime.audit.log({"event": "internal_error", "remote_ip": self.client_address[0]})
                try:
                    self._send_json(
                        HTTPStatus.INTERNAL_SERVER_ERROR,
                        {"jsonrpc": "2.0", "id": None, "error": {"code": -32603, "message": "Internal error"}},
                        close=True,
                    )
                except Exception:
                    self.close_connection = True

        def _handle_post(self) -> None:
            if self.path.split("?", 1)[0] != "/mcp":
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"}, close=True)
                return

            if not self._origin_allowed():
                runtime.audit.log(
                    {
                        "event": "origin_rejected",
                        "remote_ip": self.client_address[0],
                        "origin": self.headers.get("Origin"),
                    }
                )
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "origin_not_allowed"}, close=True)
                return

            client_id, auth_reason = runtime.authenticate(self.headers.get("Authorization"))
            if not client_id:
                runtime.audit.log(
                    {
                        "event": "auth_failed",
                        "reason": auth_reason,
                        "remote_ip": self.client_address[0],
                    }
                )
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "unauthorized"}, close=True)
                return

            try:
                content_len = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_content_length"}, close=True)
                return
            if content_len <= 0 or content_len > MAX_REQUEST_BYTES:
                self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "invalid_body_size"}, close=True)
                return

            raw = self.rfile.read(content_len)
            try:
                msg = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}},
                    close=True,
                )
                return

            if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or "method" not in msg:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"jsonrpc": "2.0", "id": msg.get("id") if isinstance(msg, dict) else None, "error": {"code": -32600, "message": "Invalid Request"}},
                )
                return

            method = msg["method"]
            req_id = msg.get("id")
            params = msg.get("params") or {}
            if not isinstance(params, dict):
                self._send_json(
                    HTTPStatus.OK,
                    {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "Invalid params"}},
                )
                return

            # JSON-RPC notifications carry no 'id'
            if req_id is None:
                self._send_json(HTTPStatus.ACCEPTED, None)
                return

            if method == "initialize":
                requested = params.get("protocolVersion")
                proto = requested if requested in SUPPORTED_MCP_PROTOCOLS else DEFAULT_MCP_PROTOCOL
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "protocolVersion": proto,
                            "capabilities": {"tools": {"listChanged": False}},
                            "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                        },
                    },
                )
                return

            if method == "ping":
                self._send_json(HTTPStatus.OK, {"jsonrpc": "2.0", "id": req_id, "result": {}})
                return

            if method == "tools/list":
                self._send_json(
                    HTTPStatus.OK,
                    {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOL_DEFINITIONS}},
                )
                return

            if method == "tools/call":
                tool_name = params.get("name")
                tool_args = params.get("arguments")
                if tool_args is None:
                    tool_args = {}
                if not isinstance(tool_name, str) or not isinstance(tool_args, dict):
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {"code": -32602, "message": "Invalid params"},
                        },
                    )
                    return
                result = runtime.call_tool(client_id, tool_name, tool_args)
                self._send_json(HTTPStatus.OK, {"jsonrpc": "2.0", "id": req_id, "result": result})
                return

            self._send_json(
                HTTPStatus.OK,
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"Method not found: {method}"},
                },
            )

    return BrokerHTTPHandler


def main() -> int:
    config = BrokerConfig.from_env()
    runtime = BrokerRuntime(config)
    httpd = ThreadingHTTPServer((config.bind_host, config.bind_port), make_handler(runtime))
    sys.stderr.write(
        f"{SERVER_NAME} {SERVER_VERSION} listening on http://{config.bind_host}:{config.bind_port}/mcp "
        f"(allow_mutations={config.allow_mutations}, enable_terminal={config.enable_terminal})\n"
    )
    sys.stderr.flush()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
