"""End-to-end and security regression tests for noca-desktop-broker."""

from __future__ import annotations

import base64
import hashlib
import http.client
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time
import unittest
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlparse
from urllib.request import Request, urlopen

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import server as broker_server  # noqa: E402


FAKE_PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
)


class MockNocaHandler(BaseHTTPRequestHandler):
    expected_token = "controller-secret-token"
    last_actions_body: dict | None = None
    last_windows_qs: dict[str, list[str]] | None = None
    last_screenshot_qs: dict[str, list[str]] | None = None
    redirect_target_url: str | None = None
    screenshot_hits = 0
    windows_hits = 0
    slow_screenshot_s = 0.0
    sessions: list[str] = []
    session_seq = 0
    all_tabs: list[dict] = []
    session_targets: dict[str, str] = {}
    tab_seq = 0
    browser_switch_calls = 0
    malformed_mode: str | None = None

    def log_message(self, format: str, *args) -> None:
        del format, args
        return

    def _authorized(self) -> bool:
        return self.headers.get("Authorization") == f"Bearer {self.expected_token}"

    def _send_json(self, status: int, obj: object) -> None:
        raw = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        if not self._authorized():
            self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": {"code": "unauthorized"}})
            return
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)
        redirect_to = type(self).redirect_target_url
        if path == "/accessibility/windows" and redirect_to is not None:
            self.send_response(HTTPStatus.FOUND)
            self.send_header("Location", redirect_to)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if path in {"/health/ready", "/health"}:
            self._send_json(HTTPStatus.OK, {"ok": True, "status": "ready"})
            return
        if path == "/accessibility/windows":
            if "text" in qs:
                self._send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"ok": False, "error": {"code": "unexpected_text_param"}})
                return
            type(self).windows_hits += 1
            type(self).last_windows_qs = qs
            self._send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "data": {
                        "roots": [
                            {
                                "root_id": "root-win-1",
                                "kind": "window",
                                "title": "Scratchpad",
                                "focused": True,
                                "capabilities": ["visual_observe", "semantic_observe", "semantic_action"],
                            }
                        ]
                    },
                },
            )
            return
        if path == "/screenshot/screen":
            self._send_json(HTTPStatus.OK, {"ok": True, "data": {"displays": [{"display_id": "disp-0"}]}})
            return
        if path == "/screenshot/":
            if "format" in qs or qs.get("media_type") not in (["image/png"], ["image/jpeg"]):
                self._send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"ok": False, "error": {"code": "bad_media_type"}})
                return
            type(self).screenshot_hits += 1
            if type(self).slow_screenshot_s > 0:
                time.sleep(type(self).slow_screenshot_s)
            mode = type(self).malformed_mode
            if mode == "screenshot_list":
                self._send_json(HTTPStatus.OK, [])
                return
            if mode == "screenshot_state":
                self._send_json(HTTPStatus.OK, {"ok": True, "data": {"state": "nope"}})
                return
            if mode == "bad_artifact":
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "data": {
                            "state": {
                                "header": {"state_id": "st-bad"},
                                "image": {"artifact_id": "../secrets"},
                            }
                        },
                    },
                )
                return
            type(self).last_screenshot_qs = qs
            self._send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "request_id": "req-shot-1",
                    "warnings": [],
                    "data": {
                        "state": {
                            "header": {"state_id": "st-vis-123", "root_id": "disp-0"},
                            "geometry": {"capture_width": 1920, "capture_height": 1080},
                            "image": {"media_type": qs["media_type"][0], "artifact_id": "art-99"},
                        }
                    },
                },
            )
            return
        if path == "/artifacts/art-99":
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "image/png")
            self.send_header("Content-Length", str(len(FAKE_PNG)))
            self.end_headers()
            self.wfile.write(FAKE_PNG)
            return
        if path == "/session/list":
            if type(self).malformed_mode == "session_list_bad":
                self._send_json(HTTPStatus.OK, {"sessions": "bad"})
                return
            self._send_json(
                HTTPStatus.OK,
                {"sessions": [{"session_id": s} for s in type(self).sessions]},
            )
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False})

    def do_POST(self) -> None:
        if not self._authorized():
            self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": {"code": "unauthorized"}})
            return
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
        path = self.path.split("?", 1)[0]
        if path == "/actions":
            type(self).last_actions_body = body
            if type(self).malformed_mode == "actions_list":
                self._send_json(HTTPStatus.OK, [])
                return
            self._send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "request_id": "req-act-1",
                    "data": {
                        "stopped_after": 1,
                        "stop_reason": "refused",
                        "final_successor_state_id": "st-vis-124",
                        "results": [
                            {"index": 0, "dispatched": True, "execution": {"status": "dispatched"}, "cleanup": {"status": "not_needed"}},
                            {"index": 1, "dispatched": False, "execution": {"status": "refused"}, "cleanup": {"status": "not_needed"}},
                        ],
                    },
                },
            )
            return
        if path == "/command/execute":
            self._send_json(
                HTTPStatus.OK,
                {"success": True, "output": "ok-from-mock", "error": None, "return_code": 0, "working_directory": "/tmp"},
            )
            return
        if path == "/accessibility/snapshot":
            if type(self).malformed_mode == "snapshot_list":
                self._send_json(HTTPStatus.OK, [])
                return
            self._send_json(
                HTTPStatus.OK,
                {"ok": True, "data": {"state": {"header": {"state_id": "st-snap-1"}}}},
            )
            return
        if path == "/accessibility/search":
            self._send_json(HTTPStatus.OK, {"ok": True, "data": {"matches": []}})
            return
        if path == "/session/initiate":
            type(self).session_seq += 1
            sid = f"sess-{type(self).session_seq}"
            type(self).sessions.append(sid)
            suffix = f"A{type(self).session_seq:03d}"
            full_id = "0" * 28 + suffix
            type(self).session_targets[sid] = full_id
            type(self).all_tabs.append({"target_id": full_id, "url": "about:blank", "title": "New Tab"})
            self._send_json(HTTPStatus.OK, {"session_id": sid})
            return
        if path == "/session/cleanup":
            sid = str(body.get("session_id") or "")
            type(self).session_targets.pop(sid, None)
            self._send_json(HTTPStatus.OK, {"result": "cleaned"})
            return
        if path == "/state/get_current_state":
            if type(self).malformed_mode == "browser_result_string":
                self._send_json(HTTPStatus.OK, {"result": "bad"})
                return
            sid = str(body.get("session_id") or "")
            cur = type(self).session_targets.get(sid, "")
            cur_tab = next((t for t in type(self).all_tabs if t["target_id"] == cur), None)
            short_tabs = [
                {
                    "target_id": t["target_id"][-4:],
                    "url": t["url"],
                    "title": t["title"],
                }
                for t in type(self).all_tabs
            ]
            result = {
                "url": cur_tab["url"] if cur_tab else "",
                "title": cur_tab["title"] if cur_tab else "",
                "tabs": short_tabs,
                "current_target_id": None,
                "help": "",
                "interactive_elements": "",
                "scroll_info": {"pixels_above": 0, "pixels_below": 0, "total_height": 0},
                "viewport_height": 0,
                "tab_count": len(type(self).all_tabs),
            }
            self._send_json(HTTPStatus.OK, {"result": result})
            return
        if path == "/state/get_page_content":
            self._send_json(HTTPStatus.OK, {"result": "ok"})
            return
        if path == "/navigation/go_to_url":
            sid = str(body.get("session_id") or "")
            url = str(body.get("url") or "")
            cur = type(self).session_targets.get(sid, "")
            for tab in type(self).all_tabs:
                if tab["target_id"] == cur:
                    tab["url"] = url
                    tab["title"] = url
            self._send_json(HTTPStatus.OK, {"result": f"Navigated to {url}"})
            return
        if path == "/navigation/create_new_tab":
            sid = str(body.get("session_id") or "")
            url = str(body.get("url") or "about:blank")
            type(self).tab_seq += 1
            suffix = f"B{type(self).tab_seq:03d}"
            full_id = "0" * 28 + suffix
            type(self).all_tabs.append({"target_id": full_id, "url": url, "title": "New Tab"})
            type(self).session_targets[sid] = full_id
            self._send_json(
                HTTPStatus.OK,
                {
                    "result": {
                        "message": f"Successfully created new tab and navigated to {url}",
                        "initial_tab_count": len(type(self).all_tabs) - 1,
                        "current_tab_count": len(type(self).all_tabs),
                        "new_tab_url": url,
                        "target_id": full_id,
                        "all_tabs": list(type(self).all_tabs),
                        "success": True,
                    }
                },
            )
            return
        if path == "/navigation/switch_tab":
            type(self).browser_switch_calls += 1
            sid = str(body.get("session_id") or "")
            tid = str(body.get("target_id") or "")
            tab = next(
                (t for t in type(self).all_tabs if tid in t["target_id"] or t["target_id"] == tid),
                None,
            )
            if tab is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"detail": "not found"})
                return
            full_id = tab["target_id"]
            type(self).last_switch_target_id = tid
            type(self).session_targets[sid] = full_id
            switched = full_id if type(self).malformed_mode != "switch_mismatch" else "0" * 28 + "FFFF"
            self._send_json(
                HTTPStatus.OK,
                {
                    "result": {
                        "message": f"Successfully switched to tab {tid}",
                        "switched_to_target_id": switched,
                        "current_tab": dict(tab),
                        "available_tabs": list(type(self).all_tabs),
                    }
                },
            )
            return
        if path == "/navigation/close_tab":
            sid = str(body.get("session_id") or "")
            tid = str(body.get("target_id") or "")
            tab = next(
                (t for t in type(self).all_tabs if tid in t["target_id"] or t["target_id"] == tid),
                None,
            )
            if tab is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"detail": "not found"})
                return
            full_id = tab["target_id"]
            type(self).last_close_target_id = tid
            if type(self).malformed_mode == "close_mismatch":
                wrong = "1" * 28 + full_id[-4:]
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "result": {
                            "message": f"Successfully closed tab {tid}",
                            "closed_tab": {"target_id": wrong, "url": tab["url"], "title": tab["title"]},
                            "remaining_tabs": list(type(self).all_tabs),
                            "remaining_tab_count": len(type(self).all_tabs),
                        }
                    },
                )
                return
            type(self).all_tabs = [t for t in type(self).all_tabs if t["target_id"] != full_id]
            if type(self).session_targets.get(sid) == full_id:
                type(self).session_targets.pop(sid, None)
            self._send_json(
                HTTPStatus.OK,
                {
                    "result": {
                        "message": f"Successfully closed tab {tid}",
                        "closed_tab": {"target_id": tid, "url": tab["url"], "title": tab["title"]},
                        "remaining_tabs": list(type(self).all_tabs),
                        "remaining_tab_count": len(type(self).all_tabs),
                    }
                },
            )
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False})


class BrokerEndToEndTest(unittest.TestCase):
    def setUp(self) -> None:
        MockNocaHandler.last_actions_body = None
        MockNocaHandler.last_windows_qs = None
        MockNocaHandler.last_screenshot_qs = None
        MockNocaHandler.redirect_target_url = None
        MockNocaHandler.screenshot_hits = 0
        MockNocaHandler.windows_hits = 0
        MockNocaHandler.slow_screenshot_s = 0.0
        MockNocaHandler.sessions = []
        MockNocaHandler.session_seq = 0
        MockNocaHandler.all_tabs = [
            {
                "target_id": "0" * 28 + "FFFF",
                "url": "https://secret.example",
                "title": "Foreign Secret",
            }
        ]
        MockNocaHandler.session_targets = {}
        MockNocaHandler.tab_seq = 0
        MockNocaHandler.browser_switch_calls = 0
        MockNocaHandler.malformed_mode = None
        MockNocaHandler.last_switch_target_id = ""
        MockNocaHandler.last_close_target_id = ""
        self.tmpdir = tempfile.TemporaryDirectory()
        self.tmp = Path(self.tmpdir.name)
        self.ctrl_tok_file = self.tmp / "ctrl.token"
        self.ctrl_tok_file.write_text(MockNocaHandler.expected_token + "\n", encoding="utf-8")
        self.audit_file = self.tmp / "audit.jsonl"

        self.mock_ctrl = ThreadingHTTPServer(("127.0.0.1", 0), MockNocaHandler)
        self.mock_port = self.mock_ctrl.server_port
        self.mock_thread = threading.Thread(target=self.mock_ctrl.serve_forever, daemon=True)
        self.mock_thread.start()

        self.client_token = "cell-bearer-test-token-001"
        self.client_hash = hashlib.sha256(self.client_token.encode("utf-8")).hexdigest()
        self.beta_token = "cell-bearer-test-token-002"
        self.beta_hash = hashlib.sha256(self.beta_token.encode("utf-8")).hexdigest()
        self.both_hashes = f"alpha:{self.client_hash},beta:{self.beta_hash}"
        self.brokers: list[ThreadingHTTPServer] = []

    def tearDown(self) -> None:
        for b in self.brokers:
            b.shutdown()
            b.server_close()
        self.mock_ctrl.shutdown()
        self.mock_ctrl.server_close()
        self.tmpdir.cleanup()

    def _start_broker(
        self,
        *,
        allow_mutations: bool,
        enable_terminal: bool,
        client_hashes: str | None = None,
        lease_ttl_s: str | None = None,
        audit_path: str | None = None,
        shared_token_file: str | None = None,
        extra_env: dict[str, str] | None = None,
    ) -> int:
        base_url = f"http://127.0.0.1:{self.mock_port}"
        env = {
            "BROKER_BIND_HOST": "127.0.0.1",
            "BROKER_BIND_PORT": "0",
            "BROKER_ALLOWED_CLIENT_HASHES": client_hashes or f"alpha:{self.client_hash}",
            "BROKER_COMPUTER_URL": base_url,
            "BROKER_BROWSER_URL": base_url,
            "BROKER_TERMINAL_URL": base_url,
            "BROKER_SHARED_TOKEN_FILE": shared_token_file or str(self.ctrl_tok_file),
            "BROKER_ALLOW_MUTATIONS": "1" if allow_mutations else "0",
            "BROKER_ENABLE_TERMINAL": "1" if enable_terminal else "0",
            "BROKER_ALLOW_INSECURE_HTTP": "1",
            "BROKER_AUDIT_LOG": audit_path or str(self.audit_file),
        }
        if lease_ttl_s is not None:
            env["BROKER_LEASE_TTL_S"] = lease_ttl_s
        if extra_env:
            env.update(extra_env)
        cfg = broker_server.BrokerConfig.from_env(env)
        runtime = broker_server.BrokerRuntime(cfg)
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), broker_server.make_handler(runtime))
        self.brokers.append(httpd)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        return httpd.server_port

    def _mcp(self, port: int, method: str, params: dict | None = None, token: str | None = None) -> dict:
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        req = Request(f"http://127.0.0.1:{port}/mcp", data=body, headers=headers, method="POST")
        with urlopen(req, timeout=10) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def _call_tool(self, port: int, token: str, name: str, arguments: dict | None = None) -> dict:
        res = self._mcp(port, "tools/call", {"name": name, "arguments": arguments or {}}, token=token)
        result: dict = res["result"]
        return result

    def _error_code(self, result: dict) -> str:
        self.assertTrue(result["isError"])
        payload = json.loads(result["content"][0]["text"])
        code: str = payload["error"]["code"]
        return code

    def _text_payload(self, result: dict) -> dict:
        self.assertFalse(result["isError"])
        payload: dict = json.loads(result["content"][0]["text"])
        return payload

    def test_rejects_unauthenticated_wrong_and_expired_bearer_and_audits(self) -> None:
        expired_tok = "expired-cell-token"
        expired_hash = hashlib.sha256(expired_tok.encode("utf-8")).hexdigest()
        port = self._start_broker(
            allow_mutations=False,
            enable_terminal=False,
            client_hashes=f"alpha:{self.client_hash}@2099-12-31,old:{expired_hash}@2020-01-01",
        )
        with self.assertRaises(HTTPError) as ctx1:
            self._mcp(port, "tools/list", token=None)
        self.assertEqual(ctx1.exception.code, 401)
        ctx1.exception.close()

        with self.assertRaises(HTTPError) as ctx2:
            self._mcp(port, "tools/list", token="wrong-token")
        self.assertEqual(ctx2.exception.code, 401)
        ctx2.exception.close()

        with self.assertRaises(HTTPError) as ctx3:
            self._mcp(port, "tools/list", token=expired_tok)
        self.assertEqual(ctx3.exception.code, 401)
        ctx3.exception.close()

        # Future expiry works
        tools = self._mcp(port, "tools/list", token=self.client_token)["result"]["tools"]
        self.assertGreater(len(tools), 0)

        audit_lines = [json.loads(ln) for ln in self.audit_file.read_text(encoding="utf-8").splitlines()]
        reasons = [ln.get("reason") for ln in audit_lines if ln.get("event") == "auth_failed"]
        self.assertEqual(reasons, ["missing_bearer", "unknown_token", "expired_token:old"])
        self.assertNotIn(expired_tok, self.audit_file.read_text(encoding="utf-8"))

    def test_observe_only_mode_wire_params_annotations_and_mutations_blocked(self) -> None:
        port = self._start_broker(allow_mutations=False, enable_terminal=False)

        init = self._mcp(port, "initialize", {"protocolVersion": "1999-01-01"}, token=self.client_token)
        self.assertEqual(init["result"]["serverInfo"]["name"], "noca-desktop-broker")
        self.assertEqual(init["result"]["protocolVersion"], "2025-03-26")

        tools = self._mcp(port, "tools/list", token=self.client_token)["result"]["tools"]
        by_name = {t["name"]: t for t in tools}
        self.assertEqual(len(tools), 10)
        self.assertIn("desktop_release", by_name)
        self.assertTrue(by_name["desktop_screenshot"]["annotations"]["readOnlyHint"])
        self.assertFalse(by_name["desktop_act"]["annotations"]["readOnlyHint"])
        self.assertFalse(by_name["desktop_release"]["annotations"]["readOnlyHint"])
        self.assertTrue(by_name["desktop_release"]["annotations"]["idempotentHint"])

        health = self._mcp(port, "tools/call", {"name": "desktop_health", "arguments": {}}, token=self.client_token)
        self.assertFalse(health["result"]["isError"])
        health_data = json.loads(health["result"]["content"][0]["text"])
        self.assertTrue(health_data["controllers"]["computer"]["ok"])
        self.assertFalse(health_data["controllers"]["terminal"]["enabled"])
        self.assertIsNone(health_data["broker"]["lease"]["holder"])

        # Windows query maps to `query`, never `text`
        win = self._mcp(
            port,
            "tools/call",
            {"name": "desktop_list_windows", "arguments": {"query": "Scratch"}},
            token=self.client_token,
        )
        self.assertFalse(win["result"]["isError"])
        self.assertEqual(MockNocaHandler.last_windows_qs, {"query": ["Scratch"]})

        # Screenshot sends `media_type`, never `format`
        shot = self._mcp(
            port,
            "tools/call",
            {"name": "desktop_screenshot", "arguments": {"format": "jpeg"}},
            token=self.client_token,
        )
        self.assertFalse(shot["result"]["isError"])
        self.assertIsNotNone(MockNocaHandler.last_screenshot_qs)
        assert MockNocaHandler.last_screenshot_qs is not None
        self.assertEqual(MockNocaHandler.last_screenshot_qs["media_type"], ["image/jpeg"])
        self.assertEqual(len(shot["result"]["content"]), 2)
        shot_meta = json.loads(shot["result"]["content"][0]["text"])
        self.assertEqual(shot_meta["state"]["header"]["state_id"], "st-vis-123")
        self.assertEqual(shot["result"]["content"][1]["type"], "image")
        self.assertEqual(base64.b64decode(shot["result"]["content"][1]["data"]), FAKE_PNG)

        # Mutations blocked cleanly
        act = self._mcp(
            port,
            "tools/call",
            {
                "name": "desktop_act",
                "arguments": {
                    "state_id": "st-vis-123",
                    "actions": [{"action": "click", "target": {"point": {"space": "capture_px", "x": 10, "y": 10}}}],
                },
            },
            token=self.client_token,
        )
        self.assertTrue(act["result"]["isError"])
        self.assertIn("mutation_disabled", act["result"]["content"][0]["text"])

        # Browser ops record the exact op in the audit log
        br = self._mcp(
            port,
            "tools/call",
            {"name": "desktop_browser", "arguments": {"operation": "go_to_url"}},
            token=self.client_token,
        )
        self.assertTrue(br["result"]["isError"])
        last_audit = json.loads(self.audit_file.read_text(encoding="utf-8").splitlines()[-1])
        self.assertEqual(last_audit["op"], "go_to_url")

        # Audit log never leaks raw tokens
        audit_text = self.audit_file.read_text(encoding="utf-8")
        self.assertNotIn(self.client_token, audit_text)
        self.assertNotIn(MockNocaHandler.expected_token, audit_text)

    def test_mutations_enabled_forwards_state_bound_actions_and_terminal_gate(self) -> None:
        port = self._start_broker(allow_mutations=True, enable_terminal=False)

        shot = self._call_tool(port, self.client_token, "desktop_screenshot", {"format": "png"})
        self.assertFalse(shot["isError"])

        act = self._mcp(
            port,
            "tools/call",
            {
                "name": "desktop_act",
                "arguments": {
                    "state_id": "st-vis-123",
                    "actions": [
                        {"action": "click", "target": {"point": {"space": "capture_px", "x": 50, "y": 60}}},
                        {"action": "click", "target": {"point": {"space": "capture_px", "x": 70, "y": 80}}},
                    ],
                },
            },
            token=self.client_token,
        )
        self.assertFalse(act["result"]["isError"])
        payload = json.loads(act["result"]["content"][0]["text"])
        self.assertEqual(payload["data"]["stop_reason"], "refused")
        self.assertEqual(payload["data"]["final_successor_state_id"], "st-vis-124")
        self.assertIsNotNone(MockNocaHandler.last_actions_body)
        assert MockNocaHandler.last_actions_body is not None
        self.assertTrue(MockNocaHandler.last_actions_body["idempotency_key"])

        term = self._mcp(
            port,
            "tools/call",
            {"name": "desktop_terminal_exec", "arguments": {"command": "id"}},
            token=self.client_token,
        )
        self.assertTrue(term["result"]["isError"])
        self.assertIn("terminal_disabled", term["result"]["content"][0]["text"])

    def test_terminal_exec_works_only_when_both_gates_enabled(self) -> None:
        port = self._start_broker(allow_mutations=True, enable_terminal=True)
        term = self._mcp(
            port,
            "tools/call",
            {"name": "desktop_terminal_exec", "arguments": {"command": "echo hi"}},
            token=self.client_token,
        )
        self.assertFalse(term["result"]["isError"])
        res = json.loads(term["result"]["content"][0]["text"])
        self.assertTrue(res["success"])
        self.assertEqual(res["output"], "ok-from-mock")

    def test_blocks_upstream_redirect_ssrf_and_credential_forwarding(self) -> None:
        victim_hits: list[bool] = []

        class VictimHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:
                del format, args
                return

            def do_GET(self):
                victim_hits.append(True)
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")

        victim = ThreadingHTTPServer(("127.0.0.1", 0), VictimHandler)
        threading.Thread(target=victim.serve_forever, daemon=True).start()
        try:
            MockNocaHandler.redirect_target_url = f"http://127.0.0.1:{victim.server_port}/secret"
            port = self._start_broker(allow_mutations=False, enable_terminal=False)
            res = self._mcp(
                port,
                "tools/call",
                {"name": "desktop_list_windows", "arguments": {}},
                token=self.client_token,
            )
            self.assertTrue(res["result"]["isError"])
            self.assertIn("upstream_redirect_blocked", res["result"]["content"][0]["text"])
            self.assertEqual(victim_hits, [])
        finally:
            victim.shutdown()
            victim.server_close()

    def test_invalid_inputs_return_structured_error_and_audit(self) -> None:
        port = self._start_broker(allow_mutations=False, enable_terminal=False)
        r1 = self._mcp(port, "tools/call", {"name": "desktop_a11y_search", "arguments": {}}, token=self.client_token)
        self.assertTrue(r1["result"]["isError"])
        self.assertIn("invalid_request", r1["result"]["content"][0]["text"])

        r2 = self._mcp(
            port,
            "tools/call",
            {"name": "desktop_a11y_snapshot", "arguments": {"max_nodes": "not-an-int"}},
            token=self.client_token,
        )
        self.assertTrue(r2["result"]["isError"])
        self.assertIn("invalid_request", r2["result"]["content"][0]["text"])

    def test_http_hardening_keepalive_close_405_and_origin(self) -> None:
        port = self._start_broker(allow_mutations=False, enable_terminal=False)

        # GET /mcp returns 405 Allow: POST (MCP Streamable HTTP)
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/mcp")
        resp = conn.getresponse()
        self.assertEqual(resp.status, 405)
        self.assertEqual(resp.getheader("Allow"), "POST")
        conn.close()

        # Hostile Origin header rejected with 403
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request(
            "POST",
            "/mcp",
            body=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}),
            headers={
                "Authorization": f"Bearer {self.client_token}",
                "Origin": "https://evil.example",
                "Content-Type": "application/json",
            },
        )
        resp = conn.getresponse()
        self.assertEqual(resp.status, 403)
        conn.close()

        # Unauthenticated POST closes the connection so pipelined inner requests are never parsed
        sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        inner = b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n"
        sock.sendall(
            b"POST /mcp HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer bad\r\nContent-Length: "
            + str(len(inner)).encode()
            + b"\r\n\r\n"
            + inner
        )
        raw = b""
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            raw += chunk
        sock.close()
        self.assertEqual(raw.count(b"HTTP/1.1 "), 1)
        self.assertIn(b"401", raw.splitlines()[0])

    def test_systemd_credentials_directory_fallback(self) -> None:
        creds = self.tmp / "creds"
        creds.mkdir()
        (creds / "ca.pem").write_text("dummy-ca", encoding="utf-8")
        (creds / "computer.token").write_text("comp-tok\n", encoding="utf-8")
        (creds / "browser.token").write_text("brow-tok\n", encoding="utf-8")
        cfg = broker_server.BrokerConfig.from_env(
            {
                "CREDENTIALS_DIRECTORY": str(creds),
                "BROKER_ALLOWED_CLIENT_HASHES": f"alpha:{self.client_hash}",
                "BROKER_COMPUTER_URL": "https://guest-vm.example.test:8000",
                "BROKER_BROWSER_URL": "https://guest-vm.example.test:8001",
            }
        )
        self.assertEqual(cfg.ca_file, str(creds / "ca.pem"))
        self.assertEqual(cfg.token_for("computer"), "comp-tok")
        self.assertEqual(cfg.token_for("browser"), "brow-tok")

    def test_lease_exclusive_busy_release_expiry_and_in_flight_hold(self) -> None:
        port = self._start_broker(
            allow_mutations=False,
            enable_terminal=False,
            client_hashes=self.both_hashes,
            lease_ttl_s="2",
        )
        health = self._text_payload(self._call_tool(port, self.client_token, "desktop_health"))
        self.assertIsNone(health["broker"]["lease"]["holder"])

        self._text_payload(self._call_tool(port, self.client_token, "desktop_list_windows"))
        health = self._text_payload(self._call_tool(port, self.client_token, "desktop_health"))
        self.assertEqual(health["broker"]["lease"]["holder"], "alpha")

        hits_before = MockNocaHandler.windows_hits
        busy = self._call_tool(port, self.beta_token, "desktop_list_windows")
        self.assertEqual(self._error_code(busy), "lease_busy")
        self.assertIn("alpha", busy["content"][0]["text"])
        self.assertEqual(MockNocaHandler.windows_hits, hits_before)

        released = self._text_payload(self._call_tool(port, self.client_token, "desktop_release"))
        self.assertTrue(released["released"])
        again = self._text_payload(self._call_tool(port, self.client_token, "desktop_release"))
        self.assertFalse(again["released"])

        self._text_payload(self._call_tool(port, self.beta_token, "desktop_list_windows"))
        not_held = self._call_tool(port, self.client_token, "desktop_release")
        self.assertEqual(self._error_code(not_held), "lease_not_held")

        time.sleep(2.2)
        self._text_payload(self._call_tool(port, self.client_token, "desktop_list_windows"))
        health = self._text_payload(self._call_tool(port, self.client_token, "desktop_health"))
        self.assertEqual(health["broker"]["lease"]["holder"], "alpha")
        self._text_payload(self._call_tool(port, self.client_token, "desktop_release"))

        MockNocaHandler.slow_screenshot_s = 3.0
        try:
            result_box: list[dict] = []
            worker = threading.Thread(
                target=lambda: result_box.append(
                    self._call_tool(port, self.beta_token, "desktop_screenshot", {"format": "png"})
                )
            )
            worker.start()
            for _ in range(100):
                health = self._text_payload(self._call_tool(port, self.client_token, "desktop_health"))
                if health["broker"]["lease"]["in_flight"] > 0:
                    break
                time.sleep(0.05)
            else:
                self.fail("in-flight lease never observed")
            in_use = self._call_tool(port, self.beta_token, "desktop_release")
            self.assertEqual(self._error_code(in_use), "lease_in_use")
            time.sleep(2.2)
            busy_again = self._call_tool(port, self.client_token, "desktop_list_windows")
            self.assertEqual(self._error_code(busy_again), "lease_busy")
            worker.join(timeout=10)
            self.assertEqual(len(result_box), 1)
            self.assertFalse(result_box[0]["isError"])
            health = self._text_payload(self._call_tool(port, self.client_token, "desktop_health"))
            self.assertEqual(health["broker"]["lease"]["holder"], "beta")
        finally:
            MockNocaHandler.slow_screenshot_s = 0.0

    def test_state_and_session_ownership_across_cells_and_lease_moves(self) -> None:
        MockNocaHandler.sessions = ["sess-foreign"]
        port = self._start_broker(
            allow_mutations=True,
            enable_terminal=False,
            client_hashes=self.both_hashes,
        )
        shot = self._call_tool(port, self.client_token, "desktop_screenshot", {"format": "png"})
        self.assertFalse(shot["isError"])
        actions = [{"action": "click", "target": {"point": {"space": "capture_px", "x": 10, "y": 10}}}]
        act = self._call_tool(port, self.client_token, "desktop_act", {"state_id": "st-vis-123", "actions": actions})
        self.assertFalse(act["isError"])

        self._text_payload(self._call_tool(port, self.client_token, "desktop_release"))
        self._text_payload(self._call_tool(port, self.beta_token, "desktop_list_windows"))
        foreign = self._call_tool(port, self.beta_token, "desktop_act", {"state_id": "st-vis-123", "actions": actions})
        self.assertEqual(self._error_code(foreign), "state_not_owned")
        self._text_payload(self._call_tool(port, self.beta_token, "desktop_release"))

        self._text_payload(self._call_tool(port, self.client_token, "desktop_list_windows"))
        stale = self._call_tool(port, self.client_token, "desktop_act", {"state_id": "st-vis-123", "actions": actions})
        self.assertEqual(self._error_code(stale), "state_stale")

        init = self._text_payload(self._call_tool(port, self.client_token, "desktop_browser", {"operation": "session_initiate"}))
        self.assertEqual(init["session_id"], "sess-1")
        listed = self._text_payload(self._call_tool(port, self.client_token, "desktop_browser", {"operation": "session_list"}))
        self.assertEqual([s["session_id"] for s in listed["sessions"]], ["sess-1"])
        state = self._call_tool(port, self.client_token, "desktop_browser", {"operation": "get_current_state", "session_id": "sess-1"})
        self.assertFalse(state["isError"])

        self._text_payload(self._call_tool(port, self.client_token, "desktop_release"))
        foreign_list = self._text_payload(self._call_tool(port, self.beta_token, "desktop_browser", {"operation": "session_list"}))
        self.assertEqual(foreign_list["sessions"], [])
        foreign_sess = self._call_tool(port, self.beta_token, "desktop_browser", {"operation": "get_current_state", "session_id": "sess-1"})
        self.assertEqual(self._error_code(foreign_sess), "session_not_owned")
        self._text_payload(self._call_tool(port, self.beta_token, "desktop_release"))

        stale_list = self._text_payload(self._call_tool(port, self.client_token, "desktop_browser", {"operation": "session_list"}))
        self.assertEqual(stale_list["sessions"], [])
        stale_sess = self._call_tool(port, self.client_token, "desktop_browser", {"operation": "get_current_state", "session_id": "sess-1"})
        self.assertEqual(self._error_code(stale_sess), "session_stale")

    def test_policy_gates_precede_lease_and_unknown_tool(self) -> None:
        port = self._start_broker(
            allow_mutations=False,
            enable_terminal=False,
            client_hashes=self.both_hashes,
        )
        self._text_payload(self._call_tool(port, self.client_token, "desktop_list_windows"))
        blocked = self._call_tool(port, self.beta_token, "desktop_act", {"state_id": "x", "actions": [{"action": "click"}]})
        self.assertEqual(self._error_code(blocked), "mutation_disabled")
        term = self._call_tool(port, self.beta_token, "desktop_terminal_exec", {"command": "id"})
        self.assertEqual(self._error_code(term), "terminal_disabled")
        unknown = self._call_tool(port, self.beta_token, "desktop_nope", {})
        self.assertEqual(self._error_code(unknown), "unknown_tool")
        busy = self._call_tool(port, self.beta_token, "desktop_screenshot", {"format": "png"})
        self.assertEqual(self._error_code(busy), "lease_busy")

    def test_browser_tab_ownership_and_filtering(self) -> None:
        port = self._start_broker(
            allow_mutations=True,
            enable_terminal=False,
            client_hashes=self.both_hashes,
        )
        init = self._text_payload(
            self._call_tool(port, self.client_token, "desktop_browser", {"operation": "session_initiate"})
        )
        sid_a = init["session_id"]
        own_tid = "A001"
        state = self._text_payload(
            self._call_tool(
                port,
                self.client_token,
                "desktop_browser",
                {"operation": "get_current_state", "session_id": sid_a},
            )
        )
        result = state["result"]
        self.assertEqual([t["target_id"] for t in result["tabs"]], [own_tid])
        self.assertEqual(result["tab_count"], 1)
        self.assertEqual(result["current_target_id"], own_tid)
        self.assertNotIn("secret.example", json.dumps(state))

        nav = self._call_tool(
            port,
            self.client_token,
            "desktop_browser",
            {"operation": "go_to_url", "session_id": sid_a, "url": "https://alpha.example"},
        )
        self.assertFalse(nav["isError"])

        created = self._text_payload(
            self._call_tool(
                port,
                self.client_token,
                "desktop_browser",
                {"operation": "create_new_tab", "session_id": sid_a, "url": "https://alpha.example"},
            )
        )
        new_tid = created["result"]["target_id"]
        self.assertEqual(new_tid, "B001")
        self.assertEqual(
            {t["target_id"] for t in created["result"]["all_tabs"]}, {own_tid, new_tid}
        )
        self.assertEqual(created["result"]["current_tab_count"], 2)
        self.assertEqual(created["result"]["initial_tab_count"], 1)

        unresolved = self._call_tool(
            port,
            self.client_token,
            "desktop_browser",
            {"operation": "switch_tab", "session_id": sid_a, "target_id": own_tid},
        )
        self.assertEqual(self._error_code(unresolved), "target_unresolved")
        switched = self._text_payload(
            self._call_tool(
                port,
                self.client_token,
                "desktop_browser",
                {"operation": "switch_tab", "session_id": sid_a, "target_id": new_tid},
            )
        )
        self.assertEqual(switched["result"]["switched_to_target_id"], new_tid)
        self.assertEqual(MockNocaHandler.last_switch_target_id, "0" * 28 + new_tid)
        self.assertEqual(
            {t["target_id"] for t in switched["result"]["available_tabs"]}, {own_tid, new_tid}
        )

        calls_before = MockNocaHandler.browser_switch_calls
        foreign = self._call_tool(
            port,
            self.client_token,
            "desktop_browser",
            {"operation": "switch_tab", "session_id": sid_a, "target_id": "FFFF"},
        )
        self.assertEqual(self._error_code(foreign), "target_not_owned")
        prefix = self._call_tool(
            port,
            self.client_token,
            "desktop_browser",
            {"operation": "switch_tab", "session_id": sid_a, "target_id": new_tid[:2]},
        )
        self.assertEqual(self._error_code(prefix), "target_not_owned")
        self.assertEqual(MockNocaHandler.browser_switch_calls, calls_before)

        closed = self._text_payload(
            self._call_tool(
                port,
                self.client_token,
                "desktop_browser",
                {"operation": "close_tab", "session_id": sid_a, "target_id": new_tid},
            )
        )
        self.assertEqual(MockNocaHandler.last_close_target_id, "0" * 28 + new_tid)
        self.assertEqual(
            {t["target_id"] for t in closed["result"]["remaining_tabs"]}, {own_tid}
        )
        self.assertEqual(closed["result"]["remaining_tab_count"], 1)
        gone = self._call_tool(
            port,
            self.client_token,
            "desktop_browser",
            {"operation": "close_tab", "session_id": sid_a, "target_id": new_tid},
        )
        self.assertEqual(self._error_code(gone), "target_not_owned")

        self._text_payload(self._call_tool(port, self.client_token, "desktop_release"))
        init_b = self._text_payload(
            self._call_tool(port, self.beta_token, "desktop_browser", {"operation": "session_initiate"})
        )
        sid_b = init_b["session_id"]
        state_b = self._text_payload(
            self._call_tool(
                port,
                self.beta_token,
                "desktop_browser",
                {"operation": "get_current_state", "session_id": sid_b},
            )
        )
        self.assertEqual([t["target_id"] for t in state_b["result"]["tabs"]], ["A002"])
        self.assertNotIn("secret.example", json.dumps(state_b))
        self.assertNotIn("alpha.example", json.dumps(state_b))
        steal = self._call_tool(
            port,
            self.beta_token,
            "desktop_browser",
            {"operation": "switch_tab", "session_id": sid_b, "target_id": own_tid},
        )
        self.assertEqual(self._error_code(steal), "target_not_owned")

    def test_failed_unauthorized_calls_do_not_acquire_lease(self) -> None:
        port = self._start_broker(
            allow_mutations=True,
            enable_terminal=False,
            client_hashes=self.both_hashes,
        )
        shot = self._call_tool(port, self.client_token, "desktop_screenshot", {"format": "png"})
        self.assertFalse(shot["isError"])
        self._text_payload(self._call_tool(port, self.client_token, "desktop_release"))
        actions = [{"action": "click", "target": {"point": {"space": "capture_px", "x": 10, "y": 10}}}]

        foreign = self._call_tool(
            port, self.beta_token, "desktop_act", {"state_id": "st-vis-123", "actions": actions}
        )
        self.assertEqual(self._error_code(foreign), "state_not_owned")
        health = self._text_payload(self._call_tool(port, self.beta_token, "desktop_health"))
        self.assertIsNone(health["broker"]["lease"]["holder"])

        bad_fmt = self._call_tool(port, self.beta_token, "desktop_screenshot", {"format": "gif"})
        self.assertEqual(self._error_code(bad_fmt), "invalid_request")
        health = self._text_payload(self._call_tool(port, self.beta_token, "desktop_health"))
        self.assertIsNone(health["broker"]["lease"]["holder"])

        self._text_payload(self._call_tool(port, self.beta_token, "desktop_list_windows"))
        health = self._text_payload(self._call_tool(port, self.beta_token, "desktop_health"))
        self.assertEqual(health["broker"]["lease"]["holder"], "beta")

    def test_malformed_upstream_and_token_and_audit_failures_are_structured(self) -> None:
        port = self._start_broker(
            allow_mutations=True,
            enable_terminal=False,
            client_hashes=self.both_hashes,
        )
        for mode in ("screenshot_list", "screenshot_state", "bad_artifact"):
            MockNocaHandler.malformed_mode = mode
            res = self._call_tool(port, self.client_token, "desktop_screenshot", {"format": "png"})
            self.assertEqual(self._error_code(res), "upstream_invalid_response")
        MockNocaHandler.malformed_mode = None
        ok_shot = self._call_tool(port, self.client_token, "desktop_screenshot", {"format": "png"})
        self.assertFalse(ok_shot["isError"])

        MockNocaHandler.malformed_mode = "actions_list"
        act = self._call_tool(
            port, self.client_token, "desktop_act", {"state_id": "st-vis-123", "actions": [{"action": "click"}]}
        )
        self.assertEqual(self._error_code(act), "upstream_invalid_response")
        MockNocaHandler.malformed_mode = None

        MockNocaHandler.malformed_mode = "snapshot_list"
        snap = self._call_tool(port, self.client_token, "desktop_a11y_snapshot", {})
        self.assertEqual(self._error_code(snap), "upstream_invalid_response")
        MockNocaHandler.malformed_mode = None

        audit_lines = [json.loads(ln) for ln in self.audit_file.read_text(encoding="utf-8").splitlines()]
        self.assertTrue(any(ln.get("error_code") == "upstream_invalid_response" for ln in audit_lines))

        empty_tok = self.tmp / "empty.token"
        empty_tok.write_text("", encoding="utf-8")
        port2 = self._start_broker(
            allow_mutations=False,
            enable_terminal=False,
            shared_token_file=str(empty_tok),
        )
        list_res = self._call_tool(port2, self.client_token, "desktop_list_windows")
        self.assertEqual(self._error_code(list_res), "broker_misconfigured")
        health = self._call_tool(port2, self.client_token, "desktop_health")
        self.assertFalse(health["isError"])
        health_data = json.loads(health["content"][0]["text"])
        self.assertFalse(health_data["controllers"]["computer"]["ok"])
        self.assertEqual(health_data["controllers"]["computer"]["error"]["code"], "broker_misconfigured")

        port3 = self._start_broker(
            allow_mutations=False,
            enable_terminal=False,
            audit_path=str(self.tmp),
        )
        list_ok = self._call_tool(port3, self.client_token, "desktop_list_windows")
        self.assertFalse(list_ok["isError"])


    def test_browser_fail_closed_conflicts_and_session_list_shape(self) -> None:
        port = self._start_broker(
            allow_mutations=True,
            enable_terminal=False,
            client_hashes=self.both_hashes,
        )
        sid = self._text_payload(
            self._call_tool(port, self.client_token, "desktop_browser", {"operation": "session_initiate"})
        )["session_id"]
        new_tid = self._text_payload(
            self._call_tool(
                port,
                self.client_token,
                "desktop_browser",
                {"operation": "create_new_tab", "session_id": sid, "url": "https://a.example"},
            )
        )["result"]["target_id"]
        full_id = "0" * 28 + new_tid

        MockNocaHandler.malformed_mode = "switch_mismatch"
        bad_switch = self._call_tool(
            port,
            self.client_token,
            "desktop_browser",
            {"operation": "switch_tab", "session_id": sid, "target_id": new_tid},
        )
        self.assertEqual(self._error_code(bad_switch), "browser_state_conflict")
        self.assertEqual(MockNocaHandler.last_switch_target_id, full_id)
        MockNocaHandler.malformed_mode = None

        MockNocaHandler.malformed_mode = "close_mismatch"
        bad_close = self._call_tool(
            port,
            self.client_token,
            "desktop_browser",
            {"operation": "close_tab", "session_id": sid, "target_id": new_tid},
        )
        self.assertEqual(self._error_code(bad_close), "browser_state_conflict")
        self.assertEqual(MockNocaHandler.last_close_target_id, full_id)
        MockNocaHandler.malformed_mode = None

        MockNocaHandler.malformed_mode = "browser_result_string"
        bad_state = self._call_tool(
            port,
            self.client_token,
            "desktop_browser",
            {"operation": "get_current_state", "session_id": sid},
        )
        self.assertEqual(self._error_code(bad_state), "upstream_invalid_response")
        MockNocaHandler.malformed_mode = None

        MockNocaHandler.malformed_mode = "session_list_bad"
        bad_list = self._call_tool(
            port,
            self.client_token,
            "desktop_browser",
            {"operation": "session_list"},
        )
        self.assertEqual(self._error_code(bad_list), "upstream_invalid_response")
        MockNocaHandler.malformed_mode = None

    def test_target_ids_are_scoped_to_session_within_lease(self) -> None:
        port = self._start_broker(
            allow_mutations=True,
            enable_terminal=False,
            client_hashes=self.both_hashes,
        )
        sid1 = self._text_payload(
            self._call_tool(port, self.client_token, "desktop_browser", {"operation": "session_initiate"})
        )["session_id"]
        created = self._text_payload(
            self._call_tool(
                port,
                self.client_token,
                "desktop_browser",
                {"operation": "create_new_tab", "session_id": sid1, "url": "https://a.example"},
            )
        )
        new_tid = created["result"]["target_id"]
        sid2 = self._text_payload(
            self._call_tool(port, self.client_token, "desktop_browser", {"operation": "session_initiate"})
        )["session_id"]
        steal = self._call_tool(
            port,
            self.client_token,
            "desktop_browser",
            {"operation": "switch_tab", "session_id": sid2, "target_id": new_tid},
        )
        self.assertEqual(self._error_code(steal), "target_not_owned")
        close = self._call_tool(
            port,
            self.client_token,
            "desktop_browser",
            {"operation": "close_tab", "session_id": sid2, "target_id": new_tid},
        )
        self.assertEqual(self._error_code(close), "target_not_owned")

    def test_snapshot_state_id_per_service_tokens_and_healthz(self) -> None:
        token_file = self.tmp / "ctrl.token"
        token_file.write_text(MockNocaHandler.expected_token + "\n", encoding="utf-8")
        port = self._start_broker(
            allow_mutations=False,
            enable_terminal=False,
            shared_token_file=str(self.tmp / "missing.token"),
            extra_env={
                "BROKER_COMPUTER_TOKEN_FILE": str(token_file),
                "BROKER_BROWSER_TOKEN_FILE": str(token_file),
            },
        )
        with urlopen(f"http://127.0.0.1:{port}/healthz") as resp:
            healthz = json.loads(resp.read().decode("utf-8"))
        self.assertEqual(set(healthz), {"ok", "service", "version"})

        snap = self._call_tool(port, self.client_token, "desktop_a11y_snapshot", {})
        self.assertFalse(snap["isError"])
        search = self._call_tool(
            port,
            self.client_token,
            "desktop_a11y_search",
            {"state_id": "st-snap-1", "query": "hello"},
        )
        self.assertFalse(search["isError"])

        health = self._text_payload(self._call_tool(port, self.client_token, "desktop_health"))
        self.assertTrue(health["controllers"]["computer"]["ok"])
        self.assertTrue(health["controllers"]["browser"]["ok"])


if __name__ == "__main__":
    unittest.main()
