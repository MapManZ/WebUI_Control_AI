"""Post-merge security regression tests for F1-F4 hardening fixes.

Covers:
- F1: CDP extension relay CSWSH/Host/Origin/method/loopback/DoS hardening and
      MV3 extension WebUI URL allowlist & CDP method allowlist.
- F2: Dashboard security headers (CSP nonce, XFO, XCTO, Referrer-Policy, no-store)
      and finite timeout validation on /api/mcp/external/probe.
- F3: Error redaction & relative config_path on Dashboard/Orchestra/Proxy MCP, plus
      JSON-RPC params/arguments object validation and stdin bounded line checks.
- F4: Non-escalation of caller-supplied role in orchestra_set_workdir, cdp_port bounds,
      and HTML escaping including single quote in dashboard.js.
"""
from __future__ import annotations

import base64
import io
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from unittest import mock
import urllib.error
import urllib.request
from pathlib import Path

from src.mcp.orchestra_mcp import MAX_STDIN_LINE_BYTES as ORCH_MAX_LINE, OrchestraMCPServer
from src.mcp.proxy_mcp import MAX_STDIN_LINE_BYTES as PROXY_MAX_LINE, ExternalMCPProxy, probe_external_mcp
from src.webui.dashboard_server import DashboardServer
from tests.dashboard_auth import auth, authenticated_request

REPO_ROOT = Path(__file__).resolve().parent.parent
RELAY_SCRIPT = REPO_ROOT / "src" / "workers" / "cdp_extension_relay.cjs"
EXT_BG_JS = REPO_ROOT / "src" / "webui" / "cdp_extension" / "background.js"
EXT_MANIFEST = REPO_ROOT / "src" / "webui" / "cdp_extension" / "manifest.json"
DASHBOARD_JS = REPO_ROOT / "src" / "webui" / "static" / "dashboard.js"
# Synthetic test credentials, never production values.
EXTENSION_ID = "a" * 32
BRIDGE_TOKEN = "b" * 43
WORKER_TOKEN = "w" * 43


def _unused_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _raw_http_exchange(host: str, port: int, payload: bytes) -> str:
    with socket.create_connection((host, port), timeout=5.0) as sock:
        sock.sendall(payload)
        sock.shutdown(socket.SHUT_WR)
        chunks = []
        while True:
            data = sock.recv(4096)
            if not data:
                break
            chunks.append(data)
        return b"".join(chunks).decode("utf-8", errors="replace")


class TestCDPRelayHardening(unittest.TestCase):
    """Verify F1 hardening in cdp_extension_relay.cjs."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.node_bin = shutil.which("node")
        if not cls.node_bin:
            raise unittest.SkipTest("Node.js not available")
        cls.port = _unused_port()
        cls.proc = subprocess.Popen(
            [cls.node_bin, str(RELAY_SCRIPT), "--port", str(cls.port)],
            env={**os.environ, "ORCHESTRA_CDP_EXTENSION_ID": EXTENSION_ID,
                 "ORCHESTRA_CDP_BRIDGE_TOKEN": BRIDGE_TOKEN,
                 "ORCHESTRA_CDP_WORKER_TOKEN": WORKER_TOKEN},
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
            text=True,
        )
        # Wait for server to listen
        for _ in range(40):
            try:
                req = urllib.request.Request(f"http://127.0.0.1:{cls.port}/json/version", method="GET")
                with urllib.request.urlopen(req, timeout=1.0) as resp:
                    if resp.status == 200:
                        break
            except Exception:
                time.sleep(0.1)
        else:
            cls.tearDownClass()
            raise RuntimeError("cdp_extension_relay.cjs did not start in time")

    @classmethod
    def tearDownClass(cls) -> None:
        if getattr(cls, "proc", None) and cls.proc.poll() is None:
            cls.proc.terminate()
            try:
                cls.proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                cls.proc.kill()

    def test_non_loopback_host_rejected_at_startup(self) -> None:
        res = subprocess.run(
            [self.node_bin, str(RELAY_SCRIPT), "--host", "0.0.0.0", "--port", str(_unused_port())],
            capture_output=True,
            text=True,
            timeout=5,
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("non-loopback", res.stderr.lower())

    def test_http_dns_rebinding_and_cross_origin_rejected(self) -> None:
        # Host DNS rebinding blocked
        resp_dns = _raw_http_exchange(
            "127.0.0.1",
            self.port,
            b"GET /json/list HTTP/1.1\r\nHost: evil.attacker.com:9222\r\nConnection: close\r\n\r\n",
        )
        self.assertTrue(resp_dns.startswith("HTTP/1.1 403"), resp_dns)

        # Cross-origin HTTP request blocked
        resp_origin = _raw_http_exchange(
            "127.0.0.1",
            self.port,
            f"GET /json/version HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\nOrigin: https://evil.example\r\nConnection: close\r\n\r\n".encode(),
        )
        self.assertTrue(resp_origin.startswith("HTTP/1.1 403"), resp_origin)

        # GET /json/new rejected with 405
        resp_get_new = _raw_http_exchange(
            "127.0.0.1",
            self.port,
            f"GET /json/new?https://chatgpt.com/ HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\nX-Orchestra-Worker-Token: {WORKER_TOKEN}\r\nConnection: close\r\n\r\n".encode(),
        )
        self.assertTrue(resp_get_new.startswith("HTTP/1.1 405"), resp_get_new)

        # Cross-site Sec-Fetch-Site rejected on PUT /json/new
        resp_sfs = _raw_http_exchange(
            "127.0.0.1",
            self.port,
            f"PUT /json/new?https://chatgpt.com/ HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\nSec-Fetch-Site: cross-site\r\nConnection: close\r\n\r\n".encode(),
        )
        self.assertTrue(resp_sfs.startswith("HTTP/1.1 403"), resp_sfs)

    def _ws_handshake(self, path: str, *, host: str | None = None, origin: str | None = None, token: str | None = None) -> str:
        ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
        lines = [
            f"GET {path} HTTP/1.1",
            f"Host: {host or f'127.0.0.1:{self.port}'}",
            "Upgrade: websocket",
            "Connection: Upgrade",
            f"Sec-WebSocket-Key: {ws_key}",
            "Sec-WebSocket-Version: 13",
        ]
        if origin is not None:
            lines.append(f"Origin: {origin}")
        if token is not None:
            lines.append(f"Sec-WebSocket-Protocol: orchestra-cdp-v2, auth.{token}")
        payload = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")
        with socket.create_connection(("127.0.0.1", self.port), timeout=3.0) as sock:
            sock.sendall(payload)
            buf = bytearray()
            while b"\r\n\r\n" not in buf:
                chunk = sock.recv(1024)
                if not chunk:
                    break
                buf.extend(chunk)
            return bytes(buf).decode("utf-8", errors="replace")

    def test_ws_cswsh_origins_rejected_and_valid_bridge_allowed(self) -> None:
        # /devtools/page/* must reject Origin: null, evil origin, AND even localhost browser origins
        for bad_origin in ("null", "https://evil.example", "http://127.0.0.1:8765"):
            hdrs = self._ws_handshake("/devtools/page/77", origin=bad_origin, token=WORKER_TOKEN)
            self.assertTrue(hdrs.startswith("HTTP/1.1 403"), f"origin={bad_origin} got {hdrs!r}")

        # /__extension_bridge must reject Origin: null and https:// origins
        for bad_origin in ("null", "https://evil.example", "http://127.0.0.1:8765"):
            hdrs = self._ws_handshake("/__extension_bridge", origin=bad_origin, token=BRIDGE_TOKEN)
            self.assertTrue(hdrs.startswith("HTTP/1.1 403"), f"bridge origin={bad_origin} got {hdrs!r}")

        # DNS rebinding Host on WS upgrade must fail
        hdrs_dns = self._ws_handshake("/devtools/page/77", host="evil.attacker.com:9222")
        self.assertTrue(hdrs_dns.startswith("HTTP/1.1 403"), hdrs_dns)

        # Unknown WS path must return 404 before 101
        hdrs_404 = self._ws_handshake("/unknown/ws/path")
        self.assertTrue(hdrs_404.startswith("HTTP/1.1 404"), hdrs_404)

        # Valid extension origin on /__extension_bridge succeeds
        hdrs_ext = self._ws_handshake("/__extension_bridge", origin="chrome-extension://" + EXTENSION_ID, token=BRIDGE_TOKEN)
        self.assertTrue(hdrs_ext.startswith("HTTP/1.1 101"), hdrs_ext)

        # Non-browser worker connection (no Origin) on /devtools/page/* succeeds
        hdrs_worker = self._ws_handshake("/devtools/page/77", token=WORKER_TOKEN)
        self.assertTrue(hdrs_worker.startswith("HTTP/1.1 101"), hdrs_worker)


    def test_relay_rejects_unprovisioned_credentials(self) -> None:
        env = dict(os.environ)
        for key in ("ORCHESTRA_CDP_EXTENSION_ID", "ORCHESTRA_CDP_BRIDGE_TOKEN", "ORCHESTRA_CDP_WORKER_TOKEN"):
            env.pop(key, None)
        res = subprocess.run([self.node_bin, str(RELAY_SCRIPT), "--port", str(_unused_port())],
                             env=env, capture_output=True, text=True, timeout=5)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("requires extension ID", res.stderr)

    def test_distinct_worker_and_bridge_roles(self) -> None:
        for token in (None, BRIDGE_TOKEN, "x"*43):
            lines = [f"GET /json/list HTTP/1.1", f"Host: 127.0.0.1:{self.port}", "Connection: close"]
            if token is not None:
                lines.append(f"X-Orchestra-Worker-Token: {token}")
            response = _raw_http_exchange("127.0.0.1", self.port, ("\r\n".join(lines) + "\r\n\r\n").encode())
            self.assertTrue(response.startswith("HTTP/1.1 403"))
            self.assertTrue(self._ws_handshake("/devtools/page/77", token=token).startswith("HTTP/1.1 403"))
        for token in (None, WORKER_TOKEN, "x"*43):
            self.assertTrue(self._ws_handshake("/__extension_bridge", origin="chrome-extension://"+EXTENSION_ID,
                                              token=token).startswith("HTTP/1.1 403"))
        self.assertTrue(self._ws_handshake("/__extension_bridge", origin="chrome-extension://"+"c"*32,
                                          token=BRIDGE_TOKEN).startswith("HTTP/1.1 403"))
        self.assertTrue(self._ws_handshake("/__extension_bridge", token=BRIDGE_TOKEN).startswith("HTTP/1.1 403"))
        response = _raw_http_exchange("127.0.0.1", self.port, (
            f"GET /json/list HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\n"
            f"X-Orchestra-Worker-Token: {WORKER_TOKEN}\r\nConnection: close\r\n\r\n").encode())
        self.assertTrue(response.startswith("HTTP/1.1 200"))
        self.assertNotIn(WORKER_TOKEN, response)
        self.assertNotIn(BRIDGE_TOKEN, response)


class TestMV3ExtensionHardening(unittest.TestCase):
    """Verify F1 hardening in MV3 manifest.json and background.js."""

    def test_manifest_excludes_loopback_host_permission(self) -> None:
        manifest = json.loads(EXT_MANIFEST.read_text(encoding="utf-8"))
        perms = manifest.get("host_permissions", [])
        self.assertNotIn("http://127.0.0.1/*", perms)
        self.assertIn("https://chatgpt.com/*", perms)

    def test_background_js_enforces_tab_url_and_cdp_method_allowlists(self) -> None:
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("Node.js not available")

        driver = f"""
const fs = require("node:fs");
const vm = require("node:vm");
const assert = require("node:assert/strict");

const tabsData = [
  {{ id: 10, title: "ChatGPT", url: "https://chatgpt.com/c/123", status: "complete" }},
  {{ id: 20, title: "Dashboard", url: "http://127.0.0.1:8765/", status: "complete" }},
  {{ id: 30, title: "Bank", url: "https://bank.example/account", status: "complete" }},
  {{ id: 40, title: "GLM", url: "https://chatglm.cn/main", status: "complete" }}
];

const createdTabs = new Map();
const attached = [];
let debuggerEvent;
const sandbox = {{
  URL, Set, Number, String, Boolean, Error, Promise, Math, Date, JSON, console,
  setTimeout, clearTimeout,
  WebSocket: function() {{ this.addEventListener = () => {{}}; this.close = () => {{}}; }},
  chrome: {{
    debugger: {{
      onDetach: {{ addListener: () => {{}} }},
      onEvent: {{ addListener: (fn) => {{ debuggerEvent=fn; }} }},
      attach: async (target) => {{ attached.push(target.tabId); }},
      sendCommand: async (target, method, params) => {{
        if (method === "Runtime.enable") {{
          debuggerEvent(target,"Runtime.executionContextCreated",{{context:{{id:1, uniqueId:"ctx-fixture",auxData:{{isDefault:true,frameId:"main"}}}}}});
          return {{}};
        }}
        if (method === "Page.getFrameTree") return {{frameTree:{{frame:{{id:"main",url:tabsData[0].url,loaderId:"loader-fixture"}}}}}};
        assert.equal(params.uniqueContextId,"ctx-fixture");
        return {{okMethod:method}};
      }}
    }},
    tabs: {{
      onRemoved: {{ addListener: () => {{}} }},
      query: async () => tabsData,
      get: async (id) => tabsData.find((t) => t.id === id) || createdTabs.get(id),
      create: async (opts) => {{
        const tab = {{ id: 99, title: "Created", url: opts.url, status: "complete" }};
        createdTabs.set(99, tab);
        return tab;
      }}
    }},
    scripting: {{
      executeScript: async () => [{{ result: true }}]
    }},
    alarms: {{
      create: () => {{}},
      onAlarm: {{ addListener: () => {{}} }}
    }},
    runtime: {{
      onInstalled: {{ addListener: () => {{}} }},
      onStartup: {{ addListener: () => {{}} }}
    }}
  }}
}};

vm.runInNewContext(fs.readFileSync({json.dumps(str(EXT_BG_JS.with_name("browser_actions.js")))}, "utf8"), sandbox);
vm.runInNewContext(fs.readFileSync({json.dumps(str(EXT_BG_JS))}, "utf8"), sandbox);

(async () => {{
  const listed = await sandbox.handleAction("list_tabs", {{}});
  assert.deepEqual(listed.map((t) => t.id), ["10", "40"]);

  await assert.rejects(() => sandbox.handleAction("open_tab", {{ url: "http://127.0.0.1:8765/" }}), /Blocked target URL/);
  await assert.rejects(() => sandbox.handleAction("open_tab", {{ url: "javascript:alert(1)" }}), /Blocked target URL/);
  const opened = await sandbox.handleAction("open_tab", {{ url: "https://chatgpt.com/" }});
  assert.equal(opened.id, "99");

  for (const tabId of [20, 30]) {{
    await assert.rejects(() => sandbox.handleAction("cdp_command", {{ tabId, method: "Orchestra.action", params: {{name: "snapshot", args: {{}}}} }}), /Blocked tab origin/);
  }}
  assert.deepEqual(attached, []);
  for (const method of ["Runtime.evaluate","Network.getAllCookies","Page.navigate","Input.insertText"]) {{
    await assert.rejects(() => sandbox.handleAction("cdp_command", {{ tabId: 10, expectedUrl: "https://chatgpt.com/c/123", method, params: {{}} }}), /Blocked CDP method/);
  }}
  await assert.rejects(
    () => sandbox.handleAction("cdp_command", {{ tabId: 10, expectedUrl: "https://chatgpt.com/c/different", method: "Orchestra.action", params: {{name: "snapshot",args: {{}}}} }}),
    /target binding/
  );
  for (const params of [{{name: "snapshot",args: {{selector: "input"}}}}, {{name: "unknown", args: {{}}}}]) {{
    await assert.rejects(() => sandbox.handleAction("cdp_command", {{ tabId: 10, expectedUrl: "https://chatgpt.com/c/123", method: "Orchestra.action", params }}), /restricted/);
  }}
  assert.deepEqual(attached, []);
  const okRes = await sandbox.handleAction("cdp_command", {{ tabId: 10, expectedUrl: "https://chatgpt.com/c/123", bindingId: "a".repeat(48), method: "Orchestra.action", params: {{name:"snapshot",args:{{}}}} }});
  assert.equal(okRes.result.okMethod, "Runtime.evaluate");
  console.log("EXTENSION_SANDBOX_OK");
}})().catch((err) => {{
  console.error(err);
  process.exit(1);
}});
"""
        proc = subprocess.run([node_bin, "-e", driver], capture_output=True, text=True, timeout=10)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertIn("EXTENSION_SANDBOX_OK", proc.stdout)


class TestDashboardAndMCPHardening(unittest.TestCase):
    """Verify F2, F3, and F4 hardening across Dashboard, OrchestraMCP, and ProxyMCP."""

    def test_dashboard_security_headers_nan_timeout_and_relative_config_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            srv = DashboardServer(
                port=0,
                storage_dir=root / "hub",
                workspace_root=REPO_ROOT,
                external_mcp_path=root / "external.json",
                settings_db_path=root / "settings.db",
                supervisor_runtime_root=root,
            )
            srv.start_background()
            try:
                base = f"http://127.0.0.1:{srv.port}"
                with urllib.request.urlopen(authenticated_request(f"{base}/", srv), timeout=3.0) as r:
                    html = r.read().decode("utf-8")
                    hdrs = {k.lower(): v for k, v in r.headers.items()}
                self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")
                self.assertEqual(hdrs.get("x-frame-options"), "DENY")
                self.assertEqual(hdrs.get("referrer-policy"), "no-referrer")
                self.assertEqual(hdrs.get("cache-control"), "no-store")
                csp = hdrs.get("content-security-policy", "")
                self.assertIn("frame-ancestors 'none'", csp)
                self.assertNotIn("'unsafe-inline'", csp.split("script-src", 1)[1].split(";", 1)[0])
                m = re.search(r"'nonce-([^']+)'", csp)
                self.assertIsNotNone(m, csp)
                nonce = m.group(1)
                self.assertIn(f'<script nonce="{nonce}">', html)
                self.assertNotIn("{{CSP_NONCE}}", html)
                self.assertNotIn("{{CSRF_TOKEN}}", html)

                with urllib.request.urlopen(authenticated_request(f"{base}/api/health", srv), timeout=3.0) as r:
                    h_hdrs = {k.lower(): v for k, v in r.headers.items()}
                self.assertEqual(h_hdrs.get("cache-control"), "no-store")
                self.assertEqual(h_hdrs.get("x-content-type-options"), "nosniff")
                self.assertEqual(h_hdrs.get("x-frame-options"), "DENY")

                with urllib.request.urlopen(authenticated_request(f"{base}/api/mcp/external", srv), timeout=3.0) as r:
                    ext_data = json.loads(r.read().decode("utf-8"))
                self.assertEqual(ext_data["config_path"], "external.json")

                for bad_timeout in ("NaN", "inf", "-inf"):
                    req = urllib.request.Request(
                        f"{base}/api/mcp/external/probe",
                        data=json.dumps({"name": "filesystem", "timeout": bad_timeout}).encode("utf-8"),
                        headers={
                            "Content-Type": "application/json",
                            **auth(srv),
                            "X-Orchestra-CSRF": srv.csrf_token,
                        },
                        method="POST",
                    )
                    with self.assertRaises(urllib.error.HTTPError) as ctx:
                        urllib.request.urlopen(req, timeout=3.0)
                    self.assertEqual(ctx.exception.code, 400)
            finally:
                srv.shutdown()

    def test_orchestra_mcp_validation_redaction_and_role_clamping(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            srv = OrchestraMCPServer(
                hub_store_dir=root / "hub",
                workspace_root=REPO_ROOT,
                external_mcp_path=root / "external.json",
                settings_db_path=root / "settings.db",
            )

            # Non-dict params & arguments rejected with -32602
            bad_params = srv.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": ["bad"]})
            self.assertEqual(bad_params["error"]["code"], -32602)
            bad_args = srv.handle_message({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "orchestra_get_workdir", "arguments": "bad"},
            })
            self.assertEqual(bad_args["error"]["code"], -32602)

            # Secret token redacted on tool execution error
            err_resp = srv.handle_message({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "orchestra_get_supervisor_job",
                    "arguments": {"job_id": "job_sk-secret1234567890abcdef!"},
                },
            })
            self.assertTrue(err_resp["result"]["isError"])
            self.assertNotIn("sk-secret1234567890abcdef", err_resp["result"]["content"][0]["text"])

            # orchestra_set_workdir cannot record caller-claimed reviewer role
            wd_resp = srv.handle_message({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "orchestra_set_workdir",
                    "arguments": {"working_directory": "src/mcp", "role": "reviewer"},
                },
            })
            self.assertFalse(wd_resp["result"]["isError"])
            all_settings = srv.hub_store.settings.get_all_settings()
            self.assertNotEqual(all_settings.get("working_directory_updated_by"), "reviewer")

            # cdp_port bounds enforced
            port_9121 = srv.handle_message({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "orchestra_run_job",
                    "arguments": {"worker_type": "webui_cdp", "goal": "ping", "cdp_port": 9121},
                },
            })
            self.assertTrue(port_9121["result"]["isError"])
            port_80 = srv.handle_message({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "orchestra_run_job",
                    "arguments": {"worker_type": "webui_cdp", "goal": "ping", "cdp_port": 80},
                },
            })
            self.assertTrue(port_80["result"]["isError"])

            # config_path in orchestra_list_external_mcps must not leak absolute root drive
            list_ext = srv.handle_message({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {"name": "orchestra_list_external_mcps", "arguments": {}},
            })
            cfg_out = json.loads(list_ext["result"]["content"][0]["text"])["config_path"]
            self.assertEqual(cfg_out, "external.json")

    def test_stdio_oversized_line_rejected_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            srv = OrchestraMCPServer(
                hub_store_dir=root / "hub",
                workspace_root=REPO_ROOT,
                external_mcp_path=root / "external.json",
                settings_db_path=root / "settings.db",
            )
            oversized = ("x" * (ORCH_MAX_LINE + 32)) + "\n"
            orig_in, orig_out = os.sys.stdin, os.sys.stdout
            try:
                os.sys.stdin = io.StringIO(oversized)
                os.sys.stdout = io.StringIO()
                srv.run_stdio()
                out = json.loads(os.sys.stdout.getvalue().strip())
                self.assertEqual(out["error"]["code"], -32600)
            finally:
                os.sys.stdin, os.sys.stdout = orig_in, orig_out

            proxy = ExternalMCPProxy(config_path=root / "ext.json", workspace_root=REPO_ROOT)
            oversized_p = ("y" * (PROXY_MAX_LINE + 32)) + "\n"
            try:
                os.sys.stdin = io.StringIO(oversized_p)
                os.sys.stdout = io.StringIO()
                proxy.run_stdio()
                out_p = json.loads(os.sys.stdout.getvalue().strip())
                self.assertEqual(out_p["error"]["code"], -32600)
            finally:
                os.sys.stdin, os.sys.stdout = orig_in, orig_out

    def test_proxy_probe_redacts_secret_in_validation_error(self) -> None:
        secret_tok = "tok-super-secret-value-999999"
        with mock.patch("src.mcp.proxy_mcp._check_safety", side_effect=ValueError(f"leaked={secret_tok}")):
            res = probe_external_mcp({
                "name": "bad",
                "command": "python",
                "args": [],
                "env": {"MY_SECRET_TOKEN": secret_tok},
            })
        self.assertFalse(res["available"])
        self.assertNotIn(secret_tok, res["error"])
        self.assertIn("***REDACTED***", res["error"])

    def test_dashboard_js_escapes_single_quote(self) -> None:
        src = DASHBOARD_JS.read_text(encoding="utf-8")
        self.assertIn(".replace(/'/g, \"&#39;\")", src)

    def test_model_sync_csrf_cdp_port_and_catalog_traversal_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            srv = DashboardServer(
                port=0,
                storage_dir=root / "hub",
                workspace_root=REPO_ROOT,
                external_mcp_path=root / "external.json",
                settings_db_path=root / "settings.db",
                supervisor_runtime_root=root,
            )
            srv.start_background()
            try:
                base = f"http://127.0.0.1:{srv.port}"
                # Missing CSRF rejected with 403
                req_no_csrf = urllib.request.Request(
                    f"{base}/api/catalog/models/sync",
                    data=json.dumps({"include_cdp": False}).encode("utf-8"),
                    headers={**auth(srv), "Content-Type": "application/json"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx_csrf:
                    urllib.request.urlopen(req_no_csrf, timeout=3.0)
                self.assertEqual(ctx_csrf.exception.code, 403)

                # Disallowed cdp_port values rejected with 400
                for bad_port in (9121, 80, 70000, True):
                    req_bad_port = urllib.request.Request(
                        f"{base}/api/catalog/models/sync",
                        data=json.dumps({"include_cdp": True, "cdp_port": bad_port}).encode("utf-8"),
                        headers={**auth(srv),
                            "Content-Type": "application/json",
                            "X-Orchestra-CSRF": srv.csrf_token,
                        },
                        method="POST",
                    )
                    with self.assertRaises(urllib.error.HTTPError) as ctx_port:
                        urllib.request.urlopen(req_bad_port, timeout=3.0)
                    self.assertEqual(ctx_port.exception.code, 400, f"Expected 400 for cdp_port={bad_port!r}")

                # Traversal sequences rejected in catalog upsert and DELETE
                req_trav = urllib.request.Request(
                    f"{base}/api/catalog",
                    data=json.dumps({
                        "action": "upsert",
                        "section": "models",
                        "entry": {"id": "bad/../id", "name": "Bad", "provider": "chatgpt"},
                    }).encode("utf-8"),
                    headers={**auth(srv),
                        "Content-Type": "application/json",
                        "X-Orchestra-CSRF": srv.csrf_token,
                    },
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx_trav:
                    urllib.request.urlopen(req_trav, timeout=3.0)
                self.assertEqual(ctx_trav.exception.code, 400)

                req_del_trav = urllib.request.Request(
                    f"{base}/api/catalog/models/bad..id",
                    headers={**auth(srv), "X-Orchestra-CSRF": srv.csrf_token},
                    method="DELETE",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx_del:
                    urllib.request.urlopen(req_del_trav, timeout=3.0)
                self.assertEqual(ctx_del.exception.code, 400)

                # S3: GET /api/catalog/models/discover must ignore include_cli_live and validate provider
                with mock.patch("src.workers.webui_cdp_worker._discover_live_cli_models") as mock_cli_probe:
                    with urllib.request.urlopen(authenticated_request(f"{base}/api/catalog/models/discover?include_cli_live=1", srv), timeout=3.0) as r:
                        disc = json.loads(r.read().decode("utf-8"))
                    self.assertFalse(disc.get("include_cli_live", False))
                    mock_cli_probe.assert_not_called()

                for bad_prov in ("../etc", "bad$prov", "a" * 80):
                    with self.assertRaises(urllib.error.HTTPError) as ctx_dp:
                        urllib.request.urlopen(authenticated_request(f"{base}/api/catalog/models/discover?provider={bad_prov}", srv), timeout=3.0)
                    self.assertEqual(ctx_dp.exception.code, 400)

                    req_sp = urllib.request.Request(
                        f"{base}/api/catalog/models/sync",
                        data=json.dumps({"include_cli_live": False, "include_cdp": False, "provider": bad_prov}).encode("utf-8"),
                        headers={**auth(srv), "Content-Type": "application/json", "X-Orchestra-CSRF": srv.csrf_token},
                        method="POST",
                    )
                    with self.assertRaises(urllib.error.HTTPError) as ctx_sp:
                        urllib.request.urlopen(req_sp, timeout=3.0)
                    self.assertEqual(ctx_sp.exception.code, 400)
            finally:
                srv.shutdown()

    def test_cdp_model_discovery_strict_url_guards_and_no_personal_paths(self) -> None:
        # S4: Ensure no personal host paths exist in webui_cdp_worker.py
        worker_src = (REPO_ROOT / "src" / "workers" / "webui_cdp_worker.py").read_text(encoding="utf-8")
        self.assertNotIn("O:\\AI_Workspace\\Hermes", worker_src)
        self.assertNotIn("C:\\Users\\Mapman", worker_src)

        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("Node.js unavailable")

        cjs_path = REPO_ROOT / "src" / "workers" / "cdp_model_discovery.cjs"
        script = f"""
const assert = require("node:assert/strict");
const mod = require({json.dumps(str(cjs_path))});

// S1: Exact tab origin host & https matching (reject prefix spoofing)
assert.equal(mod.isMatchingAllowedTabUrl("https://claude.ai/chat/123", ["https://claude.ai/"]), true);
assert.equal(mod.isMatchingAllowedTabUrl("https://chatgpt.com/c/abc", ["https://chatgpt.com/"]), true);
assert.equal(mod.isMatchingAllowedTabUrl("https://claude.ai.evil.com/chat", ["https://claude.ai/"]), false);
assert.equal(mod.isMatchingAllowedTabUrl("https://chatgpt.com.attacker.org/", ["https://chatgpt.com/"]), false);
assert.equal(mod.isMatchingAllowedTabUrl("http://claude.ai/chat", ["https://claude.ai/"]), false);
assert.equal(mod.isMatchingAllowedTabUrl("https://evil.com/", ["https://claude.ai/"]), false);

// S2: Strict loopback WebSocket URL validation (reject userinfo bypass & port mismatch)
assert.equal(mod.isAllowedLoopbackWsUrl("ws://127.0.0.1:9222/devtools/page/1", 9222), true);
assert.equal(mod.isAllowedLoopbackWsUrl("ws://localhost:9222/devtools/page/1", 9222), true);
assert.equal(mod.isAllowedLoopbackWsUrl("ws://127.0.0.1:9222@evil.com/devtools", 9222), false);
assert.equal(mod.isAllowedLoopbackWsUrl("ws://127.0.0.1:9121/devtools/page/1", 9222), false);
assert.equal(mod.isAllowedLoopbackWsUrl("wss://127.0.0.1:9222/devtools/page/1", 9222), false);
assert.equal(mod.isAllowedLoopbackWsUrl("ws://127.0.0.1.evil.com:9222/devtools", 9222), false);

console.log("CDP_DISCOVERY_SECURITY_OK");
"""
        proc = subprocess.run([node_bin, "-e", script], capture_output=True, text=True, timeout=10)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertIn("CDP_DISCOVERY_SECURITY_OK", proc.stdout)


if __name__ == "__main__":
    unittest.main()
