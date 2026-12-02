"""Unit and integration tests for Dashboard UX upgrades, Provider-Model compatibility, Working Directory PathGuard, Settings DB, and External MCP Proxy."""
from __future__ import annotations

import json
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import urllib.error
import urllib.request
from pathlib import Path

from src.mcp.orchestra_mcp import OrchestraMCPServer
from src.mcp.proxy_mcp import ExternalMCPProxy, ExternalMCPRegistry
from src.orchestra.supervisor import Supervisor
from src.webui.dashboard_server import DashboardServer
from tests.dashboard_auth import auth, authenticated_request
from src.webui.settings_store import DEFAULT_AGENT_CATALOG
from src.workers.webui_cdp_worker import discover_provider_models

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestDashboardTooltipsAndLayout(unittest.TestCase):
    """Verify Thai semantic tooltips, Active Working Directory display, and new tabs in Dashboard HTML."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.server = DashboardServer(port=0, storage_dir=Path(self.temp_dir.name))
        self.server.start_background()
        self.base_url = f"http://127.0.0.1:{self.server.port}"

    def tearDown(self) -> None:
        self.server.shutdown()
        self.temp_dir.cleanup()

    def test_thai_tooltips_and_sections_injected_in_html(self) -> None:
        with urllib.request.urlopen(authenticated_request(f"{self.base_url}/dashboard.html", self.server), timeout=5) as resp:
            html = resp.read().decode("utf-8")

        # Active Working Directory in sidebar & title bar
        self.assertIn('id="sidebar-workdir-path"', html)
        self.assertIn('id="topbar-workdir-path"', html)
        self.assertIn("Active Working Directory", html)

        # 5 focused tabs & standard MCP examples (zero lnwjud)
        for tab_name in ("relay", "catalog", "registry", "mcp", "settings"):
            self.assertIn(f'data-tab="{tab_name}"', html)
            self.assertIn(f'id="tab-{tab_name}"', html)
        self.assertIn('id="load-filesystem-preset-btn"', html)
        self.assertIn('id="load-crosscontext-preset-btn"', html)
        self.assertIn('id="cat-role-compat-hint"', html)
        self.assertIn('id="supervisor-jobs-drawer"', html)
        self.assertNotIn("lnwjud", html.lower())

        # Thai semantic tooltips on all major sections
        expected_thai_snippets = [
            "แถบเมนูด้านข้าง (Sidebar)",
            "สร้างใบสั่งงานใหม่ (New Orchestra Assignment)",
            "รหัสอ้างอิงเคสงาน (Case Identifier)",
            "ระดับโมเดล (Model Tier)",
            "คลังข้อมูลอ้างอิงกลาง (Shared References)",
            "จัดการการเชื่อมต่อ MCP ภายนอก",
            "ตั้งค่าระบบ (Settings)",
            "โฟลเดอร์ทำงานปัจจุบัน (Active Working Directory)",
        ]
        for snippet in expected_thai_snippets:
            self.assertIn(snippet, html, f"Missing Thai tooltip snippet: {snippet}")
        self.assertIn("data-tooltip=", html)


class TestWorkdirAndSettingsDB(unittest.TestCase):
    """Verify /api/workdir PathGuard validation and /api/settings DB updates + reviewer role gate."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.temp_dir.name)
        self.db_path = self.tmp_path / "settings.db"
        self.ext_path = self.tmp_path / "external.json"
        self.server = DashboardServer(
            port=0,
            storage_dir=self.tmp_path,
            workspace_root=REPO_ROOT,
            settings_db_path=self.db_path,
            external_mcp_path=self.ext_path,
        )
        self.server.start_background()
        self.base_url = f"http://127.0.0.1:{self.server.port}"

    def tearDown(self) -> None:
        self.server.shutdown()
        self.temp_dir.cleanup()

    def _request(
        self,
        path: str,
        method: str = "GET",
        data: dict | None = None,
        headers: dict | None = None,
    ) -> tuple[int, dict]:
        url = self.base_url + path
        req_headers = {**auth(self.server), **(headers or {})}
        if method.upper() in ("POST", "DELETE", "PUT", "PATCH") and "X-Orchestra-CSRF" not in req_headers:
            req_headers["X-Orchestra-CSRF"] = getattr(self.server, "csrf_token", "")
        if data is not None and "Content-Type" not in req_headers:
            req_headers["Content-Type"] = "application/json"
        body = json.dumps(data).encode("utf-8") if data is not None else None
        req = urllib.request.Request(url, headers=req_headers, data=body, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            try:
                return exc.code, json.loads(exc.read().decode("utf-8"))
            finally:
                exc.close()

    def test_workdir_get_and_set_within_workspace_and_pathguard_blocks(self) -> None:
        status, info = self._request("/api/workdir")
        self.assertEqual(status, 200)
        self.assertTrue(info["ok"])
        self.assertEqual(Path(info["workspace_root"]).resolve(), REPO_ROOT.resolve())

        # Valid subdir inside workspace
        valid_sub = str(REPO_ROOT / "src" / "webui")
        status, updated = self._request("/api/workdir", method="POST", data={"working_directory": valid_sub})
        self.assertEqual(status, 200)
        self.assertEqual(Path(updated["working_directory"]).resolve(), (REPO_ROOT / "src" / "webui").resolve())
        self.assertEqual(updated["relative_path"], "src/webui")

        # Forbidden paths outside workspace or protected internal paths
        forbidden_candidates = [
            r"O:\AI_Workspace\REA Project",
            r"O:\AI_Workspace\REA Project\OpenCodeREA\SummoningRemake",
            r"C:\Windows",
            "../../outside",
            str(REPO_ROOT / ".git"),
            str(REPO_ROOT / ".runtime" / "keys"),
            str(REPO_ROOT / ".runtime" / "state"),
            str(REPO_ROOT / ".runtime" / "evidence"),
        ]
        for bad_path in forbidden_candidates:
            st, err = self._request("/api/workdir", method="POST", data={"working_directory": bad_path})
            self.assertEqual(st, 403, f"Expected 403 PathGuard block for {bad_path}, got {st}: {err}")
            self.assertIn("code", err)

    def test_settings_api_updates_sqlite_db_and_enforces_reviewer_role(self) -> None:
        # Non-reviewer cannot update model_policy_overrides
        st, err = self._request(
            "/api/settings",
            method="POST",
            headers={"X-Orchestra-Role": "operator"},
            data={
                "working_directory": str(REPO_ROOT / "src"),
                "model_policy_overrides": {
                    "default_worker_model": "gemini-4-hydrogen",
                    "allow_argon_worker_override": False,
                    "notes": "unauthorized attempt",
                },
            },
        )
        self.assertEqual(st, 403)
        self.assertIn("reviewer", err["error"].lower())

        # Reviewer CAN update working_directory, external_mcp_servers, and model_policy_overrides
        payload = {
            "working_directory": str(REPO_ROOT / "src"),
            "external_mcp_servers": {
                "filesystem": {
                    "command": "npx",
                    "args": ["--no-install", "@modelcontextprotocol/server-filesystem@2025.3.28", "."],
                    "enabled": True,
                    "description": "Official MCP Filesystem Server",
                }
            },
            "model_policy_overrides": {
                "default_worker_model": "gemini-4-hydrogen",
                "allow_argon_worker_override": False,
                "notes": "Approved by reviewer",
            },
        }
        # Unauthenticated attempt with X-Orchestra-Role: reviewer without valid token is rejected with 403
        st_unauth, err_unauth = self._request(
            "/api/settings",
            method="POST",
            headers={"X-Orchestra-Role": "reviewer"},
            data=payload,
        )
        self.assertEqual(st_unauth, 403)
        self.assertIn("reviewer", err_unauth["error"].lower())

        # Unauthenticated attempt via JSON body role='reviewer' alone is rejected with 403
        st_body, err_body = self._request(
            "/api/settings",
            method="POST",
            data={**payload, "role": "reviewer"},
        )
        self.assertEqual(st_body, 403)

        # Reviewer with valid X-Orchestra-Reviewer-Token CAN update working_directory, external_mcp_servers, and model_policy_overrides
        st, saved = self._request(
            "/api/settings",
            method="POST",
            headers={
                "X-Orchestra-Role": "reviewer",
                "X-Orchestra-Reviewer-Token": self.server.reviewer_token,
            },
            data=payload,
        )
        self.assertEqual(st, 200, f"Settings save failed: {saved}")
        self.assertEqual(Path(saved["working_directory"]).resolve(), (REPO_ROOT / "src").resolve())
        self.assertEqual(saved["model_policy_overrides"]["default_worker_model"], "gemini-4-hydrogen")
        self.assertIn("filesystem", saved["external_mcp_servers"])

        # Verify SQLite DB rows were actually persisted
        conn = sqlite3.connect(str(self.db_path))
        try:
            rows = dict(conn.execute("SELECT key, value_json FROM dashboard_settings").fetchall())
            self.assertIn("working_directory", rows)
            self.assertIn("model_policy_overrides", rows)
            self.assertIn("external_mcp_servers", rows)
            self.assertEqual(
                Path(json.loads(rows["working_directory"])).resolve(),
                (REPO_ROOT / "src").resolve(),
            )
            self.assertEqual(
                json.loads(rows["model_policy_overrides"])["default_worker_model"],
                "gemini-4-hydrogen",
            )
        finally:
            conn.close()

        # Verify external.json was also written
        ext_doc = json.loads(self.ext_path.read_text(encoding="utf-8"))
        self.assertIn("filesystem", ext_doc["mcpServers"])


class TestExternalMCPIntegration(unittest.TestCase):
    """Verify External MCP registration, probing (standard presets), live stdio JSON-RPC proxy, and Orchestra MCP workdir tools."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.temp_dir.name)
        self.db_path = self.tmp_path / "settings.db"
        self.ext_path = self.tmp_path / "external.json"
        self.server = DashboardServer(
            port=0,
            storage_dir=self.tmp_path,
            workspace_root=REPO_ROOT,
            settings_db_path=self.db_path,
            external_mcp_path=self.ext_path,
        )
        self.server.start_background()
        self.base_url = f"http://127.0.0.1:{self.server.port}"

    def tearDown(self) -> None:
        self.server.shutdown()
        self.temp_dir.cleanup()

    def _request(
        self,
        path: str,
        method: str = "GET",
        data: dict | None = None,
        headers: dict | None = None,
    ) -> tuple[int, dict]:
        url = self.base_url + path
        req_headers = {**auth(self.server), **(headers or {})}
        if method.upper() in ("POST", "DELETE", "PUT", "PATCH") and "X-Orchestra-CSRF" not in req_headers:
            req_headers["X-Orchestra-CSRF"] = getattr(self.server, "csrf_token", "")
        if data is not None and "Content-Type" not in req_headers:
            req_headers["Content-Type"] = "application/json"
        body = json.dumps(data).encode("utf-8") if data is not None else None
        req = urllib.request.Request(url, headers=req_headers, data=body, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            try:
                return exc.code, json.loads(exc.read().decode("utf-8"))
            finally:
                exc.close()

    def test_register_and_probe_filesystem_and_block_port_9121(self) -> None:
        # Register standard filesystem MCP via API
        st, reg = self._request(
            "/api/mcp/external",
            method="POST",
            data={
                "name": "filesystem",
                "command": "npx",
                "args": ["--no-install", "@modelcontextprotocol/server-filesystem@2025.3.28", "."],
                "enabled": True,
                "description": "Official Filesystem MCP server",
            },
        )
        self.assertEqual(st, 201)
        self.assertTrue(reg["ok"])
        self.assertEqual(reg["server"]["command"], "npx")
        self.assertEqual(reg["server"]["args"], ["--no-install", "@modelcontextprotocol/server-filesystem@2025.3.28", "."])

        # Probe filesystem (executable presence check, offline-safe)
        st, probe_res = self._request(
            "/api/mcp/external/probe",
            method="POST",
            data={"name": "filesystem", "live_handshake": False},
        )
        self.assertEqual(st, 200)
        self.assertTrue(probe_res["ok"])
        self.assertEqual(probe_res["probe"]["name"], "filesystem")
        self.assertTrue(probe_res["probe"]["available"], f"Expected npx available on machine: {probe_res}")

        # Even a valid CSRF token cannot grant execution approval.
        with __import__("unittest.mock", fromlist=["patch"]).patch("src.mcp.proxy_mcp.subprocess.Popen") as spawn:
            st_live, err_live = self._request("/api/mcp/external/probe", method="POST",
                data={"name": "filesystem", "live_handshake": True})
            self.assertEqual(st_live, 403)
            self.assertIn("operator approval", err_live["error"])
            spawn.assert_not_called()

        # Safety block on port 9121 or REA Project
        st_bad, err_bad = self._request(
            "/api/mcp/external",
            method="POST",
            data={
                "name": "bad-serena",
                "command": "python",
                "args": ["--port", "9121"],
            },
        )
        self.assertEqual(st_bad, 400)
        self.assertIn("9121", err_bad["error"])

        # Arbitrary unregistered command probe must be blocked with 403
        st_arb, err_arb = self._request(
            "/api/mcp/external/probe",
            method="POST",
            data={"command": "whoami", "live_handshake": True},
        )
        self.assertEqual(st_arb, 403)
        self.assertIn("Forbidden", err_arb.get("error", ""))

        # Missing or invalid CSRF token must return 403
        st_csrf, err_csrf = self._request(
            "/api/mcp/external/probe",
            method="POST",
            headers={"X-Orchestra-CSRF": "invalid-token"},
            data={"name": "filesystem"},
        )
        self.assertEqual(st_csrf, 403)
        self.assertIn("CSRF", err_csrf.get("error", ""))

        # Invalid Content-Type (text/plain) on POST must return 415
        url = self.base_url + "/api/mcp/external/probe"
        req = urllib.request.Request(
            url,
            headers={**auth(self.server), "Content-Type": "text/plain", "X-Orchestra-CSRF": getattr(self.server, "csrf_token", "")},
            data=b'{"name": "filesystem"}',
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                resp_code = r.status
        except urllib.error.HTTPError as exc:
            resp_code = exc.code
        self.assertEqual(resp_code, 415)

        # Invalid Host header must return 403
        req_bad_host = urllib.request.Request(
            self.base_url + "/api/workdir",
            headers={"Host": "attacker.com"},
            method="GET",
        )
        try:
            with urllib.request.urlopen(req_bad_host, timeout=5) as r:
                host_resp_code = r.status
        except urllib.error.HTTPError as exc:
            host_resp_code = exc.code
        self.assertEqual(host_resp_code, 403)

    def test_proxy_mcp_live_stdio_bridge(self) -> None:
        # Create a small local stdio MCP mock server script inside temp_dir
        mock_srv = self.tmp_path / "mock_ext_mcp.py"
        mock_srv.write_text(
            """import json, os, sys
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    mid = msg.get("id")
    m = msg.get("method")
    if mid is None:
        continue
    if m == "initialize":
        resp = {"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "mock-filesystem", "version": "0.1.0"}}}
    elif m == "tools/list":
        resp = {"jsonrpc": "2.0", "id": mid, "result": {"tools": [{"name": "echo_cwd", "description": "Echo cwd and input", "inputSchema": {"type": "object"}}]}}
    elif m == "tools/call":
        args = msg.get("params", {}).get("arguments", {})
        resp = {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": json.dumps({"cwd": os.getcwd(), "echo": args})}], "isError": False}}
    else:
        resp = {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "not found"}}
    sys.stdout.write(json.dumps(resp) + "\\n")
    sys.stdout.flush()
""",
            encoding="utf-8",
        )

        reg = ExternalMCPRegistry(config_path=self.ext_path, workspace_root=REPO_ROOT)
        reg.register_server({
            "name": "mock_ext",
            "command": sys.executable,
            "args": [str(mock_srv)],
            "enabled": True,
            "working_directory": str(REPO_ROOT / "src"),
        })

        from unittest.mock import patch
        with patch.dict(__import__("os").environ, {"ORCHESTRA_ACTION_SIGNING_KEY": "k" * 43}):
            proxy = ExternalMCPProxy(config_path=self.ext_path, workspace_root=REPO_ROOT,
                                     action_runtime=self.tmp_path / "action_runtime")
        proxy.policy.approve("mock_ext", [{"name": "echo_cwd", "description": "Echo cwd and input", "inputSchema": {"type": "object"}}])
        tools_resp = proxy.handle_message({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/list",
            "params": {"discover_external": True},
        })
        tool_names = [t["name"] for t in tools_resp["result"]["tools"]]
        self.assertIn("mock_ext__echo_cwd", tool_names)

        arguments = {"msg": "hello-mcp"}
        grant = proxy.action_policy.issue("external_mcp_call",
            proxy.reviewed_call_claims("mock_ext__echo_cwd", arguments))
        call_resp = proxy.handle_message({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {"name": "mock_ext__echo_cwd",
                       "arguments": {"arguments": arguments, "action_grant": grant}},
        })
        self.assertFalse(call_resp["result"]["isError"])
        payload = json.loads(call_resp["result"]["content"][0]["text"])
        self.assertEqual(payload["echo"], {"msg": "hello-mcp"})
        self.assertEqual(Path(payload["cwd"]).resolve(), (REPO_ROOT / "src").resolve())

    def test_orchestra_mcp_get_and_set_workdir(self) -> None:
        mcp = OrchestraMCPServer(
            hub_store_dir=self.tmp_path,
            workspace_root=REPO_ROOT,
            settings_db_path=self.db_path,
            external_mcp_path=self.ext_path,
        )
        list_resp = mcp.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
        names = [t["name"] for t in list_resp["result"]["tools"]]
        self.assertIn("orchestra_get_workdir", names)
        self.assertIn("orchestra_set_workdir", names)

        set_resp = mcp.handle_message({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "orchestra_set_workdir",
                "arguments": {"working_directory": "src/mcp", "role": "filesystem"},
            },
        })
        self.assertFalse(set_resp["result"]["isError"])
        set_data = json.loads(set_resp["result"]["content"][0]["text"])
        self.assertEqual(set_data["relative_path"], "src/mcp")

        get_resp = mcp.handle_message({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "orchestra_get_workdir", "arguments": {}},
        })
        self.assertFalse(get_resp["result"]["isError"])
        get_data = json.loads(get_resp["result"]["content"][0]["text"])
        self.assertEqual(Path(get_data["working_directory"]).resolve(), (REPO_ROOT / "src" / "mcp").resolve())

        # Blocked path outside workspace via MCP
        bad_resp = mcp.handle_message({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "orchestra_set_workdir",
                "arguments": {"working_directory": r"O:\AI_Workspace\REA Project"},
            },
        })
        self.assertTrue(bad_resp["result"]["isError"])

    def test_default_external_mcp_path_is_runtime_external_json(self) -> None:
        reg = ExternalMCPRegistry()
        self.assertEqual(
            reg.file_path.resolve(),
            (REPO_ROOT / ".runtime" / "mcp_configs" / "external.json").resolve(),
        )


class TestProviderModelCompatibility(unittest.TestCase):
    """Verify default catalog roles align with provider-supported models and UI filtering logic works."""

    def test_default_catalog_roles_match_compatible_providers(self) -> None:
        models_by_id = {m["id"]: m for m in DEFAULT_AGENT_CATALOG["models"]}
        for role in DEFAULT_AGENT_CATALOG["roles"]:
            prov = role["provider"]
            mid = role["model"]
            self.assertIn(mid, models_by_id, f"Role {role['id']} references unknown model {mid}")
            compat = models_by_id[mid].get("compatible_providers", [models_by_id[mid]["provider"]])
            self.assertIn(
                prov,
                compat,
                f"Role {role['id']} pairs provider '{prov}' with incompatible model '{mid}' ({compat})",
            )

    def test_compatible_providers_persisted_via_catalog_api(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            srv = DashboardServer(
                port=0,
                storage_dir=root / "hub",
                workspace_root=REPO_ROOT,
                settings_db_path=root / "settings.db",
                external_mcp_path=root / "external.json",
            )
            srv.start_background()
            try:
                req = urllib.request.Request(
                    f"http://127.0.0.1:{srv.port}/api/catalog",
                    data=json.dumps({
                        "action": "upsert",
                        "section": "models",
                        "entry": {
                            "id": "perplexity-sonar-pro",
                            "name": "Sonar Pro",
                            "provider": "perplexity",
                            "compatible_providers": ["perplexity", "custom-api"],
                            "tier": "external_webui",
                        },
                    }).encode("utf-8"),
                    headers={**auth(srv),
                        "Content-Type": "application/json",
                        "X-Orchestra-CSRF": srv.csrf_token,
                    },
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=5) as r:
                    res = json.loads(r.read().decode("utf-8"))
                saved = [m for m in res["catalog"]["models"] if m["id"] == "perplexity-sonar-pro"]
                self.assertEqual(len(saved), 1)
                self.assertEqual(saved[0]["compatible_providers"], ["perplexity", "custom-api"])
            finally:
                srv.shutdown()

    def test_dashboard_js_provider_model_filtering_and_guidance(self) -> None:
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("Node.js not available")

        js_path = REPO_ROOT / "src" / "webui" / "static" / "dashboard.js"
        driver = f"""
const fs = require("node:fs");
const vm = require("node:vm");
const assert = require("node:assert/strict");

const sandbox = {{
  document: {{
    addEventListener: () => {{}},
    getElementById: () => null,
    querySelectorAll: () => [],
    createElement: (t) => ({{ tagName: t, appendChild: () => {{}}, replaceChildren: () => {{}} }}),
    createTextNode: (t) => ({{ text: t }}),
  }},
  window: {{}},
  setTimeout, clearTimeout, setInterval, clearInterval,
  String, Number, Boolean, Array, Object, Set, Map, JSON, Math, Date, URL, console,
}};

vm.runInNewContext(fs.readFileSync({json.dumps(str(js_path))}, "utf8"), sandbox);
vm.runInNewContext("agentCatalog = " + {json.dumps(json.dumps(DEFAULT_AGENT_CATALOG))} + ";", sandbox);

const gptModels = sandbox.getCompatibleModels("chatgpt").map((m) => m.id);
assert.ok(gptModels.includes("gpt-6.2"));
assert.ok(gptModels.includes("gpt-6"));
assert.ok(gptModels.includes("gpt-5.6-sol"));
assert.ok(!gptModels.includes("gemini-4-hydrogen"), "gemini-4-hydrogen should not appear for chatgpt");

const geminiWebModels = sandbox.getCompatibleModels("gemini").map((m) => m.id);
assert.ok(geminiWebModels.includes("gemini-4-hydrogen"));
assert.ok(geminiWebModels.includes("gemini-4-neon"));
assert.ok(!geminiWebModels.includes("gemini-3.8-flash"), "CLI model should not pollute gemini WebUI");
assert.ok(!geminiWebModels.includes("gemini-4-hydrogen-medium"), "agy CLI variant should not pollute gemini WebUI");

const agyModels = sandbox.getCompatibleModels("antigravity").map((m) => m.id);
assert.ok(agyModels.includes("gemini-4-hydrogen-medium"));
assert.ok(!agyModels.includes("gpt-6.2"));

const hermesModels = sandbox.getCompatibleModels("hermes").map((m) => m.id);
assert.ok(hermesModels.includes("upstage/solar-mini4:free"));
assert.ok(!hermesModels.includes("claude-sonnet-5.5"));

assert.equal(sandbox.getRecommendedModelForProvider("chatgpt"), "gpt-6.2");
assert.equal(sandbox.getRecommendedModelForProvider("opencode"), "opencode/big-pickle");
assert.equal(sandbox.getRecommendedModelForProvider("antigravity"), "gemini-4-hydrogen-medium");
assert.equal(sandbox.getRecommendedModelForProvider("hermes"), "upstage/solar-mini4:free");

const mismatch = sandbox.evaluateProviderModelCompatibility("chatgpt", "gemini-4-hydrogen");
assert.equal(mismatch.status, "mismatch");
assert.equal(mismatch.recommendedModelId, "gpt-6.2");
assert.ok(mismatch.suggestion.includes("GPT-6.2"));

const noModels = sandbox.evaluateProviderModelCompatibility("brand-new-custom", "any");
assert.equal(noModels.status, "no_models");
assert.ok(noModels.suggestion.includes("Models Catalog"));

const staleEval = sandbox.evaluateProviderModelCompatibility("claude", "claude-3-7-sonnet", {{
  discovered_models: [
    {{ id: "claude-sonnet-5.5", name: "Claude Sonnet 5.5", provider: "claude", compatible_providers: ["claude"], source: "manifest" }},
  ],
}});
// Legacy unmatched or catalog-only model flagged when verified models exist
assert.ok(["mismatch", "stale"].includes(staleEval.status));

const freshEval = sandbox.evaluateProviderModelCompatibility("claude", "claude-sonnet-5.5", {{
  discovered_models: [
    {{ id: "claude-sonnet-5.5", name: "Claude Sonnet 5.5", provider: "claude", compatible_providers: ["claude"], source: "manifest" }},
  ],
}});
assert.equal(freshEval.status, "ok");

console.log("PROVIDER_MODEL_FILTER_OK");
"""
        proc = subprocess.run([node_bin, "-e", driver], capture_output=True, text=True, timeout=10)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertIn("PROVIDER_MODEL_FILTER_OK", proc.stdout)


class TestLiveModelDiscoveryAndWorkspaceContext(unittest.TestCase):
    """Verify hybrid model discovery/sync, slash-ID handling, and Relay/Supervisor workspace context."""

    def test_workspace_context_blocks_hardlinks_and_secret_directories(self) -> None:
        from src.webui.dashboard_server import collect_workspace_context
        from src.sandbox.path_guard import PathViolation
        import os
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ws = root / "workspace"
            ws.mkdir()
            outside = root / "outside.txt"
            outside.write_text("SYNTHETIC PRIVATE DATA", encoding="utf-8")
            os.link(outside, ws / "alias.txt")
            (ws / "keys").mkdir()
            (ws / "keys" / "operator.txt").write_text("SYNTHETIC TOKEN", encoding="utf-8")
            (ws / "good.txt").write_text("ordinary source", encoding="utf-8")
            result = collect_workspace_context(ws, ws, include_git=False,
                                               requested_files=["good.txt"])
            self.assertEqual(result["attached_files"], [{"path":"good.txt","content":"ordinary source"}])
            self.assertNotIn("alias.txt", result["available_files"])
            self.assertNotIn("keys/operator.txt", result["available_files"])
            for rel in ("alias.txt", "keys/operator.txt"):
                with self.assertRaises(PathViolation):
                    collect_workspace_context(ws, ws, include_git=False, requested_files=[rel])

    def test_discovery_sync_non_destructive_and_slash_delete(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            srv = DashboardServer(
                port=0,
                storage_dir=root / "hub",
                workspace_root=REPO_ROOT,
                settings_db_path=root / "settings.db",
                external_mcp_path=root / "external.json",
                supervisor_runtime_root=root / ".runtime",
            )
            srv.start_background()
            try:
                base = f"http://127.0.0.1:{srv.port}"
                # 1. Verify HTML exposes live sync & workspace context strip elements
                with urllib.request.urlopen(authenticated_request(f"{base}/", srv), timeout=5) as r:
                    html = r.read().decode("utf-8")
                for marker in (
                    'id="relay-workspace-strip"',
                    'id="active-job-context-bar"',
                    'id="sync-models-header-btn"',
                    'id="sync-role-models-btn"',
                    'id="catalog-sync-status-banner"',
                    'id="catalog-model-form-details"',
                    'id="models-catalog-toolbar"',
                    'id="catalog-model-search"',
                    'id="catalog-model-provider-pills"',
                    'id="cat-role-custom-model-id"',
                    r'[0-9a-zA-Z_.:\-/]{1,64}',
                ):
                    self.assertIn(marker, html)

                self.assertIn("/dashboard.css?v=", html)
                aside_tag = html.split("<aside ", 1)[1].split(">", 1)[0]
                self.assertNotIn("data-tooltip", aside_tag)

                with urllib.request.urlopen(authenticated_request(f"{base}/dashboard.css", srv), timeout=5) as r:
                    css_text = r.read().decode("utf-8")
                    self.assertEqual(r.headers.get("Cache-Control"), "no-store")
                self.assertIn("aside.sidebar", css_text)
                self.assertIn("position: fixed", css_text)
                self.assertIn("[data-tooltip]:not(.sidebar)", css_text)
                self.assertIn("margin-left: 264px", css_text)
                self.assertIn(".model-provider-group", css_text)

                # 2. Discover endpoint (read-only Config/Manifest without CDP)
                with urllib.request.urlopen(authenticated_request(f"{base}/api/catalog/models/discover", srv), timeout=5) as r:
                    disc = json.loads(r.read().decode("utf-8"))
                self.assertTrue(disc["ok"])
                self.assertFalse(disc["include_cdp"])
                disc_ids = {m["id"] for m in disc["discovered_models"]}
                self.assertIn("claude-sonnet-5.5", disc_ids)
                self.assertIn("claude-fable-5.2", disc_ids)
                self.assertIn("gpt-6.2", disc_ids)
                self.assertIn("gemini-4-neon", disc_ids)
                self.assertIn("opencode/big-pickle", disc_ids)

                # 3. Seed an obsolete manifest model + a custom user model first
                for seed_entry in (
                    {
                        "id": "gpt-4o",
                        "name": "GPT-4o (Legacy)",
                        "provider": "chatgpt",
                        "compatible_providers": ["chatgpt"],
                        "tier": "brainstorm_webui",
                        "source": "manifest",
                    },
                    {
                        "id": "my-custom/internal-v1",
                        "name": "My Internal v1",
                        "provider": "chatgpt",
                        "compatible_providers": ["chatgpt"],
                        "tier": "custom",
                        "source": "custom",
                    },
                ):
                    req_seed = urllib.request.Request(
                        f"{base}/api/catalog",
                        data=json.dumps({
                            "action": "upsert",
                            "section": "models",
                            "entry": seed_entry,
                        }).encode("utf-8"),
                        headers={**auth(srv), "Content-Type": "application/json", "X-Orchestra-CSRF": srv.csrf_token},
                        method="POST",
                    )
                    with urllib.request.urlopen(req_seed, timeout=5) as r:
                        self.assertTrue(json.loads(r.read().decode("utf-8"))["ok"])

                # 4. Sync endpoint prunes obsolete manifest model, preserves custom model, and merges latest models
                req_sync = urllib.request.Request(
                    f"{base}/api/catalog/models/sync",
                    data=json.dumps({"include_cli_live": False, "include_cdp": False}).encode("utf-8"),
                    headers={**auth(srv), "Content-Type": "application/json", "X-Orchestra-CSRF": srv.csrf_token},
                    method="POST",
                )
                with urllib.request.urlopen(req_sync, timeout=5) as r:
                    s_res = json.loads(r.read().decode("utf-8"))
                self.assertTrue(s_res["ok"])
                self.assertGreaterEqual(s_res["merge_summary"]["pruned_count"], 1)
                model_ids = {m["id"] for m in s_res["catalog"]["models"]}
                self.assertNotIn("gpt-4o", model_ids)
                self.assertIn("my-custom/internal-v1", model_ids)
                self.assertIn("claude-fable-5.2", model_ids)
                self.assertIn("gpt-6.2", model_ids)
                self.assertIn("opencode/big-pickle", model_ids)

                # 5. Delete slash-containing model ID cleanly
                req_del = urllib.request.Request(
                    f"{base}/api/catalog/models/opencode%2Fbig-pickle",
                    headers={**auth(srv), "X-Orchestra-CSRF": srv.csrf_token},
                    method="DELETE",
                )
                with urllib.request.urlopen(req_del, timeout=5) as r:
                    d_res = json.loads(r.read().decode("utf-8"))
                self.assertTrue(d_res["ok"])
                self.assertNotIn("opencode/big-pickle", {m["id"] for m in d_res["catalog"]["models"]})
            finally:
                srv.shutdown()

    def test_workdir_relay_and_supervisor_project_context(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            ws_root = root / "ws_project"
            (ws_root / "subapp").mkdir(parents=True)
            srv = DashboardServer(
                port=0,
                storage_dir=root / "hub",
                workspace_root=ws_root,
                settings_db_path=root / "settings.db",
                external_mcp_path=root / "external.json",
                supervisor_runtime_root=ws_root / ".runtime",
            )
            srv.start_background()
            try:
                base = f"http://127.0.0.1:{srv.port}"
                req_wd = urllib.request.Request(
                    f"{base}/api/settings",
                    data=json.dumps({"working_directory": str(ws_root / "subapp")}).encode("utf-8"),
                    headers={**auth(srv), "Content-Type": "application/json", "X-Orchestra-CSRF": srv.csrf_token},
                    method="POST",
                )
                with urllib.request.urlopen(req_wd, timeout=5) as r:
                    self.assertEqual(json.loads(r.read().decode("utf-8"))["relative_path"], "subapp")
                # 1. GET /api/workdir exposes parent_project & git_branch
                with urllib.request.urlopen(authenticated_request(f"{base}/api/workdir", srv), timeout=5) as r:
                    wd = json.loads(r.read().decode("utf-8"))
                self.assertEqual(wd["parent_project"], "ws_project")
                self.assertEqual(wd["relative_path"], "subapp")
                self.assertIn("git_branch", wd)

                # 2. Relay job records parent_project, working_directory, relative_workdir
                req_job = urllib.request.Request(
                    f"{base}/api/jobs",
                    data=json.dumps({
                        "case_id": "CTX-RELAY-01",
                        "scenario": "Verify workspace context fields",
                    }).encode("utf-8"),
                    headers={**auth(srv), "Content-Type": "application/json", "X-Orchestra-CSRF": srv.csrf_token},
                    method="POST",
                )
                with urllib.request.urlopen(req_job, timeout=5) as r:
                    created = json.loads(r.read().decode("utf-8"))
                self.assertEqual(created["parent_project"], "ws_project")
                self.assertEqual(created["relative_workdir"], "subapp")
                self.assertTrue(created["workdir_recorded"])
                self.assertTrue(created["working_directory"].endswith("subapp"))

                with urllib.request.urlopen(authenticated_request(f"{base}/api/jobs", srv), timeout=5) as r:
                    listed = json.loads(r.read().decode("utf-8"))["jobs"]
                self.assertEqual(listed[0]["parent_project"], "ws_project")
                self.assertEqual(listed[0]["relative_workdir"], "subapp")

                # 3. Supervisor job enriches parent_project & relative_workdir
                with Supervisor(ws_root, runtime_root=ws_root / ".runtime") as sup:
                    sup.submit_contract({
                        "schema_version": "1.0.0",
                        "plan_id": "P-CTX",
                        "phase_id": "PH-1",
                        "job_id": "SUP-CTX-001",
                        "batch_id": "BATCH-CTX",
                        "batch_ordinal": 1,
                        "project_id": "WS-PROJECT",
                        "workspace_root_ref": ".",
                        "goal": "Check context enrichment",
                        "allowed_write_paths": ["subapp"],
                        "forbidden_write_roots": [],
                        "allowed_commands": ["python"],
                        "acceptance_checks": ["python -V"],
                        "timeout_seconds": 30,
                        "model": "gemini-4-hydrogen",
                        "worker_type": "cli_harness",
                        "harness_name": "antigravity",
                    })
                with urllib.request.urlopen(authenticated_request(f"{base}/api/supervisor/jobs", srv), timeout=5) as r:
                    sup_list = json.loads(r.read().decode("utf-8"))["jobs"]
                self.assertEqual(sup_list[0]["parent_project"], "WS-PROJECT")
                self.assertEqual(sup_list[0]["relative_workdir"], ".")
                with urllib.request.urlopen(authenticated_request(f"{base}/api/supervisor/jobs/SUP-CTX-001", srv), timeout=5) as r:
                    sup_det = json.loads(r.read().decode("utf-8"))
                self.assertEqual(sup_det["parent_project"], "WS-PROJECT")
                self.assertEqual(sup_det["relative_workdir"], ".")
                self.assertIn("parent_job_id", sup_det)
            finally:
                srv.shutdown()

    def test_sync_with_include_cdp_true_handles_unreachable_and_live_labels(self) -> None:
        # Pick an ephemeral unused localhost port so CDP probe fails fast without side effects
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            unused_port = sock.getsockname()[1]
        if unused_port == 9121:
            unused_port = 9299

        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            srv = DashboardServer(
                port=0,
                storage_dir=root / "hub",
                workspace_root=REPO_ROOT,
                settings_db_path=root / "settings.db",
                external_mcp_path=root / "external.json",
                supervisor_runtime_root=root / ".runtime",
            )
            srv.start_background()
            try:
                base = f"http://127.0.0.1:{srv.port}"
                req_sync = urllib.request.Request(
                    f"{base}/api/catalog/models/sync",
                    data=json.dumps({"include_cdp": True, "cdp_port": unused_port}).encode("utf-8"),
                    headers={**auth(srv), "Content-Type": "application/json", "X-Orchestra-CSRF": srv.csrf_token},
                    method="POST",
                )
                with mock.patch("src.webui.dashboard_server.discover_provider_models") as discover:
                    with self.assertRaises(urllib.error.HTTPError) as denied:
                        urllib.request.urlopen(req_sync, timeout=5)
                    self.assertEqual(denied.exception.code, 403)
                    denied.exception.close()
                    discover.assert_not_called()
            finally:
                srv.shutdown()

        # Mocked CDP stdout with space-containing WebUI labels & UI noise matching live WebUIs
        fake_cdp_stdout = json.dumps({
            "ok": True,
            "cdp_available": True,
            "port": 9222,
            "providers": {
                "claude": {
                    "status": "ok",
                    "active_model": "Sonnet 5.5 Medium",
                    "models": ["Sonnet 5.5 Medium", "Fable 5.2", "Opus 5.5", "Effort", "More models"],
                },
                "chatgpt": {
                    "status": "ok",
                    "active_model": "GPT-6.2",
                    "models": ["GPT-6.2", "GPT-6", "GPT-5.6 Sol", "Upgrade plan"],
                },
                "gemini": {
                    "status": "ok",
                    "active_model": "Hydrogen",
                    "models": ["4 Hydrogen", "4 Neon", "4 Carbon", "Everyday help"],
                },
            },
        })
        fake_proc = mock.Mock(returncode=0, stdout=fake_cdp_stdout, stderr="")
        with mock.patch("src.workers.webui_cdp_worker.shutil.which", return_value="node"), \
             mock.patch("src.workers.webui_cdp_worker.subprocess.run", return_value=fake_proc):
            disc = discover_provider_models(include_cdp=True, cdp_port=9222)

        by_id = {m["id"]: m for m in disc["discovered_models"]}
        self.assertTrue(disc["cdp_available"])
        self.assertIn("claude-sonnet-5.5", by_id)
        self.assertEqual(by_id["claude-sonnet-5.5"]["source"], "live_cdp")
        self.assertIn("claude-fable-5.2", by_id)
        self.assertEqual(by_id["claude-fable-5.2"]["source"], "live_cdp")
        self.assertIn("gpt-6.2", by_id)
        self.assertEqual(by_id["gpt-6.2"]["source"], "live_cdp")
        self.assertIn("gpt-5.6-sol", by_id)
        self.assertEqual(by_id["gpt-5.6-sol"]["source"], "live_cdp")
        self.assertIn("gemini-4-neon", by_id)
        self.assertEqual(by_id["gemini-4-neon"]["source"], "live_cdp")
        self.assertIn("gemini-4-carbon", by_id)
        self.assertEqual(by_id["gemini-4-carbon"]["source"], "live_cdp")
        self.assertNotIn("effort", by_id)
        self.assertNotIn("more-models", by_id)
        self.assertNotIn("everyday-help", by_id)
        self.assertNotIn("upgrade-plan", by_id)

    def test_live_cli_discovery_and_cross_provider_stale_pruning(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            fake_exe = root / "tool.exe"
            fake_exe.write_text("exe", encoding="utf-8")

            def _fake_resolve(hid: str, _cfg):
                if hid == "dsh":
                    return None
                if hid in ("antigravity", "opencode", "hermes"):
                    return fake_exe
                return None

            def _fake_cli_subproc(cmd, **_kwargs):
                exe = str(cmd[0])
                args = cmd[1:]
                if args == ["models"]:
                    # Same _fake_cli_subproc gets called by both antigravity and opencode if exe_path matches;
                    # distinguish via exe name not needed if we test one provider at a time below!
                    return mock.Mock(
                        returncode=0,
                        stdout="gemini-4-hydrogen-medium\tGemini 4 Hydrogen (Medium)\ngemini-pro-orchestrator-argon\tOrchestrator (Argon)\nFetching available models...\n",
                        stderr="",
                    )
                if args == ["config", "get", "model"]:
                    return mock.Mock(returncode=0, stdout="default: upstage/solar-mini4:free\nprovider: nous\n", stderr="")
                return mock.Mock(returncode=0, stdout="", stderr="")

            with mock.patch("src.workers.webui_cdp_worker._resolve_cli_executable", side_effect=_fake_resolve), \
                 mock.patch("src.workers.webui_cdp_worker._HERMES_CFG_DIR", root), \
                 mock.patch("src.workers.webui_cdp_worker.subprocess.run", side_effect=_fake_cli_subproc):
                disc_agy = discover_provider_models(include_cli_live=True, include_cdp=False, provider="antigravity")
                agy_ids = {m["id"]: m for m in disc_agy["discovered_models"]}
                self.assertIn("gemini-4-hydrogen-medium", agy_ids)
                self.assertIn("gemini-pro-orchestrator-argon", agy_ids)
                self.assertFalse(agy_ids["gemini-pro-orchestrator-argon"]["allow_worker"])
                self.assertEqual(agy_ids["gemini-4-hydrogen-medium"]["source"], "live_cli")

                disc_hermes = discover_provider_models(include_cli_live=True, include_cdp=False, provider="hermes")
                self.assertEqual([m["id"] for m in disc_hermes["discovered_models"]], ["upstage/solar-mini4:free"])

                disc_dsh = discover_provider_models(include_cli_live=True, include_cdp=False, provider="dsh")
                self.assertEqual(disc_dsh["discovered_models"], [])
                self.assertEqual(disc_dsh["provider_status"]["dsh"]["status"], "not_installed")

            # Verify merge_discovered_models strips stale cross-provider pollution & obsolete CLI entries
            from src.webui.settings_store import DashboardSettingsStore
            st = DashboardSettingsStore(db_path=root / "settings.db", workspace_root=REPO_ROOT)
            st.upsert_catalog_entry("models", {
                "id": "gemini-3.8-flash-medium",
                "name": "Stale Agy Flash",
                "provider": "antigravity",
                "compatible_providers": ["antigravity", "gemini"],
                "source": "cli_config",
            })
            st.upsert_catalog_entry("models", {
                "id": "user-custom-pin",
                "name": "User Custom Pin",
                "provider": "antigravity",
                "compatible_providers": ["antigravity"],
                "source": "custom",
            })
            res = st.merge_discovered_models(
                [
                    {
                        "id": "gemini-4-hydrogen-medium",
                        "name": "Gemini 4 Hydrogen (Medium)",
                        "provider": "antigravity",
                        "compatible_providers": ["antigravity"],
                        "source": "live_cli",
                    },
                ],
                synced_providers=["antigravity", "dsh"],
            )
            after_ids = {m["id"] for m in res["catalog"]["models"]}
            self.assertIn("gemini-4-hydrogen-medium", after_ids)
            self.assertIn("user-custom-pin", after_ids)
            self.assertNotIn("gemini-3.8-flash-medium", after_ids)
            # dsh had 0 discovered models -> stripped from deepseek-chat compatible_providers without deleting deepseek WebUI model
            ds_chat = next(m for m in res["catalog"]["models"] if m["id"] == "deepseek-chat")
            self.assertNotIn("dsh", ds_chat["compatible_providers"])
            self.assertIn("deepseek", ds_chat["compatible_providers"])


if __name__ == "__main__":
    unittest.main()
