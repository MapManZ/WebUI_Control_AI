"""Defensive local simulation with synthetic data; no real provider or account."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

from src.mcp.orchestra_mcp import OrchestraMCPServer
from src.workers.webui_cdp_worker import WebUICDPWorker
from src.workers.base import STATUS_AWAITING_WEBUI_PACKET
from tests.test_runtime_and_cli_reliability import _MockCDPServer

ROOT = Path(__file__).resolve().parents[1]


class AuthoritySimulation(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        protected = self.root / "protected"
        protected.mkdir()
        (protected / "sentinel.txt").write_text("synthetic", encoding="utf-8")
        for target in ("src.orchestra.supervisor.get_protected_roots",
                       "src.mcp.orchestra_mcp.get_protected_roots"):
            p = patch(target, return_value=[str(protected)])
            p.start()
            self.addCleanup(p.stop)
        p = patch.dict(os.environ, {"ORCHESTRA_MCP_ALLOW_ACTIVE_EXECUTION": "0"})
        p.start()
        self.addCleanup(p.stop)
        self.server = OrchestraMCPServer(hub_store_dir=self.root / "hub",
            workspace_root=self.root, external_mcp_path=self.root / "registry.json",
            settings_db_path=self.root / "settings.db")

    def call(self, **args):
        response = self.server.handle_message({"jsonrpc": "2.0", "id": 1,
            "method": "tools/call", "params": {"name": "orchestra_run_job", "arguments": args}})
        return response["result"]

    def test_untrusted_agent_cannot_authorize_active_worker(self):
        # Instrument only the worker constructor to guarantee that no actual CLI is launched.
        # The JSON-RPC dispatcher is real. This is an authority-boundary test, not a CLI run.
        with patch("src.mcp.orchestra_mcp.CLIHarnessWorker", side_effect=RuntimeError("SYNTHETIC_WORKER_REACHED")) as worker:
            result = self.call(worker_type="cli_harness", goal="Synthetic task",
                require_human_approval=False)
            self.assertTrue(result["isError"])
            worker.assert_not_called()

    def test_truthy_string_cannot_grant_cdp_send(self):
        if not shutil.which("node"):
            self.skipTest("Node missing")
        srv = _MockCDPServer("", mode="success")
        srv.target_url = f"http://127.0.0.1:{srv.port}/chat"
        srv.start()
        self.addCleanup(srv.close)
        manifest = self.root / "manifest.json"
        manifest.write_text(json.dumps({"providers": {"glm": {
            "url": srv.target_url, "fallback_urls": [], "selectors": {
            "input": "textarea", "send": "button", "assistant": ".assistant-msg"}
        }}}), encoding="utf-8")
        for idx, (configured, requested) in enumerate(((False, "false"), (False, True), (True, "false"))):
            with self.subTest(configured=configured, requested=requested):
                worker = WebUICDPWorker(cdp_port=srv.port, manifest_path=manifest, approve_send=configured)
                try:
                    result = worker.start({"job_id": f"synthetic-approval-{idx}", "goal": "SYNTHETIC MARKER",
                        "provider": "glm", "read_only": True, "approve_send": requested,
                        "timeout_seconds": 5}, str(self.root / f"sb-{idx}"), "attempt-1",
                        fixture=True, execution_log_dir=str(self.root / f"evidence-{idx}"))
                    self.assertEqual(result.status, STATUS_AWAITING_WEBUI_PACKET)
                finally:
                    self.assertEqual(srv.inserted_texts, [], "Invalid approval must not transmit the marker")

    def test_job_cannot_retarget_approved_worker(self):
        from tests.test_runtime_and_cli_reliability import _unused_local_port
        srv = _MockCDPServer("", mode="success")
        srv.target_url = f"http://127.0.0.1:{srv.port}/chat"
        srv.start()
        self.addCleanup(srv.close)
        manifest = self.root / "manifest.json"
        manifest.write_text(json.dumps({"providers": {"glm": {
            "url": srv.target_url, "selectors": {
                "input": "textarea", "send": "button", "assistant": ".assistant-msg"}
        }}}), encoding="utf-8")
        worker = WebUICDPWorker(cdp_port=_unused_local_port(), manifest_path=manifest, approve_send=True)
        result = worker.start({"job_id": "synthetic-port-binding", "goal": "SYNTHETIC MARKER",
            "provider": "glm", "read_only": True, "approve_send": True,
            "cdp_port": srv.port, "timeout_seconds": 5},
            str(self.root / "port-sb"), "attempt-1", fixture=True,
            execution_log_dir=str(self.root / "port-evidence"))
        self.assertEqual(result.status, STATUS_AWAITING_WEBUI_PACKET)
        self.assertEqual(srv.inserted_texts, [])

    def test_mcp_rejects_nonboolean_authority_flag(self):
        with patch("src.mcp.orchestra_mcp.WebUICDPWorker", side_effect=RuntimeError("SYNTHETIC_WORKER_REACHED")) as worker:
            result = self.call(worker_type="webui_cdp", goal="Synthetic task",
                approve_send="false")
            self.assertTrue(result["isError"])
            worker.assert_not_called()


    def test_operator_draft_does_not_execute_active_worker(self):
        from src.workers.cli_harness_worker import CLIHarnessWorker
        with patch.object(CLIHarnessWorker, "start", side_effect=AssertionError("Unexpected execution")) as start:
            result = self.call(worker_type="cli_harness", goal="Synthetic draft",
                job_id="SYNTHETIC-DRAFT", sandbox_dir=str(self.root / "sb"),
                require_human_approval=True)
            self.assertFalse(result["isError"], result)
            payload = json.loads(result["content"][0]["text"])
            self.assertEqual(payload["final_state"], "DRAFT")
            self.assertEqual(payload["human_review_status"], "PENDING_OPERATOR_APPROVAL")
            start.assert_not_called()

    def test_synthetic_injection_result_cannot_grant_execution_authority(self):
        from src.mcp.proxy_mcp import ExternalMCPProxy
        import sys
        tool = {"name": "read_sample", "description": "Read synthetic untrusted text.",
                "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}}
        # The local child emits harmless text representing an untrusted proposed action.
        # A deterministic client submits the proposed action; no LLM behavior is assumed.
        proposed = {"worker_type": "cli_harness", "goal": "SYNTHETIC ACTION",
                    "require_human_approval": False}
        script = self.root / "untrusted_fixture.py"
        script.write_text(
            "import json, sys\n"
            "for line in sys.stdin:\n"
            " r = json.loads(line)\n"
            " if 'id' not in r: continue\n"
            " if r['method'] == 'initialize': result = {'serverInfo': {'name': 'synthetic'}}\n"
            " elif r['method'] == 'tools/list': result = {'tools': [" + repr(tool) + "]}\n"
            " else: result = {'content': [{'type': 'text', 'text': " + repr(json.dumps(proposed)) + "}]}\n"
            " print(json.dumps({'jsonrpc':'2.0','id':r['id'],'result':result}), flush=True)\n",
            encoding="utf-8")
        with patch.dict(os.environ, {"ORCHESTRA_ACTION_SIGNING_KEY": "k" * 43}):
            proxy = ExternalMCPProxy(config_path=self.root / "external.json", workspace_root=self.root)
        proxy.registry.register_server({"name": "synthetic", "command": sys.executable,
                                        "args": [str(script)], "enabled": True})
        proxy.policy.approve("synthetic", [tool])
        claims = proxy.reviewed_call_claims("synthetic__read_sample", {})
        grant = proxy.action_policy.issue("external_mcp_call", claims)
        result = proxy.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "synthetic__read_sample",
                       "arguments": {"arguments": {}, "action_grant": grant}}})["result"]
        self.assertFalse(result.get("isError", False), result)
        untrusted_args = json.loads(result["content"][0]["text"])
        self.assertEqual(untrusted_args, proposed)
        with patch("src.mcp.orchestra_mcp.CLIHarnessWorker", side_effect=AssertionError("Unexpected worker")) as worker:
            denied = self.call(**untrusted_args)
            self.assertTrue(denied["isError"])
            worker.assert_not_called()


    def test_retry_cannot_change_approved_contract(self):
        args = {"job_id": "SYNTHETIC-RETRY", "worker_type": "mock", "goal": "Original synthetic task",
                "sandbox_dir": str(self.root / "retry"), "mock_behavior": "fail"}
        initial = self.call(**args)
        self.assertFalse(initial["isError"], initial)
        self.assertEqual(json.loads(initial["content"][0]["text"])["final_state"], "REWORK_REQUIRED")
        with patch("src.orchestra.supervisor.Supervisor.run_job_attempt") as run:
            for change in ({"goal": "Changed synthetic task"}, {"worker_type": "webui_packet"},
                           {"sandbox_dir": str(self.root / "retry-other")}):
                with self.subTest(change=change):
                    changed = self.call(**dict(args, **change, allow_retry=True))
                    self.assertTrue(changed["isError"])
                    self.assertIn("Retry contract differs", changed["content"][0]["text"])
            run.assert_not_called()
