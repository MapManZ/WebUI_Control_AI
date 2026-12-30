"""Regression tests for MCP preflight authority and truthful cancellation."""
from pathlib import Path
import os
import tempfile
import unittest
import json
import shutil
import subprocess
from unittest.mock import patch, Mock

from src.mcp.orchestra_mcp import OrchestraMCPServer
from src.orchestra.supervisor import Supervisor
from src.state import fsm
from tests.e2e import Env


class DispatchBoundaryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        with patch.dict(os.environ, {"ORCHESTRA_ACTION_SIGNING_KEY": "k" * 43,
                                     "ORCHESTRA_MCP_ALLOW_ACTIVE_EXECUTION": "1"}):
            self.server = OrchestraMCPServer(hub_store_dir=self.root / "hub",
                workspace_root=self.root, external_mcp_path=self.root / "registry.json",
                settings_db_path=self.root / "settings.db")
        protected = self.root / "protected"
        protected.mkdir()
        for target in ("src.orchestra.supervisor.get_protected_roots",
                       "src.mcp.orchestra_mcp.get_protected_roots"):
            p = patch(target, return_value=[str(protected)])
            p.start()
            self.addCleanup(p.stop)

    def test_agent_probe_and_doctor_do_not_spawn_cli(self):
        with patch("src.workers.cli_harness_worker._resolve_direct_executable", return_value="fixture.exe"), \
             patch("src.workers.cli_harness_worker.subprocess.run") as spawn, \
             patch("src.workers.webui_cdp_worker._fetch_cdp_json") as browser_probe:
            probe = self.server._call_tool("orchestra_probe_cli", {"harness_name": "codex"})
            self.assertEqual(probe.get("probe_mode"), "static")
            self.assertIsNone(probe.get("ready"))
            doctor = self.server._call_tool("orchestra_doctor", {})
            self.assertEqual(len(doctor["clis"]), 5)
            self.assertTrue(all(v.get("probe_mode") == "static" for v in doctor["clis"].values()))
            spawn.assert_not_called()
            browser_probe.assert_not_called()

    def test_stop_during_preflight_blocks_mcp_worker_start(self):
        args = {"job_id": "AUTH-STOP-PREFLIGHT", "worker_type": "cli_harness",
                "goal": "Synthetic fixture", "sandbox_dir": str(self.root / "sandbox")}
        policy = self.server._action_policy()
        token = policy.issue("orchestra_run_job", args)
        original = Supervisor._hook

        def hook(sup, name, **ctx):
            if name == "after_preflight":
                policy.set_stopped(True)
            return original(sup, name, **ctx)

        with patch.object(Supervisor, "_hook", hook), \
             patch("src.mcp.orchestra_mcp.CLIHarnessWorker") as cls:
            cls.return_value.start.return_value = Mock(status="FAILED", stdout="", stderr="",
                metadata={}, changed_files=[], exit_code=1)
            result = self.server._call_tool("orchestra_run_job", dict(args, action_grant=token))
            cls.return_value.start.assert_not_called()
            self.assertEqual(result["final_state"], fsm.BLOCKED)


    def test_stop_after_worker_entry_denies_later_dispatch(self):
        args = {"job_id": "AUTH-STOP-IN-WORKER", "worker_type": "cli_harness",
                "goal": "Synthetic fixture", "sandbox_dir": str(self.root / "sandbox")}
        policy = self.server._action_policy()
        token = policy.issue("orchestra_run_job", args)
        marker = self.root / "dispatch.txt"

        def worker_start(*unused, dispatch_guard, **kw):
            policy.set_stopped(True)
            dispatch_guard()
            marker.write_text("synthetic dispatch")

        with patch("src.mcp.orchestra_mcp.CLIHarnessWorker") as cls:
            cls.return_value.start.side_effect = worker_start
            result = self.server._call_tool("orchestra_run_job", dict(args, action_grant=token))
            self.assertEqual(result["final_state"], fsm.BLOCKED)
            self.assertFalse(marker.exists())

    def test_relay_only_refuses_native_browser_without_token(self):
        from src.workers.webui_cdp_worker import WebUICDPWorker
        from src.workers.base import STATUS_AWAITING_WEBUI_PACKET
        with patch.dict(os.environ, {"ORCHESTRA_CDP_WORKER_TOKEN": ""}), \
             patch("src.workers.webui_cdp_worker._fetch_cdp_json") as browser_probe, \
             patch("src.workers.webui_cdp_worker.ensure_cdp_browser") as launch, \
             patch("src.workers.webui_cdp_worker.subprocess.run") as spawn:
            worker = WebUICDPWorker(cdp_port=24123, approve_send=True,
                                   auto_launch_browser=True, relay_only=True)
            self.assertFalse(worker.capabilities()["probe"]["cdp_available"])
            result = worker.start({"job_id": "NATIVE-DENIED", "goal": "Synthetic", "provider": "glm"},
                str(self.root / "browser"), "attempt-1", fixture=True,
                execution_log_dir=str(self.root / "evidence"))
            self.assertEqual(result.status, STATUS_AWAITING_WEBUI_PACKET)
            browser_probe.assert_not_called()
            launch.assert_not_called()
            spawn.assert_not_called()

    def test_node_relay_requirement_fails_without_token(self):
        from src.workers.webui_cdp_worker import CDP_SCRIPT_PATH, _cdp_process_env
        node = shutil.which("node")
        if node is None:
            self.skipTest("Node unavailable")
        manifest = self.root / "manifest.json"
        manifest.write_text(json.dumps({"providers": {"glm": {
            "url": "http://127.0.0.1:24123/chat",
            "selectors": {"input": "textarea", "send": "button", "assistant": ".assistant"}}}}),
            encoding="utf-8")
        prompt = self.root / "prompt.txt"
        prompt.write_text("Synthetic marker", encoding="utf-8")
        with patch.dict(os.environ, {"ORCHESTRA_CDP_WORKER_TOKEN": ""}):
            env = _cdp_process_env(24123)
        res = subprocess.run([node, str(CDP_SCRIPT_PATH), "--approve-send", "--require-relay",
            "--fixture", "--allow-plain-text", "--provider", "glm", "--manifest", str(manifest),
            "--cdp-port", "24123", "--prompt-file", str(prompt), "--job", "synthetic-node",
            "--deadline-seconds", "5"], env=env, capture_output=True, text=True, timeout=10)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("Authenticated relay endpoint required", res.stderr)

    def test_mcp_browser_worker_is_relay_only(self):
        args = {"job_id": "AUTH-RELAY", "worker_type": "webui_cdp",
                "goal": "Synthetic fixture", "sandbox_dir": str(self.root / "sandbox"),
                "approve_send": True}
        token = self.server._action_policy().issue("orchestra_run_job", args)
        with patch("src.mcp.orchestra_mcp.WebUICDPWorker", side_effect=RuntimeError("fixture")) as cls:
            with self.assertRaisesRegex(RuntimeError, "fixture"):
                self.server._call_tool("orchestra_run_job", dict(args, action_grant=token))
            self.assertIs(cls.call_args.kwargs["relay_only"], True)


class CancellationBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.env = Env()
        self.addCleanup(self.env.cleanup)

    def test_active_lease_cannot_be_marked_cancelled_without_cleanup(self):
        self.env.job("CANCEL-ACTIVE")
        sup = self.env.sup
        lease = sup.fsm.acquire_lease("CANCEL-ACTIVE", "fixture")
        from src.state.fsm import FSMError
        with self.assertRaisesRegex(FSMError, "verified process cleanup"):
            sup.cancel_job("CANCEL-ACTIVE")
        row = sup.db.query_one("SELECT event_type FROM audit_events WHERE job_id=? AND event_type=?",
                               ("CANCEL-ACTIVE", "CANCELLATION_DEFERRED"))
        self.assertIsNotNone(row)
        self.assertEqual(sup.fsm.state("CANCEL-ACTIVE"), fsm.LEASED)
        self.assertTrue(sup.fsm.check_lease("CANCEL-ACTIVE", lease.token, lease.generation)[0])
