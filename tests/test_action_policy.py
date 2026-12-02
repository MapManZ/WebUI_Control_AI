"""Operator authority regression using isolated local fixtures."""
from __future__ import annotations

import concurrent.futures
import threading
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import urllib.request
import urllib.error

from src.orchestra.action_policy import ActionPolicy, operator_auth_header, control_plane_free_env
from src.mcp.orchestra_mcp import OrchestraMCPServer
from src.webui.dashboard_server import DashboardServer

KEY = "k" * 43


class ActionPolicyTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.policy = ActionPolicy(self.root / "ledger.db", KEY, "fixture")
        self.args = {"worker_type": "cli_harness", "goal": "synthetic test"}

    def test_exact_binding_and_single_use(self):
        token = self.policy.issue("orchestra_run_job", self.args)
        with self.assertRaises(PermissionError):
            self.policy.consume("orchestra_run_job", dict(self.args, goal="changed"), token)
        with self.assertRaises(PermissionError):
            ActionPolicy(self.root / "ledger.db", KEY, "other").consume("orchestra_run_job", self.args, token)
        self.policy.consume("orchestra_run_job", self.args, token)
        with self.assertRaises(PermissionError):
            self.policy.consume("orchestra_run_job", self.args, token)

    def test_expiry_tamper_and_stop(self):
        with patch("src.orchestra.action_policy.time.time", return_value=1000):
            token = self.policy.issue("orchestra_run_job", self.args, ttl=2)
        with patch("src.orchestra.action_policy.time.time", return_value=1002):
            with self.assertRaises(PermissionError):
                self.policy.consume("orchestra_run_job", self.args, token)
        token = self.policy.issue("orchestra_run_job", self.args)
        with self.assertRaises(PermissionError):
            self.policy.consume("orchestra_run_job", self.args, token + "x")
        self.policy.set_stopped(True)
        with self.assertRaises(PermissionError):
            self.policy.consume("orchestra_run_job", self.args, token)
        self.policy.set_stopped(False)
        with self.assertRaises(PermissionError):
            self.policy.consume("orchestra_run_job", self.args, token)
        self.policy.consume("orchestra_run_job", self.args, self.policy.issue("orchestra_run_job", self.args))

    def test_receipt_recheck_expiry_and_epoch(self):
        with patch("src.orchestra.action_policy.time.time", return_value=1000):
            receipt = self.policy.consume("orchestra_run_job", self.args,
                self.policy.issue("orchestra_run_job", self.args, ttl=2))
            self.policy.check_current(receipt)
        with patch("src.orchestra.action_policy.time.time", return_value=1002):
            with self.assertRaises(PermissionError):
                self.policy.check_current(receipt)
        receipt = self.policy.consume("orchestra_run_job", self.args,
            self.policy.issue("orchestra_run_job", self.args))
        self.policy.set_stopped(True)
        self.policy.set_stopped(False)
        with self.assertRaises(PermissionError):
            self.policy.check_current(receipt)

    def test_dispatch_scope_serializes_stop_and_running_epoch(self):
        receipt = self.policy.consume("orchestra_run_job", self.args,
            self.policy.issue("orchestra_run_job", self.args))
        entered = threading.Event()
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            def stop():
                entered.set()
                self.policy.set_stopped(True)
            with self.policy.dispatch_scope(receipt):
                future = pool.submit(stop)
                self.assertTrue(entered.wait(1))
                self.assertFalse(future.done())
                self.policy.check_running(receipt)
            future.result(timeout=5)
        with self.assertRaises(PermissionError):
            with self.policy.dispatch_scope(receipt):
                self.fail("Revoked dispatch entered")
        self.policy.set_stopped(False)
        with self.assertRaises(PermissionError):
            self.policy.check_running(receipt)

    def test_running_epoch_survives_grant_expiry_but_not_stop(self):
        with patch("src.orchestra.action_policy.time.time", return_value=1000):
            receipt = self.policy.consume("orchestra_run_job", self.args,
                self.policy.issue("orchestra_run_job", self.args, ttl=2))
        with patch("src.orchestra.action_policy.time.time", return_value=1003):
            self.policy.check_running(receipt)
            with self.assertRaises(PermissionError):
                self.policy.check_current(receipt)

    def test_concurrent_replay_only_one_dispatch(self):
        token = self.policy.issue("orchestra_run_job", self.args)
        def attempt():
            try:
                self.policy.consume("orchestra_run_job", self.args, token)
                return True
            except PermissionError:
                return False
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            self.assertEqual(sum(pool.map(lambda _: attempt(), range(8))), 1)

    def test_mcp_opt_in_does_not_authorize_unsigned_request(self):
        with patch.dict(os.environ, {"ORCHESTRA_MCP_ALLOW_ACTIVE_EXECUTION": "1",
                                     "ORCHESTRA_ACTION_SIGNING_KEY": KEY}):
            srv = OrchestraMCPServer(hub_store_dir=self.root / "hub", workspace_root=self.root,
                external_mcp_path=self.root / "registry.json", settings_db_path=self.root / "settings.db")
        with patch("src.mcp.orchestra_mcp.CLIHarnessWorker", side_effect=RuntimeError("fixture reached")) as worker:
            with self.assertRaises(PermissionError):
                srv._call_tool("orchestra_run_job", self.args)
            worker.assert_not_called()
            token = srv._action_policy().issue("orchestra_run_job", self.args)
            with self.assertRaisesRegex(RuntimeError, "fixture reached"):
                srv._call_tool("orchestra_run_job", dict(self.args, action_grant=token))
            worker.assert_called_once()
            with self.assertRaises(PermissionError):
                srv._call_tool("orchestra_run_job", dict(self.args, action_grant=token))
            worker.assert_called_once()

    def test_control_plane_credentials_not_in_worker_environment(self):
        self.assertEqual(control_plane_free_env({"orchestra_action_signing_key": KEY,
            "ORCHESTRA_DASHBOARD_OPERATOR_TOKEN": KEY, "ORCHESTRA_CDP_WORKER_TOKEN": KEY,
            "PATH": "fixture"}), {"PATH": "fixture"})


class DashboardOperatorTests(unittest.TestCase):
    def test_dashboard_credential_storage_fail_closed(self):
        from src.webui.dashboard_server import _load_dashboard_credential
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {}, clear=True):
            path = Path(tmp) / "keys" / "reviewer.key"
            token = _load_dashboard_credential("ORCHESTRA_REVIEWER_TOKEN", path)
            self.assertEqual(_load_dashboard_credential("ORCHESTRA_REVIEWER_TOKEN", path), token)
            with patch.dict(os.environ, {"ORCHESTRA_REVIEWER_TOKEN": "weak"}):
                with self.assertRaises(ValueError):
                    _load_dashboard_credential("ORCHESTRA_REVIEWER_TOKEN", path)
            other = path.with_name("alias.key")
            os.link(path, other)
            with self.assertRaisesRegex(ValueError, "single regular file"):
                _load_dashboard_credential("ORCHESTRA_REVIEWER_TOKEN", path)
            other.unlink()
            path.write_text("weak", encoding="ascii")
            with self.assertRaises(ValueError):
                _load_dashboard_credential("ORCHESTRA_REVIEWER_TOKEN", path)
            self.assertEqual(path.read_text(encoding="ascii"), "weak")

    def test_dashboard_rejects_shared_or_invalid_credentials(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for reviewer in ("weak", KEY):
                with self.subTest(reviewer=reviewer), patch.dict(os.environ, {
                    "ORCHESTRA_DASHBOARD_OPERATOR_TOKEN": KEY,
                    "ORCHESTRA_REVIEWER_TOKEN": reviewer,
                }):
                    with self.assertRaises(ValueError):
                        DashboardServer(port=0, storage_dir=root / "hub", workspace_root=root,
                            external_mcp_path=root / "registry.json", settings_db_path=root / "settings.db")

    def test_operator_and_csrf_are_independent(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with patch.dict(os.environ, {"ORCHESTRA_DASHBOARD_OPERATOR_TOKEN": KEY}):
                srv = DashboardServer(port=0, storage_dir=root / "hub", workspace_root=root,
                    external_mcp_path=root / "registry.json", settings_db_path=root / "settings.db")
            srv.start_background()
            try:
                base = f"http://127.0.0.1:{srv.port}"
                def request(path, headers=None, method="GET"):
                    req = urllib.request.Request(base + path, headers=headers or {}, method=method,
                        data=b"{}" if method == "POST" else None)
                    try:
                        with urllib.request.urlopen(req, timeout=3) as response:
                            return response.status, response.read()
                    except urllib.error.HTTPError as exc:
                        return exc.code, exc.read()
                self.assertEqual(request("/api/health")[0], 401)
                self.assertEqual(request("/api/jobs")[0], 401)
                self.assertEqual(request("/api/jobs", {"X-Orchestra-CSRF": srv.csrf_token,
                    "Content-Type": "application/json"}, "POST")[0], 401)
                auth = {"Authorization": operator_auth_header(KEY)}
                self.assertEqual(request("/api/jobs", {**auth, "Content-Type": "application/json"}, "POST")[0], 403)
                code, body = request("/api/health", auth)
                self.assertEqual(code, 200)
                self.assertEqual(json.loads(body)["csrf_token"], srv.csrf_token)
                self.assertNotIn(KEY.encode(), body)
            finally:
                srv.shutdown()
