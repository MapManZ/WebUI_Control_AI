"""Job B tests: MCP Supervisor hardening, Dashboard Supervisor API/UI, and DashboardBridge CSRF."""
from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from contextlib import nullcontext, redirect_stdout
from pathlib import Path
from unittest.mock import MagicMock, patch

from src.orchestra.supervisor import Supervisor
from src.workers.base import STATUS_COMPLETED, STATUS_FAILED
from src.mcp.orchestra_mcp import OrchestraMCPServer, _query_supervisor_job_fallback
from src.webui import dashboard_bridge
from src.webui.dashboard_server import DashboardServer
from src.orchestra.action_policy import operator_auth_header

REPO_ROOT = Path(__file__).resolve().parent.parent
_REAL_POPEN = subprocess.Popen


def _mock_agy_only_popen(proc_or_fn):
    """Intercept only agy.exe spawns so QARunner's python acceptance checks run for real."""
    def _wrapper(cmd, *args, **kwargs):
        exe = str(cmd[0]).lower() if isinstance(cmd, (list, tuple)) and cmd else str(cmd).lower()
        if "agy" in exe:
            if callable(proc_or_fn) and not isinstance(proc_or_fn, MagicMock):
                return proc_or_fn(cmd, *args, **kwargs)
            return proc_or_fn
        return _REAL_POPEN(cmd, *args, **kwargs)
    return _wrapper


def _fake_agy_probe() -> dict:
    return {
        "name": "antigravity",
        "available": True,
        "version": "agy 1.5.9",
        "executable": r"C:\fake\agy.exe",
    }


def _make_fake_owned_worker(proc_or_fn):
    """Fake OwnedWorker for mocked agy.exe tests that preserves real dispatch_scope & running_guard."""
    class _FakeOwnedWorker:
        def __init__(self, cmd, *, cwd, env, scope=None):
            self.cleanup_verified = False
            self.closed = False
            with (scope or nullcontext)():
                if callable(proc_or_fn) and not isinstance(proc_or_fn, MagicMock):
                    self.proc = proc_or_fn(cmd, cwd=cwd, env=env)
                else:
                    self.proc = proc_or_fn

        def communicate(self, *, timeout, running_guard):
            if running_guard is not None:
                running_guard()
            out, err = self.proc.communicate(timeout=timeout)
            if running_guard is not None:
                running_guard()
            return out, err

        def close(self):
            self.closed = True
            self.cleanup_verified = True

    return _FakeOwnedWorker


def _seed_handoff_verified_runtime(base_dir: Path, job_id: str = "JOB-SEEDED-HANDOFF-VERIFIED-1") -> Path:
    """Create a hermetic Supervisor runtime containing a HANDOFF_VERIFIED CLI job."""
    ws = base_dir / "ws_seeded"
    ws.mkdir(parents=True, exist_ok=True)
    rt = base_dir / "rt_seeded"
    sup = Supervisor(ws, runtime_root=rt)
    try:
        sup.submit_contract(_make_contract(job_id, batch_id="BATCH-SEEDED-HV", batch_ordinal=1))
        sup.approve_contract(job_id, "qa-lead")
        mp = MagicMock(pid=4999, returncode=0)
        mp.communicate.return_value = (
            json.dumps({"status": "SUCCESS", "model": "gemini-4-hydrogen-medium", "response": "seeded ok"}),
            "",
        )

        def _popen_write(cmd, **kw):
            Path(kw["cwd"], "proof.txt").write_text("seeded-proof", encoding="utf-8")
            return mp

        with patch("src.workers.cli_harness_worker.probe_harness", return_value=_fake_agy_probe()), \
             patch("src.workers.cli_harness_worker.subprocess.Popen", side_effect=_mock_agy_only_popen(_popen_write)):
            from src.workers.cli_harness_worker import CLIHarnessWorker

            out = sup.run_job_attempt(job_id, CLIHarnessWorker(harness_name="antigravity"))
        assert out.accepted, f"Seeded handoff fixture attempt failed: {out.reasons}"
        sup.finalize_handoff(job_id, f"{job_id}-NEXT")
    finally:
        sup.close()
    return rt


def _make_contract(job_id: str, **overrides) -> dict:
    base = {
        "schema_version": "1.0.0",
        "plan_id": "P-JOB-B",
        "phase_id": "PH-2",
        "job_id": job_id,
        "batch_id": "BATCH-JOB-B-TEST",
        "batch_ordinal": 1,
        "project_id": "WEBUI-CONTROL-AI",
        "workspace_root_ref": ".",
        "goal": "Write proof file sk-secret-9876543210abcdef",
        "allowed_write_paths": ["proof.txt"],
        "forbidden_write_roots": [],
        "allowed_commands": ["python"],
        "acceptance_checks": [
            "python -c \"from pathlib import Path; assert Path('proof.txt').is_file()\""
        ],
        "timeout_seconds": 30,
        "model": "gemini-4-hydrogen-medium",
        "worker_type": "cli_harness",
        "harness_name": "antigravity",
    }
    base.update(overrides)
    return base


class TestOrchestraMCPHardeningJobB(unittest.TestCase):
    """Verify orchestra_mcp.py Supervisor DB listing, detail inspection, QA, Argon ban, provenance, and G7."""

    def _call_tool(self, server: OrchestraMCPServer, name: str, arguments: dict) -> tuple[bool, dict | str]:
        if name == "orchestra_run_job" and arguments.get("worker_type") == "cli_harness" and not arguments.get("require_human_approval"):
            arguments = dict(arguments, action_grant=server._action_policy().issue(name, arguments))
        resp = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            }
        )
        assert resp is not None
        res = resp["result"]
        txt = res["content"][0]["text"]
        if res["isError"]:
            return True, txt
        return False, json.loads(txt)

    def test_mcp_tools_list_includes_get_supervisor_job(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            srv = OrchestraMCPServer(hub_store_dir=Path(td) / "webui_hub")
            resp = srv.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
            names = [t["name"] for t in resp["result"]["tools"]]
            self.assertIn("orchestra_get_supervisor_job", names)

    def test_list_and_get_supervisor_job_isolated_and_live_db(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "ws"
            ws.mkdir()
            rt = Path(td) / "rt"
            sup = Supervisor(ws, runtime_root=rt)
            try:
                c = _make_contract("JOB-B-MCP-READ-1")
                sup.submit_contract(c)
                sup.approve_contract("JOB-B-MCP-READ-1", "qa-lead")
                mock_proc = MagicMock()
                mock_proc.pid = 4101
                mock_proc.returncode = 0
                mock_proc.communicate.return_value = (
                    json.dumps({"status": "SUCCESS", "model": "gemini-4-hydrogen-medium", "response": "ok"}),
                    "",
                )

                def _popen_write(cmd, **kw):
                    Path(kw["cwd"], "proof.txt").write_text("ok", encoding="utf-8")
                    return mock_proc

                with patch("src.workers.cli_harness_worker.probe_harness", return_value=_fake_agy_probe()), \
                     patch("src.workers.cli_harness_worker.subprocess.Popen", side_effect=_mock_agy_only_popen(_popen_write)):
                    from src.workers.cli_harness_worker import CLIHarnessWorker

                    out = sup.run_job_attempt("JOB-B-MCP-READ-1", CLIHarnessWorker(harness_name="antigravity"))
                self.assertTrue(out.accepted)
            finally:
                sup.close()

            srv = OrchestraMCPServer(hub_store_dir=rt / "webui_hub")
            err, listed = self._call_tool(srv, "orchestra_list_jobs", {"limit": 10})
            self.assertFalse(err)
            assert isinstance(listed, dict)
            db_jobs = listed["db_jobs"]
            self.assertEqual(len(db_jobs), 1)
            row = db_jobs[0]
            self.assertEqual(row["job_id"], "JOB-B-MCP-READ-1")
            self.assertEqual(row["current_state"], "ACCEPTED")
            self.assertEqual(row["approval_state"], "APPROVED")
            self.assertEqual(row["approved_by"], "qa-lead")
            self.assertEqual(row["source_type"], "supervisor_cli")

            err_det, det = self._call_tool(srv, "orchestra_get_supervisor_job", {"job_id": "JOB-B-MCP-READ-1"})
            self.assertFalse(err_det)
            assert isinstance(det, dict)
            self.assertEqual(det["job_id"], "JOB-B-MCP-READ-1")
            self.assertEqual(det["current_state"], "ACCEPTED")
            self.assertEqual(len(det["attempts"]), 1)
            self.assertIsNotNone(det["latest_evidence"]["worker_result"])
            self.assertIsNotNone(det["latest_evidence"]["qa_report"])
            self.assertIsNotNone(det["latest_evidence"]["gate"])
            self.assertNotIn("sk-secret-9876543210abcdef", json.dumps(det))

            # Validation errors fail closed
            err_bad, _ = self._call_tool(srv, "orchestra_get_supervisor_job", {"job_id": "../etc/passwd"})
            self.assertTrue(err_bad)
            err_missing, _ = self._call_tool(srv, "orchestra_get_supervisor_job", {"job_id": "DOES-NOT-EXIST"})
            self.assertTrue(err_missing)

        # Hermetic seeded runtime verifies HANDOFF_VERIFIED listing without relying on workstation-local DB state
        with tempfile.TemporaryDirectory() as td_seeded:
            seeded_rt = _seed_handoff_verified_runtime(Path(td_seeded), "JOB-B-HANDOFF-VERIFIED-1")
            seeded_srv = OrchestraMCPServer(hub_store_dir=seeded_rt / "webui_hub")
            err_seeded, seeded_list = self._call_tool(seeded_srv, "orchestra_list_jobs", {"limit": 50})
            self.assertFalse(err_seeded)
            assert isinstance(seeded_list, dict)
            match = [j for j in seeded_list["db_jobs"] if j["job_id"] == "JOB-B-HANDOFF-VERIFIED-1"]
            self.assertTrue(match, "Expected JOB-B-HANDOFF-VERIFIED-1 in seeded orchestra.db")
            self.assertEqual(match[0]["current_state"], "HANDOFF_VERIFIED")
            self.assertEqual(match[0]["source_type"], "supervisor_cli")

    def test_run_job_blocks_argon_and_seals_model(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rt = Path(td) / "rt"
            with patch.dict(os.environ, {"ORCHESTRA_MCP_ALLOW_ACTIVE_EXECUTION": "1", "ORCHESTRA_ACTION_SIGNING_KEY": "k"*43}):
                srv = OrchestraMCPServer(hub_store_dir=rt / "webui_hub")
            sb = REPO_ROOT / ".runtime" / "sandboxes" / "test_mcp_argon_sb"
            sb.mkdir(parents=True, exist_ok=True)
            try:
                err, res = self._call_tool(
                    srv,
                    "orchestra_run_job",
                    {
                        "job_id": "MCP-ARGON-REJECT",
                        "worker_type": "cli_harness",
                        "harness_name": "antigravity",
                        "model": "gemini-4-argon",
                        "goal": "Try argon worker",
                        "sandbox_dir": str(sb),
                    },
                )
                self.assertFalse(err)
                assert isinstance(res, dict)
                self.assertIs(res.get("ok"), False)
                self.assertIn("argon", str(res.get("error", "")).lower())
                self.assertFalse((rt / "state" / "orchestra.db").exists())
            finally:
                import shutil

                shutil.rmtree(sb, ignore_errors=True)

    def test_run_job_cli_harness_nontrivial_qa_provenance_and_human_gate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rt = Path(td) / "rt"
            with patch.dict(os.environ, {"ORCHESTRA_MCP_ALLOW_ACTIVE_EXECUTION": "1", "ORCHESTRA_ACTION_SIGNING_KEY": "k"*43}):
                srv = OrchestraMCPServer(hub_store_dir=rt / "webui_hub")
            sb_base = REPO_ROOT / ".runtime" / "sandboxes" / "test_mcp_cli_qa"
            sb_base.mkdir(parents=True, exist_ok=True)
            try:
                # 1. require_human_approval=True stays in DRAFT without executing worker
                err_draft, res_draft = self._call_tool(
                    srv,
                    "orchestra_run_job",
                    {
                        "job_id": "MCP-HUMAN-DRAFT",
                        "worker_type": "cli_harness",
                        "harness_name": "antigravity",
                        "goal": "Wait for human approval",
                        "allowed_write_paths": ["out.txt"],
                        "sandbox_dir": str(sb_base),
                        "require_human_approval": True,
                    },
                )
                self.assertFalse(err_draft)
                assert isinstance(res_draft, dict)
                self.assertEqual(res_draft["final_state"], "DRAFT")
                self.assertIs(res_draft["accepted"], False)
                self.assertEqual(res_draft["approval_state"], "DRAFT")
                self.assertEqual(res_draft["approval_provenance"], "pending_human_approval")
                self.assertEqual(res_draft["human_review_status"], "PENDING_OPERATOR_APPROVAL")

                # 2. Fake CLI exiting 0 without producing the expected file MUST fail non-trivial QA!
                mp_noop = MagicMock()
                mp_noop.pid = 4201
                mp_noop.returncode = 0
                mp_noop.communicate.return_value = (
                    json.dumps({"status": "SUCCESS", "model": "gemini-4-hydrogen-medium", "response": "claimed done"}),
                    "",
                )
                with patch("src.workers.cli_harness_worker.probe_harness", return_value=_fake_agy_probe()), \
                     patch("src.workers.cli_harness_worker.OwnedWorker", _make_fake_owned_worker(mp_noop)), \
                     patch("src.workers.cli_harness_worker.subprocess.Popen", side_effect=_mock_agy_only_popen(mp_noop)):
                    err_noop, res_noop = self._call_tool(
                        srv,
                        "orchestra_run_job",
                        {
                            "job_id": "MCP-NOOP-FAIL",
                            "worker_type": "cli_harness",
                            "harness_name": "antigravity",
                            "goal": "Create out.txt",
                            "allowed_write_paths": ["out.txt"],
                            "expected_content_token": "TOKEN_XYZ_99",
                            "sandbox_dir": str(sb_base),
                        },
                    )
                self.assertFalse(err_noop)
                assert isinstance(res_noop, dict)
                self.assertIs(res_noop["accepted"], False)
                self.assertEqual(res_noop["gate_verdict"], "REJECTED")

                # 3. Valid CLI run producing out.txt with token passes QA & records mcp:programmatic_auto provenance
                mp_ok = MagicMock()
                mp_ok.pid = 4202
                mp_ok.returncode = 0
                mp_ok.communicate.return_value = (
                    json.dumps({"status": "SUCCESS", "model": "gemini-4-hydrogen-medium", "response": "created"}),
                    "",
                )

                def _popen_create(cmd, **kw):
                    Path(kw["cwd"], "out.txt").write_text("value=TOKEN_XYZ_99", encoding="utf-8")
                    return mp_ok

                with patch("src.workers.cli_harness_worker.probe_harness", return_value=_fake_agy_probe()), \
                     patch("src.workers.cli_harness_worker.OwnedWorker", _make_fake_owned_worker(_popen_create)), \
                     patch("src.workers.cli_harness_worker.subprocess.Popen", side_effect=_mock_agy_only_popen(_popen_create)):
                    err_ok, res_ok = self._call_tool(
                        srv,
                        "orchestra_run_job",
                        {
                            "job_id": "MCP-CLI-PASS-1",
                            "worker_type": "cli_harness",
                            "harness_name": "antigravity",
                            "batch_id": "MCP-BATCH-G7",
                            "batch_ordinal": 1,
                            "goal": "Create out.txt with TOKEN_XYZ_99",
                            "allowed_write_paths": ["out.txt"],
                            "expected_content_token": "TOKEN_XYZ_99",
                            "sandbox_dir": str(sb_base),
                        },
                    )
                self.assertFalse(err_ok)
                assert isinstance(res_ok, dict)
                self.assertIs(res_ok["accepted"], True)
                self.assertEqual(res_ok["status"], STATUS_COMPLETED)
                self.assertEqual(res_ok["approval_provenance"], "programmatic_mcp")
                self.assertEqual(res_ok["approved_by"], "mcp:programmatic_auto")
                self.assertEqual(res_ok["human_review_status"], "PENDING_OPERATOR_REVIEW")
                self.assertIs(res_ok["technical_gate_only"], True)

                # Verify sealed contract fields in orchestra_get_supervisor_job
                _, det = self._call_tool(srv, "orchestra_get_supervisor_job", {"job_id": "MCP-CLI-PASS-1"})
                assert isinstance(det, dict)
                self.assertEqual(det["contract"]["model"], "gemini-4-hydrogen-medium")
                self.assertEqual(det["contract"]["worker_type"], "cli_harness")
                self.assertEqual(det["contract"]["harness_name"], "antigravity")
                self.assertEqual(det["approved_by"], "mcp:programmatic_auto")

                # 4. G7 batch gate blocks ordinal 2 in same batch before ordinal 1 is HANDOFF_VERIFIED
                err_g7, msg_g7 = self._call_tool(
                    srv,
                    "orchestra_run_job",
                    {
                        "job_id": "MCP-CLI-ORD-2",
                        "worker_type": "mock",
                        "mock_behavior": "pass",
                        "batch_id": "MCP-BATCH-G7",
                        "batch_ordinal": 2,
                        "goal": "Should block on G7",
                        "sandbox_dir": str(sb_base),
                    },
                )
                self.assertTrue(err_g7)
                self.assertIn("G7", str(msg_g7))
            finally:
                import shutil

                shutil.rmtree(sb_base, ignore_errors=True)

    def test_mcp_no_split_brain_custom_hub_redaction_relativization_and_handoff_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            # Pre-seed parent runtime DB to ensure custom_hub never split-brains across run/list/get
            ws_other = base / "ws_other"
            ws_other.mkdir()
            other_sup = Supervisor(ws_other, runtime_root=base)
            try:
                other_sup.submit_contract(_make_contract("OTHER-RUNTIME-JOB"))
            finally:
                other_sup.close()

            srv = OrchestraMCPServer(hub_store_dir=base / "custom_hub")
            sb = REPO_ROOT / ".runtime" / "sandboxes" / "test_mcp_custom_hub_sb"
            sb.mkdir(parents=True, exist_ok=True)
            try:
                err_run, res_run = self._call_tool(
                    srv,
                    "orchestra_run_job",
                    {
                        "job_id": "CUSTOM-HUB-JOB-1",
                        "worker_type": "mock",
                        "mock_behavior": "pass",
                        "goal": "Create file with sk-secret-9876543210abcdef",
                        "sandbox_dir": str(sb),
                    },
                )
                self.assertFalse(err_run)
                assert isinstance(res_run, dict)
                self.assertIs(res_run["accepted"], True)
                self.assertEqual(res_run["human_review_status"], "PENDING_OPERATOR_REVIEW")

                err_list, res_list = self._call_tool(srv, "orchestra_list_jobs", {"limit": 20})
                self.assertFalse(err_list)
                assert isinstance(res_list, dict)
                db_ids = [j["job_id"] for j in res_list["db_jobs"]]
                self.assertIn("CUSTOM-HUB-JOB-1", db_ids)
                self.assertNotIn("OTHER-RUNTIME-JOB", db_ids)

                err_get, res_get = self._call_tool(
                    srv,
                    "orchestra_get_supervisor_job",
                    {"job_id": "CUSTOM-HUB-JOB-1"},
                )
                self.assertFalse(err_get)
                assert isinstance(res_get, dict)
                self.assertEqual(res_get["job_id"], "CUSTOM-HUB-JOB-1")

                # Rejected run must redact secret tokens & set human_review_status=REJECTED_BY_TECHNICAL_GATE
                err_fail, res_fail = self._call_tool(
                    srv,
                    "orchestra_run_job",
                    {
                        "job_id": "CUSTOM-HUB-FAIL-1",
                        "worker_type": "mock",
                        "mock_behavior": "fail",
                        "goal": "Trigger rejection sk-secret-9876543210abcdef",
                        "sandbox_dir": str(sb),
                    },
                )
                self.assertFalse(err_fail)
                assert isinstance(res_fail, dict)
                self.assertIs(res_fail["accepted"], False)
                self.assertEqual(res_fail["human_review_status"], "REJECTED_BY_TECHNICAL_GATE")
                self.assertNotIn("sk-secret-9876543210abcdef", json.dumps(res_fail))

                # Missing DB error must not leak host filesystem path
                with self.assertRaises(FileNotFoundError) as fnf_ctx:
                    _query_supervisor_job_fallback(base / "no_such_rt", "X")
                self.assertNotIn(str(base), str(fnf_ctx.exception))

                # Fallback query: relativizes paths, redacts attempt rows, discovers FULL_SUMMARY_HANDOFF_*.md
                custom_rt = base / "custom_hub" / "mcp_supervisor"
                hdir = custom_rt / "handoffs" / "CUSTOM-HUB-JOB-1"
                hdir.mkdir(parents=True, exist_ok=True)
                (hdir / "FULL_SUMMARY_HANDOFF_20261114.md").write_text(
                    "# Handoff\n"
                    "<!-- HANDOFF_RECEIPT_JSON -->\n"
                    "```json\n"
                    '{"job_id": "CUSTOM-HUB-JOB-1", "status": "VERIFIED", "note": "sk-secret-9876543210abcdef"}\n'
                    "```\n",
                    encoding="utf-8",
                )
                fb = _query_supervisor_job_fallback(custom_rt, "CUSTOM-HUB-JOB-1")
                self.assertTrue(fb["handoff"]["exists"])
                self.assertEqual(fb["handoff"]["handoff_json"]["status"], "VERIFIED")
                self.assertIn("# Handoff", fb["handoff"]["handoff_md_preview"] or "")
                att0 = fb["attempts"][0]
                self.assertTrue(str(att0["sandbox_path"]).startswith(".runtime/"))
                if att0.get("qa_report") and att0["qa_report"].get("sandbox_dir"):
                    self.assertTrue(str(att0["qa_report"]["sandbox_dir"]).startswith(".runtime/"))
                raw_fb = json.dumps(fb)
                self.assertNotIn("sk-secret-9876543210abcdef", raw_fb)
                self.assertNotIn(str(custom_rt.resolve()), raw_fb)

                # Verify raw SQLite job_attempts row secrets are redacted by fallback
                import sqlite3

                conn = sqlite3.connect(str(custom_rt / "state" / "orchestra.db"))
                try:
                    conn.execute(
                        "UPDATE job_attempts SET failure_class = ? WHERE job_id = ?",
                        ("ERR sk-secret-9876543210abcdef", "CUSTOM-HUB-FAIL-1"),
                    )
                    conn.commit()
                finally:
                    conn.close()
                fb_fail = _query_supervisor_job_fallback(custom_rt, "CUSTOM-HUB-FAIL-1")
                self.assertNotIn("sk-secret-9876543210abcdef", json.dumps(fb_fail))
            finally:
                import shutil

                shutil.rmtree(sb, ignore_errors=True)


class TestSupervisorDashboardAndBridgeJobB(unittest.TestCase):
    """Verify Dashboard Supervisor API/UI, restart persistence, and DashboardBridge CSRF & CLI."""

    def _start_server(self, storage_dir: Path, runtime_root: Path, port: int = 0):
        env = patch.dict(os.environ, {"ORCHESTRA_DASHBOARD_OPERATOR_TOKEN": "d"*43})
        env.start()
        self.addCleanup(env.stop)
        srv = DashboardServer(
            host="127.0.0.1",
            port=port,
            storage_dir=storage_dir,
            workspace_root=REPO_ROOT,
            supervisor_runtime_root=runtime_root,
        )
        srv.start_background()
        return srv, srv._thread

    def _http_get_json(self, port: int, path: str) -> tuple[int, dict]:
        try:
            with urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{port}{path}", headers={"Authorization": operator_auth_header(os.environ["ORCHESTRA_DASHBOARD_OPERATOR_TOKEN"])}), timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            try:
                return exc.code, json.loads(exc.read().decode("utf-8"))
            finally:
                exc.close()

    def test_supervisor_api_live_and_isolated_redaction_and_errors(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "ws"
            ws.mkdir()
            rt = Path(td) / "rt"
            sup = Supervisor(ws, runtime_root=rt)
            try:
                sup.submit_contract(_make_contract("JOB-B-API-ACC-1", batch_id="B-API-1", batch_ordinal=1))
                sup.approve_contract("JOB-B-API-ACC-1", "qa-lead")
                mp = MagicMock(pid=5101, returncode=0)
                mp.communicate.return_value = (
                    json.dumps({"status": "SUCCESS", "model": "gemini-4-hydrogen-medium", "response": "ok"}),
                    "",
                )

                def _popen_write(cmd, **kw):
                    Path(kw["cwd"], "proof.txt").write_text("proof", encoding="utf-8")
                    return mp

                with patch("src.workers.cli_harness_worker.probe_harness", return_value=_fake_agy_probe()), \
                     patch("src.workers.cli_harness_worker.subprocess.Popen", side_effect=_mock_agy_only_popen(_popen_write)):
                    from src.workers.cli_harness_worker import CLIHarnessWorker

                    out = sup.run_job_attempt("JOB-B-API-ACC-1", CLIHarnessWorker(harness_name="antigravity"))
                self.assertTrue(out.accepted)
            finally:
                sup.close()

            srv, _ = self._start_server(rt / "webui_hub", rt)
            try:
                code, listed = self._http_get_json(srv.port, "/api/supervisor/jobs?limit=10")
                self.assertEqual(code, 200)
                self.assertEqual(listed["source"], "orchestra.db")
                self.assertEqual(len(listed["jobs"]), 1)
                j0 = listed["jobs"][0]
                self.assertEqual(j0["job_id"], "JOB-B-API-ACC-1")
                self.assertEqual(j0["source_type"], "supervisor_cli")
                self.assertEqual(j0["current_state"], "ACCEPTED")
                self.assertEqual(j0["status_badge"], "TECHNICAL_GATE_ACCEPTED")
                self.assertEqual(j0["human_review_status"], "PENDING_OPERATOR_REVIEW")
                self.assertEqual(j0["model_provider_id"], "gemini-4-hydrogen-medium")
                self.assertIs(j0["model_selection_verified"], True)

                code_det, det = self._http_get_json(srv.port, "/api/supervisor/jobs/JOB-B-API-ACC-1")
                self.assertEqual(code_det, 200)
                self.assertEqual(det["gate_verdict"], "ACCEPTED")
                self.assertEqual(len(det["attempts"]), 1)
                self.assertIsNotNone(det["latest_evidence"]["worker_result"])
                self.assertIsNotNone(det["latest_evidence"]["qa_report"])
                self.assertIsNotNone(det["latest_evidence"]["gate"])
                self.assertIn("handoff", det)
                self.assertNotIn(str(rt.resolve()), str(det["attempts"][0].get("sandbox_path", "")))
                if det["attempts"][0].get("qa_report") and det["attempts"][0]["qa_report"].get("sandbox_dir"):
                    self.assertNotIn(str(rt.resolve()), str(det["attempts"][0]["qa_report"]["sandbox_dir"]))
                raw_det = json.dumps(det)
                self.assertNotIn("sk-secret-9876543210abcdef", raw_det)
                self.assertNotIn(str(rt.resolve()), raw_det)

                # Relay vs supervisor distinction on /api/jobs?include_supervisor=1
                created_relay = dashboard_bridge.request(
                    srv.port,
                    "/api/jobs",
                    data={"case_id": "RELAY-CASE-1", "scenario": "Relay scenario", "ttl_seconds": 300},
                )
                self.assertEqual(created_relay["status"], "AWAITING_WEBUI_PACKET")
                code_comb, comb = self._http_get_json(srv.port, "/api/jobs?include_supervisor=1")
                self.assertEqual(code_comb, 200)
                self.assertEqual(comb["jobs"][0]["source_type"], "webui_relay")
                self.assertEqual(comb["supervisor_jobs"][0]["source_type"], "supervisor_cli")
                self.assertEqual(comb["supervisor_jobs"][0]["status_badge"], "TECHNICAL_GATE_ACCEPTED")

                # Error validation (400 / 404)
                c_bad_lim, _ = self._http_get_json(srv.port, "/api/supervisor/jobs?limit=abc")
                self.assertEqual(c_bad_lim, 400)
                c_huge_lim, _ = self._http_get_json(srv.port, "/api/supervisor/jobs?limit=500")
                self.assertEqual(c_huge_lim, 400)
                c_bad_id, _ = self._http_get_json(srv.port, "/api/supervisor/jobs/bad%20id!")
                self.assertEqual(c_bad_id, 400)
                c_missing, _ = self._http_get_json(srv.port, "/api/supervisor/jobs/NO-SUCH-JOB")
                self.assertEqual(c_missing, 404)
            finally:
                srv.shutdown()

        # Hermetic seeded runtime verifies HANDOFF_VERIFIED dashboard API without workstation-local DB state
        with tempfile.TemporaryDirectory() as td_seeded:
            seeded_rt = _seed_handoff_verified_runtime(Path(td_seeded), "JOB-B-API-HV-1")
            seeded_srv, _ = self._start_server(Path(td_seeded) / "hub_hv", seeded_rt)
            try:
                code_l, data_l = self._http_get_json(seeded_srv.port, "/api/supervisor/jobs/JOB-B-API-HV-1")
                self.assertEqual(code_l, 200)
                self.assertEqual(data_l["current_state"], "HANDOFF_VERIFIED")
                self.assertEqual(data_l["status_badge"], "HANDOFF_VERIFIED")
                self.assertIs(data_l["handoff_verified"], True)
                self.assertTrue(data_l["handoff"]["exists"])
                self.assertIsNotNone(data_l["handoff"]["handoff_json"])
                self.assertTrue(bool(data_l["handoff"]["handoff_md_preview"]))
                if data_l.get("attempts"):
                    self.assertNotIn(str(seeded_rt.resolve()), str(data_l["attempts"][0].get("sandbox_path", "")))
                self.assertEqual(data_l["model_provider_id"], "gemini-4-hydrogen-medium")
                self.assertIs(data_l["model_selection_verified"], True)
            finally:
                seeded_srv.shutdown()

    def test_restart_persistence_and_bridge_csrf_rotation_and_cli(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "ws"
            ws.mkdir()
            rt = Path(td) / "rt"
            hub = rt / "webui_hub"
            sup = Supervisor(ws, runtime_root=rt)
            try:
                sup.submit_contract(_make_contract("JOB-B-PERSIST-1"))
                sup.approve_contract("JOB-B-PERSIST-1", "qa-lead")
            finally:
                sup.close()

            # Start server #1
            srv1, _ = self._start_server(hub, rt)
            port1 = srv1.port
            try:
                dashboard_bridge._CSRF_CACHE.pop(port1, None)
                # Auto-CSRF POST succeeds
                res_post = dashboard_bridge.request(
                    port1,
                    "/api/jobs",
                    data={"case_id": "PERSIST-RELAY", "scenario": "Test restart", "ttl_seconds": 300},
                )
                self.assertIn("job_id", res_post)
                relay_id = res_post["job_id"]

                # Explicit bad CSRF fails with 403 and is NOT auto-replaced
                with self.assertRaises(RuntimeError) as ctx:
                    dashboard_bridge.request(
                        port1,
                        "/api/jobs",
                        data={"case_id": "BAD-CSRF", "scenario": "Should 403"},
                        csrf_token="explicit-wrong-token",
                    )
                self.assertIn("403", str(ctx.exception))

                # Bridge CLI supervisor-jobs and supervisor-view
                buf_jobs = io.StringIO()
                with patch.object(sys, "argv", ["dashboard_bridge.py", "--port", str(port1), "supervisor-jobs"]), \
                     redirect_stdout(buf_jobs):
                    rc_jobs = dashboard_bridge.main()
                self.assertEqual(rc_jobs, 0)
                parsed_jobs = json.loads(buf_jobs.getvalue())
                self.assertEqual(parsed_jobs["jobs"][0]["job_id"], "JOB-B-PERSIST-1")

                buf_view = io.StringIO()
                with patch.object(sys, "argv", ["dashboard_bridge.py", "--port", str(port1), "supervisor-view", "--job", "JOB-B-PERSIST-1"]), \
                     redirect_stdout(buf_view):
                    rc_view = dashboard_bridge.main()
                self.assertEqual(rc_view, 0)
                self.assertEqual(json.loads(buf_view.getvalue())["job_id"], "JOB-B-PERSIST-1")
            finally:
                srv1.shutdown()

            # Start server #2 against the SAME runtime root (simulates restart persistence + CSRF rotation)
            srv2, _ = self._start_server(hub, rt)
            port2 = srv2.port
            try:
                # Seed stale CSRF token for port2 to force 403 -> auto-refresh retry on POST
                dashboard_bridge._CSRF_CACHE[port2] = "stale-expired-token-after-restart"
                res_retry = dashboard_bridge.request(
                    port2,
                    "/api/jobs",
                    data={"case_id": "POST-RESTART", "scenario": "Retry token", "ttl_seconds": 300},
                )
                self.assertIn("job_id", res_retry)

                code_l, sup_list = self._http_get_json(port2, "/api/supervisor/jobs")
                self.assertEqual(code_l, 200)
                self.assertTrue(any(j["job_id"] == "JOB-B-PERSIST-1" for j in sup_list["jobs"]))
                code_r, relay_list = self._http_get_json(port2, "/api/jobs")
                self.assertEqual(code_r, 200)
                self.assertTrue(any(j["job_id"] == relay_id for j in relay_list["jobs"]))
            finally:
                srv2.shutdown()

    def test_static_ui_distinguishes_supervisor_cli_from_webui_relay(self) -> None:
        html_text = (REPO_ROOT / "src" / "webui" / "static" / "dashboard.html").read_text(encoding="utf-8")
        js_text = (REPO_ROOT / "src" / "webui" / "static" / "dashboard.js").read_text(encoding="utf-8")
        for dom_id in (
            "supervisor-jobs-section",
            "supervisor-job-list",
            "supervisor-refresh-btn",
            "supervisor-detail-panel",
        ):
            self.assertIn(dom_id, html_text)
        for js_id in (
            "supervisor-job-list",
            "supervisor-refresh-btn",
            "supervisor-detail-panel",
        ):
            self.assertIn(js_id, js_text)
        self.assertIn("/api/supervisor/jobs", js_text)
        self.assertIn("ACCEPTED (TECHNICAL GATE)", js_text)
        self.assertIn("HANDOFF_VERIFIED", js_text)
        # Polling detail refresh + empty-to-non-empty auto-select (Finding #3)
        self.assertIn("if (!selectedSupervisorJobId)", js_text)
        self.assertIn("loadSupervisorJobDetail(selectedSupervisorJobId)", js_text)


if __name__ == "__main__":
    unittest.main()
