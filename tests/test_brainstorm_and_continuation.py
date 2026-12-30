"""Tests for Multi-Agent Brainstorm, Agent Catalog Studio, Flexible Replies, and Existing-Work Continuation."""
from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from src.orchestra.supervisor import Supervisor
from src.webui.dashboard_server import DashboardServer
from tests.dashboard_auth import auth, authenticated_request


def _http_json(url: str, *, method: str = "GET", payload: dict | None = None, headers: dict | None = None) -> tuple[int, dict]:
    hdrs = dict(headers or {})
    data = None
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(body)
        except Exception:
            parsed = {"raw": body}
        return exc.code, parsed


class TestBrainstormStudioAndContinuation(unittest.TestCase):
    """End-to-end API & UI verification for Brainstorm, Catalog CRUD, Context & Continuation."""

    def _http_json(self, url, **kwargs):
        return _http_json(url, headers={**auth(self.server), **kwargs.pop('headers', {})}, **kwargs)

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.ws_root = self.root / "workspace"
        self.ws_root.mkdir(parents=True, exist_ok=True)
        (self.ws_root / "src").mkdir(exist_ok=True)
        (self.ws_root / "src" / "app.py").write_text(
            "def greet():\n    token = 'sk-secret-1234567890abcdef'\n    return 'hello workspace'\n",
            encoding="utf-8",
        )
        (self.ws_root / ".git").mkdir(exist_ok=True)
        (self.ws_root / ".git" / "config").write_text("[core]\n\trepositoryformatversion = 0\n", encoding="utf-8")
        (self.ws_root / ".runtime" / "keys").mkdir(parents=True, exist_ok=True)
        (self.ws_root / ".runtime" / "keys" / "secret.key").write_text("TOPSECRET", encoding="utf-8")

        self.storage_dir = self.ws_root / ".runtime" / "webui_hub"
        self.server = DashboardServer(
            port=0,
            storage_dir=self.storage_dir,
            workspace_root=self.ws_root,
            supervisor_runtime_root=self.ws_root / ".runtime",
        )
        self.server.start_background()
        self.base_url = f"http://127.0.0.1:{self.server.port}"
        _, health = self._http_json(f"{self.base_url}/api/health")
        self.csrf_headers = {"X-Orchestra-CSRF": health["csrf_token"]}

    def tearDown(self) -> None:
        self.server.shutdown()
        self.temp_dir.cleanup()

    def test_catalog_crud_persistence_and_argon_guard(self) -> None:
        status, data = self._http_json(f"{self.base_url}/api/catalog")
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"])
        self.assertTrue(len(data["catalog"]["roles"]) >= 3)
        self.assertTrue(any(p["id"] == "deepseek" for p in data["catalog"]["providers"]))

        # Add custom Role, Provider, and Model
        status, res = self._http_json(
            f"{self.base_url}/api/catalog",
            method="POST",
            headers=self.csrf_headers,
            payload={
                "action": "upsert",
                "section": "roles",
                "entry": {
                    "id": "SEC_AUD",
                    "name": "Security Auditor",
                    "provider": "claude",
                    "model": "claude-sonnet-5.5",
                    "task": "Audit permissions and path boundaries.",
                },
            },
        )
        self.assertEqual(status, 200)
        self.assertTrue(any(r["id"] == "SEC_AUD" for r in res["catalog"]["roles"]))

        # Attempt to set allow_worker=True on an Argon model -> forced False
        status, argon_res = self._http_json(
            f"{self.base_url}/api/catalog",
            method="POST",
            headers=self.csrf_headers,
            payload={
                "action": "upsert",
                "section": "models",
                "entry": {
                    "id": "gemini-4-argon-custom",
                    "name": "Argon Custom",
                    "provider": "gemini",
                    "tier": "worker_default",
                    "allow_worker": True,
                },
            },
        )
        self.assertEqual(status, 200)
        added_argon = next(m for m in argon_res["catalog"]["models"] if m["id"] == "gemini-4-argon-custom")
        self.assertFalse(added_argon["allow_worker"])
        self.assertEqual(added_argon["tier"], "reviewer_merge_only")

        # Verify SQLite persistence across server restart
        self.server.shutdown()
        self.server = DashboardServer(
            port=0,
            storage_dir=self.storage_dir,
            workspace_root=self.ws_root,
            supervisor_runtime_root=self.ws_root / ".runtime",
        )
        self.server.start_background()
        self.base_url = f"http://127.0.0.1:{self.server.port}"
        _, health2 = self._http_json(f"{self.base_url}/api/health")
        self.csrf_headers = {"X-Orchestra-CSRF": health2["csrf_token"]}

        _, persisted = self._http_json(f"{self.base_url}/api/catalog")
        self.assertTrue(any(r["id"] == "SEC_AUD" for r in persisted["catalog"]["roles"]))

        # Delete custom role via DELETE route
        del_status, del_data = self._http_json(
            f"{self.base_url}/api/catalog/roles/SEC_AUD",
            method="DELETE",
            headers=self.csrf_headers,
        )
        self.assertEqual(del_status, 200)
        self.assertFalse(any(r["id"] == "SEC_AUD" for r in del_data["catalog"]["roles"]))

    def test_dynamic_multi_role_brainstorm_flexible_reply_and_strict_json(self) -> None:
        status, job = self._http_json(
            f"{self.base_url}/api/jobs",
            method="POST",
            headers=self.csrf_headers,
            payload={
                "case_id": "BRAINSTORM-4X",
                "scenario": "Redesign the onboarding workflow for human clarity.",
                "ttl": 600,
                "response_mode": "human_markdown",
                "attach_files": ["src/app.py"],
                "participants": [
                    {"context_id": "ARCH", "role": "Architect", "provider": "claude", "model": "claude-sonnet-5.5", "task": "Propose modular layout."},
                    {"context_id": "THINK", "role": "Strategist", "provider": "chatgpt", "model": "gpt-5.4-thinking", "task": "Evaluate UX tradeoffs."},
                    {"context_id": "CRITIC", "role": "Deep Critic", "provider": "deepseek", "model": "deepseek-r1", "task": "Find failure modes."},
                    {"context_id": "EXEC", "role": "CLI Exec", "provider": "antigravity", "model": "gemini-4-hydrogen", "task": "Estimate refactor steps."},
                ],
            },
        )
        self.assertEqual(status, 201)
        self.assertEqual(len(job["slots"]), 4)
        self.assertEqual(job["slots"]["ARCH"]["model"], "claude-sonnet-5.5")
        self.assertEqual(job["slots"]["THINK"]["model"], "gpt-5.4-thinking")
        self.assertEqual(job["slots"]["CRITIC"]["provider"], "deepseek")
        self.assertEqual(job["slots"]["EXEC"]["provider"], "antigravity")
        # Attached file included & redacted in prompts
        self.assertIn("src/app.py", job["prompts"]["ARCH"])
        self.assertNotIn("sk-secret-1234567890abcdef", job["prompts"]["ARCH"])

        # Strict mode WITHOUT flexible rejects non-JSON text
        bad_status, _ = self._http_json(
            f"{self.base_url}/api/jobs/{job['job_id']}/submit",
            method="POST",
            headers=self.csrf_headers,
            payload={"response": {"context_id": "ARCH", "finding": "invalid"}},
        )
        self.assertEqual(bad_status, 400)

        # Flexible human Markdown reply succeeds & populates readable summary + synthesis prompt
        md_reply = (
            "1. **สรุปข้อเสนอหลัก**: แยก View สำหรับ Human ออกจาก Inspector ของ Dev\n"
            "- ใช้ `<details>` สำหรับ Log และ Hash SHA-256\n"
            "- เพิ่ม Team Preset สำหรับ Brainstorm 3-4 บทบาท\n"
            "3. **ข้อจำกัดและความเสี่ยง**: ต้องระวังไม่ให้ State ระหว่างแท็บสูญหาย\n"
        )
        ok_status, sub_res = self._http_json(
            f"{self.base_url}/api/jobs/{job['job_id']}/submit",
            method="POST",
            headers=self.csrf_headers,
            payload={"context_id": "ARCH", "raw_text": md_reply, "flexible": True},
        )
        self.assertEqual(ok_status, 200)
        self.assertEqual(sub_res["accepted_role"], "ARCH")
        updated_job = sub_res["job"]
        self.assertEqual(updated_job["slots"]["ARCH"]["status"], "completed")
        self.assertIn("สรุปข้อเสนอหลัก", updated_job["slots"]["ARCH"]["result"]["finding"])
        self.assertTrue(len(updated_job["slots"]["ARCH"]["result"]["evidence"]) >= 1)
        self.assertTrue(updated_job["slots"]["ARCH"]["result"]["limitations"])
        self.assertIn("ARCH", updated_job["synthesis_prompt"])

        # Submit remaining 3 slots and update participants preserving ARCH's completed reply
        edit_status, edited = self._http_json(
            f"{self.base_url}/api/jobs/{job['job_id']}/participants",
            method="POST",
            headers=self.csrf_headers,
            payload={
                "participants": [
                    {"context_id": "ARCH", "role": "Architect", "provider": "claude", "model": "claude-sonnet-5.5", "task": "Propose modular layout."},
                    {"context_id": "THINK", "role": "Strategist", "provider": "chatgpt", "model": "gpt-5.4-thinking", "task": "Evaluate UX tradeoffs."},
                    {"context_id": "CRITIC", "role": "Deep Critic", "provider": "perplexity", "model": "sonar-pro", "task": "Cross-check patterns."},
                    {"context_id": "QA", "role": "QA Lead", "provider": "gemini", "model": "gemini-4-hydrogen", "task": "Define smoke tests."},
                ]
            },
        )
        self.assertEqual(edit_status, 200)
        self.assertEqual(edited["slots"]["ARCH"]["status"], "completed")
        self.assertIn("QA", edited["slots"])
        self.assertEqual(edited["slots"]["CRITIC"]["provider"], "perplexity")

    def test_workspace_context_pathguard_and_job_continuation(self) -> None:
        # Valid file context read with secret redaction
        ctx_st, ctx_data = self._http_json(f"{self.base_url}/api/workspace/context?files=src/app.py&tree=1&git=0")
        self.assertEqual(ctx_st, 200)
        self.assertIn("src/app.py", ctx_data["available_files"])
        self.assertEqual(ctx_data["attached_files"][0]["path"], "src/app.py")
        self.assertNotIn("sk-secret-1234567890abcdef", ctx_data["attached_files"][0]["content"])

        # PathGuard blocks traversal, .git, and .runtime
        for forbidden in ("../../etc/passwd", ".git/config", ".runtime/keys/secret.key"):
            blk_st, _ = self._http_json(f"{self.base_url}/api/workspace/context?files={forbidden}")
            self.assertEqual(blk_st, 403, f"Expected 403 for {forbidden}")

        # Seed a genuine Supervisor CLI job in orchestra.db
        sup_contract = {
            "schema_version": "1.0.0",
            "plan_id": "P-BF-01",
            "phase_id": "PH-1",
            "job_id": "SUP-BROWNFIELD-001",
            "batch_id": "BATCH-BF-01",
            "batch_ordinal": 1,
            "project_id": "WEBUI-CONTROL-AI",
            "workspace_root_ref": ".",
            "goal": "Refactor legacy parser module sk-secret-999999999999999",
            "allowed_write_paths": ["src/app.py"],
            "forbidden_write_roots": [],
            "allowed_commands": ["python"],
            "acceptance_checks": ["python -V"],
            "timeout_seconds": 30,
            "model": "gemini-4-hydrogen",
            "worker_type": "cli_harness",
            "harness_name": "antigravity",
        }
        with Supervisor(self.ws_root, runtime_root=self.ws_root / ".runtime") as sup:
            sup.submit_contract(sup_contract)
            sup.approve_contract("SUP-BROWNFIELD-001", "operator")

        # Supervisor detail endpoint includes redacted goal
        sup_st, sup_job = self._http_json(f"{self.base_url}/api/supervisor/jobs/SUP-BROWNFIELD-001")
        self.assertEqual(sup_st, 200)
        self.assertIn("Refactor legacy parser module", sup_job["goal"])
        self.assertNotIn("sk-secret-999999999999999", sup_job["goal"])

        # Continue from Supervisor job -> Round 2 Brainstorm
        cont_st, cont_job = self._http_json(
            f"{self.base_url}/api/jobs/SUP-BROWNFIELD-001/continue",
            method="POST",
            headers=self.csrf_headers,
            payload={
                "follow_up_goal": "Design next sprint improvements on top of SUP-BROWNFIELD-001.",
                "attach_files": ["src/app.py"],
                "attach_tree": True,
            },
        )
        self.assertEqual(cont_st, 201)
        self.assertEqual(cont_job["round"], 2)
        self.assertEqual(cont_job["parent_job_id"], "SUP-BROWNFIELD-001")
        prompt_b = next(iter(cont_job["prompts"].values()))
        self.assertIn("SUP-BROWNFIELD-001", prompt_b)
        self.assertIn("Refactor legacy parser module", prompt_b)
        self.assertIn("src/app.py", prompt_b)

        # Continue from Relay Round 2 -> Round 3
        r3_st, r3_job = self._http_json(
            f"{self.base_url}/api/jobs/{cont_job['job_id']}/continue",
            method="POST",
            headers=self.csrf_headers,
            payload={"follow_up_goal": "Finalize patch plan."},
        )
        self.assertEqual(r3_st, 201)
        self.assertEqual(r3_job["round"], 3)
        self.assertEqual(r3_job["parent_job_id"], cont_job["job_id"])

    def test_ui_exposes_studio_human_summary_and_continuation_controls(self) -> None:
        with urllib.request.urlopen(authenticated_request(f"{self.base_url}/dashboard.html", self.server), timeout=5) as resp:
            html = resp.read().decode("utf-8")
        with urllib.request.urlopen(authenticated_request(f"{self.base_url}/dashboard.js", self.server), timeout=5) as resp:
            js = resp.read().decode("utf-8")

        for marker in (
            'data-tab="catalog"',
            'id="tab-catalog"',
            'id="workflow-mode-select"',
            'id="continue-source-job"',
            'id="workspace-context-details"',
            'id="dynamic-roster-list"',
            'id="human-synthesis-cards"',
            'id="copy-synthesis-prompt-btn"',
            'id="continue-next-round-btn"',
        ):
            self.assertIn(marker, html)

        for js_marker in (
            "loadCatalog",
            "loadWorkspaceContext",
            "prefillContinueFromJob",
            "tech-drawer",
            "step-tracker",
            "โจทย์งาน (Goal)",
        ):
            self.assertIn(js_marker, js)


if __name__ == "__main__":
    unittest.main()
