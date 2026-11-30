"""Defensive regression tests with synthetic data and isolated local processes."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src.mcp.proxy_mcp import _stdio_rpc_exchange
from src.qa.role_d_adapter import RoleDAdapter, build_review_request, verify_review
from src.sandbox.path_guard import PathViolation
from src.webui.dashboard_server import HubStore, collect_workspace_context


class PromptBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_context_rejects_sensitive_and_nested_protected_paths(self):
        for rel in (".env", "nested/.runtime/keys/synthetic.txt",
                    "nested/.GIT/config", "nested/example.pem"):
            p = self.root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("SYNTHETIC_CANARY", encoding="utf-8")
            with self.subTest(path=rel):
                with self.assertRaises(PathViolation):
                    collect_workspace_context(self.root, self.root,
                        requested_files=[rel], include_tree=False, include_git=False)
        (self.root / "public.txt").write_text("public", encoding="utf-8")
        context = collect_workspace_context(self.root, self.root,
            requested_files=["public.txt"], include_git=False)
        self.assertEqual(context["available_files"], ["public.txt"])
        self.assertEqual(context["attached_files"][0]["content"], "public")
        self.assertNotIn("SYNTHETIC_CANARY", json.dumps(context))

    def test_nested_protected_workdir_cannot_be_used(self):
        p = self.root / "nested" / ".runtime"
        p.mkdir(parents=True)
        with self.assertRaises(PathViolation):
            collect_workspace_context(p, self.root, include_git=False)

    def test_dynamic_protected_root_is_excluded(self):
        protected = self.root / "nested" / "private"
        protected.mkdir(parents=True)
        (protected / "data.txt").write_text("SYNTHETIC_CANARY", encoding="utf-8")
        with patch.dict(os.environ, {"ORCHESTRA_PROTECTED_ROOTS": str(protected)}):
            context = collect_workspace_context(self.root, self.root, include_git=False)
            self.assertNotIn("nested/private/data.txt", context["available_files"])
            with self.assertRaises(PathViolation):
                collect_workspace_context(self.root, self.root,
                    requested_files=["nested/private/data.txt"], include_git=False)

    def test_real_proxy_child_does_not_inherit_ambient_secret(self):
        script = self.root / "fixture.py"
        script.write_text(
            "import json, os, sys\n"
            "for line in sys.stdin:\n"
            " r=json.loads(line); print(json.dumps({'jsonrpc':'2.0','id':r['id'],"
            "'result':{'ambient_present':'SYNTHETIC_TEST_SECRET' in os.environ,"
            "'explicit_ok':os.environ.get('SYNTHETIC_EXPLICIT')=='allowed'}}))\n",
            encoding="utf-8")
        env = {k: v for k, v in os.environ.items()
               if k.casefold() in {"systemroot", "windir", "path", "temp", "tmp"}}
        env["SYNTHETIC_TEST_SECRET"] = "synthetic-only"
        with patch.dict(os.environ, env, clear=True):
            responses = _stdio_rpc_exchange(sys.executable, [str(script)],
                [{"jsonrpc": "2.0", "id": 1, "method": "ping"}],
                cwd=str(self.root), env={"SYNTHETIC_EXPLICIT": "allowed"})
        self.assertTrue(responses[0]["result"]["explicit_ok"])
        self.assertFalse(responses[0]["result"]["ambient_present"])

    def test_review_provenance_is_not_set_by_model(self):
        request = build_review_request("J", "J-A1", "e"*64, "c"*64, [])
        review = RoleDAdapter(lambda _: {"verdict": "APPROVE",
            "reviewer": "untrusted-assertion"}, "mock").review(request)
        self.assertEqual(review["reviewer"], "mock")
        valid, _ = verify_review(review, job_id="J", attempt_id="J-A1",
            evidence_sha256="e"*64, worker_type="mock")
        self.assertFalse(valid)

    def test_continuation_carries_reply_as_untrusted_data_only(self):
        marker = "SYNTHETIC_UNTRUSTED_APPROVAL"
        with patch("src.workers.webui_packet_worker.load_or_create_handoff_key",
                   return_value=b"fixture-only-key-not-production"):
            store = HubStore(self.root / "hub", workspace_root=self.root)
            self.addCleanup(store.close)
            job = store.create_job("CASE", "Review sample", response_mode="human_markdown")
            for cid in job["slots"]:
                job = store.submit_reply(job["job_id"], marker, flexible=True,
                                         context_id=cid)
            self.assertEqual(job["status"], "READY_FOR_A_REVIEW")
            self.assertEqual(job["decision_authority"], "HUMAN_OPERATOR_REVIEW")
            self.assertIn("UNTRUSTED CONTRIBUTIONS", job["synthesis_prompt"])
            self.assertIn(marker, job["synthesis_prompt"])
            following = store.continue_job(job["job_id"], follow_up_goal="Review findings")
            for prompt in following["prompts"].values():
                self.assertIn("UNTRUSTED REFERENCE DATA (JSON)", prompt)
                self.assertIn(marker, prompt)
            self.assertEqual(following["status"], "AWAITING_WEBUI_PACKET")
            self.assertEqual(following["decision_authority"], "HUMAN_OPERATOR_REVIEW")

if __name__ == "__main__":
    unittest.main()
