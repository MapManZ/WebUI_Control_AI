"""Autonomous Context Continuity & Handoff Acceptance Tests (CTX-01 through CTX-10).

Verifies:
- CTX-01: Provider-specific capacity estimation (`is_estimated=True`) reaches migration threshold.
- CTX-02: Verifiable Handoff Package v1.0 generated with live Task State, Evidence, Commit/File/Test refs.
- CTX-03: Target WebUI context launched and bound with identity & provider verification.
- CTX-04: Target context restores Handoff Package and passes ContinuityValidator.
- CTX-05: Shared Task State snapshot_hash and Evidence hash match source verbatim.
- CTX-06: Resumed target context continues task without duplicate execution (exactly-once state transition).
- CTX-07: Retired source context is fenced and CANNOT dispatch, submit evidence, or review again.
- CTX-08: Failed/aborted/tampered handoff fails closed and keeps source context ACTIVE to continue work.
- CTX-09: Cross-provider migration (chatgpt -> claude -> gemini) preserves full collaboration & evidence chain.
- CTX-10: Multi-hop continuous migration (context-a -> context-a2 -> context-a3 -> context-a4) preserves lineage
          and enforces Single Active Execution Authority at every hop.
- Security: Blocks scope widening, blocks direct Session Grant reuse, blocks confirm replay.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parent.parent
CC_DIR = REPO_ROOT / "extensions" / "cross_context"
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(CC_DIR) not in sys.path:
    sys.path.insert(0, str(CC_DIR))

from cross_context_mcp import TOOLS as CROSS_CONTEXT_TOOLS
from make_proxy_config import make_config

from src.mcp.orchestra_mcp import OrchestraMCPServer
from src.mcp.proxy_mcp import ExternalMCPProxy
from src.orchestra.context_continuity import ContextContinuityManager
from src.orchestra.operator_approval import MIN_SESSION_TTL, OperatorApprovalService

TEST_SIGNING_KEY = "h" * 44


class ContextContinuityAcceptanceTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()
        self.workspace = REPO_ROOT.resolve()
        self.runtime_root = self.root / "runtime"
        self.hub_dir = self.runtime_root / "webui_hub"
        self.external_cfg = self.runtime_root / "mcp_configs" / "external.json"
        self.settings_db = self.runtime_root / "settings.db"
        self.cc_db = self.runtime_root / "cross_context_tasks.sqlite3"

        proxy = ExternalMCPProxy(
            config_path=self.external_cfg,
            workspace_root=self.workspace,
            default_cwd=str(self.workspace),
            action_runtime=self.runtime_root,
        )
        cfg = make_config("context-a", ["context-b"], db_path=self.cc_db)
        proxy.registry.register_server(cfg)
        proxy.policy.approve(cfg["name"], CROSS_CONTEXT_TOOLS)

        self.env_patch = patch.dict(
            os.environ,
            {
                "ORCHESTRA_MCP_ALLOW_ACTIVE_EXECUTION": "1",
                "ORCHESTRA_ACTION_SIGNING_KEY": TEST_SIGNING_KEY,
            },
        )
        self.env_patch.start()
        self.addCleanup(self.env_patch.stop)

        self.mcp = OrchestraMCPServer(
            hub_store_dir=self.hub_dir,
            workspace_root=self.workspace,
            external_mcp_path=self.external_cfg,
            settings_db_path=self.settings_db,
        )
        self.addCleanup(self.mcp.hub_store.close)
        self.approval = OperatorApprovalService(
            self.runtime_root,
            repo_root=self.workspace,
            signing_key=TEST_SIGNING_KEY,
        )
        self.mgr = ContextContinuityManager(self.runtime_root)

    def _call_mcp(self, tool_name: str, arguments: dict) -> dict:
        resp = self.mcp.handle_message(
            {
                "jsonrpc": "2.0",
                "id": f"ctx-{tool_name}",
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": arguments},
            }
        )
        result = resp["result"]
        if result.get("isError"):
            raise PermissionError(result["content"][0]["text"])
        return json.loads(result["content"][0]["text"])

    def _new_grant(self) -> dict:
        return self.approval.issue_session_grant(
            workspace=self.workspace,
            workers=["external_mcp"],
            actions=["external_mcp_call"],
            duration_seconds=MIN_SESSION_TTL,
            actor="operator",
        )

    def _create_base_task(self) -> dict:
        return self._call_mcp(
            "orchestra_collab_create_task",
            {
                "source": {"context_id": "context-a", "provider": "chatgpt"},
                "target": {"context_id": "context-b", "provider": "claude"},
                "workspace": str(self.workspace),
                "objective": "Ship continuity-safe feature with verified evidence",
                "acceptance_criteria": ["unit_tests_pass == true", "no_duplicate_execution == true"],
                "worker": "external_mcp",
                "allowed_actions": ["external_mcp_call"],
                "payload": {"commit_sha": "48d842f", "module": "context_continuity.py"},
            },
        )["contract"]

    # ------------------------------------------------------------------ CTX-01
    def test_ctx_01_capacity_monitor_honest_estimation_and_threshold(self):
        # Healthy ChatGPT context -> estimated, no migrate
        low = self._call_mcp(
            "orchestra_context_check_capacity",
            {"context_id": "context-a", "provider": "chatgpt", "message_turns": 10, "total_chars": 20_000},
        )
        self.assertTrue(low["is_estimated"])
        self.assertEqual(low["status"], "HEALTHY")
        self.assertFalse(low["should_migrate"])

        # High usage on ChatGPT -> MIGRATE_REQUIRED, still explicitly marked is_estimated=True
        high = self._call_mcp(
            "orchestra_context_check_capacity",
            {"context_id": "context-a", "provider": "chatgpt", "message_turns": 55, "total_chars": 160_000},
        )
        self.assertTrue(high["is_estimated"])
        self.assertEqual(high["status"], "MIGRATE_REQUIRED")
        self.assertTrue(high["should_migrate"])

        # Provider UI warning triggers migration regardless of turn count
        warn = self._call_mcp(
            "orchestra_context_check_capacity",
            {"context_id": "context-b", "provider": "claude", "message_turns": 5, "provider_warning": True},
        )
        self.assertTrue(warn["is_estimated"])
        self.assertTrue(warn["should_migrate"])

    # ------------------------------------------------------------------ CTX-02..CTX-07
    def test_ctx_02_to_07_handoff_restore_resume_and_retired_fencing(self):
        contract = self._create_base_task()
        tid = contract["task_id"]
        grant_a = self._new_grant()

        # Delegate attempt 1 from context-a -> context-b and submit evidence
        self._call_mcp(
            "orchestra_collab_delegate_task",
            {
                "task_id": tid,
                "session_grant_id": grant_a["grant_id"],
                "action_nonce": "ctx_delegate_attempt_001",
                "proxy_tool_name": "cross_context__submit_task",
                "proxy_arguments": {"target_scope": "context-b", "message": "attempt-1", "idempotency_key": "ctx-k1"},
                "acting_context_id": "context-a",
            },
        )
        ev1 = self._call_mcp(
            "orchestra_collab_submit_evidence",
            {
                "task_id": tid,
                "submitted_by": "context-b",
                "artifacts": ["src/orchestra/context_continuity.py"],
                "logs": ["exit_code=0"],
                "test_results": [{"cmd": "unittest", "exit_code": 0, "passed": True}],
            },
        )["contract"]
        ev_hash_1 = ev1["evidence"]["evidence_hash"]

        # CTX-02: Create complete verifiable Handoff Package for context-a before context fills up
        handoff = self._call_mcp(
            "orchestra_context_create_handoff",
            {
                "task_id": tid,
                "project_id": "webui-control-ai",
                "source_context_id": "context-a",
                "completed_work": ["Attempt 1 delegated and evidence received"],
                "pending_work": ["Review evidence and decide REWORK or ACCEPT"],
                "project_instructions": ["Preserve ActionPolicy boundary"],
                "decisions": ["Tier 1 Workstation primary"],
                "constraints": ["No direct Session Grant reuse"],
                "important_findings": ["Evidence hash verified"],
                "conversation_summary": "Ready for review of attempt 1",
                "files": ["src/orchestra/context_continuity.py"],
                "references": [{"commit_sha": "48d842f", "test_cmd": "unittest", "exit_code": 0}],
                "next_action": "Review attempt 1 evidence and issue ACCEPT or REWORK",
                "source_session_grant_id": grant_a["grant_id"],
            },
        )["handoff"]
        self.assertEqual(handoff["handoff_version"], "1.0")
        self.assertEqual(handoff["task"]["snapshot_hash"], contract["task"]["snapshot_hash"])
        self.assertEqual(handoff["artifacts"]["latest_evidence_hash"], ev_hash_1)
        self.assertEqual(len(handoff["handoff_sha256"]), 64)

        # CTX-03: Launch new target context-a2 (verified identity + provider)
        launched_calls: list[dict] = []
        launch_res = self.mgr.launch_target_context(
            handoff_id=handoff["handoff_id"],
            target_context_id="context-a2",
            target_provider="claude",
            launcher_fn=lambda info: (launched_calls.append(info) or {"launched": True, "tab_id": "tab-42"}),
        )
        self.assertTrue(launch_res["ok"])
        self.assertEqual(len(launched_calls), 1)

        # Security check 1: Directly reusing context-a's session_grant_id MUST be DENIED
        with self.assertRaises(PermissionError):
            self._call_mcp(
                "orchestra_context_confirm_handoff",
                {
                    "handoff_id": handoff["handoff_id"],
                    "target_context_id": "context-a2",
                    "target_provider": "claude",
                    "expected_handoff_sha256": handoff["handoff_sha256"],
                    "verified_task_snapshot_hash": contract["task"]["snapshot_hash"],
                    "verified_evidence_hash": ev_hash_1,
                    "target_scope": {
                        "canonical_workspace_id": str(self.workspace),
                        "workers": ["external_mcp"],
                        "actions": ["external_mcp_call"],
                        "session_grant_id": grant_a["grant_id"],  # forbidden reuse!
                    },
                },
            )

        # Security check 2: Widening scope (adding extra worker) MUST be DENIED
        grant_a2 = self._new_grant()
        with self.assertRaises(PermissionError):
            self._call_mcp(
                "orchestra_context_confirm_handoff",
                {
                    "handoff_id": handoff["handoff_id"],
                    "target_context_id": "context-a2",
                    "target_provider": "claude",
                    "expected_handoff_sha256": handoff["handoff_sha256"],
                    "verified_task_snapshot_hash": contract["task"]["snapshot_hash"],
                    "verified_evidence_hash": ev_hash_1,
                    "target_scope": {
                        "canonical_workspace_id": str(self.workspace),
                        "workers": ["external_mcp", "cli_harness"],  # widened!
                        "actions": ["external_mcp_call"],
                        "session_grant_id": grant_a2["grant_id"],
                    },
                },
            )

        # CTX-04 & CTX-05: Confirm restore with verified hashes & fresh non-escalating scope
        confirmed = self._call_mcp(
            "orchestra_context_confirm_handoff",
            {
                "handoff_id": handoff["handoff_id"],
                "target_context_id": "context-a2",
                "target_provider": "claude",
                "expected_handoff_sha256": handoff["handoff_sha256"],
                "verified_task_snapshot_hash": contract["task"]["snapshot_hash"],
                "verified_evidence_hash": ev_hash_1,
                "target_scope": {
                    "canonical_workspace_id": str(self.workspace),
                    "workers": ["external_mcp"],
                    "actions": ["external_mcp_call"],
                    "session_grant_id": grant_a2["grant_id"],
                },
            },
        )
        self.assertEqual(confirmed["status"], "CONFIRMED")
        self.assertEqual(confirmed["retired_context_id"], "context-a")
        self.assertEqual(confirmed["active_context_id"], "context-a2")
        self.assertEqual(confirmed["generation"], 2)

        # Exactly-once confirm: replaying confirm_handoff MUST be DENIED
        with self.assertRaises(PermissionError):
            self._call_mcp(
                "orchestra_context_confirm_handoff",
                {
                    "handoff_id": handoff["handoff_id"],
                    "target_context_id": "context-a2",
                    "target_provider": "claude",
                    "expected_handoff_sha256": handoff["handoff_sha256"],
                    "verified_task_snapshot_hash": contract["task"]["snapshot_hash"],
                    "verified_evidence_hash": ev_hash_1,
                    "target_scope": {
                        "canonical_workspace_id": str(self.workspace),
                        "workers": ["external_mcp"],
                        "actions": ["external_mcp_call"],
                        "session_grant_id": grant_a2["grant_id"],
                    },
                },
            )

        # CTX-07: Retired context-a is FENCED and cannot review or dispatch!
        with self.assertRaises(PermissionError):
            self._call_mcp(
                "orchestra_collab_review_task",
                {
                    "task_id": tid,
                    "reviewed_by": "context-a",
                    "decision": "ACCEPT",
                    "expected_evidence_hash": ev_hash_1,
                },
            )

        # CTX-06: context-a2 seamlessly resumes, requests REWORK, and re-delegates attempt 2
        rework = self._call_mcp(
            "orchestra_collab_review_task",
            {
                "task_id": tid,
                "reviewed_by": "context-a2",
                "decision": "REWORK",
                "expected_evidence_hash": ev_hash_1,
                "rework_instructions": ["Add lineage verification check"],
            },
        )["contract"]
        self.assertEqual(rework["execution"]["status"], "REWORK_REQUIRED")

        # Retired context-a trying to dispatch attempt 2 MUST be DENIED (CTX-07)
        with self.assertRaises(PermissionError):
            self._call_mcp(
                "orchestra_collab_delegate_task",
                {
                    "task_id": tid,
                    "session_grant_id": grant_a2["grant_id"],
                    "action_nonce": "ctx_fenced_old_a_001",
                    "proxy_tool_name": "cross_context__submit_task",
                    "proxy_arguments": {"target_scope": "context-b", "message": "dup", "idempotency_key": "ctx-dup"},
                    "acting_context_id": "context-a",
                },
            )

        # Active context-a2 delegates attempt 2 cleanly (no duplicate execution!)
        d2 = self._call_mcp(
            "orchestra_collab_delegate_task",
            {
                "task_id": tid,
                "session_grant_id": grant_a2["grant_id"],
                "action_nonce": "ctx_active_a2_00002",
                "proxy_tool_name": "cross_context__submit_task",
                "proxy_arguments": {"target_scope": "context-b", "message": "attempt-2", "idempotency_key": "ctx-k2"},
                "acting_context_id": "context-a2",
            },
        )["contract"]
        self.assertEqual(d2["execution"]["attempt"], 2)
        self.assertEqual(d2["execution"]["status"], "DISPATCHED")

    # ------------------------------------------------------------------ CTX-08
    def test_ctx_08_failed_or_aborted_handoff_retains_source_context_active(self):
        contract = self._create_base_task()
        tid = contract["task_id"]
        grant_a = self._new_grant()

        handoff = self._call_mcp(
            "orchestra_context_create_handoff",
            {
                "task_id": tid,
                "project_id": "webui-control-ai",
                "source_context_id": "context-a",
                "next_action": "Continue delegation",
                "source_session_grant_id": grant_a["grant_id"],
            },
        )["handoff"]

        # Tampered handoff hash fails closed without retiring context-a
        grant_b = self._new_grant()
        with self.assertRaises(PermissionError):
            self._call_mcp(
                "orchestra_context_confirm_handoff",
                {
                    "handoff_id": handoff["handoff_id"],
                    "target_context_id": "context-a-bad",
                    "target_provider": "gemini",
                    "expected_handoff_sha256": "0" * 64,
                    "verified_task_snapshot_hash": contract["task"]["snapshot_hash"],
                    "verified_evidence_hash": None,
                    "target_scope": {
                        "canonical_workspace_id": str(self.workspace),
                        "workers": ["external_mcp"],
                        "actions": ["external_mcp_call"],
                        "session_grant_id": grant_b["grant_id"],
                    },
                },
            )

        # Abort handoff safely -> context-a returns to ACTIVE and continues working!
        aborted = self._call_mcp(
            "orchestra_context_abort_handoff",
            {"handoff_id": handoff["handoff_id"], "reason": "target_tab_failed_to_load"},
        )
        self.assertEqual(aborted["status"], "ABORTED")
        self.assertEqual(aborted["retained_active_context_id"], "context-a")
        self.assertEqual(self.mgr.get_context("context-a")["status"], "ACTIVE")

        # context-a can still delegate cleanly without losing state
        d1 = self._call_mcp(
            "orchestra_collab_delegate_task",
            {
                "task_id": tid,
                "session_grant_id": grant_a["grant_id"],
                "action_nonce": "ctx_after_abort_0001",
                "proxy_tool_name": "cross_context__submit_task",
                "proxy_arguments": {"target_scope": "context-b", "message": "still-alive", "idempotency_key": "ctx-alive"},
                "acting_context_id": "context-a",
            },
        )["contract"]
        self.assertEqual(d1["execution"]["status"], "DISPATCHED")

    # ------------------------------------------------------------------ CTX-09 & CTX-10
    def test_ctx_09_10_cross_provider_and_multi_hop_continuous_migration(self):
        """Migrate source context across 3 hops & 3 providers: chatgpt -> claude -> gemini -> chatgpt."""
        contract = self._create_base_task()
        tid = contract["task_id"]
        hops = [
            ("context-a", "context-a2", "claude"),
            ("context-a2", "context-a3", "gemini"),
            ("context-a3", "context-a4", "chatgpt"),
        ]
        prev_grant = self._new_grant()
        for idx, (src_id, tgt_id, tgt_prov) in enumerate(hops, start=1):
            h = self._call_mcp(
                "orchestra_context_create_handoff",
                {
                    "task_id": tid,
                    "project_id": "webui-control-ai",
                    "source_context_id": src_id,
                    "next_action": f"Continue after hop {idx}",
                    "source_session_grant_id": prev_grant["grant_id"],
                },
            )["handoff"]
            next_grant = self._new_grant()
            res = self._call_mcp(
                "orchestra_context_confirm_handoff",
                {
                    "handoff_id": h["handoff_id"],
                    "target_context_id": tgt_id,
                    "target_provider": tgt_prov,
                    "expected_handoff_sha256": h["handoff_sha256"],
                    "verified_task_snapshot_hash": contract["task"]["snapshot_hash"],
                    "verified_evidence_hash": None,
                    "target_scope": {
                        "canonical_workspace_id": str(self.workspace),
                        "workers": ["external_mcp"],
                        "actions": ["external_mcp_call"],
                        "session_grant_id": next_grant["grant_id"],
                    },
                },
            )
            self.assertEqual(res["generation"], idx + 1)
            prev_grant = next_grant

        # Verify lineage has all 4 source generations + 1 target (context-b), with ONLY context-a4 active for source
        lineage = self._call_mcp("orchestra_context_get_lineage", {"task_id": tid})
        src_contexts = [c for c in lineage["contexts"] if c["role"] == "source"]
        self.assertEqual([c["context_id"] for c in src_contexts], ["context-a", "context-a2", "context-a3", "context-a4"])
        self.assertEqual([c["status"] for c in src_contexts], ["RETIRED", "RETIRED", "RETIRED", "ACTIVE"])
        self.assertEqual([c["provider"] for c in src_contexts], ["chatgpt", "claude", "gemini", "chatgpt"])
        self.assertEqual(len(lineage["handoffs"]), 3)

        # Only context-a4 can delegate; all earlier hops are fenced!
        for old_id in ("context-a", "context-a2", "context-a3"):
            with self.assertRaises(PermissionError):
                self._call_mcp(
                    "orchestra_collab_delegate_task",
                    {
                        "task_id": tid,
                        "session_grant_id": prev_grant["grant_id"],
                        "action_nonce": f"fenced_{old_id}_00001",
                        "proxy_tool_name": "cross_context__submit_task",
                        "proxy_arguments": {"target_scope": "context-b", "message": "stale", "idempotency_key": f"k-{old_id}"},
                        "acting_context_id": old_id,
                    },
                )

        # Final active context-a4 delegates, context-b submits evidence, context-a4 ACCEPTS!
        self._call_mcp(
            "orchestra_collab_delegate_task",
            {
                "task_id": tid,
                "session_grant_id": prev_grant["grant_id"],
                "action_nonce": "active_a4_final_0001",
                "proxy_tool_name": "cross_context__submit_task",
                "proxy_arguments": {"target_scope": "context-b", "message": "final-hop", "idempotency_key": "k-final"},
                "acting_context_id": "context-a4",
            },
        )
        ev = self._call_mcp(
            "orchestra_collab_submit_evidence",
            {"task_id": tid, "submitted_by": "context-b", "artifacts": ["done.txt"]},
        )["contract"]
        accepted = self._call_mcp(
            "orchestra_collab_review_task",
            {
                "task_id": tid,
                "reviewed_by": "context-a4",
                "decision": "ACCEPT",
                "expected_evidence_hash": ev["evidence"]["evidence_hash"],
            },
        )["contract"]
        self.assertEqual(accepted["execution"]["status"], "ACCEPTED")


if __name__ == "__main__":
    unittest.main()
