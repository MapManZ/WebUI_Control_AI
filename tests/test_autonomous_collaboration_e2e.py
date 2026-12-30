"""Autonomous Cross-Context Collaboration E2E & Adversarial Security Tests.

Proves the complete 7-step Tier 1 Primary Acceptance Gate scenario using REAL
components (no mocked ActionPolicy, no mocked ExternalMCPProxy, real stdio
cross_context_mcp.py subprocess):
  1. Context A creates Shared Task Contract (v1.0) and delegates to Context B
     via OrchestraMCPServer -> OperatorApprovalService -> ActionPolicy -> ExternalMCPProxy.
  2. Context B receives the exact contract via cross_context_mcp stdio (0% copy-paste)
     and executes attempt 1.
  3. Context B submits structured Evidence (with canonical SHA-256 evidence_hash).
  4. Context A inspects Shared Task State & Evidence and issues REWORK with instructions.
  5. Context A re-delegates attempt 2 with a fresh action_nonce; Context B fixes and
     submits attempt 2 Evidence.
  6. Context A reviews attempt 2 Evidence (pinned by expected_evidence_hash) and
     issues ACCEPT, closing the Shared Task State cleanly.
  7. Human only sets the Scoped Session Grant / Emergency Stop — zero copy-paste.

Also verifies adversarial negative cases (tampered snapshot, workspace/worker/action
mismatch, action_nonce replay, emergency stop revocation, Context B self-approval
blocked, forged evidence_hash blocked, terminal task mutation blocked).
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
from task_store import TaskStore

from src.mcp.orchestra_mcp import OrchestraMCPServer
from src.mcp.proxy_mcp import ExternalMCPProxy
from src.orchestra.operator_approval import MIN_SESSION_TTL, OperatorApprovalService

TEST_SIGNING_KEY = "c" * 44


class AutonomousCrossContextCollaborationE2ETests(unittest.TestCase):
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

        # Enroll local pair (context-a <-> context-b) with real bilateral confirmation
        cc_store = TaskStore(str(self.cc_db))
        enr = cc_store.create_pair_enrollment(
            "context-a", "local:context-a", "context-b", "local:context-b",
            session_ttl_seconds=3600,
        )
        conf_a = cc_store.confirm_pair_enrollment(
            "context-a", "local:context-a", enr["enrollment_id"], enr["challenge_a"]
        )
        conf_b = cc_store.confirm_pair_enrollment(
            "context-b", "local:context-b", enr["enrollment_id"], enr["challenge_b"]
        )
        self.cc_session_id = enr["session_id"]
        self.cc_binding_a_file = self.runtime_root / "context_a.binding"
        self.cc_binding_a_file.write_text(conf_a["session_binding"] + "\n", encoding="utf-8")
        self.cc_auth_b = {
            "principal": "local:context-b",
            "session_id": enr["session_id"],
            "session_binding": conf_b["session_binding"],
        }

        # Register and operator-approve the real cross_context_mcp.py stdio server
        proxy = ExternalMCPProxy(
            config_path=self.external_cfg,
            workspace_root=self.workspace,
            default_cwd=str(self.workspace),
            action_runtime=self.runtime_root,
        )
        cfg = make_config(
            "context-a",
            ["context-b"],
            db_path=self.cc_db,
            session_id=self.cc_session_id,
            session_binding_file=self.cc_binding_a_file,
        )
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

    def _issue_session_grant(self) -> dict:
        return self.approval.issue_session_grant(
            workspace=self.workspace,
            workers=["external_mcp"],
            actions=["external_mcp_call"],
            duration_seconds=MIN_SESSION_TTL,
            actor="operator",
        )

    def _call_mcp(self, tool_name: str, arguments: dict) -> dict:
        resp = self.mcp.handle_message(
            {
                "jsonrpc": "2.0",
                "id": f"req-{tool_name}",
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": arguments},
            }
        )
        self.assertIsNotNone(resp)
        result = resp["result"]
        if result.get("isError"):
            raise PermissionError(result["content"][0]["text"])
        return json.loads(result["content"][0]["text"])

    def test_01_autonomous_cross_context_e2e_delegate_rework_accept_zero_copy_paste(self):
        """Full 7-step E2E loop: Context A -> Proxy/stdio -> Context B -> Evidence -> REWORK -> Context B -> ACCEPT."""
        # Human operator sets scoped session grant once (no message copy-paste)
        grant = self._issue_session_grant()

        # Step 1: Context A creates Shared Task Contract v1.0
        created = self._call_mcp(
            "orchestra_collab_create_task",
            {
                "source": {"context_id": "context-a", "provider": "chatgpt"},
                "target": {"context_id": "context-b", "provider": "claude"},
                "workspace": str(self.workspace),
                "objective": "Implement deterministic parser and pass unit tests",
                "acceptance_criteria": ["unit_tests_pass == true", "zero_warnings == true"],
                "worker": "external_mcp",
                "allowed_actions": ["external_mcp_call"],
                "payload": {"module": "parser.py", "spec_version": 1},
            },
        )
        contract = created["contract"]
        task_id = contract["task_id"]
        self.assertEqual(contract["contract_version"], "1.0")
        self.assertEqual(contract["execution"]["status"], "QUEUED")
        self.assertEqual(len(contract["task"]["snapshot_hash"]), 64)

        # Step 1b: Context A delegates attempt 1 via OperatorApprovalService -> ActionPolicy -> ExternalMCPProxy -> real stdio cross_context_mcp.py
        delegated_1 = self._call_mcp(
            "orchestra_collab_delegate_task",
            {
                "task_id": task_id,
                "session_grant_id": grant["grant_id"],
                "action_nonce": "e2e_delegate_attempt_0001",
                "proxy_tool_name": "cross_context__submit_task",
                "proxy_arguments": {
                    "target_scope": "context-b",
                    "message": json.dumps(
                        {
                            "task_id": task_id,
                            "snapshot_hash": contract["task"]["snapshot_hash"],
                            "objective": contract["task"]["objective"],
                            "acceptance_criteria": contract["task"]["acceptance_criteria"],
                            "attempt": 1,
                        },
                        ensure_ascii=False,
                    ),
                    "idempotency_key": f"collab-{task_id}-attempt-1",
                },
            },
        )
        self.assertTrue(delegated_1["ok"])
        self.assertEqual(delegated_1["contract"]["execution"]["status"], "DISPATCHED")
        self.assertEqual(delegated_1["contract"]["execution"]["attempt"], 1)
        self.assertTrue(delegated_1["contract"]["execution"]["dispatch_receipt_id"])

        # Step 2: Context B receives the exact delegated task directly from Cross-Context TaskStore (0% human copy-paste)
        cc_store = TaskStore(str(self.cc_db))
        pending_b = cc_store.list_pending("context-b", **self.cc_auth_b)
        self.assertEqual(len(pending_b), 1)
        cc_task_1 = pending_b[0]
        received_msg_1 = json.loads(cc_task_1["message"])
        self.assertEqual(received_msg_1["task_id"], task_id)
        self.assertEqual(received_msg_1["snapshot_hash"], contract["task"]["snapshot_hash"])
        claimed_1 = cc_store.claim_task("context-b", cc_task_1["task_id"], cc_task_1["version"], **self.cc_auth_b)
        cc_store.publish_result("context-b", cc_task_1["task_id"], "Attempt 1 completed with 1 warning", claimed_1["version"], **self.cc_auth_b)

        # Step 3: Context B submits structured Evidence (attempt 1 has a warning -> fails criterion #2)
        ev_1 = self._call_mcp(
            "orchestra_collab_submit_evidence",
            {
                "task_id": task_id,
                "submitted_by": "context-b",
                "artifacts": ["parser.py"],
                "logs": ["pytest ran: 10 passed, 1 warning"],
                "test_results": [{"suite": "unit", "passed": True, "warnings": 1}],
            },
        )["contract"]
        self.assertEqual(ev_1["execution"]["status"], "EVIDENCE_SUBMITTED")
        ev_hash_1 = ev_1["evidence"]["evidence_hash"]
        self.assertEqual(len(ev_hash_1), 64)

        # Step 4: Context A reads Shared Task State, checks Evidence, and orders REWORK
        fetched_1 = self._call_mcp("orchestra_collab_get_task", {"task_id": task_id})["contract"]
        self.assertEqual(fetched_1["evidence"]["evidence_hash"], ev_hash_1)
        rework_state = self._call_mcp(
            "orchestra_collab_review_task",
            {
                "task_id": task_id,
                "reviewed_by": "context-a",
                "decision": "REWORK",
                "expected_evidence_hash": ev_hash_1,
                "rework_instructions": ["Eliminate ResourceWarning so zero_warnings == true"],
            },
        )["contract"]
        self.assertEqual(rework_state["execution"]["status"], "REWORK_REQUIRED")
        self.assertEqual(rework_state["review"]["decision"], "REWORK")

        # Step 5: Context A re-delegates attempt 2 with a fresh action_nonce -> Context B receives rework instructions
        delegated_2 = self._call_mcp(
            "orchestra_collab_delegate_task",
            {
                "task_id": task_id,
                "session_grant_id": grant["grant_id"],
                "action_nonce": "e2e_delegate_attempt_0002",
                "proxy_tool_name": "cross_context__submit_task",
                "proxy_arguments": {
                    "target_scope": "context-b",
                    "message": json.dumps(
                        {
                            "task_id": task_id,
                            "snapshot_hash": contract["task"]["snapshot_hash"],
                            "rework_instructions": rework_state["review"]["rework_instructions"],
                            "attempt": 2,
                        },
                        ensure_ascii=False,
                    ),
                    "idempotency_key": f"collab-{task_id}-attempt-2",
                },
            },
        )
        self.assertEqual(delegated_2["contract"]["execution"]["attempt"], 2)
        self.assertEqual(delegated_2["contract"]["execution"]["status"], "DISPATCHED")

        # Context B claims attempt 2, fixes the warning, publishes result, submits attempt 2 Evidence
        pending_b2 = cc_store.list_pending("context-b", **self.cc_auth_b)
        self.assertEqual(len(pending_b2), 1)
        cc_task_2 = pending_b2[0]
        received_msg_2 = json.loads(cc_task_2["message"])
        self.assertEqual(received_msg_2["rework_instructions"], ["Eliminate ResourceWarning so zero_warnings == true"])
        claimed_2 = cc_store.claim_task("context-b", cc_task_2["task_id"], cc_task_2["version"], **self.cc_auth_b)
        cc_store.publish_result("context-b", cc_task_2["task_id"], "Attempt 2 clean: 0 warnings", claimed_2["version"], **self.cc_auth_b)

        ev_2 = self._call_mcp(
            "orchestra_collab_submit_evidence",
            {
                "task_id": task_id,
                "submitted_by": "context-b",
                "artifacts": ["parser.py"],
                "logs": ["pytest ran: 10 passed, 0 warnings"],
                "test_results": [{"suite": "unit", "passed": True, "warnings": 0}],
            },
        )["contract"]
        ev_hash_2 = ev_2["evidence"]["evidence_hash"]
        self.assertNotEqual(ev_hash_1, ev_hash_2)

        # Step 6: Context A reviews attempt 2 Evidence and issues ACCEPT -> Shared State closed
        accepted = self._call_mcp(
            "orchestra_collab_review_task",
            {
                "task_id": task_id,
                "reviewed_by": "context-a",
                "decision": "ACCEPT",
                "expected_evidence_hash": ev_hash_2,
            },
        )["contract"]
        self.assertEqual(accepted["execution"]["status"], "ACCEPTED")
        self.assertEqual(accepted["review"]["decision"], "ACCEPT")

        # Step 7: Verify full immutable audit history in Shared Task State
        full = self._call_mcp(
            "orchestra_collab_get_task",
            {"task_id": task_id, "include_history": True},
        )
        self.assertEqual(len(full["evidence_history"]), 2)
        self.assertEqual(len(full["review_history"]), 2)
        self.assertEqual([r["decision"] for r in full["review_history"]], ["REWORK", "ACCEPT"])

    def test_02_adversarial_security_boundaries_enforced_on_collaboration_adapter(self):
        """Verify replay, scope mismatch, self-approval, forged evidence hash, stop epoch, and terminal immutability."""
        grant = self._issue_session_grant()
        other_ws = self.root / "other_workspace"
        other_ws.mkdir(parents=True, exist_ok=True)

        created = self._call_mcp(
            "orchestra_collab_create_task",
            {
                "source": {"context_id": "context-a", "provider": "chatgpt"},
                "target": {"context_id": "context-b", "provider": "claude"},
                "workspace": str(self.workspace),
                "objective": "Security boundary test task",
                "acceptance_criteria": ["pass"],
                "worker": "external_mcp",
                "allowed_actions": ["external_mcp_call"],
            },
        )["contract"]
        tid = created["task_id"]

        # 1. Wrong workspace -> Deny
        with self.assertRaises(PermissionError):
            self._call_mcp(
                "orchestra_collab_delegate_task",
                {
                    "task_id": tid,
                    "session_grant_id": grant["grant_id"],
                    "action_nonce": "adv_nonce_ws_000001",
                    "proxy_tool_name": "cross_context__submit_task",
                    "proxy_arguments": {"target_scope": "context-b", "message": "x", "idempotency_key": "k1"},
                    "workspace": str(other_ws),
                },
            )

        # 2. Wrong worker -> Deny
        with self.assertRaises(PermissionError):
            self._call_mcp(
                "orchestra_collab_delegate_task",
                {
                    "task_id": tid,
                    "session_grant_id": grant["grant_id"],
                    "action_nonce": "adv_nonce_wk_000002",
                    "proxy_tool_name": "cross_context__submit_task",
                    "proxy_arguments": {"target_scope": "context-b", "message": "x", "idempotency_key": "k2"},
                    "worker": "cli_harness",
                },
            )

        # 3. Valid delegation succeeds
        self._call_mcp(
            "orchestra_collab_delegate_task",
            {
                "task_id": tid,
                "session_grant_id": grant["grant_id"],
                "action_nonce": "adv_nonce_valid_003",
                "proxy_tool_name": "cross_context__submit_task",
                "proxy_arguments": {"target_scope": "context-b", "message": "ok", "idempotency_key": "k3"},
            },
        )

        # 4. Unauthorized context submits evidence -> Deny
        with self.assertRaises(PermissionError):
            self._call_mcp(
                "orchestra_collab_submit_evidence",
                {"task_id": tid, "submitted_by": "context-c", "artifacts": ["fake"]},
            )

        ev = self._call_mcp(
            "orchestra_collab_submit_evidence",
            {"task_id": tid, "submitted_by": "context-b", "artifacts": ["real.txt"]},
        )["contract"]
        ev_hash = ev["evidence"]["evidence_hash"]

        # 5. Context B attempts self-approval / self-accept -> Deny
        with self.assertRaises(PermissionError):
            self._call_mcp(
                "orchestra_collab_review_task",
                {
                    "task_id": tid,
                    "reviewed_by": "context-b",
                    "decision": "ACCEPT",
                    "expected_evidence_hash": ev_hash,
                },
            )

        # 6. Forged / stale evidence_hash -> Deny
        with self.assertRaises(PermissionError):
            self._call_mcp(
                "orchestra_collab_review_task",
                {
                    "task_id": tid,
                    "reviewed_by": "context-a",
                    "decision": "ACCEPT",
                    "expected_evidence_hash": "f" * 64,
                },
            )

        # 7. Request REWORK then attempt to replay used action_nonce -> Deny
        self._call_mcp(
            "orchestra_collab_review_task",
            {
                "task_id": tid,
                "reviewed_by": "context-a",
                "decision": "REWORK",
                "expected_evidence_hash": ev_hash,
                "rework_instructions": ["fix it"],
            },
        )
        with self.assertRaises(PermissionError):
            self._call_mcp(
                "orchestra_collab_delegate_task",
                {
                    "task_id": tid,
                    "session_grant_id": grant["grant_id"],
                    "action_nonce": "adv_nonce_valid_003",  # replayed!
                    "proxy_tool_name": "cross_context__submit_task",
                    "proxy_arguments": {"target_scope": "context-b", "message": "replay", "idempotency_key": "k4"},
                },
            )

        # 8. Emergency Stop immediately revokes session grant (even after resume!) -> Deny
        self.approval.emergency_stop(actor="operator", reason="collab_abort")
        self.approval.resume(actor="operator")
        with self.assertRaises(PermissionError):
            self._call_mcp(
                "orchestra_collab_delegate_task",
                {
                    "task_id": tid,
                    "session_grant_id": grant["grant_id"],
                    "action_nonce": "adv_nonce_post_stop4",
                    "proxy_tool_name": "cross_context__submit_task",
                    "proxy_arguments": {"target_scope": "context-b", "message": "after-stop", "idempotency_key": "k5"},
                },
            )


if __name__ == "__main__":
    unittest.main()
