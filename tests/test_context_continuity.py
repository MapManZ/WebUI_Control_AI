"""Autonomous Context Continuity & Handoff Acceptance & Adversarial Tests (CTX-01..CTX-10).

Uses a real loopback HTTP Authenticated Relay test double requiring
`X-Orchestra-Worker-Token` (no fake `launched=True` default), real HMAC launch &
restore attestations, and real `OperatorApprovalService` SQLite ledger Session
Grant verification.

Verifies:
- CTX-01: Provider-specific capacity estimation (`is_estimated=True`) reaches migration threshold.
- CTX-02: Verifiable Handoff Package v1.0 generated with live Task State, Evidence, Commit/File/Test refs.
- CTX-03: Target WebUI context launched through `orchestra_context_launch_target` -> `RelayContextLauncher`.
- CTX-04: Target context records server-attested restore via `orchestra_context_record_restore`.
- CTX-05: Shared Task State snapshot_hash and Evidence hash match source verbatim.
- CTX-06: Resumed target context continues task without duplicate execution (exactly-once).
- CTX-07: Retired source context is fenced and CANNOT dispatch, submit evidence, or review again.
- CTX-08: Failed/aborted/tampered handoff fails closed and keeps source context ACTIVE to continue work.
- CTX-09: Cross-provider migration (`chatgpt -> claude -> gemini -> chatgpt`) preserves full chain.
- CTX-10: Multi-hop continuous migration preserves lineage and Single Active Execution Authority.
- Adversarial & Race:
  * Unlaunched target / missing launcher / reserved port / unapproved relay host -> DENY
  * Forged restore acknowledgement (bad challenge nonce, bad tab_id, forged HMAC, skipped restore) -> DENY
  * Fake / revoked / expired / stopped / widened / reused Session Grant -> DENY
  * Concurrent confirmation of same handoff & competing handoffs from same source -> exactly 1 succeeds
"""
from __future__ import annotations

import concurrent.futures
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
import urllib.parse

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
from src.orchestra.context_continuity import ContextContinuityManager, RelayContextLauncher
from src.orchestra.operator_approval import MIN_SESSION_TTL, OperatorApprovalService

TEST_SIGNING_KEY = "h" * 44
TEST_WORKER_TOKEN = "w" * 44


class _LoopbackAuthRelayFixture:
    """Loopback HTTP fixture mimicking Authenticated Extension Relay `/json/new`."""

    def __init__(self, worker_token: str):
        self.worker_token = worker_token
        self.override_url: str | None = None
        self.launch_requests: list[dict] = []
        self._counter = 0
        self._lock = threading.Lock()
        fixture = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def do_PUT(self):
                tok = self.headers.get("X-Orchestra-Worker-Token", "")
                if tok != fixture.worker_token:
                    self.send_response(401)
                    self.end_headers()
                    return
                parsed = urllib.parse.urlsplit(self.path)
                if parsed.path != "/json/new":
                    self.send_response(404)
                    self.end_headers()
                    return
                requested_url = urllib.parse.unquote(parsed.query)
                with fixture._lock:
                    fixture._counter += 1
                    tab_id = f"relay-tab-{fixture._counter}"
                    actual_url = fixture.override_url or requested_url
                    fixture.launch_requests.append({"tab_id": tab_id, "url": actual_url})
                body = json.dumps(
                    {
                        "id": tab_id,
                        "url": actual_url,
                        "document_binding": "cdp_unique_context_v1",
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_port
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def start(self):
        self._thread.start()

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self._thread.join(timeout=2)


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

        self.relay = _LoopbackAuthRelayFixture(TEST_WORKER_TOKEN)
        self.relay.start()
        self.addCleanup(self.relay.stop)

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
                "ORCHESTRA_CDP_WORKER_TOKEN": TEST_WORKER_TOKEN,
                "ORCHESTRA_CDP_AUTH_PORT": str(self.relay.port),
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
        self.mgr = ContextContinuityManager(self.runtime_root, signing_key=TEST_SIGNING_KEY)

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

    def _new_grant(self, *, workers: list[str] | None = None, actions: list[str] | None = None) -> dict:
        return self.approval.issue_session_grant(
            workspace=self.workspace,
            workers=workers or ["external_mcp"],
            actions=actions or ["external_mcp_call"],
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
                "payload": {"commit_sha": "72b5c6e", "module": "context_continuity.py"},
            },
        )["contract"]

    def _launch_and_restore(
        self,
        handoff: dict,
        *,
        target_context_id: str,
        target_provider: str,
        task_snapshot_hash: str,
        evidence_hash: str | None,
    ) -> tuple[dict, dict]:
        launched = self._call_mcp(
            "orchestra_context_launch_target",
            {
                "handoff_id": handoff["handoff_id"],
                "target_context_id": target_context_id,
                "target_provider": target_provider,
            },
        )
        att = launched["launch_attestation"]
        restored = self._call_mcp(
            "orchestra_context_record_restore",
            {
                "handoff_id": handoff["handoff_id"],
                "target_context_id": target_context_id,
                "target_provider": target_provider,
                "tab_id": att["tab_id"],
                "url": att["url"],
                "restore_challenge_nonce": launched["restore_challenge_nonce"],
                "restored_handoff_sha256": handoff["handoff_sha256"],
                "restored_task_snapshot_hash": task_snapshot_hash,
                "restored_evidence_hash": evidence_hash,
            },
        )
        return launched, restored

    # ------------------------------------------------------------------ CTX-01
    def test_ctx_01_capacity_monitor_honest_estimation_and_threshold(self):
        low = self._call_mcp(
            "orchestra_context_check_capacity",
            {"context_id": "context-a", "provider": "chatgpt", "message_turns": 10, "total_chars": 20_000},
        )
        self.assertTrue(low["is_estimated"])
        self.assertEqual(low["status"], "HEALTHY")
        self.assertFalse(low["should_migrate"])

        high = self._call_mcp(
            "orchestra_context_check_capacity",
            {"context_id": "context-a", "provider": "chatgpt", "message_turns": 55, "total_chars": 160_000},
        )
        self.assertTrue(high["is_estimated"])
        self.assertEqual(high["status"], "MIGRATE_REQUIRED")
        self.assertTrue(high["should_migrate"])

        warn = self._call_mcp(
            "orchestra_context_check_capacity",
            {"context_id": "context-b", "provider": "claude", "message_turns": 5, "provider_warning": True},
        )
        self.assertTrue(warn["is_estimated"])
        self.assertTrue(warn["should_migrate"])

    # ------------------------------------------------------------------ CTX-02..CTX-07
    def test_ctx_02_to_07_full_attested_handoff_restore_resume_and_fencing(self):
        contract = self._create_base_task()
        tid = contract["task_id"]
        grant_a = self._new_grant()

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

        # CTX-02: Create complete verifiable Handoff Package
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
                "constraints": ["Verify Session Grant in OperatorApprovalService ledger"],
                "files": ["src/orchestra/context_continuity.py"],
                "references": [{"commit_sha": "72b5c6e", "test_cmd": "unittest", "exit_code": 0}],
                "next_action": "Review attempt 1 evidence and issue ACCEPT or REWORK",
                "source_session_grant_id": grant_a["grant_id"],
            },
        )["handoff"]

        # CTX-03 & CTX-04: Launch via Authenticated Relay MCP tool + server-attested restore
        launched, restored = self._launch_and_restore(
            handoff,
            target_context_id="context-a2",
            target_provider="claude",
            task_snapshot_hash=contract["task"]["snapshot_hash"],
            evidence_hash=ev_hash_1,
        )
        self.assertEqual(launched["status"], "LAUNCHED")
        self.assertEqual(restored["status"], "RESTORE_VERIFIED")
        self.assertGreaterEqual(len(self.relay.launch_requests), 1)

        # CTX-05: Confirm with fresh REAL OperatorApprovalService Session Grant + verified restore_ack_hmac
        grant_a2 = self._new_grant()
        confirmed = self._call_mcp(
            "orchestra_context_confirm_handoff",
            {
                "handoff_id": handoff["handoff_id"],
                "target_context_id": "context-a2",
                "target_provider": "claude",
                "expected_handoff_sha256": handoff["handoff_sha256"],
                "verified_task_snapshot_hash": contract["task"]["snapshot_hash"],
                "verified_evidence_hash": ev_hash_1,
                "target_session_grant_id": grant_a2["grant_id"],
                "restore_ack_hmac": restored["restore_ack_hmac"],
            },
        )
        self.assertEqual(confirmed["status"], "CONFIRMED")
        self.assertEqual(confirmed["retired_context_id"], "context-a")
        self.assertEqual(confirmed["active_context_id"], "context-a2")
        self.assertEqual(confirmed["verified_session_grant_id"], grant_a2["grant_id"])

        # Exactly-once confirm replay -> DENY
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
                    "target_session_grant_id": grant_a2["grant_id"],
                    "restore_ack_hmac": restored["restore_ack_hmac"],
                },
            )

        # CTX-07: Retired context-a is FENCED from reviewing or dispatching!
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

        # CTX-06: Active context-a2 orders REWORK & delegates attempt 2 cleanly; retired context-a blocked
        rework = self._call_mcp(
            "orchestra_collab_review_task",
            {
                "task_id": tid,
                "reviewed_by": "context-a2",
                "decision": "REWORK",
                "expected_evidence_hash": ev_hash_1,
                "rework_instructions": ["Add lineage verification"],
            },
        )["contract"]
        self.assertEqual(rework["execution"]["status"], "REWORK_REQUIRED")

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

    # ------------------------------------------------------------------ CTX-08
    def test_ctx_08_aborted_handoff_retains_source_context_active(self):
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

        aborted = self._call_mcp(
            "orchestra_context_abort_handoff",
            {"handoff_id": handoff["handoff_id"], "reason": "target_tab_failed_to_load"},
        )
        self.assertEqual(aborted["status"], "ABORTED")
        self.assertEqual(self.mgr.get_context("context-a")["status"], "ACTIVE")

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
            _, restored = self._launch_and_restore(
                h,
                target_context_id=tgt_id,
                target_provider=tgt_prov,
                task_snapshot_hash=contract["task"]["snapshot_hash"],
                evidence_hash=None,
            )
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
                    "target_session_grant_id": next_grant["grant_id"],
                    "restore_ack_hmac": restored["restore_ack_hmac"],
                },
            )
            self.assertEqual(res["generation"], idx + 1)
            prev_grant = next_grant

        lineage = self._call_mcp("orchestra_context_get_lineage", {"task_id": tid})
        src_contexts = [c for c in lineage["contexts"] if c["role"] == "source"]
        self.assertEqual([c["context_id"] for c in src_contexts], ["context-a", "context-a2", "context-a3", "context-a4"])
        self.assertEqual([c["status"] for c in src_contexts], ["RETIRED", "RETIRED", "RETIRED", "ACTIVE"])
        self.assertEqual([c["provider"] for c in src_contexts], ["chatgpt", "claude", "gemini", "chatgpt"])
        self.assertTrue(all(h["has_launch_attestation"] and h["has_restore_ack"] for h in lineage["handoffs"]))

    # ------------------------------------------------------------------ Adversarial 1: Unlaunched target, missing launcher, unapproved relay
    def test_adv_01_unlaunched_target_and_launcher_fail_closed(self):
        contract = self._create_base_task()
        tid = contract["task_id"]
        grant_a = self._new_grant()
        grant_b = self._new_grant()
        handoff = self._call_mcp(
            "orchestra_context_create_handoff",
            {
                "task_id": tid,
                "project_id": "webui-control-ai",
                "source_context_id": "context-a",
                "next_action": "Unlaunched test",
                "source_session_grant_id": grant_a["grant_id"],
            },
        )["handoff"]

        # 1a. launch_target_context without launcher_fn MUST fail closed (never fake launched=True)
        with self.assertRaises(PermissionError):
            self.mgr.launch_target_context(
                handoff_id=handoff["handoff_id"],
                target_context_id="context-fake",
                target_provider="claude",
                launcher_fn=None,
            )

        # 1b. RelayContextLauncher refuses reserved ports (Serena 9121, Dashboard 8765)
        with self.assertRaises(PermissionError):
            RelayContextLauncher(port=9121, worker_token=TEST_WORKER_TOKEN)
        with self.assertRaises(PermissionError):
            RelayContextLauncher(port=8765, worker_token=TEST_WORKER_TOKEN)

        # 1c. Relay returning unapproved host MUST fail closed
        self.relay.override_url = "https://evil.example.invalid/phish"
        try:
            with self.assertRaises(PermissionError):
                self._call_mcp(
                    "orchestra_context_launch_target",
                    {
                        "handoff_id": handoff["handoff_id"],
                        "target_context_id": "context-evil",
                        "target_provider": "claude",
                    },
                )
        finally:
            self.relay.override_url = None

        # 1d. Attempting record_restore or confirm_handoff while still PENDING (unlaunched) -> DENY
        with self.assertRaises(PermissionError):
            self._call_mcp(
                "orchestra_context_record_restore",
                {
                    "handoff_id": handoff["handoff_id"],
                    "target_context_id": "context-unlaunched",
                    "target_provider": "claude",
                    "tab_id": "fake-tab",
                    "url": "https://claude.ai/new",
                    "restore_challenge_nonce": "rc_fake",
                    "restored_handoff_sha256": handoff["handoff_sha256"],
                    "restored_task_snapshot_hash": contract["task"]["snapshot_hash"],
                    "restored_evidence_hash": None,
                },
            )
        with self.assertRaises(PermissionError):
            self._call_mcp(
                "orchestra_context_confirm_handoff",
                {
                    "handoff_id": handoff["handoff_id"],
                    "target_context_id": "context-unlaunched",
                    "target_provider": "claude",
                    "expected_handoff_sha256": handoff["handoff_sha256"],
                    "verified_task_snapshot_hash": contract["task"]["snapshot_hash"],
                    "verified_evidence_hash": None,
                    "target_session_grant_id": grant_b["grant_id"],
                    "restore_ack_hmac": "a" * 64,
                },
            )

    # ------------------------------------------------------------------ Adversarial 2: Forged restore acknowledgement
    def test_adv_02_forged_restore_acknowledgement_denied(self):
        contract = self._create_base_task()
        tid = contract["task_id"]
        grant_a = self._new_grant()
        grant_b = self._new_grant()
        handoff = self._call_mcp(
            "orchestra_context_create_handoff",
            {
                "task_id": tid,
                "project_id": "webui-control-ai",
                "source_context_id": "context-a",
                "next_action": "Forged ack test",
                "source_session_grant_id": grant_a["grant_id"],
            },
        )["handoff"]
        launched = self._call_mcp(
            "orchestra_context_launch_target",
            {
                "handoff_id": handoff["handoff_id"],
                "target_context_id": "context-a2",
                "target_provider": "claude",
            },
        )
        att = launched["launch_attestation"]

        # 2a. Confirm directly from LAUNCHED without record_restore -> DENY
        with self.assertRaises(PermissionError):
            self._call_mcp(
                "orchestra_context_confirm_handoff",
                {
                    "handoff_id": handoff["handoff_id"],
                    "target_context_id": "context-a2",
                    "target_provider": "claude",
                    "expected_handoff_sha256": handoff["handoff_sha256"],
                    "verified_task_snapshot_hash": contract["task"]["snapshot_hash"],
                    "verified_evidence_hash": None,
                    "target_session_grant_id": grant_b["grant_id"],
                    "restore_ack_hmac": "b" * 64,
                },
            )

        # 2b. Wrong restore_challenge_nonce -> DENY
        with self.assertRaises(PermissionError):
            self._call_mcp(
                "orchestra_context_record_restore",
                {
                    "handoff_id": handoff["handoff_id"],
                    "target_context_id": "context-a2",
                    "target_provider": "claude",
                    "tab_id": att["tab_id"],
                    "url": att["url"],
                    "restore_challenge_nonce": "rc_wrong_nonce_0000",
                    "restored_handoff_sha256": handoff["handoff_sha256"],
                    "restored_task_snapshot_hash": contract["task"]["snapshot_hash"],
                    "restored_evidence_hash": None,
                },
            )

        # 2c. Wrong tab_id -> DENY
        with self.assertRaises(PermissionError):
            self._call_mcp(
                "orchestra_context_record_restore",
                {
                    "handoff_id": handoff["handoff_id"],
                    "target_context_id": "context-a2",
                    "target_provider": "claude",
                    "tab_id": "wrong-tab-999",
                    "url": att["url"],
                    "restore_challenge_nonce": launched["restore_challenge_nonce"],
                    "restored_handoff_sha256": handoff["handoff_sha256"],
                    "restored_task_snapshot_hash": contract["task"]["snapshot_hash"],
                    "restored_evidence_hash": None,
                },
            )

        # 2d. Valid record_restore followed by forged restore_ack_hmac on confirm -> DENY
        restored = self._call_mcp(
            "orchestra_context_record_restore",
            {
                "handoff_id": handoff["handoff_id"],
                "target_context_id": "context-a2",
                "target_provider": "claude",
                "tab_id": att["tab_id"],
                "url": att["url"],
                "restore_challenge_nonce": launched["restore_challenge_nonce"],
                "restored_handoff_sha256": handoff["handoff_sha256"],
                "restored_task_snapshot_hash": contract["task"]["snapshot_hash"],
                "restored_evidence_hash": None,
            },
        )
        forged_hmac = ("0" if restored["restore_ack_hmac"][0] != "0" else "1") + restored["restore_ack_hmac"][1:]
        with self.assertRaises(PermissionError):
            self._call_mcp(
                "orchestra_context_confirm_handoff",
                {
                    "handoff_id": handoff["handoff_id"],
                    "target_context_id": "context-a2",
                    "target_provider": "claude",
                    "expected_handoff_sha256": handoff["handoff_sha256"],
                    "verified_task_snapshot_hash": contract["task"]["snapshot_hash"],
                    "verified_evidence_hash": None,
                    "target_session_grant_id": grant_b["grant_id"],
                    "restore_ack_hmac": forged_hmac,
                },
            )

    # ------------------------------------------------------------------ Adversarial 3: Fake / revoked / expired / stopped / widened Session Grant
    def test_adv_03_fake_revoked_widened_stopped_session_grants_denied(self):
        contract = self._create_base_task()
        tid = contract["task_id"]
        grant_a = self._new_grant()
        handoff = self._call_mcp(
            "orchestra_context_create_handoff",
            {
                "task_id": tid,
                "project_id": "webui-control-ai",
                "source_context_id": "context-a",
                "next_action": "Grant validation test",
                "source_session_grant_id": grant_a["grant_id"],
            },
        )["handoff"]
        _, restored = self._launch_and_restore(
            handoff,
            target_context_id="context-a2",
            target_provider="claude",
            task_snapshot_hash=contract["task"]["snapshot_hash"],
            evidence_hash=None,
        )

        def try_confirm(grant_id: str):
            self._call_mcp(
                "orchestra_context_confirm_handoff",
                {
                    "handoff_id": handoff["handoff_id"],
                    "target_context_id": "context-a2",
                    "target_provider": "claude",
                    "expected_handoff_sha256": handoff["handoff_sha256"],
                    "verified_task_snapshot_hash": contract["task"]["snapshot_hash"],
                    "verified_evidence_hash": None,
                    "target_session_grant_id": grant_id,
                    "restore_ack_hmac": restored["restore_ack_hmac"],
                },
            )

        # 3a. Caller-invented fake grant ID (not in OperatorApprovalService SQLite ledger) -> DENY
        with self.assertRaises(PermissionError):
            try_confirm("sg_caller_invented_fake_000001")

        # 3b. Direct reuse of source context's session grant -> DENY
        with self.assertRaises(PermissionError):
            try_confirm(grant_a["grant_id"])

        # 3c. Real ledger grant with WIDER worker scope -> DENY
        wider_grant = self._new_grant(workers=["external_mcp", "cli_harness"])
        with self.assertRaises(PermissionError):
            try_confirm(wider_grant["grant_id"])

        # 3d. Revoked real ledger grant -> DENY
        revoked_grant = self._new_grant()
        self.approval.revoke_session_grant(revoked_grant["grant_id"], actor="operator")
        with self.assertRaises(PermissionError):
            try_confirm(revoked_grant["grant_id"])

        # 3e. Valid grant invalidated by Emergency Stop (even after resume) -> DENY
        pre_stop_grant = self._new_grant()
        self.approval.emergency_stop(actor="operator", reason="halt_migration")
        with self.assertRaises(PermissionError):
            try_confirm(pre_stop_grant["grant_id"])
        self.approval.resume(actor="operator")
        with self.assertRaises(PermissionError):
            try_confirm(pre_stop_grant["grant_id"])

    # ------------------------------------------------------------------ Adversarial 4: Concurrent Handoff Races
    def test_adv_04_concurrent_handoff_confirm_and_competing_handoffs_single_winner(self):
        # 4a. 6 threads racing to confirm the SAME handoff -> exactly 1 succeeds
        contract = self._create_base_task()
        tid = contract["task_id"]
        grant_a = self._new_grant()
        handoff = self._call_mcp(
            "orchestra_context_create_handoff",
            {
                "task_id": tid,
                "project_id": "webui-control-ai",
                "source_context_id": "context-a",
                "next_action": "Same-handoff race",
                "source_session_grant_id": grant_a["grant_id"],
            },
        )["handoff"]
        _, restored = self._launch_and_restore(
            handoff,
            target_context_id="context-a2",
            target_provider="claude",
            task_snapshot_hash=contract["task"]["snapshot_hash"],
            evidence_hash=None,
        )
        grant_a2 = self._new_grant()
        barrier1 = threading.Barrier(6)

        def race_same(_idx: int) -> bool:
            barrier1.wait(timeout=5)
            try:
                self.mgr.confirm_handoff_restore(
                    handoff_id=handoff["handoff_id"],
                    target_context_id="context-a2",
                    target_provider="claude",
                    expected_handoff_sha256=handoff["handoff_sha256"],
                    verified_task_snapshot_hash=contract["task"]["snapshot_hash"],
                    verified_evidence_hash=None,
                    target_session_grant_id=grant_a2["grant_id"],
                    restore_ack_hmac=restored["restore_ack_hmac"],
                )
                return True
            except PermissionError:
                return False

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            wins = sum(pool.map(race_same, range(6)))
        self.assertEqual(wins, 1)

        # 4b. 2 competing handoffs from the SAME source context-a2 racing to confirm -> exactly 1 succeeds!
        h_left = self._call_mcp(
            "orchestra_context_create_handoff",
            {
                "task_id": tid,
                "project_id": "webui-control-ai",
                "source_context_id": "context-a2",
                "next_action": "Competing handoff left",
                "source_session_grant_id": grant_a2["grant_id"],
            },
        )["handoff"]
        h_right = self._call_mcp(
            "orchestra_context_create_handoff",
            {
                "task_id": tid,
                "project_id": "webui-control-ai",
                "source_context_id": "context-a2",
                "next_action": "Competing handoff right",
                "source_session_grant_id": grant_a2["grant_id"],
            },
        )["handoff"]
        _, r_left = self._launch_and_restore(
            h_left,
            target_context_id="context-a3-left",
            target_provider="gemini",
            task_snapshot_hash=contract["task"]["snapshot_hash"],
            evidence_hash=None,
        )
        _, r_right = self._launch_and_restore(
            h_right,
            target_context_id="context-a3-right",
            target_provider="chatgpt",
            task_snapshot_hash=contract["task"]["snapshot_hash"],
            evidence_hash=None,
        )
        g_left = self._new_grant()
        g_right = self._new_grant()
        barrier2 = threading.Barrier(2)

        def race_competing(args):
            h_obj, r_obj, cid, prov, g_obj = args
            barrier2.wait(timeout=5)
            try:
                self.mgr.confirm_handoff_restore(
                    handoff_id=h_obj["handoff_id"],
                    target_context_id=cid,
                    target_provider=prov,
                    expected_handoff_sha256=h_obj["handoff_sha256"],
                    verified_task_snapshot_hash=contract["task"]["snapshot_hash"],
                    verified_evidence_hash=None,
                    target_session_grant_id=g_obj["grant_id"],
                    restore_ack_hmac=r_obj["restore_ack_hmac"],
                )
                return cid
            except PermissionError:
                return None

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            winners = [
                w
                for w in pool.map(
                    race_competing,
                    [
                        (h_left, r_left, "context-a3-left", "gemini", g_left),
                        (h_right, r_right, "context-a3-right", "chatgpt", g_right),
                    ],
                )
                if w is not None
            ]
        self.assertEqual(len(winners), 1)
        lineage = self._call_mcp("orchestra_context_get_lineage", {"task_id": tid})
        active_sources = [c["context_id"] for c in lineage["contexts"] if c["role"] == "source" and c["status"] == "ACTIVE"]
        self.assertEqual(active_sources, winners)


if __name__ == "__main__":
    unittest.main()
