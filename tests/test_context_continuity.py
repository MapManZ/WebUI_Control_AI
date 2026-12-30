"""Autonomous Context Continuity & Handoff Acceptance, Security & TOCTOU Race Tests.

Uses a real loopback HTTP Authenticated Relay test double implementing BOTH:
- `PUT /json/new` (requires `X-Orchestra-Worker-Token`, returns unique per-tab `document_binding_id`)
- `POST /orchestra/verify-restore` (requires `X-Orchestra-Worker-Token`, returns target tab restore proof)

Verifies:
- CTX-01..CTX-10 complete continuity lifecycle (including cross-provider & multi-hop)
- Strict non-fallback `document_binding` (rejects missing or constant `"cdp_unique_context_v1"`)
- Direct Relay restore verification (rejects caller-only proof, reload/document change, wrong nonce/tab)
- Single-use expiring `restore_challenge_nonce` (rejects expired & replayed challenges)
- Real SQLite ledger Session Grant verification (rejects fake/revoked/widened/stopped/reused grants)
- Concurrent handoff confirmation races (same handoff & competing handoffs)
- TOCTOU multi-interleaving races:
  * `revoke_session_grant` vs `confirm_handoff_restore` (12 rounds)
  * `emergency_stop` vs `confirm_handoff_restore` (12 rounds)
"""
from __future__ import annotations

import concurrent.futures
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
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
from task_store import TaskStore

from src.mcp.orchestra_mcp import OrchestraMCPServer
from src.mcp.proxy_mcp import ExternalMCPProxy
from src.orchestra.context_continuity import (
    RESTORE_CHALLENGE_TTL,
    ContextContinuityManager,
    RelayContextLauncher,
    RelayRestoreVerifier,
)
from src.orchestra.operator_approval import MIN_SESSION_TTL, OperatorApprovalService

TEST_SIGNING_KEY = "h" * 44
TEST_WORKER_TOKEN = "w" * 44


class _LoopbackAuthRelayFixture:
    """Loopback HTTP fixture mimicking Authenticated Extension Relay launch + restore probe."""

    def __init__(self, worker_token: str):
        self.worker_token = worker_token
        self.override_url: str | None = None
        self.override_launch_binding: str | None = None
        self.omit_launch_binding: bool = False
        self.restore_override: dict | None = None
        self.launch_requests: list[dict] = []
        self.restore_probes: list[dict] = []
        self._tabs: dict[str, dict] = {}
        self._counter = 0
        self._lock = threading.Lock()
        fixture = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def _check_auth(self) -> bool:
                if self.headers.get("X-Orchestra-Worker-Token", "") != fixture.worker_token:
                    self.send_response(401)
                    self.end_headers()
                    return False
                return True

            def _send_json(self, code: int, obj: dict) -> None:
                body = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_PUT(self):
                if not self._check_auth():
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
                    binding = (
                        fixture.override_launch_binding
                        if fixture.override_launch_binding is not None
                        else f"docbind_{secrets.token_hex(16)}"
                    )
                    tab_info = {"id": tab_id, "url": actual_url}
                    if not fixture.omit_launch_binding:
                        tab_info["document_binding_id"] = binding
                    fixture._tabs[tab_id] = {"tab_id": tab_id, "url": actual_url, "document_binding": binding}
                    fixture.launch_requests.append(dict(tab_info))
                self._send_json(200, tab_info)

            def do_POST(self):
                if not self._check_auth():
                    return
                parsed = urllib.parse.urlsplit(self.path)
                if parsed.path != "/orchestra/verify-restore":
                    self.send_response(404)
                    self.end_headers()
                    return
                length = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"
                probe = json.loads(raw)
                with fixture._lock:
                    fixture.restore_probes.append(probe)
                    tab = fixture._tabs.get(probe.get("tab_id", ""))
                    ov = dict(fixture.restore_override) if fixture.restore_override else None
                if tab is None:
                    self._send_json(404, {"verified": False, "error": "unknown tab"})
                    return
                resp = {
                    "verified": True,
                    "tab_id": tab["tab_id"],
                    "url": tab["url"],
                    "document_binding_id": tab["document_binding"],
                    "echoed_challenge_nonce": probe.get("restore_challenge_nonce"),
                    "restored_handoff_sha256": probe.get("expected_handoff_sha256"),
                    "restored_task_snapshot_hash": probe.get("expected_task_snapshot_hash"),
                    "restored_evidence_hash": probe.get("expected_evidence_hash"),
                }
                if ov:
                    resp.update(ov)
                self._send_json(200, resp)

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

        cc_store = TaskStore(str(self.cc_db))
        enr = cc_store.create_pair_enrollment(
            "context-a", "local:context-a", "context-b", "local:context-b",
            session_ttl_seconds=3600,
        )
        conf_a = cc_store.confirm_pair_enrollment(
            "context-a", "local:context-a", enr["enrollment_id"], enr["challenge_a"]
        )
        cc_store.confirm_pair_enrollment(
            "context-b", "local:context-b", enr["enrollment_id"], enr["challenge_b"]
        )
        binding_file = self.runtime_root / "context_a.binding"
        binding_file.write_text(conf_a["session_binding"] + "\n", encoding="utf-8")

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
            session_id=enr["session_id"],
            session_binding_file=binding_file,
        )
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

    def _create_base_task(self, *, suffix: str = "") -> dict:
        return self._call_mcp(
            "orchestra_collab_create_task",
            {
                "source": {"context_id": f"context-a{suffix}", "provider": "chatgpt"},
                "target": {"context_id": f"context-b{suffix}", "provider": "claude"},
                "workspace": str(self.workspace),
                "objective": "Ship continuity-safe feature with verified evidence",
                "acceptance_criteria": ["unit_tests_pass == true", "no_duplicate_execution == true"],
                "worker": "external_mcp",
                "allowed_actions": ["external_mcp_call"],
                "payload": {"commit_sha": "ad31688", "module": "context_continuity.py"},
            },
        )["contract"]

    def _launch_and_verify_restore(
        self,
        handoff: dict,
        *,
        target_context_id: str,
        target_provider: str,
    ) -> tuple[dict, dict]:
        launched = self._call_mcp(
            "orchestra_context_launch_target",
            {
                "handoff_id": handoff["handoff_id"],
                "target_context_id": target_context_id,
                "target_provider": target_provider,
            },
        )
        restored = self._call_mcp(
            "orchestra_context_record_restore",
            {
                "handoff_id": handoff["handoff_id"],
                "target_context_id": target_context_id,
                "target_provider": target_provider,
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

    # ------------------------------------------------------------------ CTX-02..CTX-07
    def test_ctx_02_to_07_relay_verified_handoff_restore_resume_and_fencing(self):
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

        handoff = self._call_mcp(
            "orchestra_context_create_handoff",
            {
                "task_id": tid,
                "project_id": "webui-control-ai",
                "source_context_id": "context-a",
                "next_action": "Review attempt 1 evidence and issue ACCEPT or REWORK",
                "source_session_grant_id": grant_a["grant_id"],
            },
        )["handoff"]

        launched, restored = self._launch_and_verify_restore(
            handoff,
            target_context_id="context-a2",
            target_provider="claude",
        )
        self.assertEqual(launched["status"], "LAUNCHED")
        self.assertEqual(restored["status"], "RESTORE_VERIFIED")
        self.assertEqual(len(self.relay.restore_probes), 1)
        self.assertTrue(launched["launch_attestation"]["document_binding"].startswith("docbind_"))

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
        self.assertEqual(confirmed["verified_document_binding"], launched["launch_attestation"]["document_binding"])

        # CTX-07: Retired context-a fenced from review & dispatch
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

        rework = self._call_mcp(
            "orchestra_collab_review_task",
            {
                "task_id": tid,
                "reviewed_by": "context-a2",
                "decision": "REWORK",
                "expected_evidence_hash": ev_hash_1,
                "rework_instructions": ["Continue attempt 2"],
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

    # ------------------------------------------------------------------ CTX-08..CTX-10
    def test_ctx_08_to_10_abort_cross_provider_and_multi_hop(self):
        contract = self._create_base_task()
        tid = contract["task_id"]
        grant_a = self._new_grant()

        h_abort = self._call_mcp(
            "orchestra_context_create_handoff",
            {
                "task_id": tid,
                "project_id": "webui-control-ai",
                "source_context_id": "context-a",
                "next_action": "Will abort",
                "source_session_grant_id": grant_a["grant_id"],
            },
        )["handoff"]
        aborted = self._call_mcp(
            "orchestra_context_abort_handoff",
            {"handoff_id": h_abort["handoff_id"], "reason": "target_unavailable"},
        )
        self.assertEqual(aborted["status"], "ABORTED")
        self.assertEqual(self.mgr.get_context("context-a")["status"], "ACTIVE")

        # Multi-hop cross-provider migration: chatgpt -> claude -> gemini -> chatgpt
        hops = [
            ("context-a", "context-a2", "claude"),
            ("context-a2", "context-a3", "gemini"),
            ("context-a3", "context-a4", "chatgpt"),
        ]
        prev_grant = grant_a
        for idx, (src_id, tgt_id, tgt_prov) in enumerate(hops, start=1):
            h = self._call_mcp(
                "orchestra_context_create_handoff",
                {
                    "task_id": tid,
                    "project_id": "webui-control-ai",
                    "source_context_id": src_id,
                    "next_action": f"Hop {idx}",
                    "source_session_grant_id": prev_grant["grant_id"],
                },
            )["handoff"]
            _, restored = self._launch_and_verify_restore(h, target_context_id=tgt_id, target_provider=tgt_prov)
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
        self.assertEqual([c["status"] for c in src_contexts], ["RETIRED", "RETIRED", "RETIRED", "ACTIVE"])

    # ------------------------------------------------------------------ Adversarial 1: Strict document_binding & unlaunched fail-closed
    def test_adv_01_non_fallback_document_binding_and_unlaunched_denied(self):
        contract = self._create_base_task()
        tid = contract["task_id"]
        grant_a = self._new_grant()
        handoff = self._call_mcp(
            "orchestra_context_create_handoff",
            {
                "task_id": tid,
                "project_id": "webui-control-ai",
                "source_context_id": "context-a",
                "next_action": "Binding check",
                "source_session_grant_id": grant_a["grant_id"],
            },
        )["handoff"]

        # Missing launcher_fn / missing restore_verifier_fn -> DENY
        with self.assertRaises(PermissionError):
            self.mgr.launch_target_context(
                handoff_id=handoff["handoff_id"], target_context_id="ctx-1", target_provider="claude", launcher_fn=None
            )
        with self.assertRaises(PermissionError):
            self.mgr.verify_and_record_restore(
                handoff_id=handoff["handoff_id"], target_context_id="ctx-1", target_provider="claude", restore_verifier_fn=None
            )

        # Reserved ports refused by both RelayContextLauncher and RelayRestoreVerifier
        for bad_port in (9121, 8765):
            with self.assertRaises(PermissionError):
                RelayContextLauncher(port=bad_port, worker_token=TEST_WORKER_TOKEN)
            with self.assertRaises(PermissionError):
                RelayRestoreVerifier(port=bad_port, worker_token=TEST_WORKER_TOKEN)

        # Relay omitting document_binding_id -> DENY (no constant fallback!)
        self.relay.omit_launch_binding = True
        try:
            with self.assertRaises(PermissionError):
                self._call_mcp(
                    "orchestra_context_launch_target",
                    {"handoff_id": handoff["handoff_id"], "target_context_id": "ctx-nobind", "target_provider": "claude"},
                )
        finally:
            self.relay.omit_launch_binding = False

        # Relay returning forbidden constant fallback "cdp_unique_context_v1" -> DENY!
        self.relay.override_launch_binding = "cdp_unique_context_v1"
        try:
            with self.assertRaises(PermissionError):
                self._call_mcp(
                    "orchestra_context_launch_target",
                    {"handoff_id": handoff["handoff_id"], "target_context_id": "ctx-const", "target_provider": "claude"},
                )
        finally:
            self.relay.override_launch_binding = None

        # Relay returning unapproved host -> DENY
        self.relay.override_url = "https://evil.example.invalid/phish"
        try:
            with self.assertRaises(PermissionError):
                self._call_mcp(
                    "orchestra_context_launch_target",
                    {"handoff_id": handoff["handoff_id"], "target_context_id": "ctx-evil", "target_provider": "claude"},
                )
        finally:
            self.relay.override_url = None

    # ------------------------------------------------------------------ Adversarial 2: Relay restore tampering, nonce expiry & single-use replay
    def test_adv_02_relay_restore_tampering_nonce_expiry_and_single_use_denied(self):
        contract = self._create_base_task()
        tid = contract["task_id"]
        grant_a = self._new_grant()

        # 2a. Expired restore challenge nonce -> DENY
        h_exp = self._call_mcp(
            "orchestra_context_create_handoff",
            {
                "task_id": tid,
                "project_id": "webui-control-ai",
                "source_context_id": "context-a",
                "next_action": "Expiry test",
                "source_session_grant_id": grant_a["grant_id"],
            },
        )["handoff"]
        with patch("src.orchestra.context_continuity.time.time", return_value=50_000):
            self._call_mcp(
                "orchestra_context_launch_target",
                {"handoff_id": h_exp["handoff_id"], "target_context_id": "ctx-exp", "target_provider": "claude"},
            )
        with patch("src.orchestra.context_continuity.time.time", return_value=50_000 + RESTORE_CHALLENGE_TTL):
            with self.assertRaises(PermissionError):
                self._call_mcp(
                    "orchestra_context_record_restore",
                    {"handoff_id": h_exp["handoff_id"], "target_context_id": "ctx-exp", "target_provider": "claude"},
                )

        # 2b. Document binding changed between launch and restore (reload/hijack) -> DENY + single-use nonce consumed!
        h_doc = self._call_mcp(
            "orchestra_context_create_handoff",
            {
                "task_id": tid,
                "project_id": "webui-control-ai",
                "source_context_id": "context-a",
                "next_action": "Doc reload hijack test",
                "source_session_grant_id": grant_a["grant_id"],
            },
        )["handoff"]
        self._call_mcp(
            "orchestra_context_launch_target",
            {"handoff_id": h_doc["handoff_id"], "target_context_id": "ctx-doc", "target_provider": "claude"},
        )
        self.relay.restore_override = {"document_binding_id": "docbind_reloaded_other_document_99"}
        try:
            with self.assertRaises(PermissionError):
                self._call_mcp(
                    "orchestra_context_record_restore",
                    {"handoff_id": h_doc["handoff_id"], "target_context_id": "ctx-doc", "target_provider": "claude"},
                )
        finally:
            self.relay.restore_override = None

        # Even after clearing override, single-use challenge nonce is already consumed -> DENY replay!
        with self.assertRaises(PermissionError):
            self._call_mcp(
                "orchestra_context_record_restore",
                {"handoff_id": h_doc["handoff_id"], "target_context_id": "ctx-doc", "target_provider": "claude"},
            )

        # 2c. Relay echoes wrong challenge nonce -> DENY
        h_badn = self._call_mcp(
            "orchestra_context_create_handoff",
            {
                "task_id": tid,
                "project_id": "webui-control-ai",
                "source_context_id": "context-a",
                "next_action": "Bad nonce echo test",
                "source_session_grant_id": grant_a["grant_id"],
            },
        )["handoff"]
        self._call_mcp(
            "orchestra_context_launch_target",
            {"handoff_id": h_badn["handoff_id"], "target_context_id": "ctx-badn", "target_provider": "claude"},
        )
        self.relay.restore_override = {"echoed_challenge_nonce": "rc_wrong_echo_0000"}
        try:
            with self.assertRaises(PermissionError):
                self._call_mcp(
                    "orchestra_context_record_restore",
                    {"handoff_id": h_badn["handoff_id"], "target_context_id": "ctx-badn", "target_provider": "claude"},
                )
        finally:
            self.relay.restore_override = None

    # ------------------------------------------------------------------ Adversarial 3: Fake/revoked/widened/stopped grants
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
                "next_action": "Grant validation",
                "source_session_grant_id": grant_a["grant_id"],
            },
        )["handoff"]
        _, restored = self._launch_and_verify_restore(handoff, target_context_id="context-a2", target_provider="claude")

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

        with self.assertRaises(PermissionError):
            try_confirm("sg_caller_invented_fake_000001")
        with self.assertRaises(PermissionError):
            try_confirm(grant_a["grant_id"])
        wider = self._new_grant(workers=["external_mcp", "cli_harness"])
        with self.assertRaises(PermissionError):
            try_confirm(wider["grant_id"])
        revoked = self._new_grant()
        self.approval.revoke_session_grant(revoked["grant_id"], actor="operator")
        with self.assertRaises(PermissionError):
            try_confirm(revoked["grant_id"])

    # ------------------------------------------------------------------ Adversarial 4: Concurrent handoff races
    def test_adv_04_concurrent_handoff_confirm_and_competing_handoffs_single_winner(self):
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
        _, restored = self._launch_and_verify_restore(handoff, target_context_id="context-a2", target_provider="claude")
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
            self.assertEqual(sum(pool.map(race_same, range(6))), 1)

        # Competing handoffs from context-a2
        h1 = self._call_mcp(
            "orchestra_context_create_handoff",
            {"task_id": tid, "project_id": "p", "source_context_id": "context-a2", "next_action": "L", "source_session_grant_id": grant_a2["grant_id"]},
        )["handoff"]
        h2 = self._call_mcp(
            "orchestra_context_create_handoff",
            {"task_id": tid, "project_id": "p", "source_context_id": "context-a2", "next_action": "R", "source_session_grant_id": grant_a2["grant_id"]},
        )["handoff"]
        _, r1 = self._launch_and_verify_restore(h1, target_context_id="context-a3-L", target_provider="gemini")
        _, r2 = self._launch_and_verify_restore(h2, target_context_id="context-a3-R", target_provider="chatgpt")
        g1, g2 = self._new_grant(), self._new_grant()
        barrier2 = threading.Barrier(2)

        def race_pair(args):
            h_o, r_o, cid, prov, g_o = args
            barrier2.wait(timeout=5)
            try:
                self.mgr.confirm_handoff_restore(
                    handoff_id=h_o["handoff_id"],
                    target_context_id=cid,
                    target_provider=prov,
                    expected_handoff_sha256=h_o["handoff_sha256"],
                    verified_task_snapshot_hash=contract["task"]["snapshot_hash"],
                    verified_evidence_hash=None,
                    target_session_grant_id=g_o["grant_id"],
                    restore_ack_hmac=r_o["restore_ack_hmac"],
                )
                return cid
            except PermissionError:
                return None

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            winners = [
                w
                for w in pool.map(
                    race_pair,
                    [(h1, r1, "context-a3-L", "gemini", g1), (h2, r2, "context-a3-R", "chatgpt", g2)],
                )
                if w is not None
            ]
        self.assertEqual(len(winners), 1)

    # ------------------------------------------------------------------ Adversarial 5: TOCTOU Race — revoke_session_grant vs confirm_handoff_restore
    def test_adv_05_toctou_race_revoke_grant_vs_confirm_handoff_12_rounds(self):
        """Multi-interleaving TOCTOU race: revoke_session_grant vs confirm_handoff_restore across 12 rounds."""
        for i in range(12):
            contract = self._create_base_task(suffix=f"-rev{i}")
            tid = contract["task_id"]
            src_id = f"context-a-rev{i}"
            tgt_id = f"context-a2-rev{i}"
            grant_src = self._new_grant()
            grant_tgt = self._new_grant()

            h = self._call_mcp(
                "orchestra_context_create_handoff",
                {
                    "task_id": tid,
                    "project_id": "webui-control-ai",
                    "source_context_id": src_id,
                    "next_action": f"Revoke race round {i}",
                    "source_session_grant_id": grant_src["grant_id"],
                },
            )["handoff"]
            _, restored = self._launch_and_verify_restore(h, target_context_id=tgt_id, target_provider="claude")

            barrier = threading.Barrier(2)
            revoke_done = threading.Event()
            confirm_after_revoke: list[bool] = []
            confirm_won = [False]

            def do_revoke():
                barrier.wait(timeout=5)
                self.approval.revoke_session_grant(grant_tgt["grant_id"], actor="operator", reason=f"race_{i}")
                revoke_done.set()

            def do_confirm():
                barrier.wait(timeout=5)
                was_revoked_before = revoke_done.is_set()
                try:
                    self.mgr.confirm_handoff_restore(
                        handoff_id=h["handoff_id"],
                        target_context_id=tgt_id,
                        target_provider="claude",
                        expected_handoff_sha256=h["handoff_sha256"],
                        verified_task_snapshot_hash=contract["task"]["snapshot_hash"],
                        verified_evidence_hash=None,
                        target_session_grant_id=grant_tgt["grant_id"],
                        restore_ack_hmac=restored["restore_ack_hmac"],
                    )
                    confirm_won[0] = True
                    if was_revoked_before:
                        confirm_after_revoke.append(True)
                except PermissionError:
                    pass

            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                if i % 2 == 0:
                    f1, f2 = pool.submit(do_confirm), pool.submit(do_revoke)
                else:
                    f1, f2 = pool.submit(do_revoke), pool.submit(do_confirm)
                f1.result(timeout=10)
                f2.result(timeout=10)

            self.assertEqual(confirm_after_revoke, [])
            # Invariant: regardless of who won the lock, grant_tgt is now revoked and CANNOT dispatch!
            with self.assertRaises(PermissionError):
                self._call_mcp(
                    "orchestra_collab_delegate_task",
                    {
                        "task_id": tid,
                        "session_grant_id": grant_tgt["grant_id"],
                        "action_nonce": f"post_revoke_dispatch_{i:04d}",
                        "proxy_tool_name": "cross_context__submit_task",
                        "proxy_arguments": {"target_scope": f"context-b-rev{i}", "message": "x", "idempotency_key": f"kr{i}"},
                        "acting_context_id": tgt_id if confirm_won[0] else src_id,
                    },
                )
            # If confirm lost, source must remain non-retired (never split-brain)
            if not confirm_won[0]:
                self.assertNotEqual(self.mgr.get_context(src_id)["status"], "RETIRED")

    # ------------------------------------------------------------------ Adversarial 6: TOCTOU Race — emergency_stop vs confirm_handoff_restore
    def test_adv_06_toctou_race_emergency_stop_vs_confirm_handoff_12_rounds(self):
        """Multi-interleaving TOCTOU race: emergency_stop vs confirm_handoff_restore across 12 rounds."""
        for i in range(12):
            if i > 0:
                self.approval.resume(actor="operator")
            contract = self._create_base_task(suffix=f"-stp{i}")
            tid = contract["task_id"]
            src_id = f"context-a-stp{i}"
            tgt_id = f"context-a2-stp{i}"
            grant_src = self._new_grant()
            grant_tgt = self._new_grant()

            h = self._call_mcp(
                "orchestra_context_create_handoff",
                {
                    "task_id": tid,
                    "project_id": "webui-control-ai",
                    "source_context_id": src_id,
                    "next_action": f"Stop race round {i}",
                    "source_session_grant_id": grant_src["grant_id"],
                },
            )["handoff"]
            _, restored = self._launch_and_verify_restore(h, target_context_id=tgt_id, target_provider="claude")

            barrier = threading.Barrier(2)
            stop_done = threading.Event()
            confirm_after_stop: list[bool] = []
            confirm_won = [False]

            def do_stop():
                barrier.wait(timeout=5)
                self.approval.emergency_stop(actor="operator", reason=f"toctou_stop_{i}")
                stop_done.set()

            def do_confirm():
                barrier.wait(timeout=5)
                was_stopped_before = stop_done.is_set()
                try:
                    self.mgr.confirm_handoff_restore(
                        handoff_id=h["handoff_id"],
                        target_context_id=tgt_id,
                        target_provider="claude",
                        expected_handoff_sha256=h["handoff_sha256"],
                        verified_task_snapshot_hash=contract["task"]["snapshot_hash"],
                        verified_evidence_hash=None,
                        target_session_grant_id=grant_tgt["grant_id"],
                        restore_ack_hmac=restored["restore_ack_hmac"],
                    )
                    confirm_won[0] = True
                    if was_stopped_before:
                        confirm_after_stop.append(True)
                except PermissionError:
                    pass

            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                if i % 2 == 0:
                    f1, f2 = pool.submit(do_confirm), pool.submit(do_stop)
                else:
                    f1, f2 = pool.submit(do_stop), pool.submit(do_confirm)
                f1.result(timeout=10)
                f2.result(timeout=10)

            self.assertEqual(confirm_after_stop, [])
            # Invariant: even after resume(), grant_tgt was revoked by emergency_stop and CANNOT dispatch!
            self.approval.resume(actor="operator")
            with self.assertRaises(PermissionError):
                self._call_mcp(
                    "orchestra_collab_delegate_task",
                    {
                        "task_id": tid,
                        "session_grant_id": grant_tgt["grant_id"],
                        "action_nonce": f"post_stop_dispatch_{i:04d}",
                        "proxy_tool_name": "cross_context__submit_task",
                        "proxy_arguments": {"target_scope": f"context-b-stp{i}", "message": "x", "idempotency_key": f"ks{i}"},
                        "acting_context_id": tgt_id if confirm_won[0] else src_id,
                    },
                )


if __name__ == "__main__":
    unittest.main()
