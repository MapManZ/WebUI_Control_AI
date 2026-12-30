"""Phase 3 Operator Approval, Scoped Session Grant, and Emergency Stop security tests.

Covers all 12 required negative adversarial cases plus concurrent race-condition
tests and end-to-end Dashboard HTTP operator endpoints using isolated temporary
fixtures (never touches protected workspaces or real credentials).
"""
from __future__ import annotations

import concurrent.futures
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch
import urllib.error
import urllib.request

from src.orchestra.action_policy import ActionPolicy, operator_auth_header
from src.orchestra.operator_approval import (
    MAX_SESSION_TTL,
    MIN_SESSION_TTL,
    OperatorApprovalService,
)
from src.orchestra.supervisor import Supervisor
from src.state import fsm
from src.webui.dashboard_server import DashboardServer

TEST_SIGNING_KEY = "s" * 44


def _sample_contract(job_id: str, workspace: Path, *, goal: str = "Verify Phase 3 contract") -> dict:
    return {
        "job_id": job_id,
        "batch_id": f"BATCH-{job_id}",
        "batch_ordinal": 1,
        "project_id": "proj-phase3-fixture",
        "goal": goal,
        "worker_type": "cli_harness",
        "model": "gemini-3.8-flash",
        "allowed_commands": ["python"],
        "allowed_write_paths": ["src/"],
        "sandbox_dir": str(workspace),
        "acceptance_checks": ["python --version"],
        "qa_commands": ["python --version"],
    }


class OperatorApprovalSecurityTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.repo_root = self.root / "repo"
        self.repo_root.mkdir(parents=True, exist_ok=True)
        self.runtime_root = self.root / "runtime"
        self.runtime_root.mkdir(parents=True, exist_ok=True)
        self.protected_root = self.root / "protected_fixture"
        self.protected_root.mkdir(parents=True, exist_ok=True)
        (self.protected_root / "sentinel.txt").write_text("do-not-touch", encoding="utf-8")

        self.svc = OperatorApprovalService(
            self.runtime_root,
            repo_root=self.repo_root,
            signing_key=TEST_SIGNING_KEY,
            protected_roots=[str(self.protected_root)],
        )

    def _create_draft(self, job_id: str = "JOB-DRAFT-001", goal: str = "Synthetic goal") -> dict:
        sup = Supervisor(
            self.repo_root,
            runtime_root=self.runtime_root,
        )
        try:
            sup.submit_contract(
                _sample_contract(job_id, self.repo_root, goal=goal),
                canonical_root=str(self.repo_root),
                protected_paths=[str(self.protected_root)],
            )
        finally:
            sup.close()
        drafts = [d for d in self.svc.list_draft_jobs() if d["job_id"] == job_id]
        self.assertEqual(len(drafts), 1)
        return drafts[0]

    # ------------------------------------------------------------------ 1. Non-DRAFT job -> Deny
    def test_01_approve_non_draft_job_denied(self):
        draft = self._create_draft("JOB-NONDRAFT-01")
        # Approve once legitimately (transitions DRAFT -> PLAN_APPROVED -> QUEUED)
        res = self.svc.approve_draft_job(
            draft["job_id"],
            draft["snapshot_hash"],
            "nonce_valid_00000001",
            approved_by="operator",
        )
        self.assertEqual(res["state"], fsm.QUEUED)
        # Second approval with a brand-new nonce must be denied because state is QUEUED, not DRAFT
        with self.assertRaises(PermissionError):
            self.svc.approve_draft_job(
                draft["job_id"],
                draft["snapshot_hash"],
                "nonce_valid_00000002",
                approved_by="operator",
            )

    # ------------------------------------------------------------------ 2. Modify task/workspace after review -> Deny
    def test_02_modify_task_after_snapshot_review_denied(self):
        draft = self._create_draft("JOB-TAMPER-01", goal="Original reviewed task")
        # 2a. Stale/mismatched snapshot hash (e.g., task/content changed after UI display) -> Deny
        stale_hash = "0" * 64
        with self.assertRaises(PermissionError):
            self.svc.approve_draft_job(
                draft["job_id"],
                stale_hash,
                "nonce_tamper_000001",
                approved_by="operator",
            )
        # 2b. Mutating project canonical_root after snapshot review invalidates snapshot -> Deny
        other_root = self.root / "mutated_workspace"
        other_root.mkdir(parents=True, exist_ok=True)
        sup = Supervisor(
            self.repo_root,
            runtime_root=self.runtime_root,
        )
        try:
            with sup.db.transaction() as cur:
                cur.execute(
                    "UPDATE projects SET canonical_root=? WHERE project_id=?",
                    (str(other_root), "proj-phase3-fixture"),
                )
        finally:
            sup.close()

        with self.assertRaises(PermissionError):
            self.svc.approve_draft_job(
                draft["job_id"],
                draft["snapshot_hash"],
                "nonce_tamper_000002",
                approved_by="operator",
            )

    # ------------------------------------------------------------------ 3 & 4. Change Workspace / Worker after Grant -> Deny
    def test_03_04_session_grant_workspace_and_worker_mismatch_denied(self):
        other_ws = self.root / "other_workspace"
        other_ws.mkdir(parents=True, exist_ok=True)
        grant = self.svc.issue_session_grant(
            workspace=self.repo_root,
            workers=["cli_harness"],
            actions=["orchestra_run_job"],
            duration_seconds=MIN_SESSION_TTL,
            actor="operator",
        )
        # Valid call works and returns genuine ActionPolicy DispatchReceipt
        token, receipt = self.svc.authorize_action_with_session_grant(
            grant_id=grant["grant_id"],
            workspace=self.repo_root,
            worker="cli_harness",
            action="orchestra_run_job",
            arguments={"job_id": "J1", "goal": "ok"},
            action_nonce="act_nonce_valid_0001",
            actor="operator",
        )
        self.assertTrue(token)
        ActionPolicy.for_runtime(self.runtime_root, TEST_SIGNING_KEY).check_current(receipt)

        # Change workspace -> Deny
        with self.assertRaises(PermissionError):
            self.svc.authorize_action_with_session_grant(
                grant_id=grant["grant_id"],
                workspace=other_ws,
                worker="cli_harness",
                action="orchestra_run_job",
                arguments={"job_id": "J2"},
                action_nonce="act_nonce_ws_0000002",
                actor="operator",
            )

        # Change worker -> Deny
        with self.assertRaises(PermissionError):
            self.svc.authorize_action_with_session_grant(
                grant_id=grant["grant_id"],
                workspace=self.repo_root,
                worker="external_mcp",
                action="orchestra_run_job",
                arguments={"job_id": "J3"},
                action_nonce="act_nonce_wk_0000003",
                actor="operator",
            )

        # Disallowed action -> Deny
        with self.assertRaises(PermissionError):
            self.svc.authorize_action_with_session_grant(
                grant_id=grant["grant_id"],
                workspace=self.repo_root,
                worker="cli_harness",
                action="external_mcp_call",
                arguments={"job_id": "J4"},
                action_nonce="act_nonce_ac_0000004",
                actor="operator",
            )

    # ------------------------------------------------------------------ 5. Expired grant (no auto-extend) -> Deny
    def test_05_expired_session_grant_denied_without_auto_extend(self):
        with self.assertRaises(ValueError):
            self.svc.issue_session_grant(
                workspace=self.repo_root,
                workers=["cli_harness"],
                actions=["orchestra_run_job"],
                duration_seconds=MAX_SESSION_TTL + 1,
            )
        with patch("src.orchestra.operator_approval.time.time", return_value=10_000):
            grant = self.svc.issue_session_grant(
                workspace=self.repo_root,
                workers=["cli_harness"],
                actions=["orchestra_run_job"],
                duration_seconds=MIN_SESSION_TTL,
            )
        with patch("src.orchestra.operator_approval.time.time", return_value=10_000 + MIN_SESSION_TTL):
            with self.assertRaises(PermissionError):
                self.svc.authorize_action_with_session_grant(
                    grant_id=grant["grant_id"],
                    workspace=self.repo_root,
                    worker="cli_harness",
                    action="orchestra_run_job",
                    arguments={"job_id": "J-EXP"},
                    action_nonce="act_nonce_exp_00001",
                )

    # ------------------------------------------------------------------ 6 & 7. Replay Approval & Replay Session Grant -> Deny
    def test_06_07_replay_approval_and_replay_session_action_denied(self):
        d1 = self._create_draft("JOB-REPLAY-01")
        d2 = self._create_draft("JOB-REPLAY-02")
        shared_nonce = "approval_nonce_replay_01"
        self.svc.approve_draft_job(d1["job_id"], d1["snapshot_hash"], shared_nonce)
        # Replaying same approval_nonce even on another DRAFT job must be denied
        with self.assertRaises(PermissionError):
            self.svc.approve_draft_job(d2["job_id"], d2["snapshot_hash"], shared_nonce)

        grant = self.svc.issue_session_grant(
            workspace=self.repo_root,
            workers=["cli_harness"],
            actions=["orchestra_run_job"],
            duration_seconds=MIN_SESSION_TTL,
        )
        act_nonce = "session_action_nonce_001"
        self.svc.authorize_action_with_session_grant(
            grant_id=grant["grant_id"],
            workspace=self.repo_root,
            worker="cli_harness",
            action="orchestra_run_job",
            arguments={"job_id": "J-OK"},
            action_nonce=act_nonce,
        )
        # Replaying the same action_nonce under the same session grant -> Deny
        with self.assertRaises(PermissionError):
            self.svc.authorize_action_with_session_grant(
                grant_id=grant["grant_id"],
                workspace=self.repo_root,
                worker="cli_harness",
                action="orchestra_run_job",
                arguments={"job_id": "J-OK"},
                action_nonce=act_nonce,
            )

    # ------------------------------------------------------------------ 8 & 9. Invalid CSRF & Unauthorized Principal -> Deny
    def test_08_09_dashboard_csrf_and_unauthorized_principal_denied(self):
        with self.assertRaises(PermissionError):
            self.svc.approve_draft_job(
                "JOB-ANY", "a" * 64, "nonce_unauth_0000001", approved_by="untrusted_agent"
            )

        hub_dir = self.runtime_root / "webui_hub"
        server = DashboardServer(
            port=0,
            storage_dir=hub_dir,
            workspace_root=self.repo_root,
            supervisor_runtime_root=self.runtime_root,
        )
        server.start_background()
        self.addCleanup(server.shutdown)
        base = f"http://127.0.0.1:{server.port}"
        auth = operator_auth_header(server.operator_token)

        # Missing Basic Auth -> 401
        req_no_auth = urllib.request.Request(f"{base}/api/operator/status")
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req_no_auth, timeout=5)
        self.assertEqual(ctx.exception.code, 401)
        ctx.exception.close()

        # Missing/Invalid CSRF on POST -> 403
        req_bad_csrf = urllib.request.Request(
            f"{base}/api/operator/emergency-stop",
            data=b"{}",
            method="POST",
            headers={
                "Authorization": auth,
                "Content-Type": "application/json",
                "X-Orchestra-CSRF": "invalid-csrf-token",
            },
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx2:
            urllib.request.urlopen(req_bad_csrf, timeout=5)
        self.assertEqual(ctx2.exception.code, 403)
        ctx2.exception.close()

    # ------------------------------------------------------------------ 10, 11, 12. Emergency Stop (Preflight, Active Dispatch, Cleanup Failure)
    def test_10_emergency_stop_during_preflight_blocks_worker_start(self):
        draft = self._create_draft("JOB-PREFLIGHT-01")
        grant = self.svc.issue_session_grant(
            workspace=self.repo_root,
            workers=["cli_harness"],
            actions=["orchestra_run_job"],
            duration_seconds=MIN_SESSION_TTL,
        )
        _, receipt = self.svc.authorize_action_with_session_grant(
            grant_id=grant["grant_id"],
            workspace=self.repo_root,
            worker="cli_harness",
            action="orchestra_run_job",
            arguments={"job_id": draft["job_id"]},
            action_nonce="act_preflight_000001",
        )

        # Emergency stop triggers before worker starts
        stop_res = self.svc.emergency_stop(actor="operator", reason="preflight_abort")
        self.assertTrue(stop_res["stopped"])
        self.assertEqual(stop_res["revoked_session_grants"], 1)
        self.assertIn(draft["job_id"], stop_res["cancelled_jobs"])
        self.assertTrue(stop_res["fully_quiesced"])

        # Existing receipt is immediately invalidated at ActionPolicy dispatch boundary
        policy = ActionPolicy.for_runtime(self.runtime_root, TEST_SIGNING_KEY)
        with self.assertRaises(PermissionError):
            policy.check_current(receipt)
        # Session grant cannot be used after stop (even after resume!)
        self.svc.resume(actor="operator")
        with self.assertRaises(PermissionError):
            self.svc.authorize_action_with_session_grant(
                grant_id=grant["grant_id"],
                workspace=self.repo_root,
                worker="cli_harness",
                action="orchestra_run_job",
                arguments={"job_id": "JOB-AFTER-RESUME"},
                action_nonce="act_after_resume_001",
            )

    def test_11_12_emergency_stop_active_dispatch_and_cleanup_unverified_blocks_requeue(self):
        draft = self._create_draft("JOB-ACTIVE-01")
        self.svc.approve_draft_job(draft["job_id"], draft["snapshot_hash"], "nonce_active_000001")

        # Simulate active leased job in RUNNING state
        sup = Supervisor(
            self.repo_root,
            runtime_root=self.runtime_root,
        )
        try:
            lease = sup.fsm.acquire_lease(draft["job_id"], "worker-pid-9999", ttl_seconds=120)
            sup.fsm.transition(
                draft["job_id"], fsm.PREFLIGHT_PASSED,
                lease_token=lease.token, lease_generation=lease.generation,
            )
            sup.fsm.transition(
                draft["job_id"], fsm.RUNNING,
                lease_token=lease.token, lease_generation=lease.generation,
            )
        finally:
            sup.close()

        # Emergency stop must NOT claim fully_quiesced while active lease holds unverified cleanup
        stop_res = self.svc.emergency_stop(actor="operator", reason="dispatch_abort")
        self.assertTrue(stop_res["stopped"])
        self.assertFalse(stop_res["fully_quiesced"])
        self.assertIn(draft["job_id"], stop_res["active_jobs_pending_cleanup"])

        # Verify durable CANCELLATION_REQUESTED + CANCELLATION_DEFERRED audits in orchestra.db
        sup_audit = Supervisor(
            self.repo_root,
            runtime_root=self.runtime_root,
        )
        try:
            events = [
                r["event_type"]
                for r in sup_audit.db.query(
                    "SELECT event_type FROM audit_events WHERE job_id=?",
                    (draft["job_id"],),
                )
            ]
            self.assertIn("CANCELLATION_REQUESTED", events)
            self.assertIn("CANCELLATION_DEFERRED", events)
        finally:
            sup_audit.close()

        # Simulate unverified process cleanup -> PAUSED_NEEDS_RECONCILIATION
        sup2 = Supervisor(
            self.repo_root,
            runtime_root=self.runtime_root,
        )
        try:
            sup2.fsm.transition(
                draft["job_id"], fsm.PAUSED_NEEDS_RECONCILIATION,
                lease_token=lease.token, lease_generation=lease.generation,
                payload={"reason": "process_cleanup_unverified"},
            )
            sup2.db.append_audit(
                "PROCESS_CLEANUP_UNVERIFIED",
                job_id=draft["job_id"],
                payload={"reason": "descendant_pid_alive"},
            )
            # Re-running emergency_stop must still report reconciliation_required & not quiesced
            stop_again = self.svc.emergency_stop(actor="operator", reason="verify_still_unverified")
            self.assertFalse(stop_again["fully_quiesced"])
            self.assertIn(draft["job_id"], stop_again["reconciliation_required_jobs"])

            # Requeue must remain blocked even after resume while cleanup is unverified
            self.svc.resume(actor="operator")
            status = self.svc.get_operator_status()
            self.assertFalse(status["fully_quiesced"])
            self.assertEqual(
                [j["job_id"] for j in status["reconciliation_required_jobs"]],
                [draft["job_id"]],
            )
            with self.assertRaises(PermissionError):
                self.svc.approve_draft_job(
                    draft["job_id"], draft["snapshot_hash"], "nonce_requeue_000001"
                )
            # Direct FSM requeue via supervisor.cancel_job must also fail closed while unverified
            with self.assertRaises(fsm.FSMError):
                sup2.cancel_job(draft["job_id"], actor="operator")
        finally:
            sup2.close()

    # ------------------------------------------------------------------ 13. Race Condition Tests
    def test_13_race_concurrent_duplicate_approval_only_one_succeeds(self):
        draft = self._create_draft("JOB-RACE-01")
        barrier = threading.Barrier(6)

        def try_approve(idx: int) -> bool:
            barrier.wait(timeout=5)
            try:
                self.svc.approve_draft_job(
                    draft["job_id"],
                    draft["snapshot_hash"],
                    f"nonce_race_attempt_{idx:04d}",
                    approved_by="operator",
                )
                return True
            except PermissionError:
                return False

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(try_approve, range(6)))
        self.assertEqual(sum(results), 1)

    def test_14_race_session_grant_use_vs_emergency_stop(self):
        grant = self.svc.issue_session_grant(
            workspace=self.repo_root,
            workers=["cli_harness"],
            actions=["orchestra_run_job"],
            duration_seconds=MIN_SESSION_TTL,
        )
        stop_done = threading.Event()
        post_stop_successes: list[bool] = []

        def stop_worker():
            self.svc.emergency_stop(actor="operator", reason="race_stop")
            stop_done.set()

        def use_worker(idx: int):
            stopped_before = stop_done.is_set()
            try:
                _, receipt = self.svc.authorize_action_with_session_grant(
                    grant_id=grant["grant_id"],
                    workspace=self.repo_root,
                    worker="cli_harness",
                    action="orchestra_run_job",
                    arguments={"job_id": f"J-RACE-{idx}"},
                    action_nonce=f"act_race_nonce_{idx:04d}",
                )
                ActionPolicy.for_runtime(self.runtime_root, TEST_SIGNING_KEY).check_current(receipt)
                if stopped_before:
                    post_stop_successes.append(True)
            except PermissionError:
                pass

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            stop_fut = pool.submit(stop_worker)
            futs = [pool.submit(use_worker, i) for i in range(12)]
            stop_fut.result(timeout=5)
            for f in futs:
                f.result(timeout=5)

        self.assertEqual(post_stop_successes, [])

    def test_14b_race_approval_fsm_transition_vs_emergency_stop_never_leaves_dispatchable_job(self):
        """Multi-interleaving race test: approve_draft_job vs emergency_stop across 12 rounds.

        Regardless of which thread acquires the serialized ledger lock first, after
        emergency_stop() completes no job may ever remain in QUEUED, PLAN_APPROVED, or LEASED.
        """
        for i in range(12):
            if i > 0:
                self.svc.resume(actor="operator")
            job_id = f"JOB-RACE-STOP-{i:02d}"
            draft = self._create_draft(job_id, goal=f"Race interleaving round {i}")
            barrier = threading.Barrier(2)
            outcomes: dict[str, str] = {}

            def run_approve():
                barrier.wait(timeout=5)
                try:
                    self.svc.approve_draft_job(
                        draft["job_id"],
                        draft["snapshot_hash"],
                        f"nonce_race_stop_{i:04d}",
                        approved_by="operator",
                    )
                    outcomes["approve"] = "approved"
                except PermissionError:
                    outcomes["approve"] = "denied"

            def run_stop():
                barrier.wait(timeout=5)
                res = self.svc.emergency_stop(actor="operator", reason=f"race_round_{i}")
                outcomes["stop"] = "quiesced" if res["fully_quiesced"] else "pending"

            # Alternate thread start order across rounds
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                if i % 2 == 0:
                    f1 = pool.submit(run_approve)
                    f2 = pool.submit(run_stop)
                else:
                    f2 = pool.submit(run_stop)
                    f1 = pool.submit(run_approve)
                f1.result(timeout=10)
                f2.result(timeout=10)

            # Invariant: after emergency_stop completes, job MUST be CANCELLED, never QUEUED/PLAN_APPROVED/LEASED
            sup = Supervisor(self.repo_root, runtime_root=self.runtime_root)
            try:
                final_state = sup.fsm.state(job_id)
                self.assertEqual(
                    final_state,
                    fsm.CANCELLED,
                    f"Round {i} ({outcomes}): job escaped into {final_state} after emergency_stop",
                )
            finally:
                sup.close()

    # ------------------------------------------------------------------ 15. End-to-End Dashboard HTTP Flow
    def test_15_dashboard_http_operator_approve_session_and_stop_flow(self):
        draft = self._create_draft("JOB-HTTP-01", goal="Dashboard E2E test")
        hub_dir = self.runtime_root / "webui_hub"
        server = DashboardServer(
            port=0,
            storage_dir=hub_dir,
            workspace_root=self.repo_root,
            supervisor_runtime_root=self.runtime_root,
        )
        server.start_background()
        self.addCleanup(server.shutdown)
        base = f"http://127.0.0.1:{server.port}"
        auth = operator_auth_header(server.operator_token)
        csrf = server.csrf_token

        def req(method: str, path: str, body: dict | None = None) -> dict:
            data = json.dumps(body).encode("utf-8") if body is not None else None
            headers = {"Authorization": auth}
            if method == "POST":
                headers["Content-Type"] = "application/json"
                headers["X-Orchestra-CSRF"] = csrf
            r = urllib.request.Request(f"{base}{path}", data=data, method=method, headers=headers)
            with urllib.request.urlopen(r, timeout=5) as resp:
                return json.loads(resp.read().decode("utf-8"))

        status = req("GET", "/api/operator/status")
        self.assertTrue(status["ok"])
        self.assertFalse(status["stopped"])
        self.assertEqual([d["job_id"] for d in status["draft_jobs"]], ["JOB-HTTP-01"])

        approved = req(
            "POST",
            "/api/operator/approve-draft",
            {
                "job_id": draft["job_id"],
                "snapshot_hash": draft["snapshot_hash"],
                "approval_nonce": "http_approve_nonce_0001",
            },
        )
        self.assertEqual(approved["state"], fsm.QUEUED)

        sg = req(
            "POST",
            "/api/operator/session-grants",
            {
                "workspace": str(self.repo_root),
                "workers": ["cli_harness", "webui_cdp_relay"],
                "actions": ["orchestra_run_job", "browser_relay_action"],
                "duration_seconds": 900,
            },
        )
        self.assertTrue(sg["ok"])

        stopped = req("POST", "/api/operator/emergency-stop", {"reason": "http_e2e_stop"})
        self.assertTrue(stopped["stopped"])
        self.assertEqual(stopped["revoked_session_grants"], 1)

        resumed = req("POST", "/api/operator/resume", {})
        self.assertFalse(resumed["stopped"])
        self.assertGreater(resumed["epoch"], stopped["epoch"])

        audit = req("GET", "/api/operator/audit")
        self.assertTrue(audit["ok"])
        self.assertTrue(any(e["event_type"] == "DRAFT_APPROVED" for e in audit["approvals"]))
        self.assertTrue(any(e["event_type"] == "EMERGENCY_STOP" for e in audit["approvals"]))


if __name__ == "__main__":
    unittest.main()
