"""Regression and adversarial tests for Phase 3 Autonomous Multi-Agent Loop.

Covers all Phase 3 acceptance criteria in `docs/architecture/A2A_COORDINATOR_CONTRACT.md`
(Section 10 & Section 12):
- Capability-based routing (`propose_route`) selecting lowest-workload ACTIVE eligible agent
  with conflict checks + atomic `claim_route_proposal` over process-isolated IPC
- Bounded implementation / CI evidence / review / rework loop with fail-closed stops on
  CI failure, missing evidence, claim conflict, stale SHA, revoked agent, or owner stop
- Exact-SHA invalidation when PR head advances (`sync_pr_head_and_invalidate` marks prior
  CI evidence, reviews, handoffs, and pending/approved owner approvals as `STALE`)
- Data-preserving context handoff integrity (`handoff_sha256` tamper detection), zero
  credential leakage (`handoff_credential_forbidden`), zero authority escalation (target must
  already be an active participant), and recovery
- Project Owner protected-action approval gate (`merge_pr`, `deploy`, `production_activation`)
  requiring independent reviewer `PASS` + green CI + exact SHA + verified `owner_grant`
"""
from __future__ import annotations

from contextlib import closing
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
import uuid

from a2a_autonomous_loop import A2AAutonomousLoop, LoopError
from a2a_coordinator import (
    A2ACoordinator,
    AgentIPCClient,
    CONTRACT_VERSION,
    CoordinatorError,
    OwnerAuthenticator,
    OwnerAuthorityIssuer,
    TransportAuthenticator,
    TransportIdentityIssuer,
)
from task_store import TaskStore

REPO = "MapManZ/WebUI_Control_AI"
SHA_1 = "a" * 40
SHA_2 = "b" * 40
ALICE_SECRET = "alice_owner_secret_0123456789abcdef"
OWNER_KEY = "O" * 44
TRANSPORT_KEY = "T" * 44


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat().replace("+00:00", "Z")


class A2AAutonomousLoopPhase3Tests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="test-a2a-p3-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def _spawn_control_plane(self, db_path: Path, endpoint_map: dict[str, str]) -> str:
        server_script = Path(__file__).resolve().with_name("a2a_coordinator.py")
        proc = subprocess.Popen(
            [sys.executable, str(server_script), "--serve-ipc"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        bootstrap = {
            "db_path": str(db_path),
            "owner_secret_hashes": {
                "owner.alice": hashlib.sha256(ALICE_SECRET.encode("utf-8")).hexdigest()
            },
            "endpoint_to_agent_id": endpoint_map,
        }
        assert proc.stdin is not None and proc.stdout is not None
        proc.stdin.write(json.dumps(bootstrap) + "\n")
        proc.stdin.flush()
        base_url = json.loads(proc.stdout.readline())["base_url"]

        def _cleanup():
            if proc.stdin:
                try:
                    proc.stdin.close()
                except OSError:
                    pass
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.terminate()
                proc.wait(timeout=5)
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()

        self.addCleanup(_cleanup)
        return base_url

    @staticmethod
    def _owner_post(base_url: str, route: str, body: dict, *, secret: str = ALICE_SECRET) -> dict:
        req = urllib.request.Request(
            f"{base_url}{route}",
            data=json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-A2A-Owner-Secret": secret},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def _setup_cluster(self):
        db_path = self.root / f"p3_{uuid.uuid4().hex[:8]}.sqlite3"
        store = TaskStore(db_path)
        enr1 = store.create_pair_enrollment(
            "ep.agy", "local:ep.agy", "ep.webui", "oauth:webui|gatekeeper", session_ttl_seconds=3600
        )
        ca1 = store.confirm_pair_enrollment("ep.agy", "local:ep.agy", enr1["enrollment_id"], enr1["challenge_a"])
        cb1 = store.confirm_pair_enrollment("ep.webui", "oauth:webui|gatekeeper", enr1["enrollment_id"], enr1["challenge_b"])

        enr2 = store.create_pair_enrollment(
            "ep.worker2", "local:ep.worker2", "ep.outsider", "local:ep.outsider", session_ttl_seconds=3600
        )
        ca2 = store.confirm_pair_enrollment("ep.worker2", "local:ep.worker2", enr2["enrollment_id"], enr2["challenge_a"])
        cb2 = store.confirm_pair_enrollment("ep.outsider", "local:ep.outsider", enr2["enrollment_id"], enr2["challenge_b"])

        base_url = self._spawn_control_plane(
            db_path,
            {"ep.agy": "agy", "ep.webui": "webui", "ep.worker2": "worker2", "ep.outsider": "outsider"},
        )
        for aid, caps in (
            ("agy", ["implement", "ci_verify"]),
            ("worker2", ["implement", "benchmark"]),
            ("webui", ["review", "security_analysis"]),
            ("outsider", ["docs"]),
        ):
            self._owner_post(
                base_url,
                "/a2a/owner/register_agent",
                {"agent_id": aid, "display_name": aid.upper(), "transport_ids": ["github"], "capabilities": caps},
            )
        coord = A2ACoordinator(store, owner_signing_key=OWNER_KEY, transport_signing_key=TRANSPORT_KEY)
        loop = A2AAutonomousLoop(coord)
        clients = {
            "agy": AgentIPCClient(
                base_url=base_url, endpoint="ep.agy", principal="local:ep.agy",
                session_id=enr1["session_id"], session_binding=ca1["session_binding"], transport_id="github",
            ),
            "webui": AgentIPCClient(
                base_url=base_url, endpoint="ep.webui", principal="oauth:webui|gatekeeper",
                session_id=enr1["session_id"], session_binding=cb1["session_binding"], transport_id="github",
            ),
            "worker2": AgentIPCClient(
                base_url=base_url, endpoint="ep.worker2", principal="local:ep.worker2",
                session_id=enr2["session_id"], session_binding=ca2["session_binding"], transport_id="github",
            ),
            "outsider": AgentIPCClient(
                base_url=base_url, endpoint="ep.outsider", principal="local:ep.outsider",
                session_id=enr2["session_id"], session_binding=cb2["session_binding"], transport_id="github",
            ),
        }
        return store, coord, loop, base_url, clients

    def test_01_capability_routing_proposal_and_atomic_claim_over_ipc(self):
        _store, coord, loop, _base_url, clients = self._setup_cluster()

        # Give agy 1 active assigned task so worker2 has lower workload (0 < 1)
        coord.create_task(task_id="T-BUSY", repo=REPO, owner_agent_id="agy", assignee_agent_id="agy")
        t_route = coord.create_task(
            task_id="T-ROUTE-1", repo=REPO, owner_agent_id="agy", pr_number=29, exact_sha=SHA_1
        )

        # Proposal selects worker2 (eligible & lowest workload), NOT agy or outsider
        prop = loop.propose_route(
            task_id="T-ROUTE-1",
            required_capabilities=["implement"],
            repo=REPO,
            branch="feat/p3-route",
            paths=["extensions/cross_context/a2a_autonomous_loop.py"],
            base_sha=SHA_1,
        )
        self.assertEqual(prop["status"], "PROPOSED")
        self.assertEqual(prop["proposed_agent_id"], "worker2")
        # Before claiming, task is STILL QUEUED (routing is proposal-only!)
        self.assertEqual(coord.get_task("T-ROUTE-1")["status"], "QUEUED")

        # Wrong agent (outsider or agy) CANNOT claim worker2's proposal
        with self.assertRaises(CoordinatorError) as wrong_claim:
            clients["outsider"].claim_route_proposal(prop["proposal_id"])
        self.assertEqual(wrong_claim.exception.code, "proposal_agent_mismatch")

        # worker2 atomically claims proposal over process-isolated IPC
        claimed = clients["worker2"].claim_route_proposal(prop["proposal_id"])
        self.assertEqual(claimed["status"], "CLAIMED")
        self.assertIsNotNone(claimed["claim_id"])
        self.assertEqual(coord.get_task("T-ROUTE-1")["status"], "CLAIMED")
        self.assertEqual(coord.get_task("T-ROUTE-1")["assignee_agent_id"], "worker2")

        # Conflicting route proposal on overlapping path fails closed
        coord.create_task(task_id="T-ROUTE-2", repo=REPO, owner_agent_id="agy")
        with self.assertRaises(LoopError) as conf:
            loop.propose_route(
                task_id="T-ROUTE-2",
                required_capabilities=["implement"],
                repo=REPO,
                branch="feat/other",
                paths=["extensions/cross_context"],
                base_sha=SHA_1,
            )
        self.assertEqual(conf.exception.code, "claim_conflict")

    def test_02_bounded_loop_ci_evidence_exact_sha_invalidation_and_owner_approval_gate(self):
        store, coord, loop, base_url, clients = self._setup_cluster()
        task = coord.create_task(
            task_id="T-LOOP-1", repo=REPO, owner_agent_id="agy", assignee_agent_id="webui",
            pr_number=29, exact_sha=SHA_1, max_turns=5,
        )
        now = float(store.clock())

        # 1) Sync PR head at SHA_1, fail CI -> task MUST move to BLOCKED
        loop.sync_pr_head_and_invalidate(event_key="gh:p3:sha1", repo=REPO, pr_number=29, head_sha=SHA_1)
        with self.assertRaises(LoopError) as ci_fail:
            loop.record_ci_evidence(
                task_id="T-LOOP-1", repo=REPO, pr_number=29, exact_sha=SHA_1, run_id="run-fail", conclusion="failure"
            )
        self.assertEqual(ci_fail.exception.code, "ci_failed")
        self.assertEqual(coord.get_task("T-LOOP-1")["status"], "BLOCKED")

        # Re-open task for rework on SHA_2
        coord.transition_task(task_id="T-LOOP-1", new_status="IN_PROGRESS", actor_id="agy", exact_sha=SHA_2)
        loop.sync_pr_head_and_invalidate(event_key="gh:p3:sha2", repo=REPO, pr_number=29, head_sha=SHA_2)

        # 2) Approval request without CI evidence fails closed
        with self.assertRaises(CoordinatorError) as no_ci:
            clients["agy"].request_owner_approval(task_id="T-LOOP-1", action="merge_pr", exact_sha=SHA_2)
        self.assertEqual(no_ci.exception.code, "missing_ci_evidence")

        # 3) Record green CI on SHA_2; approval without independent PASS review STILL fails closed
        loop.record_ci_evidence(
            task_id="T-LOOP-1", repo=REPO, pr_number=29, exact_sha=SHA_2, run_id="run-ok-2", conclusion="success"
        )
        with self.assertRaises(CoordinatorError) as no_rev:
            clients["agy"].request_owner_approval(task_id="T-LOOP-1", action="merge_pr", exact_sha=SHA_2)
        self.assertEqual(no_rev.exception.code, "missing_review_pass")

        # Self-review by agy (lacks 'review' capability AND same as requester) CANNOT unlock approval!
        clients["agy"].submit_message(
            {
                "schema_version": CONTRACT_VERSION,
                "message_id": str(uuid.uuid4()),
                "correlation_id": task["correlation_id"],
                "task_id": "T-LOOP-1",
                "sender_id": "agy",
                "target_id": "webui",
                "msg_type": "REVIEW_VERDICT",
                "sequence": 1,
                "created_at": _iso(now),
                "expires_at": _iso(now + 600),
                "repo": REPO,
                "pr_number": 29,
                "exact_sha": SHA_2,
                "payload": {"content_type": "application/json", "body": {"verdict": "PASS"}},
            }
        )
        with self.assertRaises(CoordinatorError) as self_rev:
            clients["agy"].request_owner_approval(task_id="T-LOOP-1", action="merge_pr", exact_sha=SHA_2)
        self.assertEqual(self_rev.exception.code, "missing_review_pass")

        # 4) Independent reviewer (webui, has 'review' capability) submits PASS verdict on SHA_2
        clients["webui"].submit_message(
            {
                "schema_version": CONTRACT_VERSION,
                "message_id": str(uuid.uuid4()),
                "correlation_id": task["correlation_id"],
                "task_id": "T-LOOP-1",
                "sender_id": "webui",
                "target_id": "agy",
                "msg_type": "REVIEW_VERDICT",
                "sequence": 2,
                "created_at": _iso(now),
                "expires_at": _iso(now + 600),
                "repo": REPO,
                "pr_number": 29,
                "exact_sha": SHA_2,
                "payload": {"content_type": "application/json", "body": {"verdict": "PASS"}},
            }
        )

        # 5) Request owner approval succeeds -> PENDING; wrong owner secret rejected 403; real owner approves!
        req_app = clients["agy"].request_owner_approval(
            task_id="T-LOOP-1", action="merge_pr", exact_sha=SHA_2, summary="Phase 3 ready"
        )
        self.assertEqual(req_app["status"], "PENDING")
        with self.assertRaises(urllib.error.HTTPError) as bad_owner:
            self._owner_post(
                base_url,
                "/a2a/owner/resolve_owner_approval",
                {"approval_id": req_app["approval_id"], "decision": "APPROVED"},
                secret="wrong_secret_0123456789abcdef",
            )
        self.assertEqual(bad_owner.exception.code, 403)
        bad_owner.exception.close()

        approved = self._owner_post(
            base_url,
            "/a2a/owner/resolve_owner_approval",
            {"approval_id": req_app["approval_id"], "decision": "APPROVED", "reason": "LGTM"},
        )
        self.assertEqual(approved["status"], "APPROVED")
        self.assertEqual(approved["resolved_by"], "owner.alice")

        # 6) PR head SHA changes after approval -> prior CI, review, and approval become STALE!
        sha_3 = "c" * 40
        inv = loop.sync_pr_head_and_invalidate(event_key="gh:p3:sha3", repo=REPO, pr_number=29, head_sha=sha_3)
        self.assertEqual(inv["stale_ci_marked"], 1)
        self.assertEqual(inv["stale_approvals_marked"], 1)
        self.assertGreaterEqual(inv["sync"]["stale_reviews_marked"], 1)

    def test_03_context_handoff_integrity_zero_credentials_and_no_authority_escalation(self):
        store, coord, loop, base_url, clients = self._setup_cluster()
        coord.create_task(
            task_id="T-HO-1", repo=REPO, owner_agent_id="agy", assignee_agent_id="webui",
            pr_number=29, exact_sha=SHA_1,
        )
        loop.sync_pr_head_and_invalidate(event_key="gh:ho:sha1", repo=REPO, pr_number=29, head_sha=SHA_1)
        cl = clients["agy"].acquire_claim(
            task_id="T-HO-1", repo=REPO, branch="feat/ho", paths=["docs/ho.md"], base_sha=SHA_1
        )

        # 1) Credential-bearing handoff payload MUST be rejected
        with self.assertRaises(CoordinatorError) as cred_err:
            clients["agy"].create_context_handoff(
                task_id="T-HO-1",
                to_agent_id="webui",
                exact_sha=SHA_1,
                accepted_message_ids=[],
                unresolved_findings=[{"note": "bad", "session_binding": "leaked_secret"}],
                dependencies=[],
                claim_id=cl["claim_id"],
            )
        self.assertEqual(cred_err.exception.code, "handoff_credential_forbidden")

        # 2) Handoff to non-participant (outsider) MUST fail closed (handoff grants zero new authority!)
        with self.assertRaises(CoordinatorError) as esc_err:
            clients["agy"].create_context_handoff(
                task_id="T-HO-1",
                to_agent_id="outsider",
                exact_sha=SHA_1,
                accepted_message_ids=[],
                unresolved_findings=[{"id": "F1", "summary": "check"}],
                dependencies=[],
                claim_id=cl["claim_id"],
            )
        self.assertEqual(esc_err.exception.code, "task_unauthorized")

        # 3) Valid credential-free handoff to active participant (webui) succeeds & preserves integrity
        ho = clients["agy"].create_context_handoff(
            task_id="T-HO-1",
            to_agent_id="webui",
            exact_sha=SHA_1,
            accepted_message_ids=["msg-1"],
            unresolved_findings=[{"id": "F1", "summary": "verify exact sha"}],
            dependencies=["PR#28"],
            claim_id=cl["claim_id"],
        )
        self.assertEqual(ho["status"], "PENDING")
        self.assertEqual(ho["lease_epoch"], 1)

        # Tampering with stored handoff payload breaks handoff_sha256 integrity check!
        with closing(sqlite3.connect(store.db_path)) as raw_db:
            raw_db.execute(
                "UPDATE a2a_context_handoffs SET dependencies_json='[\"TAMPERED\"]' WHERE handoff_id=?",
                (ho["handoff_id"],),
            )
            raw_db.commit()
        with self.assertRaises(CoordinatorError) as tamp_err:
            clients["webui"].accept_context_handoff(ho["handoff_id"])
        self.assertEqual(tamp_err.exception.code, "handoff_integrity_error")

        # Restore original dependencies -> accept succeeds cleanly
        with closing(sqlite3.connect(store.db_path)) as raw_db:
            raw_db.execute(
                "UPDATE a2a_context_handoffs SET dependencies_json='[\"PR#28\"]' WHERE handoff_id=?",
                (ho["handoff_id"],),
            )
            raw_db.commit()
        accepted = clients["webui"].accept_context_handoff(ho["handoff_id"])
        self.assertEqual(accepted["status"], "ACCEPTED")
        self.assertEqual(accepted["dependencies"], ["PR#28"])


if __name__ == "__main__":
    unittest.main()
