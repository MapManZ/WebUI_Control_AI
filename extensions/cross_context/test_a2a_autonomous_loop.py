"""Regression and adversarial tests for Phase 3 Autonomous Multi-Agent Loop.

Covers all Phase 3 acceptance criteria in `docs/architecture/A2A_COORDINATOR_CONTRACT.md`
(Section 10 & Section 12) plus all 3 P1 findings from Gatekeeper Review #6570087117:
- Capability-based routing (`propose_route`) + stale route proposal invalidation on PR
  head change + exact-SHA check inside `claim_route_proposal()`
- Authoritative GitHub Actions API CI verification (`verify_and_record_ci_evidence`) with
  per-job success checks, SHA matching, `evidence_sha256` tamper detection, and fail-closed
  `BLOCKED` on failure
- Bounded autonomous loop controller (`start_loop` + `advance_loop_stage`) enforcing the
  exact contract lifecycle and `max_rework_cycles` exhaustion (`rework_budget_exhausted`)
- Data-preserving context handoff integrity (`handoff_sha256`), zero credential leakage,
  and zero authority escalation
- Project Owner protected-action approval gate (`merge_pr`, `deploy`, `production_activation`)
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
from unittest import mock
import uuid

from a2a_autonomous_loop import (
    A2AAutonomousLoop,
    DEFAULT_ALLOWED_CI_WORKFLOWS,
    LoopError,
    build_gh_api_command,
    default_github_actions_verifier,
    resolve_gh_executable,
)
from a2a_coordinator import (
    A2ACoordinator,
    AgentIPCClient,
    CONTRACT_VERSION,
    CoordinatorError,
)
from task_store import TaskStore

REPO = "MapManZ/WebUI_Control_AI"
WORKFLOW_PATH = next(iter(DEFAULT_ALLOWED_CI_WORKFLOWS))
SHA_1 = "a" * 40
SHA_2 = "b" * 40
SHA_3 = "c" * 40
ALICE_SECRET = "alice_owner_secret_0123456789abcdef"
OWNER_KEY = "O" * 44
TRANSPORT_KEY = "T" * 44


def _make_ci_run(
    run_id: str,
    *,
    sha: str,
    pr_number: int = 29,
    repo: str = REPO,
    event: str = "pull_request",
    workflow_path: str = WORKFLOW_PATH,
    status: str = "completed",
    conclusion: str = "success",
    jobs: list[dict] | None = None,
    pull_requests: list[dict] | None = None,
    pr_head_sha: str | None = None,
    returned_run_id: str | None = None,
    jobs_total_count: int | None = None,
) -> dict:
    job_list = jobs if jobs is not None else [
        {"name": "stdlib", "status": "completed", "conclusion": "success"},
        {"name": "http", "status": "completed", "conclusion": "success"},
        {"name": "core", "status": "completed", "conclusion": "success"},
    ]
    return {
        "repo": repo,
        "pr_head_sha": pr_head_sha if pr_head_sha is not None else sha,
        "run_id": returned_run_id if returned_run_id is not None else run_id,
        "head_sha": sha,
        "event": event,
        "workflow_path": workflow_path,
        "workflow_name": "Windows Regression",
        "pull_requests": pull_requests if pull_requests is not None else [{"number": pr_number, "head_sha": sha}],
        "status": status,
        "conclusion": conclusion,
        "html_url": f"https://github.com/{repo}/actions/runs/{run_id}",
        "jobs_total_count": jobs_total_count if jobs_total_count is not None else len(job_list),
        "jobs": job_list,
    }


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

    def _setup_cluster(self, *, ci_runs: dict[str, dict] | None = None):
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
        runs_map = ci_runs if ci_runs is not None else {}

        def _verifier(repo: str, pr_number: int, run_id: str) -> dict:
            if run_id not in runs_map:
                raise LoopError("github_api_unavailable", f"Unknown run {run_id}")
            return dict(runs_map[run_id])

        loop = A2AAutonomousLoop(coord, github_ci_verifier=_verifier)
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
        return store, coord, loop, base_url, clients, runs_map

    def test_01_capability_routing_stale_proposal_invalidation_and_atomic_claim(self):
        store, coord, loop, _base_url, clients, _runs = self._setup_cluster()

        # Give agy 1 active assigned task so worker2 has lower workload (0 < 1)
        coord.create_task(task_id="T-BUSY", repo=REPO, owner_agent_id="agy", assignee_agent_id="agy")
        coord.create_task(task_id="T-ROUTE-1", repo=REPO, owner_agent_id="agy", pr_number=29, exact_sha=SHA_1)

        # P1-2 Review #6570368721: Missing authoritative PR head at proposal time MUST fail closed
        with self.assertRaises(LoopError) as no_head_prop:
            loop.propose_route(
                task_id="T-ROUTE-1",
                required_capabilities=["implement"],
                repo=REPO,
                branch="feat/p3-route",
                paths=["extensions/cross_context/a2a_autonomous_loop.py"],
                base_sha=SHA_1,
            )
        self.assertEqual(no_head_prop.exception.code, "missing_authoritative_pr_head")

        # Repo mismatch between proposal and task MUST fail closed
        with self.assertRaises(LoopError) as bad_repo:
            loop.propose_route(
                task_id="T-ROUTE-1",
                required_capabilities=["implement"],
                repo="OtherOwner/OtherRepo",
                branch="feat/p3-route",
                paths=["extensions/cross_context/a2a_autonomous_loop.py"],
                base_sha=SHA_1,
            )
        self.assertEqual(bad_repo.exception.code, "task_repo_mismatch")

        loop.sync_pr_head_and_invalidate(event_key="gh:r:sha1", repo=REPO, pr_number=29, head_sha=SHA_1)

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
        self.assertEqual(coord.get_task("T-ROUTE-1")["status"], "QUEUED")

        # P1-2 Review #6570368721: Missing/deleted authoritative PR head right before claim MUST fail closed
        with closing(sqlite3.connect(store.db_path)) as raw_db:
            raw_db.execute("DELETE FROM a2a_github_pr_heads WHERE repo=? AND pr_number=29", (REPO,))
            raw_db.commit()
        with self.assertRaises(CoordinatorError) as no_head_claim:
            clients["worker2"].claim_route_proposal(prop["proposal_id"])
        self.assertEqual(no_head_claim.exception.code, "missing_authoritative_pr_head")
        self.assertEqual(coord.get_task("T-ROUTE-1")["status"], "QUEUED")

        # Restore authoritative PR head for remaining checks
        loop.sync_pr_head_and_invalidate(event_key="gh:r:sha1-restore", repo=REPO, pr_number=29, head_sha=SHA_1)

        # Wrong agent cannot claim worker2's proposal
        with self.assertRaises(CoordinatorError) as wrong_claim:
            clients["outsider"].claim_route_proposal(prop["proposal_id"])
        self.assertEqual(wrong_claim.exception.code, "proposal_agent_mismatch")

        # P1 Review #6570087117: PR head SHA moves -> proposal becomes STALE and cannot be claimed!
        inv = loop.sync_pr_head_and_invalidate(event_key="gh:r:sha2", repo=REPO, pr_number=29, head_sha=SHA_2)
        self.assertEqual(inv["stale_proposals_marked"], 1)
        with self.assertRaises(CoordinatorError) as stale_claim:
            clients["worker2"].claim_route_proposal(prop["proposal_id"])
        self.assertEqual(stale_claim.exception.code, "proposal_unavailable")

        # Also test direct stale_sha check inside claim_route_proposal() if PR head moved in DB
        prop2 = loop.propose_route(
            task_id="T-ROUTE-1",
            required_capabilities=["implement"],
            repo=REPO,
            branch="feat/p3-route",
            paths=["extensions/cross_context/a2a_autonomous_loop.py"],
            base_sha=SHA_2,
        )
        with closing(sqlite3.connect(store.db_path)) as raw_db:
            raw_db.execute("UPDATE a2a_github_pr_heads SET head_sha=? WHERE repo=? AND pr_number=29", (SHA_3, REPO))
            raw_db.commit()
        with self.assertRaises(CoordinatorError) as stale_direct:
            clients["worker2"].claim_route_proposal(prop2["proposal_id"])
        self.assertEqual(stale_direct.exception.code, "stale_sha")
        self.assertEqual(coord.get_task("T-ROUTE-1")["status"], "QUEUED")

        # Fresh proposal matching current PR head SHA_3 claims atomically!
        prop3 = loop.propose_route(
            task_id="T-ROUTE-1",
            required_capabilities=["implement"],
            repo=REPO,
            branch="feat/p3-route",
            paths=["extensions/cross_context/a2a_autonomous_loop.py"],
            base_sha=SHA_3,
        )
        claimed = clients["worker2"].claim_route_proposal(prop3["proposal_id"])
        self.assertEqual(claimed["status"], "CLAIMED")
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
                base_sha=SHA_3,
            )
        self.assertEqual(conf.exception.code, "claim_conflict")

    def test_02_verified_github_actions_ci_evidence_and_owner_approval_gate(self):
        store, coord, loop, base_url, clients, runs = self._setup_cluster()
        task = coord.create_task(
            task_id="T-LOOP-1", repo=REPO, owner_agent_id="agy", assignee_agent_id="webui",
            pr_number=29, exact_sha=SHA_1, max_turns=5,
        )
        now = float(store.clock())
        loop.sync_pr_head_and_invalidate(event_key="gh:p3:sha1", repo=REPO, pr_number=29, head_sha=SHA_1)

        # P1-1 Review #6570368721: Comprehensive CI provenance & binding negative tests
        # 1. Cross-PR / task binding mismatch
        with self.assertRaises(LoopError) as cross_pr:
            loop.verify_and_record_ci_evidence(
                task_id="T-LOOP-1", repo=REPO, pr_number=99, exact_sha=SHA_1, run_id="1001"
            )
        self.assertEqual(cross_pr.exception.code, "task_pr_mismatch")

        # 2. Wrong returned run_id
        runs["1002"] = _make_ci_run("1002", sha=SHA_1, returned_run_id="9999")
        with self.assertRaises(LoopError) as wrong_id:
            loop.verify_and_record_ci_evidence(
                task_id="T-LOOP-1", repo=REPO, pr_number=29, exact_sha=SHA_1, run_id="1002"
            )
        self.assertEqual(wrong_id.exception.code, "ci_run_id_mismatch")

        # 3. Run not associated with target PR #29
        runs["1003"] = _make_ci_run("1003", sha=SHA_1, pull_requests=[{"number": 77, "head_sha": SHA_1}])
        with self.assertRaises(LoopError) as wrong_pr_assoc:
            loop.verify_and_record_ci_evidence(
                task_id="T-LOOP-1", repo=REPO, pr_number=29, exact_sha=SHA_1, run_id="1003"
            )
        self.assertEqual(wrong_pr_assoc.exception.code, "ci_pr_association_mismatch")

        # 4. Disallowed event
        runs["1004"] = _make_ci_run("1004", sha=SHA_1, event="workflow_dispatch")
        with self.assertRaises(LoopError) as bad_event:
            loop.verify_and_record_ci_evidence(
                task_id="T-LOOP-1", repo=REPO, pr_number=29, exact_sha=SHA_1, run_id="1004"
            )
        self.assertEqual(bad_event.exception.code, "ci_event_not_allowed")

        # 5. Disallowed workflow path
        runs["1005"] = _make_ci_run("1005", sha=SHA_1, workflow_path=".github/workflows/untrusted.yml")
        with self.assertRaises(LoopError) as bad_wf:
            loop.verify_and_record_ci_evidence(
                task_id="T-LOOP-1", repo=REPO, pr_number=29, exact_sha=SHA_1, run_id="1005"
            )
        self.assertEqual(bad_wf.exception.code, "ci_workflow_not_allowed")

        # 6. Incomplete jobs pagination count
        runs["1006"] = _make_ci_run("1006", sha=SHA_1, jobs_total_count=5)
        with self.assertRaises(LoopError) as inc_jobs:
            loop.verify_and_record_ci_evidence(
                task_id="T-LOOP-1", repo=REPO, pr_number=29, exact_sha=SHA_1, run_id="1006"
            )
        self.assertEqual(inc_jobs.exception.code, "ci_jobs_incomplete")

        # 6b. P1-1 Review #6570484784: Missing/empty PR association head_sha MUST fail closed
        for bad_pr_id, bad_prs in (
            ("1007", [{"number": 29}]),
            ("1008", [{"number": 29, "head_sha": ""}]),
            ("1009", [{"number": 29, "head_sha": SHA_1}, {"number": 29, "head_sha": ""}]),
        ):
            runs[bad_pr_id] = _make_ci_run(bad_pr_id, sha=SHA_1, pull_requests=bad_prs)
            with self.assertRaises(LoopError) as bad_pr_err:
                loop.verify_and_record_ci_evidence(
                    task_id="T-LOOP-1", repo=REPO, pr_number=29, exact_sha=SHA_1, run_id=bad_pr_id
                )
            self.assertEqual(bad_pr_err.exception.code, "ci_pr_association_mismatch")

        # 6c. P1-1 Review #6570484784: Missing/empty job status or conclusion, or missing total_count MUST fail closed
        runs["1010"] = _make_ci_run(
            "1010", sha=SHA_1, jobs=[{"name": "core", "conclusion": "success"}]
        )
        with self.assertRaises(LoopError) as miss_status:
            loop.verify_and_record_ci_evidence(
                task_id="T-LOOP-1", repo=REPO, pr_number=29, exact_sha=SHA_1, run_id="1010"
            )
        self.assertEqual(miss_status.exception.code, "ci_jobs_incomplete")

        runs["1011"] = _make_ci_run(
            "1011", sha=SHA_1, jobs=[{"name": "core", "status": "", "conclusion": "success"}]
        )
        with self.assertRaises(LoopError) as empty_status:
            loop.verify_and_record_ci_evidence(
                task_id="T-LOOP-1", repo=REPO, pr_number=29, exact_sha=SHA_1, run_id="1011"
            )
        self.assertEqual(empty_status.exception.code, "ci_jobs_incomplete")

        runs["1012"] = _make_ci_run(
            "1012", sha=SHA_1, jobs=[{"name": "core", "status": "completed"}]
        )
        with self.assertRaises(LoopError) as miss_conc:
            loop.verify_and_record_ci_evidence(
                task_id="T-LOOP-1", repo=REPO, pr_number=29, exact_sha=SHA_1, run_id="1012"
            )
        self.assertEqual(miss_conc.exception.code, "ci_jobs_incomplete")

        runs["1013"] = _make_ci_run("1013", sha=SHA_1)
        del runs["1013"]["jobs_total_count"]
        with self.assertRaises(LoopError) as miss_total:
            loop.verify_and_record_ci_evidence(
                task_id="T-LOOP-1", repo=REPO, pr_number=29, exact_sha=SHA_1, run_id="1013"
            )
        self.assertEqual(miss_total.exception.code, "ci_jobs_incomplete")

        # Verify none of the rejected incomplete runs created a VALID row
        with closing(sqlite3.connect(store.db_path)) as raw_db:
            cnt = raw_db.execute(
                "SELECT COUNT(*) FROM a2a_ci_evidence WHERE task_id='T-LOOP-1' AND status='VALID'"
            ).fetchone()[0]
        self.assertEqual(cnt, 0)

        # 6d. Non-completed job status (in_progress) MUST fail closed with ci_failed -> BLOCKED
        runs["1014"] = _make_ci_run(
            "1014", sha=SHA_1, jobs=[{"name": "core", "status": "in_progress", "conclusion": "success"}]
        )
        with self.assertRaises(LoopError) as inprog_job:
            loop.verify_and_record_ci_evidence(
                task_id="T-LOOP-1", repo=REPO, pr_number=29, exact_sha=SHA_1, run_id="1014"
            )
        self.assertEqual(inprog_job.exception.code, "ci_failed")
        self.assertEqual(coord.get_task("T-LOOP-1")["status"], "BLOCKED")
        coord.transition_task(task_id="T-LOOP-1", new_status="IN_PROGRESS", actor_id="agy", exact_sha=SHA_1)

        # 7. Multi-page jobs via default_github_actions_verifier: page 1 green, page 2 fails!
        def _fake_paginated_api(endpoint: str) -> dict:
            if endpoint == f"repos/{REPO}/pulls/29":
                return {"head": {"sha": SHA_1}}
            if endpoint == f"repos/{REPO}/actions/runs/5555":
                return {
                    "id": 5555,
                    "repository": {"full_name": REPO},
                    "head_sha": SHA_1,
                    "event": "pull_request",
                    "path": WORKFLOW_PATH,
                    "name": "Windows Regression",
                    "pull_requests": [{"number": 29, "head": {"sha": SHA_1}}],
                    "status": "completed",
                    "conclusion": "success",
                    "html_url": f"https://github.com/{REPO}/actions/runs/5555",
                }
            if "jobs?per_page=100&page=1" in endpoint:
                return {
                    "total_count": 3,
                    "jobs": [
                        {"name": "job-p1-a", "status": "completed", "conclusion": "success"},
                        {"name": "job-p1-b", "status": "completed", "conclusion": "success"},
                    ],
                }
            if "jobs?per_page=100&page=2" in endpoint:
                return {
                    "total_count": 3,
                    "jobs": [
                        {"name": "job-p2-fail", "status": "completed", "conclusion": "failure"},
                    ],
                }
            raise AssertionError(f"Unexpected endpoint: {endpoint}")

        paginated_loop = A2AAutonomousLoop(
            coord,
            github_ci_verifier=lambda r, p, rid: default_github_actions_verifier(
                r, p, rid, api_get=_fake_paginated_api
            ),
        )
        with self.assertRaises(LoopError) as page2_fail:
            paginated_loop.verify_and_record_ci_evidence(
                task_id="T-LOOP-1", repo=REPO, pr_number=29, exact_sha=SHA_1, run_id="5555"
            )
        self.assertEqual(page2_fail.exception.code, "ci_failed")
        self.assertEqual(coord.get_task("T-LOOP-1")["status"], "BLOCKED")
        # Restore task to IN_PROGRESS for remaining checks
        coord.transition_task(task_id="T-LOOP-1", new_status="IN_PROGRESS", actor_id="agy", exact_sha=SHA_1)

        # Mismatched run head_sha rejected with stale_sha
        runs["run-wrong-sha"] = _make_ci_run("run-wrong-sha", sha=SHA_2, pr_head_sha=SHA_1, pull_requests=[{"number": 29, "head_sha": SHA_1}])
        with self.assertRaises(LoopError) as wrong_sha:
            loop.verify_and_record_ci_evidence(
                task_id="T-LOOP-1", repo=REPO, pr_number=29, exact_sha=SHA_1, run_id="run-wrong-sha"
            )
        self.assertEqual(wrong_sha.exception.code, "stale_sha")

        # Partial job failure (one job fails even if run claims success) -> ci_failed + BLOCKED
        runs["run-job-fail"] = _make_ci_run(
            "run-job-fail",
            sha=SHA_1,
            conclusion="failure",
            jobs=[
                {"name": "stdlib", "status": "completed", "conclusion": "success"},
                {"name": "core", "status": "completed", "conclusion": "failure"},
            ],
        )
        with self.assertRaises(LoopError) as ci_fail:
            loop.verify_and_record_ci_evidence(
                task_id="T-LOOP-1", repo=REPO, pr_number=29, exact_sha=SHA_1, run_id="run-job-fail"
            )
        self.assertEqual(ci_fail.exception.code, "ci_failed")
        self.assertEqual(coord.get_task("T-LOOP-1")["status"], "BLOCKED")

        # Re-open for SHA_2 and verify green GitHub Actions CI run
        coord.transition_task(task_id="T-LOOP-1", new_status="IN_PROGRESS", actor_id="agy", exact_sha=SHA_2)
        loop.sync_pr_head_and_invalidate(event_key="gh:p3:sha2", repo=REPO, pr_number=29, head_sha=SHA_2)
        runs["run-ok-2"] = _make_ci_run("run-ok-2", sha=SHA_2)
        ev = loop.verify_and_record_ci_evidence(
            task_id="T-LOOP-1", repo=REPO, pr_number=29, exact_sha=SHA_2, run_id="run-ok-2"
        )
        self.assertEqual(ev["verified_source"], "github_actions_api")
        self.assertTrue(ev["evidence_sha256"])

        # Independent reviewer PASS verdict on SHA_2
        clients["webui"].submit_message(
            {
                "schema_version": CONTRACT_VERSION,
                "message_id": str(uuid.uuid4()),
                "correlation_id": task["correlation_id"],
                "task_id": "T-LOOP-1",
                "sender_id": "webui",
                "target_id": "agy",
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

        # Tampering with stored CI evidence breaks evidence_sha256 integrity check!
        with closing(sqlite3.connect(store.db_path)) as raw_db:
            raw_db.execute("UPDATE a2a_ci_evidence SET provenance_url='https://evil.example' WHERE run_id='run-ok-2'")
            raw_db.commit()
        with self.assertRaises(CoordinatorError) as tamp_ci:
            clients["agy"].request_owner_approval(task_id="T-LOOP-1", action="merge_pr", exact_sha=SHA_2)
        self.assertEqual(tamp_ci.exception.code, "ci_evidence_tampered")

        # Restore genuine provenance_url -> owner approval gate succeeds
        with closing(sqlite3.connect(store.db_path)) as raw_db:
            raw_db.execute(
                "UPDATE a2a_ci_evidence SET provenance_url=? WHERE run_id='run-ok-2'",
                (f"https://github.com/{REPO}/actions/runs/run-ok-2",),
            )
            raw_db.commit()
        req_app = clients["agy"].request_owner_approval(task_id="T-LOOP-1", action="merge_pr", exact_sha=SHA_2)
        self.assertEqual(req_app["status"], "PENDING")
        approved = self._owner_post(
            base_url,
            "/a2a/owner/resolve_owner_approval",
            {"approval_id": req_app["approval_id"], "decision": "APPROVED", "reason": "LGTM"},
        )
        self.assertEqual(approved["status"], "APPROVED")
        self.assertEqual(approved["resolved_by"], "owner.alice")

        # Moving PR head to SHA_3 invalidates CI, review, and approval as STALE
        inv = loop.sync_pr_head_and_invalidate(event_key="gh:p3:sha3", repo=REPO, pr_number=29, head_sha=SHA_3)
        self.assertEqual(inv["stale_ci_marked"], 1)
        self.assertEqual(inv["stale_approvals_marked"], 1)

    def test_03_bounded_autonomous_loop_lifecycle_and_rework_cycle_budget(self):
        """P1-3 Review #6570368721: Proves loop controller enforces fail-closed PR head,
        continuous active claim/lease revalidation, actual independent REVIEW_VERDICT,
        PASS-cannot-REWORK guard, and max_rework_cycles exhaustion."""
        store, coord, loop, _base_url, clients, runs = self._setup_cluster()
        task = coord.create_task(
            task_id="T-CTRL-1", repo=REPO, owner_agent_id="agy", assignee_agent_id="webui",
            pr_number=29, exact_sha=SHA_1, max_turns=5,
        )
        now = float(store.clock())

        # 1. start_loop() fails closed when authoritative PR head is missing
        with self.assertRaises(LoopError) as start_no_head:
            loop.start_loop(task_id="T-CTRL-1", exact_sha=SHA_1, max_rework_cycles=1)
        self.assertEqual(start_no_head.exception.code, "missing_authoritative_pr_head")

        loop.sync_pr_head_and_invalidate(event_key="gh:ctrl:sha1", repo=REPO, pr_number=29, head_sha=SHA_1)

        # 2. start_loop() fails closed on stale SHA
        with self.assertRaises(LoopError) as start_stale:
            loop.start_loop(task_id="T-CTRL-1", exact_sha=SHA_2, max_rework_cycles=1)
        self.assertEqual(start_stale.exception.code, "stale_sha")

        cl = clients["agy"].acquire_claim(
            task_id="T-CTRL-1", repo=REPO, branch="feat/ctrl", paths=["docs/ctrl.md"], base_sha=SHA_1
        )
        st = loop.start_loop(
            task_id="T-CTRL-1",
            exact_sha=SHA_1,
            max_rework_cycles=1,
            claim_id=cl["claim_id"],
            expected_epoch=cl["lease_epoch"],
        )
        self.assertEqual(st["stage"], "DELEGATE")
        self.assertEqual(st["claim_id"], cl["claim_id"])
        self.assertEqual(st["lease_epoch"], 1)

        # Illegal stage skip (DELEGATE -> OWNER_NOTIFICATION) rejected
        with self.assertRaises(LoopError) as skip_err:
            loop.advance_loop_stage(task_id="T-CTRL-1", target_stage="OWNER_NOTIFICATION", exact_sha=SHA_1)
        self.assertEqual(skip_err.exception.code, "invalid_loop_transition")

        # Legal: DELEGATE -> IMPLEMENT
        loop.advance_loop_stage(task_id="T-CTRL-1", target_stage="IMPLEMENT", exact_sha=SHA_1)

        # 3. Missing authoritative PR head mid-loop fails closed
        with closing(sqlite3.connect(store.db_path)) as raw_db:
            raw_db.execute("DELETE FROM a2a_github_pr_heads WHERE repo=? AND pr_number=29", (REPO,))
            raw_db.commit()
        with self.assertRaises(LoopError) as adv_no_head:
            loop.advance_loop_stage(task_id="T-CTRL-1", target_stage="CI_EVIDENCE", exact_sha=SHA_1)
        self.assertEqual(adv_no_head.exception.code, "missing_authoritative_pr_head")
        loop.sync_pr_head_and_invalidate(event_key="gh:ctrl:sha1-b", repo=REPO, pr_number=29, head_sha=SHA_1)

        # 4. Expired claim/lease between IMPLEMENT -> CI_EVIDENCE fails closed!
        with closing(sqlite3.connect(store.db_path)) as raw_db:
            raw_db.execute("UPDATE a2a_claims SET expires_at=? WHERE claim_id=?", (now - 10.0, cl["claim_id"]))
            raw_db.commit()
        with self.assertRaises(LoopError) as exp_claim:
            loop.advance_loop_stage(task_id="T-CTRL-1", target_stage="CI_EVIDENCE", exact_sha=SHA_1)
        self.assertEqual(exp_claim.exception.code, "missing_active_claim")
        # Restore lease expiry
        with closing(sqlite3.connect(store.db_path)) as raw_db:
            raw_db.execute("UPDATE a2a_claims SET expires_at=? WHERE claim_id=?", (now + 3600.0, cl["claim_id"]))
            raw_db.commit()

        loop.advance_loop_stage(task_id="T-CTRL-1", target_stage="CI_EVIDENCE", exact_sha=SHA_1)

        # CI_EVIDENCE -> REVIEW_REQUEST without verified CI fails closed
        with self.assertRaises(LoopError) as no_ci:
            loop.advance_loop_stage(task_id="T-CTRL-1", target_stage="REVIEW_REQUEST", exact_sha=SHA_1)
        self.assertEqual(no_ci.exception.code, "missing_ci_evidence")

        # Verify green CI -> REVIEW_REQUEST
        runs["run-ctrl-1"] = _make_ci_run("run-ctrl-1", sha=SHA_1)
        loop.verify_and_record_ci_evidence(
            task_id="T-CTRL-1", repo=REPO, pr_number=29, exact_sha=SHA_1, run_id="run-ctrl-1"
        )
        loop.advance_loop_stage(task_id="T-CTRL-1", target_stage="REVIEW_REQUEST", exact_sha=SHA_1)
        clients["agy"].submit_message(
            {
                "schema_version": CONTRACT_VERSION, "message_id": str(uuid.uuid4()),
                "correlation_id": task["correlation_id"], "task_id": "T-CTRL-1",
                "sender_id": "agy", "target_id": "webui", "msg_type": "REVIEW_REQUEST",
                "sequence": 1, "created_at": _iso(now), "expires_at": _iso(now + 600),
                "repo": REPO, "pr_number": 29, "exact_sha": SHA_1,
                "payload": {"content_type": "application/json", "body": {"review": 1}},
            }
        )

        # 5. REVIEW_REQUEST -> REVIEW_VERDICT without actual REVIEW_VERDICT fails closed!
        with self.assertRaises(LoopError) as no_verdict:
            loop.advance_loop_stage(task_id="T-CTRL-1", target_stage="REVIEW_VERDICT", exact_sha=SHA_1)
        self.assertEqual(no_verdict.exception.code, "missing_review_verdict")

        # Independent reviewer submits BLOCKED verdict -> REVIEW_VERDICT succeeds
        clients["webui"].submit_message(
            {
                "schema_version": CONTRACT_VERSION, "message_id": str(uuid.uuid4()),
                "correlation_id": task["correlation_id"], "task_id": "T-CTRL-1",
                "sender_id": "webui", "target_id": "agy", "msg_type": "REVIEW_VERDICT",
                "sequence": 2, "created_at": _iso(now), "expires_at": _iso(now + 600),
                "repo": REPO, "pr_number": 29, "exact_sha": SHA_1,
                "payload": {"content_type": "application/json", "body": {"verdict": "BLOCKED", "findings": ["P1"]}},
            }
        )
        loop.advance_loop_stage(task_id="T-CTRL-1", target_stage="REVIEW_VERDICT", exact_sha=SHA_1)

        # BLOCKED verdict cannot advance to OWNER_NOTIFICATION
        with self.assertRaises(LoopError) as blocked_notify:
            loop.advance_loop_stage(task_id="T-CTRL-1", target_stage="OWNER_NOTIFICATION", exact_sha=SHA_1)
        self.assertEqual(blocked_notify.exception.code, "missing_review_pass")

        # First rework cycle (1/1) succeeds on BLOCKED verdict
        rw1 = loop.advance_loop_stage(task_id="T-CTRL-1", target_stage="REWORK", exact_sha=SHA_1)
        self.assertEqual(rw1["stage"], "REWORK")
        self.assertEqual(rw1["rework_cycles"], 1)

        # Re-enter IMPLEMENT -> CI_EVIDENCE -> REVIEW_REQUEST -> REVIEW_VERDICT on SHA_2
        loop.sync_pr_head_and_invalidate(event_key="gh:ctrl:sha2", repo=REPO, pr_number=29, head_sha=SHA_2)

        # P1-3 Review #6570484784: Still-unexpired old-SHA claim MUST NOT authorize transition on SHA_2!
        with self.assertRaises(LoopError) as old_claim_auto:
            loop.advance_loop_stage(task_id="T-CTRL-1", target_stage="IMPLEMENT", exact_sha=SHA_2)
        self.assertEqual(old_claim_auto.exception.code, "stale_claim_sha")
        with self.assertRaises(LoopError) as old_claim_explicit:
            loop.advance_loop_stage(
                task_id="T-CTRL-1", target_stage="IMPLEMENT", exact_sha=SHA_2, claim_id=cl["claim_id"]
            )
        self.assertEqual(old_claim_explicit.exception.code, "stale_claim_sha")

        # Acquire a fresh claim bound to SHA_2 and roll the loop onto it
        cl2 = clients["agy"].acquire_claim(
            task_id="T-CTRL-1", repo=REPO, branch="feat/ctrl", paths=["docs/ctrl.md"], base_sha=SHA_2
        )
        impl2 = loop.advance_loop_stage(
            task_id="T-CTRL-1",
            target_stage="IMPLEMENT",
            exact_sha=SHA_2,
            claim_id=cl2["claim_id"],
            expected_epoch=cl2["lease_epoch"],
        )
        self.assertEqual(impl2["claim_id"], cl2["claim_id"])
        self.assertEqual(impl2["lease_epoch"], 1)

        # Old claim_id rejected on SHA_2 even if referenced explicitly
        with self.assertRaises(LoopError) as old_mismatch:
            loop.advance_loop_stage(
                task_id="T-CTRL-1", target_stage="CI_EVIDENCE", exact_sha=SHA_2, claim_id=cl["claim_id"]
            )
        self.assertEqual(old_mismatch.exception.code, "claim_mismatch")

        # P1-3 Review #6570484784: Claim repo mismatch fails closed
        with closing(sqlite3.connect(store.db_path)) as raw_db:
            raw_db.execute("UPDATE a2a_claims SET repo='Other/Repo' WHERE claim_id=?", (cl2["claim_id"],))
            raw_db.commit()
        with self.assertRaises(LoopError) as bad_cl_repo:
            loop.advance_loop_stage(task_id="T-CTRL-1", target_stage="CI_EVIDENCE", exact_sha=SHA_2)
        self.assertEqual(bad_cl_repo.exception.code, "claim_repo_mismatch")
        with closing(sqlite3.connect(store.db_path)) as raw_db:
            raw_db.execute("UPDATE a2a_claims SET repo=? WHERE claim_id=?", (REPO, cl2["claim_id"]))
            raw_db.commit()

        # P1-3 Review #6570484784: Renewing claim bumps fencing epoch (1 -> 2); stale epoch MUST fail closed
        renewed = clients["agy"].renew_claim(claim_id=cl2["claim_id"], expected_epoch=1)
        self.assertEqual(renewed["lease_epoch"], 2)
        with self.assertRaises(LoopError) as stale_ep_unbound:
            loop.advance_loop_stage(task_id="T-CTRL-1", target_stage="CI_EVIDENCE", exact_sha=SHA_2)
        self.assertEqual(stale_ep_unbound.exception.code, "stale_epoch")
        with self.assertRaises(LoopError) as stale_ep_arg:
            loop.advance_loop_stage(
                task_id="T-CTRL-1", target_stage="CI_EVIDENCE", exact_sha=SHA_2, expected_epoch=1
            )
        self.assertEqual(stale_ep_arg.exception.code, "stale_epoch")
        with self.assertRaises(LoopError) as stale_rebind:
            loop.rebind_loop_claim(
                task_id="T-CTRL-1", exact_sha=SHA_2, claim_id=cl2["claim_id"], expected_epoch=1
            )
        self.assertEqual(stale_rebind.exception.code, "stale_epoch")

        # Explicitly rebind to the authoritative epoch 2
        rebound = loop.rebind_loop_claim(
            task_id="T-CTRL-1", exact_sha=SHA_2, claim_id=cl2["claim_id"], expected_epoch=2
        )
        self.assertEqual(rebound["lease_epoch"], 2)

        # Revoked claim MUST fail closed
        with closing(sqlite3.connect(store.db_path)) as raw_db:
            raw_db.execute("UPDATE a2a_claims SET status='REVOKED' WHERE claim_id=?", (cl2["claim_id"],))
            raw_db.commit()
        with self.assertRaises(LoopError) as revoked_cl:
            loop.advance_loop_stage(task_id="T-CTRL-1", target_stage="CI_EVIDENCE", exact_sha=SHA_2)
        self.assertEqual(revoked_cl.exception.code, "claim_inactive")
        with closing(sqlite3.connect(store.db_path)) as raw_db:
            raw_db.execute("UPDATE a2a_claims SET status='ACTIVE' WHERE claim_id=?", (cl2["claim_id"],))
            raw_db.commit()

        loop.advance_loop_stage(task_id="T-CTRL-1", target_stage="CI_EVIDENCE", exact_sha=SHA_2)
        runs["run-ctrl-2"] = _make_ci_run("run-ctrl-2", sha=SHA_2)
        loop.verify_and_record_ci_evidence(
            task_id="T-CTRL-1", repo=REPO, pr_number=29, exact_sha=SHA_2, run_id="run-ctrl-2"
        )
        loop.advance_loop_stage(task_id="T-CTRL-1", target_stage="REVIEW_REQUEST", exact_sha=SHA_2)
        clients["agy"].submit_message(
            {
                "schema_version": CONTRACT_VERSION, "message_id": str(uuid.uuid4()),
                "correlation_id": task["correlation_id"], "task_id": "T-CTRL-1",
                "sender_id": "agy", "target_id": "webui", "msg_type": "REVIEW_REQUEST",
                "sequence": 3, "created_at": _iso(now), "expires_at": _iso(now + 600),
                "repo": REPO, "pr_number": 29, "exact_sha": SHA_2,
                "payload": {"content_type": "application/json", "body": {"review": 2}},
            }
        )
        clients["webui"].submit_message(
            {
                "schema_version": CONTRACT_VERSION, "message_id": str(uuid.uuid4()),
                "correlation_id": task["correlation_id"], "task_id": "T-CTRL-1",
                "sender_id": "webui", "target_id": "agy", "msg_type": "REVIEW_VERDICT",
                "sequence": 4, "created_at": _iso(now), "expires_at": _iso(now + 600),
                "repo": REPO, "pr_number": 29, "exact_sha": SHA_2,
                "payload": {"content_type": "application/json", "body": {"verdict": "BLOCKED", "findings": ["P1-still"]}},
            }
        )
        loop.advance_loop_stage(task_id="T-CTRL-1", target_stage="REVIEW_VERDICT", exact_sha=SHA_2)
        # 2nd REWORK exhausts max_rework_cycles=1 -> BLOCKED
        with self.assertRaises(LoopError) as rw_exh:
            loop.advance_loop_stage(task_id="T-CTRL-1", target_stage="REWORK", exact_sha=SHA_2)
        self.assertEqual(rw_exh.exception.code, "rework_budget_exhausted")
        self.assertEqual(loop.get_loop_state("T-CTRL-1")["stage"], "BLOCKED")
        self.assertEqual(coord.get_task("T-CTRL-1")["status"], "BLOCKED")

        # 6. PASS verdict MUST NOT enter REWORK, and CAN enter OWNER_NOTIFICATION
        task2 = coord.create_task(
            task_id="T-CTRL-PASS", repo=REPO, owner_agent_id="agy", assignee_agent_id="webui",
            pr_number=29, exact_sha=SHA_2, max_turns=5,
        )
        clients["agy"].acquire_claim(
            task_id="T-CTRL-PASS", repo=REPO, branch="feat/ctrl-pass", paths=["docs/ctrl_pass.md"], base_sha=SHA_2
        )
        loop.start_loop(task_id="T-CTRL-PASS", exact_sha=SHA_2, max_rework_cycles=1)
        loop.advance_loop_stage(task_id="T-CTRL-PASS", target_stage="IMPLEMENT", exact_sha=SHA_2)
        loop.advance_loop_stage(task_id="T-CTRL-PASS", target_stage="CI_EVIDENCE", exact_sha=SHA_2)
        runs["run-ctrl-pass"] = _make_ci_run("run-ctrl-pass", sha=SHA_2)
        loop.verify_and_record_ci_evidence(
            task_id="T-CTRL-PASS", repo=REPO, pr_number=29, exact_sha=SHA_2, run_id="run-ctrl-pass"
        )
        loop.advance_loop_stage(task_id="T-CTRL-PASS", target_stage="REVIEW_REQUEST", exact_sha=SHA_2)
        clients["agy"].submit_message(
            {
                "schema_version": CONTRACT_VERSION, "message_id": str(uuid.uuid4()),
                "correlation_id": task2["correlation_id"], "task_id": "T-CTRL-PASS",
                "sender_id": "agy", "target_id": "webui", "msg_type": "REVIEW_REQUEST",
                "sequence": 1, "created_at": _iso(now), "expires_at": _iso(now + 600),
                "repo": REPO, "pr_number": 29, "exact_sha": SHA_2,
                "payload": {"content_type": "application/json", "body": {"review": 1}},
            }
        )
        clients["webui"].submit_message(
            {
                "schema_version": CONTRACT_VERSION, "message_id": str(uuid.uuid4()),
                "correlation_id": task2["correlation_id"], "task_id": "T-CTRL-PASS",
                "sender_id": "webui", "target_id": "agy", "msg_type": "REVIEW_VERDICT",
                "sequence": 2, "created_at": _iso(now), "expires_at": _iso(now + 600),
                "repo": REPO, "pr_number": 29, "exact_sha": SHA_2,
                "payload": {"content_type": "application/json", "body": {"verdict": "PASS"}},
            }
        )
        loop.advance_loop_stage(task_id="T-CTRL-PASS", target_stage="REVIEW_VERDICT", exact_sha=SHA_2)
        with self.assertRaises(LoopError) as pass_rework:
            loop.advance_loop_stage(task_id="T-CTRL-PASS", target_stage="REWORK", exact_sha=SHA_2)
        self.assertEqual(pass_rework.exception.code, "rework_not_required")
        notified = loop.advance_loop_stage(task_id="T-CTRL-PASS", target_stage="OWNER_NOTIFICATION", exact_sha=SHA_2)
        self.assertEqual(notified["stage"], "OWNER_NOTIFICATION")

    def test_04_context_handoff_integrity_zero_credentials_and_no_authority_escalation(self):
        store, coord, loop, _base_url, clients, _runs = self._setup_cluster()
        coord.create_task(
            task_id="T-HO-1", repo=REPO, owner_agent_id="agy", assignee_agent_id="webui",
            pr_number=29, exact_sha=SHA_1,
        )
        loop.sync_pr_head_and_invalidate(event_key="gh:ho:sha1", repo=REPO, pr_number=29, head_sha=SHA_1)
        cl = clients["agy"].acquire_claim(
            task_id="T-HO-1", repo=REPO, branch="feat/ho", paths=["docs/ho.md"], base_sha=SHA_1
        )

        # Credential-bearing handoff payload MUST be rejected
        with self.assertRaises(CoordinatorError) as cred_err:
            clients["agy"].create_context_handoff(
                task_id="T-HO-1", to_agent_id="webui", exact_sha=SHA_1,
                accepted_message_ids=[], unresolved_findings=[{"note": "bad", "session_binding": "leaked"}],
                dependencies=[], claim_id=cl["claim_id"],
            )
        self.assertEqual(cred_err.exception.code, "handoff_credential_forbidden")

        # Handoff to non-participant (outsider) MUST fail closed
        with self.assertRaises(CoordinatorError) as esc_err:
            clients["agy"].create_context_handoff(
                task_id="T-HO-1", to_agent_id="outsider", exact_sha=SHA_1,
                accepted_message_ids=[], unresolved_findings=[{"id": "F1"}],
                dependencies=[], claim_id=cl["claim_id"],
            )
        self.assertEqual(esc_err.exception.code, "task_unauthorized")

        # Valid handoff + tamper detection
        ho = clients["agy"].create_context_handoff(
            task_id="T-HO-1", to_agent_id="webui", exact_sha=SHA_1,
            accepted_message_ids=["msg-1"], unresolved_findings=[{"id": "F1"}],
            dependencies=["PR#28"], claim_id=cl["claim_id"],
        )
        with closing(sqlite3.connect(store.db_path)) as raw_db:
            raw_db.execute("UPDATE a2a_context_handoffs SET dependencies_json='[\"TAMPERED\"]' WHERE handoff_id=?", (ho["handoff_id"],))
            raw_db.commit()
        with self.assertRaises(CoordinatorError) as tamp_err:
            clients["webui"].accept_context_handoff(ho["handoff_id"])
        self.assertEqual(tamp_err.exception.code, "handoff_integrity_error")

        with closing(sqlite3.connect(store.db_path)) as raw_db:
            raw_db.execute("UPDATE a2a_context_handoffs SET dependencies_json='[\"PR#28\"]' WHERE handoff_id=?", (ho["handoff_id"],))
            raw_db.commit()
        accepted = clients["webui"].accept_context_handoff(ho["handoff_id"])
        self.assertEqual(accepted["status"], "ACCEPTED")
        self.assertEqual(accepted["dependencies"], ["PR#28"])

    def test_05_windows_gh_cli_resolution_and_safe_api_args(self):
        """Regression tests for Windows gh.CMD shim bugs & shell-free argument building."""
        # 1. Windows PATH with .CMD shim BEFORE gh.exe -> resolves gh.exe directly
        shim_dir = self.root / "shims"
        bin_dir = self.root / "bin"
        shim_dir.mkdir()
        bin_dir.mkdir()
        cmd_shim = shim_dir / "gh.cmd"
        gh_exe = bin_dir / "gh.exe"
        cmd_shim.write_text("@echo off\n", encoding="utf-8")
        gh_exe.write_bytes(b"MZ")
        path_both = f"{shim_dir};{bin_dir}"

        def _which_both(name: str) -> str | None:
            if name.lower() == "gh.exe":
                return str(gh_exe)
            if name.lower() == "gh":
                return str(cmd_shim)
            return None

        resolved = resolve_gh_executable(is_windows=True, which=_which_both)
        self.assertEqual(resolved, str(gh_exe))
        # Also verify real shutil.which on Windows skips gh.cmd when gh.exe is later on PATH
        if sys.platform == "win32":
            import shutil as _shutil

            real_resolved = resolve_gh_executable(
                is_windows=True, which=lambda n: _shutil.which(n, path=path_both)
            )
            self.assertEqual(Path(real_resolved).resolve(), gh_exe.resolve())

        # 2. Windows PATH with ONLY .CMD shim (no gh.exe) -> fails closed
        def _which_shim_only(name: str) -> str | None:
            if name.lower() == "gh.exe":
                return None
            if name.lower() == "gh":
                return str(cmd_shim)
            return None

        with self.assertRaises(LoopError) as shim_err:
            resolve_gh_executable(is_windows=True, which=_which_shim_only)
        self.assertEqual(shim_err.exception.code, "gh_executable_invalid")

        # 3. Multi-param jobs endpoint produces list args with -X GET -F and NO '&'
        cmd = build_gh_api_command(
            str(gh_exe),
            f"repos/{REPO}/actions/runs/52906213351/jobs",
            {"per_page": 100, "page": 2},
        )
        self.assertEqual(
            cmd,
            [
                str(gh_exe),
                "api",
                "-X",
                "GET",
                f"repos/{REPO}/actions/runs/52906213351/jobs",
                "-F",
                "page=2",
                "-F",
                "per_page=100",
            ],
        )
        self.assertTrue(all("&" not in part and "?" not in part for part in cmd))

        # 4. Rejects &, ;, |, quotes, leading dash, query strings, dot-segments, and traversal in path/exe
        for bad_path in (
            f"repos/{REPO}/actions/runs/1/jobs?per_page=100&page=1",
            f"repos/{REPO}/actions/runs/1&whoami",
            f"repos/{REPO}/actions/runs/1;calc",
            f"repos/{REPO}/actions/runs/1|echo",
            f"repos/{REPO}/actions/runs/'1'",
            f'repos/{REPO}/actions/runs/"1"',
            "-XDELETE",
            f"repos/{REPO}/../evil/pulls/1",
            "repos/./WebUI_Control_AI/pulls/1",
            "repos/../WebUI_Control_AI/pulls/1",
            "repos/MapManZ/./pulls/1",
            "repos/MapManZ/../pulls/1",
            "repos/./../actions/runs/1",
            "repos/MapManZ/./actions/runs/1/jobs",
            "repos/../MapManZ/actions/runs/1/jobs",
        ):
            with self.assertRaises(LoopError) as bad_path_err:
                build_gh_api_command(str(gh_exe), bad_path)
            self.assertEqual(bad_path_err.exception.code, "invalid_gh_api_endpoint")

        with self.assertRaises(LoopError) as bad_exe_cmd:
            build_gh_api_command(str(cmd_shim), f"repos/{REPO}/pulls/29")
        self.assertEqual(bad_exe_cmd.exception.code, "gh_executable_invalid")
        with self.assertRaises(LoopError) as bad_exe_dash:
            build_gh_api_command("-gh.exe", f"repos/{REPO}/pulls/29")
        self.assertEqual(bad_exe_dash.exception.code, "gh_executable_invalid")

        # 5. Rejects invalid field names and invalid numeric values
        for bad_field in ("method", "raw_field", "-F", "page&x", "extra"):
            with self.assertRaises(LoopError) as fld_err:
                build_gh_api_command(
                    str(gh_exe), f"repos/{REPO}/actions/runs/1/jobs", {bad_field: 1}
                )
            self.assertEqual(fld_err.exception.code, "invalid_gh_api_field")

        for bad_params in (
            {"per_page": 0},
            {"per_page": 101},
            {"per_page": -1},
            {"per_page": True},
            {"per_page": "100"},
            {"page": 0},
            {"page": 51},
            {"page": 1.5},
        ):
            with self.assertRaises(LoopError) as val_err:
                build_gh_api_command(
                    str(gh_exe), f"repos/{REPO}/actions/runs/1/jobs", bad_params
                )
            self.assertEqual(val_err.exception.code, "invalid_gh_api_param")

        # 6. Verify default_github_actions_verifier invokes subprocess.run with shell=False
        # and list args (never shell=True, never '&' query strings, never .CMD shim).
        recorded_calls: list[tuple[list[str], bool]] = []

        def _fake_run(args, **kwargs):
            self.assertIsInstance(args, list)
            self.assertIs(kwargs.get("shell"), False)
            self.assertTrue(all("&" not in str(a) and "?" not in str(a) for a in args))
            recorded_calls.append((list(args), bool(kwargs.get("shell"))))
            if args[-1].endswith("/pulls/29"):
                out = {"head": {"sha": SHA_1}}
            elif args[-1].endswith("/actions/runs/5555"):
                out = {
                    "id": 5555,
                    "repository": {"full_name": REPO},
                    "head_sha": SHA_1,
                    "event": "pull_request",
                    "path": WORKFLOW_PATH,
                    "name": "Windows Regression",
                    "pull_requests": [{"number": 29, "head": {"sha": SHA_1}}],
                    "status": "completed",
                    "conclusion": "success",
                    "html_url": f"https://github.com/{REPO}/actions/runs/5555",
                }
            elif "/jobs" in args[4]:
                out = {
                    "total_count": 1,
                    "jobs": [{"name": "core", "status": "completed", "conclusion": "success"}],
                }
            else:
                raise AssertionError(f"Unexpected cmd: {args}")
            return subprocess.CompletedProcess(args=args, returncode=0, stdout=json.dumps(out), stderr="")

        with (
            mock.patch("a2a_autonomous_loop.resolve_gh_executable", return_value=str(gh_exe)),
            mock.patch("a2a_autonomous_loop.subprocess.run", side_effect=_fake_run),
        ):
            res = default_github_actions_verifier(REPO, 29, "5555")
        self.assertEqual(res["run_id"], "5555")
        self.assertEqual(len(recorded_calls), 3)
        self.assertTrue(all(shell_flag is False for _cmd, shell_flag in recorded_calls))
        self.assertEqual(
            recorded_calls[2][0],
            [
                str(gh_exe),
                "api",
                "-X",
                "GET",
                f"repos/{REPO}/actions/runs/5555/jobs",
                "-F",
                "page=1",
                "-F",
                "per_page=100",
            ],
        )

        # Injection & dot-segment attempts in repo / run_id are rejected before subprocess.run is called
        with mock.patch("a2a_autonomous_loop.subprocess.run") as spy_run:
            for bad_repo, bad_rid in (
                ("MapManZ/WebUI&whoami", "5555"),
                ("MapManZ/WebUI;calc", "5555"),
                ("./WebUI_Control_AI", "5555"),
                ("../WebUI_Control_AI", "5555"),
                ("MapManZ/.", "5555"),
                ("MapManZ/..", "5555"),
                ("./..", "5555"),
                (REPO, "5555&whoami"),
                (REPO, "-5555"),
                (REPO, "5555|echo"),
            ):
                with self.assertRaises(LoopError):
                    default_github_actions_verifier(bad_repo, 29, bad_rid)
            spy_run.assert_not_called()

        # When only a .CMD shim is available, default_github_actions_verifier fails closed without subprocess.run
        with (
            mock.patch("a2a_autonomous_loop.shutil.which", side_effect=_which_shim_only),
            mock.patch("a2a_autonomous_loop.os.name", "nt"),
            mock.patch("a2a_autonomous_loop.subprocess.run") as spy_run,
        ):
            with self.assertRaises(LoopError) as blocked_shim:
                default_github_actions_verifier(REPO, 29, "5555")
            self.assertEqual(blocked_shim.exception.code, "gh_executable_invalid")
            spy_run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
