"""Phase 3 — Autonomous Multi-Agent Routing, Bounded Loop, Context Handoff & Owner Approval Gate.

Implements Section 10 & Section 12 (Phase 3) of `docs/architecture/A2A_COORDINATOR_CONTRACT.md`
on top of the single `TaskStore` SQLite DB and Phase 1/2 trust boundaries:
- Capability-based routing (`propose_route` + atomic `claim_route_proposal`):
  * Selects eligible `ACTIVE` agents by required capabilities, lowest active workload,
    and conflict-free branch/path scope.
  * Proposals are invalidated as `STALE` when PR head SHA moves, and `claim_route_proposal()`
    verifies `base_sha == authoritative PR head` inside a single `BEGIN IMMEDIATE` transaction.
- Authoritative GitHub Actions CI Evidence (`verify_and_record_ci_evidence`):
  * Never accepts raw caller-supplied `conclusion` strings; fetches and verifies
    completed workflow run + per-job conclusions against an authenticated GitHub Actions
    API verifier (`gh api` default or injected authenticated verifier), storing tamper-evident
    `evidence_sha256` and `provenance_url` (`verified_source='github_actions_api'`).
- Bounded Autonomous Loop Controller (`start_loop` + `advance_loop_stage`):
  * Enforces the exact contract lifecycle:
    `DELEGATE -> IMPLEMENT -> CI_EVIDENCE -> REVIEW_REQUEST -> REVIEW_VERDICT -> REWORK (bounded) -> OWNER_NOTIFICATION`
  * Enforces `max_rework_cycles` (default `DEFAULT_MAX_REWORK_CYCLES`), moving both loop and
    task to `BLOCKED` (`rework_budget_exhausted`) on exhaustion.
- Data-preserving automatic context handoff (`create_context_handoff` / `accept_context_handoff`):
  * Tamper-evident `handoff_sha256`, rejects credential-bearing keys, grants zero new authority.
- Project Owner Protected-Action Approval Gate (`request_owner_approval` / `resolve_owner_approval`):
  * Protected actions (`merge_pr`, `deploy`, `production_activation`) require synced exact
    PR head SHA + verified green `github_actions_api` CI evidence + independent `review`-capable
    `PASS` verdict + cryptographically verified Project Owner `owner_grant`.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from typing import Any, Callable
import uuid

from a2a_coordinator import (
    ALLOWED_CAPABILITIES,
    A2ACoordinator,
    CoordinatorError,
    DEFAULT_CLAIM_LEASE_SECONDS,
    TERMINAL_TASK_STATES,
    _BRANCH_RE,
    _REPO_RE,
    _SHA40_RE,
    _canonical_json,
    _sha256_text,
    _utc_iso,
    normalize_repo_path,
    paths_overlap,
)

PROTECTED_ACTIONS = frozenset({"merge_pr", "deploy", "production_activation"})
DEFAULT_PROPOSAL_TTL_SECONDS = 300
DEFAULT_MAX_REWORK_CYCLES = 2
DEFAULT_ALLOWED_CI_EVENTS = frozenset({"pull_request"})
DEFAULT_ALLOWED_CI_WORKFLOWS = frozenset({".github/workflows/windows-regression.yml"})
_ALLOWED_GH_API_FIELDS = frozenset({"per_page", "page"})
_ALLOWED_GH_API_PATH_RE = re.compile(
    r"^repos/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/(?:pulls/[0-9]{1,12}|actions/runs/[0-9]{1,20}(?:/jobs)?)$"
)
_WINDOWS_DISALLOWED_SHIM_SUFFIXES = frozenset({".cmd", ".bat", ".ps1", ".com"})
_GH_MAX_PER_PAGE = 100
_GH_MAX_PAGE = 50
REWORK_VERDICTS = frozenset({"BLOCKED", "CHANGES_REQUESTED", "REWORK", "REJECTED"})
RECOGNIZED_VERDICTS = frozenset({"PASS"}) | REWORK_VERDICTS
LOOP_STAGES = frozenset(
    {
        "DELEGATE",
        "IMPLEMENT",
        "CI_EVIDENCE",
        "REVIEW_REQUEST",
        "REVIEW_VERDICT",
        "REWORK",
        "OWNER_NOTIFICATION",
        "BLOCKED",
    }
)
ALLOWED_LOOP_TRANSITIONS: dict[str, frozenset[str]] = {
    "DELEGATE": frozenset({"IMPLEMENT"}),
    "IMPLEMENT": frozenset({"CI_EVIDENCE"}),
    "CI_EVIDENCE": frozenset({"REVIEW_REQUEST"}),
    "REVIEW_REQUEST": frozenset({"REVIEW_VERDICT"}),
    "REVIEW_VERDICT": frozenset({"REWORK", "OWNER_NOTIFICATION"}),
    "REWORK": frozenset({"IMPLEMENT"}),
    "OWNER_NOTIFICATION": frozenset(),
    "BLOCKED": frozenset(),
}
_FORBIDDEN_CREDENTIAL_KEY_RE = re.compile(
    r"(token|secret|password|passwd|cookie|session_binding|owner_grant|api_key|authorization|private_key|credential)",
    re.IGNORECASE,
)


class LoopError(CoordinatorError):
    """Fail-closed error raised by Phase 3 Autonomous Routing / Loop / Handoff / Approval Gate."""


def resolve_gh_executable(
    *,
    is_windows: bool | None = None,
    which: Callable[[str], str | None] | None = None,
) -> str:
    """Resolve the GitHub CLI binary safely without ever returning a Windows .cmd/.bat shim."""
    win = (os.name == "nt") if is_windows is None else bool(is_windows)
    lookup = which or shutil.which
    if win:
        exe = lookup("gh.exe")
        if exe:
            suffix = os.path.splitext(exe)[1].lower()
            if suffix != ".exe":
                raise LoopError(
                    "gh_executable_invalid",
                    f"Refusing non-binary GitHub CLI executable on Windows: {exe!r}",
                )
            return exe
        fallback = lookup("gh")
        if fallback:
            suffix = os.path.splitext(fallback)[1].lower()
            if suffix in _WINDOWS_DISALLOWED_SHIM_SUFFIXES or suffix != ".exe":
                raise LoopError(
                    "gh_executable_invalid",
                    f"Only a non-binary GitHub CLI shim ({suffix or 'unknown'}) was found on PATH; install gh.exe",
                )
            return fallback
        raise LoopError(
            "github_api_unavailable",
            "GitHub CLI executable (gh.exe) not found on PATH",
        )
    exe = lookup("gh")
    if not exe:
        raise LoopError("github_api_unavailable", "GitHub CLI executable (gh) not found on PATH")
    suffix = os.path.splitext(exe)[1].lower()
    if suffix in _WINDOWS_DISALLOWED_SHIM_SUFFIXES:
        raise LoopError(
            "gh_executable_invalid",
            f"Refusing Windows batch/script shim as GitHub CLI executable: {exe!r}",
        )
    return exe


def build_gh_api_command(
    gh_exe: str,
    api_path: str,
    params: dict[str, int] | None = None,
) -> list[str]:
    """Build a shell-free `gh api` argument list using allowlisted paths and typed integer fields."""
    if not isinstance(gh_exe, str) or not gh_exe.strip() or gh_exe.startswith("-"):
        raise LoopError("gh_executable_invalid", f"Invalid GitHub CLI executable path: {gh_exe!r}")
    if os.path.splitext(gh_exe)[1].lower() in _WINDOWS_DISALLOWED_SHIM_SUFFIXES:
        raise LoopError("gh_executable_invalid", f"Refusing shell shim executable: {gh_exe!r}")
    if not isinstance(api_path, str) or api_path.startswith("-"):
        raise LoopError("invalid_gh_api_endpoint", f"Disallowed GitHub API path: {api_path!r}")
    match = _ALLOWED_GH_API_PATH_RE.fullmatch(api_path)
    if match is None or match.group(1) in (".", "..") or match.group(2) in (".", ".."):
        raise LoopError("invalid_gh_api_endpoint", f"Disallowed GitHub API path: {api_path!r}")
    cmd = [gh_exe, "api", "-X", "GET", api_path]
    if params:
        if not isinstance(params, dict):
            raise LoopError("invalid_gh_api_param", "params must be a dict of allowlisted integer fields")
        for key in sorted(params.keys()):
            if not isinstance(key, str) or key not in _ALLOWED_GH_API_FIELDS:
                raise LoopError("invalid_gh_api_field", f"Disallowed GitHub API field: {key!r}")
            val = params[key]
            if type(val) is not int:
                raise LoopError("invalid_gh_api_param", f"GitHub API field {key!r} must be an integer")
            max_val = _GH_MAX_PER_PAGE if key == "per_page" else _GH_MAX_PAGE
            if not (1 <= val <= max_val):
                raise LoopError(
                    "invalid_gh_api_param",
                    f"GitHub API field {key!r}={val} out of allowed range 1..{max_val}",
                )
            cmd.extend(["-F", f"{key}={val}"])
    return cmd


def _is_valid_repo_slug(repo: Any) -> bool:
    if not isinstance(repo, str) or not _REPO_RE.fullmatch(repo):
        return False
    owner, name = repo.split("/", 1)
    return owner not in (".", "..") and name not in (".", "..")


def fetch_paginated_github_jobs(
    api_get: Callable[[str], dict[str, Any]],
    repo: str,
    run_id: str,
    *,
    per_page: int = 100,
    max_pages: int = 50,
    api_get_params: Callable[[str, dict[str, int]], dict[str, Any]] | None = None,
) -> tuple[list[dict[str, Any]], int]:
    """Fetch every page of GitHub Actions run jobs, failing closed on incomplete pagination."""
    if not _is_valid_repo_slug(repo):
        raise LoopError("invalid_input", f"Invalid repo: {repo!r}")
    if not isinstance(run_id, str) or not re.fullmatch(r"[0-9]{1,20}", run_id):
        raise LoopError("invalid_input", "run_id must be a numeric GitHub Actions run ID")
    if type(per_page) is not int or not (1 <= per_page <= _GH_MAX_PER_PAGE):
        raise LoopError("invalid_gh_api_param", f"per_page must be 1..{_GH_MAX_PER_PAGE}")
    if type(max_pages) is not int or not (1 <= max_pages <= _GH_MAX_PAGE):
        raise LoopError("invalid_gh_api_param", f"max_pages must be 1..{_GH_MAX_PAGE}")

    jobs_path = f"repos/{repo}/actions/runs/{run_id}/jobs"
    all_jobs: list[dict[str, Any]] = []
    total_count: int | None = None
    for page in range(1, max_pages + 1):
        if api_get_params is not None:
            jobs_obj = api_get_params(jobs_path, {"per_page": per_page, "page": page})
        else:
            jobs_obj = api_get(f"{jobs_path}?per_page={per_page}&page={page}")
        if not isinstance(jobs_obj, dict):
            raise LoopError("invalid_github_evidence", "GitHub Actions jobs page returned invalid payload")
        if total_count is None:
            raw_total = jobs_obj.get("total_count")
            if type(raw_total) is not int or raw_total < 0:
                raise LoopError("invalid_github_evidence", "GitHub Actions jobs page missing valid total_count")
            total_count = raw_total
        page_jobs = jobs_obj.get("jobs")
        if not isinstance(page_jobs, list):
            raise LoopError("invalid_github_evidence", "GitHub Actions jobs page missing jobs list")
        for j in page_jobs:
            if not isinstance(j, dict):
                raise LoopError("invalid_github_evidence", "GitHub Actions job entry must be an object")
            all_jobs.append(
                {
                    "name": str(j.get("name") or ""),
                    "status": str(j.get("status") or ""),
                    "conclusion": str(j.get("conclusion") or ""),
                }
            )
        if len(all_jobs) >= total_count or len(page_jobs) == 0:
            break
    if total_count is None or len(all_jobs) < total_count:
        raise LoopError(
            "ci_jobs_incomplete",
            f"GitHub Actions jobs pagination incomplete ({len(all_jobs)}/{total_count})",
        )
    return all_jobs, total_count


def default_github_actions_verifier(
    repo: str,
    pr_number: int,
    run_id: str,
    *,
    api_get: Callable[[str], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Fetch authoritative PR head SHA, Actions run provenance, and ALL paginated jobs via `gh api`."""
    if not _is_valid_repo_slug(repo) or type(pr_number) is not int or pr_number < 1:
        raise LoopError("invalid_input", "Invalid repo or pr_number for GitHub API verification")
    if not isinstance(run_id, str) or not re.fullmatch(r"[0-9]{1,20}", run_id):
        raise LoopError("invalid_input", "run_id must be a numeric GitHub Actions run ID")

    gh_exe_cache: list[str] = []

    def _gh_api_get_params(api_path: str, params: dict[str, int] | None = None) -> dict[str, Any]:
        if not gh_exe_cache:
            gh_exe_cache.append(resolve_gh_executable())
        cmd = build_gh_api_command(gh_exe_cache[0], api_path, params)
        try:
            proc = subprocess.run(
                cmd,
                shell=False,
                capture_output=True,
                text=True,
                timeout=15,
                check=True,
            )
        except Exception as exc:
            raise LoopError(
                "github_api_unavailable",
                f"Failed to verify CI run via GitHub API: {type(exc).__name__}",
            ) from None
        try:
            parsed = json.loads(proc.stdout)
        except Exception:
            raise LoopError("invalid_github_evidence", "GitHub API returned non-JSON response") from None
        if not isinstance(parsed, dict):
            raise LoopError("invalid_github_evidence", "GitHub API returned unexpected payload")
        return parsed

    if api_get is not None:
        pr_obj = api_get(f"repos/{repo}/pulls/{pr_number}")
        run_obj = api_get(f"repos/{repo}/actions/runs/{run_id}")
        all_jobs, jobs_total_count = fetch_paginated_github_jobs(api_get, repo, run_id)
    else:
        pr_obj = _gh_api_get_params(f"repos/{repo}/pulls/{pr_number}")
        run_obj = _gh_api_get_params(f"repos/{repo}/actions/runs/{run_id}")
        all_jobs, jobs_total_count = fetch_paginated_github_jobs(
            lambda _ep: {},
            repo,
            run_id,
            api_get_params=_gh_api_get_params,
        )

    pull_requests: list[dict[str, Any]] = []
    for pr_ref in run_obj.get("pull_requests") or []:
        if isinstance(pr_ref, dict):
            pull_requests.append(
                {
                    "number": pr_ref.get("number"),
                    "head_sha": str((pr_ref.get("head") or {}).get("sha") or ""),
                }
            )
    return {
        "repo": str((run_obj.get("repository") or {}).get("full_name") or ""),
        "pr_head_sha": str((pr_obj.get("head") or {}).get("sha") or ""),
        "run_id": str(run_obj.get("id") or ""),
        "head_sha": str(run_obj.get("head_sha") or ""),
        "event": str(run_obj.get("event") or ""),
        "workflow_path": str(run_obj.get("path") or ""),
        "workflow_name": str(run_obj.get("name") or ""),
        "pull_requests": pull_requests,
        "status": str(run_obj.get("status") or ""),
        "conclusion": str(run_obj.get("conclusion") or ""),
        "html_url": str(run_obj.get("html_url") or ""),
        "jobs_total_count": jobs_total_count,
        "jobs": all_jobs,
    }


def _compute_ci_evidence_digest(
    *,
    task_id: str,
    repo: str,
    pr_number: int,
    exact_sha: str,
    run_id: str,
    conclusion: str,
    provenance_url: str,
    event: str = "",
    workflow_path: str = "",
) -> str:
    return _sha256_text(
        _canonical_json(
            {
                "task_id": task_id,
                "repo": repo,
                "pr_number": pr_number,
                "exact_sha": exact_sha,
                "run_id": run_id,
                "conclusion": conclusion,
                "provenance_url": provenance_url,
                "event": event,
                "workflow_path": workflow_path,
                "verified_source": "github_actions_api",
            }
        )
    )


def _assert_no_credential_fields(obj: Any, path: str = "root") -> None:
    """Recursively reject credential-bearing keys inside handoff payloads."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            key_s = str(k)
            if _FORBIDDEN_CREDENTIAL_KEY_RE.search(key_s):
                raise LoopError(
                    "handoff_credential_forbidden",
                    f"Credential-bearing key {key_s!r} is forbidden in context handoff at {path}",
                )
            _assert_no_credential_fields(v, f"{path}.{key_s}")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _assert_no_credential_fields(item, f"{path}[{idx}]")


def _compute_handoff_digest(
    *,
    handoff_id: str,
    task_id: str,
    from_agent_id: str,
    to_agent_id: str,
    exact_sha: str,
    accepted_message_ids: list[str],
    unresolved_findings: list[Any],
    dependencies: list[str],
    claim_id: str | None,
    lease_epoch: int | None,
) -> str:
    return _sha256_text(
        _canonical_json(
            {
                "handoff_id": handoff_id,
                "task_id": task_id,
                "from_agent_id": from_agent_id,
                "to_agent_id": to_agent_id,
                "exact_sha": exact_sha,
                "accepted_message_ids": accepted_message_ids,
                "unresolved_findings": unresolved_findings,
                "dependencies": dependencies,
                "claim_id": claim_id,
                "lease_epoch": lease_epoch,
            }
        )
    )


class A2AAutonomousLoop:
    """Phase 3 Autonomous Multi-Agent Router, Bounded Loop, Handoff & Approval Gate."""

    def __init__(
        self,
        coordinator: A2ACoordinator,
        *,
        github_ci_verifier: Callable[[str, int, str], dict[str, Any]] | None = None,
        allowed_ci_events: frozenset[str] = DEFAULT_ALLOWED_CI_EVENTS,
        allowed_ci_workflows: frozenset[str] = DEFAULT_ALLOWED_CI_WORKFLOWS,
    ):
        if not allowed_ci_events or not all(isinstance(e, str) and e.strip() for e in allowed_ci_events):
            raise LoopError("invalid_config", "allowed_ci_events must be a non-empty set of event names")
        if not allowed_ci_workflows or not all(isinstance(w, str) and w.strip() for w in allowed_ci_workflows):
            raise LoopError("invalid_config", "allowed_ci_workflows must be a non-empty set of workflow paths")
        self.coordinator = coordinator
        self.store = coordinator.store
        self.clock = coordinator.clock
        self._github_ci_verifier = github_ci_verifier or default_github_actions_verifier
        self._allowed_ci_events = frozenset(e.lower() for e in allowed_ci_events)
        self._allowed_ci_workflows = frozenset(allowed_ci_workflows)
        self._init_schema()

    def _init_schema(self) -> None:
        with self.store._read() as db:
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS a2a_route_proposals(
                    proposal_id TEXT PRIMARY KEY,
                    task_id TEXT NOT NULL REFERENCES a2a_tasks(task_id),
                    proposed_agent_id TEXT NOT NULL REFERENCES a2a_agents(agent_id),
                    required_capabilities_json TEXT NOT NULL,
                    repo TEXT NOT NULL,
                    branch TEXT NOT NULL,
                    paths_json TEXT NOT NULL,
                    base_sha TEXT NOT NULL,
                    status TEXT NOT NULL CHECK (status IN ('PROPOSED','CLAIMED','EXPIRED','CANCELLED','STALE')),
                    proposed_by TEXT NOT NULL,
                    claim_id TEXT,
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    claimed_at REAL
                );
                CREATE TABLE IF NOT EXISTS a2a_ci_evidence(
                    evidence_id TEXT PRIMARY KEY,
                    task_id TEXT NOT NULL REFERENCES a2a_tasks(task_id),
                    repo TEXT NOT NULL,
                    pr_number INTEGER NOT NULL,
                    exact_sha TEXT NOT NULL,
                    run_id TEXT NOT NULL,
                    conclusion TEXT NOT NULL,
                    event TEXT NOT NULL DEFAULT '',
                    workflow_path TEXT NOT NULL DEFAULT '',
                    verified_source TEXT NOT NULL DEFAULT 'github_actions_api',
                    provenance_url TEXT NOT NULL DEFAULT '',
                    evidence_sha256 TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL CHECK (status IN ('VALID','STALE')),
                    observed_at REAL NOT NULL,
                    UNIQUE(repo, pr_number, exact_sha, run_id)
                );
                CREATE TABLE IF NOT EXISTS a2a_loop_runs(
                    task_id TEXT PRIMARY KEY REFERENCES a2a_tasks(task_id),
                    stage TEXT NOT NULL CHECK (
                        stage IN (
                            'DELEGATE','IMPLEMENT','CI_EVIDENCE','REVIEW_REQUEST',
                            'REVIEW_VERDICT','REWORK','OWNER_NOTIFICATION','BLOCKED'
                        )
                    ),
                    rework_cycles INTEGER NOT NULL DEFAULT 0,
                    max_rework_cycles INTEGER NOT NULL DEFAULT 2,
                    current_sha TEXT,
                    claim_id TEXT,
                    lease_epoch INTEGER,
                    updated_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS a2a_context_handoffs(
                    handoff_id TEXT PRIMARY KEY,
                    task_id TEXT NOT NULL REFERENCES a2a_tasks(task_id),
                    from_agent_id TEXT NOT NULL REFERENCES a2a_agents(agent_id),
                    to_agent_id TEXT NOT NULL REFERENCES a2a_agents(agent_id),
                    exact_sha TEXT NOT NULL,
                    accepted_message_ids_json TEXT NOT NULL,
                    unresolved_findings_json TEXT NOT NULL,
                    dependencies_json TEXT NOT NULL,
                    claim_id TEXT,
                    lease_epoch INTEGER,
                    handoff_sha256 TEXT NOT NULL,
                    status TEXT NOT NULL CHECK (status IN ('PENDING','ACCEPTED','STALE','CANCELLED')),
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS a2a_owner_approvals(
                    approval_id TEXT PRIMARY KEY,
                    task_id TEXT NOT NULL REFERENCES a2a_tasks(task_id),
                    repo TEXT NOT NULL,
                    pr_number INTEGER NOT NULL,
                    exact_sha TEXT NOT NULL,
                    action TEXT NOT NULL CHECK (action IN ('merge_pr','deploy','production_activation')),
                    status TEXT NOT NULL CHECK (status IN ('PENDING','APPROVED','DENIED','STALE')),
                    requested_by TEXT NOT NULL,
                    resolved_by TEXT,
                    summary TEXT NOT NULL DEFAULT '',
                    reason TEXT NOT NULL DEFAULT '',
                    created_at REAL NOT NULL,
                    resolved_at REAL
                );
                """
            )
            loop_cols = {
                row[1] for row in db.execute("PRAGMA table_info(a2a_loop_runs)").fetchall()
            }
            if "claim_id" not in loop_cols:
                db.execute("ALTER TABLE a2a_loop_runs ADD COLUMN claim_id TEXT")
            if "lease_epoch" not in loop_cols:
                db.execute("ALTER TABLE a2a_loop_runs ADD COLUMN lease_epoch INTEGER")

    # ------------------------------------------------------------------
    # 1. Capability-Based Routing (Proposal -> Atomic Claim)
    # ------------------------------------------------------------------

    def propose_route(
        self,
        *,
        task_id: str,
        required_capabilities: list[str],
        repo: str,
        branch: str,
        paths: list[str],
        base_sha: str,
        proposed_by: str = "coordinator_router",
        ttl_seconds: int = DEFAULT_PROPOSAL_TTL_SECONDS,
    ) -> dict[str, Any]:
        """Select an eligible ACTIVE agent and emit a non-binding route PROPOSAL."""
        if not isinstance(required_capabilities, list) or not required_capabilities:
            raise LoopError("invalid_input", "required_capabilities must be a non-empty list")
        req_caps = set(required_capabilities)
        if not req_caps.issubset(ALLOWED_CAPABILITIES):
            raise LoopError("invalid_capability", f"Unknown capabilities: {sorted(req_caps - ALLOWED_CAPABILITIES)}")
        if not isinstance(repo, str) or not _REPO_RE.fullmatch(repo):
            raise LoopError("invalid_repo", f"Invalid repo: {repo!r}")
        if not isinstance(branch, str) or not _BRANCH_RE.fullmatch(branch):
            raise LoopError("invalid_branch", f"Invalid branch: {branch!r}")
        if not isinstance(base_sha, str) or not _SHA40_RE.fullmatch(base_sha):
            raise LoopError("invalid_sha", "base_sha must be 40-char lowercase hex")
        if not isinstance(paths, list) or not paths:
            raise LoopError("invalid_input", "paths must be a non-empty list")
        norm_paths = sorted(set(normalize_repo_path(p) for p in paths))
        if type(ttl_seconds) is not int or not 1 <= ttl_seconds <= 3600:
            raise LoopError("invalid_input", "ttl_seconds must be 1..3600")
        now = float(self.clock())

        with self.store._write() as db:
            self.coordinator._assert_not_globally_stopped(db)
            task = db.execute("SELECT * FROM a2a_tasks WHERE task_id=?", (task_id,)).fetchone()
            if task is None:
                raise LoopError("unknown_task", f"Unknown task: {task_id}")
            if task["stopped"]:
                raise LoopError("owner_stopped", f"Task {task_id} is stopped by Project Owner")
            if task["status"] in TERMINAL_TASK_STATES or float(task["expires_at"]) <= now:
                raise LoopError("task_unavailable", f"Task {task_id} is terminal or expired")
            if task["repo"] != repo:
                raise LoopError(
                    "task_repo_mismatch",
                    f"Proposal repo {repo!r} != task repo {task['repo']!r}",
                )
            if task["pr_number"] is not None:
                gh_head = db.execute(
                    "SELECT head_sha FROM a2a_github_pr_heads WHERE repo=? AND pr_number=?",
                    (task["repo"], task["pr_number"]),
                ).fetchone()
                if gh_head is None:
                    raise LoopError(
                        "missing_authoritative_pr_head",
                        f"No authoritative GitHub PR head synced for {task['repo']}#{task['pr_number']}",
                    )
                if gh_head["head_sha"] != base_sha:
                    raise LoopError("stale_sha", f"Proposal base_sha {base_sha} != current PR head {gh_head['head_sha']}")

            active_claims = db.execute(
                "SELECT * FROM a2a_claims WHERE repo=? AND status='ACTIVE' AND expires_at > ?",
                (repo, now),
            ).fetchall()
            for cl in active_claims:
                if cl["task_id"] == task_id:
                    continue
                if cl["branch"] == branch:
                    raise LoopError("claim_conflict", f"Branch {branch!r} is already claimed by {cl['agent_id']!r}")
                for p_new in norm_paths:
                    for p_old in json.loads(cl["paths_json"]):
                        if paths_overlap(p_new, p_old):
                            raise LoopError(
                                "claim_conflict",
                                f"Path {p_new!r} overlaps active claim {p_old!r} held by {cl['agent_id']!r}",
                            )

            agents = db.execute(
                "SELECT agent_id, capabilities_json FROM a2a_agents WHERE status='ACTIVE' ORDER BY agent_id ASC"
            ).fetchall()
            candidates: list[tuple[int, str]] = []
            for a in agents:
                caps = set(json.loads(a["capabilities_json"]))
                if not req_caps.issubset(caps):
                    continue
                workload = db.execute(
                    """
                    SELECT COUNT(*) FROM a2a_tasks
                    WHERE assignee_agent_id=? AND stopped=0
                      AND status NOT IN ('COMPLETED','CANCELLED','EXPIRED','FAILED')
                    """,
                    (a["agent_id"],),
                ).fetchone()[0]
                candidates.append((int(workload), a["agent_id"]))

            if not candidates:
                raise LoopError("no_eligible_agent", f"No ACTIVE agent satisfies capabilities {sorted(req_caps)}")

            candidates.sort(key=lambda item: (item[0], item[1]))
            selected_agent = candidates[0][1]

            proposal_id = str(uuid.uuid4())
            db.execute(
                """
                INSERT INTO a2a_route_proposals(
                    proposal_id, task_id, proposed_agent_id, required_capabilities_json,
                    repo, branch, paths_json, base_sha, status, proposed_by,
                    created_at, expires_at
                ) VALUES (?,?,?,?,?,?,?,?,'PROPOSED',?,?,?)
                """,
                (
                    proposal_id,
                    task_id,
                    selected_agent,
                    _canonical_json(sorted(req_caps)),
                    repo,
                    branch,
                    _canonical_json(norm_paths),
                    base_sha,
                    proposed_by,
                    now,
                    now + ttl_seconds,
                ),
            )
            self.coordinator._audit(
                db,
                event_type="route_proposed",
                actor_id=proposed_by,
                task_id=task_id,
                correlation_id=task["correlation_id"],
                exact_sha=base_sha,
                resulting_state="PROPOSED",
                reason_code=f"proposal={proposal_id};agent={selected_agent}",
            )
            row = db.execute("SELECT * FROM a2a_route_proposals WHERE proposal_id=?", (proposal_id,)).fetchone()
            return self._proposal_dict(row)

    def claim_route_proposal(
        self,
        *,
        proposal_id: str,
        sender_attestation: str,
        lease_seconds: int = DEFAULT_CLAIM_LEASE_SECONDS,
    ) -> dict[str, Any]:
        """Atomically claim a PROPOSED route after verifying exact PR head SHA & conflict-free scope."""
        now = float(self.clock())
        deferred_err: LoopError | None = None
        result_dict: dict[str, Any] | None = None

        with self.store._write() as db:
            self.coordinator._assert_not_globally_stopped(db)
            verified_agent_id, _transport_id = self.coordinator._verify_transport_sender(db, sender_attestation)
            prop = db.execute("SELECT * FROM a2a_route_proposals WHERE proposal_id=?", (proposal_id,)).fetchone()
            if prop is None:
                raise LoopError("unknown_proposal", f"Unknown route proposal: {proposal_id}")
            if prop["status"] != "PROPOSED":
                raise LoopError("proposal_unavailable", f"Proposal {proposal_id} is {prop['status']}")
            if float(prop["expires_at"]) <= now:
                db.execute("UPDATE a2a_route_proposals SET status='EXPIRED' WHERE proposal_id=?", (proposal_id,))
                deferred_err = LoopError("proposal_expired", f"Route proposal {proposal_id} has expired")
            elif prop["proposed_agent_id"] != verified_agent_id:
                raise LoopError(
                    "proposal_agent_mismatch",
                    f"Proposal {proposal_id} is for {prop['proposed_agent_id']!r}, not {verified_agent_id!r}",
                )
            else:
                task = db.execute("SELECT * FROM a2a_tasks WHERE task_id=?", (prop["task_id"],)).fetchone()
                if task is None or task["stopped"] or task["status"] in TERMINAL_TASK_STATES or float(task["expires_at"]) <= now:
                    raise LoopError("task_unavailable", f"Task {prop['task_id']} cannot be claimed")
                if prop["repo"] != task["repo"]:
                    raise LoopError(
                        "task_repo_mismatch",
                        f"Proposal repo {prop['repo']!r} != task repo {task['repo']!r}",
                    )

                # P1-2 Review #6570368721: Fail closed when authoritative PR head is missing or moved
                if task["pr_number"] is not None:
                    gh_head = db.execute(
                        "SELECT head_sha FROM a2a_github_pr_heads WHERE repo=? AND pr_number=?",
                        (task["repo"], task["pr_number"]),
                    ).fetchone()
                    if gh_head is None:
                        raise LoopError(
                            "missing_authoritative_pr_head",
                            f"No authoritative GitHub PR head synced for {task['repo']}#{task['pr_number']}",
                        )
                    if gh_head["head_sha"] != prop["base_sha"]:
                        db.execute("UPDATE a2a_route_proposals SET status='STALE' WHERE proposal_id=?", (proposal_id,))
                        deferred_err = LoopError(
                            "stale_sha",
                            f"Route proposal {proposal_id} base_sha {prop['base_sha']} is stale vs {gh_head['head_sha']}",
                        )

                if deferred_err is None:
                    norm_paths = json.loads(prop["paths_json"])
                    active_claims = db.execute(
                        "SELECT * FROM a2a_claims WHERE repo=? AND status='ACTIVE' AND expires_at > ?",
                        (prop["repo"], now),
                    ).fetchall()
                    for other in active_claims:
                        if other["agent_id"] == verified_agent_id and other["task_id"] == prop["task_id"]:
                            continue
                        if other["branch"] == prop["branch"]:
                            raise LoopError("claim_conflict", f"Branch {prop['branch']!r} already claimed by {other['agent_id']!r}")
                        for p_new in norm_paths:
                            for p_old in json.loads(other["paths_json"]):
                                if paths_overlap(p_new, p_old):
                                    raise LoopError("claim_conflict", f"Path {p_new!r} overlaps {p_old!r}")

                    claim_id = str(uuid.uuid4())
                    db.execute(
                        """
                        INSERT INTO a2a_claims(
                            claim_id, task_id, agent_id, repo, branch, paths_json,
                            base_sha, last_observed_sha, lease_epoch, acquired_at, expires_at, status
                        ) VALUES (?,?,?,?,?,?,?,?,1,?,?,'ACTIVE')
                        """,
                        (
                            claim_id,
                            prop["task_id"],
                            verified_agent_id,
                            prop["repo"],
                            prop["branch"],
                            prop["paths_json"],
                            prop["base_sha"],
                            prop["base_sha"],
                            now,
                            now + lease_seconds,
                        ),
                    )
                    db.execute(
                        """
                        INSERT INTO a2a_task_participants(
                            task_id, agent_id, role, status, added_by, added_at, updated_at
                        ) VALUES (?,?,'ASSIGNEE','ACTIVE',?,?,?)
                        ON CONFLICT(task_id, agent_id) DO UPDATE SET
                            status='ACTIVE',
                            updated_at=excluded.updated_at
                        """,
                        (prop["task_id"], verified_agent_id, prop["proposed_by"], now, now),
                    )
                    db.execute(
                        "UPDATE a2a_tasks SET assignee_agent_id=?, status='CLAIMED', updated_at=? WHERE task_id=?",
                        (verified_agent_id, now, prop["task_id"]),
                    )
                    db.execute(
                        "UPDATE a2a_route_proposals SET status='CLAIMED', claim_id=?, claimed_at=? WHERE proposal_id=?",
                        (claim_id, now, proposal_id),
                    )
                    self.coordinator._audit(
                        db,
                        event_type="route_claimed",
                        actor_id=verified_agent_id,
                        task_id=prop["task_id"],
                        correlation_id=task["correlation_id"],
                        prior_state=task["status"],
                        resulting_state="CLAIMED",
                        exact_sha=prop["base_sha"],
                        reason_code=f"proposal={proposal_id};claim={claim_id}",
                    )
                    updated = db.execute("SELECT * FROM a2a_route_proposals WHERE proposal_id=?", (proposal_id,)).fetchone()
                    result_dict = self._proposal_dict(updated)
        if deferred_err is not None:
            raise deferred_err
        assert result_dict is not None
        return result_dict

    @staticmethod
    def _proposal_dict(row) -> dict[str, Any]:
        return {
            "proposal_id": row["proposal_id"],
            "task_id": row["task_id"],
            "proposed_agent_id": row["proposed_agent_id"],
            "required_capabilities": json.loads(row["required_capabilities_json"]),
            "repo": row["repo"],
            "branch": row["branch"],
            "paths": json.loads(row["paths_json"]),
            "base_sha": row["base_sha"],
            "status": row["status"],
            "claim_id": row["claim_id"],
            "created_at": _utc_iso(row["created_at"]),
            "expires_at": _utc_iso(row["expires_at"]),
        }

    # ------------------------------------------------------------------
    # 2. Authoritative GitHub Actions CI Evidence & Exact-SHA Invalidation
    # ------------------------------------------------------------------

    def sync_pr_head_and_invalidate(
        self,
        *,
        event_key: str,
        repo: str,
        pr_number: int,
        head_sha: str,
        ci_conclusion: str | None = None,
        changed_paths: list[str] = (),
    ) -> dict[str, Any]:
        """Sync authoritative GitHub PR head SHA and invalidate stale CI/proposals/handoffs/approvals."""
        sync_res = self.coordinator.record_github_snapshot(
            event_key=event_key,
            repo=repo,
            pr_number=pr_number,
            event_type="phase3_head_sync",
            head_sha=head_sha,
            ci_conclusion=ci_conclusion,
            changed_paths=changed_paths,
        )
        now = float(self.clock())
        with self.store._write() as db:
            stale_ci = db.execute(
                "UPDATE a2a_ci_evidence SET status='STALE' WHERE repo=? AND pr_number=? AND exact_sha != ? AND status='VALID'",
                (repo, pr_number, head_sha),
            ).rowcount
            stale_approvals = db.execute(
                "UPDATE a2a_owner_approvals SET status='STALE' WHERE repo=? AND pr_number=? AND exact_sha != ? AND status IN ('PENDING','APPROVED')",
                (repo, pr_number, head_sha),
            ).rowcount
            stale_proposals = db.execute(
                """
                UPDATE a2a_route_proposals SET status='STALE'
                WHERE base_sha != ? AND status='PROPOSED'
                  AND task_id IN (SELECT task_id FROM a2a_tasks WHERE repo=? AND pr_number=?)
                """,
                (head_sha, repo, pr_number),
            ).rowcount
            stale_handoffs = db.execute(
                """
                UPDATE a2a_context_handoffs SET status='STALE', updated_at=?
                WHERE exact_sha != ? AND status='PENDING'
                  AND task_id IN (SELECT task_id FROM a2a_tasks WHERE repo=? AND pr_number=?)
                """,
                (now, head_sha, repo, pr_number),
            ).rowcount
        return {
            "sync": sync_res,
            "stale_ci_marked": stale_ci,
            "stale_approvals_marked": stale_approvals,
            "stale_proposals_marked": stale_proposals,
            "stale_handoffs_marked": stale_handoffs,
        }

    def verify_and_record_ci_evidence(
        self,
        *,
        task_id: str,
        repo: str,
        pr_number: int,
        exact_sha: str,
        run_id: str,
    ) -> dict[str, Any]:
        """Verify CI run provenance & ALL paginated jobs via authenticated GitHub Actions API.

        P1-1 Review #6570368721:
        - Binds `task_id` to `(repo, pr_number)` fail-closed.
        - Verifies returned `run_id`, `repo`, triggering `event` (allowlist), `workflow_path`
          (allowlist), PR association (`pull_requests` contains `pr_number` + matching head SHA),
          `run.head_sha == pr_head_sha == exact_sha`, `status == 'completed'`, `conclusion == 'success'`,
          and complete paginated jobs (`jobs_total_count == len(jobs)` with every job completed+success).
        - Stores tamper-evident `evidence_sha256` bound to task/repo/PR/SHA/run/event/workflow.
        """
        if not isinstance(repo, str) or not _REPO_RE.fullmatch(repo):
            raise LoopError("invalid_repo", f"Invalid repo: {repo!r}")
        if type(pr_number) is not int or pr_number < 1:
            raise LoopError("invalid_input", "pr_number must be a positive integer")
        if not isinstance(exact_sha, str) or not _SHA40_RE.fullmatch(exact_sha):
            raise LoopError("invalid_sha", "exact_sha must be 40-char lowercase hex")
        if not isinstance(run_id, str) or not run_id.strip():
            raise LoopError("invalid_input", "run_id must be non-empty")

        # Pre-check task binding before calling external GitHub API
        with self.store._serialized_read() as rdb:
            pre_task = rdb.execute("SELECT * FROM a2a_tasks WHERE task_id=?", (task_id,)).fetchone()
            if pre_task is None or pre_task["stopped"] or pre_task["status"] in TERMINAL_TASK_STATES:
                raise LoopError("task_unavailable", f"Task unavailable: {task_id}")
            if pre_task["pr_number"] is None:
                raise LoopError("missing_pr_binding", f"Task {task_id} is not bound to a PR")
            if pre_task["repo"] != repo or int(pre_task["pr_number"]) != pr_number:
                raise LoopError(
                    "task_pr_mismatch",
                    f"Task {task_id} is bound to {pre_task['repo']}#{pre_task['pr_number']}, not {repo}#{pr_number}",
                )

        # Authoritative external verification (never caller-supplied conclusion!)
        verified = self._github_ci_verifier(repo, pr_number, run_id)
        if not isinstance(verified, dict):
            raise LoopError("invalid_github_evidence", "GitHub CI verifier returned invalid payload")
        api_run_id = str(verified.get("run_id") or "")
        if api_run_id != run_id:
            raise LoopError("ci_run_id_mismatch", f"Returned run_id {api_run_id!r} != requested {run_id!r}")
        api_repo = str(verified.get("repo") or "")
        if api_repo.lower() != repo.lower():
            raise LoopError("ci_repo_mismatch", f"Returned repo {api_repo!r} != expected {repo!r}")
        api_event = str(verified.get("event") or "").lower()
        if api_event not in self._allowed_ci_events:
            raise LoopError("ci_event_not_allowed", f"Workflow event {api_event!r} is not in allowlist")
        api_workflow_path = str(verified.get("workflow_path") or "")
        if api_workflow_path not in self._allowed_ci_workflows:
            raise LoopError("ci_workflow_not_allowed", f"Workflow path {api_workflow_path!r} is not in allowlist")

        # P1-1 Review #6570484784: Every matching PR association entry must include a
        # non-empty head_sha exactly equal to exact_sha (never fail open on missing SHA).
        pull_requests = verified.get("pull_requests")
        matching_pr_refs = [
            pr_ref
            for pr_ref in (pull_requests if isinstance(pull_requests, list) else [])
            if isinstance(pr_ref, dict)
            and type(pr_ref.get("number")) is int
            and pr_ref.get("number") == pr_number
        ]
        if not matching_pr_refs or any(
            not isinstance(pr_ref.get("head_sha"), str)
            or not pr_ref.get("head_sha").strip()
            or pr_ref.get("head_sha") != exact_sha
            for pr_ref in matching_pr_refs
        ):
            raise LoopError(
                "ci_pr_association_mismatch",
                f"GitHub Actions run {run_id} is not associated with {repo}#{pr_number}@{exact_sha[:12]}",
            )

        api_pr_sha = str(verified.get("pr_head_sha") or "")
        api_run_sha = str(verified.get("head_sha") or "")
        api_status = str(verified.get("status") or "").lower()
        api_conclusion = str(verified.get("conclusion") or "").lower()
        provenance_url = str(verified.get("html_url") or f"https://github.com/{repo}/actions/runs/{run_id}")
        jobs = verified.get("jobs")
        if api_pr_sha != exact_sha or api_run_sha != exact_sha:
            raise LoopError(
                "stale_sha",
                f"GitHub Actions run {run_id} SHA ({api_run_sha[:12]}) / PR head ({api_pr_sha[:12]}) != {exact_sha[:12]}",
            )
        if not isinstance(jobs, list) or len(jobs) == 0:
            raise LoopError("ci_jobs_incomplete", f"GitHub Actions run {run_id} returned no jobs")
        total_jobs = verified.get("jobs_total_count")
        if type(total_jobs) is not int or total_jobs != len(jobs):
            raise LoopError(
                "ci_jobs_incomplete",
                f"GitHub Actions run {run_id} jobs count mismatch ({len(jobs)} != {total_jobs})",
            )
        # P1-1 Review #6570484784: Require every job to provide non-empty status and conclusion.
        for j in jobs:
            if not isinstance(j, dict):
                raise LoopError("ci_jobs_incomplete", f"GitHub Actions run {run_id} contains non-object job entry")
            j_status = j.get("status")
            j_conclusion = j.get("conclusion")
            if not isinstance(j_status, str) or not j_status.strip():
                raise LoopError(
                    "ci_jobs_incomplete",
                    f"GitHub Actions run {run_id} job {j.get('name')!r} missing required status",
                )
            if not isinstance(j_conclusion, str) or not j_conclusion.strip():
                raise LoopError(
                    "ci_jobs_incomplete",
                    f"GitHub Actions run {run_id} job {j.get('name')!r} missing required conclusion",
                )
        all_jobs_ok = (
            api_status == "completed"
            and api_conclusion == "success"
            and all(
                j["status"].strip().lower() == "completed"
                and j["conclusion"].strip().lower() == "success"
                for j in jobs
            )
        )
        effective_conclusion = "success" if all_jobs_ok else (api_conclusion or api_status or "failure")
        if not all_jobs_ok and effective_conclusion == "success":
            effective_conclusion = "job_failure"
        digest = _compute_ci_evidence_digest(
            task_id=task_id,
            repo=repo,
            pr_number=pr_number,
            exact_sha=exact_sha,
            run_id=run_id,
            conclusion=effective_conclusion,
            provenance_url=provenance_url,
            event=api_event,
            workflow_path=api_workflow_path,
        )

        now = float(self.clock())
        deferred_err: LoopError | None = None
        out: dict[str, Any] | None = None

        with self.store._write() as db:
            self.coordinator._assert_not_globally_stopped(db)
            task = db.execute("SELECT * FROM a2a_tasks WHERE task_id=?", (task_id,)).fetchone()
            if task is None or task["stopped"] or task["status"] in TERMINAL_TASK_STATES:
                raise LoopError("task_unavailable", f"Task unavailable: {task_id}")
            if task["pr_number"] is None or task["repo"] != repo or int(task["pr_number"]) != pr_number:
                raise LoopError(
                    "task_pr_mismatch",
                    f"Task {task_id} is not bound to {repo}#{pr_number}",
                )
            gh_head = db.execute(
                "SELECT head_sha FROM a2a_github_pr_heads WHERE repo=? AND pr_number=?",
                (repo, pr_number),
            ).fetchone()
            if gh_head is None:
                raise LoopError("missing_authoritative_pr_head", f"No synced GitHub PR head for {repo}#{pr_number}")
            if gh_head["head_sha"] != exact_sha:
                raise LoopError(
                    "stale_sha",
                    f"CI evidence SHA {exact_sha} != authoritative PR head {gh_head['head_sha']}",
                )

            ev_id = str(uuid.uuid4())
            db.execute(
                """
                INSERT INTO a2a_ci_evidence(
                    evidence_id, task_id, repo, pr_number, exact_sha, run_id, conclusion,
                    event, workflow_path, verified_source, provenance_url, evidence_sha256,
                    status, observed_at
                ) VALUES (?,?,?,?,?,?,?,?,?,'github_actions_api',?,?,'VALID',?)
                ON CONFLICT(repo, pr_number, exact_sha, run_id) DO UPDATE SET
                    task_id=excluded.task_id,
                    conclusion=excluded.conclusion,
                    event=excluded.event,
                    workflow_path=excluded.workflow_path,
                    provenance_url=excluded.provenance_url,
                    evidence_sha256=excluded.evidence_sha256,
                    status='VALID',
                    observed_at=excluded.observed_at
                """,
                (
                    ev_id,
                    task_id,
                    repo,
                    pr_number,
                    exact_sha,
                    run_id,
                    effective_conclusion,
                    api_event,
                    api_workflow_path,
                    provenance_url,
                    digest,
                    now,
                ),
            )
            if not all_jobs_ok:
                db.execute("UPDATE a2a_tasks SET status='BLOCKED', updated_at=? WHERE task_id=?", (now, task_id))
                db.execute(
                    "UPDATE a2a_loop_runs SET stage='BLOCKED', updated_at=? WHERE task_id=?",
                    (now, task_id),
                )
                self.coordinator._audit(
                    db,
                    event_type="loop_stopped_ci_failed",
                    actor_id="github_actions_api",
                    task_id=task_id,
                    correlation_id=task["correlation_id"],
                    prior_state=task["status"],
                    resulting_state="BLOCKED",
                    exact_sha=exact_sha,
                    reason_code=f"run={run_id};conclusion={effective_conclusion}",
                )
                deferred_err = LoopError("ci_failed", f"Verified CI run {run_id} did not pass ({effective_conclusion}); task moved to BLOCKED")
            else:
                self.coordinator._audit(
                    db,
                    event_type="ci_evidence_verified",
                    actor_id="github_actions_api",
                    task_id=task_id,
                    correlation_id=task["correlation_id"],
                    exact_sha=exact_sha,
                    reason_code=f"run={run_id};jobs={len(jobs)};workflow={api_workflow_path};conclusion=success",
                )
                out = {
                    "evidence_id": ev_id,
                    "task_id": task_id,
                    "repo": repo,
                    "pr_number": pr_number,
                    "exact_sha": exact_sha,
                    "run_id": run_id,
                    "conclusion": "success",
                    "event": api_event,
                    "workflow_path": api_workflow_path,
                    "verified_source": "github_actions_api",
                    "provenance_url": provenance_url,
                    "evidence_sha256": digest,
                    "status": "VALID",
                }
        if deferred_err is not None:
            raise deferred_err
        assert out is not None
        return out

    # ------------------------------------------------------------------
    # 3. Bounded Autonomous Loop Controller (Enforces Lifecycle & Rework Budget)
    # ------------------------------------------------------------------

    def _assert_authoritative_pr_head(self, db, *, task, exact_sha: str) -> None:
        """Fail closed when PR-bound task lacks an authoritative PR head or SHA mismatches."""
        if task["pr_number"] is not None:
            gh_head = db.execute(
                "SELECT head_sha FROM a2a_github_pr_heads WHERE repo=? AND pr_number=?",
                (task["repo"], task["pr_number"]),
            ).fetchone()
            if gh_head is None:
                raise LoopError(
                    "missing_authoritative_pr_head",
                    f"No authoritative GitHub PR head synced for {task['repo']}#{task['pr_number']}",
                )
            if gh_head["head_sha"] != exact_sha:
                raise LoopError(
                    "stale_sha",
                    f"Loop SHA {exact_sha} != authoritative PR head {gh_head['head_sha']}",
                )
        elif task["exact_sha"] and task["exact_sha"] != exact_sha:
            raise LoopError("stale_sha", f"Loop SHA {exact_sha} != task exact_sha {task['exact_sha']}")

    def _resolve_and_verify_claim(
        self,
        db,
        *,
        task,
        exact_sha: str,
        now: float,
        claim_id: str | None = None,
        expected_epoch: int | None = None,
    ):
        """Verify an active unexpired claim bound to task.repo, exact_sha, and fencing epoch."""
        task_id = task["task_id"]
        if expected_epoch is not None and (type(expected_epoch) is not int or expected_epoch < 1):
            raise LoopError("stale_epoch", f"Invalid expected_epoch: {expected_epoch!r}")
        if claim_id is not None:
            cl = db.execute("SELECT * FROM a2a_claims WHERE claim_id=?", (claim_id,)).fetchone()
            if cl is None:
                raise LoopError("unknown_claim", f"Unknown claim: {claim_id}")
            if cl["task_id"] != task_id:
                raise LoopError("claim_mismatch", f"Claim {claim_id} belongs to task {cl['task_id']}, not {task_id}")
            if cl["status"] != "ACTIVE":
                raise LoopError("claim_inactive", f"Claim {claim_id} is {cl['status']}, not ACTIVE")
            if float(cl["expires_at"]) <= now:
                raise LoopError("missing_active_claim", f"Claim {claim_id} has expired")
            if cl["repo"] != task["repo"]:
                raise LoopError("claim_repo_mismatch", f"Claim repo {cl['repo']!r} != task repo {task['repo']!r}")
            if cl["base_sha"] != exact_sha or cl["last_observed_sha"] != exact_sha:
                raise LoopError(
                    "stale_claim_sha",
                    f"Claim {claim_id} is bound to SHA {cl['base_sha'][:12]} (observed {cl['last_observed_sha'][:12]}), not {exact_sha[:12]}",
                )
            if expected_epoch is not None and int(cl["lease_epoch"]) != expected_epoch:
                raise LoopError(
                    "stale_epoch",
                    f"Claim {claim_id} fencing epoch mismatch: expected {expected_epoch}, live {cl['lease_epoch']}",
                )
            agent = db.execute("SELECT status FROM a2a_agents WHERE agent_id=?", (cl["agent_id"],)).fetchone()
            if agent is None or agent["status"] != "ACTIVE":
                raise LoopError("claim_holder_unauthorized", f"Claim holder {cl['agent_id']!r} is not ACTIVE")
            try:
                self.coordinator._assert_task_participant(
                    db, task_id=task_id, agent_id=cl["agent_id"], role_label="claim_holder"
                )
            except CoordinatorError as exc:
                raise LoopError("claim_holder_unauthorized", str(exc)) from None
            return cl

        claims = db.execute(
            "SELECT * FROM a2a_claims WHERE task_id=? AND status='ACTIVE' AND expires_at > ? ORDER BY acquired_at DESC, lease_epoch DESC",
            (task_id, now),
        ).fetchall()
        if not claims:
            raise LoopError("missing_active_claim", f"Task {task_id} requires an active non-expired claim")
        repo_matched = [c for c in claims if c["repo"] == task["repo"]]
        if not repo_matched:
            raise LoopError("claim_repo_mismatch", f"No active claim on task {task_id} matches repo {task['repo']!r}")
        sha_matched = [
            c for c in repo_matched if c["base_sha"] == exact_sha and c["last_observed_sha"] == exact_sha
        ]
        if not sha_matched:
            raise LoopError(
                "stale_claim_sha",
                f"No active claim on task {task_id} is bound to exact SHA {exact_sha[:12]}",
            )
        for cl in sha_matched:
            if expected_epoch is not None and int(cl["lease_epoch"]) != expected_epoch:
                continue
            agent = db.execute("SELECT status FROM a2a_agents WHERE agent_id=?", (cl["agent_id"],)).fetchone()
            if agent is None or agent["status"] != "ACTIVE":
                continue
            try:
                self.coordinator._assert_task_participant(
                    db, task_id=task_id, agent_id=cl["agent_id"], role_label="claim_holder"
                )
            except CoordinatorError:
                continue
            return cl
        if expected_epoch is not None:
            raise LoopError("stale_epoch", f"No active claim on task {task_id} matches fencing epoch {expected_epoch}")
        raise LoopError(
            "claim_holder_unauthorized",
            f"No active claim on task {task_id} is held by an ACTIVE authorized participant",
        )

    def _assert_verified_ci_row(self, db, *, task_id: str, repo: str, pr_number: int, exact_sha: str) -> None:
        ci_row = db.execute(
            """
            SELECT * FROM a2a_ci_evidence
            WHERE task_id=? AND repo=? AND pr_number=? AND exact_sha=? AND status='VALID'
              AND verified_source='github_actions_api' AND lower(conclusion)='success'
            ORDER BY observed_at DESC LIMIT 1
            """,
            (task_id, repo, pr_number, exact_sha),
        ).fetchone()
        if ci_row is None:
            raise LoopError(
                "missing_ci_evidence",
                f"Verified green CI evidence required for {repo}#{pr_number}@{exact_sha[:12]}",
            )
        expected_ci_digest = _compute_ci_evidence_digest(
            task_id=ci_row["task_id"],
            repo=ci_row["repo"],
            pr_number=ci_row["pr_number"],
            exact_sha=ci_row["exact_sha"],
            run_id=ci_row["run_id"],
            conclusion=ci_row["conclusion"],
            provenance_url=ci_row["provenance_url"],
            event=ci_row["event"],
            workflow_path=ci_row["workflow_path"],
        )
        if ci_row["evidence_sha256"] != expected_ci_digest:
            raise LoopError("ci_evidence_tampered", "Stored CI evidence integrity digest mismatch")

    def start_loop(
        self,
        *,
        task_id: str,
        exact_sha: str,
        max_rework_cycles: int = DEFAULT_MAX_REWORK_CYCLES,
        claim_id: str | None = None,
        expected_epoch: int | None = None,
    ) -> dict[str, Any]:
        """Initialize durable bounded autonomous loop state at DELEGATE (fail-closed on PR head & claim)."""
        if not isinstance(exact_sha, str) or not _SHA40_RE.fullmatch(exact_sha):
            raise LoopError("invalid_sha", "exact_sha must be 40-char lowercase hex")
        if type(max_rework_cycles) is not int or not 0 <= max_rework_cycles <= 5:
            raise LoopError("invalid_input", "max_rework_cycles must be 0..5")
        now = float(self.clock())
        with self.store._write() as db:
            self.coordinator._assert_not_globally_stopped(db)
            task = db.execute("SELECT * FROM a2a_tasks WHERE task_id=?", (task_id,)).fetchone()
            if task is None or task["stopped"] or task["status"] in TERMINAL_TASK_STATES or float(task["expires_at"]) <= now:
                raise LoopError("task_unavailable", f"Task unavailable: {task_id}")
            self._assert_authoritative_pr_head(db, task=task, exact_sha=exact_sha)
            existing = db.execute("SELECT * FROM a2a_loop_runs WHERE task_id=?", (task_id,)).fetchone()
            if existing is not None:
                raise LoopError("loop_already_exists", f"Autonomous loop already started for task {task_id}")
            cl = self._resolve_and_verify_claim(
                db,
                task=task,
                exact_sha=exact_sha,
                now=now,
                claim_id=claim_id,
                expected_epoch=expected_epoch,
            )
            db.execute(
                """
                INSERT INTO a2a_loop_runs(
                    task_id, stage, rework_cycles, max_rework_cycles, current_sha,
                    claim_id, lease_epoch, updated_at
                ) VALUES (?,'DELEGATE',0,?,?,?,?,?)
                """,
                (task_id, max_rework_cycles, exact_sha, cl["claim_id"], int(cl["lease_epoch"]), now),
            )
            self.coordinator._audit(
                db,
                event_type="loop_started",
                actor_id=cl["agent_id"],
                task_id=task_id,
                correlation_id=task["correlation_id"],
                resulting_state="DELEGATE",
                exact_sha=exact_sha,
                reason_code=f"claim={cl['claim_id']};epoch={cl['lease_epoch']}",
            )
            row = db.execute("SELECT * FROM a2a_loop_runs WHERE task_id=?", (task_id,)).fetchone()
            return dict(row)

    def rebind_loop_claim(
        self,
        *,
        task_id: str,
        exact_sha: str,
        claim_id: str,
        expected_epoch: int,
        actor_id: str = "loop_controller",
    ) -> dict[str, Any]:
        """Explicitly advance a loop's bound fencing epoch after a legitimate lease renewal."""
        if not isinstance(exact_sha, str) or not _SHA40_RE.fullmatch(exact_sha):
            raise LoopError("invalid_sha", "exact_sha must be 40-char lowercase hex")
        if type(expected_epoch) is not int or expected_epoch < 1:
            raise LoopError("stale_epoch", f"Invalid expected_epoch: {expected_epoch!r}")
        now = float(self.clock())
        with self.store._write() as db:
            self.coordinator._assert_not_globally_stopped(db)
            task = db.execute("SELECT * FROM a2a_tasks WHERE task_id=?", (task_id,)).fetchone()
            if task is None or task["stopped"] or task["status"] in TERMINAL_TASK_STATES or float(task["expires_at"]) <= now:
                raise LoopError("task_unavailable", f"Task unavailable: {task_id}")
            loop_row = db.execute("SELECT * FROM a2a_loop_runs WHERE task_id=?", (task_id,)).fetchone()
            if loop_row is None:
                raise LoopError("unknown_loop", f"No autonomous loop started for task {task_id}")
            if loop_row["stage"] in ("OWNER_NOTIFICATION", "BLOCKED"):
                raise LoopError("loop_terminal", f"Cannot rebind claim for loop in stage {loop_row['stage']}")
            self._assert_authoritative_pr_head(db, task=task, exact_sha=exact_sha)
            if loop_row["current_sha"] != exact_sha:
                raise LoopError(
                    "stale_sha",
                    f"Loop SHA {exact_sha} != bound loop SHA {loop_row['current_sha']}; use REWORK->IMPLEMENT with a fresh claim",
                )
            cl = self._resolve_and_verify_claim(
                db,
                task=task,
                exact_sha=exact_sha,
                now=now,
                claim_id=claim_id,
                expected_epoch=expected_epoch,
            )
            prior_epoch = int(loop_row["lease_epoch"] or 0)
            if claim_id == loop_row["claim_id"] and int(cl["lease_epoch"]) <= prior_epoch:
                raise LoopError(
                    "stale_epoch",
                    f"Rebind epoch {cl['lease_epoch']} must exceed bound epoch {prior_epoch}",
                )
            db.execute(
                "UPDATE a2a_loop_runs SET claim_id=?, lease_epoch=?, updated_at=? WHERE task_id=?",
                (cl["claim_id"], int(cl["lease_epoch"]), now, task_id),
            )
            self.coordinator._audit(
                db,
                event_type="loop_claim_rebound",
                actor_id=actor_id,
                task_id=task_id,
                correlation_id=task["correlation_id"],
                prior_state=f"claim={loop_row['claim_id']};epoch={prior_epoch}",
                resulting_state=f"claim={cl['claim_id']};epoch={cl['lease_epoch']}",
                exact_sha=exact_sha,
                reason_code=f"stage={loop_row['stage']}",
            )
            updated = db.execute("SELECT * FROM a2a_loop_runs WHERE task_id=?", (task_id,)).fetchone()
            return dict(updated)

    def get_loop_state(self, task_id: str) -> dict[str, Any]:
        with self.store._serialized_read() as db:
            row = db.execute("SELECT * FROM a2a_loop_runs WHERE task_id=?", (task_id,)).fetchone()
            if row is None:
                raise LoopError("unknown_loop", f"No autonomous loop started for task {task_id}")
            return dict(row)

    def advance_loop_stage(
        self,
        *,
        task_id: str,
        target_stage: str,
        exact_sha: str,
        actor_id: str = "loop_controller",
        claim_id: str | None = None,
        expected_epoch: int | None = None,
    ) -> dict[str, Any]:
        """Advance the bounded autonomous loop enforcing contract lifecycle, exact SHA,
        bound claim/fencing epoch, verified CI evidence, independent review verdict, and `max_rework_cycles`."""
        if target_stage not in LOOP_STAGES:
            raise LoopError("invalid_loop_stage", f"Unknown loop stage: {target_stage!r}")
        if not isinstance(exact_sha, str) or not _SHA40_RE.fullmatch(exact_sha):
            raise LoopError("invalid_sha", "exact_sha must be 40-char lowercase hex")
        now = float(self.clock())
        deferred_err: LoopError | None = None
        result_dict: dict[str, Any] | None = None

        with self.store._write() as db:
            self.coordinator._assert_not_globally_stopped(db)
            task = db.execute("SELECT * FROM a2a_tasks WHERE task_id=?", (task_id,)).fetchone()
            if task is None:
                raise LoopError("unknown_task", f"Unknown task: {task_id}")
            if task["stopped"]:
                raise LoopError("owner_stopped", f"Task {task_id} stopped by Project Owner")
            if task["status"] in TERMINAL_TASK_STATES or float(task["expires_at"]) <= now:
                raise LoopError("task_unavailable", f"Task {task_id} is terminal or expired")

            loop_row = db.execute("SELECT * FROM a2a_loop_runs WHERE task_id=?", (task_id,)).fetchone()
            if loop_row is None:
                raise LoopError("unknown_loop", f"No autonomous loop started for task {task_id}")
            cur_stage = loop_row["stage"]
            if target_stage not in ALLOWED_LOOP_TRANSITIONS[cur_stage]:
                raise LoopError(
                    "invalid_loop_transition",
                    f"Loop transition {cur_stage} -> {target_stage} is not allowed",
                )
            bound_claim_id = loop_row["claim_id"]
            bound_epoch = loop_row["lease_epoch"]
            if not bound_claim_id or bound_epoch is None:
                raise LoopError(
                    "missing_bound_claim",
                    f"Loop {task_id} has no bound claim/fencing epoch",
                )

            # P1-3 Review #6570484784: Fail closed on missing/mismatched authoritative PR head
            # and enforce bound claim_id, repo, base_sha/last_observed_sha, and fencing lease_epoch
            # on EVERY transition. After PR head movement, require a fresh claim on REWORK->IMPLEMENT.
            self._assert_authoritative_pr_head(db, task=task, exact_sha=exact_sha)
            is_sha_rollover = (
                cur_stage == "REWORK"
                and target_stage == "IMPLEMENT"
                and exact_sha != loop_row["current_sha"]
            )
            if exact_sha != loop_row["current_sha"] and not is_sha_rollover:
                raise LoopError(
                    "stale_sha",
                    f"Loop SHA {exact_sha} != bound loop SHA {loop_row['current_sha']}",
                )
            if is_sha_rollover:
                cl = self._resolve_and_verify_claim(
                    db,
                    task=task,
                    exact_sha=exact_sha,
                    now=now,
                    claim_id=claim_id or bound_claim_id,
                    expected_epoch=expected_epoch,
                )
                if cl["claim_id"] == bound_claim_id:
                    raise LoopError(
                        "stale_claim_sha",
                        f"A fresh claim is required after PR head moved from {loop_row['current_sha'][:12]} to {exact_sha[:12]}",
                    )
            else:
                if claim_id is not None and claim_id != bound_claim_id:
                    raise LoopError(
                        "claim_mismatch",
                        f"Claim {claim_id} does not match loop-bound claim {bound_claim_id}",
                    )
                cl = self._resolve_and_verify_claim(
                    db,
                    task=task,
                    exact_sha=exact_sha,
                    now=now,
                    claim_id=bound_claim_id,
                    expected_epoch=expected_epoch,
                )
                if int(cl["lease_epoch"]) != int(bound_epoch):
                    raise LoopError(
                        "stale_epoch",
                        f"Loop bound fencing epoch {bound_epoch} != live claim epoch {cl['lease_epoch']}",
                    )

            # Stage-specific preconditions
            if target_stage == "REVIEW_REQUEST":
                if task["pr_number"] is None:
                    raise LoopError("missing_pr_binding", f"Task {task_id} requires PR binding for CI evidence")
                self._assert_verified_ci_row(
                    db,
                    task_id=task_id,
                    repo=task["repo"],
                    pr_number=int(task["pr_number"]),
                    exact_sha=exact_sha,
                )
            elif target_stage == "REVIEW_VERDICT":
                req_ok = db.execute(
                    "SELECT 1 FROM a2a_messages WHERE task_id=? AND msg_type='REVIEW_REQUEST' AND exact_sha=? AND status='ACCEPTED' LIMIT 1",
                    (task_id, exact_sha),
                ).fetchone()
                if req_ok is None:
                    raise LoopError("missing_review_request", f"Accepted REVIEW_REQUEST required for {exact_sha[:12]}")
                verdict = self._get_latest_independent_verdict(
                    db, task_id=task_id, exact_sha=exact_sha, requester_id=task["owner_agent_id"]
                )
                if verdict is None:
                    raise LoopError(
                        "missing_review_verdict",
                        f"Accepted independent REVIEW_VERDICT required for {exact_sha[:12]}",
                    )
            elif target_stage == "REWORK":
                verdict = self._get_latest_independent_verdict(
                    db, task_id=task_id, exact_sha=exact_sha, requester_id=task["owner_agent_id"]
                )
                if verdict is None:
                    raise LoopError(
                        "missing_review_verdict",
                        f"Accepted independent REVIEW_VERDICT required before REWORK for {exact_sha[:12]}",
                    )
                if verdict not in REWORK_VERDICTS:
                    raise LoopError(
                        "rework_not_required",
                        f"Latest independent verdict for {exact_sha[:12]} is {verdict!r}; REWORK requires a negative verdict",
                    )
            elif target_stage == "OWNER_NOTIFICATION":
                if task["pr_number"] is not None:
                    self._assert_verified_ci_row(
                        db,
                        task_id=task_id,
                        repo=task["repo"],
                        pr_number=int(task["pr_number"]),
                        exact_sha=exact_sha,
                    )
                verdict = self._get_latest_independent_verdict(
                    db, task_id=task_id, exact_sha=exact_sha, requester_id=task["owner_agent_id"]
                )
                if verdict != "PASS":
                    raise LoopError(
                        "missing_review_pass",
                        "Independent PASS REVIEW_VERDICT required before OWNER_NOTIFICATION",
                    )

            new_rework = int(loop_row["rework_cycles"])
            new_claim_id = cl["claim_id"]
            new_epoch = int(cl["lease_epoch"])
            if target_stage == "REWORK":
                new_rework += 1
                if new_rework > int(loop_row["max_rework_cycles"]):
                    db.execute(
                        "UPDATE a2a_loop_runs SET stage='BLOCKED', rework_cycles=?, current_sha=?, claim_id=?, lease_epoch=?, updated_at=? WHERE task_id=?",
                        (new_rework, exact_sha, new_claim_id, new_epoch, now, task_id),
                    )
                    db.execute(
                        "UPDATE a2a_tasks SET status='BLOCKED', updated_at=? WHERE task_id=?",
                        (now, task_id),
                    )
                    self.coordinator._audit(
                        db,
                        event_type="rework_budget_exhausted",
                        actor_id=actor_id,
                        task_id=task_id,
                        correlation_id=task["correlation_id"],
                        prior_state=cur_stage,
                        resulting_state="BLOCKED",
                        exact_sha=exact_sha,
                        reason_code=f"rework={new_rework}/{loop_row['max_rework_cycles']};claim={new_claim_id};epoch={new_epoch}",
                    )
                    deferred_err = LoopError(
                        "rework_budget_exhausted",
                        f"Task {task_id} exceeded max_rework_cycles={loop_row['max_rework_cycles']}; moved to BLOCKED",
                    )

            if deferred_err is None:
                db.execute(
                    "UPDATE a2a_loop_runs SET stage=?, rework_cycles=?, current_sha=?, claim_id=?, lease_epoch=?, updated_at=? WHERE task_id=?",
                    (target_stage, new_rework, exact_sha, new_claim_id, new_epoch, now, task_id),
                )
                self.coordinator._audit(
                    db,
                    event_type="loop_stage_advanced",
                    actor_id=actor_id,
                    task_id=task_id,
                    correlation_id=task["correlation_id"],
                    prior_state=cur_stage,
                    resulting_state=target_stage,
                    exact_sha=exact_sha,
                    reason_code=f"rework={new_rework}/{loop_row['max_rework_cycles']};claim={new_claim_id};epoch={new_epoch}",
                )
                updated = db.execute("SELECT * FROM a2a_loop_runs WHERE task_id=?", (task_id,)).fetchone()
                result_dict = dict(updated)
        if deferred_err is not None:
            raise deferred_err
        assert result_dict is not None
        return result_dict

    def _get_latest_independent_verdict(
        self, db, *, task_id: str, exact_sha: str, requester_id: str
    ) -> str | None:
        verdicts = db.execute(
            """
            SELECT m.sender_id, m.payload_json, a.capabilities_json, a.status AS a_status
            FROM a2a_messages m
            JOIN a2a_agents a ON a.agent_id = m.sender_id
            WHERE m.task_id=? AND m.msg_type='REVIEW_VERDICT' AND m.exact_sha=? AND m.status='ACCEPTED'
            ORDER BY m.accepted_at DESC, m.rowid DESC
            """,
            (task_id, exact_sha),
        ).fetchall()
        for vr in verdicts:
            caps = set(json.loads(vr["capabilities_json"]))
            if vr["a_status"] != "ACTIVE" or "review" not in caps or vr["sender_id"] == requester_id:
                continue
            try:
                self.coordinator._assert_task_participant(
                    db, task_id=task_id, agent_id=vr["sender_id"], role_label="reviewer"
                )
            except CoordinatorError:
                continue
            body = json.loads(vr["payload_json"])
            if isinstance(body, dict):
                v = str(body.get("verdict", "")).upper()
                if v in RECOGNIZED_VERDICTS:
                    return v
        return None

    def _has_independent_pass_verdict(self, db, *, task_id: str, exact_sha: str, requester_id: str) -> bool:
        return self._get_latest_independent_verdict(
            db, task_id=task_id, exact_sha=exact_sha, requester_id=requester_id
        ) == "PASS"

    # ------------------------------------------------------------------
    # 4. Data-Preserving Automatic Context Handoff (Zero Credentials)
    # ------------------------------------------------------------------

    def create_context_handoff(
        self,
        *,
        task_id: str,
        to_agent_id: str,
        exact_sha: str,
        accepted_message_ids: list[str],
        unresolved_findings: list[dict[str, Any]],
        dependencies: list[str],
        claim_id: str | None = None,
        sender_attestation: str,
    ) -> dict[str, Any]:
        """Create a tamper-evident, credential-free context handoff for task continuity."""
        if not isinstance(exact_sha, str) or not _SHA40_RE.fullmatch(exact_sha):
            raise LoopError("invalid_sha", "exact_sha must be 40-char lowercase hex")
        if not isinstance(accepted_message_ids, list) or not isinstance(unresolved_findings, list) or not isinstance(dependencies, list):
            raise LoopError("invalid_input", "accepted_message_ids, unresolved_findings, and dependencies must be lists")
        _assert_no_credential_fields(unresolved_findings, "unresolved_findings")
        _assert_no_credential_fields(dependencies, "dependencies")
        now = float(self.clock())

        with self.store._write() as db:
            self.coordinator._assert_not_globally_stopped(db)
            from_agent_id, _tr = self.coordinator._verify_transport_sender(db, sender_attestation)
            task = db.execute("SELECT * FROM a2a_tasks WHERE task_id=?", (task_id,)).fetchone()
            if task is None or task["stopped"] or task["status"] in TERMINAL_TASK_STATES or float(task["expires_at"]) <= now:
                raise LoopError("task_unavailable", f"Task unavailable for handoff: {task_id}")
            self.coordinator._assert_task_participant(db, task_id=task_id, agent_id=from_agent_id, role_label="handoff_from")
            self.coordinator._assert_task_participant(db, task_id=task_id, agent_id=to_agent_id, role_label="handoff_to")

            lease_epoch: int | None = None
            if claim_id is not None:
                cl = db.execute("SELECT * FROM a2a_claims WHERE claim_id=? AND task_id=?", (claim_id, task_id)).fetchone()
                if cl is None or cl["status"] != "ACTIVE" or float(cl["expires_at"]) <= now:
                    raise LoopError("stale_lease", f"Claim {claim_id} is not ACTIVE for handoff")
                lease_epoch = int(cl["lease_epoch"])

            handoff_id = str(uuid.uuid4())
            digest = _compute_handoff_digest(
                handoff_id=handoff_id,
                task_id=task_id,
                from_agent_id=from_agent_id,
                to_agent_id=to_agent_id,
                exact_sha=exact_sha,
                accepted_message_ids=accepted_message_ids,
                unresolved_findings=unresolved_findings,
                dependencies=dependencies,
                claim_id=claim_id,
                lease_epoch=lease_epoch,
            )
            db.execute(
                """
                INSERT INTO a2a_context_handoffs(
                    handoff_id, task_id, from_agent_id, to_agent_id, exact_sha,
                    accepted_message_ids_json, unresolved_findings_json, dependencies_json,
                    claim_id, lease_epoch, handoff_sha256, status, created_at, updated_at
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,'PENDING',?,?)
                """,
                (
                    handoff_id,
                    task_id,
                    from_agent_id,
                    to_agent_id,
                    exact_sha,
                    _canonical_json(accepted_message_ids),
                    _canonical_json(unresolved_findings),
                    _canonical_json(dependencies),
                    claim_id,
                    lease_epoch,
                    digest,
                    now,
                    now,
                ),
            )
            self.coordinator._audit(
                db,
                event_type="context_handoff_created",
                actor_id=from_agent_id,
                task_id=task_id,
                correlation_id=task["correlation_id"],
                exact_sha=exact_sha,
                resulting_state="PENDING",
                reason_code=f"handoff={handoff_id};to={to_agent_id}",
            )
            row = db.execute("SELECT * FROM a2a_context_handoffs WHERE handoff_id=?", (handoff_id,)).fetchone()
            return self._handoff_dict(row)

    def accept_context_handoff(
        self, *, handoff_id: str, sender_attestation: str
    ) -> dict[str, Any]:
        """Verify integrity digest, exact SHA, and active target membership before accepting."""
        now = float(self.clock())
        with self.store._write() as db:
            self.coordinator._assert_not_globally_stopped(db)
            verified_agent_id, _tr = self.coordinator._verify_transport_sender(db, sender_attestation)
            row = db.execute("SELECT * FROM a2a_context_handoffs WHERE handoff_id=?", (handoff_id,)).fetchone()
            if row is None:
                raise LoopError("unknown_handoff", f"Unknown context handoff: {handoff_id}")
            if row["status"] != "PENDING":
                raise LoopError("handoff_unavailable", f"Context handoff {handoff_id} is {row['status']}")
            if row["to_agent_id"] != verified_agent_id:
                raise LoopError("handoff_target_mismatch", f"Handoff {handoff_id} is targeted to {row['to_agent_id']!r}")

            task = db.execute("SELECT * FROM a2a_tasks WHERE task_id=?", (row["task_id"],)).fetchone()
            if task is None or task["stopped"] or task["status"] in TERMINAL_TASK_STATES or float(task["expires_at"]) <= now:
                raise LoopError("task_unavailable", f"Task {row['task_id']} is unavailable")

            if task["pr_number"] is not None:
                gh_head = db.execute(
                    "SELECT head_sha FROM a2a_github_pr_heads WHERE repo=? AND pr_number=?",
                    (task["repo"], task["pr_number"]),
                ).fetchone()
                if gh_head is None:
                    raise LoopError(
                        "missing_authoritative_pr_head",
                        f"No authoritative GitHub PR head synced for {task['repo']}#{task['pr_number']}",
                    )
                if gh_head["head_sha"] != row["exact_sha"]:
                    raise LoopError("stale_sha", f"Handoff exact_sha {row['exact_sha']} is stale vs {gh_head['head_sha']}")

            expected_digest = _compute_handoff_digest(
                handoff_id=row["handoff_id"],
                task_id=row["task_id"],
                from_agent_id=row["from_agent_id"],
                to_agent_id=row["to_agent_id"],
                exact_sha=row["exact_sha"],
                accepted_message_ids=json.loads(row["accepted_message_ids_json"]),
                unresolved_findings=json.loads(row["unresolved_findings_json"]),
                dependencies=json.loads(row["dependencies_json"]),
                claim_id=row["claim_id"],
                lease_epoch=row["lease_epoch"],
            )
            if expected_digest != row["handoff_sha256"]:
                raise LoopError("handoff_integrity_error", "Context handoff integrity digest mismatch")

            self.coordinator._assert_task_participant(
                db, task_id=row["task_id"], agent_id=verified_agent_id, role_label="handoff_to"
            )
            db.execute(
                "UPDATE a2a_context_handoffs SET status='ACCEPTED', updated_at=? WHERE handoff_id=?",
                (now, handoff_id),
            )
            self.coordinator._audit(
                db,
                event_type="context_handoff_accepted",
                actor_id=verified_agent_id,
                task_id=row["task_id"],
                correlation_id=task["correlation_id"],
                exact_sha=row["exact_sha"],
                prior_state="PENDING",
                resulting_state="ACCEPTED",
                reason_code=f"handoff={handoff_id}",
            )
            updated = db.execute("SELECT * FROM a2a_context_handoffs WHERE handoff_id=?", (handoff_id,)).fetchone()
            return self._handoff_dict(updated)

    @staticmethod
    def _handoff_dict(row) -> dict[str, Any]:
        return {
            "handoff_id": row["handoff_id"],
            "task_id": row["task_id"],
            "from_agent_id": row["from_agent_id"],
            "to_agent_id": row["to_agent_id"],
            "exact_sha": row["exact_sha"],
            "accepted_message_ids": json.loads(row["accepted_message_ids_json"]),
            "unresolved_findings": json.loads(row["unresolved_findings_json"]),
            "dependencies": json.loads(row["dependencies_json"]),
            "claim_id": row["claim_id"],
            "lease_epoch": row["lease_epoch"],
            "handoff_sha256": row["handoff_sha256"],
            "status": row["status"],
        }

    # ------------------------------------------------------------------
    # 5. Project Owner Protected-Action Approval Gate
    # ------------------------------------------------------------------

    def request_owner_approval(
        self,
        *,
        task_id: str,
        action: str,
        exact_sha: str,
        summary: str = "",
        sender_attestation: str,
    ) -> dict[str, Any]:
        """Request Project Owner approval ONLY after verified GitHub Actions CI + independent PASS review on exact SHA."""
        if action not in PROTECTED_ACTIONS:
            raise LoopError("invalid_protected_action", f"Unsupported protected action: {action!r}")
        if not isinstance(exact_sha, str) or not _SHA40_RE.fullmatch(exact_sha):
            raise LoopError("invalid_sha", "exact_sha must be 40-char lowercase hex")
        now = float(self.clock())

        with self.store._write() as db:
            self.coordinator._assert_not_globally_stopped(db)
            verified_agent_id, _tr = self.coordinator._verify_transport_sender(db, sender_attestation)
            task = db.execute("SELECT * FROM a2a_tasks WHERE task_id=?", (task_id,)).fetchone()
            if task is None or task["stopped"] or task["status"] in TERMINAL_TASK_STATES or float(task["expires_at"]) <= now:
                raise LoopError("task_unavailable", f"Task unavailable: {task_id}")
            self.coordinator._assert_task_participant(db, task_id=task_id, agent_id=verified_agent_id, role_label="requester")
            if task["pr_number"] is None:
                raise LoopError("missing_pr_binding", "Protected action approval requires a PR number")

            gh_head = db.execute(
                "SELECT head_sha FROM a2a_github_pr_heads WHERE repo=? AND pr_number=?",
                (task["repo"], task["pr_number"]),
            ).fetchone()
            if gh_head is None:
                raise LoopError("missing_github_evidence", "Authoritative GitHub PR head has not been synced")
            if gh_head["head_sha"] != exact_sha:
                raise LoopError("stale_sha", f"Requested SHA {exact_sha} != current PR head {gh_head['head_sha']}")

            # Verify tamper-evident GitHub Actions API CI evidence row bound to this task/repo/PR/SHA
            self._assert_verified_ci_row(
                db,
                task_id=task_id,
                repo=task["repo"],
                pr_number=int(task["pr_number"]),
                exact_sha=exact_sha,
            )

            if not self._has_independent_pass_verdict(
                db, task_id=task_id, exact_sha=exact_sha, requester_id=verified_agent_id
            ):
                raise LoopError("missing_review_pass", f"No current independent PASS REVIEW_VERDICT for exact_sha {exact_sha[:12]}")

            approval_id = str(uuid.uuid4())
            db.execute(
                """
                INSERT INTO a2a_owner_approvals(
                    approval_id, task_id, repo, pr_number, exact_sha, action,
                    status, requested_by, summary, created_at
                ) VALUES (?,?,?,?,?,?,'PENDING',?,?,?)
                """,
                (approval_id, task_id, task["repo"], task["pr_number"], exact_sha, action, verified_agent_id, summary[:256], now),
            )
            db.execute(
                "UPDATE a2a_tasks SET status='REVIEW_PASSED', exact_sha=?, updated_at=? WHERE task_id=?",
                (exact_sha, now, task_id),
            )
            self.coordinator._audit(
                db,
                event_type="owner_approval_requested",
                actor_id=verified_agent_id,
                task_id=task_id,
                correlation_id=task["correlation_id"],
                exact_sha=exact_sha,
                resulting_state="PENDING",
                reason_code=f"approval={approval_id};action={action}",
            )
            row = db.execute("SELECT * FROM a2a_owner_approvals WHERE approval_id=?", (approval_id,)).fetchone()
            return self._approval_dict(row)

    def resolve_owner_approval(
        self,
        *,
        approval_id: str,
        decision: str,
        owner_grant: str,
        reason: str = "",
    ) -> dict[str, Any]:
        """Cryptographically verified Project Owner approval/denial for a protected action."""
        if decision not in ("APPROVED", "DENIED"):
            raise LoopError("invalid_decision", "decision must be 'APPROVED' or 'DENIED'")
        now = float(self.clock())
        deferred_err: LoopError | None = None
        result_dict: dict[str, Any] | None = None

        with self.store._write() as db:
            verified_owner = self.coordinator._verify_and_consume_owner_grant(
                db,
                owner_grant,
                expected_action="resolve_owner_approval",
                expected_target=f"{approval_id}:{decision}",
            )
            row = db.execute("SELECT * FROM a2a_owner_approvals WHERE approval_id=?", (approval_id,)).fetchone()
            if row is None:
                raise LoopError("unknown_approval", f"Unknown approval_id: {approval_id}")
            if row["status"] != "PENDING":
                raise LoopError("approval_not_pending", f"Approval {approval_id} is {row['status']}")

            gh_head = db.execute(
                "SELECT head_sha FROM a2a_github_pr_heads WHERE repo=? AND pr_number=?",
                (row["repo"], row["pr_number"]),
            ).fetchone()
            if gh_head is None or gh_head["head_sha"] != row["exact_sha"]:
                db.execute("UPDATE a2a_owner_approvals SET status='STALE' WHERE approval_id=?", (approval_id,))
                deferred_err = LoopError("stale_sha", f"Approval {approval_id} SHA {row['exact_sha']} is stale")
            else:
                db.execute(
                    "UPDATE a2a_owner_approvals SET status=?, resolved_by=?, reason=?, resolved_at=? WHERE approval_id=?",
                    (decision, verified_owner, reason[:256], now, approval_id),
                )
                self.coordinator._audit(
                    db,
                    event_type="owner_approval_resolved",
                    actor_id=verified_owner,
                    task_id=row["task_id"],
                    exact_sha=row["exact_sha"],
                    prior_state="PENDING",
                    resulting_state=decision,
                    reason_code=f"approval={approval_id};action={row['action']}",
                )
                updated = db.execute("SELECT * FROM a2a_owner_approvals WHERE approval_id=?", (approval_id,)).fetchone()
                result_dict = self._approval_dict(updated)
        if deferred_err is not None:
            raise deferred_err
        assert result_dict is not None
        return result_dict

    @staticmethod
    def _approval_dict(row) -> dict[str, Any]:
        return {
            "approval_id": row["approval_id"],
            "task_id": row["task_id"],
            "repo": row["repo"],
            "pr_number": row["pr_number"],
            "exact_sha": row["exact_sha"],
            "action": row["action"],
            "status": row["status"],
            "requested_by": row["requested_by"],
            "resolved_by": row["resolved_by"],
            "summary": row["summary"],
            "reason": row["reason"],
        }
