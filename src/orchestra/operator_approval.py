"""Operator Approval Service, Scoped Session Capability, and Backend Emergency Stop.

Implements the Phase 3 Security & Architecture Contract without weakening or
bypassing ActionPolicy or Supervisor:
  Dashboard -> Auth + CSRF -> OperatorApprovalService -> ActionPolicy -> Supervisor

Key invariants:
- DRAFT-only 1-Click Approval bound to an immutable canonical snapshot hash.
- Duplicate approval and replay protection via single-use approval nonces.
- Optional Scoped Session Grants (15-30 min, no auto-extend) bound to canonical
  workspace, worker allowlist, action allowlist, and global stop epoch.
- Every session-authorized action still enforces per-action nonce/replay checks
  and delegates to ActionPolicy for single-use dispatch authorization.
- Backend Emergency Stop atomically increments the global stop epoch, revokes
  all active session grants, cancels undispatched jobs, requests cancellation
  for active leased jobs, and reports honest quiescence/reconciliation status.
"""
from __future__ import annotations

from contextlib import closing
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import time
from typing import Any

from src.orchestra.action_policy import ActionPolicy, DispatchReceipt, valid_secret
from src.orchestra.supervisor import Supervisor
from src.state import fsm
from src.state.db import StateDB, contract_digest

MIN_SESSION_TTL = 900    # 15 minutes
MAX_SESSION_TTL = 1800   # 30 minutes
ALLOWED_APPROVER_ROLES = frozenset({"operator"})
SAFE_NONCE_RE = re.compile(r"^[A-Za-z0-9_.\-:]{16,128}$")
ALLOWED_SESSION_WORKERS = frozenset({
    "cli_harness",
    "webui_cdp_relay",
    "external_mcp",
    "webui_packet",
    "mock",
})
ALLOWED_SESSION_ACTIONS = frozenset({
    "orchestra_run_job",
    "external_mcp_call",
    "browser_relay_action",
})


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _canonical_json(value: Any) -> str:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def _sha256_canonical(value: Any) -> str:
    return hashlib.sha256(_canonical_json(value).encode("utf-8")).hexdigest()


def canonical_workspace_id(workspace: str | Path) -> str:
    """Normalize a workspace path into a stable canonical identifier."""
    raw = str(workspace or "").strip()
    if not raw:
        raise ValueError("Workspace path is required")
    resolved = Path(raw).resolve()
    return os.path.normcase(str(resolved))


def _validate_nonce(nonce: Any, label: str = "nonce") -> str:
    if not isinstance(nonce, str) or not SAFE_NONCE_RE.fullmatch(nonce):
        raise PermissionError(f"Invalid or missing {label}")
    return nonce


def _validate_operator_actor(actor: Any) -> str:
    if not isinstance(actor, str) or actor.strip() not in ALLOWED_APPROVER_ROLES:
        raise PermissionError("Unauthorized principal for operator approval")
    return actor.strip()


def _extract_job_review_fields(contract: dict[str, Any], canonical_root: str | None) -> dict[str, Any]:
    """Extract operator-visible review fields from a Supervisor job contract."""
    workspace = (
        str(canonical_root).strip()
        if canonical_root and str(canonical_root).strip()
        else str(contract.get("sandbox_dir") or contract.get("workspace_root") or "")
    )
    worker = str(
        contract.get("worker_type")
        or contract.get("worker")
        or contract.get("assigned_worker")
        or contract.get("executor")
        or "unspecified"
    )
    model = str(
        contract.get("model")
        or contract.get("model_tier")
        or contract.get("assigned_model")
        or "default"
    )
    task = str(
        contract.get("goal")
        or contract.get("task")
        or contract.get("summary")
        or contract.get("title")
        or ""
    )
    permissions = {
        "allowed_commands": list(contract.get("allowed_commands") or []),
        "allowed_write_paths": list(contract.get("allowed_write_paths") or []),
        "allowed_write_globs": list(contract.get("allowed_write_globs") or []),
        "protected_paths": list(contract.get("protected_paths") or []),
        "network_policy": str(contract.get("network_policy") or "default"),
    }
    return {
        "workspace": workspace,
        "worker": worker,
        "model": model,
        "task": task,
        "requested_permissions": permissions,
    }


def compute_draft_snapshot_hash(
    *,
    job_id: str,
    state: str,
    contract_sha256: str,
    contract: dict[str, Any],
    canonical_root: str | None,
) -> str:
    """Compute an immutable SHA-256 snapshot hash binding all reviewed fields."""
    fields = _extract_job_review_fields(contract, canonical_root)
    payload = {
        "v": 1,
        "job_id": job_id,
        "state": state,
        "contract_sha256": contract_sha256,
        "contract_digest_live": contract_digest(contract),
        "workspace": fields["workspace"],
        "worker": fields["worker"],
        "model": fields["model"],
        "task": fields["task"],
        "requested_permissions": fields["requested_permissions"],
    }
    return _sha256_canonical(payload)


class OperatorApprovalService:
    """Server-side operator approval, scoped session grants, and emergency stop."""

    def __init__(
        self,
        runtime_root: Path,
        *,
        repo_root: Path | None = None,
        signing_key: str | None = None,
        protected_roots: list[str] | None = None,
    ):
        self.runtime_root = Path(runtime_root).resolve()
        self.repo_root = Path(repo_root).resolve() if repo_root else self.runtime_root.parent
        self.ledger_path = self.runtime_root / "state" / "action_grants.sqlite3"
        self.db_path = self.runtime_root / "state" / "orchestra.db"
        self._explicit_signing_key = signing_key
        self._protected_roots = protected_roots
        self._init_ledger()

    def _signing_key(self) -> str:
        if self._explicit_signing_key is not None:
            return self._explicit_signing_key
        return os.environ.get("ORCHESTRA_ACTION_SIGNING_KEY", "")

    def _policy(self) -> ActionPolicy:
        return ActionPolicy.for_runtime(self.runtime_root, self._signing_key())

    def _ensure_signing_key_or_local_control(self) -> str:
        key = self._signing_key()
        if valid_secret(key):
            return key
        raise PermissionError("Operator action signing key is not configured")

    def _init_ledger(self) -> None:
        self.ledger_path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.ledger_path, timeout=5)) as db, db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute(
                "CREATE TABLE IF NOT EXISTS used_grants ("
                "nonce TEXT PRIMARY KEY, expires INTEGER NOT NULL)"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS policy_control ("
                "id INTEGER PRIMARY KEY CHECK(id=1), stopped INTEGER NOT NULL, epoch INTEGER NOT NULL)"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS operator_approval_nonces ("
                "nonce TEXT PRIMARY KEY, job_id TEXT NOT NULL, created_at TEXT NOT NULL)"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS operator_approval_audit ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "event_type TEXT NOT NULL, "
                "actor TEXT NOT NULL, "
                "job_id TEXT, "
                "snapshot_hash TEXT, "
                "approval_nonce TEXT, "
                "epoch INTEGER NOT NULL, "
                "detail_json TEXT NOT NULL, "
                "created_at TEXT NOT NULL)"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS scoped_session_grants ("
                "grant_id TEXT PRIMARY KEY, "
                "actor TEXT NOT NULL, "
                "workspace_id TEXT NOT NULL, "
                "workspace_display TEXT NOT NULL, "
                "workers_json TEXT NOT NULL, "
                "actions_json TEXT NOT NULL, "
                "epoch INTEGER NOT NULL, "
                "issued_at INTEGER NOT NULL, "
                "expires_at INTEGER NOT NULL, "
                "revoked INTEGER NOT NULL DEFAULT 0, "
                "revoked_at INTEGER, "
                "revoked_reason TEXT)"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS scoped_action_nonces ("
                "grant_id TEXT NOT NULL, "
                "action_nonce TEXT NOT NULL, "
                "used_at INTEGER NOT NULL, "
                "PRIMARY KEY (grant_id, action_nonce))"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS scoped_session_audit ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "event_type TEXT NOT NULL, "
                "grant_id TEXT NOT NULL, "
                "actor TEXT NOT NULL, "
                "epoch INTEGER NOT NULL, "
                "detail_json TEXT NOT NULL, "
                "created_at TEXT NOT NULL)"
            )

    def _open_supervisor(self) -> Supervisor:
        return Supervisor(
            self.repo_root,
            runtime_root=self.runtime_root,
        )

    def _read_control_row(self, db: sqlite3.Connection) -> tuple[bool, int]:
        row = db.execute("SELECT stopped, epoch FROM policy_control WHERE id=1").fetchone()
        if not row:
            return False, 0
        return bool(row[0]), int(row[1])

    def _append_approval_audit(
        self,
        db: sqlite3.Connection,
        event_type: str,
        actor: str,
        *,
        job_id: str | None = None,
        snapshot_hash: str | None = None,
        approval_nonce: str | None = None,
        epoch: int = 0,
        detail: dict[str, Any] | None = None,
    ) -> None:
        db.execute(
            "INSERT INTO operator_approval_audit("
            "event_type, actor, job_id, snapshot_hash, approval_nonce, epoch, detail_json, created_at"
            ") VALUES (?,?,?,?,?,?,?,?)",
            (
                event_type,
                actor,
                job_id,
                snapshot_hash,
                approval_nonce,
                int(epoch),
                _canonical_json(detail or {}),
                _utc_now_iso(),
            ),
        )

    def _append_session_audit(
        self,
        db: sqlite3.Connection,
        event_type: str,
        grant_id: str,
        actor: str,
        epoch: int,
        detail: dict[str, Any] | None = None,
    ) -> None:
        db.execute(
            "INSERT INTO scoped_session_audit("
            "event_type, grant_id, actor, epoch, detail_json, created_at"
            ") VALUES (?,?,?,?,?,?)",
            (
                event_type,
                grant_id,
                actor,
                int(epoch),
                _canonical_json(detail or {}),
                _utc_now_iso(),
            ),
        )

    # ------------------------------------------------------------------ Status & Inspection

    def get_control_state(self) -> dict[str, Any]:
        with closing(sqlite3.connect(self.ledger_path, timeout=5)) as db:
            stopped, epoch = self._read_control_row(db)
        return {
            "stopped": stopped,
            "epoch": epoch,
            "signing_key_configured": valid_secret(self._signing_key()),
        }

    def list_draft_jobs(self) -> list[dict[str, Any]]:
        """List all Supervisor jobs in DRAFT state with immutable snapshot hashes."""
        if not self.db_path.exists():
            return []
        db = StateDB(self.db_path)
        try:
            rows = db.query(
                "SELECT s.job_id, s.current_state, s.updated_at, "
                "c.batch_id, c.batch_ordinal, c.project_id, c.contract_json, "
                "c.contract_sha256, c.approval_state, p.canonical_root "
                "FROM job_states s "
                "JOIN job_contracts c ON c.job_id = s.job_id "
                "LEFT JOIN projects p ON p.project_id = c.project_id "
                "WHERE s.current_state = ? "
                "ORDER BY s.updated_at DESC",
                (fsm.DRAFT,),
            )
            results: list[dict[str, Any]] = []
            for row in rows:
                contract = json.loads(row["contract_json"])
                fields = _extract_job_review_fields(contract, row["canonical_root"])
                snap = compute_draft_snapshot_hash(
                    job_id=row["job_id"],
                    state=row["current_state"],
                    contract_sha256=row["contract_sha256"],
                    contract=contract,
                    canonical_root=row["canonical_root"],
                )
                results.append(
                    {
                        "job_id": row["job_id"],
                        "batch_id": row["batch_id"],
                        "project_id": row["project_id"],
                        "state": row["current_state"],
                        "approval_state": row["approval_state"],
                        "updated_at": row["updated_at"],
                        "workspace": fields["workspace"],
                        "worker": fields["worker"],
                        "model": fields["model"],
                        "task": fields["task"],
                        "requested_permissions": fields["requested_permissions"],
                        "contract_sha256": row["contract_sha256"],
                        "snapshot_hash": snap,
                    }
                )
            return results
        finally:
            db.close()

    def list_reconciliation_jobs(self) -> list[dict[str, Any]]:
        """List jobs paused awaiting verified process cleanup or holding an active lease."""
        if not self.db_path.exists():
            return []
        db = StateDB(self.db_path)
        try:
            rows = db.query(
                "SELECT job_id, current_state, lease_token, lease_generation, "
                "active_attempt_id, updated_at "
                "FROM job_states "
                "WHERE current_state = ? OR lease_token IS NOT NULL "
                "ORDER BY updated_at DESC",
                (fsm.PAUSED_NEEDS_RECONCILIATION,),
            )
            return [
                {
                    "job_id": r["job_id"],
                    "state": r["current_state"],
                    "has_active_lease": bool(r["lease_token"]),
                    "lease_generation": int(r["lease_generation"] or 0),
                    "active_attempt_id": r["active_attempt_id"],
                    "updated_at": r["updated_at"],
                }
                for r in rows
            ]
        finally:
            db.close()

    def list_session_grants(self, *, include_inactive: bool = False) -> list[dict[str, Any]]:
        now = int(time.time())
        with closing(sqlite3.connect(self.ledger_path, timeout=5)) as db:
            db.row_factory = sqlite3.Row
            stopped, epoch = self._read_control_row(db)
            rows = db.execute(
                "SELECT * FROM scoped_session_grants ORDER BY issued_at DESC LIMIT 50"
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            active = (
                not stopped
                and not bool(r["revoked"])
                and int(r["epoch"]) == epoch
                and now < int(r["expires_at"])
            )
            if not include_inactive and not active:
                continue
            out.append(
                {
                    "grant_id": r["grant_id"],
                    "actor": r["actor"],
                    "workspace_id": r["workspace_id"],
                    "workspace_display": r["workspace_display"],
                    "workers": json.loads(r["workers_json"]),
                    "actions": json.loads(r["actions_json"]),
                    "epoch": int(r["epoch"]),
                    "issued_at": int(r["issued_at"]),
                    "expires_at": int(r["expires_at"]),
                    "remaining_seconds": max(0, int(r["expires_at"]) - now) if active else 0,
                    "revoked": bool(r["revoked"]),
                    "revoked_reason": r["revoked_reason"],
                    "active": active,
                }
            )
        return out

    def get_operator_status(self) -> dict[str, Any]:
        ctrl = self.get_control_state()
        drafts = self.list_draft_jobs()
        grants = self.list_session_grants(include_inactive=False)
        recon = self.list_reconciliation_jobs()
        paused_recon = [r for r in recon if r["state"] == fsm.PAUSED_NEEDS_RECONCILIATION]
        active_leased = [r for r in recon if r["has_active_lease"]]
        return {
            "stopped": ctrl["stopped"],
            "epoch": ctrl["epoch"],
            "signing_key_configured": ctrl["signing_key_configured"],
            "draft_jobs": drafts,
            "active_session_grants": grants,
            "reconciliation_required_jobs": paused_recon,
            "active_leased_jobs": active_leased,
            "fully_quiesced": (len(paused_recon) == 0 and len(active_leased) == 0),
        }

    # ------------------------------------------------------------------ A. DRAFT 1-Click Approval

    def approve_draft_job(
        self,
        job_id: str,
        expected_snapshot_hash: str,
        approval_nonce: str,
        *,
        approved_by: str = "operator",
        dispatch_action: str | None = None,
        dispatch_arguments: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Server-side DRAFT-only approval bound to immutable snapshot hash and nonce."""
        actor = _validate_operator_actor(approved_by)
        nonce = _validate_nonce(approval_nonce, "approval_nonce")
        if not isinstance(job_id, str) or not job_id.strip():
            raise ValueError("job_id is required")
        if not isinstance(expected_snapshot_hash, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_snapshot_hash):
            raise PermissionError("Missing or invalid expected_snapshot_hash")

        # 1. Serialize approval strictly against emergency_stop using a single lock order:
        #    action_grants.sqlite3 (BEGIN IMMEDIATE) -> orchestra.db.
        #    This guarantees linearizability across both DBs with zero deadlock:
        #    either approval finishes before stop (so stop cancels the QUEUED job),
        #    or stop finishes first (so approval sees stopped=1 and fails closed).
        if not self.db_path.exists():
            raise PermissionError(f"Unknown job: {job_id}")

        with closing(sqlite3.connect(self.ledger_path, timeout=10)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            stopped, epoch = self._read_control_row(db)
            if stopped:
                self._append_approval_audit(
                    db, "APPROVAL_DENIED_STOPPED", actor,
                    job_id=job_id, snapshot_hash=expected_snapshot_hash,
                    approval_nonce=nonce, epoch=epoch,
                    detail={"reason": "emergency_stop_active"},
                )
                raise PermissionError("Action dispatch stopped by operator")
            seen = db.execute(
                "SELECT 1 FROM operator_approval_nonces WHERE nonce = ?", (nonce,)
            ).fetchone()
            if seen:
                self._append_approval_audit(
                    db, "APPROVAL_DENIED_REPLAY", actor,
                    job_id=job_id, snapshot_hash=expected_snapshot_hash,
                    approval_nonce=nonce, epoch=epoch,
                    detail={"reason": "duplicate_approval_nonce"},
                )
                raise PermissionError("Approval request replay or duplicate nonce rejected")
            db.execute(
                "INSERT INTO operator_approval_nonces(nonce, job_id, created_at) VALUES (?,?,?)",
                (nonce, job_id, _utc_now_iso()),
            )

            # 2. Validate live DRAFT job + immutable snapshot hash & perform server-side
            #    FSM transition while still holding the policy ledger write lock.
            sup = self._open_supervisor()
            try:
                with sup.db.transaction():
                    srow = sup.db.get_state_row(job_id)
                    crow = sup.db.get_contract_row(job_id)
                    if srow is None or crow is None:
                        self._append_approval_audit(
                            db, "APPROVAL_DENIED_UNKNOWN_JOB", actor,
                            job_id=job_id, snapshot_hash=expected_snapshot_hash,
                            approval_nonce=nonce, epoch=epoch,
                            detail={"reason": "job_not_found"},
                        )
                        raise PermissionError(f"Unknown job: {job_id}")

                    if srow["current_state"] != fsm.DRAFT:
                        self._append_approval_audit(
                            db, "APPROVAL_DENIED_NON_DRAFT", actor,
                            job_id=job_id, snapshot_hash=expected_snapshot_hash,
                            approval_nonce=nonce, epoch=epoch,
                            detail={"current_state": srow["current_state"]},
                        )
                        raise PermissionError(
                            f"Only DRAFT jobs can be approved (current state: {srow['current_state']})"
                        )

                    contract = json.loads(crow["contract_json"])
                    live_digest = contract_digest(contract)
                    if live_digest != crow["contract_sha256"]:
                        self._append_approval_audit(
                            db, "APPROVAL_DENIED_DIGEST_TAMPER", actor,
                            job_id=job_id, snapshot_hash=expected_snapshot_hash,
                            approval_nonce=nonce, epoch=epoch,
                            detail={"stored_sha256": crow["contract_sha256"], "live_digest": live_digest},
                        )
                        raise PermissionError("Contract payload integrity check failed; approval denied")

                    proj = sup.db.query_one(
                        "SELECT canonical_root FROM projects WHERE project_id=?",
                        (crow["project_id"],),
                    )
                    canonical_root = proj["canonical_root"] if proj else None
                    live_snapshot = compute_draft_snapshot_hash(
                        job_id=job_id,
                        state=srow["current_state"],
                        contract_sha256=crow["contract_sha256"],
                        contract=contract,
                        canonical_root=canonical_root,
                    )
                    if live_snapshot != expected_snapshot_hash:
                        self._append_approval_audit(
                            db, "APPROVAL_DENIED_SNAPSHOT_MISMATCH", actor,
                            job_id=job_id, snapshot_hash=expected_snapshot_hash,
                            approval_nonce=nonce, epoch=epoch,
                            detail={"live_snapshot_hash": live_snapshot},
                        )
                        raise PermissionError(
                            "Job content changed after review (snapshot mismatch); re-review required"
                        )

                    # Server-side FSM state transition: DRAFT -> PLAN_APPROVED -> QUEUED
                    new_state = sup.approve_contract(job_id, approved_by=actor)

                self._append_approval_audit(
                    db, "DRAFT_APPROVED", actor,
                    job_id=job_id, snapshot_hash=live_snapshot,
                    approval_nonce=nonce, epoch=epoch,
                    detail={"new_state": new_state, "issued_action_grant": bool(dispatch_action and dispatch_arguments)},
                )
            finally:
                sup.close()

        action_grant: str | None = None
        if dispatch_action is not None and dispatch_arguments is not None:
            action_grant = self._policy().issue(dispatch_action, dispatch_arguments)

        result: dict[str, Any] = {
            "ok": True,
            "job_id": job_id,
            "approved_by": actor,
            "snapshot_hash": live_snapshot,
            "approval_nonce": nonce,
            "state": new_state,
            "epoch": epoch,
        }
        if action_grant is not None:
            result["action_grant"] = action_grant
        return result

    def _record_audit_event(
        self,
        event_type: str,
        actor: str,
        *,
        job_id: str | None = None,
        snapshot_hash: str | None = None,
        approval_nonce: str | None = None,
        epoch: int = 0,
        detail: dict[str, Any] | None = None,
    ) -> None:
        with closing(sqlite3.connect(self.ledger_path, timeout=5)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            self._append_approval_audit(
                db, event_type, actor,
                job_id=job_id, snapshot_hash=snapshot_hash,
                approval_nonce=approval_nonce, epoch=epoch,
                detail=detail,
            )

    # ------------------------------------------------------------------ B. Scoped Session Grant

    def issue_session_grant(
        self,
        *,
        workspace: str | Path,
        workers: list[str],
        actions: list[str],
        duration_seconds: int = MIN_SESSION_TTL,
        actor: str = "operator",
    ) -> dict[str, Any]:
        """Issue a server-persisted scoped session capability (15-30 min, no auto-extend)."""
        op_actor = _validate_operator_actor(actor)
        if type(duration_seconds) is not int or not (MIN_SESSION_TTL <= duration_seconds <= MAX_SESSION_TTL):
            raise ValueError(
                f"Session grant duration must be an integer between {MIN_SESSION_TTL} and {MAX_SESSION_TTL} seconds"
            )
        if not isinstance(workers, list) or not workers:
            raise ValueError("At least one explicit worker must be specified")
        if not isinstance(actions, list) or not actions:
            raise ValueError("At least one explicit action must be specified")

        clean_workers = sorted({str(w).strip() for w in workers})
        clean_actions = sorted({str(a).strip() for a in actions})
        if any(w not in ALLOWED_SESSION_WORKERS for w in clean_workers):
            raise PermissionError("Session grant contains unsupported or disallowed worker")
        if any(a not in ALLOWED_SESSION_ACTIONS for a in clean_actions):
            raise PermissionError("Session grant contains unsupported or disallowed action")

        ws_display = str(Path(workspace).resolve())
        ws_id = canonical_workspace_id(ws_display)
        now = int(time.time())
        expires_at = now + duration_seconds
        grant_id = "sg_" + secrets.token_hex(16)

        with closing(sqlite3.connect(self.ledger_path, timeout=5)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            stopped, epoch = self._read_control_row(db)
            if stopped:
                raise PermissionError("Cannot issue session grant while emergency stop is active")
            db.execute(
                "INSERT INTO scoped_session_grants("
                "grant_id, actor, workspace_id, workspace_display, workers_json, actions_json, "
                "epoch, issued_at, expires_at, revoked"
                ") VALUES (?,?,?,?,?,?,?,?,?,0)",
                (
                    grant_id,
                    op_actor,
                    ws_id,
                    ws_display,
                    _canonical_json(clean_workers),
                    _canonical_json(clean_actions),
                    epoch,
                    now,
                    expires_at,
                ),
            )
            self._append_session_audit(
                db,
                "GRANT_ISSUED",
                grant_id,
                op_actor,
                epoch,
                {
                    "workspace_id": ws_id,
                    "workers": clean_workers,
                    "actions": clean_actions,
                    "duration_seconds": duration_seconds,
                    "expires_at": expires_at,
                },
            )
        return {
            "ok": True,
            "grant_id": grant_id,
            "actor": op_actor,
            "workspace_id": ws_id,
            "workspace_display": ws_display,
            "workers": clean_workers,
            "actions": clean_actions,
            "epoch": epoch,
            "issued_at": now,
            "expires_at": expires_at,
            "duration_seconds": duration_seconds,
        }

    def revoke_session_grant(
        self,
        grant_id: str,
        *,
        actor: str = "operator",
        reason: str = "operator_revoked",
    ) -> dict[str, Any]:
        op_actor = _validate_operator_actor(actor)
        if not isinstance(grant_id, str) or not grant_id.strip():
            raise ValueError("grant_id is required")
        now = int(time.time())
        with closing(sqlite3.connect(self.ledger_path, timeout=5)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            _, epoch = self._read_control_row(db)
            row = db.execute(
                "SELECT revoked FROM scoped_session_grants WHERE grant_id = ?", (grant_id,)
            ).fetchone()
            if row is None:
                raise KeyError(f"Unknown session grant: {grant_id}")
            db.execute(
                "UPDATE scoped_session_grants SET revoked=1, revoked_at=?, revoked_reason=? "
                "WHERE grant_id=?",
                (now, str(reason), grant_id),
            )
            self._append_session_audit(
                db, "GRANT_REVOKED", grant_id, op_actor, epoch, {"reason": str(reason)}
            )
        return {"ok": True, "grant_id": grant_id, "revoked": True, "epoch": epoch}

    def issue_action_grant_from_session(
        self,
        *,
        grant_id: str,
        workspace: str | Path,
        worker: str,
        action: str,
        arguments: dict[str, Any],
        action_nonce: str,
        actor: str = "operator",
        ttl: int = 120,
    ) -> dict[str, Any]:
        """Validate scoped session grant + per-action nonce, then mint a single-use ActionPolicy grant.

        Intended for downstream transports (such as ExternalMCPProxy or OrchestraMCPServer)
        that call ActionPolicy.consume() at the actual dispatch boundary so ActionPolicy
        remains the single authoritative dispatch verifier.
        """
        op_actor = _validate_operator_actor(actor)
        nonce = _validate_nonce(action_nonce, "action_nonce")
        if not isinstance(grant_id, str) or not grant_id.strip():
            raise PermissionError("Missing session grant_id")
        self._ensure_signing_key_or_local_control()
        req_ws_id = canonical_workspace_id(workspace)
        req_worker = str(worker or "").strip()
        req_action = str(action or "").strip()
        now = int(time.time())

        with closing(sqlite3.connect(self.ledger_path, timeout=5)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.row_factory = sqlite3.Row
            stopped, epoch = self._read_control_row(db)
            if stopped:
                self._append_session_audit(
                    db, "GRANT_DENIED", grant_id, op_actor, epoch,
                    {"reason": "emergency_stop_active", "action": req_action},
                )
                raise PermissionError("Action dispatch stopped by operator")

            row = db.execute(
                "SELECT * FROM scoped_session_grants WHERE grant_id = ?", (grant_id,)
            ).fetchone()
            if row is None:
                raise PermissionError("Unknown scoped session grant")

            def _deny(reason: str) -> None:
                self._append_session_audit(
                    db, "GRANT_DENIED", grant_id, op_actor, epoch,
                    {"reason": reason, "workspace_id": req_ws_id, "worker": req_worker, "action": req_action},
                )
                raise PermissionError(f"Scoped session grant denied: {reason}")

            if bool(row["revoked"]):
                _deny("revoked")
            if int(row["epoch"]) != epoch:
                _deny("epoch_invalidated")
            if now >= int(row["expires_at"]):
                _deny("expired")
            if row["workspace_id"] != req_ws_id:
                _deny("workspace_mismatch")
            allowed_workers = json.loads(row["workers_json"])
            if req_worker not in allowed_workers:
                _deny("worker_not_allowed")
            allowed_actions = json.loads(row["actions_json"])
            if req_action not in allowed_actions:
                _deny("action_not_allowed")

            # Enforce per-action nonce / replay policy (no replay of session grant call).
            seen = db.execute(
                "SELECT 1 FROM scoped_action_nonces WHERE grant_id = ? AND action_nonce = ?",
                (grant_id, nonce),
            ).fetchone()
            if seen:
                _deny("action_nonce_replayed")

            db.execute(
                "INSERT INTO scoped_action_nonces(grant_id, action_nonce, used_at) VALUES (?,?,?)",
                (grant_id, nonce, now),
            )
            self._append_session_audit(
                db, "GRANT_USED", grant_id, op_actor, epoch,
                {"workspace_id": req_ws_id, "worker": req_worker, "action": req_action, "action_nonce": nonce},
            )
            expires_at = int(row["expires_at"])

        # Delegate to ActionPolicy (never bypasses ActionPolicy or Stop Epoch).
        policy = self._policy()
        remaining = max(1, min(ttl, expires_at - now))
        token = policy.issue(req_action, arguments, ttl=remaining)
        return {
            "token": token,
            "grant_id": grant_id,
            "epoch": epoch,
            "expires_at": expires_at,
            "expires_at_iso": datetime.fromtimestamp(expires_at, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "workspace_id": req_ws_id,
        }

    def authorize_action_with_session_grant(
        self,
        *,
        grant_id: str,
        workspace: str | Path,
        worker: str,
        action: str,
        arguments: dict[str, Any],
        action_nonce: str,
        actor: str = "operator",
        ttl: int = 120,
    ) -> tuple[str, DispatchReceipt]:
        """Validate scoped session grant + per-action nonce, then delegate to ActionPolicy.

        Never bypasses ActionPolicy: mints and consumes a genuine single-use
        ActionPolicy token so every dispatch carries a real DispatchReceipt.
        """
        issued = self.issue_action_grant_from_session(
            grant_id=grant_id,
            workspace=workspace,
            worker=worker,
            action=action,
            arguments=arguments,
            action_nonce=action_nonce,
            actor=actor,
            ttl=ttl,
        )
        policy = self._policy()
        receipt = policy.consume(str(action or "").strip(), arguments, issued["token"])
        return issued["token"], receipt

    # ------------------------------------------------------------------ C. Backend Emergency Stop

    def emergency_stop(
        self,
        *,
        actor: str = "operator",
        reason: str = "operator_emergency_stop",
    ) -> dict[str, Any]:
        """Backend-enforced Emergency Stop serialized atomically with approval & session grants.

        Uses the same strict lock order as approve_draft_job:
        action_grants.sqlite3 (BEGIN IMMEDIATE) -> orchestra.db.
        """
        op_actor = _validate_operator_actor(actor)
        now = int(time.time())
        cancelled_jobs: list[str] = []
        pending_cleanup_jobs: list[str] = []
        reconciliation_jobs: list[str] = []

        # Hold the policy ledger write lock across epoch bump, session revocation,
        # and orchestra.db cancellation scan so no concurrent approval can leave a
        # job in QUEUED/dispatchable state after emergency_stop returns.
        with closing(sqlite3.connect(self.ledger_path, timeout=10)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            _, prev_epoch = self._read_control_row(db)
            epoch = prev_epoch + 1
            db.execute("INSERT OR REPLACE INTO policy_control VALUES (1, 1, ?)", (epoch,))
            revoked_count = self._revoke_all_active_sessions_in_tx(db, op_actor, epoch, now, reason)

            if self.db_path.exists():
                sup = self._open_supervisor()
                try:
                    rows = sup.db.query(
                        "SELECT job_id, current_state, lease_token FROM job_states "
                        "WHERE current_state NOT IN (?,?,?)",
                        (fsm.CLOSED, fsm.FAILED, fsm.CANCELLED),
                    )
                    for r in rows:
                        jid = r["job_id"]
                        st = r["current_state"]
                        if st in (fsm.HANDOFF_VERIFIED, fsm.ACCEPTED):
                            continue
                        if st == fsm.PAUSED_NEEDS_RECONCILIATION:
                            reconciliation_jobs.append(jid)
                            continue
                        try:
                            sup.cancel_job(jid, actor=op_actor)
                            cancelled_jobs.append(jid)
                        except fsm.FSMError:
                            # Active lease exists: cancel_job persisted CANCELLATION_REQUESTED
                            # and CANCELLATION_DEFERRED; worker must verify process cleanup.
                            pending_cleanup_jobs.append(jid)
                finally:
                    sup.close()

            fully_quiesced = (len(pending_cleanup_jobs) == 0 and len(reconciliation_jobs) == 0)
            self._append_approval_audit(
                db, "EMERGENCY_STOP", op_actor, epoch=epoch,
                detail={
                    "reason": str(reason),
                    "revoked_session_grants": revoked_count,
                    "cancelled_jobs": cancelled_jobs,
                    "active_jobs_pending_cleanup": pending_cleanup_jobs,
                    "reconciliation_required_jobs": reconciliation_jobs,
                    "fully_quiesced": fully_quiesced,
                },
            )

        return {
            "ok": True,
            "stopped": True,
            "epoch": epoch,
            "revoked_session_grants": revoked_count,
            "cancelled_jobs": cancelled_jobs,
            "active_jobs_pending_cleanup": pending_cleanup_jobs,
            "reconciliation_required_jobs": reconciliation_jobs,
            "fully_quiesced": fully_quiesced,
        }

    def _revoke_all_active_sessions_in_tx(
        self,
        db: sqlite3.Connection,
        actor: str,
        epoch: int,
        now: int,
        reason: str,
    ) -> int:
        active_rows = db.execute(
            "SELECT grant_id FROM scoped_session_grants WHERE revoked = 0"
        ).fetchall()
        for (gid,) in active_rows:
            db.execute(
                "UPDATE scoped_session_grants SET revoked=1, revoked_at=?, revoked_reason=? "
                "WHERE grant_id=?",
                (now, str(reason), gid),
            )
            self._append_session_audit(
                db, "GRANT_REVOKED", gid, actor, epoch, {"reason": str(reason)}
            )
        return len(active_rows)

    def resume(self, *, actor: str = "operator") -> dict[str, Any]:
        """Resume dispatch by advancing epoch; previously revoked grants stay invalid."""
        op_actor = _validate_operator_actor(actor)
        if valid_secret(self._signing_key()):
            self._policy().set_stopped(False)
            with closing(sqlite3.connect(self.ledger_path, timeout=5)) as db, db:
                db.execute("BEGIN IMMEDIATE")
                _, epoch = self._read_control_row(db)
                self._append_approval_audit(
                    db, "OPERATOR_RESUME", op_actor, epoch=epoch, detail={}
                )
        else:
            with closing(sqlite3.connect(self.ledger_path, timeout=5)) as db, db:
                db.execute("BEGIN IMMEDIATE")
                _, prev_epoch = self._read_control_row(db)
                epoch = prev_epoch + 1
                db.execute("INSERT OR REPLACE INTO policy_control VALUES (1, 0, ?)", (epoch,))
                self._append_approval_audit(
                    db, "OPERATOR_RESUME", op_actor, epoch=epoch, detail={}
                )
        return {"ok": True, "stopped": False, "epoch": epoch}

    def read_audit_log(self, *, limit: int = 50) -> dict[str, list[dict[str, Any]]]:
        with closing(sqlite3.connect(self.ledger_path, timeout=5)) as db:
            db.row_factory = sqlite3.Row
            approvals = [
                dict(r)
                for r in db.execute(
                    "SELECT * FROM operator_approval_audit ORDER BY id DESC LIMIT ?", (limit,)
                ).fetchall()
            ]
            sessions = [
                dict(r)
                for r in db.execute(
                    "SELECT * FROM scoped_session_audit ORDER BY id DESC LIMIT ?", (limit,)
                ).fetchall()
            ]
        return {"approvals": approvals, "sessions": sessions}
