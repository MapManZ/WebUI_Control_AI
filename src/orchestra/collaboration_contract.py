"""Shared Cross-Context Collaboration Contract (v1.0), Evidence Store, and Transport Adapter.

Implements the ratified 2-team Autonomous Cross-Context Collaboration architecture:
  Context A -> orchestra_mcp -> Shared Task Contract (v1.0)
            -> OperatorApprovalService (Scoped Session Grant + Per-Action Nonce)
            -> ActionPolicy + DispatchReceipt
            -> ExternalMCPProxy (proxy_mcp.py transport only)
            -> Context B -> Evidence Store (SHA-256 evidence_hash)
            -> Context A Review (REWORK -> Context B | ACCEPT)

Security invariants:
- Never weakens or bypasses ActionPolicy, DispatchReceipt, or ExternalMCPProxy.
- Every task payload is pinned by canonical SHA-256 `snapshot_hash`.
- Every evidence submission is pinned by canonical SHA-256 `evidence_hash` linked to `task_id` and `attempt`.
- Separation of duties: target context (`Context B`) cannot review or accept its own task.
- Terminal `ACCEPTED` tasks cannot be mutated, re-dispatched, or overwritten.
"""
from __future__ import annotations

from contextlib import closing
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sqlite3
from typing import Any
import uuid

from src.mcp.proxy_mcp import ExternalMCPProxy
from src.orchestra.context_continuity import ContextContinuityManager
from src.orchestra.operator_approval import (
    ALLOWED_SESSION_ACTIONS,
    ALLOWED_SESSION_WORKERS,
    OperatorApprovalService,
    canonical_workspace_id,
)

CONTRACT_VERSION = "1.0"
VALID_STATUSES = frozenset({
    "QUEUED",
    "DISPATCHED",
    "EVIDENCE_SUBMITTED",
    "REWORK_REQUIRED",
    "ACCEPTED",
    "CANCELLED",
})
DISPATCHABLE_STATUSES = frozenset({"QUEUED", "REWORK_REQUIRED"})
TERMINAL_STATUSES = frozenset({"ACCEPTED", "CANCELLED"})
SAFE_CONTEXT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}$")
SAFE_PROVIDER_RE = re.compile(r"^[a-z0-9][a-z0-9_.\-]{0,31}$")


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


def compute_task_snapshot_hash(
    *,
    canonical_workspace: str,
    objective: str,
    acceptance_criteria: list[str],
    worker: str,
    allowed_actions: list[str],
    payload: dict[str, Any],
) -> str:
    """Compute canonical SHA-256 hash pinning all task specification fields."""
    return _sha256_canonical(
        {
            "v": CONTRACT_VERSION,
            "canonical_workspace_id": canonical_workspace,
            "objective": objective,
            "acceptance_criteria": acceptance_criteria,
            "worker": worker,
            "allowed_actions": sorted(allowed_actions),
            "payload": payload,
        }
    )


def compute_evidence_hash(
    *,
    task_id: str,
    attempt: int,
    submitted_by: str,
    artifacts: list[Any],
    logs: list[Any],
    test_results: list[Any],
) -> str:
    """Compute canonical SHA-256 hash linking evidence immutably to task_id and attempt."""
    return _sha256_canonical(
        {
            "v": CONTRACT_VERSION,
            "task_id": task_id,
            "attempt": int(attempt),
            "submitted_by": submitted_by,
            "artifacts": artifacts,
            "logs": logs,
            "test_results": test_results,
        }
    )


def _validate_context_endpoint(endpoint: Any, label: str) -> dict[str, str]:
    if not isinstance(endpoint, dict):
        raise ValueError(f"{label} must be an object with context_id and provider")
    cid = str(endpoint.get("context_id") or "").strip()
    prov = str(endpoint.get("provider") or "").strip().lower()
    if not SAFE_CONTEXT_ID_RE.fullmatch(cid):
        raise ValueError(f"Invalid {label}.context_id")
    if not SAFE_PROVIDER_RE.fullmatch(prov):
        raise ValueError(f"Invalid {label}.provider")
    return {"context_id": cid, "provider": prov}


class SharedCollaborationStore:
    """SQLite-backed Shared Task State & Immutable Evidence Store for Cross-Context Collaboration."""

    def __init__(self, runtime_root: Path):
        self.runtime_root = Path(runtime_root).resolve()
        self.db_path = self.runtime_root / "state" / "collaboration_tasks.sqlite3"
        self._init_db()
        self.continuity = ContextContinuityManager(self.runtime_root)

    def _init_db(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.db_path, timeout=10)) as db, db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute(
                "CREATE TABLE IF NOT EXISTS collab_tasks ("
                "task_id TEXT PRIMARY KEY, "
                "correlation_id TEXT NOT NULL, "
                "parent_task_id TEXT, "
                "status TEXT NOT NULL, "
                "attempt INTEGER NOT NULL, "
                "snapshot_hash TEXT NOT NULL, "
                "contract_json TEXT NOT NULL, "
                "created_at TEXT NOT NULL, "
                "updated_at TEXT NOT NULL)"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS collab_evidence ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "task_id TEXT NOT NULL, "
                "attempt INTEGER NOT NULL, "
                "submitted_by TEXT NOT NULL, "
                "evidence_hash TEXT NOT NULL, "
                "evidence_json TEXT NOT NULL, "
                "created_at TEXT NOT NULL)"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS collab_reviews ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "task_id TEXT NOT NULL, "
                "attempt INTEGER NOT NULL, "
                "evidence_hash TEXT NOT NULL, "
                "decision TEXT NOT NULL, "
                "reviewed_by TEXT NOT NULL, "
                "instructions_json TEXT NOT NULL, "
                "created_at TEXT NOT NULL)"
            )

    def create_task(
        self,
        *,
        source: dict[str, str],
        target: dict[str, str],
        workspace: str | Path,
        objective: str,
        acceptance_criteria: list[str],
        worker: str,
        allowed_actions: list[str],
        payload: dict[str, Any] | None = None,
        task_id: str | None = None,
        correlation_id: str | None = None,
        parent_task_id: str | None = None,
        approval_id: str | None = None,
        session_grant_id: str | None = None,
        stop_epoch: int = 0,
        expires_at: str | None = None,
    ) -> dict[str, Any]:
        src = _validate_context_endpoint(source, "source")
        tgt = _validate_context_endpoint(target, "target")
        if src["context_id"] == tgt["context_id"]:
            raise ValueError("source.context_id and target.context_id must be distinct")

        obj_clean = str(objective or "").strip()
        if not obj_clean:
            raise ValueError("task.objective is required")
        if not isinstance(acceptance_criteria, list) or not acceptance_criteria:
            raise ValueError("task.acceptance_criteria must be a non-empty list")
        clean_criteria = [str(c).strip() for c in acceptance_criteria if str(c).strip()]
        if not clean_criteria:
            raise ValueError("task.acceptance_criteria must contain non-empty criteria")

        clean_worker = str(worker or "").strip()
        if clean_worker not in ALLOWED_SESSION_WORKERS:
            raise PermissionError(f"Disallowed worker: {clean_worker!r}")
        if not isinstance(allowed_actions, list) or not allowed_actions:
            raise ValueError("task.allowed_actions must be a non-empty list")
        clean_actions = sorted({str(a).strip() for a in allowed_actions})
        if any(a not in ALLOWED_SESSION_ACTIONS for a in clean_actions):
            raise PermissionError("task.allowed_actions contains disallowed action")

        clean_payload = dict(payload) if isinstance(payload, dict) else {}
        if payload is not None and not isinstance(payload, dict):
            raise ValueError("task.payload must be an object")

        canon_ws = canonical_workspace_id(workspace)
        tid = str(task_id or uuid.uuid4())
        cid = str(correlation_id or uuid.uuid4())
        idem = str(uuid.uuid4())
        snap = compute_task_snapshot_hash(
            canonical_workspace=canon_ws,
            objective=obj_clean,
            acceptance_criteria=clean_criteria,
            worker=clean_worker,
            allowed_actions=clean_actions,
            payload=clean_payload,
        )
        now_iso = _utc_now_iso()
        contract: dict[str, Any] = {
            "contract_version": CONTRACT_VERSION,
            "task_id": tid,
            "correlation_id": cid,
            "parent_task_id": parent_task_id,
            "source": src,
            "target": tgt,
            "workspace": {
                "canonical_workspace_id": canon_ws,
            },
            "task": {
                "objective": obj_clean,
                "acceptance_criteria": clean_criteria,
                "worker": clean_worker,
                "allowed_actions": clean_actions,
                "payload": clean_payload,
                "snapshot_hash": snap,
            },
            "authorization": {
                "approval_id": approval_id,
                "session_grant_id": session_grant_id,
                "stop_epoch": int(stop_epoch),
                "expires_at": expires_at,
            },
            "execution": {
                "status": "QUEUED",
                "attempt": 0,
                "idempotency_key": idem,
                "dispatch_receipt_id": None,
            },
            "evidence": {
                "artifacts": [],
                "logs": [],
                "test_results": [],
                "evidence_hash": None,
            },
            "review": {
                "decision": None,
                "reviewed_by": None,
                "rework_instructions": [],
            },
        }
        with closing(sqlite3.connect(self.db_path, timeout=10)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "INSERT INTO collab_tasks("
                "task_id, correlation_id, parent_task_id, status, attempt, snapshot_hash, "
                "contract_json, created_at, updated_at"
                ") VALUES (?,?,?,?,?,?,?,?,?)",
                (
                    tid,
                    cid,
                    parent_task_id,
                    "QUEUED",
                    0,
                    snap,
                    _canonical_json(contract),
                    now_iso,
                    now_iso,
                ),
            )
        self.continuity.register_context(
            context_id=src["context_id"],
            provider=src["provider"],
            task_id=tid,
            role="source",
            generation=1,
        )
        self.continuity.register_context(
            context_id=tgt["context_id"],
            provider=tgt["provider"],
            task_id=tid,
            role="target",
            generation=1,
        )
        return contract

    def get_task(self, task_id: str, *, include_history: bool = False) -> dict[str, Any]:
        with closing(sqlite3.connect(self.db_path, timeout=10)) as db:
            db.row_factory = sqlite3.Row
            row = db.execute(
                "SELECT * FROM collab_tasks WHERE task_id = ?", (task_id,)
            ).fetchone()
            if row is None:
                raise KeyError(f"Unknown collaboration task: {task_id}")
            contract = json.loads(row["contract_json"])
            if not include_history:
                return contract
            ev_rows = db.execute(
                "SELECT attempt, submitted_by, evidence_hash, evidence_json, created_at "
                "FROM collab_evidence WHERE task_id = ? ORDER BY id ASC",
                (task_id,),
            ).fetchall()
            rev_rows = db.execute(
                "SELECT attempt, evidence_hash, decision, reviewed_by, instructions_json, created_at "
                "FROM collab_reviews WHERE task_id = ? ORDER BY id ASC",
                (task_id,),
            ).fetchall()
            return {
                "contract": contract,
                "evidence_history": [
                    {
                        "attempt": int(r["attempt"]),
                        "submitted_by": r["submitted_by"],
                        "evidence_hash": r["evidence_hash"],
                        "evidence": json.loads(r["evidence_json"]),
                        "created_at": r["created_at"],
                    }
                    for r in ev_rows
                ],
                "review_history": [
                    {
                        "attempt": int(r["attempt"]),
                        "evidence_hash": r["evidence_hash"],
                        "decision": r["decision"],
                        "reviewed_by": r["reviewed_by"],
                        "rework_instructions": json.loads(r["instructions_json"]),
                        "created_at": r["created_at"],
                    }
                    for r in rev_rows
                ],
            }

    def verify_contract_snapshot(self, contract: dict[str, Any]) -> str:
        """Recompute snapshot_hash and fail closed on any task-spec tampering."""
        task = contract["task"]
        live_snap = compute_task_snapshot_hash(
            canonical_workspace=contract["workspace"]["canonical_workspace_id"],
            objective=task["objective"],
            acceptance_criteria=task["acceptance_criteria"],
            worker=task["worker"],
            allowed_actions=task["allowed_actions"],
            payload=task["payload"],
        )
        if live_snap != task.get("snapshot_hash"):
            raise PermissionError("Shared task contract snapshot_hash mismatch; refusing operation")
        return live_snap

    def record_dispatch(
        self,
        task_id: str,
        *,
        session_grant_id: str,
        stop_epoch: int,
        expires_at: str,
        dispatch_receipt_id: str,
        expected_snapshot_hash: str,
    ) -> dict[str, Any]:
        now_iso = _utc_now_iso()
        with closing(sqlite3.connect(self.db_path, timeout=10)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.row_factory = sqlite3.Row
            row = db.execute("SELECT * FROM collab_tasks WHERE task_id = ?", (task_id,)).fetchone()
            if row is None:
                raise KeyError(f"Unknown collaboration task: {task_id}")
            contract = json.loads(row["contract_json"])
            live_snap = self.verify_contract_snapshot(contract)
            if live_snap != expected_snapshot_hash or live_snap != row["snapshot_hash"]:
                raise PermissionError("Shared task contract snapshot mismatch during dispatch")
            cur_status = contract["execution"]["status"]
            if cur_status not in DISPATCHABLE_STATUSES:
                raise PermissionError(f"Task cannot be dispatched from status {cur_status}")
            next_attempt = int(contract["execution"]["attempt"]) + 1
            contract["authorization"]["session_grant_id"] = session_grant_id
            contract["authorization"]["stop_epoch"] = int(stop_epoch)
            contract["authorization"]["expires_at"] = expires_at
            contract["execution"]["status"] = "DISPATCHED"
            contract["execution"]["attempt"] = next_attempt
            contract["execution"]["dispatch_receipt_id"] = dispatch_receipt_id
            db.execute(
                "UPDATE collab_tasks SET status=?, attempt=?, contract_json=?, updated_at=? "
                "WHERE task_id=?",
                ("DISPATCHED", next_attempt, _canonical_json(contract), now_iso, task_id),
            )
            return contract

    def submit_evidence(
        self,
        task_id: str,
        *,
        submitted_by: str,
        artifacts: list[Any] | None = None,
        logs: list[Any] | None = None,
        test_results: list[Any] | None = None,
    ) -> dict[str, Any]:
        sub = str(submitted_by or "").strip()
        if not SAFE_CONTEXT_ID_RE.fullmatch(sub):
            raise ValueError("Invalid submitted_by context_id")
        art_list = list(artifacts or [])
        log_list = list(logs or [])
        test_list = list(test_results or [])
        now_iso = _utc_now_iso()

        with closing(sqlite3.connect(self.db_path, timeout=10)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.row_factory = sqlite3.Row
            row = db.execute("SELECT * FROM collab_tasks WHERE task_id = ?", (task_id,)).fetchone()
            if row is None:
                raise KeyError(f"Unknown collaboration task: {task_id}")
            contract = json.loads(row["contract_json"])
            self.verify_contract_snapshot(contract)
            cur_status = contract["execution"]["status"]
            if cur_status in TERMINAL_STATUSES:
                raise PermissionError(f"Cannot submit evidence for terminal task ({cur_status})")
            if cur_status != "DISPATCHED":
                raise PermissionError(f"Task must be DISPATCHED before submitting evidence (current: {cur_status})")
            self.continuity.assert_context_active(sub, task_id=task_id)
            if sub != contract["target"]["context_id"]:
                raise PermissionError("Only the assigned target context may submit evidence for this task")

            attempt = int(contract["execution"]["attempt"])
            ev_hash = compute_evidence_hash(
                task_id=task_id,
                attempt=attempt,
                submitted_by=sub,
                artifacts=art_list,
                logs=log_list,
                test_results=test_list,
            )
            evidence_obj = {
                "artifacts": art_list,
                "logs": log_list,
                "test_results": test_list,
                "evidence_hash": ev_hash,
            }
            contract["evidence"] = evidence_obj
            contract["execution"]["status"] = "EVIDENCE_SUBMITTED"
            db.execute(
                "INSERT INTO collab_evidence("
                "task_id, attempt, submitted_by, evidence_hash, evidence_json, created_at"
                ") VALUES (?,?,?,?,?,?)",
                (task_id, attempt, sub, ev_hash, _canonical_json(evidence_obj), now_iso),
            )
            db.execute(
                "UPDATE collab_tasks SET status=?, contract_json=?, updated_at=? WHERE task_id=?",
                ("EVIDENCE_SUBMITTED", _canonical_json(contract), now_iso, task_id),
            )
            return contract

    def review_task(
        self,
        task_id: str,
        *,
        reviewed_by: str,
        decision: str,
        expected_evidence_hash: str,
        rework_instructions: list[str] | None = None,
    ) -> dict[str, Any]:
        reviewer = str(reviewed_by or "").strip()
        dec = str(decision or "").strip().upper()
        if dec not in ("ACCEPT", "REWORK"):
            raise ValueError("Review decision must be 'ACCEPT' or 'REWORK'")
        if not isinstance(expected_evidence_hash, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_evidence_hash):
            raise PermissionError("Missing or invalid expected_evidence_hash")
        instr = [str(x).strip() for x in (rework_instructions or []) if str(x).strip()]
        if dec == "REWORK" and not instr:
            raise ValueError("REWORK decision requires non-empty rework_instructions")
        now_iso = _utc_now_iso()

        with closing(sqlite3.connect(self.db_path, timeout=10)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.row_factory = sqlite3.Row
            row = db.execute("SELECT * FROM collab_tasks WHERE task_id = ?", (task_id,)).fetchone()
            if row is None:
                raise KeyError(f"Unknown collaboration task: {task_id}")
            contract = json.loads(row["contract_json"])
            self.verify_contract_snapshot(contract)

            cur_status = contract["execution"]["status"]
            if cur_status in TERMINAL_STATUSES:
                raise PermissionError(f"Task is already terminal ({cur_status})")
            if cur_status != "EVIDENCE_SUBMITTED":
                raise PermissionError(f"Task has no submitted evidence ready for review (current: {cur_status})")

            # Strict separation of duties + retired context fencing:
            # Context B cannot self-review, and a retired source context cannot act.
            if reviewer != "operator":
                self.continuity.assert_context_active(reviewer, task_id=task_id)
            if reviewer == contract["target"]["context_id"]:
                raise PermissionError("Target context cannot review or accept its own task")
            if reviewer not in (contract["source"]["context_id"], "operator"):
                raise PermissionError("Only the source context or operator may review this task")

            live_ev_hash = contract["evidence"].get("evidence_hash")
            if live_ev_hash != expected_evidence_hash:
                raise PermissionError("Evidence hash mismatch; refusing review of unverified evidence")

            new_status = "ACCEPTED" if dec == "ACCEPT" else "REWORK_REQUIRED"
            contract["review"] = {
                "decision": dec,
                "reviewed_by": reviewer,
                "rework_instructions": instr if dec == "REWORK" else [],
            }
            contract["execution"]["status"] = new_status
            attempt = int(contract["execution"]["attempt"])

            db.execute(
                "INSERT INTO collab_reviews("
                "task_id, attempt, evidence_hash, decision, reviewed_by, instructions_json, created_at"
                ") VALUES (?,?,?,?,?,?,?)",
                (
                    task_id,
                    attempt,
                    live_ev_hash,
                    dec,
                    reviewer,
                    _canonical_json(contract["review"]["rework_instructions"]),
                    now_iso,
                ),
            )
            db.execute(
                "UPDATE collab_tasks SET status=?, contract_json=?, updated_at=? WHERE task_id=?",
                (new_status, _canonical_json(contract), now_iso, task_id),
            )
            return contract


class SharedContractAdapter:
    """Routes Shared Task Contract delegations through OperatorApprovalService -> ActionPolicy -> ExternalMCPProxy.

    Preserves ActionPolicy + DispatchReceipt as the sole dispatch authorization
    boundary and ExternalMCPProxy as a pure transport layer.
    """

    def __init__(
        self,
        *,
        runtime_root: Path,
        repo_root: Path,
        approval_service: OperatorApprovalService,
        proxy: ExternalMCPProxy,
        store: SharedCollaborationStore | None = None,
    ):
        self.runtime_root = Path(runtime_root).resolve()
        self.repo_root = Path(repo_root).resolve()
        self.approval = approval_service
        self.proxy = proxy
        self.store = store or SharedCollaborationStore(self.runtime_root)

    def delegate_via_proxy(
        self,
        *,
        task_id: str,
        session_grant_id: str,
        action_nonce: str,
        proxy_tool_name: str,
        proxy_arguments: dict[str, Any],
        workspace: str | Path | None = None,
        worker: str | None = None,
        acting_context_id: str | None = None,
        actor: str = "operator",
    ) -> dict[str, Any]:
        """Authorize a Shared Task Contract delegation and deliver it via ExternalMCPProxy."""
        contract = self.store.get_task(task_id)
        live_snap = self.store.verify_contract_snapshot(contract)

        # Single Active Execution Authority fencing: retired source contexts cannot re-dispatch.
        caller_ctx = str(acting_context_id).strip() if acting_context_id is not None else contract["source"]["context_id"]
        self.store.continuity.assert_context_active(caller_ctx, task_id=task_id)
        if caller_ctx != contract["source"]["context_id"]:
            raise PermissionError(
                f"Context {caller_ctx} is not the active source context ({contract['source']['context_id']}) for task {task_id}"
            )

        cur_status = contract["execution"]["status"]
        if cur_status not in DISPATCHABLE_STATUSES:
            raise PermissionError(f"Task {task_id} is not dispatchable (status: {cur_status})")

        req_ws = canonical_workspace_id(workspace) if workspace is not None else contract["workspace"]["canonical_workspace_id"]
        if req_ws != contract["workspace"]["canonical_workspace_id"]:
            raise PermissionError("Delegation workspace does not match Shared Task Contract workspace")
        req_worker = str(worker).strip() if worker is not None else contract["task"]["worker"]
        if req_worker != contract["task"]["worker"]:
            raise PermissionError("Delegation worker does not match Shared Task Contract worker")
        if "external_mcp_call" not in contract["task"]["allowed_actions"]:
            raise PermissionError("Shared Task Contract does not allow external_mcp_call")

        # 1. Build exact reviewed call claims from ExternalMCPProxy (fails closed if unapproved).
        claims = self.proxy.reviewed_call_claims(proxy_tool_name, proxy_arguments)

        # 2. Authorize via OperatorApprovalService (checks workspace, worker, action, expiry,
        #    stop_epoch, and per-action nonce) -> mints single-use ActionPolicy token.
        issued = self.approval.issue_action_grant_from_session(
            grant_id=session_grant_id,
            workspace=req_ws,
            worker=req_worker,
            action="external_mcp_call",
            arguments=claims,
            action_nonce=action_nonce,
            actor=actor,
        )

        # 3. Deliver through ExternalMCPProxy transport, which independently runs
        #    ActionPolicy.consume("external_mcp_call", claims, token) -> DispatchReceipt.
        rpc_resp = self.proxy.handle_message(
            {
                "jsonrpc": "2.0",
                "id": f"collab-{task_id}-{action_nonce}",
                "method": "tools/call",
                "params": {
                    "name": proxy_tool_name,
                    "arguments": {
                        "arguments": proxy_arguments,
                        "action_grant": issued["token"],
                    },
                },
            }
        )
        if not isinstance(rpc_resp, dict) or "error" in rpc_resp:
            raise PermissionError(f"Proxy transport rejected delegation: {rpc_resp}")
        result_obj = rpc_resp.get("result") or {}
        if result_obj.get("isError"):
            text_err = ""
            content = result_obj.get("content") or []
            if content and isinstance(content[0], dict):
                text_err = str(content[0].get("text") or "")
            raise PermissionError(f"Proxy transport execution failed: {text_err}")

        receipt_id = hashlib.sha256(issued["token"].encode("ascii")).hexdigest()[:24]
        updated = self.store.record_dispatch(
            task_id,
            session_grant_id=session_grant_id,
            stop_epoch=issued["epoch"],
            expires_at=issued["expires_at_iso"],
            dispatch_receipt_id=receipt_id,
            expected_snapshot_hash=live_snap,
        )
        return {
            "ok": True,
            "contract": updated,
            "transport_result": result_obj,
        }
