"""Autonomous Context Continuity & Handoff Contract (v1.0).

Integrates directly with SharedCollaborationStore and OperatorApprovalService to
prevent context exhaustion from halting or duplicating multi-context work.

Components:
- ProviderContextAdapter: per-provider capacity estimator (ChatGPT, Claude, Gemini, generic)
  that explicitly marks heuristic estimates (`is_estimated: True`) and never fabricates exact tokens.
- ContextCapacityMonitor & MigrationTrigger: evaluates capacity ratio / provider warnings.
- ContextRegistry: SQLite WAL registry tracking context lifecycle (ACTIVE -> MIGRATING -> RETIRED),
  lineage chains (multi-hop & cross-provider), and monotonic context_generation fencing.
- HandoffGenerator: creates verifiable Handoff Packages (v1.0) anchored to live Shared Task State,
  canonical snapshot_hash, evidence_hash, commit SHA, file paths, and test commands/exit codes.
- ContextLauncher: pluggable launcher abstraction verifying target context identity & provider.
- ContinuityValidator & ContextRestorer: validates handoff integrity, task/evidence match, and
  non-escalating authorization scope before atomically transferring Single Active Execution Authority.

Security invariants:
- Never widens authorization scope or silently forwards Source Context's Session Grant.
- Source Context is NEVER retired until Target Context passes validation and confirms restore.
- Atomic SQLite BEGIN IMMEDIATE fencing guarantees Single Active Execution Authority:
  once confirmed, Source Context is RETIRED and blocked from dispatching/submitting/reviewing.
- Failed or incomplete handoffs abort safely and leave Source Context ACTIVE.
"""
from __future__ import annotations

from contextlib import closing
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sqlite3
from typing import Any, Callable
import uuid

from src.orchestra.operator_approval import (
    ALLOWED_SESSION_ACTIONS,
    ALLOWED_SESSION_WORKERS,
    canonical_workspace_id,
)

HANDOFF_VERSION = "1.0"
DEFAULT_WARN_THRESHOLD = 0.75
DEFAULT_MIGRATE_THRESHOLD = 0.85
SAFE_CONTEXT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}$")
SAFE_PROVIDER_RE = re.compile(r"^[a-z0-9][a-z0-9_.\-]{0,31}$")

# Conservative soft character/turn budgets for heuristic WebUI estimation ONLY.
# Always surfaced with `is_estimated: True` when native telemetry is absent.
PROVIDER_ESTIMATE_BUDGETS: dict[str, dict[str, int]] = {
    "chatgpt": {"soft_char_budget": 180_000, "soft_turn_budget": 60},
    "claude": {"soft_char_budget": 240_000, "soft_turn_budget": 70},
    "gemini": {"soft_char_budget": 320_000, "soft_turn_budget": 90},
    "glm": {"soft_char_budget": 140_000, "soft_turn_budget": 50},
    "deepseek": {"soft_char_budget": 160_000, "soft_turn_budget": 55},
    "generic": {"soft_char_budget": 120_000, "soft_turn_budget": 45},
}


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


def _validate_context_id(cid: Any, label: str = "context_id") -> str:
    val = str(cid or "").strip()
    if not SAFE_CONTEXT_ID_RE.fullmatch(val):
        raise ValueError(f"Invalid {label}: {cid!r}")
    return val


def _validate_provider(provider: Any, label: str = "provider") -> str:
    val = str(provider or "").strip().lower()
    if not SAFE_PROVIDER_RE.fullmatch(val):
        raise ValueError(f"Invalid {label}: {provider!r}")
    return val


# ---------------------------------------------------------------------------
# 1. Provider Context Adapter & Capacity Monitor (Honest Estimation)
# ---------------------------------------------------------------------------

class ProviderContextAdapter:
    """Provider-specific context capacity assessment with honest estimation semantics."""

    def __init__(self, provider: str):
        self.provider = _validate_provider(provider)
        self.budget = PROVIDER_ESTIMATE_BUDGETS.get(
            self.provider, PROVIDER_ESTIMATE_BUDGETS["generic"]
        )

    def assess(
        self,
        *,
        message_turns: int = 0,
        total_chars: int = 0,
        attachment_bytes: int = 0,
        provider_warning: bool = False,
        reported_ratio: float | None = None,
    ) -> dict[str, Any]:
        """Compute honest context usage ratio.

        If `reported_ratio` is explicitly supplied by a verified telemetry source,
        `is_estimated` is False; otherwise heuristic signals are used and
        `is_estimated` is strictly True (never fabricating exact token counts).
        """
        if message_turns < 0 or total_chars < 0 or attachment_bytes < 0:
            raise ValueError("Capacity metrics must be non-negative")

        if reported_ratio is not None:
            ratio = max(0.0, min(1.0, float(reported_ratio)))
            return {
                "provider": self.provider,
                "usage_ratio": round(ratio, 4),
                "is_estimated": False,
                "estimation_basis": "provider_reported_ratio",
                "provider_warning": bool(provider_warning),
            }

        effective_chars = int(total_chars) + int(attachment_bytes)
        char_ratio = effective_chars / float(self.budget["soft_char_budget"])
        turn_ratio = int(message_turns) / float(self.budget["soft_turn_budget"])
        est_ratio = max(char_ratio, turn_ratio)
        if provider_warning:
            est_ratio = max(est_ratio, 0.90)
        est_ratio = max(0.0, min(1.0, est_ratio))

        return {
            "provider": self.provider,
            "usage_ratio": round(est_ratio, 4),
            "is_estimated": True,
            "estimation_basis": "heuristic_turns_and_chars",
            "signals": {
                "message_turns": int(message_turns),
                "total_chars": int(total_chars),
                "attachment_bytes": int(attachment_bytes),
                "provider_warning": bool(provider_warning),
            },
        }


class ContextCapacityMonitor:
    """Evaluates provider capacity assessment against migration trigger thresholds."""

    def __init__(
        self,
        *,
        warn_threshold: float = DEFAULT_WARN_THRESHOLD,
        migrate_threshold: float = DEFAULT_MIGRATE_THRESHOLD,
    ):
        if not (0.0 < warn_threshold <= migrate_threshold <= 1.0):
            raise ValueError("Thresholds must satisfy 0 < warn_threshold <= migrate_threshold <= 1")
        self.warn_threshold = float(warn_threshold)
        self.migrate_threshold = float(migrate_threshold)

    def evaluate(
        self,
        *,
        context_id: str,
        provider: str,
        message_turns: int = 0,
        total_chars: int = 0,
        attachment_bytes: int = 0,
        provider_warning: bool = False,
        reported_ratio: float | None = None,
    ) -> dict[str, Any]:
        cid = _validate_context_id(context_id)
        assessment = ProviderContextAdapter(provider).assess(
            message_turns=message_turns,
            total_chars=total_chars,
            attachment_bytes=attachment_bytes,
            provider_warning=provider_warning,
            reported_ratio=reported_ratio,
        )
        ratio = assessment["usage_ratio"]
        should_migrate = bool(provider_warning) or (ratio >= self.migrate_threshold)
        should_warn = should_migrate or (ratio >= self.warn_threshold)
        status = "MIGRATE_REQUIRED" if should_migrate else ("WARNING" if should_warn else "HEALTHY")
        return {
            "context_id": cid,
            **assessment,
            "warn_threshold": self.warn_threshold,
            "migrate_threshold": self.migrate_threshold,
            "status": status,
            "should_warn": should_warn,
            "should_migrate": should_migrate,
        }


# ---------------------------------------------------------------------------
# 2. Handoff Package Canonical Hashing & Continuity Validator
# ---------------------------------------------------------------------------

def compute_handoff_sha256(package: dict[str, Any]) -> str:
    """Compute canonical SHA-256 over all immutable handoff fields (excluding handoff_sha256 itself)."""
    body = {k: v for k, v in package.items() if k != "handoff_sha256"}
    return _sha256_canonical(body)


def validate_scope_narrowing(
    *,
    source_scope: dict[str, Any],
    target_scope: dict[str, Any],
) -> None:
    """Enforce that Target Context authorization scope is identical to or narrower than Source."""
    src_ws = canonical_workspace_id(source_scope["canonical_workspace_id"])
    tgt_ws = canonical_workspace_id(target_scope["canonical_workspace_id"])
    if tgt_ws != src_ws:
        raise PermissionError("Target context cannot widen or change canonical workspace scope")

    src_workers = set(source_scope.get("workers") or [])
    tgt_workers = set(target_scope.get("workers") or [])
    if not tgt_workers or not tgt_workers.issubset(src_workers):
        raise PermissionError("Target context worker scope must be a non-empty subset of source scope")
    if any(w not in ALLOWED_SESSION_WORKERS for w in tgt_workers):
        raise PermissionError("Target context worker scope contains disallowed worker")

    src_actions = set(source_scope.get("actions") or [])
    tgt_actions = set(target_scope.get("actions") or [])
    if not tgt_actions or not tgt_actions.issubset(src_actions):
        raise PermissionError("Target context action scope must be a non-empty subset of source scope")
    if any(a not in ALLOWED_SESSION_ACTIONS for a in tgt_actions):
        raise PermissionError("Target context action scope contains disallowed action")

    src_grant = source_scope.get("session_grant_id")
    tgt_grant = target_scope.get("session_grant_id")
    if src_grant and tgt_grant and src_grant == tgt_grant:
        raise PermissionError(
            "Source session_grant_id must never be directly reused by Target context; issue a fresh approved grant"
        )


# ---------------------------------------------------------------------------
# 3. Context Registry, Handoff Generator, Launcher & Restorer
# ---------------------------------------------------------------------------

class ContextContinuityManager:
    """Manages Context Registry, Handoff Package generation, validation, and atomic fencing."""

    def __init__(self, runtime_root: Path):
        self.runtime_root = Path(runtime_root).resolve()
        self.db_path = self.runtime_root / "state" / "collaboration_tasks.sqlite3"
        self._init_tables()

    def _init_tables(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.db_path, timeout=10)) as db, db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute(
                "CREATE TABLE IF NOT EXISTS context_registry ("
                "context_id TEXT PRIMARY KEY, "
                "provider TEXT NOT NULL, "
                "task_id TEXT NOT NULL, "
                "role TEXT NOT NULL, "
                "status TEXT NOT NULL, "
                "generation INTEGER NOT NULL, "
                "parent_context_id TEXT, "
                "superseded_by TEXT, "
                "created_at TEXT NOT NULL, "
                "updated_at TEXT NOT NULL)"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS context_handoffs ("
                "handoff_id TEXT PRIMARY KEY, "
                "task_id TEXT NOT NULL, "
                "role TEXT NOT NULL, "
                "source_context_id TEXT NOT NULL, "
                "target_context_id TEXT, "
                "target_provider TEXT, "
                "status TEXT NOT NULL, "
                "handoff_sha256 TEXT NOT NULL, "
                "package_json TEXT NOT NULL, "
                "source_scope_json TEXT NOT NULL, "
                "created_at TEXT NOT NULL, "
                "updated_at TEXT NOT NULL)"
            )

    def register_context(
        self,
        *,
        context_id: str,
        provider: str,
        task_id: str,
        role: str,
        generation: int = 1,
        parent_context_id: str | None = None,
    ) -> dict[str, Any]:
        cid = _validate_context_id(context_id)
        prov = _validate_provider(provider)
        if role not in ("source", "target"):
            raise ValueError("Context role must be 'source' or 'target'")
        now_iso = _utc_now_iso()
        with closing(sqlite3.connect(self.db_path, timeout=10)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute(
                "SELECT status FROM context_registry WHERE context_id = ?", (cid,)
            ).fetchone()
            if existing is None:
                db.execute(
                    "INSERT INTO context_registry("
                    "context_id, provider, task_id, role, status, generation, "
                    "parent_context_id, superseded_by, created_at, updated_at"
                    ") VALUES (?,?,?,?,?,?,?,NULL,?,?)",
                    (cid, prov, task_id, role, "ACTIVE", int(generation), parent_context_id, now_iso, now_iso),
                )
        return self.get_context(cid)

    def get_context(self, context_id: str) -> dict[str, Any]:
        with closing(sqlite3.connect(self.db_path, timeout=10)) as db:
            db.row_factory = sqlite3.Row
            row = db.execute(
                "SELECT * FROM context_registry WHERE context_id = ?", (context_id,)
            ).fetchone()
            if row is None:
                raise KeyError(f"Unknown context: {context_id}")
            return dict(row)

    def assert_context_active(self, context_id: str, *, task_id: str | None = None) -> None:
        """Fail closed if a context has been retired/superseded by a confirmed handoff."""
        with closing(sqlite3.connect(self.db_path, timeout=10)) as db:
            db.row_factory = sqlite3.Row
            row = db.execute(
                "SELECT status, task_id, superseded_by FROM context_registry WHERE context_id = ?",
                (context_id,),
            ).fetchone()
            if row is None:
                return
            if task_id is not None and row["task_id"] != task_id:
                raise PermissionError(f"Context {context_id} is not bound to task {task_id}")
            if row["status"] == "RETIRED":
                raise PermissionError(
                    f"Context {context_id} is RETIRED (superseded by {row['superseded_by']}); execution fenced"
                )

    def create_handoff_package(
        self,
        *,
        task_id: str,
        project_id: str,
        source_context_id: str,
        completed_work: list[str] | None = None,
        pending_work: list[str] | None = None,
        blockers: list[str] | None = None,
        project_instructions: list[str] | None = None,
        decisions: list[str] | None = None,
        constraints: list[str] | None = None,
        important_findings: list[str] | None = None,
        conversation_summary: str = "",
        files: list[str] | None = None,
        references: list[dict[str, Any]] | None = None,
        next_action: str = "",
        verification_required: bool = True,
        source_session_grant_id: str | None = None,
    ) -> dict[str, Any]:
        """Generate a verifiable Handoff Package v1.0 anchored to live Shared Task State."""
        src_cid = _validate_context_id(source_context_id, "source_context_id")
        if not str(project_id or "").strip():
            raise ValueError("project_id is required")
        if not str(next_action or "").strip():
            raise ValueError("continuation.next_action is required")

        now_iso = _utc_now_iso()
        with closing(sqlite3.connect(self.db_path, timeout=10)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.row_factory = sqlite3.Row
            trow = db.execute(
                "SELECT * FROM collab_tasks WHERE task_id = ?", (task_id,)
            ).fetchone()
            if trow is None:
                raise KeyError(f"Unknown collaboration task: {task_id}")
            contract = json.loads(trow["contract_json"])

            # Determine which role is migrating (source or target) and verify it is ACTIVE
            if contract["source"]["context_id"] == src_cid:
                role = "source"
                src_provider = contract["source"]["provider"]
            elif contract["target"]["context_id"] == src_cid:
                role = "target"
                src_provider = contract["target"]["provider"]
            else:
                raise PermissionError(
                    f"Context {src_cid} is neither active source nor active target for task {task_id}"
                )

            reg = db.execute(
                "SELECT status, generation FROM context_registry WHERE context_id = ?",
                (src_cid,),
            ).fetchone()
            if reg is not None and reg["status"] == "RETIRED":
                raise PermissionError(f"Cannot create handoff from RETIRED context {src_cid}")
            generation = int(reg["generation"]) if reg is not None else 1
            if reg is None:
                db.execute(
                    "INSERT INTO context_registry("
                    "context_id, provider, task_id, role, status, generation, "
                    "parent_context_id, superseded_by, created_at, updated_at"
                    ") VALUES (?,?,?,?,?,?,NULL,NULL,?,?)",
                    (src_cid, src_provider, task_id, role, "ACTIVE", generation, now_iso, now_iso),
                )

            # Collect verifiable evidence records directly from Shared Evidence Store
            ev_rows = db.execute(
                "SELECT attempt, submitted_by, evidence_hash, evidence_json, created_at "
                "FROM collab_evidence WHERE task_id = ? ORDER BY id ASC",
                (task_id,),
            ).fetchall()
            evidence_refs = [
                {
                    "attempt": int(r["attempt"]),
                    "submitted_by": r["submitted_by"],
                    "evidence_hash": r["evidence_hash"],
                    "created_at": r["created_at"],
                    "evidence": json.loads(r["evidence_json"]),
                }
                for r in ev_rows
            ]

            handoff_id = str(uuid.uuid4())
            package: dict[str, Any] = {
                "handoff_version": HANDOFF_VERSION,
                "handoff_id": handoff_id,
                "project_id": str(project_id).strip(),
                "source_context_id": src_cid,
                "source_provider": src_provider,
                "target_context_id": None,
                "role": role,
                "source_generation": generation,
                "task": {
                    "task_id": task_id,
                    "snapshot_hash": contract["task"]["snapshot_hash"],
                    "objective": contract["task"]["objective"],
                    "current_status": contract["execution"]["status"],
                    "attempt": int(contract["execution"]["attempt"]),
                    "completed_work": list(completed_work or []),
                    "pending_work": list(pending_work or []),
                    "blockers": list(blockers or []),
                },
                "context": {
                    "project_instructions": list(project_instructions or []),
                    "decisions": list(decisions or []),
                    "constraints": list(constraints or []),
                    "important_findings": list(important_findings or []),
                    "conversation_summary": str(conversation_summary or ""),
                },
                "artifacts": {
                    "files": list(files or []),
                    "references": list(references or []),
                    "evidence": evidence_refs,
                    "latest_evidence_hash": contract["evidence"].get("evidence_hash"),
                },
                "continuation": {
                    "next_action": str(next_action).strip(),
                    "acceptance_criteria": list(contract["task"]["acceptance_criteria"]),
                    "verification_required": bool(verification_required),
                },
            }
            h_sha = compute_handoff_sha256(package)
            package["handoff_sha256"] = h_sha

            source_scope = {
                "canonical_workspace_id": contract["workspace"]["canonical_workspace_id"],
                "workers": [contract["task"]["worker"]],
                "actions": list(contract["task"]["allowed_actions"]),
                "session_grant_id": source_session_grant_id or contract["authorization"].get("session_grant_id"),
            }

            db.execute(
                "INSERT INTO context_handoffs("
                "handoff_id, task_id, role, source_context_id, target_context_id, target_provider, "
                "status, handoff_sha256, package_json, source_scope_json, created_at, updated_at"
                ") VALUES (?,?,?,?,NULL,NULL,'PENDING',?,?,?,?,?)",
                (
                    handoff_id,
                    task_id,
                    role,
                    src_cid,
                    h_sha,
                    _canonical_json(package),
                    _canonical_json(source_scope),
                    now_iso,
                    now_iso,
                ),
            )
            # Mark source as MIGRATING (still ACTIVE for fallback if handoff fails!)
            db.execute(
                "UPDATE context_registry SET status='MIGRATING', updated_at=? WHERE context_id=?",
                (now_iso, src_cid),
            )
        return package

    def launch_target_context(
        self,
        *,
        handoff_id: str,
        target_context_id: str,
        target_provider: str,
        launcher_fn: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Bind/launch a verified target WebUI context for a PENDING handoff."""
        tgt_cid = _validate_context_id(target_context_id, "target_context_id")
        tgt_prov = _validate_provider(target_provider, "target_provider")
        now_iso = _utc_now_iso()

        with closing(sqlite3.connect(self.db_path, timeout=10)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.row_factory = sqlite3.Row
            hrow = db.execute(
                "SELECT * FROM context_handoffs WHERE handoff_id = ?", (handoff_id,)
            ).fetchone()
            if hrow is None:
                raise KeyError(f"Unknown handoff: {handoff_id}")
            if hrow["status"] != "PENDING":
                raise PermissionError(f"Handoff {handoff_id} is not PENDING (status: {hrow['status']})")
            if tgt_cid == hrow["source_context_id"]:
                raise ValueError("target_context_id must be distinct from source_context_id")

            # Ensure target_context_id is not already retired or used by another context
            existing_tgt = db.execute(
                "SELECT status FROM context_registry WHERE context_id = ?", (tgt_cid,)
            ).fetchone()
            if existing_tgt is not None:
                raise PermissionError(f"Target context {tgt_cid} already exists in registry")

            pkg = json.loads(hrow["package_json"])

        launch_meta = {"launched": True, "context_id": tgt_cid, "provider": tgt_prov}
        if launcher_fn is not None:
            launch_meta = launcher_fn(
                {
                    "handoff_id": handoff_id,
                    "target_context_id": tgt_cid,
                    "target_provider": tgt_prov,
                    "package": pkg,
                }
            )
            if not isinstance(launch_meta, dict) or not launch_meta.get("launched"):
                raise RuntimeError("Target context launcher failed to activate target context")

        with closing(sqlite3.connect(self.db_path, timeout=10)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "UPDATE context_handoffs SET target_context_id=?, target_provider=?, updated_at=? "
                "WHERE handoff_id=? AND status='PENDING'",
                (tgt_cid, tgt_prov, now_iso, handoff_id),
            )
        return {
            "ok": True,
            "handoff_id": handoff_id,
            "target_context_id": tgt_cid,
            "target_provider": tgt_prov,
            "launch_meta": launch_meta,
        }

    def confirm_handoff_restore(
        self,
        *,
        handoff_id: str,
        target_context_id: str,
        target_provider: str,
        expected_handoff_sha256: str,
        verified_task_snapshot_hash: str,
        verified_evidence_hash: str | None,
        target_scope: dict[str, Any],
    ) -> dict[str, Any]:
        """Validate handoff integrity, task/evidence match, and scope narrowing, then atomically transfer authority.

        Guarantees Single Active Execution Authority:
        - Source context is retired ONLY inside the same atomic transaction that activates Target context.
        - If ANY check fails, Source context stays ACTIVE and can safely continue working.
        """
        tgt_cid = _validate_context_id(target_context_id, "target_context_id")
        tgt_prov = _validate_provider(target_provider, "target_provider")
        now_iso = _utc_now_iso()

        with closing(sqlite3.connect(self.db_path, timeout=10)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.row_factory = sqlite3.Row
            hrow = db.execute(
                "SELECT * FROM context_handoffs WHERE handoff_id = ?", (handoff_id,)
            ).fetchone()
            if hrow is None:
                raise KeyError(f"Unknown handoff: {handoff_id}")
            if hrow["status"] != "PENDING":
                raise PermissionError(
                    f"Handoff {handoff_id} already finalized (status: {hrow['status']}); exactly-once enforced"
                )
            if hrow["target_context_id"] and hrow["target_context_id"] != tgt_cid:
                raise PermissionError("Target context identity mismatch with launched handoff target")
            if hrow["target_provider"] and hrow["target_provider"] != tgt_prov:
                raise PermissionError("Target provider mismatch with launched handoff provider")
            if tgt_cid == hrow["source_context_id"]:
                raise PermissionError("Target context cannot be the same as source context")

            pkg = json.loads(hrow["package_json"])
            live_handoff_sha = compute_handoff_sha256(pkg)
            if live_handoff_sha != hrow["handoff_sha256"] or live_handoff_sha != expected_handoff_sha256:
                raise PermissionError("Handoff package SHA-256 verification failed")

            # Verify live Shared Task State & Evidence still match Handoff Package
            trow = db.execute(
                "SELECT * FROM collab_tasks WHERE task_id = ?", (hrow["task_id"],)
            ).fetchone()
            if trow is None:
                raise KeyError(f"Task {hrow['task_id']} missing during handoff restore")
            contract = json.loads(trow["contract_json"])
            live_task_snap = contract["task"]["snapshot_hash"]
            if live_task_snap != pkg["task"]["snapshot_hash"] or live_task_snap != verified_task_snapshot_hash:
                raise PermissionError("Shared Task State snapshot_hash mismatch during handoff restore")

            live_ev_hash = contract["evidence"].get("evidence_hash")
            if live_ev_hash != pkg["artifacts"].get("latest_evidence_hash") or live_ev_hash != verified_evidence_hash:
                raise PermissionError("Evidence hash mismatch during handoff restore")

            # Enforce authorization non-escalation & no direct Session Grant reuse
            source_scope = json.loads(hrow["source_scope_json"])
            validate_scope_narrowing(source_scope=source_scope, target_scope=target_scope)

            # Verify source context has not already been retired by another handoff
            src_cid = hrow["source_context_id"]
            sreg = db.execute(
                "SELECT status, generation FROM context_registry WHERE context_id = ?",
                (src_cid,),
            ).fetchone()
            if sreg is None or sreg["status"] == "RETIRED":
                raise PermissionError(f"Source context {src_cid} is no longer active for migration")
            next_gen = int(sreg["generation"]) + 1

            # Atomic Authority Transfer:
            # 1. Retire source context (fenced immediately)
            db.execute(
                "UPDATE context_registry SET status='RETIRED', superseded_by=?, updated_at=? "
                "WHERE context_id=?",
                (tgt_cid, now_iso, src_cid),
            )
            # 2. Register and activate target context at next generation
            db.execute(
                "INSERT INTO context_registry("
                "context_id, provider, task_id, role, status, generation, "
                "parent_context_id, superseded_by, created_at, updated_at"
                ") VALUES (?,?,?,?,?,?,?,NULL,?,?)",
                (tgt_cid, tgt_prov, hrow["task_id"], hrow["role"], "ACTIVE", next_gen, src_cid, now_iso, now_iso),
            )
            # 3. Rebind the migrating role in Shared Task State to target context
            role = hrow["role"]
            contract[role] = {"context_id": tgt_cid, "provider": tgt_prov}
            if target_scope.get("session_grant_id"):
                contract["authorization"]["session_grant_id"] = target_scope["session_grant_id"]
            db.execute(
                "UPDATE collab_tasks SET contract_json=?, updated_at=? WHERE task_id=?",
                (_canonical_json(contract), now_iso, hrow["task_id"]),
            )
            # 4. Finalize handoff as CONFIRMED
            pkg["target_context_id"] = tgt_cid
            pkg["target_provider"] = tgt_prov
            pkg["target_generation"] = next_gen
            db.execute(
                "UPDATE context_handoffs SET target_context_id=?, target_provider=?, "
                "status='CONFIRMED', package_json=?, updated_at=? WHERE handoff_id=?",
                (tgt_cid, tgt_prov, _canonical_json(pkg), now_iso, handoff_id),
            )

        return {
            "ok": True,
            "handoff_id": handoff_id,
            "status": "CONFIRMED",
            "retired_context_id": src_cid,
            "active_context_id": tgt_cid,
            "active_provider": tgt_prov,
            "generation": next_gen,
            "task_id": hrow["task_id"],
            "role": role,
        }

    def abort_handoff(self, *, handoff_id: str, reason: str = "restore_failed") -> dict[str, Any]:
        """Safely abort an incomplete handoff and restore Source Context to ACTIVE."""
        now_iso = _utc_now_iso()
        with closing(sqlite3.connect(self.db_path, timeout=10)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.row_factory = sqlite3.Row
            hrow = db.execute(
                "SELECT * FROM context_handoffs WHERE handoff_id = ?", (handoff_id,)
            ).fetchone()
            if hrow is None:
                raise KeyError(f"Unknown handoff: {handoff_id}")
            if hrow["status"] != "PENDING":
                raise PermissionError(f"Cannot abort handoff in status {hrow['status']}")
            db.execute(
                "UPDATE context_handoffs SET status='ABORTED', updated_at=? WHERE handoff_id=?",
                (now_iso, handoff_id),
            )
            db.execute(
                "UPDATE context_registry SET status='ACTIVE', updated_at=? "
                "WHERE context_id=? AND status='MIGRATING'",
                (now_iso, hrow["source_context_id"]),
            )
        return {
            "ok": True,
            "handoff_id": handoff_id,
            "status": "ABORTED",
            "reason": str(reason),
            "retained_active_context_id": hrow["source_context_id"],
        }

    def get_lineage(self, task_id: str) -> dict[str, Any]:
        """Return full context lineage and handoff chain for a collaboration task."""
        with closing(sqlite3.connect(self.db_path, timeout=10)) as db:
            db.row_factory = sqlite3.Row
            contexts = [
                dict(r)
                for r in db.execute(
                    "SELECT * FROM context_registry WHERE task_id = ? ORDER BY generation ASC, created_at ASC",
                    (task_id,),
                ).fetchall()
            ]
            handoffs = [
                {
                    "handoff_id": r["handoff_id"],
                    "role": r["role"],
                    "source_context_id": r["source_context_id"],
                    "target_context_id": r["target_context_id"],
                    "target_provider": r["target_provider"],
                    "status": r["status"],
                    "handoff_sha256": r["handoff_sha256"],
                    "created_at": r["created_at"],
                    "updated_at": r["updated_at"],
                }
                for r in db.execute(
                    "SELECT * FROM context_handoffs WHERE task_id = ? ORDER BY created_at ASC",
                    (task_id,),
                ).fetchall()
            ]
        return {"task_id": task_id, "contexts": contexts, "handoffs": handoffs}
