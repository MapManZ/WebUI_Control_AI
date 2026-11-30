"""Durable, minimal task exchange for authenticated MCP adapters.

No network listener or LLM runtime. The caller (transport adapter) is responsible
for authenticating each principal. All reads/writes are scoped to that principal.
"""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import re
import sqlite3
import time
import uuid
from pathlib import Path


SCOPE_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$")
ACTIVE = frozenset({"queued", "running"})
TERMINAL = frozenset({"completed", "failed", "cancelled"})
MAX_MESSAGE_BYTES = 65536
MAX_RESULT_BYTES = 65536
DEFAULT_MAX_RETAINED_PER_OWNER = 1000


class TaskError(ValueError):
    """Client-safe domain error (contains no query strings or credentials)."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def _scope(value: str) -> str:
    if not isinstance(value, str) or not SCOPE_RE.fullmatch(value):
        raise TaskError("invalid_scope", "Invalid context scope")
    return value


def _text(value: str, limit: int, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise TaskError("invalid_input", f"{field} must contain text")
    if len(value.encode("utf-8")) > limit:
        raise TaskError("payload_too_large", f"{field} exceeds {limit} UTF-8 bytes")
    return value


class TaskStore:
    """Single-machine SQLite task ledger; safe across multiple local processes.

    - No active polling or threads
    - One durable SQLite file
    - Short, atomic write transactions; callers do not hold DB locks while thinking
    - Explicit scopes enforced on every operation
    """

    def __init__(
        self,
        db_path: str | Path,
        *,
        task_ttl_seconds: int = 7 * 24 * 3600,
        lease_seconds: int = 3600,
        max_pending_per_owner: int = 200,
        max_retained_per_owner: int = DEFAULT_MAX_RETAINED_PER_OWNER,
        clock=None,
    ):
        if (task_ttl_seconds <= 0 or lease_seconds <= 0 or max_pending_per_owner < 1
                or type(max_retained_per_owner) is not int or max_retained_per_owner < 1):
            raise ValueError("Invalid task store limits")
        self.db_path = str(db_path)
        self.task_ttl_seconds = task_ttl_seconds
        self.lease_seconds = lease_seconds
        self.max_pending_per_owner = max_pending_per_owner
        self.max_retained_per_owner = max_retained_per_owner
        self.clock = clock or time.time
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        with self._read() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS tasks(
                    task_id TEXT PRIMARY KEY,
                    owner_scope TEXT NOT NULL,
                    target_scope TEXT NOT NULL,
                    message TEXT NOT NULL,
                    request_hash TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    status TEXT NOT NULL CHECK (
                        status IN ('queued','running','completed','failed','cancelled')),
                    result TEXT,
                    error_code TEXT,
                    claimed_by TEXT,
                    lease_until REAL,
                    version INTEGER NOT NULL DEFAULT 0,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    UNIQUE(owner_scope, idempotency_key)
                );
                CREATE INDEX IF NOT EXISTS idx_tasks_inbox
                    ON tasks(target_scope,status,created_at);
                CREATE INDEX IF NOT EXISTS idx_tasks_owner
                    ON tasks(owner_scope,created_at);
                CREATE TABLE IF NOT EXISTS task_events(
                    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    task_id TEXT NOT NULL REFERENCES tasks(task_id) ON DELETE CASCADE,
                    event_type TEXT NOT NULL,
                    actor_scope TEXT NOT NULL,
                    at REAL NOT NULL
                );
                """
            )

    @contextmanager
    def _read(self):
        db = sqlite3.connect(self.db_path, timeout=5, isolation_level=None)
        db.row_factory = sqlite3.Row
        try:
            db.execute("PRAGMA busy_timeout=5000")
            db.execute("PRAGMA foreign_keys=ON")
            yield db
        finally:
            db.close()

    @contextmanager
    def _write(self):
        with self._read() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                yield db
                db.execute("COMMIT")
            except BaseException:
                db.execute("ROLLBACK")
                raise

    def _one(self, db, task_id):
        row = db.execute("SELECT * FROM tasks WHERE task_id=?", (task_id,)).fetchone()
        if row is None:
            raise TaskError("not_found", "Task not found")
        return row

    def _authorized(self, row, actor):
        if actor not in (row["owner_scope"], row["target_scope"]):
            # Avoid revealing whether a task belonging to another scope exists.
            raise TaskError("not_found", "Task not found")

    def _visible(self, row):
        result = dict(row)
        result.pop("request_hash", None)
        result.pop("idempotency_key", None)
        now = self.clock()
        if result["expires_at"] <= now and result["status"] in ACTIVE:
            result["status"] = "expired"
        result["claimable"] = (
            result["expires_at"] > now
            and (result["status"] == "queued"
                 or (result["status"] == "running"
                     and result["lease_until"] is not None
                     and result["lease_until"] <= now))
        )
        return result

    def _event(self, db, task_id, event_type, actor, now):
        db.execute(
            "INSERT INTO task_events(task_id,event_type,actor_scope,at) VALUES(?,?,?,?)",
            (task_id, event_type, actor, now),
        )

    def submit_task(self, actor: str, target_scope: str, message: str, idempotency_key: str):
        actor, target_scope = _scope(actor), _scope(target_scope)
        message = _text(message, MAX_MESSAGE_BYTES, "message")
        if not isinstance(idempotency_key, str) or not 1 <= len(idempotency_key) <= 128:
            raise TaskError("invalid_input", "idempotency_key must contain 1..128 characters")
        if any(ord(x) < 32 or ord(x) > 126 for x in idempotency_key):
            raise TaskError("invalid_input", "idempotency_key must be printable ASCII")
        digest = hashlib.sha256(
            (target_scope + "\0" + message).encode("utf-8")
        ).hexdigest()
        with self._write() as db:
            existing = db.execute(
                "SELECT * FROM tasks WHERE owner_scope=? AND idempotency_key=?",
                (actor, idempotency_key),
            ).fetchone()
            if existing is not None:
                if existing["request_hash"] != digest:
                    raise TaskError("idempotency_conflict", "Key already used for another request")
                return self._visible(existing)
            now = self.clock()
            active = db.execute(
                "SELECT COUNT(*) FROM tasks WHERE owner_scope=? "
                "AND status IN ('queued','running') AND expires_at>?",
                (actor, now),
            ).fetchone()[0]
            if active >= self.max_pending_per_owner:
                raise TaskError("quota_exceeded", "Too many unfinished tasks")
            retained = db.execute(
                "SELECT COUNT(*) FROM tasks WHERE owner_scope=?", (actor,),
            ).fetchone()[0]
            if retained >= self.max_retained_per_owner:
                raise TaskError("retention_quota_exceeded", "Retained task quota reached; operator pruning required")
            task_id = str(uuid.uuid4())
            db.execute(
                "INSERT INTO tasks(task_id,owner_scope,target_scope,message,"
                "request_hash,idempotency_key,status,created_at,updated_at,expires_at)"
                " VALUES(?,?,?,?,?,?,'queued',?,?,?)",
                (task_id, actor, target_scope, message, digest, idempotency_key,
                 now, now, now + self.task_ttl_seconds),
            )
            self._event(db, task_id, "submitted", actor, now)
            return self._visible(self._one(db, task_id))

    def list_pending(self, actor: str, limit: int = 20):
        actor = _scope(actor)
        if type(limit) is not int or not 1 <= limit <= 50:
            raise TaskError("invalid_input", "limit must be 1..50")
        now = self.clock()
        with self._read() as db:
            rows = db.execute(
                "SELECT * FROM tasks WHERE target_scope=? AND expires_at>? "
                "AND (status='queued' OR (status='running' AND lease_until<=?)) "
                "ORDER BY created_at ASC LIMIT ?",
                (actor, now, now, limit),
            ).fetchall()
            return [self._visible(row) for row in rows]

    def read_task(self, actor: str, task_id: str):
        actor = _scope(actor)
        with self._read() as db:
            row = self._one(db, task_id)
            self._authorized(row, actor)
            return self._visible(row)

    def claim_task(self, actor: str, task_id: str, expected_version: int):
        actor = _scope(actor)
        if type(expected_version) is not int or expected_version < 0:
            raise TaskError("invalid_input", "expected_version must be nonnegative integer")
        with self._write() as db:
            row = self._one(db, task_id)
            if row["target_scope"] != actor:
                raise TaskError("not_found", "Task not found")
            now = self.clock()
            if row["expires_at"] <= now:
                raise TaskError("expired", "Task expired")
            if row["version"] != expected_version:
                raise TaskError("stale_version", "Task was updated by another caller")
            if row["status"] != "queued" and not (
                row["status"] == "running" and row["lease_until"] is not None and row["lease_until"] <= now
            ):
                raise TaskError("not_claimable", "Task cannot be claimed")
            db.execute(
                "UPDATE tasks SET status='running',claimed_by=?,lease_until=?,"
                "version=version+1,updated_at=? WHERE task_id=? AND version=?",
                (actor, now + self.lease_seconds, now, task_id, expected_version),
            )
            self._event(db, task_id, "claimed", actor, now)
            return self._visible(self._one(db, task_id))

    def publish_result(self, actor: str, task_id: str, result: str, expected_version: int):
        actor = _scope(actor)
        result = _text(result, MAX_RESULT_BYTES, "result")
        if type(expected_version) is not int or expected_version < 0:
            raise TaskError("invalid_input", "expected_version must be nonnegative integer")
        with self._write() as db:
            row = self._one(db, task_id)
            if row["target_scope"] != actor:
                raise TaskError("not_found", "Task not found")
            if row["status"] == "completed" and row["result"] == result:
                return self._visible(row)  # Safe duplicate after retry.
            now = self.clock()
            if row["status"] in TERMINAL:
                raise TaskError("invalid_state", "Cannot modify a terminal task")
            if row["expires_at"] <= now or row["lease_until"] is None or row["lease_until"] <= now:
                raise TaskError("expired", "Task or claim expired")
            if row["version"] != expected_version:
                raise TaskError("stale_version", "Task was updated by another caller")
            if row["status"] != "running" or row["claimed_by"] != actor:
                raise TaskError("invalid_state", "Task must be claimed first")
            db.execute(
                "UPDATE tasks SET status='completed',result=?,lease_until=NULL,"
                "version=version+1,updated_at=? WHERE task_id=?",
                (result, now, task_id),
            )
            self._event(db, task_id, "completed", actor, now)
            return self._visible(self._one(db, task_id))

    def fail_task(self, actor: str, task_id: str, error_code: str, expected_version: int):
        """Report a structured failure code; never include secrets in error_code."""
        actor = _scope(actor)
        if not isinstance(error_code, str) or not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", error_code):
            raise TaskError("invalid_input", "error_code must be a short safe identifier")
        if type(expected_version) is not int or expected_version < 0:
            raise TaskError("invalid_input", "expected_version must be nonnegative integer")
        with self._write() as db:
            row = self._one(db, task_id)
            if row["target_scope"] != actor:
                raise TaskError("not_found", "Task not found")
            if row["status"] == "failed" and row["error_code"] == error_code:
                return self._visible(row)
            if row["status"] in TERMINAL:
                raise TaskError("invalid_state", "Cannot modify a terminal task")
            now = self.clock()
            if row["expires_at"] <= now or row["lease_until"] is None or row["lease_until"] <= now:
                raise TaskError("expired", "Task or claim expired")
            if row["version"] != expected_version:
                raise TaskError("stale_version", "Task was updated by another caller")
            if row["status"] != "running" or row["claimed_by"] != actor:
                raise TaskError("invalid_state", "Task must be claimed first")
            db.execute(
                "UPDATE tasks SET status='failed',error_code=?,lease_until=NULL,"
                "version=version+1,updated_at=? WHERE task_id=?",
                (error_code, now, task_id),
            )
            self._event(db, task_id, "failed", actor, now)
            return self._visible(self._one(db, task_id))

    def cancel_task(self, actor: str, task_id: str, expected_version: int):
        actor = _scope(actor)
        if type(expected_version) is not int or expected_version < 0:
            raise TaskError("invalid_input", "expected_version must be nonnegative integer")
        with self._write() as db:
            row = self._one(db, task_id)
            if row["owner_scope"] != actor:
                raise TaskError("not_found", "Task not found")
            if row["status"] == "cancelled":
                return self._visible(row)
            if row["version"] != expected_version:
                raise TaskError("stale_version", "Task was updated by another caller")
            if row["status"] in TERMINAL:
                raise TaskError("invalid_state", "Terminal task cannot be cancelled")
            now = self.clock()
            if row["expires_at"] <= now:
                raise TaskError("expired", "Task expired")
            db.execute(
                "UPDATE tasks SET status='cancelled',lease_until=NULL,"
                "version=version+1,updated_at=? WHERE task_id=?",
                (now, task_id),
            )
            self._event(db, task_id, "cancelled", actor, now)
            return self._visible(self._one(db, task_id))

    def prune(self, *, older_than_seconds: int = 7 * 24 * 3600, limit: int = 100):
        """Explicit maintenance operation; never invoked as a read-only MCP tool."""
        if older_than_seconds < 0 or not 1 <= limit <= 1000:
            raise ValueError("Invalid pruning parameters")
        now = self.clock()
        with self._write() as db:
            ids = [
                row[0] for row in db.execute(
                    "SELECT task_id FROM tasks WHERE expires_at<? "
                    "ORDER BY expires_at LIMIT ?",
                    (now - older_than_seconds, limit),
                )
            ]
            for task_id in ids:
                db.execute("DELETE FROM tasks WHERE task_id=?", (task_id,))
            return len(ids)

    def event_types(self, actor: str, task_id: str):
        """For operator tests and future diagnostics; no prompt/result content."""
        actor = _scope(actor)
        with self._read() as db:
            self._authorized(self._one(db, task_id), actor)
            return [
                row[0] for row in db.execute(
                    "SELECT event_type FROM task_events WHERE task_id=? ORDER BY event_id",
                    (task_id,),
                )
            ]
