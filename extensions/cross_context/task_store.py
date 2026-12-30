"""Durable, minimal task exchange with explicit pair enrollment and session binding.

No network listener or LLM runtime. The caller (transport adapter) is responsible
for authenticating each principal. By default, every task operation fails closed
unless bound to an active, bilaterally confirmed conversation-pair enrollment and
valid per-endpoint session binding proof.

Security boundary note:
- OAuth authenticates an account/client, not a specific WebUI conversation thread.
- Bilateral single-use challenges and per-endpoint session binding tokens prove
  deliberate operator enrollment and possession of the enrolled endpoint binding
  paired with the expected authenticated principal; they do NOT establish
  provider-attested cryptographic conversation identity unless the provider itself
  supplies a verifiable conversation-bound identity claim.
"""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import hmac
import re
import secrets
import sqlite3
import time
import uuid
from pathlib import Path


SCOPE_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$")
ENROLLMENT_ID_RE = re.compile(r"^enr_[0-9a-f]{32}$")
SESSION_ID_RE = re.compile(r"^ccs_[0-9a-f]{32}$")
REASON_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,63}$")
ACTIVE = frozenset({"queued", "running"})
TERMINAL = frozenset({"completed", "failed", "cancelled"})
MAX_MESSAGE_BYTES = 65536
MAX_RESULT_BYTES = 65536
DEFAULT_MAX_RETAINED_PER_OWNER = 1000
MIN_CHALLENGE_TTL_SECONDS = 60
MAX_CHALLENGE_TTL_SECONDS = 900
DEFAULT_CHALLENGE_TTL_SECONDS = 300
MIN_SESSION_TTL_SECONDS = 60
MAX_SESSION_TTL_SECONDS = 86400
DEFAULT_SESSION_TTL_SECONDS = 3600


class TaskError(ValueError):
    """Client-safe domain error (contains no query strings or credentials)."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def _scope(value: str) -> str:
    if not isinstance(value, str) or not SCOPE_RE.fullmatch(value):
        raise TaskError("invalid_scope", "Invalid context scope")
    return value


def _principal(value: str) -> str:
    """Validate an explicit transport-typed authenticated principal.

    Accepted formats:
    - ``oauth:<client_id>|<subject>`` (HTTP OAuth JWT principal)
    - ``local:<actor_id>`` (trusted local stdio operator principal)
    """
    if not isinstance(value, str) or not 7 <= len(value) <= 256:
        raise TaskError("invalid_principal", "Invalid authenticated principal")
    if any(ord(ch) < 33 or ord(ch) > 126 for ch in value):
        raise TaskError("invalid_principal", "Principal must be printable non-whitespace ASCII")
    if value.startswith("oauth:"):
        raw = value[6:]
        if raw.count("|") != 1:
            raise TaskError("invalid_principal", "OAuth principal must be oauth:client_id|subject")
        client_id, subject = raw.split("|", 1)
        if not client_id or not subject:
            raise TaskError("invalid_principal", "OAuth principal components must be non-empty")
        return value
    if value.startswith("local:"):
        local_id = value[6:]
        if not SCOPE_RE.fullmatch(local_id):
            raise TaskError("invalid_principal", "Local principal must be local:<scope>")
        return value
    raise TaskError("invalid_principal", "Principal must start with oauth: or local:")


def _sha256_hex(secret_value: str) -> str:
    return hashlib.sha256(secret_value.encode("utf-8")).hexdigest()


def _pair_key(endpoint_a: str, endpoint_b: str) -> str:
    left, right = sorted((endpoint_a, endpoint_b))
    return f"{left}\0{right}"


def _secret_input(value: str, field: str) -> str:
    if not isinstance(value, str) or not 16 <= len(value) <= 256:
        raise TaskError("invalid_input", f"{field} has invalid length")
    if any(ord(ch) < 33 or ord(ch) > 126 for ch in value):
        raise TaskError("invalid_input", f"{field} must be printable non-whitespace ASCII")
    return value


def _text(value: str, limit: int, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise TaskError("invalid_input", f"{field} must contain text")
    if len(value.encode("utf-8")) > limit:
        raise TaskError("payload_too_large", f"{field} exceeds {limit} UTF-8 bytes")
    return value


def _label(value: str) -> str:
    if not isinstance(value, str) or len(value) > 128:
        raise TaskError("invalid_input", "label must be at most 128 characters")
    if any(ord(ch) < 32 or ord(ch) > 126 for ch in value):
        raise TaskError("invalid_input", "label must be printable ASCII")
    return value


class TaskStore:
    """Single-machine SQLite task ledger; safe across multiple local processes.

    - No active polling or threads
    - One durable SQLite file
    - Short, explicitly serialized transactions (BEGIN IMMEDIATE) for both
      mutating operations and enrollment-dependent reads so revocation
      linearizes atomically with every task/enrollment operation
    - Explicit scopes and (by default) bilaterally enrolled session bindings enforced
      on every operation
    """

    def __init__(
        self,
        db_path: str | Path,
        *,
        task_ttl_seconds: int = 7 * 24 * 3600,
        lease_seconds: int = 3600,
        max_pending_per_owner: int = 200,
        max_retained_per_owner: int = DEFAULT_MAX_RETAINED_PER_OWNER,
        require_session_binding: bool = True,
        clock=None,
    ):
        if (type(task_ttl_seconds) is not int or task_ttl_seconds <= 0
                or type(lease_seconds) is not int or lease_seconds <= 0
                or type(max_pending_per_owner) is not int or max_pending_per_owner < 1
                or type(max_retained_per_owner) is not int or max_retained_per_owner < 1
                or type(require_session_binding) is not bool):
            raise ValueError("Invalid task store limits")
        self.db_path = str(db_path)
        self.task_ttl_seconds = task_ttl_seconds
        self.lease_seconds = lease_seconds
        self.max_pending_per_owner = max_pending_per_owner
        self.max_retained_per_owner = max_retained_per_owner
        self.require_session_binding = require_session_binding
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
                    enrollment_id TEXT,
                    session_id TEXT,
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
                CREATE TABLE IF NOT EXISTS pair_enrollments(
                    enrollment_id TEXT PRIMARY KEY,
                    pair_key TEXT NOT NULL,
                    endpoint_a TEXT NOT NULL,
                    principal_a TEXT NOT NULL,
                    endpoint_b TEXT NOT NULL,
                    principal_b TEXT NOT NULL,
                    challenge_a_hash TEXT NOT NULL,
                    challenge_b_hash TEXT NOT NULL,
                    side_a_confirmed_at REAL,
                    side_b_confirmed_at REAL,
                    binding_a_hash TEXT,
                    binding_b_hash TEXT,
                    session_id TEXT NOT NULL UNIQUE,
                    status TEXT NOT NULL CHECK (
                        status IN ('pending','active','revoked','superseded')),
                    label TEXT NOT NULL DEFAULT '',
                    created_at REAL NOT NULL,
                    challenge_expires_at REAL NOT NULL,
                    activated_at REAL,
                    session_ttl_seconds INTEGER NOT NULL,
                    session_expires_at REAL,
                    revoked_at REAL,
                    revoked_by TEXT,
                    revoke_reason TEXT
                );
                CREATE UNIQUE INDEX IF NOT EXISTS idx_pair_enrollments_one_active
                    ON pair_enrollments(pair_key) WHERE status = 'active';
                CREATE INDEX IF NOT EXISTS idx_pair_enrollments_pair
                    ON pair_enrollments(pair_key, status);
                CREATE TABLE IF NOT EXISTS enrollment_events(
                    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    enrollment_id TEXT NOT NULL REFERENCES pair_enrollments(enrollment_id) ON DELETE CASCADE,
                    event_type TEXT NOT NULL,
                    actor_scope TEXT NOT NULL,
                    principal TEXT NOT NULL,
                    detail TEXT NOT NULL DEFAULT '',
                    at REAL NOT NULL
                );
                """
            )
            self._migrate_existing_schema(db)

    def _migrate_existing_schema(self, db: sqlite3.Connection) -> None:
        """Add enrollment columns to pre-existing ledgers without trusting legacy rows."""
        cols = {row[1] for row in db.execute("PRAGMA table_info(tasks)").fetchall()}
        if "enrollment_id" not in cols:
            db.execute("ALTER TABLE tasks ADD COLUMN enrollment_id TEXT")
        if "session_id" not in cols:
            db.execute("ALTER TABLE tasks ADD COLUMN session_id TEXT")
        db.execute(
            "CREATE INDEX IF NOT EXISTS idx_tasks_session "
            "ON tasks(session_id, enrollment_id, target_scope, status)"
        )

    @contextmanager
    def _read(self):
        """Open a raw SQLite connection (used for schema init, pragmas, and tx helpers).

        Domain read methods must use ``_serialized_read()`` rather than executing
        unwrapped autocommit statements on this helper.
        """
        db = sqlite3.connect(self.db_path, timeout=5, isolation_level=None)
        db.row_factory = sqlite3.Row
        try:
            db.execute("PRAGMA busy_timeout=5000")
            db.execute("PRAGMA foreign_keys=ON")
            yield db
        finally:
            db.close()

    @contextmanager
    def _serialized_read(self):
        """Explicitly serialized read-only transaction (BEGIN IMMEDIATE + ROLLBACK).

        Acquires SQLite's writer lock (BEGIN IMMEDIATE) so every read path shares
        one strict total linearization order with ``revoke_pair_enrollment()`` and
        all mutating enrollment/task transactions:
        - If a read acquires the lock first, concurrent revocation blocks until the
          read finishes and releases the lock (cannot commit between session
          validation and task retrieval).
        - If revocation acquires the lock first, concurrent reads block until
          revocation commits, then observe ``status='revoked'`` and fail closed.
        """
        with self._read() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                yield db
            finally:
                if db.in_transaction:
                    db.execute("ROLLBACK")

    @contextmanager
    def _write(self):
        with self._read() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                yield db
                db.execute("COMMIT")
            except BaseException:
                if db.in_transaction:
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

    def _enrollment_event(self, db, enrollment_id, event_type, actor, principal, detail, now):
        db.execute(
            "INSERT INTO enrollment_events(enrollment_id,event_type,actor_scope,principal,detail,at) "
            "VALUES(?,?,?,?,?,?)",
            (enrollment_id, event_type, actor, principal, detail, now),
        )

    def _retire_expired_active_enrollments(self, db, pair_key: str, now: float) -> None:
        expired_rows = db.execute(
            "SELECT enrollment_id FROM pair_enrollments "
            "WHERE pair_key=? AND status='active' AND session_expires_at<=?",
            (pair_key, now),
        ).fetchall()
        for item in expired_rows:
            db.execute(
                "UPDATE pair_enrollments SET status='revoked', binding_a_hash=NULL, "
                "binding_b_hash=NULL, revoked_at=?, revoked_by='system:expired', "
                "revoke_reason='session_expired' WHERE enrollment_id=?",
                (now, item["enrollment_id"]),
            )
            self._enrollment_event(
                db, item["enrollment_id"], "revoked", "system", "local:system", "session_expired", now
            )

    def _visible_enrollment(self, row, *, actor: str | None = None) -> dict:
        now = self.clock()
        status = row["status"]
        if status == "pending" and row["challenge_expires_at"] <= now:
            status = "expired"
        elif status == "active" and (row["session_expires_at"] is None or row["session_expires_at"] <= now):
            status = "expired"
        out = {
            "enrollment_id": row["enrollment_id"],
            "session_id": row["session_id"],
            "endpoint_a": row["endpoint_a"],
            "principal_a": row["principal_a"],
            "endpoint_b": row["endpoint_b"],
            "principal_b": row["principal_b"],
            "status": status,
            "side_a_confirmed": row["side_a_confirmed_at"] is not None,
            "side_b_confirmed": row["side_b_confirmed_at"] is not None,
            "label": row["label"],
            "created_at": row["created_at"],
            "challenge_expires_at": row["challenge_expires_at"],
            "activated_at": row["activated_at"],
            "session_ttl_seconds": row["session_ttl_seconds"],
            "session_expires_at": row["session_expires_at"],
            "revoked_at": row["revoked_at"],
            "revoke_reason": row["revoke_reason"],
        }
        if actor is not None:
            out["endpoint"] = actor
            out["peer_endpoint"] = row["endpoint_b"] if actor == row["endpoint_a"] else row["endpoint_a"]
        return out

    # ------------------------------------------------------------------
    # Explicit Conversation-Pair Enrollment & Session Binding Protocol
    # ------------------------------------------------------------------

    def create_pair_enrollment(
        self,
        endpoint_a: str,
        principal_a: str,
        endpoint_b: str,
        principal_b: str,
        *,
        challenge_ttl_seconds: int = DEFAULT_CHALLENGE_TTL_SECONDS,
        session_ttl_seconds: int = DEFAULT_SESSION_TTL_SECONDS,
        label: str = "",
    ) -> dict:
        """Operator-initiated creation of a bilateral enrollment with two one-time challenges.

        Never stores plaintext challenges or credentials in SQLite; returns the
        two single-use challenges ONCE to the operator for out-of-band delivery.
        """
        endpoint_a = _scope(endpoint_a)
        endpoint_b = _scope(endpoint_b)
        if endpoint_a == endpoint_b:
            raise TaskError("invalid_input", "Enrolled pair endpoints must be distinct")
        principal_a = _principal(principal_a)
        principal_b = _principal(principal_b)
        if (type(challenge_ttl_seconds) is not int
                or not MIN_CHALLENGE_TTL_SECONDS <= challenge_ttl_seconds <= MAX_CHALLENGE_TTL_SECONDS):
            raise TaskError(
                "invalid_input",
                f"challenge_ttl_seconds must be {MIN_CHALLENGE_TTL_SECONDS}..{MAX_CHALLENGE_TTL_SECONDS}",
            )
        if (type(session_ttl_seconds) is not int
                or not MIN_SESSION_TTL_SECONDS <= session_ttl_seconds <= MAX_SESSION_TTL_SECONDS):
            raise TaskError(
                "invalid_input",
                f"session_ttl_seconds must be {MIN_SESSION_TTL_SECONDS}..{MAX_SESSION_TTL_SECONDS}",
            )
        clean_label = _label(label)
        pair_key = _pair_key(endpoint_a, endpoint_b)

        enrollment_id = "enr_" + secrets.token_hex(16)
        session_id = "ccs_" + secrets.token_hex(16)
        challenge_a = secrets.token_urlsafe(32)
        challenge_b = secrets.token_urlsafe(32)

        with self._write() as db:
            now = self.clock()
            self._retire_expired_active_enrollments(db, pair_key, now)
            existing_active = db.execute(
                "SELECT enrollment_id FROM pair_enrollments WHERE pair_key=? AND status='active'",
                (pair_key,),
            ).fetchone()
            if existing_active is not None:
                raise TaskError(
                    "enrollment_conflict",
                    "An active enrollment already exists for this endpoint pair; revoke it first",
                )
            challenge_expires_at = now + challenge_ttl_seconds
            db.execute(
                "INSERT INTO pair_enrollments("
                "enrollment_id,pair_key,endpoint_a,principal_a,endpoint_b,principal_b,"
                "challenge_a_hash,challenge_b_hash,session_id,status,label,"
                "created_at,challenge_expires_at,session_ttl_seconds"
                ") VALUES(?,?,?,?,?,?,?,?,?,'pending',?,?,?,?)",
                (
                    enrollment_id,
                    pair_key,
                    endpoint_a,
                    principal_a,
                    endpoint_b,
                    principal_b,
                    _sha256_hex(challenge_a),
                    _sha256_hex(challenge_b),
                    session_id,
                    clean_label,
                    now,
                    challenge_expires_at,
                    session_ttl_seconds,
                ),
            )
            self._enrollment_event(
                db, enrollment_id, "created", "operator", "local:operator", "pair_created", now
            )
            row = db.execute(
                "SELECT * FROM pair_enrollments WHERE enrollment_id=?",
                (enrollment_id,),
            ).fetchone()
            info = self._visible_enrollment(row)
            info["challenge_a"] = challenge_a
            info["challenge_b"] = challenge_b
            return info

    def confirm_pair_enrollment(
        self,
        actor: str,
        principal: str,
        enrollment_id: str,
        challenge: str,
    ) -> dict:
        """Confirm one side of a pending enrollment using its single-use challenge.

        Returns a one-time 256-bit ``session_binding`` token for the confirming
        endpoint (only its SHA-256 digest is stored in SQLite). The session
        transitions to ``active`` only after BOTH endpoints confirm.
        """
        actor = _scope(actor)
        principal = _principal(principal)
        if not isinstance(enrollment_id, str) or not ENROLLMENT_ID_RE.fullmatch(enrollment_id):
            raise TaskError("invalid_input", "Invalid enrollment_id format")
        challenge = _secret_input(challenge, "challenge")
        challenge_digest = _sha256_hex(challenge)

        with self._write() as db:
            now = self.clock()
            row = db.execute(
                "SELECT * FROM pair_enrollments WHERE enrollment_id=?",
                (enrollment_id,),
            ).fetchone()
            if row is None:
                raise TaskError("enrollment_not_found", "Enrollment not found")

            if actor == row["endpoint_a"]:
                side = "a"
                expected_principal = row["principal_a"]
                expected_hash = row["challenge_a_hash"]
                already_confirmed = row["side_a_confirmed_at"] is not None
                peer_endpoint = row["endpoint_b"]
                peer_confirmed = row["side_b_confirmed_at"] is not None
            elif actor == row["endpoint_b"]:
                side = "b"
                expected_principal = row["principal_b"]
                expected_hash = row["challenge_b_hash"]
                already_confirmed = row["side_b_confirmed_at"] is not None
                peer_endpoint = row["endpoint_a"]
                peer_confirmed = row["side_a_confirmed_at"] is not None
            else:
                raise TaskError("enrollment_denied", "Caller endpoint is not part of this enrollment")

            if not hmac.compare_digest(principal, expected_principal):
                raise TaskError(
                    "principal_mismatch",
                    "Authenticated principal does not match enrolled principal",
                )
            if row["status"] == "revoked":
                raise TaskError("enrollment_revoked", "Enrollment has been revoked")
            if row["status"] == "superseded":
                raise TaskError("enrollment_conflict", "Enrollment was superseded by another active pair")
            if row["status"] == "active" or already_confirmed:
                raise TaskError("challenge_replayed", "Enrollment challenge has already been consumed")
            if row["challenge_expires_at"] <= now:
                raise TaskError("challenge_expired", "Enrollment challenge has expired")
            if not hmac.compare_digest(challenge_digest, expected_hash):
                raise TaskError("invalid_challenge", "Invalid enrollment challenge")

            session_binding = secrets.token_urlsafe(32)
            binding_hash = _sha256_hex(session_binding)

            if side == "a":
                db.execute(
                    "UPDATE pair_enrollments SET side_a_confirmed_at=?, binding_a_hash=? "
                    "WHERE enrollment_id=? AND side_a_confirmed_at IS NULL",
                    (now, binding_hash, enrollment_id),
                )
                self._enrollment_event(
                    db, enrollment_id, "side_a_confirmed", actor, principal, "confirmed", now
                )
            else:
                db.execute(
                    "UPDATE pair_enrollments SET side_b_confirmed_at=?, binding_b_hash=? "
                    "WHERE enrollment_id=? AND side_b_confirmed_at IS NULL",
                    (now, binding_hash, enrollment_id),
                )
                self._enrollment_event(
                    db, enrollment_id, "side_b_confirmed", actor, principal, "confirmed", now
                )

            if peer_confirmed:
                self._retire_expired_active_enrollments(db, row["pair_key"], now)
                active_other = db.execute(
                    "SELECT enrollment_id FROM pair_enrollments "
                    "WHERE pair_key=? AND status='active' AND enrollment_id<>?",
                    (row["pair_key"], enrollment_id),
                ).fetchone()
                if active_other is not None:
                    raise TaskError(
                        "enrollment_conflict",
                        "Another enrollment for this endpoint pair is already active",
                    )
                session_expires_at = now + row["session_ttl_seconds"]
                try:
                    db.execute(
                        "UPDATE pair_enrollments SET status='active', activated_at=?, "
                        "session_expires_at=? WHERE enrollment_id=? AND status='pending'",
                        (now, session_expires_at, enrollment_id),
                    )
                except sqlite3.IntegrityError:
                    raise TaskError(
                        "enrollment_conflict",
                        "Another enrollment for this endpoint pair is already active",
                    ) from None
                # Supersede any competing pending enrollments for the same endpoint pair.
                competing = db.execute(
                    "SELECT enrollment_id FROM pair_enrollments "
                    "WHERE pair_key=? AND status='pending' AND enrollment_id<>?",
                    (row["pair_key"], enrollment_id),
                ).fetchall()
                for other in competing:
                    db.execute(
                        "UPDATE pair_enrollments SET status='superseded', "
                        "binding_a_hash=NULL, binding_b_hash=NULL WHERE enrollment_id=?",
                        (other["enrollment_id"],),
                    )
                    self._enrollment_event(
                        db, other["enrollment_id"], "superseded", actor, principal, "peer_activated", now
                    )
                self._enrollment_event(
                    db, enrollment_id, "activated", actor, principal, "bilateral_confirmed", now
                )
                updated = db.execute(
                    "SELECT * FROM pair_enrollments WHERE enrollment_id=?",
                    (enrollment_id,),
                ).fetchone()
                result = self._visible_enrollment(updated, actor=actor)
                result["session_binding"] = session_binding
                return result

            updated = db.execute(
                "SELECT * FROM pair_enrollments WHERE enrollment_id=?",
                (enrollment_id,),
            ).fetchone()
            result = self._visible_enrollment(updated, actor=actor)
            result["status"] = "pending_peer"
            result["peer_endpoint"] = peer_endpoint
            result["session_binding"] = session_binding
            return result

    def revoke_pair_enrollment(
        self,
        enrollment_id: str,
        *,
        revoked_by: str = "operator",
        reason: str = "operator_revoked",
    ) -> dict:
        """Immediately revoke an enrollment and invalidate its session binding hashes."""
        if not isinstance(enrollment_id, str) or not ENROLLMENT_ID_RE.fullmatch(enrollment_id):
            raise TaskError("invalid_input", "Invalid enrollment_id format")
        if not isinstance(revoked_by, str) or not REASON_RE.fullmatch(revoked_by):
            raise TaskError("invalid_input", "Invalid revoked_by identifier")
        if not isinstance(reason, str) or not REASON_RE.fullmatch(reason):
            raise TaskError("invalid_input", "Invalid revoke reason")
        with self._write() as db:
            row = db.execute(
                "SELECT * FROM pair_enrollments WHERE enrollment_id=?",
                (enrollment_id,),
            ).fetchone()
            if row is None:
                raise TaskError("enrollment_not_found", "Enrollment not found")
            if row["status"] == "revoked":
                return self._visible_enrollment(row)
            now = self.clock()
            db.execute(
                "UPDATE pair_enrollments SET status='revoked', binding_a_hash=NULL, "
                "binding_b_hash=NULL, revoked_at=?, revoked_by=?, revoke_reason=? "
                "WHERE enrollment_id=?",
                (now, revoked_by, reason, enrollment_id),
            )
            self._enrollment_event(
                db, enrollment_id, "revoked", revoked_by, f"local:{revoked_by}" if SCOPE_RE.fullmatch(revoked_by) else "local:operator", reason, now
            )
            updated = db.execute(
                "SELECT * FROM pair_enrollments WHERE enrollment_id=?",
                (enrollment_id,),
            ).fetchone()
            return self._visible_enrollment(updated)

    def get_enrollment_status(self, actor: str, principal: str, enrollment_id: str) -> dict:
        """Return safe non-secret status for an enrollment if caller is an enrolled member."""
        actor = _scope(actor)
        principal = _principal(principal)
        if not isinstance(enrollment_id, str) or not ENROLLMENT_ID_RE.fullmatch(enrollment_id):
            raise TaskError("invalid_input", "Invalid enrollment_id format")
        with self._serialized_read() as db:
            row = db.execute(
                "SELECT * FROM pair_enrollments WHERE enrollment_id=?",
                (enrollment_id,),
            ).fetchone()
            if row is None:
                raise TaskError("enrollment_not_found", "Enrollment not found")
            if actor == row["endpoint_a"] and hmac.compare_digest(principal, row["principal_a"]):
                return self._visible_enrollment(row, actor=actor)
            if actor == row["endpoint_b"] and hmac.compare_digest(principal, row["principal_b"]):
                return self._visible_enrollment(row, actor=actor)
            raise TaskError("enrollment_not_found", "Enrollment not found")

    def list_enrollments(self, *, status: str | None = None, limit: int = 50) -> list[dict]:
        """Operator inspection of enrollments; returns safe metadata only (no secrets/hashes)."""
        if type(limit) is not int or not 1 <= limit <= 200:
            raise TaskError("invalid_input", "limit must be 1..200")
        if status is not None and status not in ("pending", "active", "revoked", "superseded"):
            raise TaskError("invalid_input", "Invalid status filter")
        with self._serialized_read() as db:
            if status is None:
                rows = db.execute(
                    "SELECT * FROM pair_enrollments ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            else:
                rows = db.execute(
                    "SELECT * FROM pair_enrollments WHERE status=? ORDER BY created_at DESC LIMIT ?",
                    (status, limit),
                ).fetchall()
            return [self._visible_enrollment(r) for r in rows]

    def enrollment_event_types(self, enrollment_id: str) -> list[str]:
        if not isinstance(enrollment_id, str) or not ENROLLMENT_ID_RE.fullmatch(enrollment_id):
            raise TaskError("invalid_input", "Invalid enrollment_id format")
        with self._serialized_read() as db:
            row = db.execute(
                "SELECT enrollment_id FROM pair_enrollments WHERE enrollment_id=?",
                (enrollment_id,),
            ).fetchone()
            if row is None:
                raise TaskError("enrollment_not_found", "Enrollment not found")
            return [
                r[0] for r in db.execute(
                    "SELECT event_type FROM enrollment_events WHERE enrollment_id=? ORDER BY event_id",
                    (enrollment_id,),
                )
            ]

    def _verify_bound_session(
        self,
        db: sqlite3.Connection,
        *,
        actor: str,
        principal: str | None,
        session_id: str | None,
        session_binding: str | None,
        peer_endpoint: str | None = None,
        now: float,
    ) -> sqlite3.Row | None:
        """Validate session binding inside the active SQLite transaction.

        - In default mode (``require_session_binding=True``), missing or invalid
          bindings always fail closed.
        - In explicit legacy rollback mode (``require_session_binding=False``),
          returns ``None`` ONLY when neither ``session_id`` nor ``session_binding``
          was supplied; if either is supplied, full verification still applies.
        """
        has_any = session_id is not None or session_binding is not None
        if not has_any:
            if self.require_session_binding:
                raise TaskError(
                    "session_binding_required",
                    "Active enrolled session_id and session_binding are required",
                )
            return None

        if not session_id or not session_binding:
            raise TaskError(
                "session_binding_required",
                "Both session_id and session_binding must be provided",
            )
        if not isinstance(session_id, str) or not SESSION_ID_RE.fullmatch(session_id):
            raise TaskError("invalid_session_binding", "Invalid session_id format")
        session_binding = _secret_input(session_binding, "session_binding")
        if principal is None:
            raise TaskError("principal_mismatch", "Authenticated principal is required for bound session")
        principal = _principal(principal)

        row = db.execute(
            "SELECT * FROM pair_enrollments WHERE session_id=?",
            (session_id,),
        ).fetchone()
        if row is None:
            raise TaskError("invalid_session_binding", "Unknown or unauthorized session binding")
        if row["status"] == "pending":
            raise TaskError(
                "enrollment_not_active",
                "Enrollment is pending confirmation by both endpoints",
            )
        if row["status"] in ("revoked", "superseded"):
            raise TaskError("enrollment_revoked", "Enrollment is revoked or no longer active")
        if row["session_expires_at"] is None or row["session_expires_at"] <= now:
            raise TaskError("session_expired", "Enrolled session has expired")

        if actor == row["endpoint_a"]:
            expected_principal = row["principal_a"]
            expected_binding_hash = row["binding_a_hash"]
            enrolled_peer = row["endpoint_b"]
        elif actor == row["endpoint_b"]:
            expected_principal = row["principal_b"]
            expected_binding_hash = row["binding_b_hash"]
            enrolled_peer = row["endpoint_a"]
        else:
            raise TaskError(
                "endpoint_mismatch",
                "Caller endpoint is not a member of this enrolled session",
            )

        if not hmac.compare_digest(principal, expected_principal):
            raise TaskError(
                "principal_mismatch",
                "Authenticated principal does not match enrolled session",
            )
        if not expected_binding_hash or not hmac.compare_digest(
            _sha256_hex(session_binding), expected_binding_hash
        ):
            raise TaskError(
                "invalid_session_binding",
                "Session binding proof does not match enrolled endpoint",
            )
        if peer_endpoint is not None and peer_endpoint != enrolled_peer:
            raise TaskError(
                "endpoint_mismatch",
                "Target scope does not match enrolled conversation pair",
            )
        return row

    def _check_task_session(self, task_row: sqlite3.Row, session_row: sqlite3.Row | None) -> None:
        """Enforce task-to-session isolation (never silently trust legacy or cross-session tasks)."""
        task_enr = task_row["enrollment_id"]
        task_sess = task_row["session_id"]
        if session_row is not None:
            if task_enr != session_row["enrollment_id"] or task_sess != session_row["session_id"]:
                raise TaskError(
                    "session_binding_mismatch",
                    "Task does not belong to the active enrolled session",
                )
        else:
            # Explicit legacy rollback mode: never allow unbound callers to touch enrolled tasks.
            if task_enr is not None or task_sess is not None:
                raise TaskError(
                    "session_binding_required",
                    "Task is bound to an enrolled session and cannot be accessed unbound",
                )

    # ------------------------------------------------------------------
    # Bound Task Exchange Operations
    # ------------------------------------------------------------------

    def submit_task(
        self,
        actor: str,
        target_scope: str,
        message: str,
        idempotency_key: str,
        *,
        principal: str | None = None,
        session_id: str | None = None,
        session_binding: str | None = None,
    ):
        actor, target_scope = _scope(actor), _scope(target_scope)
        message = _text(message, MAX_MESSAGE_BYTES, "message")
        if not isinstance(idempotency_key, str) or not 1 <= len(idempotency_key) <= 128:
            raise TaskError("invalid_input", "idempotency_key must contain 1..128 characters")
        if any(ord(x) < 32 or ord(x) > 126 for x in idempotency_key):
            raise TaskError("invalid_input", "idempotency_key must be printable ASCII")
        with self._write() as db:
            now = self.clock()
            session_row = self._verify_bound_session(
                db,
                actor=actor,
                principal=principal,
                session_id=session_id,
                session_binding=session_binding,
                peer_endpoint=target_scope,
                now=now,
            )
            bound_enr = session_row["enrollment_id"] if session_row is not None else None
            bound_sess = session_row["session_id"] if session_row is not None else None
            digest = hashlib.sha256(
                ((bound_sess or "") + "\0" + target_scope + "\0" + message).encode("utf-8")
            ).hexdigest()
            existing = db.execute(
                "SELECT * FROM tasks WHERE owner_scope=? AND idempotency_key=?",
                (actor, idempotency_key),
            ).fetchone()
            if existing is not None:
                if (existing["request_hash"] != digest
                        or existing["enrollment_id"] != bound_enr
                        or existing["session_id"] != bound_sess):
                    raise TaskError("idempotency_conflict", "Key already used for another request")
                return self._visible(existing)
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
                "INSERT INTO tasks(task_id,owner_scope,target_scope,enrollment_id,session_id,"
                "message,request_hash,idempotency_key,status,created_at,updated_at,expires_at)"
                " VALUES(?,?,?,?,?,?,?,?,'queued',?,?,?)",
                (task_id, actor, target_scope, bound_enr, bound_sess, message,
                 digest, idempotency_key, now, now, now + self.task_ttl_seconds),
            )
            self._event(db, task_id, "submitted", actor, now)
            return self._visible(self._one(db, task_id))

    def list_pending(
        self,
        actor: str,
        limit: int = 20,
        *,
        principal: str | None = None,
        session_id: str | None = None,
        session_binding: str | None = None,
    ):
        actor = _scope(actor)
        if type(limit) is not int or not 1 <= limit <= 50:
            raise TaskError("invalid_input", "limit must be 1..50")
        with self._serialized_read() as db:
            now = self.clock()
            session_row = self._verify_bound_session(
                db,
                actor=actor,
                principal=principal,
                session_id=session_id,
                session_binding=session_binding,
                now=now,
            )
            if session_row is not None:
                rows = db.execute(
                    "SELECT t.* FROM tasks t "
                    "INNER JOIN pair_enrollments e "
                    "ON e.enrollment_id = t.enrollment_id AND e.session_id = t.session_id "
                    "WHERE t.target_scope=? AND t.enrollment_id=? AND t.session_id=? "
                    "AND e.status='active' AND e.session_expires_at>? "
                    "AND t.expires_at>? "
                    "AND (t.status='queued' OR (t.status='running' AND t.lease_until<=?)) "
                    "ORDER BY t.created_at ASC LIMIT ?",
                    (
                        actor,
                        session_row["enrollment_id"],
                        session_row["session_id"],
                        now,
                        now,
                        now,
                        limit,
                    ),
                ).fetchall()
            else:
                rows = db.execute(
                    "SELECT * FROM tasks WHERE target_scope=? AND enrollment_id IS NULL "
                    "AND session_id IS NULL AND expires_at>? "
                    "AND (status='queued' OR (status='running' AND lease_until<=?)) "
                    "ORDER BY created_at ASC LIMIT ?",
                    (actor, now, now, limit),
                ).fetchall()
            return [self._visible(row) for row in rows]

    def read_task(
        self,
        actor: str,
        task_id: str,
        *,
        principal: str | None = None,
        session_id: str | None = None,
        session_binding: str | None = None,
    ):
        actor = _scope(actor)
        with self._serialized_read() as db:
            now = self.clock()
            session_row = self._verify_bound_session(
                db,
                actor=actor,
                principal=principal,
                session_id=session_id,
                session_binding=session_binding,
                now=now,
            )
            row = self._one(db, task_id)
            self._authorized(row, actor)
            self._check_task_session(row, session_row)
            return self._visible(row)

    def claim_task(
        self,
        actor: str,
        task_id: str,
        expected_version: int,
        *,
        principal: str | None = None,
        session_id: str | None = None,
        session_binding: str | None = None,
    ):
        actor = _scope(actor)
        if type(expected_version) is not int or expected_version < 0:
            raise TaskError("invalid_input", "expected_version must be nonnegative integer")
        with self._write() as db:
            now = self.clock()
            session_row = self._verify_bound_session(
                db,
                actor=actor,
                principal=principal,
                session_id=session_id,
                session_binding=session_binding,
                now=now,
            )
            row = self._one(db, task_id)
            if row["target_scope"] != actor:
                raise TaskError("not_found", "Task not found")
            self._check_task_session(row, session_row)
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

    def publish_result(
        self,
        actor: str,
        task_id: str,
        result: str,
        expected_version: int,
        *,
        principal: str | None = None,
        session_id: str | None = None,
        session_binding: str | None = None,
    ):
        actor = _scope(actor)
        result = _text(result, MAX_RESULT_BYTES, "result")
        if type(expected_version) is not int or expected_version < 0:
            raise TaskError("invalid_input", "expected_version must be nonnegative integer")
        with self._write() as db:
            now = self.clock()
            session_row = self._verify_bound_session(
                db,
                actor=actor,
                principal=principal,
                session_id=session_id,
                session_binding=session_binding,
                now=now,
            )
            row = self._one(db, task_id)
            if row["target_scope"] != actor:
                raise TaskError("not_found", "Task not found")
            self._check_task_session(row, session_row)
            if row["status"] == "completed" and row["result"] == result:
                return self._visible(row)  # Safe duplicate after retry.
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

    def fail_task(
        self,
        actor: str,
        task_id: str,
        error_code: str,
        expected_version: int,
        *,
        principal: str | None = None,
        session_id: str | None = None,
        session_binding: str | None = None,
    ):
        """Report a structured failure code; never include secrets in error_code."""
        actor = _scope(actor)
        if not isinstance(error_code, str) or not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", error_code):
            raise TaskError("invalid_input", "error_code must be a short safe identifier")
        if type(expected_version) is not int or expected_version < 0:
            raise TaskError("invalid_input", "expected_version must be nonnegative integer")
        with self._write() as db:
            now = self.clock()
            session_row = self._verify_bound_session(
                db,
                actor=actor,
                principal=principal,
                session_id=session_id,
                session_binding=session_binding,
                now=now,
            )
            row = self._one(db, task_id)
            if row["target_scope"] != actor:
                raise TaskError("not_found", "Task not found")
            self._check_task_session(row, session_row)
            if row["status"] == "failed" and row["error_code"] == error_code:
                return self._visible(row)
            if row["status"] in TERMINAL:
                raise TaskError("invalid_state", "Cannot modify a terminal task")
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

    def cancel_task(
        self,
        actor: str,
        task_id: str,
        expected_version: int,
        *,
        principal: str | None = None,
        session_id: str | None = None,
        session_binding: str | None = None,
    ):
        actor = _scope(actor)
        if type(expected_version) is not int or expected_version < 0:
            raise TaskError("invalid_input", "expected_version must be nonnegative integer")
        with self._write() as db:
            now = self.clock()
            session_row = self._verify_bound_session(
                db,
                actor=actor,
                principal=principal,
                session_id=session_id,
                session_binding=session_binding,
                now=now,
            )
            row = self._one(db, task_id)
            if row["owner_scope"] != actor:
                raise TaskError("not_found", "Task not found")
            self._check_task_session(row, session_row)
            if row["status"] == "cancelled":
                return self._visible(row)
            if row["version"] != expected_version:
                raise TaskError("stale_version", "Task was updated by another caller")
            if row["status"] in TERMINAL:
                raise TaskError("invalid_state", "Terminal task cannot be cancelled")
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
        with self._serialized_read() as db:
            self._authorized(self._one(db, task_id), actor)
            return [
                row[0] for row in db.execute(
                    "SELECT event_type FROM task_events WHERE task_id=? ORDER BY event_id",
                    (task_id,),
                )
            ]
