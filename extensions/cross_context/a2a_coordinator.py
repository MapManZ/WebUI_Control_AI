"""Phase 1 — Async Agent-to-Agent (A2A) Coordinator Core.

Implements `docs/architecture/A2A_COORDINATOR_CONTRACT.md` (v1.0.0, PR #26)
additively on top of the existing `TaskStore` SQLite database (`BEGIN IMMEDIATE`
serialization; zero parallel task database, zero breaking changes to existing
`tasks` / `pair_enrollments` tables, zero merge/deploy/production paths).

Security & trust invariants enforced:
- Identity, Capability, and Authority are strictly separated.
- Registry mutations, turn-budget resets, and global/task stops require a
  cryptographically verified, single-use, action- and target-scoped HMAC-SHA256
  `owner_grant` minted exclusively by `A2AControlPlane` after verifying an
  authenticated Project Owner credential (`OwnerAuthenticator` ->
  `VerifiedOwnerPrincipal`).
- Agent message submission requires a cryptographically verified HMAC-SHA256
  `sender_attestation` minted exclusively by `A2AControlPlane` /
  `AgentRuntimeFacade` after verifying a real `TaskStore` bilateral enrollment
  (`TransportAuthenticator` -> `VerifiedTransportPrincipal`).
- Untrusted agents receive only `AgentRuntimeFacade`, which holds no signing
  keys, no issuer references, and no privileged owner operations.
- Closed-schema A2A Message Envelope v1.0; payloads are inert untrusted data.
- At-least-once idempotency by `message_id` and `(task_id, sequence)`.
- Bounded turns (default `max_turns=5`) and expiry fail closed to `BLOCKED`/`EXPIRED`.
- Atomic file/branch claims with monotonic `lease_epoch` fencing, explicit
  audited stale-lock recovery, and canonical overlap/drift conflict detection.
- Authoritative GitHub exact-SHA tracking that invalidates stale reviews when
  PR head SHA advances.
- Append-only `a2a_audit_events` log (protected by SQLite immutability triggers).
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import base64
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import re
import secrets
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from typing import Any

from task_store import TaskError, TaskStore

CONTRACT_VERSION = "1.0"
DEFAULT_MAX_TURNS = 5
MAX_ENVELOPE_PAYLOAD_BYTES = 65536
DEFAULT_CLAIM_LEASE_SECONDS = 900
DEFAULT_TASK_TTL_SECONDS = 24 * 3600
MAX_GRANT_TTL_SECONDS = 300
_SIGNING_KEY_RE = re.compile(r"^[A-Za-z0-9_.\-]{32,256}$")

AGENT_STATUSES = frozenset({"ACTIVE", "SUSPENDED", "REVOKED"})
ALLOWED_CAPABILITIES = frozenset(
    {
        "implement",
        "review",
        "architecture_contract",
        "security_analysis",
        "ci_verify",
        "docs",
        "benchmark",
        "handoff",
    }
)
ALLOWED_MSG_TYPES = frozenset(
    {"DELEGATE", "PROGRESS", "REVIEW_REQUEST", "REVIEW_VERDICT", "NEGOTIATE", "HANDOFF"}
)
ALLOWED_CONTENT_TYPES = frozenset({"application/json", "text/plain"})
REQUIRED_ENVELOPE_KEYS = frozenset(
    {
        "schema_version",
        "message_id",
        "correlation_id",
        "task_id",
        "sender_id",
        "target_id",
        "msg_type",
        "sequence",
        "created_at",
        "expires_at",
        "repo",
        "pr_number",
        "exact_sha",
        "payload",
    }
)

TASK_STATES = frozenset(
    {
        "PROPOSED",
        "QUEUED",
        "CLAIMED",
        "IN_PROGRESS",
        "WAITING_REVIEW",
        "REWORK_REQUIRED",
        "REVIEW_PASSED",
        "COMPLETED",
        "CANCELLED",
        "BLOCKED",
        "EXPIRED",
        "FAILED",
    }
)
TERMINAL_TASK_STATES = frozenset({"COMPLETED", "CANCELLED", "EXPIRED", "FAILED"})
ALLOWED_TASK_TRANSITIONS: dict[str, frozenset[str]] = {
    "PROPOSED": frozenset({"QUEUED", "CANCELLED", "BLOCKED", "EXPIRED", "FAILED"}),
    "QUEUED": frozenset({"CLAIMED", "CANCELLED", "BLOCKED", "EXPIRED", "FAILED"}),
    "CLAIMED": frozenset({"IN_PROGRESS", "QUEUED", "CANCELLED", "BLOCKED", "EXPIRED", "FAILED"}),
    "IN_PROGRESS": frozenset({"WAITING_REVIEW", "BLOCKED", "CANCELLED", "EXPIRED", "FAILED"}),
    "WAITING_REVIEW": frozenset(
        {"REWORK_REQUIRED", "REVIEW_PASSED", "BLOCKED", "CANCELLED", "EXPIRED", "FAILED"}
    ),
    "REWORK_REQUIRED": frozenset({"IN_PROGRESS", "WAITING_REVIEW", "BLOCKED", "CANCELLED", "EXPIRED", "FAILED"}),
    "REVIEW_PASSED": frozenset({"COMPLETED", "REWORK_REQUIRED", "BLOCKED", "CANCELLED", "EXPIRED"}),
    "BLOCKED": frozenset({"QUEUED", "IN_PROGRESS", "CANCELLED", "EXPIRED", "FAILED"}),
    "COMPLETED": frozenset(),
    "CANCELLED": frozenset(),
    "EXPIRED": frozenset(),
    "FAILED": frozenset(),
}

_AGENT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,63}$")
_TASK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{1,95}$")
_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_BRANCH_RE = re.compile(r"^[A-Za-z0-9._/-]{1,128}$")
_SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")


class CoordinatorError(TaskError):
    """Fail-closed domain error raised by the A2A Coordinator."""


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _utc_iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_rfc3339(value: Any, field: str) -> float:
    if not isinstance(value, str) or not value.strip():
        raise CoordinatorError("invalid_schema", f"{field} must be an RFC3339 timestamp string")
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError as exc:
        raise CoordinatorError("invalid_schema", f"{field} is not a valid RFC3339 timestamp") from exc
    if dt.tzinfo is None:
        raise CoordinatorError("invalid_schema", f"{field} must include timezone offset or 'Z'")
    return dt.timestamp()


def _validate_uuid(value: Any, field: str) -> str:
    if not isinstance(value, str):
        raise CoordinatorError("invalid_schema", f"{field} must be a UUID string")
    try:
        parsed = uuid.UUID(value)
    except ValueError as exc:
        raise CoordinatorError("invalid_schema", f"{field} is not a valid UUID") from exc
    return str(parsed)


def normalize_repo_path(raw: Any) -> str:
    """Normalize a repository-relative path and reject absolute paths or traversal."""
    if not isinstance(raw, str) or not raw.strip() or "\x00" in raw:
        raise CoordinatorError("invalid_path", "Claim path must be a non-empty string without NUL bytes")
    text = raw.strip().replace("\\", "/")
    if text.startswith("/") or _WINDOWS_DRIVE_RE.match(text):
        raise CoordinatorError("invalid_path", f"Absolute path is disallowed: {raw!r}")
    parts = [p for p in text.split("/") if p not in ("", ".")]
    if not parts or any(p == ".." for p in parts):
        raise CoordinatorError("invalid_path", f"Path traversal or empty path is disallowed: {raw!r}")
    return "/".join(parts)


def paths_overlap(path_a: str, path_b: str) -> bool:
    """Return True if two canonical repo-relative paths are equal or parent/child (case-insensitive)."""
    a = path_a.lower()
    b = path_b.lower()
    return a == b or a.startswith(b + "/") or b.startswith(a + "/")


def _validate_signing_key(key: Any, name: str) -> str:
    if not isinstance(key, str) or not _SIGNING_KEY_RE.fullmatch(key):
        raise CoordinatorError(
            "invalid_authority_config",
            f"{name} must be a 32..256 char high-entropy secret ([A-Za-z0-9_.-])",
        )
    return key


def _sign_token(key: str, claims: dict[str, Any]) -> str:
    raw = _canonical_json(claims).encode("utf-8")
    sig = hmac.new(key.encode("ascii"), raw, hashlib.sha256).hexdigest()
    return base64.urlsafe_b64encode(raw).decode("ascii") + "." + sig


def _verify_signed_token(key: str, token: Any, *, expected_kind: str, expected_aud: str, now: float) -> dict[str, Any]:
    if not isinstance(token, str) or "." not in token or len(token) > 4096:
        raise CoordinatorError("authority_denied", f"Missing or malformed {expected_kind} token")
    encoded, provided_sig = token.rsplit(".", 1)
    try:
        raw = base64.urlsafe_b64decode(encoded.encode("ascii"))
    except Exception as exc:
        raise CoordinatorError("authority_denied", f"Invalid base64 in {expected_kind} token") from exc
    expected_sig = hmac.new(key.encode("ascii"), raw, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected_sig, provided_sig):
        raise CoordinatorError("authority_denied", f"Invalid signature on {expected_kind} token")
    try:
        claims = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise CoordinatorError("authority_denied", f"Malformed claims in {expected_kind} token") from exc
    if not isinstance(claims, dict):
        raise CoordinatorError("authority_denied", "Token claims must be a JSON object")
    if claims.get("v") != 1 or claims.get("kind") != expected_kind:
        raise CoordinatorError("authority_denied", f"Unexpected token version/kind for {expected_kind}")
    if claims.get("aud") != expected_aud:
        raise CoordinatorError("authority_denied", f"Audience mismatch on {expected_kind} token")
    exp = claims.get("exp")
    if type(exp) not in (int, float) or float(exp) <= now:
        raise CoordinatorError("authority_expired", f"{expected_kind} token has expired")
    return claims


_INTERNAL_AUTH_SEAL = object()


@dataclass(frozen=True)
class VerifiedOwnerPrincipal:
    """Non-forgeable authenticated Project Owner principal produced by `OwnerAuthenticator`."""

    owner_id: str
    _seal: object = _INTERNAL_AUTH_SEAL

    def __post_init__(self) -> None:
        if self._seal is not _INTERNAL_AUTH_SEAL:
            raise CoordinatorError(
                "authority_denied", "VerifiedOwnerPrincipal can only be created by OwnerAuthenticator"
            )
        if not isinstance(self.owner_id, str) or not _AGENT_ID_RE.fullmatch(self.owner_id):
            raise CoordinatorError("authority_denied", f"Invalid verified owner_id: {self.owner_id!r}")


@dataclass(frozen=True)
class VerifiedTransportPrincipal:
    """Non-forgeable authenticated agent transport principal produced by `TransportAuthenticator`."""

    agent_id: str
    transport_id: str
    session_id: str
    _seal: object = _INTERNAL_AUTH_SEAL

    def __post_init__(self) -> None:
        if self._seal is not _INTERNAL_AUTH_SEAL:
            raise CoordinatorError(
                "authority_denied",
                "VerifiedTransportPrincipal can only be created by TransportAuthenticator",
            )
        if not isinstance(self.agent_id, str) or not _AGENT_ID_RE.fullmatch(self.agent_id):
            raise CoordinatorError("authority_denied", f"Invalid verified agent_id: {self.agent_id!r}")
        if not isinstance(self.transport_id, str) or not self.transport_id.strip():
            raise CoordinatorError("authority_denied", "Invalid verified transport_id")


class OwnerAuthenticator:
    """Host-side Project Owner credential verifier (stores only SHA-256 digests)."""

    def __init__(self, owner_secret_hashes: dict[str, str]):
        if not isinstance(owner_secret_hashes, dict) or not owner_secret_hashes:
            raise CoordinatorError("invalid_authority_config", "owner_secret_hashes must be non-empty")
        cleaned: dict[str, str] = {}
        for oid, digest in owner_secret_hashes.items():
            if not isinstance(oid, str) or not _AGENT_ID_RE.fullmatch(oid):
                raise CoordinatorError("invalid_authority_config", f"Invalid owner_id: {oid!r}")
            if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
                raise CoordinatorError("invalid_authority_config", f"Invalid SHA-256 digest for {oid!r}")
            cleaned[oid] = digest
        self._hashes = cleaned

    @classmethod
    def from_plaintext_secrets(cls, owner_secrets: dict[str, str]) -> "OwnerAuthenticator":
        hashes: dict[str, str] = {}
        for oid, secret in owner_secrets.items():
            if not isinstance(secret, str) or len(secret) < 16:
                raise CoordinatorError("invalid_authority_config", f"Owner secret for {oid!r} too short")
            hashes[oid] = _sha256_text(secret)
        return cls(hashes)

    def authenticate(self, owner_secret: str) -> VerifiedOwnerPrincipal:
        """Authenticate an owner credential and derive the verified owner_id."""
        if not isinstance(owner_secret, str) or len(owner_secret) < 16:
            raise CoordinatorError("authority_denied", "Invalid or missing Project Owner credential")
        candidate = _sha256_text(owner_secret)
        matched_owner: str | None = None
        for oid, expected_hash in self._hashes.items():
            if hmac.compare_digest(candidate, expected_hash):
                matched_owner = oid
        if matched_owner is None:
            raise CoordinatorError("authority_denied", "Project Owner credential verification failed")
        return VerifiedOwnerPrincipal(owner_id=matched_owner, _seal=_INTERNAL_AUTH_SEAL)


class TransportAuthenticator:
    """Host-side transport session verifier backed by `TaskStore` bilateral pair enrollment."""

    def __init__(self, task_store: TaskStore, endpoint_to_agent_id: dict[str, str]):
        self._store = task_store
        if not isinstance(endpoint_to_agent_id, dict) or not endpoint_to_agent_id:
            raise CoordinatorError("invalid_authority_config", "endpoint_to_agent_id must be non-empty")
        for ep, aid in endpoint_to_agent_id.items():
            if not isinstance(ep, str) or not ep.strip() or not _AGENT_ID_RE.fullmatch(aid):
                raise CoordinatorError("invalid_authority_config", f"Invalid endpoint mapping {ep!r}->{aid!r}")
        self._map = dict(endpoint_to_agent_id)

    def authenticate(
        self,
        *,
        endpoint: str,
        principal: str,
        session_id: str,
        session_binding: str,
        transport_id: str,
    ) -> VerifiedTransportPrincipal:
        """Verify active `TaskStore` bilateral enrollment + 256-bit session_binding and
        derive the authenticated agent_id."""
        agent_id = self._map.get(endpoint)
        if agent_id is None:
            raise CoordinatorError("authority_denied", f"Unmapped transport endpoint: {endpoint!r}")
        try:
            with self._store._serialized_read() as db:
                self._store._verify_bound_session(
                    db,
                    actor=endpoint,
                    principal=principal,
                    session_id=session_id,
                    session_binding=session_binding,
                    now=float(self._store.clock()),
                )
        except TaskError as exc:
            raise CoordinatorError("authority_denied", f"Transport enrollment auth failed: {exc.code}") from exc
        return VerifiedTransportPrincipal(
            agent_id=agent_id,
            transport_id=transport_id,
            session_id=session_id,
            _seal=_INTERNAL_AUTH_SEAL,
        )


class OwnerAuthorityIssuer:
    """Trusted control-plane issuer for single-use, action-bound Project Owner grants.

    Requires a `VerifiedOwnerPrincipal` produced by `OwnerAuthenticator` — never accepts
    a raw caller-supplied `owner_id` string.
    """

    def __init__(self, signing_key: str, *, audience: str, clock=None):
        self._key = _validate_signing_key(signing_key, "owner_signing_key")
        if not isinstance(audience, str) or not audience.strip():
            raise CoordinatorError("invalid_authority_config", "audience must be non-empty")
        self.audience = audience.strip()
        self.clock = clock or time.time

    def issue_owner_grant(
        self,
        verified_owner: VerifiedOwnerPrincipal,
        *,
        action: str,
        target: str = "",
        ttl_seconds: int = 120,
    ) -> str:
        if not isinstance(verified_owner, VerifiedOwnerPrincipal) or verified_owner._seal is not _INTERNAL_AUTH_SEAL:
            raise CoordinatorError("authority_denied", "Owner grant issuance requires VerifiedOwnerPrincipal")
        if not isinstance(action, str) or not action.strip():
            raise CoordinatorError("invalid_input", "action must be non-empty")
        if type(ttl_seconds) is not int or not 1 <= ttl_seconds <= MAX_GRANT_TTL_SECONDS:
            raise CoordinatorError("invalid_input", f"ttl_seconds must be 1..{MAX_GRANT_TTL_SECONDS}")
        claims = {
            "v": 1,
            "kind": "owner_grant",
            "aud": self.audience,
            "owner_id": verified_owner.owner_id,
            "action": action,
            "target": target,
            "nonce": secrets.token_hex(16),
            "exp": float(self.clock()) + ttl_seconds,
        }
        return _sign_token(self._key, claims)


class TransportIdentityIssuer:
    """Trusted authenticated-transport adapter issuer for agent sender attestations.

    Requires a `VerifiedTransportPrincipal` produced by `TransportAuthenticator` — never
    accepts raw caller-supplied `agent_id` or `transport_id` strings.
    """

    def __init__(self, signing_key: str, *, audience: str, clock=None):
        self._key = _validate_signing_key(signing_key, "transport_signing_key")
        if not isinstance(audience, str) or not audience.strip():
            raise CoordinatorError("invalid_authority_config", "audience must be non-empty")
        self.audience = audience.strip()
        self.clock = clock or time.time

    def issue_sender_attestation(
        self,
        verified_transport: VerifiedTransportPrincipal,
        *,
        ttl_seconds: int = 120,
    ) -> str:
        if (
            not isinstance(verified_transport, VerifiedTransportPrincipal)
            or verified_transport._seal is not _INTERNAL_AUTH_SEAL
        ):
            raise CoordinatorError(
                "authority_denied", "Sender attestation issuance requires VerifiedTransportPrincipal"
            )
        if type(ttl_seconds) is not int or not 1 <= ttl_seconds <= MAX_GRANT_TTL_SECONDS:
            raise CoordinatorError("invalid_input", f"ttl_seconds must be 1..{MAX_GRANT_TTL_SECONDS}")
        claims = {
            "v": 1,
            "kind": "transport_sender",
            "aud": self.audience,
            "agent_id": verified_transport.agent_id,
            "transport_id": verified_transport.transport_id.strip(),
            "exp": float(self.clock()) + ttl_seconds,
        }
        return _sign_token(self._key, claims)


class A2ACoordinator:
    """Phase 1 Async Agent-to-Agent Coordinator backed by an existing `TaskStore` SQLite DB."""

    def __init__(
        self,
        task_store: TaskStore,
        *,
        owner_signing_key: str,
        transport_signing_key: str,
        audience: str | None = None,
    ):
        self.store = task_store
        self.clock = task_store.clock
        self._owner_key = _validate_signing_key(owner_signing_key, "owner_signing_key")
        self._transport_key = _validate_signing_key(transport_signing_key, "transport_signing_key")
        if hmac.compare_digest(self._owner_key, self._transport_key):
            raise CoordinatorError(
                "invalid_authority_config",
                "owner_signing_key and transport_signing_key must be distinct secrets",
            )
        self.audience = audience or _sha256_text(str(task_store.db_path))
        self._init_schema()

    def _init_schema(self) -> None:
        with self.store._read() as db:
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS a2a_agents(
                    agent_id TEXT PRIMARY KEY,
                    display_name TEXT NOT NULL,
                    transport_ids_json TEXT NOT NULL,
                    capabilities_json TEXT NOT NULL,
                    status TEXT NOT NULL CHECK (status IN ('ACTIVE','SUSPENDED','REVOKED')),
                    trust_domain TEXT NOT NULL DEFAULT 'project_agent',
                    registry_version INTEGER NOT NULL DEFAULT 1,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS a2a_tasks(
                    task_id TEXT PRIMARY KEY,
                    correlation_id TEXT NOT NULL,
                    repo TEXT NOT NULL,
                    pr_number INTEGER,
                    exact_sha TEXT,
                    owner_agent_id TEXT NOT NULL REFERENCES a2a_agents(agent_id),
                    assignee_agent_id TEXT REFERENCES a2a_agents(agent_id),
                    status TEXT NOT NULL CHECK (
                        status IN (
                            'PROPOSED','QUEUED','CLAIMED','IN_PROGRESS','WAITING_REVIEW',
                            'REWORK_REQUIRED','REVIEW_PASSED','COMPLETED',
                            'CANCELLED','BLOCKED','EXPIRED','FAILED'
                        )
                    ),
                    turn_count INTEGER NOT NULL DEFAULT 0,
                    max_turns INTEGER NOT NULL DEFAULT 5,
                    stopped INTEGER NOT NULL DEFAULT 0,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL,
                    expires_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS a2a_task_participants(
                    task_id TEXT NOT NULL REFERENCES a2a_tasks(task_id),
                    agent_id TEXT NOT NULL REFERENCES a2a_agents(agent_id),
                    role TEXT NOT NULL CHECK (role IN ('OWNER','ASSIGNEE','PARTICIPANT')),
                    status TEXT NOT NULL CHECK (status IN ('ACTIVE','REMOVED','REVOKED')),
                    added_by TEXT NOT NULL,
                    added_at REAL NOT NULL,
                    updated_at REAL NOT NULL,
                    PRIMARY KEY (task_id, agent_id)
                );
                CREATE INDEX IF NOT EXISTS idx_a2a_task_participants_agent
                    ON a2a_task_participants(agent_id, status);
                CREATE TABLE IF NOT EXISTS a2a_messages(
                    message_id TEXT PRIMARY KEY,
                    correlation_id TEXT NOT NULL,
                    task_id TEXT NOT NULL REFERENCES a2a_tasks(task_id),
                    sender_id TEXT NOT NULL REFERENCES a2a_agents(agent_id),
                    target_id TEXT NOT NULL REFERENCES a2a_agents(agent_id),
                    msg_type TEXT NOT NULL CHECK (
                        msg_type IN (
                            'DELEGATE','PROGRESS','REVIEW_REQUEST',
                            'REVIEW_VERDICT','NEGOTIATE','HANDOFF'
                        )
                    ),
                    sequence INTEGER NOT NULL,
                    schema_version TEXT NOT NULL,
                    repo TEXT NOT NULL,
                    pr_number INTEGER,
                    exact_sha TEXT,
                    content_type TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    envelope_sha256 TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'ACCEPTED' CHECK (status IN ('ACCEPTED','STALE')),
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    accepted_at REAL NOT NULL,
                    UNIQUE(task_id, sequence)
                );
                CREATE TABLE IF NOT EXISTS a2a_claims(
                    claim_id TEXT PRIMARY KEY,
                    task_id TEXT NOT NULL REFERENCES a2a_tasks(task_id),
                    agent_id TEXT NOT NULL REFERENCES a2a_agents(agent_id),
                    repo TEXT NOT NULL,
                    branch TEXT NOT NULL,
                    paths_json TEXT NOT NULL,
                    base_sha TEXT NOT NULL,
                    last_observed_sha TEXT NOT NULL,
                    lease_epoch INTEGER NOT NULL DEFAULT 1,
                    acquired_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    status TEXT NOT NULL CHECK (
                        status IN ('ACTIVE','RELEASED','EXPIRED','REVOKED','RECOVERED')
                    )
                );
                CREATE INDEX IF NOT EXISTS idx_a2a_claims_active
                    ON a2a_claims(repo, status, expires_at);
                CREATE TABLE IF NOT EXISTS a2a_github_events(
                    event_key TEXT PRIMARY KEY,
                    repo TEXT NOT NULL,
                    pr_number INTEGER NOT NULL,
                    event_type TEXT NOT NULL,
                    exact_sha TEXT NOT NULL,
                    ci_conclusion TEXT,
                    changed_paths_json TEXT NOT NULL DEFAULT '[]',
                    observed_at REAL NOT NULL,
                    raw_ref TEXT NOT NULL DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS a2a_github_pr_heads(
                    repo TEXT NOT NULL,
                    pr_number INTEGER NOT NULL,
                    head_sha TEXT NOT NULL,
                    ci_conclusion TEXT,
                    observed_at REAL NOT NULL,
                    PRIMARY KEY (repo, pr_number)
                );
                CREATE TABLE IF NOT EXISTS a2a_control(
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    global_stopped INTEGER NOT NULL DEFAULT 0,
                    stopped_by TEXT NOT NULL DEFAULT '',
                    updated_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS a2a_used_owner_grants(
                    nonce TEXT PRIMARY KEY,
                    owner_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    expires_at REAL NOT NULL,
                    used_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS a2a_audit_events(
                    event_seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    event_type TEXT NOT NULL,
                    actor_id TEXT NOT NULL,
                    task_id TEXT,
                    message_id TEXT,
                    correlation_id TEXT,
                    prior_state TEXT,
                    resulting_state TEXT,
                    exact_sha TEXT,
                    reason_code TEXT NOT NULL DEFAULT '',
                    created_at REAL NOT NULL
                );
                CREATE TRIGGER IF NOT EXISTS trg_a2a_audit_no_update
                BEFORE UPDATE ON a2a_audit_events
                BEGIN SELECT RAISE(ABORT, 'a2a_audit_events is append-only'); END;
                CREATE TRIGGER IF NOT EXISTS trg_a2a_audit_no_delete
                BEFORE DELETE ON a2a_audit_events
                BEGIN SELECT RAISE(ABORT, 'a2a_audit_events is append-only'); END;
                """
            )

    def _audit(
        self,
        db,
        *,
        event_type: str,
        actor_id: str,
        task_id: str | None = None,
        message_id: str | None = None,
        correlation_id: str | None = None,
        prior_state: str | None = None,
        resulting_state: str | None = None,
        exact_sha: str | None = None,
        reason_code: str = "",
    ) -> None:
        db.execute(
            """
            INSERT INTO a2a_audit_events(
                event_id, event_type, actor_id, task_id, message_id, correlation_id,
                prior_state, resulting_state, exact_sha, reason_code, created_at
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                str(uuid.uuid4()),
                event_type,
                actor_id,
                task_id,
                message_id,
                correlation_id,
                prior_state,
                resulting_state,
                exact_sha,
                reason_code[:128],
                float(self.clock()),
            ),
        )

    def _assert_not_globally_stopped(self, db) -> None:
        row = db.execute("SELECT global_stopped FROM a2a_control WHERE id=1").fetchone()
        if row and row["global_stopped"]:
            raise CoordinatorError("owner_stopped", "Coordinator is globally stopped by Project Owner")

    def _verify_and_consume_owner_grant(
        self, db, owner_grant: str, *, expected_action: str, expected_target: str = ""
    ) -> str:
        """Verify HMAC-signed single-use Project Owner grant and return verified owner_id."""
        now = float(self.clock())
        claims = _verify_signed_token(
            self._owner_key,
            owner_grant,
            expected_kind="owner_grant",
            expected_aud=self.audience,
            now=now,
        )
        if claims.get("action") != expected_action or claims.get("target") != expected_target:
            raise CoordinatorError(
                "authority_denied",
                f"Owner grant scope mismatch (expected {expected_action!r}/{expected_target!r})",
            )
        owner_id = claims.get("owner_id")
        nonce = claims.get("nonce")
        if not isinstance(owner_id, str) or not _AGENT_ID_RE.fullmatch(owner_id):
            raise CoordinatorError("authority_denied", "Invalid owner_id in owner grant")
        if not isinstance(nonce, str) or len(nonce) != 32:
            raise CoordinatorError("authority_denied", "Invalid nonce in owner grant")
        existing = db.execute("SELECT 1 FROM a2a_used_owner_grants WHERE nonce=?", (nonce,)).fetchone()
        if existing is not None:
            raise CoordinatorError("authority_replay", "Owner grant nonce has already been consumed")
        db.execute(
            "INSERT INTO a2a_used_owner_grants(nonce, owner_id, action, expires_at, used_at) VALUES (?,?,?,?,?)",
            (nonce, owner_id, expected_action, float(claims["exp"]), now),
        )
        return owner_id

    def _verify_transport_sender(self, db, sender_attestation: str) -> tuple[str, str]:
        """Verify HMAC-signed transport attestation and return (verified_agent_id, transport_id)."""
        now = float(self.clock())
        claims = _verify_signed_token(
            self._transport_key,
            sender_attestation,
            expected_kind="transport_sender",
            expected_aud=self.audience,
            now=now,
        )
        agent_id = claims.get("agent_id")
        transport_id = claims.get("transport_id")
        if not isinstance(agent_id, str) or not _AGENT_ID_RE.fullmatch(agent_id):
            raise CoordinatorError("authority_denied", "Invalid agent_id in transport attestation")
        if not isinstance(transport_id, str) or not transport_id.strip():
            raise CoordinatorError("authority_denied", "Invalid transport_id in transport attestation")
        row = db.execute("SELECT status, transport_ids_json FROM a2a_agents WHERE agent_id=?", (agent_id,)).fetchone()
        if row is None or row["status"] != "ACTIVE":
            raise CoordinatorError("agent_revoked", f"Agent is not ACTIVE: {agent_id}")
        allowed_transports = set(json.loads(row["transport_ids_json"]))
        if transport_id not in allowed_transports:
            raise CoordinatorError(
                "transport_unauthorized",
                f"Transport {transport_id!r} is not registered for agent {agent_id!r}",
            )
        return agent_id, transport_id

    # ------------------------------------------------------------------
    # 1. Agent Registry (Identity != Capability != Authority)
    # ------------------------------------------------------------------

    def register_agent(
        self,
        *,
        agent_id: str,
        display_name: str,
        transport_ids: list[str],
        capabilities: list[str],
        owner_grant: str,
        trust_domain: str = "project_agent",
    ) -> dict[str, Any]:
        if not isinstance(agent_id, str) or not _AGENT_ID_RE.fullmatch(agent_id):
            raise CoordinatorError("invalid_agent_id", f"Invalid agent_id: {agent_id!r}")
        if not isinstance(display_name, str) or not display_name.strip() or len(display_name) > 128:
            raise CoordinatorError("invalid_input", "display_name must be 1..128 chars")
        if not isinstance(transport_ids, list) or not transport_ids or not all(
            isinstance(t, str) and t.strip() for t in transport_ids
        ):
            raise CoordinatorError("invalid_input", "transport_ids must be a non-empty list of strings")
        caps = sorted(set(capabilities))
        if not caps or any(c not in ALLOWED_CAPABILITIES for c in caps):
            raise CoordinatorError(
                "invalid_capability",
                f"Capabilities must be non-empty subset of {sorted(ALLOWED_CAPABILITIES)}",
            )

        now = float(self.clock())
        with self.store._write() as db:
            verified_owner = self._verify_and_consume_owner_grant(
                db, owner_grant, expected_action="register_agent", expected_target=agent_id
            )
            existing = db.execute("SELECT 1 FROM a2a_agents WHERE agent_id=?", (agent_id,)).fetchone()
            if existing is not None:
                raise CoordinatorError("agent_exists", f"Agent already registered: {agent_id}")
            db.execute(
                """
                INSERT INTO a2a_agents(
                    agent_id, display_name, transport_ids_json, capabilities_json,
                    status, trust_domain, registry_version, created_at, updated_at
                ) VALUES (?,?,?,?,?,?,?,?,?)
                """,
                (
                    agent_id,
                    display_name.strip(),
                    _canonical_json(sorted(set(t.strip() for t in transport_ids))),
                    _canonical_json(caps),
                    "ACTIVE",
                    trust_domain,
                    1,
                    now,
                    now,
                ),
            )
            self._audit(
                db,
                event_type="agent_registered",
                actor_id=verified_owner,
                resulting_state="ACTIVE",
                reason_code=f"agent={agent_id}",
            )
            row = db.execute("SELECT * FROM a2a_agents WHERE agent_id=?", (agent_id,)).fetchone()
            return self._agent_dict(row)

    def update_agent_capabilities(
        self,
        *,
        agent_id: str,
        capabilities: list[str],
        owner_grant: str,
    ) -> dict[str, Any]:
        caps = sorted(set(capabilities))
        if not caps or any(c not in ALLOWED_CAPABILITIES for c in caps):
            raise CoordinatorError("invalid_capability", "Invalid capability set")
        now = float(self.clock())
        with self.store._write() as db:
            verified_owner = self._verify_and_consume_owner_grant(
                db, owner_grant, expected_action="update_agent_capabilities", expected_target=agent_id
            )
            row = db.execute("SELECT * FROM a2a_agents WHERE agent_id=?", (agent_id,)).fetchone()
            if row is None:
                raise CoordinatorError("unknown_agent", f"Unknown agent: {agent_id}")
            if row["status"] == "REVOKED":
                raise CoordinatorError("agent_revoked", f"Cannot update revoked agent: {agent_id}")
            new_ver = int(row["registry_version"]) + 1
            db.execute(
                "UPDATE a2a_agents SET capabilities_json=?, registry_version=?, updated_at=? WHERE agent_id=?",
                (_canonical_json(caps), new_ver, now, agent_id),
            )
            self._audit(
                db,
                event_type="agent_capabilities_updated",
                actor_id=verified_owner,
                prior_state=f"v{row['registry_version']}",
                resulting_state=f"v{new_ver}",
                reason_code=f"agent={agent_id}",
            )
            updated = db.execute("SELECT * FROM a2a_agents WHERE agent_id=?", (agent_id,)).fetchone()
            return self._agent_dict(updated)

    def revoke_agent(
        self,
        *,
        agent_id: str,
        owner_grant: str,
        reason: str = "owner_revoked",
    ) -> dict[str, Any]:
        """Atomically revoke an agent and invalidate all its ACTIVE resource claims."""
        now = float(self.clock())
        with self.store._write() as db:
            verified_owner = self._verify_and_consume_owner_grant(
                db, owner_grant, expected_action="revoke_agent", expected_target=agent_id
            )
            row = db.execute("SELECT * FROM a2a_agents WHERE agent_id=?", (agent_id,)).fetchone()
            if row is None:
                raise CoordinatorError("unknown_agent", f"Unknown agent: {agent_id}")
            prior = row["status"]
            new_ver = int(row["registry_version"]) + 1
            db.execute(
                "UPDATE a2a_agents SET status='REVOKED', registry_version=?, updated_at=? WHERE agent_id=?",
                (new_ver, now, agent_id),
            )
            revoked_claims = db.execute(
                "UPDATE a2a_claims SET status='REVOKED' WHERE agent_id=? AND status='ACTIVE'",
                (agent_id,),
            ).rowcount
            db.execute(
                "UPDATE a2a_task_participants SET status='REVOKED', updated_at=? WHERE agent_id=? AND status='ACTIVE'",
                (now, agent_id),
            )
            self._audit(
                db,
                event_type="agent_revoked",
                actor_id=verified_owner,
                prior_state=prior,
                resulting_state="REVOKED",
                reason_code=f"{reason};claims_revoked={revoked_claims}",
            )
            updated = db.execute("SELECT * FROM a2a_agents WHERE agent_id=?", (agent_id,)).fetchone()
            out = self._agent_dict(updated)
            out["revoked_active_claims"] = revoked_claims
            return out

    def get_agent(self, agent_id: str) -> dict[str, Any]:
        with self.store._serialized_read() as db:
            row = db.execute("SELECT * FROM a2a_agents WHERE agent_id=?", (agent_id,)).fetchone()
            if row is None:
                raise CoordinatorError("unknown_agent", f"Unknown agent: {agent_id}")
            return self._agent_dict(row)

    @staticmethod
    def _agent_dict(row) -> dict[str, Any]:
        return {
            "agent_id": row["agent_id"],
            "display_name": row["display_name"],
            "transport_ids": json.loads(row["transport_ids_json"]),
            "capabilities": json.loads(row["capabilities_json"]),
            "status": row["status"],
            "trust_domain": row["trust_domain"],
            "registry_version": row["registry_version"],
            "created_at": _utc_iso(row["created_at"]),
            "updated_at": _utc_iso(row["updated_at"]),
        }

    # ------------------------------------------------------------------
    # 2. Project Owner Stop / Control Gates
    # ------------------------------------------------------------------

    def set_global_stop(
        self, *, stopped: bool, owner_grant: str
    ) -> dict[str, Any]:
        if type(stopped) is not bool:
            raise CoordinatorError("invalid_input", "stopped must be a bool")
        now = float(self.clock())
        with self.store._write() as db:
            verified_owner = self._verify_and_consume_owner_grant(
                db,
                owner_grant,
                expected_action="set_global_stop",
                expected_target="stop" if stopped else "resume",
            )
            db.execute(
                """
                INSERT INTO a2a_control(id, global_stopped, stopped_by, updated_at)
                VALUES (1, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    global_stopped=excluded.global_stopped,
                    stopped_by=excluded.stopped_by,
                    updated_at=excluded.updated_at
                """,
                (1 if stopped else 0, verified_owner, now),
            )
            self._audit(
                db,
                event_type="global_stop_changed",
                actor_id=verified_owner,
                resulting_state="STOPPED" if stopped else "RUNNING",
                reason_code="owner_control",
            )
        return {"global_stopped": stopped, "actor_id": verified_owner, "updated_at": _utc_iso(now)}

    def stop_task(
        self, *, task_id: str, owner_grant: str, reason: str = "owner_stopped"
    ) -> dict[str, Any]:
        now = float(self.clock())
        with self.store._write() as db:
            verified_owner = self._verify_and_consume_owner_grant(
                db, owner_grant, expected_action="stop_task", expected_target=task_id
            )
            row = db.execute("SELECT * FROM a2a_tasks WHERE task_id=?", (task_id,)).fetchone()
            if row is None:
                raise CoordinatorError("unknown_task", f"Unknown task: {task_id}")
            db.execute(
                "UPDATE a2a_tasks SET stopped=1, status='CANCELLED', updated_at=? WHERE task_id=?",
                (now, task_id),
            )
            db.execute(
                "UPDATE a2a_claims SET status='REVOKED' WHERE task_id=? AND status='ACTIVE'",
                (task_id,),
            )
            self._audit(
                db,
                event_type="task_stopped",
                actor_id=verified_owner,
                task_id=task_id,
                correlation_id=row["correlation_id"],
                prior_state=row["status"],
                resulting_state="CANCELLED",
                exact_sha=row["exact_sha"],
                reason_code=reason,
            )
            updated = db.execute("SELECT * FROM a2a_tasks WHERE task_id=?", (task_id,)).fetchone()
            return self._task_dict(updated)

    # ------------------------------------------------------------------
    # 3. Task Lifecycle & Bounded Turns
    # ------------------------------------------------------------------

    def create_task(
        self,
        *,
        task_id: str,
        repo: str,
        owner_agent_id: str,
        assignee_agent_id: str | None = None,
        pr_number: int | None = None,
        exact_sha: str | None = None,
        max_turns: int = DEFAULT_MAX_TURNS,
        ttl_seconds: int = DEFAULT_TASK_TTL_SECONDS,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        if not isinstance(task_id, str) or not _TASK_ID_RE.fullmatch(task_id):
            raise CoordinatorError("invalid_task_id", f"Invalid task_id: {task_id!r}")
        if not isinstance(repo, str) or not _REPO_RE.fullmatch(repo):
            raise CoordinatorError("invalid_repo", f"Invalid repo: {repo!r}")
        if pr_number is not None and (type(pr_number) is not int or pr_number < 1):
            raise CoordinatorError("invalid_input", "pr_number must be a positive int")
        if exact_sha is not None and (not isinstance(exact_sha, str) or not _SHA40_RE.fullmatch(exact_sha)):
            raise CoordinatorError("invalid_sha", "exact_sha must be a 40-char lowercase hex SHA")
        if type(max_turns) is not int or not 1 <= max_turns <= DEFAULT_MAX_TURNS:
            raise CoordinatorError("invalid_input", f"max_turns must be 1..{DEFAULT_MAX_TURNS}")
        if type(ttl_seconds) is not int or ttl_seconds < 1:
            raise CoordinatorError("invalid_input", "ttl_seconds must be positive int")
        corr = _validate_uuid(correlation_id, "correlation_id") if correlation_id else str(uuid.uuid4())
        now = float(self.clock())

        with self.store._write() as db:
            self._assert_not_globally_stopped(db)
            owner = db.execute("SELECT status FROM a2a_agents WHERE agent_id=?", (owner_agent_id,)).fetchone()
            if owner is None or owner["status"] != "ACTIVE":
                raise CoordinatorError("agent_inactive", f"Owner agent is not ACTIVE: {owner_agent_id}")
            if assignee_agent_id is not None:
                ass = db.execute("SELECT status FROM a2a_agents WHERE agent_id=?", (assignee_agent_id,)).fetchone()
                if ass is None or ass["status"] != "ACTIVE":
                    raise CoordinatorError("agent_inactive", f"Assignee agent is not ACTIVE: {assignee_agent_id}")
            if db.execute("SELECT 1 FROM a2a_tasks WHERE task_id=?", (task_id,)).fetchone() is not None:
                raise CoordinatorError("task_exists", f"Task already exists: {task_id}")
            db.execute(
                """
                INSERT INTO a2a_tasks(
                    task_id, correlation_id, repo, pr_number, exact_sha,
                    owner_agent_id, assignee_agent_id, status, turn_count,
                    max_turns, stopped, created_at, updated_at, expires_at
                ) VALUES (?,?,?,?,?,?,?,?,0,?,0,?,?,?)
                """,
                (
                    task_id,
                    corr,
                    repo,
                    pr_number,
                    exact_sha,
                    owner_agent_id,
                    assignee_agent_id,
                    "QUEUED",
                    max_turns,
                    now,
                    now,
                    now + ttl_seconds,
                ),
            )
            db.execute(
                """
                INSERT INTO a2a_task_participants(
                    task_id, agent_id, role, status, added_by, added_at, updated_at
                ) VALUES (?,?,'OWNER','ACTIVE',?,?,?)
                """,
                (task_id, owner_agent_id, owner_agent_id, now, now),
            )
            if assignee_agent_id is not None and assignee_agent_id != owner_agent_id:
                db.execute(
                    """
                    INSERT INTO a2a_task_participants(
                        task_id, agent_id, role, status, added_by, added_at, updated_at
                    ) VALUES (?,?,'ASSIGNEE','ACTIVE',?,?,?)
                    """,
                    (task_id, assignee_agent_id, owner_agent_id, now, now),
                )
            self._audit(
                db,
                event_type="task_created",
                actor_id=owner_agent_id,
                task_id=task_id,
                correlation_id=corr,
                resulting_state="QUEUED",
                exact_sha=exact_sha,
                reason_code="created",
            )
            row = db.execute("SELECT * FROM a2a_tasks WHERE task_id=?", (task_id,)).fetchone()
            return self._task_dict(row)

    @staticmethod
    def _assert_task_participant(
        db, *, task_id: str, agent_id: str, role_label: str = "actor"
    ) -> None:
        """Enforce explicit, active task-membership authorization inside a DB transaction.

        Policy:
        - Membership is explicitly tracked in `a2a_task_participants` (initialized from
          `owner_agent_id` and `assignee_agent_id` on `create_task`, and managed via
          Project Owner-granted `add_task_participant` / `remove_task_participant`).
        - Historical `a2a_messages` rows NEVER grant continuing membership.
        - Removal (`status='REMOVED'`) or global agent revocation (`status='REVOKED'`)
          immediately revokes read, message, claim, and transition authorization.
        """
        row = db.execute(
            """
            SELECT p.status AS p_status, a.status AS a_status
            FROM a2a_task_participants p
            JOIN a2a_agents a ON a.agent_id = p.agent_id
            WHERE p.task_id=? AND p.agent_id=?
            """,
            (task_id, agent_id),
        ).fetchone()
        if row is None or row["p_status"] != "ACTIVE" or row["a_status"] != "ACTIVE":
            raise CoordinatorError(
                "task_unauthorized",
                f"Agent {agent_id!r} ({role_label}) is not an ACTIVE participant of task {task_id!r}",
            )

    def add_task_participant(
        self,
        *,
        task_id: str,
        agent_id: str,
        owner_grant: str,
        role: str = "PARTICIPANT",
    ) -> dict[str, Any]:
        """Explicitly add (or re-activate) an ACTIVE agent as a task participant (Owner-only)."""
        if role not in ("ASSIGNEE", "PARTICIPANT"):
            raise CoordinatorError("invalid_input", "role must be 'ASSIGNEE' or 'PARTICIPANT'")
        now = float(self.clock())
        with self.store._write() as db:
            verified_owner = self._verify_and_consume_owner_grant(
                db,
                owner_grant,
                expected_action="add_task_participant",
                expected_target=f"{task_id}:{agent_id}",
            )
            task = db.execute("SELECT * FROM a2a_tasks WHERE task_id=?", (task_id,)).fetchone()
            if task is None:
                raise CoordinatorError("unknown_task", f"Unknown task: {task_id}")
            if task["stopped"] or task["status"] in TERMINAL_TASK_STATES:
                raise CoordinatorError("task_unavailable", f"Cannot modify participants on task {task_id}")
            agent = db.execute("SELECT status FROM a2a_agents WHERE agent_id=?", (agent_id,)).fetchone()
            if agent is None or agent["status"] != "ACTIVE":
                raise CoordinatorError("agent_inactive", f"Agent is not ACTIVE: {agent_id}")
            existing = db.execute(
                "SELECT role, status FROM a2a_task_participants WHERE task_id=? AND agent_id=?",
                (task_id, agent_id),
            ).fetchone()
            effective_role = "OWNER" if (existing is not None and existing["role"] == "OWNER") else role
            db.execute(
                """
                INSERT INTO a2a_task_participants(
                    task_id, agent_id, role, status, added_by, added_at, updated_at
                ) VALUES (?,?,?,'ACTIVE',?,?,?)
                ON CONFLICT(task_id, agent_id) DO UPDATE SET
                    role=excluded.role,
                    status='ACTIVE',
                    added_by=excluded.added_by,
                    updated_at=excluded.updated_at
                """,
                (task_id, agent_id, effective_role, verified_owner, now, now),
            )
            self._audit(
                db,
                event_type="task_participant_added",
                actor_id=verified_owner,
                task_id=task_id,
                correlation_id=task["correlation_id"],
                resulting_state="ACTIVE",
                reason_code=f"agent={agent_id};role={effective_role}",
            )
            row = db.execute(
                "SELECT * FROM a2a_task_participants WHERE task_id=? AND agent_id=?",
                (task_id, agent_id),
            ).fetchone()
            return dict(row)

    def remove_task_participant(
        self,
        *,
        task_id: str,
        agent_id: str,
        owner_grant: str,
        reason: str = "owner_removed",
    ) -> dict[str, Any]:
        """Explicitly remove a non-owner task participant and revoke their active claims on that task."""
        now = float(self.clock())
        with self.store._write() as db:
            verified_owner = self._verify_and_consume_owner_grant(
                db,
                owner_grant,
                expected_action="remove_task_participant",
                expected_target=f"{task_id}:{agent_id}",
            )
            task = db.execute("SELECT * FROM a2a_tasks WHERE task_id=?", (task_id,)).fetchone()
            if task is None:
                raise CoordinatorError("unknown_task", f"Unknown task: {task_id}")
            existing = db.execute(
                "SELECT * FROM a2a_task_participants WHERE task_id=? AND agent_id=?",
                (task_id, agent_id),
            ).fetchone()
            if existing is None:
                raise CoordinatorError("unknown_participant", f"Agent {agent_id!r} is not a participant of {task_id!r}")
            if existing["role"] == "OWNER":
                raise CoordinatorError("cannot_remove_task_owner", "Cannot remove task OWNER participant")
            db.execute(
                "UPDATE a2a_task_participants SET status='REMOVED', updated_at=? WHERE task_id=? AND agent_id=?",
                (now, task_id, agent_id),
            )
            revoked_claims = db.execute(
                "UPDATE a2a_claims SET status='REVOKED' WHERE task_id=? AND agent_id=? AND status='ACTIVE'",
                (task_id, agent_id),
            ).rowcount
            self._audit(
                db,
                event_type="task_participant_removed",
                actor_id=verified_owner,
                task_id=task_id,
                correlation_id=task["correlation_id"],
                prior_state=existing["status"],
                resulting_state="REMOVED",
                reason_code=f"agent={agent_id};{reason};claims_revoked={revoked_claims}",
            )
            updated = db.execute(
                "SELECT * FROM a2a_task_participants WHERE task_id=? AND agent_id=?",
                (task_id, agent_id),
            ).fetchone()
            out = dict(updated)
            out["revoked_active_claims"] = revoked_claims
            return out

    def list_task_participants(self, task_id: str) -> list[dict[str, Any]]:
        with self.store._serialized_read() as db:
            rows = db.execute(
                "SELECT * FROM a2a_task_participants WHERE task_id=? ORDER BY added_at ASC, agent_id ASC",
                (task_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def transition_task(
        self,
        *,
        task_id: str,
        new_status: str,
        actor_id: str,
        exact_sha: str | None = None,
        reason_code: str = "",
    ) -> dict[str, Any]:
        if new_status not in TASK_STATES:
            raise CoordinatorError("invalid_state", f"Unknown task status: {new_status!r}")
        if exact_sha is not None and (not isinstance(exact_sha, str) or not _SHA40_RE.fullmatch(exact_sha)):
            raise CoordinatorError("invalid_sha", "exact_sha must be a 40-char lowercase hex SHA")
        now = float(self.clock())
        deferred_err: CoordinatorError | None = None
        with self.store._write() as db:
            self._assert_not_globally_stopped(db)
            agent = db.execute("SELECT status FROM a2a_agents WHERE agent_id=?", (actor_id,)).fetchone()
            if agent is None or agent["status"] != "ACTIVE":
                raise CoordinatorError("agent_inactive", f"Actor agent is not ACTIVE: {actor_id}")
            row = db.execute("SELECT * FROM a2a_tasks WHERE task_id=?", (task_id,)).fetchone()
            if row is None:
                raise CoordinatorError("unknown_task", f"Unknown task: {task_id}")
            self._assert_task_participant(db, task_id=task_id, agent_id=actor_id, role_label="actor")
            if row["stopped"]:
                raise CoordinatorError("owner_stopped", f"Task is stopped by Project Owner: {task_id}")
            if row["expires_at"] <= now:
                db.execute("UPDATE a2a_tasks SET status='EXPIRED', updated_at=? WHERE task_id=?", (now, task_id))
                self._audit(
                    db,
                    event_type="task_expired",
                    actor_id=actor_id,
                    task_id=task_id,
                    correlation_id=row["correlation_id"],
                    prior_state=row["status"],
                    resulting_state="EXPIRED",
                    reason_code="ttl_expired",
                )
                deferred_err = CoordinatorError("task_expired", f"Task expired: {task_id}")
            else:
                prior = row["status"]
                if new_status not in ALLOWED_TASK_TRANSITIONS[prior]:
                    raise CoordinatorError(
                        "invalid_transition", f"Transition {prior} -> {new_status} is not allowed"
                    )
                sha_to_store = exact_sha if exact_sha is not None else row["exact_sha"]
                db.execute(
                    "UPDATE a2a_tasks SET status=?, exact_sha=?, updated_at=? WHERE task_id=?",
                    (new_status, sha_to_store, now, task_id),
                )
                self._audit(
                    db,
                    event_type="task_transitioned",
                    actor_id=actor_id,
                    task_id=task_id,
                    correlation_id=row["correlation_id"],
                    prior_state=prior,
                    resulting_state=new_status,
                    exact_sha=sha_to_store,
                    reason_code=reason_code,
                )
                updated = db.execute("SELECT * FROM a2a_tasks WHERE task_id=?", (task_id,)).fetchone()
                result_dict = self._task_dict(updated)
        if deferred_err is not None:
            raise deferred_err
        return result_dict

    def get_task(self, task_id: str) -> dict[str, Any]:
        with self.store._serialized_read() as db:
            row = db.execute("SELECT * FROM a2a_tasks WHERE task_id=?", (task_id,)).fetchone()
            if row is None:
                raise CoordinatorError("unknown_task", f"Unknown task: {task_id}")
            return self._task_dict(row)

    def get_task_for_agent(self, task_id: str, *, sender_attestation: str) -> dict[str, Any]:
        """Return task metadata ONLY if the attested ACTIVE agent is an explicit ACTIVE participant."""
        with self.store._serialized_read() as db:
            verified_agent_id, _transport_id = self._verify_transport_sender(db, sender_attestation)
            row = db.execute("SELECT * FROM a2a_tasks WHERE task_id=?", (task_id,)).fetchone()
            if row is None:
                raise CoordinatorError("unknown_task", f"Unknown task: {task_id}")
            self._assert_task_participant(db, task_id=task_id, agent_id=verified_agent_id, role_label="reader")
            return self._task_dict(row)

    def get_message_for_agent(self, message_id: str, *, sender_attestation: str) -> dict[str, Any]:
        """Return a durable ledger message ONLY if the attested ACTIVE agent is an ACTIVE participant."""
        with self.store._serialized_read() as db:
            verified_agent_id, _transport_id = self._verify_transport_sender(db, sender_attestation)
            row = db.execute("SELECT * FROM a2a_messages WHERE message_id=?", (message_id,)).fetchone()
            if row is None:
                raise CoordinatorError("unknown_message", f"Unknown message: {message_id}")
            self._assert_task_participant(
                db, task_id=row["task_id"], agent_id=verified_agent_id, role_label="reader"
            )
            return {
                "message_id": row["message_id"],
                "correlation_id": row["correlation_id"],
                "task_id": row["task_id"],
                "sender_id": row["sender_id"],
                "target_id": row["target_id"],
                "msg_type": row["msg_type"],
                "sequence": row["sequence"],
                "schema_version": row["schema_version"],
                "repo": row["repo"],
                "pr_number": row["pr_number"],
                "exact_sha": row["exact_sha"],
                "content_type": row["content_type"],
                "payload": json.loads(row["payload_json"]),
                "status": row["status"],
                "created_at": _utc_iso(row["created_at"]),
                "expires_at": _utc_iso(row["expires_at"]),
                "accepted_at": _utc_iso(row["accepted_at"]),
                "untrusted_payload": True,
            }

    @staticmethod
    def _task_dict(row) -> dict[str, Any]:
        return {
            "task_id": row["task_id"],
            "correlation_id": row["correlation_id"],
            "repo": row["repo"],
            "pr_number": row["pr_number"],
            "exact_sha": row["exact_sha"],
            "owner_agent_id": row["owner_agent_id"],
            "assignee_agent_id": row["assignee_agent_id"],
            "status": row["status"],
            "turn_count": row["turn_count"],
            "max_turns": row["max_turns"],
            "stopped": bool(row["stopped"]),
            "created_at": _utc_iso(row["created_at"]),
            "updated_at": _utc_iso(row["updated_at"]),
            "expires_at": _utc_iso(row["expires_at"]),
        }

    # ------------------------------------------------------------------
    # 4. Closed-Schema A2A Message Envelope & Idempotent Delivery
    # ------------------------------------------------------------------

    def validate_envelope(self, envelope: dict[str, Any], *, now: float) -> dict[str, Any]:
        if not isinstance(envelope, dict):
            raise CoordinatorError("invalid_schema", "Envelope must be a JSON object")
        keys = set(envelope.keys())
        extra = keys - REQUIRED_ENVELOPE_KEYS
        missing = REQUIRED_ENVELOPE_KEYS - keys
        if extra or missing:
            raise CoordinatorError(
                "invalid_schema",
                f"Closed-schema envelope mismatch (missing={sorted(missing)}, extra={sorted(extra)})",
            )
        if envelope["schema_version"] != CONTRACT_VERSION:
            raise CoordinatorError(
                "unsupported_version", f"Unsupported schema_version: {envelope['schema_version']!r}"
            )
        msg_id = _validate_uuid(envelope["message_id"], "message_id")
        corr_id = _validate_uuid(envelope["correlation_id"], "correlation_id")
        task_id = envelope["task_id"]
        if not isinstance(task_id, str) or not _TASK_ID_RE.fullmatch(task_id):
            raise CoordinatorError("invalid_schema", "Invalid task_id")
        msg_type = envelope["msg_type"]
        if msg_type not in ALLOWED_MSG_TYPES:
            raise CoordinatorError("invalid_schema", f"Unknown msg_type: {msg_type!r}")
        seq = envelope["sequence"]
        if type(seq) is not int or seq < 1:
            raise CoordinatorError("invalid_schema", "sequence must be a positive integer")
        created_ts = _parse_rfc3339(envelope["created_at"], "created_at")
        expires_ts = _parse_rfc3339(envelope["expires_at"], "expires_at")
        if expires_ts <= created_ts:
            raise CoordinatorError("invalid_schema", "expires_at must be after created_at")
        if expires_ts <= now:
            raise CoordinatorError("message_expired", "Message envelope is already expired")
        repo = envelope["repo"]
        if not isinstance(repo, str) or not _REPO_RE.fullmatch(repo):
            raise CoordinatorError("invalid_schema", f"Invalid repo: {repo!r}")
        pr_number = envelope["pr_number"]
        if pr_number is not None and (type(pr_number) is not int or pr_number < 1):
            raise CoordinatorError("invalid_schema", "pr_number must be null or positive integer")
        exact_sha = envelope["exact_sha"]
        if exact_sha is not None and (not isinstance(exact_sha, str) or not _SHA40_RE.fullmatch(exact_sha)):
            raise CoordinatorError("invalid_schema", "exact_sha must be null or 40-char lowercase hex SHA")
        if msg_type in ("REVIEW_REQUEST", "REVIEW_VERDICT") and (pr_number is None or exact_sha is None):
            raise CoordinatorError(
                "invalid_schema", f"{msg_type} requires both pr_number and 40-char exact_sha"
            )
        payload = envelope["payload"]
        if not isinstance(payload, dict) or set(payload.keys()) != {"content_type", "body"}:
            raise CoordinatorError("invalid_schema", "payload must have exact keys {'content_type', 'body'}")
        ctype = payload["content_type"]
        if ctype not in ALLOWED_CONTENT_TYPES:
            raise CoordinatorError("invalid_schema", f"Unsupported payload content_type: {ctype!r}")
        payload_json = _canonical_json(payload["body"])
        if len(payload_json.encode("utf-8")) > MAX_ENVELOPE_PAYLOAD_BYTES:
            raise CoordinatorError("payload_too_large", "Payload exceeds 65536 UTF-8 bytes")

        return {
            "message_id": msg_id,
            "correlation_id": corr_id,
            "task_id": task_id,
            "sender_id": envelope["sender_id"],
            "target_id": envelope["target_id"],
            "msg_type": msg_type,
            "sequence": seq,
            "schema_version": CONTRACT_VERSION,
            "repo": repo,
            "pr_number": pr_number,
            "exact_sha": exact_sha,
            "content_type": ctype,
            "payload_json": payload_json,
            "created_ts": created_ts,
            "expires_ts": expires_ts,
            "envelope_sha256": _sha256_text(_canonical_json(envelope)),
        }

    def submit_message(
        self,
        envelope: dict[str, Any],
        *,
        sender_attestation: str,
    ) -> dict[str, Any]:
        """Atomically validate, authenticate via verified transport attestation, deduplicate,
        and accept an A2A message envelope."""
        now = float(self.clock())
        v = self.validate_envelope(envelope, now=now)

        deferred_err: CoordinatorError | None = None
        response: dict[str, Any] | None = None
        with self.store._write() as db:
            self._assert_not_globally_stopped(db)
            authenticated_sender_id, _transport_id = self._verify_transport_sender(db, sender_attestation)
            if authenticated_sender_id != v["sender_id"]:
                raise CoordinatorError(
                    "sender_mismatch",
                    f"Verified transport sender {authenticated_sender_id!r} != envelope sender_id {v['sender_id']!r}",
                )

            # Verify task exists and BOTH sender and target are explicit ACTIVE task participants
            # BEFORE idempotency replay, turn-budget consumption, or state mutation (P1).
            task = db.execute("SELECT * FROM a2a_tasks WHERE task_id=?", (v["task_id"],)).fetchone()
            if task is None:
                raise CoordinatorError("unknown_task", f"Unknown task: {v['task_id']}")
            sender = db.execute("SELECT status FROM a2a_agents WHERE agent_id=?", (v["sender_id"],)).fetchone()
            if sender is None or sender["status"] != "ACTIVE":
                raise CoordinatorError("agent_revoked", f"Sender agent is not ACTIVE: {v['sender_id']}")
            target = db.execute("SELECT status FROM a2a_agents WHERE agent_id=?", (v["target_id"],)).fetchone()
            if target is None or target["status"] != "ACTIVE":
                raise CoordinatorError("agent_inactive", f"Target agent is not ACTIVE: {v['target_id']}")
            self._assert_task_participant(
                db, task_id=task["task_id"], agent_id=authenticated_sender_id, role_label="sender"
            )
            self._assert_task_participant(
                db, task_id=task["task_id"], agent_id=v["target_id"], role_label="target"
            )

            # Idempotent replay check BEFORE turn consumption or state mutation
            dup = db.execute(
                "SELECT * FROM a2a_messages WHERE message_id=?", (v["message_id"],)
            ).fetchone()
            if dup is not None:
                if dup["envelope_sha256"] != v["envelope_sha256"]:
                    raise CoordinatorError(
                        "idempotency_conflict",
                        f"message_id {v['message_id']} already accepted with different content",
                    )
                response = {
                    "message_id": dup["message_id"],
                    "task_id": dup["task_id"],
                    "sequence": dup["sequence"],
                    "status": dup["status"],
                    "duplicate": True,
                    "untrusted_payload": True,
                }
            else:
                if task["stopped"]:
                    raise CoordinatorError("owner_stopped", f"Task is stopped by Project Owner: {v['task_id']}")
                if task["status"] in TERMINAL_TASK_STATES:
                    raise CoordinatorError("task_terminal", f"Task is in terminal state {task['status']}")
                if task["expires_at"] <= now:
                    db.execute(
                        "UPDATE a2a_tasks SET status='EXPIRED', updated_at=? WHERE task_id=?",
                        (now, task["task_id"]),
                    )
                    self._audit(
                        db,
                        event_type="task_expired",
                        actor_id=authenticated_sender_id,
                        task_id=task["task_id"],
                        correlation_id=task["correlation_id"],
                        prior_state=task["status"],
                        resulting_state="EXPIRED",
                        reason_code="ttl_expired",
                    )
                    deferred_err = CoordinatorError("task_expired", f"Task expired: {task['task_id']}")
                elif task["correlation_id"] != v["correlation_id"]:
                    raise CoordinatorError("correlation_mismatch", "Envelope correlation_id does not match task")
                elif task["repo"] != v["repo"]:
                    raise CoordinatorError("repo_mismatch", "Envelope repo does not match task")
                else:
                    # Exact-SHA validation against authoritative synced GitHub PR head
                    if v["msg_type"] in ("REVIEW_REQUEST", "REVIEW_VERDICT"):
                        gh_head = db.execute(
                            "SELECT head_sha FROM a2a_github_pr_heads WHERE repo=? AND pr_number=?",
                            (v["repo"], v["pr_number"]),
                        ).fetchone()
                        if gh_head is not None and gh_head["head_sha"] != v["exact_sha"]:
                            self._audit(
                                db,
                                event_type="message_rejected_stale_sha",
                                actor_id=authenticated_sender_id,
                                task_id=task["task_id"],
                                message_id=v["message_id"],
                                correlation_id=v["correlation_id"],
                                exact_sha=v["exact_sha"],
                                reason_code=f"github_head={gh_head['head_sha'][:12]}",
                            )
                            deferred_err = CoordinatorError(
                                "stale_sha",
                                f"Envelope exact_sha {v['exact_sha']} does not match current GitHub PR head {gh_head['head_sha']}",
                            )

                    if deferred_err is None:
                        seq_conflict = db.execute(
                            "SELECT 1 FROM a2a_messages WHERE task_id=? AND sequence=?",
                            (v["task_id"], v["sequence"]),
                        ).fetchone()
                        if seq_conflict is not None:
                            raise CoordinatorError(
                                "sequence_conflict",
                                f"Sequence {v['sequence']} already used for task {v['task_id']}",
                            )

                        new_turns = int(task["turn_count"]) + 1
                        if new_turns > int(task["max_turns"]):
                            db.execute(
                                "UPDATE a2a_tasks SET status='BLOCKED', updated_at=? WHERE task_id=?",
                                (now, task["task_id"]),
                            )
                            self._audit(
                                db,
                                event_type="turn_budget_exhausted",
                                actor_id=authenticated_sender_id,
                                task_id=task["task_id"],
                                message_id=v["message_id"],
                                correlation_id=v["correlation_id"],
                                prior_state=task["status"],
                                resulting_state="BLOCKED",
                                exact_sha=v["exact_sha"],
                                reason_code=f"max_turns={task['max_turns']}",
                            )
                            deferred_err = CoordinatorError(
                                "turn_budget_exhausted",
                                f"Task {task['task_id']} exceeded max_turns={task['max_turns']}; moved to BLOCKED",
                            )
                        else:
                            db.execute(
                                """
                                INSERT INTO a2a_messages(
                                    message_id, correlation_id, task_id, sender_id, target_id,
                                    msg_type, sequence, schema_version, repo, pr_number, exact_sha,
                                    content_type, payload_json, envelope_sha256, status,
                                    created_at, expires_at, accepted_at
                                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,'ACCEPTED',?,?,?)
                                """,
                                (
                                    v["message_id"],
                                    v["correlation_id"],
                                    v["task_id"],
                                    v["sender_id"],
                                    v["target_id"],
                                    v["msg_type"],
                                    v["sequence"],
                                    v["schema_version"],
                                    v["repo"],
                                    v["pr_number"],
                                    v["exact_sha"],
                                    v["content_type"],
                                    v["payload_json"],
                                    v["envelope_sha256"],
                                    v["created_ts"],
                                    v["expires_ts"],
                                    now,
                                ),
                            )
                            db.execute(
                                "UPDATE a2a_tasks SET turn_count=?, updated_at=? WHERE task_id=?",
                                (new_turns, now, task["task_id"]),
                            )
                            self._audit(
                                db,
                                event_type="message_accepted",
                                actor_id=authenticated_sender_id,
                                task_id=task["task_id"],
                                message_id=v["message_id"],
                                correlation_id=v["correlation_id"],
                                exact_sha=v["exact_sha"],
                                reason_code=f"msg_type={v['msg_type']};turn={new_turns}/{task['max_turns']}",
                            )
                            response = {
                                "message_id": v["message_id"],
                                "task_id": v["task_id"],
                                "sequence": v["sequence"],
                                "turn_count": new_turns,
                                "status": "ACCEPTED",
                                "duplicate": False,
                                "untrusted_payload": True,
                            }
        if deferred_err is not None:
            raise deferred_err
        assert response is not None
        return response

    # ------------------------------------------------------------------
    # 5. Atomic File/Branch Ownership Claims, Leases & Conflict Detection
    # ------------------------------------------------------------------

    def acquire_claim(
        self,
        *,
        task_id: str,
        agent_id: str,
        repo: str,
        branch: str,
        paths: list[str],
        base_sha: str,
        lease_seconds: int = DEFAULT_CLAIM_LEASE_SECONDS,
    ) -> dict[str, Any]:
        if not isinstance(repo, str) or not _REPO_RE.fullmatch(repo):
            raise CoordinatorError("invalid_repo", f"Invalid repo: {repo!r}")
        if not isinstance(branch, str) or not _BRANCH_RE.fullmatch(branch):
            raise CoordinatorError("invalid_branch", f"Invalid branch: {branch!r}")
        if not isinstance(base_sha, str) or not _SHA40_RE.fullmatch(base_sha):
            raise CoordinatorError("invalid_sha", "base_sha must be a 40-char lowercase hex SHA")
        if type(lease_seconds) is not int or not 1 <= lease_seconds <= 86400:
            raise CoordinatorError("invalid_input", "lease_seconds must be 1..86400")
        if not isinstance(paths, list) or not paths:
            raise CoordinatorError("invalid_input", "paths must be a non-empty list")
        norm_paths = sorted(set(normalize_repo_path(p) for p in paths))
        now = float(self.clock())

        with self.store._write() as db:
            self._assert_not_globally_stopped(db)
            agent = db.execute("SELECT status FROM a2a_agents WHERE agent_id=?", (agent_id,)).fetchone()
            if agent is None or agent["status"] != "ACTIVE":
                raise CoordinatorError("agent_revoked", f"Agent is not ACTIVE: {agent_id}")
            task = db.execute("SELECT * FROM a2a_tasks WHERE task_id=?", (task_id,)).fetchone()
            if task is None or task["stopped"] or task["status"] in TERMINAL_TASK_STATES:
                raise CoordinatorError("task_unavailable", f"Task cannot acquire claim: {task_id}")
            self._assert_task_participant(db, task_id=task_id, agent_id=agent_id, role_label="claimant")

            # Check all non-expired ACTIVE claims in the same repo for branch or path overlap
            active_claims = db.execute(
                "SELECT * FROM a2a_claims WHERE repo=? AND status='ACTIVE' AND expires_at > ?",
                (repo, now),
            ).fetchall()
            for other in active_claims:
                if other["agent_id"] == agent_id and other["task_id"] == task_id:
                    continue
                if other["branch"] == branch:
                    self._audit(
                        db,
                        event_type="claim_conflict_branch",
                        actor_id=agent_id,
                        task_id=task_id,
                        reason_code=f"branch={branch};holder={other['agent_id']}",
                    )
                    raise CoordinatorError(
                        "claim_conflict",
                        f"Branch {branch!r} is already actively claimed by {other['agent_id']!r}",
                    )
                other_paths = json.loads(other["paths_json"])
                for p_new in norm_paths:
                    for p_old in other_paths:
                        if paths_overlap(p_new, p_old):
                            self._audit(
                                db,
                                event_type="claim_conflict_path",
                                actor_id=agent_id,
                                task_id=task_id,
                                reason_code=f"path={p_new};overlaps={p_old};holder={other['agent_id']}",
                            )
                            raise CoordinatorError(
                                "claim_conflict",
                                f"Path {p_new!r} overlaps active claim {p_old!r} held by {other['agent_id']!r}",
                            )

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
                    task_id,
                    agent_id,
                    repo,
                    branch,
                    _canonical_json(norm_paths),
                    base_sha,
                    base_sha,
                    now,
                    now + lease_seconds,
                ),
            )
            self._audit(
                db,
                event_type="claim_acquired",
                actor_id=agent_id,
                task_id=task_id,
                resulting_state="ACTIVE",
                exact_sha=base_sha,
                reason_code=f"claim={claim_id};epoch=1",
            )
            row = db.execute("SELECT * FROM a2a_claims WHERE claim_id=?", (claim_id,)).fetchone()
            return self._claim_dict(row)

    def renew_claim(
        self,
        *,
        claim_id: str,
        agent_id: str,
        expected_epoch: int,
        lease_seconds: int = DEFAULT_CLAIM_LEASE_SECONDS,
    ) -> dict[str, Any]:
        now = float(self.clock())
        with self.store._write() as db:
            self._assert_not_globally_stopped(db)
            agent = db.execute("SELECT status FROM a2a_agents WHERE agent_id=?", (agent_id,)).fetchone()
            if agent is None or agent["status"] != "ACTIVE":
                raise CoordinatorError("agent_revoked", f"Agent is not ACTIVE: {agent_id}")
            row = db.execute("SELECT * FROM a2a_claims WHERE claim_id=?", (claim_id,)).fetchone()
            if row is None:
                raise CoordinatorError("unknown_claim", f"Unknown claim: {claim_id}")
            if row["agent_id"] != agent_id:
                raise CoordinatorError("claim_holder_mismatch", "Only current claim holder may renew")
            self._assert_task_participant(db, task_id=row["task_id"], agent_id=agent_id, role_label="claimant")
            if row["status"] != "ACTIVE" or row["expires_at"] <= now:
                if row["status"] == "ACTIVE" and row["expires_at"] <= now:
                    db.execute("UPDATE a2a_claims SET status='EXPIRED' WHERE claim_id=?", (claim_id,))
                raise CoordinatorError("stale_lease", f"Claim {claim_id} is expired or inactive")
            if int(row["lease_epoch"]) != expected_epoch:
                raise CoordinatorError(
                    "stale_epoch",
                    f"Claim fencing mismatch: expected epoch {expected_epoch}, current {row['lease_epoch']}",
                )
            new_epoch = int(row["lease_epoch"]) + 1
            db.execute(
                "UPDATE a2a_claims SET lease_epoch=?, expires_at=? WHERE claim_id=?",
                (new_epoch, now + lease_seconds, claim_id),
            )
            self._audit(
                db,
                event_type="claim_renewed",
                actor_id=agent_id,
                task_id=row["task_id"],
                prior_state=f"epoch={expected_epoch}",
                resulting_state=f"epoch={new_epoch}",
                reason_code=f"claim={claim_id}",
            )
            updated = db.execute("SELECT * FROM a2a_claims WHERE claim_id=?", (claim_id,)).fetchone()
            return self._claim_dict(updated)

    def recover_stale_claim(
        self,
        *,
        claim_id: str,
        actor_id: str,
        reason: str = "stale_lease_recovered",
    ) -> dict[str, Any]:
        """Explicitly recover an expired or revoked-holder claim; refuses while still valid."""
        now = float(self.clock())
        with self.store._write() as db:
            row = db.execute("SELECT * FROM a2a_claims WHERE claim_id=?", (claim_id,)).fetchone()
            if row is None:
                raise CoordinatorError("unknown_claim", f"Unknown claim: {claim_id}")
            holder = db.execute("SELECT status FROM a2a_agents WHERE agent_id=?", (row["agent_id"],)).fetchone()
            holder_revoked = holder is None or holder["status"] == "REVOKED"
            if row["status"] == "ACTIVE" and row["expires_at"] > now and not holder_revoked:
                raise CoordinatorError(
                    "lease_still_active",
                    f"Cannot recover claim {claim_id} while lease is still active",
                )
            prior = row["status"]
            db.execute("UPDATE a2a_claims SET status='RECOVERED' WHERE claim_id=?", (claim_id,))
            self._audit(
                db,
                event_type="claim_recovered",
                actor_id=actor_id,
                task_id=row["task_id"],
                prior_state=prior,
                resulting_state="RECOVERED",
                reason_code=f"claim={claim_id};{reason}",
            )
            updated = db.execute("SELECT * FROM a2a_claims WHERE claim_id=?", (claim_id,)).fetchone()
            return self._claim_dict(updated)

    def check_branch_head_drift(
        self, *, claim_id: str, observed_head_sha: str
    ) -> dict[str, Any]:
        if not isinstance(observed_head_sha, str) or not _SHA40_RE.fullmatch(observed_head_sha):
            raise CoordinatorError("invalid_sha", "observed_head_sha must be 40-char hex")
        with self.store._serialized_read() as db:
            row = db.execute("SELECT * FROM a2a_claims WHERE claim_id=?", (claim_id,)).fetchone()
            if row is None:
                raise CoordinatorError("unknown_claim", f"Unknown claim: {claim_id}")
            drifted = observed_head_sha != row["last_observed_sha"]
            return {
                "claim_id": claim_id,
                "branch": row["branch"],
                "expected_sha": row["last_observed_sha"],
                "observed_sha": observed_head_sha,
                "drifted": drifted,
            }

    @staticmethod
    def _claim_dict(row) -> dict[str, Any]:
        return {
            "claim_id": row["claim_id"],
            "task_id": row["task_id"],
            "agent_id": row["agent_id"],
            "repo": row["repo"],
            "branch": row["branch"],
            "paths": json.loads(row["paths_json"]),
            "base_sha": row["base_sha"],
            "last_observed_sha": row["last_observed_sha"],
            "lease_epoch": row["lease_epoch"],
            "acquired_at": _utc_iso(row["acquired_at"]),
            "expires_at": _utc_iso(row["expires_at"]),
            "status": row["status"],
        }

    # ------------------------------------------------------------------
    # 6. GitHub Shared Workspace Sync & Exact-SHA Review Invalidation
    # ------------------------------------------------------------------

    def record_github_snapshot(
        self,
        *,
        event_key: str,
        repo: str,
        pr_number: int,
        event_type: str,
        head_sha: str,
        ci_conclusion: str | None = None,
        changed_paths: list[str] = (),
        raw_ref: str = "",
        actor_id: str = "github_sync",
    ) -> dict[str, Any]:
        """Idempotently record authoritative GitHub PR state, invalidate stale reviews,
        and detect PR changed-path conflicts against active claims."""
        if not isinstance(event_key, str) or not event_key.strip():
            raise CoordinatorError("invalid_input", "event_key must be non-empty")
        if not isinstance(repo, str) or not _REPO_RE.fullmatch(repo):
            raise CoordinatorError("invalid_repo", f"Invalid repo: {repo!r}")
        if type(pr_number) is not int or pr_number < 1:
            raise CoordinatorError("invalid_input", "pr_number must be a positive int")
        if not isinstance(head_sha, str) or not _SHA40_RE.fullmatch(head_sha):
            raise CoordinatorError("invalid_sha", "head_sha must be 40-char lowercase hex")
        norm_changed = sorted(set(normalize_repo_path(p) for p in changed_paths))
        now = float(self.clock())

        with self.store._write() as db:
            dup = db.execute(
                "SELECT * FROM a2a_github_events WHERE event_key=?", (event_key,)
            ).fetchone()
            if dup is not None:
                return {
                    "event_key": event_key,
                    "duplicate": True,
                    "head_sha": dup["exact_sha"],
                    "stale_reviews_marked": 0,
                    "conflicts": [],
                }

            prior_head = db.execute(
                "SELECT head_sha FROM a2a_github_pr_heads WHERE repo=? AND pr_number=?",
                (repo, pr_number),
            ).fetchone()

            db.execute(
                """
                INSERT INTO a2a_github_events(
                    event_key, repo, pr_number, event_type, exact_sha,
                    ci_conclusion, changed_paths_json, observed_at, raw_ref
                ) VALUES (?,?,?,?,?,?,?,?,?)
                """,
                (
                    event_key,
                    repo,
                    pr_number,
                    event_type,
                    head_sha,
                    ci_conclusion,
                    _canonical_json(norm_changed),
                    now,
                    raw_ref,
                ),
            )
            db.execute(
                """
                INSERT INTO a2a_github_pr_heads(repo, pr_number, head_sha, ci_conclusion, observed_at)
                VALUES (?,?,?,?,?)
                ON CONFLICT(repo, pr_number) DO UPDATE SET
                    head_sha=excluded.head_sha,
                    ci_conclusion=COALESCE(excluded.ci_conclusion, a2a_github_pr_heads.ci_conclusion),
                    observed_at=excluded.observed_at
                """,
                (repo, pr_number, head_sha, ci_conclusion, now),
            )

            # Invalidate prior REVIEW_REQUEST / REVIEW_VERDICT messages for older SHAs on this PR
            stale_count = 0
            if prior_head is not None and prior_head["head_sha"] != head_sha:
                stale_count = db.execute(
                    """
                    UPDATE a2a_messages
                    SET status='STALE'
                    WHERE repo=? AND pr_number=?
                      AND msg_type IN ('REVIEW_REQUEST','REVIEW_VERDICT')
                      AND exact_sha != ? AND status='ACCEPTED'
                    """,
                    (repo, pr_number, head_sha),
                ).rowcount
                self._audit(
                    db,
                    event_type="pr_head_changed_stale_reviews",
                    actor_id=actor_id,
                    exact_sha=head_sha,
                    prior_state=prior_head["head_sha"],
                    resulting_state=head_sha,
                    reason_code=f"pr={pr_number};stale_marked={stale_count}",
                )

            # Detect PR changed-path overlaps against active claims
            conflicts: list[dict[str, Any]] = []
            if norm_changed:
                active_claims = db.execute(
                    "SELECT * FROM a2a_claims WHERE repo=? AND status='ACTIVE' AND expires_at > ?",
                    (repo, now),
                ).fetchall()
                for cl in active_claims:
                    # Claims belonging to a different PR / task overlapping PR diffs
                    cl_task = db.execute(
                        "SELECT pr_number FROM a2a_tasks WHERE task_id=?", (cl["task_id"],)
                    ).fetchone()
                    if cl_task is not None and cl_task["pr_number"] == pr_number:
                        continue
                    for cp in json.loads(cl["paths_json"]):
                        for changed in norm_changed:
                            if paths_overlap(changed, cp):
                                conflicts.append(
                                    {
                                        "changed_path": changed,
                                        "claimed_path": cp,
                                        "claim_id": cl["claim_id"],
                                        "task_id": cl["task_id"],
                                        "agent_id": cl["agent_id"],
                                    }
                                )

            self._audit(
                db,
                event_type="github_snapshot_synced",
                actor_id=actor_id,
                exact_sha=head_sha,
                reason_code=f"pr={pr_number};type={event_type};conflicts={len(conflicts)}",
            )
            return {
                "event_key": event_key,
                "duplicate": False,
                "head_sha": head_sha,
                "stale_reviews_marked": stale_count,
                "conflicts": conflicts,
            }

    def list_audit_events(self, *, task_id: str | None = None) -> list[dict[str, Any]]:
        with self.store._serialized_read() as db:
            if task_id is not None:
                rows = db.execute(
                    "SELECT * FROM a2a_audit_events WHERE task_id=? ORDER BY event_seq ASC",
                    (task_id,),
                ).fetchall()
            else:
                rows = db.execute("SELECT * FROM a2a_audit_events ORDER BY event_seq ASC").fetchall()
            return [dict(r) for r in rows]


# ---------------------------------------------------------------------------
# 7. Process-Isolated Control Plane Server & Pure Authenticated IPC Client
# ---------------------------------------------------------------------------

class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, f"Redirects are forbidden ({code})", headers, fp)


def _validate_loopback_http_base_url(url: str, *, error_code: str = "invalid_ipc_url") -> str:
    if not isinstance(url, str) or not url.strip():
        raise CoordinatorError(error_code, "Loopback base URL must be a non-empty string")
    parsed = urllib.parse.urlsplit(url.strip())
    if parsed.scheme != "http":
        raise CoordinatorError(error_code, "Loopback base URL must use http scheme")
    if parsed.username is not None or parsed.password is not None:
        raise CoordinatorError(error_code, "Userinfo in loopback base URL is forbidden")
    if parsed.hostname != "127.0.0.1":
        raise CoordinatorError(error_code, "Loopback base URL hostname must be strictly 127.0.0.1")
    try:
        port = parsed.port
    except ValueError:
        raise CoordinatorError(error_code, "Malformed port in loopback base URL") from None
    if port is None or not (1 <= port <= 65535):
        raise CoordinatorError(error_code, "Loopback base URL requires a valid port (1..65535)")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise CoordinatorError(error_code, "Loopback base URL must not contain path, query, or fragment")
    return f"http://127.0.0.1:{port}"


class AgentIPCClient:
    """Pure authenticated loopback IPC client exposed to an untrusted agent runtime.

    Security boundary (P1):
    - Stores ONLY plain string connection/session fields (`__slots__`); holds ZERO
      callables, ZERO closures, ZERO bound methods, and ZERO Python object references
      to `A2ACoordinator`, `A2AControlPlane`, `OwnerAuthorityIssuer`,
      `TransportIdentityIssuer`, or any signing key.
    - Communicates strictly over authenticated loopback HTTP IPC (`127.0.0.1`) to
      `A2AControlPlaneServer` (designed to run in a separate host OS process).
    - Exposes zero Project Owner endpoints (`/a2a/owner/*`).
    """

    __slots__ = ("base_url", "endpoint", "principal", "session_id", "session_binding", "transport_id")

    def __init__(
        self,
        *,
        base_url: str,
        endpoint: str,
        principal: str,
        session_id: str,
        session_binding: str,
        transport_id: str,
    ):
        self.base_url = _validate_loopback_http_base_url(base_url, error_code="invalid_ipc_url")
        self.endpoint = endpoint
        self.principal = principal
        self.session_id = session_id
        self.session_binding = session_binding
        self.transport_id = transport_id

    def _post(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        payload = json.dumps(
            {
                "auth": {
                    "endpoint": self.endpoint,
                    "principal": self.principal,
                    "session_id": self.session_id,
                    "session_binding": self.session_binding,
                    "transport_id": self.transport_id,
                },
                "params": body,
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        opener = urllib.request.build_opener(_NoRedirectHandler())
        try:
            with opener.open(req, timeout=15) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            try:
                raw = exc.read().decode("utf-8", errors="replace")
            finally:
                exc.close()
            try:
                err_obj = json.loads(raw)
                raise CoordinatorError(
                    str(err_obj.get("error_code", "ipc_error")),
                    str(err_obj.get("message", raw)),
                ) from None
            except json.JSONDecodeError:
                raise CoordinatorError("ipc_error", f"HTTP {exc.code}: {raw}") from None

    def submit_message(self, envelope: dict[str, Any]) -> dict[str, Any]:
        return self._post("/a2a/agent/submit_message", {"envelope": envelope})

    def get_task(self, task_id: str) -> dict[str, Any]:
        return self._post("/a2a/agent/get_task", {"task_id": task_id})

    def get_message(self, message_id: str) -> dict[str, Any]:
        return self._post("/a2a/agent/get_message", {"message_id": message_id})

    def ack_wakeup(self, hint: dict[str, Any]) -> dict[str, Any]:
        return self._post("/a2a/agent/ack_wakeup", {"hint": hint})

    def claim_route_proposal(self, proposal_id: str) -> dict[str, Any]:
        return self._post("/a2a/agent/claim_route_proposal", {"proposal_id": proposal_id})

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
    ) -> dict[str, Any]:
        return self._post(
            "/a2a/agent/create_handoff",
            {
                "task_id": task_id,
                "to_agent_id": to_agent_id,
                "exact_sha": exact_sha,
                "accepted_message_ids": accepted_message_ids,
                "unresolved_findings": unresolved_findings,
                "dependencies": dependencies,
                "claim_id": claim_id,
            },
        )

    def accept_context_handoff(self, handoff_id: str) -> dict[str, Any]:
        return self._post("/a2a/agent/accept_handoff", {"handoff_id": handoff_id})

    def request_owner_approval(
        self, *, task_id: str, action: str, exact_sha: str, summary: str = ""
    ) -> dict[str, Any]:
        return self._post(
            "/a2a/agent/request_owner_approval",
            {"task_id": task_id, "action": action, "exact_sha": exact_sha, "summary": summary},
        )

    def acquire_claim(
        self,
        *,
        task_id: str,
        repo: str,
        branch: str,
        paths: list[str],
        base_sha: str,
        lease_seconds: int = DEFAULT_CLAIM_LEASE_SECONDS,
    ) -> dict[str, Any]:
        return self._post(
            "/a2a/agent/acquire_claim",
            {
                "task_id": task_id,
                "repo": repo,
                "branch": branch,
                "paths": paths,
                "base_sha": base_sha,
                "lease_seconds": lease_seconds,
            },
        )

    def renew_claim(
        self,
        *,
        claim_id: str,
        expected_epoch: int,
        lease_seconds: int = DEFAULT_CLAIM_LEASE_SECONDS,
    ) -> dict[str, Any]:
        return self._post(
            "/a2a/agent/renew_claim",
            {
                "claim_id": claim_id,
                "expected_epoch": expected_epoch,
                "lease_seconds": lease_seconds,
            },
        )


AgentRuntimeFacade = AgentIPCClient


class A2AControlPlane:
    """Trusted host control plane owning signing keys and token issuers.

    Must live exclusively inside the trusted control-plane OS process (served over
    loopback IPC by `A2AControlPlaneServer`); never pass an instance or any bound
    method of this class to untrusted agent code.
    """

    def __init__(
        self,
        task_store: TaskStore,
        *,
        owner_authenticator: OwnerAuthenticator,
        transport_authenticator: TransportAuthenticator,
        owner_signing_key: str | None = None,
        transport_signing_key: str | None = None,
        wakeup_signing_key: str | None = None,
    ):
        own_key = owner_signing_key or secrets.token_urlsafe(36)
        tr_key = transport_signing_key or secrets.token_urlsafe(36)
        wk_key = wakeup_signing_key or secrets.token_urlsafe(36)
        if wk_key in (own_key, tr_key):
            raise CoordinatorError(
                "invalid_authority_config",
                "wakeup_signing_key must be distinct from owner and transport signing keys",
            )
        self.coordinator = A2ACoordinator(
            task_store,
            owner_signing_key=own_key,
            transport_signing_key=tr_key,
        )
        self.__owner_auth = owner_authenticator
        self.__transport_auth = transport_authenticator
        self.__owner_issuer = OwnerAuthorityIssuer(
            own_key, audience=self.coordinator.audience, clock=task_store.clock
        )
        self.__transport_issuer = TransportIdentityIssuer(
            tr_key, audience=self.coordinator.audience, clock=task_store.clock
        )
        self.__wakeup_signing_key = wk_key

    def owner_register_agent(
        self,
        *,
        owner_secret: str,
        agent_id: str,
        display_name: str,
        transport_ids: list[str],
        capabilities: list[str],
        trust_domain: str = "project_agent",
    ) -> dict[str, Any]:
        verified = self.__owner_auth.authenticate(owner_secret)
        grant = self.__owner_issuer.issue_owner_grant(
            verified, action="register_agent", target=agent_id
        )
        return self.coordinator.register_agent(
            agent_id=agent_id,
            display_name=display_name,
            transport_ids=transport_ids,
            capabilities=capabilities,
            owner_grant=grant,
            trust_domain=trust_domain,
        )

    def owner_update_agent_capabilities(
        self, *, owner_secret: str, agent_id: str, capabilities: list[str]
    ) -> dict[str, Any]:
        verified = self.__owner_auth.authenticate(owner_secret)
        grant = self.__owner_issuer.issue_owner_grant(
            verified, action="update_agent_capabilities", target=agent_id
        )
        return self.coordinator.update_agent_capabilities(
            agent_id=agent_id, capabilities=capabilities, owner_grant=grant
        )

    def owner_revoke_agent(
        self, *, owner_secret: str, agent_id: str, reason: str = "owner_revoked"
    ) -> dict[str, Any]:
        verified = self.__owner_auth.authenticate(owner_secret)
        grant = self.__owner_issuer.issue_owner_grant(
            verified, action="revoke_agent", target=agent_id
        )
        return self.coordinator.revoke_agent(agent_id=agent_id, owner_grant=grant, reason=reason)

    def owner_set_global_stop(self, *, owner_secret: str, stopped: bool) -> dict[str, Any]:
        verified = self.__owner_auth.authenticate(owner_secret)
        grant = self.__owner_issuer.issue_owner_grant(
            verified, action="set_global_stop", target="stop" if stopped else "resume"
        )
        return self.coordinator.set_global_stop(stopped=stopped, owner_grant=grant)

    def owner_stop_task(
        self, *, owner_secret: str, task_id: str, reason: str = "owner_stopped"
    ) -> dict[str, Any]:
        verified = self.__owner_auth.authenticate(owner_secret)
        grant = self.__owner_issuer.issue_owner_grant(
            verified, action="stop_task", target=task_id
        )
        return self.coordinator.stop_task(task_id=task_id, owner_grant=grant, reason=reason)

    def owner_add_task_participant(
        self, *, owner_secret: str, task_id: str, agent_id: str, role: str = "PARTICIPANT"
    ) -> dict[str, Any]:
        verified = self.__owner_auth.authenticate(owner_secret)
        grant = self.__owner_issuer.issue_owner_grant(
            verified, action="add_task_participant", target=f"{task_id}:{agent_id}"
        )
        return self.coordinator.add_task_participant(
            task_id=task_id, agent_id=agent_id, owner_grant=grant, role=role
        )

    def owner_remove_task_participant(
        self, *, owner_secret: str, task_id: str, agent_id: str, reason: str = "owner_removed"
    ) -> dict[str, Any]:
        verified = self.__owner_auth.authenticate(owner_secret)
        grant = self.__owner_issuer.issue_owner_grant(
            verified, action="remove_task_participant", target=f"{task_id}:{agent_id}"
        )
        return self.coordinator.remove_task_participant(
            task_id=task_id, agent_id=agent_id, owner_grant=grant, reason=reason
        )

    def owner_resolve_approval(
        self, *, owner_secret: str, approval_id: str, decision: str, reason: str = ""
    ) -> dict[str, Any]:
        from a2a_autonomous_loop import A2AAutonomousLoop
        verified = self.__owner_auth.authenticate(owner_secret)
        grant = self.__owner_issuer.issue_owner_grant(
            verified, action="resolve_owner_approval", target=f"{approval_id}:{decision}"
        )
        loop = A2AAutonomousLoop(self.coordinator)
        return loop.resolve_owner_approval(
            approval_id=approval_id, decision=decision, owner_grant=grant, reason=reason
        )

    def _authenticate_agent_and_attest(self, auth: dict[str, Any]) -> tuple[VerifiedTransportPrincipal, str]:
        if not isinstance(auth, dict):
            raise CoordinatorError("authority_denied", "Missing IPC auth object")
        verified = self.__transport_auth.authenticate(
            endpoint=str(auth.get("endpoint") or ""),
            principal=str(auth.get("principal") or ""),
            session_id=str(auth.get("session_id") or ""),
            session_binding=str(auth.get("session_binding") or ""),
            transport_id=str(auth.get("transport_id") or ""),
        )
        att = self.__transport_issuer.issue_sender_attestation(verified)
        return verified, att

    def dispatch_agent_ipc(self, route: str, body: dict[str, Any]) -> dict[str, Any]:
        """Server-side authenticated dispatch for `/a2a/agent/*` IPC requests."""
        auth = body.get("auth")
        params = body.get("params")
        if not isinstance(params, dict):
            raise CoordinatorError("invalid_schema", "Missing IPC params object")
        verified, att = self._authenticate_agent_and_attest(auth)
        if route == "/a2a/agent/submit_message":
            return self.coordinator.submit_message(params.get("envelope"), sender_attestation=att)
        if route == "/a2a/agent/get_task":
            return self.coordinator.get_task_for_agent(str(params.get("task_id") or ""), sender_attestation=att)
        if route == "/a2a/agent/get_message":
            return self.coordinator.get_message_for_agent(str(params.get("message_id") or ""), sender_attestation=att)
        if route == "/a2a/agent/ack_wakeup":
            from a2a_wakeup_bridge import WakeupLedger
            ledger = WakeupLedger(self.coordinator)
            return ledger.verify_and_ack_wakeup_for_agent(
                hint=params.get("hint"),
                verified_agent_id=verified.agent_id,
                sender_attestation=att,
                wakeup_signing_key=self.__wakeup_signing_key,
            )
        if route == "/a2a/agent/claim_route_proposal":
            from a2a_autonomous_loop import A2AAutonomousLoop
            return A2AAutonomousLoop(self.coordinator).claim_route_proposal(
                proposal_id=str(params.get("proposal_id") or ""),
                sender_attestation=att,
            )
        if route == "/a2a/agent/create_handoff":
            from a2a_autonomous_loop import A2AAutonomousLoop
            return A2AAutonomousLoop(self.coordinator).create_context_handoff(
                task_id=str(params.get("task_id") or ""),
                to_agent_id=str(params.get("to_agent_id") or ""),
                exact_sha=str(params.get("exact_sha") or ""),
                accepted_message_ids=params.get("accepted_message_ids") or [],
                unresolved_findings=params.get("unresolved_findings") or [],
                dependencies=params.get("dependencies") or [],
                claim_id=params.get("claim_id"),
                sender_attestation=att,
            )
        if route == "/a2a/agent/accept_handoff":
            from a2a_autonomous_loop import A2AAutonomousLoop
            return A2AAutonomousLoop(self.coordinator).accept_context_handoff(
                handoff_id=str(params.get("handoff_id") or ""),
                sender_attestation=att,
            )
        if route == "/a2a/agent/request_owner_approval":
            from a2a_autonomous_loop import A2AAutonomousLoop
            return A2AAutonomousLoop(self.coordinator).request_owner_approval(
                task_id=str(params.get("task_id") or ""),
                action=str(params.get("action") or ""),
                exact_sha=str(params.get("exact_sha") or ""),
                summary=str(params.get("summary") or ""),
                sender_attestation=att,
            )
        if route == "/a2a/agent/acquire_claim":
            return self.coordinator.acquire_claim(
                task_id=str(params.get("task_id") or ""),
                agent_id=verified.agent_id,
                repo=str(params.get("repo") or ""),
                branch=str(params.get("branch") or ""),
                paths=params.get("paths"),
                base_sha=str(params.get("base_sha") or ""),
                lease_seconds=params.get("lease_seconds", DEFAULT_CLAIM_LEASE_SECONDS),
            )
        if route == "/a2a/agent/renew_claim":
            return self.coordinator.renew_claim(
                claim_id=str(params.get("claim_id") or ""),
                agent_id=verified.agent_id,
                expected_epoch=params.get("expected_epoch"),
                lease_seconds=params.get("lease_seconds", DEFAULT_CLAIM_LEASE_SECONDS),
            )
        raise CoordinatorError("unknown_route", f"Unknown agent IPC route: {route}")

    def dispatch_owner_ipc(self, route: str, owner_secret: str, params: dict[str, Any]) -> dict[str, Any]:
        """Server-side authenticated dispatch for `/a2a/owner/*` IPC requests."""
        if not isinstance(params, dict):
            raise CoordinatorError("invalid_schema", "Missing IPC params object")
        if route == "/a2a/owner/register_agent":
            return self.owner_register_agent(
                owner_secret=owner_secret,
                agent_id=params.get("agent_id"),
                display_name=params.get("display_name"),
                transport_ids=params.get("transport_ids"),
                capabilities=params.get("capabilities"),
                trust_domain=params.get("trust_domain", "project_agent"),
            )
        if route == "/a2a/owner/revoke_agent":
            return self.owner_revoke_agent(
                owner_secret=owner_secret,
                agent_id=params.get("agent_id"),
                reason=params.get("reason", "owner_revoked"),
            )
        if route == "/a2a/owner/set_global_stop":
            return self.owner_set_global_stop(
                owner_secret=owner_secret, stopped=params.get("stopped")
            )
        if route == "/a2a/owner/stop_task":
            return self.owner_stop_task(
                owner_secret=owner_secret,
                task_id=params.get("task_id"),
                reason=params.get("reason", "owner_stopped"),
            )
        if route == "/a2a/owner/add_task_participant":
            return self.owner_add_task_participant(
                owner_secret=owner_secret,
                task_id=params.get("task_id"),
                agent_id=params.get("agent_id"),
                role=params.get("role", "PARTICIPANT"),
            )
        if route == "/a2a/owner/remove_task_participant":
            return self.owner_remove_task_participant(
                owner_secret=owner_secret,
                task_id=params.get("task_id"),
                agent_id=params.get("agent_id"),
                reason=params.get("reason", "owner_removed"),
            )
        if route == "/a2a/owner/resolve_owner_approval":
            return self.owner_resolve_approval(
                owner_secret=owner_secret,
                approval_id=params.get("approval_id"),
                decision=params.get("decision"),
                reason=params.get("reason", ""),
            )
        raise CoordinatorError("unknown_route", f"Unknown owner IPC route: {route}")


class A2AControlPlaneServer:
    """Loopback-only (`127.0.0.1`) authenticated HTTP IPC server isolating `A2AControlPlane`."""

    def __init__(self, control_plane: A2AControlPlane, *, port: int = 0):
        self._cp = control_plane
        cp = control_plane

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def _send_json(self, code: int, obj: dict[str, Any]) -> None:
                data = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_POST(self):
                try:
                    length = int(self.headers.get("Content-Length") or "0")
                    if length <= 0 or length > 131072:
                        self._send_json(400, {"error_code": "invalid_schema", "message": "Invalid body length"})
                        return
                    body = json.loads(self.rfile.read(length).decode("utf-8"))
                    if self.path.startswith("/a2a/agent/"):
                        result = cp.dispatch_agent_ipc(self.path, body)
                        self._send_json(200, result)
                    elif self.path.startswith("/a2a/owner/"):
                        owner_secret = self.headers.get("X-A2A-Owner-Secret", "")
                        result = cp.dispatch_owner_ipc(self.path, owner_secret, body)
                        self._send_json(200, result)
                    else:
                        self._send_json(404, {"error_code": "not_found", "message": "Unknown route"})
                except CoordinatorError as exc:
                    status = 403 if exc.code in (
                        "authority_denied", "authority_expired", "authority_replay",
                        "sender_mismatch", "agent_revoked", "transport_unauthorized",
                        "task_unauthorized", "owner_stopped",
                        "invalid_wakeup_signature", "wakeup_replay",
                        "wakeup_target_mismatch", "wakeup_expired",
                    ) else 400
                    self._send_json(status, {"error_code": exc.code, "message": str(exc)})
                except Exception:
                    self._send_json(500, {"error_code": "internal_error", "message": "Internal control plane error"})

        self.httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        self.port = self.httpd.server_port
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self._thread.join(timeout=2)


def _run_ipc_server_cli() -> int:
    """Entry point for running `A2AControlPlaneServer` in a separate isolated OS process.

    Reads JSON bootstrap config from stdin (never argv) containing `db_path`,
    `owner_secret_hashes`, and `endpoint_to_agent_id`; generates fresh ephemeral
    signing keys inside this isolated process and prints `{"base_url": ...}` to stdout.
    """
    line = sys.stdin.readline()
    cfg = json.loads(line)
    store = TaskStore(cfg["db_path"])
    cp = A2AControlPlane(
        store,
        owner_authenticator=OwnerAuthenticator(cfg["owner_secret_hashes"]),
        transport_authenticator=TransportAuthenticator(store, cfg["endpoint_to_agent_id"]),
        wakeup_signing_key=cfg.get("wakeup_signing_key"),
    )
    server = A2AControlPlaneServer(cp, port=0)
    server.start()
    print(json.dumps({"base_url": server.base_url}), flush=True)
    try:
        # Block until parent closes stdin or terminates process
        sys.stdin.read()
    finally:
        server.stop()
    return 0


if __name__ == "__main__":
    sys.modules.setdefault("a2a_coordinator", sys.modules["__main__"])
    if "--serve-ipc" in sys.argv:
        raise SystemExit(_run_ipc_server_cli())
