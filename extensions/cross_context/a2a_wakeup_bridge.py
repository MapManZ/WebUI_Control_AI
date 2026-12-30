"""Phase 2 — Authenticated Real-Time Wakeup Bridge & GitHub Event Poller Fallback.

Implements Section 9 & Section 12 (Phase 2) of `docs/architecture/A2A_COORDINATOR_CONTRACT.md`:
- Async `TaskStore` / `A2ACoordinator` ledger remains the single source of truth;
  a wakeup is strictly a minimal, secret-free notification hint (never a privileged command).
- Authenticated CDP Extension Relay adapter (`AuthenticatedRelayWakeupAdapter`) enforcing:
  * Loopback-only relay URL (`http://127.0.0.1:<port>`)
  * Dedicated isolated relay browser profile boundary (explicitly rejects personal/default
    Chrome/Edge/Brave/Firefox user data profiles)
  * Authenticated relay preflight (`/json/version` requires `authentication_required=true`
    and `extension_connected=true`; `/json/list` requires valid `X-Orchestra-Worker-Token`)
  * Origin/target allowlist + active `document_binding_id` validation
  * Project Owner stop controls (`global_stopped` & `task.stopped`) checked before dispatch
  * Domain-separated HMAC-SHA256 signed wakeup hints (`kind="a2a_wakeup_hint"`) with
    single-use `wakeup_nonce` and bounded TTL
- Receiver-side ledger revalidation (`WakeupReceiver`):
  * Verifies wakeup signature, TTL, single-use nonce, target agent match, and active session
  * Fetches & revalidates the durable task + message from the ledger via process-isolated
    `AgentIPCClient` (`get_task` + `get_message`) before returning `untrusted_payload=True`
  * Rejects stale (`status != 'ACCEPTED'`), expired, stopped, revoked, or SHA-mismatched work
  * Idempotent on duplicate delivery (never duplicates task execution or consumes extra turns)
- GitHub Event Poller Fallback (`GitHubPollerFallback`):
  * Fail-closed fallback when the relay is unavailable/disconnected: records `FALLBACK_QUEUED`
    in the durable `a2a_wakeups` table and produces a deterministic, secret-free exact-SHA
    handoff notification without bypassing any security gate
  * Idempotently syncs GitHub PR/CI snapshots via `A2ACoordinator.record_github_snapshot()`

No merge, deploy, or production activation path is introduced.
"""
from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import hmac
import json
from pathlib import Path
import re
import secrets
import time
from typing import Any, Callable
import urllib.error
import urllib.parse
import urllib.request
import uuid

from a2a_coordinator import (
    A2ACoordinator,
    AgentIPCClient,
    CONTRACT_VERSION,
    CoordinatorError,
    TERMINAL_TASK_STATES,
    _canonical_json,
    _sha256_text,
    _utc_iso,
)

WAKEUP_HINT_KIND = "a2a_wakeup_hint"
DEFAULT_WAKEUP_TTL_SECONDS = 120
ALLOWED_WAKEUP_ORIGINS = frozenset(
    {
        "https://chatgpt.com",
        "https://chat.openai.com",
        "https://claude.ai",
        "https://gemini.google.com",
        "https://github.com",
    }
)
_DOC_BINDING_RE = re.compile(r"^[a-f0-9]{48}$")
_FORBIDDEN_PROFILE_MARKERS = (
    "google/chrome/user data",
    "microsoft/edge/user data",
    "bravesoftware/brave-browser/user data",
    "mozilla/firefox/profiles",
    "appdata/local/google/chrome",
    "appdata/local/microsoft/edge",
    "appdata/roaming/mozilla/firefox",
)
REQUIRED_WAKEUP_HINT_KEYS = frozenset(
    {
        "schema_version",
        "kind",
        "wakeup_id",
        "wakeup_nonce",
        "task_id",
        "message_id",
        "correlation_id",
        "target_agent_id",
        "exact_sha",
        "created_at",
        "expires_at",
        "sig",
    }
)


class WakeupError(CoordinatorError):
    """Fail-closed error raised by the Phase 2 Wakeup Bridge or Receiver."""


def validate_dedicated_relay_profile(profile_dir: str | Path, *, allowed_root: str | Path) -> Path:
    """Enforce dedicated relay profile boundary (Contract Section 9).

    Refuses any personal/default browser profile path, symlink/reparse escape,
    or path outside the explicitly configured isolated `allowed_root`.
    """
    if not profile_dir or not allowed_root:
        raise WakeupError("profile_boundary_denied", "Dedicated relay profile and allowed_root are required")
    raw_p = Path(profile_dir)
    raw_root = Path(allowed_root)
    if raw_p.is_symlink() or raw_root.is_symlink():
        raise WakeupError("profile_boundary_denied", "Symlink profile or root paths are forbidden")

    resolved_root = raw_root.resolve()
    resolved_p = raw_p.resolve()
    norm_lower = str(resolved_p).replace("\\", "/").lower()
    for marker in _FORBIDDEN_PROFILE_MARKERS:
        if marker in norm_lower:
            raise WakeupError(
                "profile_boundary_denied",
                f"Refusing personal/default browser profile path: {resolved_p.name}",
            )
    if resolved_p == resolved_root:
        raise WakeupError("profile_boundary_denied", "Profile directory must be a dedicated subdirectory under allowed_root")
    try:
        resolved_p.relative_to(resolved_root)
    except ValueError:
        raise WakeupError(
            "profile_boundary_denied",
            "Relay profile path escapes dedicated isolated allowed_root",
        ) from None
    return resolved_p


def validate_target_origin(target_url: str, *, allowed_origins: frozenset[str] = ALLOWED_WAKEUP_ORIGINS) -> str:
    """Validate target tab URL against an explicit HTTPS origin allowlist."""
    if not isinstance(target_url, str) or not target_url.strip():
        raise WakeupError("invalid_target_origin", "target_url must be non-empty")
    parsed = urllib.parse.urlsplit(target_url.strip())
    if parsed.scheme != "https" or not parsed.netloc:
        raise WakeupError("invalid_target_origin", f"Only HTTPS allowlisted origins are permitted: {parsed.scheme!r}")
    origin = f"{parsed.scheme}://{parsed.netloc}".lower()
    if origin not in allowed_origins:
        raise WakeupError("invalid_target_origin", f"Target origin {origin!r} is not in allowlist")
    return origin


def _sign_wakeup_hint(hint_unsigned: dict[str, Any], signing_key: str) -> str:
    if not isinstance(signing_key, str) or len(signing_key) < 32:
        raise WakeupError("invalid_wakeup_config", "wakeup_signing_key must be >= 32 chars")
    payload_bytes = _canonical_json(hint_unsigned).encode("utf-8")
    mac = hmac.new(signing_key.encode("utf-8"), payload_bytes, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(mac).rstrip(b"=").decode("ascii")


def _verify_wakeup_hint_signature(hint: dict[str, Any], signing_key: str) -> None:
    if not isinstance(hint, dict):
        raise WakeupError("invalid_wakeup_hint", "Wakeup hint must be a JSON object")
    keys = set(hint.keys())
    if keys != REQUIRED_WAKEUP_HINT_KEYS:
        raise WakeupError(
            "invalid_wakeup_hint",
            f"Closed-schema wakeup hint mismatch (extra={sorted(keys - REQUIRED_WAKEUP_HINT_KEYS)}, missing={sorted(REQUIRED_WAKEUP_HINT_KEYS - keys)})",
        )
    if hint["schema_version"] != CONTRACT_VERSION or hint["kind"] != WAKEUP_HINT_KIND:
        raise WakeupError("invalid_wakeup_hint", "Unsupported wakeup hint schema_version or kind")
    provided_sig = hint["sig"]
    if not isinstance(provided_sig, str) or not provided_sig:
        raise WakeupError("invalid_wakeup_signature", "Missing wakeup hint signature")
    unsigned = {k: v for k, v in hint.items() if k != "sig"}
    expected_sig = _sign_wakeup_hint(unsigned, signing_key)
    if not hmac.compare_digest(provided_sig, expected_sig):
        raise WakeupError("invalid_wakeup_signature", "Wakeup hint HMAC verification failed")


def _parse_iso(ts_str: str) -> float:
    if not isinstance(ts_str, str) or not ts_str.endswith("Z"):
        raise WakeupError("invalid_wakeup_hint", "Timestamps must be RFC3339 UTC ending with Z")
    return datetime.fromisoformat(ts_str.replace("Z", "+00:00")).timestamp()


class WakeupLedger:
    """Additive wakeup & nonce persistence on the existing `TaskStore` SQLite DB.

    Never creates a parallel database; uses `coordinator.store` directly.
    """

    def __init__(self, coordinator: A2ACoordinator):
        self.coordinator = coordinator
        self.store = coordinator.store
        self.clock = coordinator.clock
        self._init_schema()

    def _init_schema(self) -> None:
        with self.store._read() as db:
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS a2a_wakeups(
                    wakeup_id TEXT PRIMARY KEY,
                    message_id TEXT NOT NULL REFERENCES a2a_messages(message_id),
                    task_id TEXT NOT NULL REFERENCES a2a_tasks(task_id),
                    target_agent_id TEXT NOT NULL REFERENCES a2a_agents(agent_id),
                    wakeup_nonce TEXT NOT NULL UNIQUE,
                    transport TEXT NOT NULL CHECK (transport IN ('authenticated_cdp_relay','github_poller_fallback')),
                    status TEXT NOT NULL CHECK (
                        status IN ('DISPATCHED','ACKED','FAILED','STOPPED','FALLBACK_QUEUED')
                    ),
                    exact_sha TEXT,
                    reason_code TEXT NOT NULL DEFAULT '',
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL,
                    expires_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_a2a_wakeups_msg_target
                    ON a2a_wakeups(message_id, target_agent_id, status);
                CREATE TABLE IF NOT EXISTS a2a_used_wakeup_nonces(
                    wakeup_nonce TEXT PRIMARY KEY,
                    message_id TEXT NOT NULL,
                    target_agent_id TEXT NOT NULL,
                    consumed_at REAL NOT NULL
                );
                """
            )

    def get_acked_delivery(self, *, message_id: str, target_agent_id: str) -> dict[str, Any] | None:
        with self.store._serialized_read() as db:
            row = db.execute(
                """
                SELECT * FROM a2a_wakeups
                WHERE message_id=? AND target_agent_id=? AND status='ACKED'
                ORDER BY updated_at DESC LIMIT 1
                """,
                (message_id, target_agent_id),
            ).fetchone()
            return dict(row) if row is not None else None

    def list_wakeups(self, *, task_id: str | None = None) -> list[dict[str, Any]]:
        with self.store._serialized_read() as db:
            if task_id is not None:
                rows = db.execute(
                    "SELECT * FROM a2a_wakeups WHERE task_id=? ORDER BY created_at ASC", (task_id,)
                ).fetchall()
            else:
                rows = db.execute("SELECT * FROM a2a_wakeups ORDER BY created_at ASC").fetchall()
            return [dict(r) for r in rows]

    def verify_and_ack_wakeup_for_agent(
        self,
        *,
        hint: dict[str, Any],
        verified_agent_id: str,
        sender_attestation: str,
        wakeup_signing_key: str,
    ) -> dict[str, Any]:
        """Server-side control-plane wakeup verification, anti-replay, and ledger revalidation.

        Executed exclusively inside the trusted control-plane OS process (`A2AControlPlane`).
        """
        _verify_wakeup_hint_signature(hint, wakeup_signing_key)
        now = float(self.clock())
        if _parse_iso(hint["expires_at"]) <= now:
            raise WakeupError("wakeup_expired", "Wakeup hint has expired")
        if hint["target_agent_id"] != verified_agent_id:
            raise WakeupError(
                "wakeup_target_mismatch",
                f"Wakeup target {hint['target_agent_id']!r} != authenticated agent {verified_agent_id!r}",
            )

        # Revalidate durable task + message via coordinator's attested participant-scoped reads
        task = self.coordinator.get_task_for_agent(hint["task_id"], sender_attestation=sender_attestation)
        msg = self.coordinator.get_message_for_agent(hint["message_id"], sender_attestation=sender_attestation)

        with self.store._serialized_read() as db:
            ctrl = db.execute("SELECT global_stopped FROM a2a_control WHERE id=1").fetchone()
            if ctrl and ctrl["global_stopped"]:
                raise WakeupError("owner_stopped", "Receiver blocked: coordinator is globally stopped")

        if task["stopped"]:
            raise WakeupError("owner_stopped", f"Task {task['task_id']} is stopped by Project Owner")
        if task["status"] in TERMINAL_TASK_STATES:
            raise WakeupError("task_terminal", f"Task {task['task_id']} is in terminal state {task['status']}")
        if _parse_iso(task["expires_at"]) <= now:
            raise WakeupError("task_expired", f"Task {task['task_id']} has expired")
        if msg["task_id"] != hint["task_id"] or msg["correlation_id"] != hint["correlation_id"]:
            raise WakeupError("ledger_mismatch", "Wakeup hint does not match durable ledger task/correlation")
        if msg["target_id"] != verified_agent_id:
            raise WakeupError("wakeup_target_mismatch", "Durable message target does not match receiver")
        if msg["status"] != "ACCEPTED":
            raise WakeupError("message_stale", f"Durable message is no longer ACCEPTED ({msg['status']})")
        if hint["exact_sha"] is not None and msg["exact_sha"] != hint["exact_sha"]:
            raise WakeupError("stale_sha", "Wakeup hint exact_sha does not match durable message exact_sha")

        with self.store._write() as db:
            self.coordinator._assert_not_globally_stopped(db)
            self.coordinator._assert_task_participant(
                db, task_id=task["task_id"], agent_id=verified_agent_id, role_label="receiver"
            )
            wakeup_row = db.execute(
                "SELECT * FROM a2a_wakeups WHERE wakeup_id=?", (hint["wakeup_id"],)
            ).fetchone()
            if (
                wakeup_row is None
                or wakeup_row["message_id"] != msg["message_id"]
                or wakeup_row["task_id"] != task["task_id"]
                or wakeup_row["target_agent_id"] != verified_agent_id
                or wakeup_row["wakeup_nonce"] != hint["wakeup_nonce"]
            ):
                raise WakeupError("unknown_wakeup", "Wakeup hint does not match a dispatched wakeup record")

            nonce_seen = db.execute(
                "SELECT 1 FROM a2a_used_wakeup_nonces WHERE wakeup_nonce=?", (hint["wakeup_nonce"],)
            ).fetchone()
            if nonce_seen is not None:
                raise WakeupError("wakeup_replay", "Wakeup nonce has already been consumed")
            db.execute(
                "INSERT INTO a2a_used_wakeup_nonces(wakeup_nonce, message_id, target_agent_id, consumed_at) VALUES (?,?,?,?)",
                (hint["wakeup_nonce"], msg["message_id"], verified_agent_id, now),
            )

            already_acked = db.execute(
                "SELECT wakeup_id FROM a2a_wakeups WHERE message_id=? AND target_agent_id=? AND status='ACKED' LIMIT 1",
                (msg["message_id"], verified_agent_id),
            ).fetchone()
            if already_acked is not None:
                return {
                    "status": "DUPLICATE_IGNORED",
                    "duplicate": True,
                    "wakeup_id": already_acked["wakeup_id"],
                    "task": task,
                    "message": msg,
                    "untrusted_payload": True,
                }

            db.execute(
                "UPDATE a2a_wakeups SET status='ACKED', updated_at=? WHERE wakeup_id=?",
                (now, hint["wakeup_id"]),
            )
            self.coordinator._audit(
                db,
                event_type="wakeup_acked",
                actor_id=verified_agent_id,
                task_id=task["task_id"],
                message_id=msg["message_id"],
                correlation_id=msg["correlation_id"],
                exact_sha=msg["exact_sha"],
                resulting_state="ACKED",
                reason_code=f"wakeup={hint['wakeup_id']}",
            )

        return {
            "status": "REVALIDATED_AND_ACKED",
            "duplicate": False,
            "wakeup_id": hint["wakeup_id"],
            "task": task,
            "message": msg,
            "untrusted_payload": True,
        }


class AuthenticatedRelayWakeupAdapter:
    """Phase 2 Real-Time Wakeup Dispatcher over the Authenticated CDP Extension Relay.

    - Strictly enforces dedicated profile boundary, loopback-only relay URL,
      authenticated relay preflight, origin allowlist, active document_binding_id,
      and Project Owner stop controls.
    - Emits ONLY minimal, secret-free, HMAC-signed wakeup hints (no tokens/payloads).
    - Falls back cleanly (fail-closed) to `FALLBACK_QUEUED` if relay is unavailable.
    """

    def __init__(
        self,
        coordinator: A2ACoordinator,
        *,
        relay_base_url: str,
        worker_token: str,
        wakeup_signing_key: str,
        dedicated_profile_dir: str | Path,
        allowed_profile_root: str | Path,
        allowed_origins: frozenset[str] = ALLOWED_WAKEUP_ORIGINS,
        deliver_fn: Callable[[dict[str, Any], dict[str, Any]], dict[str, Any]] | None = None,
    ):
        if not isinstance(relay_base_url, str) or not relay_base_url.startswith("http://127.0.0.1:"):
            raise WakeupError("invalid_relay_url", "Relay URL must be loopback http://127.0.0.1:<port>")
        if not isinstance(worker_token, str) or len(worker_token) < 32:
            raise WakeupError("invalid_relay_token", "worker_token must be >= 32 chars")
        if not isinstance(wakeup_signing_key, str) or len(wakeup_signing_key) < 32:
            raise WakeupError("invalid_wakeup_config", "wakeup_signing_key must be >= 32 chars")
        self.profile_dir = validate_dedicated_relay_profile(
            dedicated_profile_dir, allowed_root=allowed_profile_root
        )
        self.coordinator = coordinator
        self.ledger = WakeupLedger(coordinator)
        self.relay_base_url = relay_base_url.rstrip("/")
        self._worker_token = worker_token
        self._wakeup_signing_key = wakeup_signing_key
        self.allowed_origins = allowed_origins
        self._deliver_fn = deliver_fn

    def _relay_get_json(self, path: str, *, include_auth: bool = True) -> Any:
        headers = {"Accept": "application/json"}
        if include_auth:
            headers["X-Orchestra-Worker-Token"] = self._worker_token
        req = urllib.request.Request(f"{self.relay_base_url}{path}", headers=headers, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            try:
                raw = exc.read().decode("utf-8", errors="replace")
            finally:
                exc.close()
            if exc.code in (401, 403):
                raise WakeupError("relay_unauthorized", f"Relay authentication failed (HTTP {exc.code})") from None
            if exc.code == 503:
                raise WakeupError("relay_unavailable", f"Relay unavailable (HTTP 503): {raw[:120]}") from None
            raise WakeupError("relay_error", f"Relay HTTP {exc.code}") from None
        except (urllib.error.URLError, TimeoutError, OSError):
            raise WakeupError("relay_unavailable", "Authenticated CDP relay is unreachable") from None

    def preflight_relay(self, *, target_url: str, document_binding_id: str) -> dict[str, Any]:
        """Verify relay authentication, extension bridge liveness, target origin, and document binding."""
        origin = validate_target_origin(target_url, allowed_origins=self.allowed_origins)
        if not isinstance(document_binding_id, str) or not _DOC_BINDING_RE.fullmatch(document_binding_id):
            raise WakeupError("invalid_document_binding", "document_binding_id must be 48-char lowercase hex")
        version = self._relay_get_json("/json/version", include_auth=False)
        if not isinstance(version, dict) or not version.get("authentication_required"):
            raise WakeupError("relay_unauthenticated", "Relay must enforce authentication_required=true")
        if not version.get("extension_connected"):
            raise WakeupError("relay_unavailable", "Browser extension bridge is not connected to relay")
        # Authenticated probe against /json/list confirms worker_token validity
        tabs = self._relay_get_json("/json/list", include_auth=True)
        if not isinstance(tabs, list):
            raise WakeupError("relay_error", "Unexpected /json/list payload from relay")
        return {
            "origin": origin,
            "document_binding_id": document_binding_id,
            "profile_dir": str(self.profile_dir),
            "tab_count": len(tabs),
        }

    def dispatch_wakeup(
        self,
        *,
        message_id: str,
        target_url: str,
        document_binding_id: str,
        ttl_seconds: int = DEFAULT_WAKEUP_TTL_SECONDS,
        allow_poller_fallback: bool = True,
    ) -> dict[str, Any]:
        """Build and dispatch a minimal signed wakeup hint for an accepted ledger message."""
        if type(ttl_seconds) is not int or not 1 <= ttl_seconds <= 600:
            raise WakeupError("invalid_input", "ttl_seconds must be 1..600")
        now = float(self.coordinator.clock())

        # 1) Validate durable ledger state, active membership, and Project Owner stop controls
        with self.coordinator.store._serialized_read() as db:
            ctrl = db.execute("SELECT global_stopped FROM a2a_control WHERE id=1").fetchone()
            if ctrl and ctrl["global_stopped"]:
                raise WakeupError("owner_stopped", "Wakeup blocked: coordinator is globally stopped by Project Owner")
            msg = db.execute("SELECT * FROM a2a_messages WHERE message_id=?", (message_id,)).fetchone()
            if msg is None:
                raise WakeupError("unknown_message", f"Unknown ledger message: {message_id}")
            if msg["status"] != "ACCEPTED":
                raise WakeupError("message_stale", f"Refusing wakeup for non-ACCEPTED message ({msg['status']})")
            task = db.execute("SELECT * FROM a2a_tasks WHERE task_id=?", (msg["task_id"],)).fetchone()
            if task is None:
                raise WakeupError("unknown_task", f"Unknown task: {msg['task_id']}")
            if task["stopped"]:
                raise WakeupError("owner_stopped", f"Wakeup blocked: task {task['task_id']} stopped by Project Owner")
            if task["status"] in TERMINAL_TASK_STATES or task["expires_at"] <= now:
                raise WakeupError("task_unavailable", f"Task {task['task_id']} is terminal or expired")
            target_agent_id = msg["target_id"]
            self.coordinator._assert_task_participant(
                db, task_id=task["task_id"], agent_id=target_agent_id, role_label="target"
            )
            acked = db.execute(
                "SELECT wakeup_id FROM a2a_wakeups WHERE message_id=? AND target_agent_id=? AND status='ACKED' LIMIT 1",
                (message_id, target_agent_id),
            ).fetchone()
            if acked is not None:
                return {
                    "wakeup_id": acked["wakeup_id"],
                    "message_id": message_id,
                    "task_id": task["task_id"],
                    "target_agent_id": target_agent_id,
                    "status": "ALREADY_ACKED",
                    "duplicate": True,
                    "hint": None,
                }
            msg_dict = dict(msg)

        # 2) Build minimal secret-free signed wakeup hint (NO secrets, NO untrusted payload body)
        wakeup_id = str(uuid.uuid4())
        wakeup_nonce = secrets.token_urlsafe(24)
        unsigned_hint = {
            "schema_version": CONTRACT_VERSION,
            "kind": WAKEUP_HINT_KIND,
            "wakeup_id": wakeup_id,
            "wakeup_nonce": wakeup_nonce,
            "task_id": msg_dict["task_id"],
            "message_id": msg_dict["message_id"],
            "correlation_id": msg_dict["correlation_id"],
            "target_agent_id": msg_dict["target_id"],
            "exact_sha": msg_dict["exact_sha"],
            "created_at": _utc_iso(now),
            "expires_at": _utc_iso(now + ttl_seconds),
        }
        hint = dict(unsigned_hint, sig=_sign_wakeup_hint(unsigned_hint, self._wakeup_signing_key))

        # 3) Preflight authenticated relay; fail closed or transition to poller fallback on unavailability
        try:
            relay_ctx = self.preflight_relay(
                target_url=target_url, document_binding_id=document_binding_id
            )
        except WakeupError as exc:
            if exc.code == "relay_unavailable" and allow_poller_fallback:
                with self.coordinator.store._write() as db:
                    db.execute(
                        """
                        INSERT INTO a2a_wakeups(
                            wakeup_id, message_id, task_id, target_agent_id, wakeup_nonce,
                            transport, status, exact_sha, reason_code, created_at, updated_at, expires_at
                        ) VALUES (?,?,?,?,?,'github_poller_fallback','FALLBACK_QUEUED',?,?,?,?,?)
                        """,
                        (
                            wakeup_id,
                            msg_dict["message_id"],
                            msg_dict["task_id"],
                            msg_dict["target_id"],
                            wakeup_nonce,
                            msg_dict["exact_sha"],
                            exc.code,
                            now,
                            now,
                            now + ttl_seconds,
                        ),
                    )
                    self.coordinator._audit(
                        db,
                        event_type="wakeup_fallback_queued",
                        actor_id="wakeup_bridge",
                        task_id=msg_dict["task_id"],
                        message_id=msg_dict["message_id"],
                        correlation_id=msg_dict["correlation_id"],
                        exact_sha=msg_dict["exact_sha"],
                        resulting_state="FALLBACK_QUEUED",
                        reason_code=exc.code,
                    )
                return {
                    "wakeup_id": wakeup_id,
                    "message_id": msg_dict["message_id"],
                    "task_id": msg_dict["task_id"],
                    "target_agent_id": msg_dict["target_id"],
                    "status": "FALLBACK_QUEUED",
                    "duplicate": False,
                    "fallback_prompt": build_fallback_handoff_prompt(msg_dict),
                    "hint": None,
                }
            with self.coordinator.store._write() as db:
                self.coordinator._audit(
                    db,
                    event_type="wakeup_rejected",
                    actor_id="wakeup_bridge",
                    task_id=msg_dict["task_id"],
                    message_id=msg_dict["message_id"],
                    correlation_id=msg_dict["correlation_id"],
                    exact_sha=msg_dict["exact_sha"],
                    reason_code=exc.code,
                )
            raise

        # 4) Record DISPATCHED and invoke optional transport delivery hook
        with self.coordinator.store._write() as db:
            db.execute(
                """
                INSERT INTO a2a_wakeups(
                    wakeup_id, message_id, task_id, target_agent_id, wakeup_nonce,
                    transport, status, exact_sha, reason_code, created_at, updated_at, expires_at
                ) VALUES (?,?,?,?,?,'authenticated_cdp_relay','DISPATCHED',?,'ok',?,?,?)
                """,
                (
                    wakeup_id,
                    msg_dict["message_id"],
                    msg_dict["task_id"],
                    msg_dict["target_id"],
                    wakeup_nonce,
                    msg_dict["exact_sha"],
                    now,
                    now,
                    now + ttl_seconds,
                ),
            )
            self.coordinator._audit(
                db,
                event_type="wakeup_dispatched",
                actor_id="wakeup_bridge",
                task_id=msg_dict["task_id"],
                message_id=msg_dict["message_id"],
                correlation_id=msg_dict["correlation_id"],
                exact_sha=msg_dict["exact_sha"],
                resulting_state="DISPATCHED",
                reason_code=f"origin={relay_ctx['origin']}",
            )

        delivery_receipt = None
        if self._deliver_fn is not None:
            delivery_receipt = self._deliver_fn(hint, relay_ctx)

        return {
            "wakeup_id": wakeup_id,
            "message_id": msg_dict["message_id"],
            "task_id": msg_dict["task_id"],
            "target_agent_id": msg_dict["target_id"],
            "status": "DISPATCHED",
            "duplicate": False,
            "hint": hint,
            "relay_context": relay_ctx,
            "delivery_receipt": delivery_receipt,
        }


class WakeupReceiver:
    """Zero-secret receiver wrapper exposed to an untrusted agent runtime.

    Security boundary:
    - Holds ONLY a pure `AgentIPCClient` (`__slots__ = ("ipc_client",)`): ZERO signing
      keys, ZERO `A2ACoordinator` / `WakeupLedger` / DB references, ZERO callables.
    - Delegates wakeup HMAC verification, nonce anti-replay, session/participant
      authorization, and durable ledger revalidation strictly to the isolated
      control-plane OS process over `/a2a/agent/ack_wakeup`.
    """

    __slots__ = ("ipc_client",)

    def __init__(self, *, ipc_client: AgentIPCClient):
        if not isinstance(ipc_client, AgentIPCClient):
            raise WakeupError("invalid_ipc_client", "WakeupReceiver requires an AgentIPCClient")
        self.ipc_client = ipc_client

    def receive_and_revalidate(self, hint: dict[str, Any]) -> dict[str, Any]:
        """Forward wakeup hint to the isolated control plane for verification and ledger fetch."""
        return self.ipc_client.ack_wakeup(hint)


def build_fallback_handoff_prompt(msg_row: dict[str, Any]) -> str:
    """Build a minimal, secret-free, exact-SHA handoff prompt when the Relay is unavailable."""
    return (
        f"[A2A Fallback Handoff] task_id={msg_row['task_id']} "
        f"message_id={msg_row['message_id']} target={msg_row['target_id']} "
        f"type={msg_row['msg_type']} repo={msg_row['repo']} "
        f"pr={msg_row['pr_number']} exact_sha={msg_row['exact_sha']} "
        f"(Fetch full untrusted payload from ledger after verifying exact SHA; "
        f"do not auto-merge or deploy.)"
    )


class GitHubPollerFallback:
    """Idempotent GitHub PR/CI Event Poller Fallback (Phase 2 Fallback C).

    Syncs authoritative GitHub PR snapshots into `A2ACoordinator.record_github_snapshot()`,
    invalidates stale reviews on head SHA changes, and drains `FALLBACK_QUEUED` wakeups
    into deterministic exact-SHA handoff notifications when the Relay is down.
    """

    def __init__(
        self,
        coordinator: A2ACoordinator,
        *,
        fetch_pr_snapshot_fn: Callable[[str, int], dict[str, Any]],
    ):
        self.coordinator = coordinator
        self.ledger = WakeupLedger(coordinator)
        self._fetch_pr_snapshot_fn = fetch_pr_snapshot_fn

    def poll_pr(self, *, repo: str, pr_number: int) -> dict[str, Any]:
        """Poll a PR once, idempotently sync its head SHA & CI status, and list pending fallbacks."""
        snap = self._fetch_pr_snapshot_fn(repo, pr_number)
        head_sha = str(snap["head_sha"])
        ci_conclusion = snap.get("ci_conclusion")
        changed_paths = list(snap.get("changed_paths") or ())
        run_id = snap.get("run_id") or "head"
        event_key = f"poll:{repo}:pr{pr_number}:{head_sha}:{run_id}:{ci_conclusion or 'none'}"

        sync_res = self.coordinator.record_github_snapshot(
            event_key=event_key,
            repo=repo,
            pr_number=pr_number,
            event_type="poller_snapshot",
            head_sha=head_sha,
            ci_conclusion=ci_conclusion,
            changed_paths=changed_paths,
            raw_ref=f"pr#{pr_number}@{head_sha[:12]}",
            actor_id="github_poller_fallback",
        )

        # Collect any FALLBACK_QUEUED wakeups for this PR whose message is still ACCEPTED & matches head_sha
        pending_handoffs: list[dict[str, Any]] = []
        with self.coordinator.store._serialized_read() as db:
            ctrl = db.execute("SELECT global_stopped FROM a2a_control WHERE id=1").fetchone()
            if not (ctrl and ctrl["global_stopped"]):
                rows = db.execute(
                    """
                    SELECT w.wakeup_id, m.*
                    FROM a2a_wakeups w
                    JOIN a2a_messages m ON m.message_id = w.message_id
                    JOIN a2a_tasks t ON t.task_id = w.task_id
                    WHERE w.status='FALLBACK_QUEUED'
                      AND m.repo=? AND m.pr_number=?
                      AND m.status='ACCEPTED'
                      AND t.stopped=0
                    ORDER BY w.created_at ASC
                    """,
                    (repo, pr_number),
                ).fetchall()
                for r in rows:
                    rd = dict(r)
                    if rd["exact_sha"] is None or rd["exact_sha"] == head_sha:
                        pending_handoffs.append(
                            {
                                "wakeup_id": rd["wakeup_id"],
                                "task_id": rd["task_id"],
                                "message_id": rd["message_id"],
                                "target_agent_id": rd["target_id"],
                                "exact_sha": rd["exact_sha"],
                                "prompt": build_fallback_handoff_prompt(rd),
                            }
                        )
        return {
            "repo": repo,
            "pr_number": pr_number,
            "head_sha": head_sha,
            "sync": sync_res,
            "pending_handoffs": pending_handoffs,
        }
