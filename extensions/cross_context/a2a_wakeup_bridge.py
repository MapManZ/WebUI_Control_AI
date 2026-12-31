"""Phase 2 — Authenticated Real-Time Wakeup Bridge & GitHub Event Poller Fallback.

Implements Section 9 & Section 12 (Phase 2) of `docs/architecture/A2A_COORDINATOR_CONTRACT.md`:
- Async `TaskStore` / `A2ACoordinator` ledger remains the single source of truth;
  a wakeup is strictly a minimal, secret-free notification hint (never a privileged command).
- Authenticated CDP Extension Relay adapter (`AuthenticatedRelayWakeupAdapter`) enforcing:
  * Strict `urlsplit` loopback-only relay URL (`http://127.0.0.1:<port>`, rejecting
    userinfo, non-loopback hostnames, malformed ports, paths/queries/fragments, and
    HTTP redirects so `X-Orchestra-Worker-Token` can never leak off-box)
  * Dedicated isolated relay browser profile boundary (rejecting personal/default
    Chrome/Edge/Brave/Firefox user data profiles, symlinks, and root escapes)
  * Authenticated relay preflight (`/json/version` requires `authentication_required=true`
    and `extension_connected=true`; `/json/list` verifies `X-Orchestra-Worker-Token` and
    matches live `target_tab_id`, `target_url`, and HTTPS origin allowlist)
  * Real authenticated HTTP delivery (`POST /orchestra/wakeup-hint`) binding
    `tab_id`, `expected_url`, `expected_document_binding`, and signed `wakeup_hint`;
    `DISPATCHED` is recorded ONLY after authenticated delivery confirmation
  * Project Owner stop controls (`global_stopped` & `task.stopped`) checked before dispatch
- Atomic single-transaction control-plane ACK (`WakeupLedger.verify_and_ack_wakeup_for_agent`):
  * Inside a single serialized `BEGIN IMMEDIATE` write transaction, re-reads and
    revalidates `a2a_control`, `a2a_tasks`, `a2a_messages`, `a2a_wakeups`, active
    task participant membership, exact SHA, expiry, and single-use `wakeup_nonce`
    (eliminating TOCTOU races with owner stop and stale-SHA GitHub updates)
- Zero-secret agent-side receiver (`WakeupReceiver`, `__slots__ = ("ipc_client",)`):
  * Delegates verification and ledger fetch strictly to the isolated control-plane
    OS process over `/a2a/agent/ack_wakeup`.
- Idempotent GitHub Event Poller Fallback (`GitHubPollerFallback`):
  * Deduplicates pending `FALLBACK_QUEUED` wakeups per `(message_id, target_agent_id)`
    and expires stale/expired fallback rows before returning `pending_handoffs`.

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
    _NoRedirectHandler,
    _canonical_json,
    _utc_iso,
    _validate_loopback_http_base_url,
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
_TAB_ID_RE = re.compile(r"^[1-9][0-9]{0,15}$")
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


def validate_relay_base_url(relay_base_url: str) -> str:
    """Strictly validate loopback-only relay base URL via `urlsplit` (no userinfo/suffix/path)."""
    try:
        return _validate_loopback_http_base_url(relay_base_url, error_code="invalid_relay_url")
    except CoordinatorError as exc:
        raise WakeupError(exc.code, str(exc)) from None


def validate_dedicated_relay_profile(profile_dir: str | Path, *, allowed_root: str | Path) -> Path:
    """Enforce dedicated relay profile boundary (Contract Section 9)."""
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
    if parsed.scheme != "https" or not parsed.netloc or parsed.username is not None or parsed.password is not None:
        raise WakeupError("invalid_target_origin", f"Only HTTPS allowlisted origins without userinfo are permitted")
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
    """Additive wakeup & nonce persistence on the existing `TaskStore` SQLite DB."""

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
                        status IN ('DISPATCHED','ACKED','FAILED','STOPPED','FALLBACK_QUEUED','EXPIRED')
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
        """Atomic single-transaction control-plane wakeup verification, anti-replay, and ACK.

        P1 zero-TOCTOU guarantee: all authoritative reads (`a2a_control`, `a2a_tasks`,
        `a2a_messages`, `a2a_wakeups`, `a2a_task_participants`, `a2a_used_wakeup_nonces`)
        and the ACK mutation happen inside ONE serialized `BEGIN IMMEDIATE` SQLite
        write transaction so concurrent owner-stop or stale-SHA updates cannot race.
        """
        _verify_wakeup_hint_signature(hint, wakeup_signing_key)
        hint_expires_ts = _parse_iso(hint["expires_at"])
        if hint["target_agent_id"] != verified_agent_id:
            raise WakeupError(
                "wakeup_target_mismatch",
                f"Wakeup target {hint['target_agent_id']!r} != authenticated agent {verified_agent_id!r}",
            )

        with self.store._write() as db:
            now = float(self.clock())
            if hint_expires_ts <= now:
                raise WakeupError("wakeup_expired", "Wakeup hint has expired")

            attested_agent_id, _transport_id = self.coordinator._verify_transport_sender(db, sender_attestation)
            if attested_agent_id != verified_agent_id:
                raise WakeupError("sender_mismatch", "Attested agent does not match verified IPC agent")

            self.coordinator._assert_not_globally_stopped(db)

            task_row = db.execute("SELECT * FROM a2a_tasks WHERE task_id=?", (hint["task_id"],)).fetchone()
            if task_row is None:
                raise WakeupError("unknown_task", f"Unknown task: {hint['task_id']}")
            if task_row["stopped"]:
                raise WakeupError("owner_stopped", f"Task {task_row['task_id']} is stopped by Project Owner")
            if task_row["status"] in TERMINAL_TASK_STATES:
                raise WakeupError("task_terminal", f"Task {task_row['task_id']} is in terminal state {task_row['status']}")
            if float(task_row["expires_at"]) <= now:
                raise WakeupError("task_expired", f"Task {task_row['task_id']} has expired")

            self.coordinator._assert_task_participant(
                db, task_id=task_row["task_id"], agent_id=verified_agent_id, role_label="receiver"
            )

            msg_row = db.execute("SELECT * FROM a2a_messages WHERE message_id=?", (hint["message_id"],)).fetchone()
            if msg_row is None:
                raise WakeupError("unknown_message", f"Unknown message: {hint['message_id']}")
            if msg_row["task_id"] != hint["task_id"] or msg_row["correlation_id"] != hint["correlation_id"]:
                raise WakeupError("ledger_mismatch", "Wakeup hint does not match durable ledger task/correlation")
            if msg_row["target_id"] != verified_agent_id:
                raise WakeupError("wakeup_target_mismatch", "Durable message target does not match receiver")
            if msg_row["status"] != "ACCEPTED":
                raise WakeupError("message_stale", f"Durable message is no longer ACCEPTED ({msg_row['status']})")
            if hint["exact_sha"] is not None and msg_row["exact_sha"] != hint["exact_sha"]:
                raise WakeupError("stale_sha", "Wakeup hint exact_sha does not match durable message exact_sha")

            wakeup_row = db.execute(
                "SELECT * FROM a2a_wakeups WHERE wakeup_id=?", (hint["wakeup_id"],)
            ).fetchone()
            if (
                wakeup_row is None
                or wakeup_row["message_id"] != msg_row["message_id"]
                or wakeup_row["task_id"] != task_row["task_id"]
                or wakeup_row["target_agent_id"] != verified_agent_id
                or wakeup_row["wakeup_nonce"] != hint["wakeup_nonce"]
            ):
                raise WakeupError("unknown_wakeup", "Wakeup hint does not match a dispatched wakeup record")
            if float(wakeup_row["expires_at"]) <= now:
                raise WakeupError("wakeup_expired", "Dispatched wakeup record has expired")

            nonce_seen = db.execute(
                "SELECT 1 FROM a2a_used_wakeup_nonces WHERE wakeup_nonce=?", (hint["wakeup_nonce"],)
            ).fetchone()
            if nonce_seen is not None:
                raise WakeupError("wakeup_replay", "Wakeup nonce has already been consumed")
            if wakeup_row["status"] != "DISPATCHED":
                raise WakeupError(
                    "wakeup_invalid_state",
                    f"Wakeup {wakeup_row['wakeup_id']} is not in DISPATCHED state ({wakeup_row['status']})",
                )
            db.execute(
                "INSERT INTO a2a_used_wakeup_nonces(wakeup_nonce, message_id, target_agent_id, consumed_at) VALUES (?,?,?,?)",
                (hint["wakeup_nonce"], msg_row["message_id"], verified_agent_id, now),
            )

            task_dict = self.coordinator._task_dict(task_row)
            msg_dict = {
                "message_id": msg_row["message_id"],
                "correlation_id": msg_row["correlation_id"],
                "task_id": msg_row["task_id"],
                "sender_id": msg_row["sender_id"],
                "target_id": msg_row["target_id"],
                "msg_type": msg_row["msg_type"],
                "sequence": msg_row["sequence"],
                "schema_version": msg_row["schema_version"],
                "repo": msg_row["repo"],
                "pr_number": msg_row["pr_number"],
                "exact_sha": msg_row["exact_sha"],
                "content_type": msg_row["content_type"],
                "payload": json.loads(msg_row["payload_json"]),
                "status": msg_row["status"],
                "created_at": _utc_iso(msg_row["created_at"]),
                "expires_at": _utc_iso(msg_row["expires_at"]),
                "accepted_at": _utc_iso(msg_row["accepted_at"]),
                "untrusted_payload": True,
            }

            already_acked = db.execute(
                "SELECT wakeup_id FROM a2a_wakeups WHERE message_id=? AND target_agent_id=? AND status='ACKED' LIMIT 1",
                (msg_row["message_id"], verified_agent_id),
            ).fetchone()
            if already_acked is not None:
                return {
                    "status": "DUPLICATE_IGNORED",
                    "duplicate": True,
                    "wakeup_id": already_acked["wakeup_id"],
                    "task": task_dict,
                    "message": msg_dict,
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
                task_id=task_row["task_id"],
                message_id=msg_row["message_id"],
                correlation_id=msg_row["correlation_id"],
                exact_sha=msg_row["exact_sha"],
                resulting_state="ACKED",
                reason_code=f"wakeup={hint['wakeup_id']}",
            )

        return {
            "status": "REVALIDATED_AND_ACKED",
            "duplicate": False,
            "wakeup_id": hint["wakeup_id"],
            "task": task_dict,
            "message": msg_dict,
            "untrusted_payload": True,
        }


class AuthenticatedRelayWakeupAdapter:
    """Phase 2 Real-Time Wakeup Dispatcher over the Authenticated CDP Extension Relay.

    - Validates relay URL strictly via `urlsplit` (`http://127.0.0.1:<port>`, no userinfo,
      no redirects) so `X-Orchestra-Worker-Token` can never leak to external hosts.
    - Verifies live tab & target-document binding via `/json/list` + authenticated
      `POST /orchestra/wakeup-hint` delivery; records `DISPATCHED` ONLY after confirmed
      delivery (never on preflight alone).
    - Deduplicates `FALLBACK_QUEUED` entries per `(message_id, target_agent_id)`.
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
        self.relay_base_url = validate_relay_base_url(relay_base_url)
        if not isinstance(worker_token, str) or len(worker_token) < 32:
            raise WakeupError("invalid_relay_token", "worker_token must be >= 32 chars")
        if not isinstance(wakeup_signing_key, str) or len(wakeup_signing_key) < 32:
            raise WakeupError("invalid_wakeup_config", "wakeup_signing_key must be >= 32 chars")
        self.profile_dir = validate_dedicated_relay_profile(
            dedicated_profile_dir, allowed_root=allowed_profile_root
        )
        self.coordinator = coordinator
        self.ledger = WakeupLedger(coordinator)
        self._worker_token = worker_token
        self._wakeup_signing_key = wakeup_signing_key
        self.allowed_origins = allowed_origins
        self._deliver_fn = deliver_fn
        self._opener = urllib.request.build_opener(_NoRedirectHandler())

    def _relay_request_json(
        self,
        path: str,
        *,
        method: str = "GET",
        body: dict[str, Any] | None = None,
        include_auth: bool = True,
    ) -> Any:
        headers = {"Accept": "application/json"}
        data: bytes | None = None
        if include_auth:
            headers["X-Orchestra-Worker-Token"] = self._worker_token
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(
            f"{self.relay_base_url}{path}", data=data, headers=headers, method=method
        )
        try:
            with self._opener.open(req, timeout=5) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            try:
                raw = exc.read().decode("utf-8", errors="replace")
            finally:
                exc.close()
            if exc.code in (301, 302, 303, 307, 308):
                raise WakeupError("relay_redirect_denied", f"Relay HTTP redirect ({exc.code}) rejected") from None
            if exc.code in (401, 403):
                if "binding" in raw.lower():
                    raise WakeupError("document_binding_mismatch", f"Relay rejected document binding: {raw[:120]}") from None
                raise WakeupError("relay_unauthorized", f"Relay authentication failed (HTTP {exc.code})") from None
            if exc.code == 409:
                raise WakeupError("relay_tab_busy", f"Relay target tab busy (HTTP 409)") from None
            if exc.code == 503:
                raise WakeupError("relay_unavailable", f"Relay unavailable (HTTP 503): {raw[:120]}") from None
            raise WakeupError("relay_error", f"Relay HTTP {exc.code}: {raw[:120]}") from None
        except (urllib.error.URLError, TimeoutError, OSError):
            raise WakeupError("relay_unavailable", "Authenticated CDP relay is unreachable") from None

    def preflight_relay(
        self, *, target_tab_id: str, target_url: str, document_binding_id: str
    ) -> dict[str, Any]:
        """Verify relay authentication, extension bridge liveness, live target tab URL/origin, and binding."""
        if not isinstance(target_tab_id, str) or not _TAB_ID_RE.fullmatch(target_tab_id.strip()):
            raise WakeupError("invalid_tab_id", "target_tab_id must be a positive numeric string")
        tab_id = target_tab_id.strip()
        origin = validate_target_origin(target_url, allowed_origins=self.allowed_origins)
        if not isinstance(document_binding_id, str) or not _DOC_BINDING_RE.fullmatch(document_binding_id):
            raise WakeupError("invalid_document_binding", "document_binding_id must be 48-char lowercase hex")

        version = self._relay_request_json("/json/version", method="GET", include_auth=False)
        if not isinstance(version, dict) or not version.get("authentication_required"):
            raise WakeupError("relay_unauthenticated", "Relay must enforce authentication_required=true")
        if not version.get("extension_connected"):
            raise WakeupError("relay_unavailable", "Browser extension bridge is not connected to relay")

        tabs = self._relay_request_json("/json/list", method="GET", include_auth=True)
        if not isinstance(tabs, list):
            raise WakeupError("relay_error", "Unexpected /json/list payload from relay")
        matched_tab = None
        for t in tabs:
            if isinstance(t, dict) and str(t.get("id", "")) == tab_id:
                matched_tab = t
                break
        if matched_tab is None:
            raise WakeupError("target_tab_not_found", f"Live relay tab {tab_id!r} not found")
        live_url = str(matched_tab.get("url") or "")
        live_origin = validate_target_origin(live_url, allowed_origins=self.allowed_origins)
        if live_origin != origin or live_url != target_url:
            raise WakeupError(
                "target_url_mismatch",
                f"Live relay tab {tab_id!r} URL does not match requested target_url",
            )
        tab_binding = matched_tab.get("document_binding_id")
        if (
            not isinstance(tab_binding, str)
            or not _DOC_BINDING_RE.fullmatch(tab_binding)
            or not hmac.compare_digest(tab_binding, document_binding_id)
        ):
            raise WakeupError(
                "document_binding_mismatch",
                "Live tab is missing or has mismatched document_binding_id",
            )

        return {
            "tab_id": tab_id,
            "target_url": live_url,
            "origin": origin,
            "document_binding_id": document_binding_id,
            "profile_dir": str(self.profile_dir),
            "tab_count": len(tabs),
        }

    def _deliver_over_relay(self, hint: dict[str, Any], relay_ctx: dict[str, Any]) -> dict[str, Any]:
        """Deliver signed wakeup hint to the bound tab over authenticated loopback HTTP."""
        if self._deliver_fn is not None:
            receipt = self._deliver_fn(hint, relay_ctx)
        else:
            receipt = self._relay_request_json(
                "/orchestra/wakeup-hint",
                method="POST",
                body={
                    "tab_id": relay_ctx["tab_id"],
                    "expected_url": relay_ctx["target_url"],
                    "expected_document_binding": relay_ctx["document_binding_id"],
                    "wakeup_hint": hint,
                },
                include_auth=True,
            )
        if (
            not isinstance(receipt, dict)
            or receipt.get("delivered") is not True
            or str(receipt.get("tab_id", "")) != relay_ctx["tab_id"]
            or not hmac.compare_digest(str(receipt.get("document_binding_id", "")), relay_ctx["document_binding_id"])
            or str(receipt.get("wakeup_id", "")) != hint["wakeup_id"]
        ):
            raise WakeupError(
                "relay_delivery_failed",
                "Authenticated relay did not confirm wakeup delivery to bound target tab/document",
            )
        return receipt

    def dispatch_wakeup(
        self,
        *,
        message_id: str,
        target_tab_id: str,
        target_url: str,
        document_binding_id: str,
        ttl_seconds: int = DEFAULT_WAKEUP_TTL_SECONDS,
        allow_poller_fallback: bool = True,
    ) -> dict[str, Any]:
        """Build, deliver over authenticated relay, and record a minimal signed wakeup hint."""
        if type(ttl_seconds) is not int or not 1 <= ttl_seconds <= 600:
            raise WakeupError("invalid_input", "ttl_seconds must be 1..600")
        now = float(self.coordinator.clock())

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
            if task["status"] in TERMINAL_TASK_STATES or float(task["expires_at"]) <= now:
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

        # 1) Preflight authenticated relay first (0 DB rows created on preflight failure)
        try:
            relay_ctx = self.preflight_relay(
                target_tab_id=target_tab_id,
                target_url=target_url,
                document_binding_id=document_binding_id,
            )
        except WakeupError as exc:
            if exc.code == "relay_unavailable" and allow_poller_fallback:
                with self.coordinator.store._write() as db:
                    # Expire stale fallback rows first, then deduplicate active pending fallback (P2)
                    db.execute(
                        "UPDATE a2a_wakeups SET status='EXPIRED', updated_at=? WHERE status='FALLBACK_QUEUED' AND expires_at <= ?",
                        (now, now),
                    )
                    existing_fb = db.execute(
                        """
                        SELECT wakeup_id FROM a2a_wakeups
                        WHERE message_id=? AND target_agent_id=?
                          AND status='FALLBACK_QUEUED' AND expires_at > ?
                        LIMIT 1
                        """,
                        (msg_dict["message_id"], msg_dict["target_id"], now),
                    ).fetchone()
                    if existing_fb is not None:
                        return {
                            "wakeup_id": existing_fb["wakeup_id"],
                            "message_id": msg_dict["message_id"],
                            "task_id": msg_dict["task_id"],
                            "target_agent_id": msg_dict["target_id"],
                            "status": "FALLBACK_QUEUED",
                            "duplicate": True,
                            "fallback_prompt": build_fallback_handoff_prompt(msg_dict),
                            "hint": None,
                        }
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

        # 2) Persist DISPATCHED row immediately before relay delivery so a synchronous
        #    production document receiver can ACK against A2AControlPlaneServer during delivery;
        #    if delivery fails, immediately mark FAILED so no stale DISPATCHED row remains.
        with self.coordinator.store._write() as db:
            db.execute(
                """
                INSERT INTO a2a_wakeups(
                    wakeup_id, message_id, task_id, target_agent_id, wakeup_nonce,
                    transport, status, exact_sha, reason_code, created_at, updated_at, expires_at
                ) VALUES (?,?,?,?,?,'authenticated_cdp_relay','DISPATCHED',?,'delivering',?,?,?)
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

        try:
            delivery_receipt = self._deliver_over_relay(hint, relay_ctx)
        except WakeupError as exc:
            with self.coordinator.store._write() as db:
                db.execute(
                    "UPDATE a2a_wakeups SET status='FAILED', reason_code=?, updated_at=? WHERE wakeup_id=? AND status='DISPATCHED'",
                    (exc.code, float(self.coordinator.clock()), wakeup_id),
                )
                self.coordinator._audit(
                    db,
                    event_type="wakeup_rejected",
                    actor_id="wakeup_bridge",
                    task_id=msg_dict["task_id"],
                    message_id=msg_dict["message_id"],
                    correlation_id=msg_dict["correlation_id"],
                    exact_sha=msg_dict["exact_sha"],
                    resulting_state="FAILED",
                    reason_code=exc.code,
                )
            raise

        with self.coordinator.store._write() as db:
            db.execute(
                "UPDATE a2a_wakeups SET reason_code='delivered', updated_at=? WHERE wakeup_id=? AND status='DISPATCHED'",
                (float(self.coordinator.clock()), wakeup_id),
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
                reason_code=f"origin={relay_ctx['origin']};tab={relay_ctx['tab_id']}",
            )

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
    """Zero-secret receiver wrapper exposed to an untrusted agent runtime."""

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
    """Idempotent GitHub PR/CI Event Poller Fallback (Phase 2 Fallback C)."""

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
        """Poll a PR once, sync head SHA & CI, expire ineligible fallbacks, and list active handoffs."""
        now = float(self.coordinator.clock())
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

        # Transition expired / ineligible FALLBACK_QUEUED rows to EXPIRED before returning handoffs (P2)
        pending_handoffs: list[dict[str, Any]] = []
        seen_pairs: set[tuple[str, str]] = set()
        with self.coordinator.store._write() as db:
            db.execute(
                """
                UPDATE a2a_wakeups
                SET status='EXPIRED', updated_at=?
                WHERE status='FALLBACK_QUEUED'
                  AND (
                    expires_at <= ?
                    OR task_id IN (
                        SELECT task_id FROM a2a_tasks
                        WHERE stopped=1 OR expires_at <= ? OR status IN ('COMPLETED','CANCELLED','EXPIRED','FAILED')
                    )
                    OR message_id IN (
                        SELECT message_id FROM a2a_messages WHERE status != 'ACCEPTED'
                    )
                  )
                """,
                (now, now, now),
            )
            ctrl = db.execute("SELECT global_stopped FROM a2a_control WHERE id=1").fetchone()
            if not (ctrl and ctrl["global_stopped"]):
                rows = db.execute(
                    """
                    SELECT w.wakeup_id, w.expires_at AS wakeup_expires_at, m.*
                    FROM a2a_wakeups w
                    JOIN a2a_messages m ON m.message_id = w.message_id
                    JOIN a2a_tasks t ON t.task_id = w.task_id
                    WHERE w.status='FALLBACK_QUEUED'
                      AND w.expires_at > ?
                      AND m.repo=? AND m.pr_number=?
                      AND m.status='ACCEPTED'
                      AND t.stopped=0
                      AND t.expires_at > ?
                      AND t.status NOT IN ('COMPLETED','CANCELLED','EXPIRED','FAILED')
                    ORDER BY w.created_at ASC
                    """,
                    (now, repo, pr_number, now),
                ).fetchall()
                for r in rows:
                    rd = dict(r)
                    pair = (rd["message_id"], rd["target_id"])
                    if pair in seen_pairs:
                        continue
                    if rd["exact_sha"] is None or rd["exact_sha"] == head_sha:
                        seen_pairs.add(pair)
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
