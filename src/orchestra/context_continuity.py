"""Autonomous Context Continuity & Handoff Contract (v1.0).

Security-hardened continuity workflow with relay-verified launch & restore proofs,
expiring single-use challenge nonces, and atomic ledger-locked authority transfer:
  create_handoff (PENDING)
    -> launch_target_context (LAUNCHED + RelayContextLauncher + unique document_binding
                              + launch_attestation_hmac + expiring restore_challenge_nonce)
    -> record_restore_acknowledgement (RESTORE_VERIFIED + RelayRestoreVerifier direct probe
                                       + single-use/TTL nonce + restore_ack_hmac)
    -> confirm_handoff_restore (CONFIRMED; holds action_grants.sqlite3 BEGIN IMMEDIATE
                                across ledger Session Grant check AND atomic authority transfer)

Security invariants:
- Fail-closed target launch: NEVER fabricates `launched=True` or a fallback `document_binding`.
- `RelayContextLauncher` & `RelayRestoreVerifier` communicate strictly with loopback
  Authenticated Extension Relay using `X-Orchestra-Worker-Token`, refuse reserved ports,
  and enforce approved provider hosts.
- Restore proof MUST come directly from `RelayRestoreVerifier` (never caller self-attestation),
  proving matching `tab_id`, `url`, `document_binding`, `handoff_sha256`, `task.snapshot_hash`,
  `evidence_hash`, and an unexpired single-use `restore_challenge_nonce`.
- Strict lock ordering (`action_grants.sqlite3 BEGIN IMMEDIATE` -> `collaboration_tasks.sqlite3
  BEGIN IMMEDIATE`) eliminates TOCTOU races between Session Grant revocation / Emergency Stop
  and handoff authority transfer, with zero deadlock risk.
"""
from __future__ import annotations

from contextlib import closing
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import time
from typing import Any, Callable
import urllib.error
import urllib.parse
import urllib.request
import uuid

from src.orchestra.action_policy import valid_secret
from src.orchestra.operator_approval import (
    ALLOWED_SESSION_ACTIONS,
    ALLOWED_SESSION_WORKERS,
    canonical_workspace_id,
)

HANDOFF_VERSION = "1.0"
DEFAULT_WARN_THRESHOLD = 0.75
DEFAULT_MIGRATE_THRESHOLD = 0.85
RESTORE_CHALLENGE_TTL = 180  # seconds; short-lived single-use challenge
SAFE_CONTEXT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}$")
SAFE_PROVIDER_RE = re.compile(r"^[a-z0-9][a-z0-9_.\-]{0,31}$")
_CDP_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{32,128}$")
_DOC_BINDING_RE = re.compile(r"^[A-Za-z0-9_.\-:]{16,128}$")
_FORBIDDEN_FALLBACK_BINDINGS = frozenset({
    "cdp_unique_context_v1",
    "default",
    "unknown",
    "none",
    "placeholder",
})
_RESERVED_PORTS = frozenset({8765, 9121, 9122, 19322})

PROVIDER_LAUNCH_URLS: dict[str, str] = {
    "chatgpt": "https://chatgpt.com/",
    "claude": "https://claude.ai/new",
    "gemini": "https://gemini.google.com/app",
    "glm": "https://chat.z.ai/",
    "deepseek": "https://chat.deepseek.com/",
}

PROVIDER_ALLOWED_HOSTS: dict[str, frozenset[str]] = {
    "chatgpt": frozenset({"chatgpt.com"}),
    "claude": frozenset({"claude.ai"}),
    "gemini": frozenset({"gemini.google.com"}),
    "glm": frozenset({"chat.z.ai", "chatglm.cn"}),
    "deepseek": frozenset({"chat.deepseek.com"}),
}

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


def _hmac_canonical(key: str, domain: str, value: Any) -> str:
    if not valid_secret(key):
        raise PermissionError("Operator signing key required for continuity attestation")
    msg = (domain + "\0" + _canonical_json(value)).encode("utf-8")
    return hmac.new(key.encode("ascii"), msg, hashlib.sha256).hexdigest()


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


def validate_document_binding(raw_binding: Any) -> str:
    """Require a verifiable, non-constant relay-issued document identity (no fallback)."""
    val = str(raw_binding or "").strip()
    if not val or val.lower() in _FORBIDDEN_FALLBACK_BINDINGS or not _DOC_BINDING_RE.fullmatch(val):
        raise PermissionError(
            f"Missing or non-verifiable relay document_binding identity: {raw_binding!r}"
        )
    return val


def validate_provider_url(provider: str, url: str) -> str:
    """Ensure a target tab URL is strict HTTPS on an approved host for `provider`."""
    prov = _validate_provider(provider)
    allowed_hosts = PROVIDER_ALLOWED_HOSTS.get(prov)
    if not allowed_hosts:
        raise PermissionError(f"Unsupported WebUI provider for context launch: {prov!r}")
    parsed = urllib.parse.urlsplit(str(url or "").strip())
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "https" or parsed.username or parsed.password or parsed.port:
        raise PermissionError(f"Unapproved target URL scheme/authority for {prov}: {url!r}")
    if host not in allowed_hosts and not (prov == "glm" and host.endswith(".chatglm.cn")):
        raise PermissionError(f"Target URL host {host!r} does not match approved hosts for {prov}")
    return str(url).strip()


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
# 2. Authenticated Relay Context Launcher & Restore Verifier (Loopback Only)
# ---------------------------------------------------------------------------

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _resolve_relay_config(port: int | None, worker_token: str | None) -> tuple[int, str]:
    raw_port = port if port is not None else int(os.environ.get("ORCHESTRA_CDP_AUTH_PORT", "9222"))
    if type(raw_port) is not int or not (1024 <= raw_port <= 65535) or raw_port in _RESERVED_PORTS:
        raise PermissionError(f"Refusing invalid or reserved relay port: {raw_port!r}")
    tok = worker_token if worker_token is not None else os.environ.get("ORCHESTRA_CDP_WORKER_TOKEN", "")
    if not isinstance(tok, str) or not _CDP_TOKEN_RE.fullmatch(tok):
        raise PermissionError("Valid ORCHESTRA_CDP_WORKER_TOKEN is required for authenticated relay access")
    return raw_port, tok


class RelayContextLauncher:
    """Opens a verified WebUI target context via the Authenticated Extension Relay.

    Never uses a fallback `document_binding` constant: the relay MUST return a
    verifiable unique document identity (`document_binding_id` / `document_binding`).
    """

    def __init__(
        self,
        *,
        port: int | None = None,
        worker_token: str | None = None,
        timeout: float = 5.0,
    ):
        self.port, self.worker_token = _resolve_relay_config(port, worker_token)
        self.timeout = float(timeout)

    def __call__(self, request_info: dict[str, Any]) -> dict[str, Any]:
        provider = _validate_provider(request_info.get("target_provider"))
        launch_url = PROVIDER_LAUNCH_URLS.get(provider)
        if not launch_url:
            raise PermissionError(f"No approved WebUI launch URL for provider {provider!r}")

        encoded = urllib.parse.quote(launch_url, safe="")
        endpoint = f"http://127.0.0.1:{self.port}/json/new?{encoded}"
        req = urllib.request.Request(
            endpoint,
            method="PUT",
            headers={"X-Orchestra-Worker-Token": self.worker_token},
        )
        opener = urllib.request.build_opener(_NoRedirect())
        try:
            with opener.open(req, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            code = exc.code
            exc.close()
            raise PermissionError(f"Authenticated relay rejected target context launch (HTTP {code})") from None
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise RuntimeError("Invalid relay launch response")

        tab_id = str(data.get("id") or data.get("tabId") or "").strip()
        if not tab_id:
            raise PermissionError("Relay did not return a verifiable target tab_id")
        actual_url = validate_provider_url(provider, str(data.get("url") or ""))
        # Strict: NO constant fallback! Relay must supply a real unique document identity.
        doc_binding = validate_document_binding(
            data.get("document_binding_id") or data.get("documentBindingId") or data.get("document_binding")
        )

        return {
            "launched": True,
            "transport": "authenticated_cdp_relay",
            "relay_port": self.port,
            "tab_id": tab_id,
            "url": actual_url,
            "document_binding": doc_binding,
            "launched_at": _utc_now_iso(),
        }


class RelayRestoreVerifier:
    """Independently probes the Authenticated Extension Relay to verify restore on the target tab.

    Never trusts caller-asserted restore claims: sends the server-issued
    `restore_challenge_nonce` + expected hashes to the authenticated relay and
    validates the target tab's verified DOM/document response.
    """

    def __init__(
        self,
        *,
        port: int | None = None,
        worker_token: str | None = None,
        timeout: float = 5.0,
    ):
        self.port, self.worker_token = _resolve_relay_config(port, worker_token)
        self.timeout = float(timeout)

    def __call__(self, probe_request: dict[str, Any]) -> dict[str, Any]:
        provider = _validate_provider(probe_request.get("target_provider"))
        endpoint = f"http://127.0.0.1:{self.port}/orchestra/verify-restore"
        payload = json.dumps(probe_request, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(
            endpoint,
            data=payload,
            method="POST",
            headers={
                "X-Orchestra-Worker-Token": self.worker_token,
                "Content-Type": "application/json",
            },
        )
        opener = urllib.request.build_opener(_NoRedirect())
        try:
            with opener.open(req, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            code = exc.code
            exc.close()
            raise PermissionError(f"Authenticated relay rejected restore verification (HTTP {code})") from None
        data = json.loads(raw)
        if not isinstance(data, dict) or data.get("verified") is not True:
            raise PermissionError("Relay did not verify target tab handoff restore")

        actual_url = validate_provider_url(provider, str(data.get("url") or ""))
        doc_binding = validate_document_binding(
            data.get("document_binding_id") or data.get("document_binding")
        )
        return {
            "verified": True,
            "transport": "authenticated_cdp_relay",
            "relay_port": self.port,
            "tab_id": str(data.get("tab_id") or "").strip(),
            "url": actual_url,
            "document_binding": doc_binding,
            "echoed_challenge_nonce": str(data.get("echoed_challenge_nonce") or "").strip(),
            "restored_handoff_sha256": str(data.get("restored_handoff_sha256") or "").strip(),
            "restored_task_snapshot_hash": str(data.get("restored_task_snapshot_hash") or "").strip(),
            "restored_evidence_hash": data.get("restored_evidence_hash"),
            "verified_at": str(data.get("verified_at") or _utc_now_iso()),
        }


class RelayTabCloser:
    """Safely closes ONLY a relay-launched retired WebUI tab after handoff confirmation."""

    def __init__(
        self,
        *,
        port: int | None = None,
        worker_token: str | None = None,
        timeout: float = 5.0,
    ):
        self.port, self.worker_token = _resolve_relay_config(port, worker_token)
        self.timeout = float(timeout)

    def __call__(self, close_request: dict[str, Any]) -> dict[str, Any]:
        tab_id = str(close_request.get("tab_id") or "").strip()
        doc_binding = validate_document_binding(close_request.get("expected_document_binding"))
        expected_url = str(close_request.get("expected_url") or "").strip()
        endpoint = f"http://127.0.0.1:{self.port}/orchestra/close-tab"
        payload = json.dumps(
            {
                "tab_id": tab_id,
                "expected_url": expected_url,
                "expected_document_binding": doc_binding,
            },
            ensure_ascii=False,
        ).encode("utf-8")
        req = urllib.request.Request(
            endpoint,
            data=payload,
            method="POST",
            headers={
                "X-Orchestra-Worker-Token": self.worker_token,
                "Content-Type": "application/json",
            },
        )
        opener = urllib.request.build_opener(_NoRedirect())
        try:
            with opener.open(req, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            code = exc.code
            exc.close()
            raise PermissionError(f"Authenticated relay rejected tab close (HTTP {code})") from None
        data = json.loads(raw)
        if not isinstance(data, dict) or data.get("closed") is not True:
            raise PermissionError("Authenticated relay did not confirm retired tab closure")
        return {"closed": True, "tab_id": str(data.get("tab_id") or tab_id)}


# ---------------------------------------------------------------------------
# 3. Handoff Package Canonical Hashing & Scope Narrowing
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
    if not tgt_grant or not isinstance(tgt_grant, str):
        raise PermissionError("Target context requires an explicitly issued session_grant_id")
    if src_grant and tgt_grant == src_grant:
        raise PermissionError(
            "Source session_grant_id must never be directly reused by Target context; issue a fresh approved grant"
        )


# ---------------------------------------------------------------------------
# 4. Context Registry, Handoff Generator, Relay-Verified Restore & Atomic Confirm
# ---------------------------------------------------------------------------

class ContextContinuityManager:
    """Manages Context Registry, Handoff Packages, relay-verified restore, and atomic ledger-locked confirm."""

    def __init__(self, runtime_root: Path, *, signing_key: str | None = None):
        self.runtime_root = Path(runtime_root).resolve()
        self.db_path = self.runtime_root / "state" / "collaboration_tasks.sqlite3"
        self.ledger_path = self.runtime_root / "state" / "action_grants.sqlite3"
        self._explicit_signing_key = signing_key
        self._init_tables()

    def _signing_key(self) -> str:
        if self._explicit_signing_key is not None:
            return self._explicit_signing_key
        return os.environ.get("ORCHESTRA_ACTION_SIGNING_KEY", "")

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
                "launch_attestation_json TEXT, "
                "launch_attestation_hmac TEXT, "
                "restore_challenge_nonce TEXT, "
                "restore_challenge_expires_at INTEGER, "
                "restore_challenge_used INTEGER NOT NULL DEFAULT 0, "
                "restore_ack_json TEXT, "
                "restore_ack_hmac TEXT, "
                "created_at TEXT NOT NULL, "
                "updated_at TEXT NOT NULL)"
            )
            cols = {
                r[1]
                for r in db.execute("PRAGMA table_info(context_handoffs)").fetchall()
            }
            for col_name, col_def in (
                ("launch_attestation_json", "TEXT"),
                ("launch_attestation_hmac", "TEXT"),
                ("restore_challenge_nonce", "TEXT"),
                ("restore_challenge_expires_at", "INTEGER"),
                ("restore_challenge_used", "INTEGER NOT NULL DEFAULT 0"),
                ("restore_ack_json", "TEXT"),
                ("restore_ack_hmac", "TEXT"),
            ):
                if col_name not in cols:
                    db.execute(f"ALTER TABLE context_handoffs ADD COLUMN {col_name} {col_def}")

    def _verify_session_grant_in_locked_ledger(
        self,
        ldb: sqlite3.Connection,
        session_grant_id: str,
        now: int,
    ) -> dict[str, Any]:
        """Verify target session_grant_id inside an ALREADY-HELD `BEGIN IMMEDIATE` ledger tx."""
        if not isinstance(session_grant_id, str) or not session_grant_id.strip():
            raise PermissionError("Missing target session_grant_id")
        ctrl = ldb.execute("SELECT stopped, epoch FROM policy_control WHERE id=1").fetchone()
        stopped = bool(ctrl["stopped"]) if ctrl else False
        epoch = int(ctrl["epoch"]) if ctrl else 0
        if stopped:
            raise PermissionError("Emergency stop active; target session grant rejected")

        row = ldb.execute(
            "SELECT * FROM scoped_session_grants WHERE grant_id = ?",
            (session_grant_id,),
        ).fetchone()
        if row is None:
            raise PermissionError("Target session_grant_id does not exist in OperatorApprovalService ledger")
        if bool(row["revoked"]):
            raise PermissionError("Target session_grant_id has been revoked")
        if int(row["epoch"]) != epoch:
            raise PermissionError("Target session_grant_id invalidated by operator stop epoch")
        if now >= int(row["expires_at"]):
            raise PermissionError("Target session_grant_id has expired")

        return {
            "session_grant_id": row["grant_id"],
            "canonical_workspace_id": row["workspace_id"],
            "workers": json.loads(row["workers_json"]),
            "actions": json.loads(row["actions_json"]),
            "epoch": int(row["epoch"]),
            "expires_at": int(row["expires_at"]),
        }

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
        challenge_ttl: int = RESTORE_CHALLENGE_TTL,
    ) -> dict[str, Any]:
        """Launch and attest a real target WebUI context with non-fallback document_binding and expiring nonce."""
        tgt_cid = _validate_context_id(target_context_id, "target_context_id")
        tgt_prov = _validate_provider(target_provider, "target_provider")
        if launcher_fn is None:
            raise PermissionError(
                "Target context launch requires a verified Provider Context Launcher (e.g. RelayContextLauncher); refusing unverified launch"
            )
        if type(challenge_ttl) is not int or not (1 <= challenge_ttl <= 600):
            raise ValueError("challenge_ttl must be an integer between 1 and 600 seconds")
        key = self._signing_key()
        if not valid_secret(key):
            raise PermissionError("Operator signing key required to sign launch attestation")
        now_ts = int(time.time())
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
            existing_tgt = db.execute(
                "SELECT status FROM context_registry WHERE context_id = ?", (tgt_cid,)
            ).fetchone()
            if existing_tgt is not None:
                raise PermissionError(f"Target context {tgt_cid} already exists in registry")
            pkg = json.loads(hrow["package_json"])

        launch_meta = launcher_fn(
            {
                "handoff_id": handoff_id,
                "target_context_id": tgt_cid,
                "target_provider": tgt_prov,
                "package": pkg,
            }
        )
        if not isinstance(launch_meta, dict) or launch_meta.get("launched") is not True:
            raise PermissionError("Target context launcher did not return verified launched=True")

        tab_id = str(launch_meta.get("tab_id") or "").strip()
        if not tab_id:
            raise PermissionError("Target context launcher must return a verifiable tab_id")
        verified_url = validate_provider_url(tgt_prov, str(launch_meta.get("url") or ""))
        # Strict: must be a real relay-verified document identity (no constant fallback)
        doc_binding = validate_document_binding(launch_meta.get("document_binding"))

        challenge_nonce = "rc_" + secrets.token_hex(24)
        challenge_expires_at = now_ts + challenge_ttl
        attestation = {
            "v": 2,
            "handoff_id": handoff_id,
            "target_context_id": tgt_cid,
            "target_provider": tgt_prov,
            "tab_id": tab_id,
            "url": verified_url,
            "document_binding": doc_binding,
            "transport": str(launch_meta.get("transport") or "verified_launcher"),
            "launched_at": str(launch_meta.get("launched_at") or now_iso),
            "restore_challenge_nonce": challenge_nonce,
            "restore_challenge_expires_at": challenge_expires_at,
        }
        att_hmac = _hmac_canonical(key, "context-launch-attestation-v2", attestation)

        with closing(sqlite3.connect(self.db_path, timeout=10)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            cur = db.execute(
                "UPDATE context_handoffs SET target_context_id=?, target_provider=?, status='LAUNCHED', "
                "launch_attestation_json=?, launch_attestation_hmac=?, restore_challenge_nonce=?, "
                "restore_challenge_expires_at=?, restore_challenge_used=0, updated_at=? "
                "WHERE handoff_id=? AND status='PENDING'",
                (
                    tgt_cid,
                    tgt_prov,
                    _canonical_json(attestation),
                    att_hmac,
                    challenge_nonce,
                    challenge_expires_at,
                    now_iso,
                    handoff_id,
                ),
            )
            if cur.rowcount != 1:
                raise PermissionError(f"Handoff {handoff_id} state changed concurrently during launch")

        return {
            "ok": True,
            "handoff_id": handoff_id,
            "status": "LAUNCHED",
            "target_context_id": tgt_cid,
            "target_provider": tgt_prov,
            "launch_attestation": attestation,
            "launch_attestation_hmac": att_hmac,
            "restore_challenge_nonce": challenge_nonce,
            "restore_challenge_expires_at": challenge_expires_at,
        }

    def verify_and_record_restore(
        self,
        *,
        handoff_id: str,
        target_context_id: str,
        target_provider: str,
        restore_verifier_fn: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Independently verify restore directly from the Authenticated Extension Relay (zero caller trust).

        - Consumes `restore_challenge_nonce` strictly once (prevents replay) and enforces expiry.
        - Requires `tab_id`, `url`, `document_binding`, `echoed_challenge_nonce`, and all
          package/task/evidence hashes returned by the Relay to match the launched attestation.
        """
        tgt_cid = _validate_context_id(target_context_id, "target_context_id")
        tgt_prov = _validate_provider(target_provider, "target_provider")
        if restore_verifier_fn is None:
            raise PermissionError(
                "Restore verification requires a verified RelayRestoreVerifier; refusing caller-asserted restore proof"
            )
        key = self._signing_key()
        if not valid_secret(key):
            raise PermissionError("Operator signing key required to attest restore verification")
        now_ts = int(time.time())
        now_iso = _utc_now_iso()

        # 1. Atomically inspect LAUNCHED handoff, verify launch attestation & nonce expiry, and claim single-use nonce.
        with closing(sqlite3.connect(self.db_path, timeout=10)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.row_factory = sqlite3.Row
            hrow = db.execute(
                "SELECT * FROM context_handoffs WHERE handoff_id = ?", (handoff_id,)
            ).fetchone()
            if hrow is None:
                raise KeyError(f"Unknown handoff: {handoff_id}")
            if hrow["status"] != "LAUNCHED":
                raise PermissionError(
                    f"Handoff {handoff_id} must be LAUNCHED before restore verification (current: {hrow['status']})"
                )
            if not hrow["launch_attestation_json"] or not hrow["launch_attestation_hmac"]:
                raise PermissionError("Missing launch attestation; refusing restore verification")

            launch_att = json.loads(hrow["launch_attestation_json"])
            expected_launch_hmac = _hmac_canonical(key, "context-launch-attestation-v2", launch_att)
            if not hmac.compare_digest(expected_launch_hmac, str(hrow["launch_attestation_hmac"])):
                raise PermissionError("Launch attestation HMAC verification failed")

            if launch_att["target_context_id"] != tgt_cid or launch_att["target_provider"] != tgt_prov:
                raise PermissionError("Restore target identity/provider does not match launched target")

            if int(hrow["restore_challenge_used"] or 0) != 0:
                raise PermissionError("Restore challenge nonce already consumed (replay rejected)")
            exp_ts = int(hrow["restore_challenge_expires_at"] or 0)
            if now_ts >= exp_ts:
                raise PermissionError("Restore challenge nonce expired; relaunch or abort handoff")

            # Mark single-use challenge nonce consumed immediately so concurrent/replay probes fail closed.
            db.execute(
                "UPDATE context_handoffs SET restore_challenge_used=1, updated_at=? "
                "WHERE handoff_id=? AND status='LAUNCHED' AND restore_challenge_used=0",
                (now_iso, handoff_id),
            )

            pkg = json.loads(hrow["package_json"])
            live_handoff_sha = compute_handoff_sha256(pkg)
            if live_handoff_sha != hrow["handoff_sha256"]:
                raise PermissionError("Stored handoff package integrity check failed")

            probe_request = {
                "handoff_id": handoff_id,
                "target_context_id": tgt_cid,
                "target_provider": tgt_prov,
                "tab_id": launch_att["tab_id"],
                "expected_url": launch_att["url"],
                "expected_document_binding": launch_att["document_binding"],
                "restore_challenge_nonce": launch_att["restore_challenge_nonce"],
                "expected_handoff_sha256": live_handoff_sha,
                "expected_task_snapshot_hash": pkg["task"]["snapshot_hash"],
                "expected_evidence_hash": pkg["artifacts"].get("latest_evidence_hash"),
            }

        # 2. Independently probe Authenticated Extension Relay (outside DB lock)
        proof = restore_verifier_fn(probe_request)
        if not isinstance(proof, dict) or proof.get("verified") is not True:
            raise PermissionError("Relay restore verification failed or returned unverified proof")

        verified_url = validate_provider_url(tgt_prov, str(proof.get("url") or ""))
        verified_doc_binding = validate_document_binding(proof.get("document_binding"))

        if str(proof.get("tab_id") or "").strip() != launch_att["tab_id"]:
            raise PermissionError("Relay restore proof tab_id does not match launched target tab")
        if verified_doc_binding != launch_att["document_binding"]:
            raise PermissionError("Target document_binding changed between launch and restore (possible reload/hijack)")
        if not hmac.compare_digest(
            str(launch_att["restore_challenge_nonce"]),
            str(proof.get("echoed_challenge_nonce") or ""),
        ):
            raise PermissionError("Relay restore proof echoed wrong restore_challenge_nonce")
        if str(proof.get("restored_handoff_sha256") or "") != live_handoff_sha:
            raise PermissionError("Relay restore proof handoff_sha256 mismatch")
        if str(proof.get("restored_task_snapshot_hash") or "") != pkg["task"]["snapshot_hash"]:
            raise PermissionError("Relay restore proof task snapshot_hash mismatch")
        if proof.get("restored_evidence_hash") != pkg["artifacts"].get("latest_evidence_hash"):
            raise PermissionError("Relay restore proof evidence_hash mismatch")

        ack = {
            "v": 2,
            "handoff_id": handoff_id,
            "target_context_id": tgt_cid,
            "target_provider": tgt_prov,
            "tab_id": launch_att["tab_id"],
            "url": verified_url,
            "document_binding": verified_doc_binding,
            "restore_challenge_nonce": launch_att["restore_challenge_nonce"],
            "handoff_sha256": live_handoff_sha,
            "task_snapshot_hash": pkg["task"]["snapshot_hash"],
            "evidence_hash": pkg["artifacts"].get("latest_evidence_hash"),
            "transport": str(proof.get("transport") or "authenticated_cdp_relay"),
            "verified_at": str(proof.get("verified_at") or now_iso),
        }
        ack_hmac = _hmac_canonical(key, "context-restore-ack-v2", ack)

        with closing(sqlite3.connect(self.db_path, timeout=10)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            cur = db.execute(
                "UPDATE context_handoffs SET status='RESTORE_VERIFIED', "
                "restore_ack_json=?, restore_ack_hmac=?, updated_at=? "
                "WHERE handoff_id=? AND status='LAUNCHED' AND restore_challenge_used=1",
                (_canonical_json(ack), ack_hmac, now_iso, handoff_id),
            )
            if cur.rowcount != 1:
                raise PermissionError(f"Handoff {handoff_id} state changed concurrently during restore verification")

        return {
            "ok": True,
            "handoff_id": handoff_id,
            "status": "RESTORE_VERIFIED",
            "restore_ack": ack,
            "restore_ack_hmac": ack_hmac,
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
        target_session_grant_id: str,
        restore_ack_hmac: str,
        close_retired_tab: bool = False,
        tab_closer_fn: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Atomically verify real ledger Session Grant + relay-attested restore and transfer authority.

        Uses strict lock ordering consistent with OperatorApprovalService:
          1. action_grants.sqlite3 (BEGIN IMMEDIATE)
          2. collaboration_tasks.sqlite3 (BEGIN IMMEDIATE)
        Eliminates TOCTOU races between Session Grant revocation / Emergency Stop
        and handoff authority transfer with zero deadlock risk.
        """
        tgt_cid = _validate_context_id(target_context_id, "target_context_id")
        tgt_prov = _validate_provider(target_provider, "target_provider")
        key = self._signing_key()
        if not valid_secret(key):
            raise PermissionError("Operator signing key required to confirm handoff restore")
        if not isinstance(restore_ack_hmac, str) or not re.fullmatch(r"[0-9a-f]{64}", restore_ack_hmac):
            raise PermissionError("Missing or invalid restore_ack_hmac")
        if not self.ledger_path.is_file():
            raise PermissionError("Operator action grant ledger not found; cannot verify session grant")

        now_ts = int(time.time())
        now_iso = _utc_now_iso()

        # Lock 1: action_grants.sqlite3 (BEGIN IMMEDIATE) — serializes against revoke_session_grant & emergency_stop
        with closing(sqlite3.connect(self.ledger_path, timeout=10)) as ldb, ldb:
            ldb.row_factory = sqlite3.Row
            ldb.execute("BEGIN IMMEDIATE")
            ledger_target_scope = self._verify_session_grant_in_locked_ledger(
                ldb, target_session_grant_id, now_ts
            )

            # Lock 2: collaboration_tasks.sqlite3 (BEGIN IMMEDIATE) — atomic authority transfer
            with closing(sqlite3.connect(self.db_path, timeout=10)) as db, db:
                db.row_factory = sqlite3.Row
                db.execute("BEGIN IMMEDIATE")
                hrow = db.execute(
                    "SELECT * FROM context_handoffs WHERE handoff_id = ?", (handoff_id,)
                ).fetchone()
                if hrow is None:
                    raise KeyError(f"Unknown handoff: {handoff_id}")
                if hrow["status"] != "RESTORE_VERIFIED":
                    raise PermissionError(
                        f"Handoff {handoff_id} must be RESTORE_VERIFIED before confirm (current: {hrow['status']})"
                    )

                launch_att = json.loads(hrow["launch_attestation_json"] or "{}")
                expected_launch_hmac = _hmac_canonical(key, "context-launch-attestation-v2", launch_att)
                if not hmac.compare_digest(expected_launch_hmac, str(hrow["launch_attestation_hmac"] or "")):
                    raise PermissionError("Launch attestation HMAC verification failed during confirm")

                restore_ack = json.loads(hrow["restore_ack_json"] or "{}")
                expected_ack_hmac = _hmac_canonical(key, "context-restore-ack-v2", restore_ack)
                if (
                    not hmac.compare_digest(expected_ack_hmac, str(hrow["restore_ack_hmac"] or ""))
                    or not hmac.compare_digest(expected_ack_hmac, restore_ack_hmac)
                ):
                    raise PermissionError("Forged or mismatched restore_ack_hmac during confirm")

                if (
                    restore_ack.get("target_context_id") != tgt_cid
                    or restore_ack.get("target_provider") != tgt_prov
                    or restore_ack.get("document_binding") != launch_att.get("document_binding")
                    or hrow["target_context_id"] != tgt_cid
                    or hrow["target_provider"] != tgt_prov
                ):
                    raise PermissionError("Target context identity/provider/document_binding mismatch during confirm")

                pkg = json.loads(hrow["package_json"])
                live_handoff_sha = compute_handoff_sha256(pkg)
                if live_handoff_sha != hrow["handoff_sha256"] or live_handoff_sha != expected_handoff_sha256:
                    raise PermissionError("Handoff package SHA-256 verification failed")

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

                source_scope = json.loads(hrow["source_scope_json"])
                validate_scope_narrowing(source_scope=source_scope, target_scope=ledger_target_scope)

                src_cid = hrow["source_context_id"]
                sreg = db.execute(
                    "SELECT status, generation FROM context_registry WHERE context_id = ?",
                    (src_cid,),
                ).fetchone()
                if sreg is None or sreg["status"] == "RETIRED":
                    raise PermissionError(f"Source context {src_cid} is already RETIRED; concurrent handoff fenced")
                next_gen = int(sreg["generation"]) + 1

                # Look up relay launch attestation for the retiring source context (if launched via Relay)
                prev_src_row = db.execute(
                    "SELECT launch_attestation_json FROM context_handoffs "
                    "WHERE target_context_id = ? AND status = 'CONFIRMED' "
                    "ORDER BY updated_at DESC LIMIT 1",
                    (src_cid,),
                ).fetchone()
                retired_tab_att: dict[str, Any] | None = None
                if prev_src_row and prev_src_row["launch_attestation_json"]:
                    try:
                        parsed_prev = json.loads(prev_src_row["launch_attestation_json"])
                        if isinstance(parsed_prev, dict) and parsed_prev.get("tab_id") and parsed_prev.get("document_binding"):
                            retired_tab_att = parsed_prev
                    except Exception:
                        retired_tab_att = None

                # Atomic Authority Transfer inside both locks:
                db.execute(
                    "UPDATE context_registry SET status='RETIRED', superseded_by=?, updated_at=? "
                    "WHERE context_id=?",
                    (tgt_cid, now_iso, src_cid),
                )
                db.execute(
                    "INSERT INTO context_registry("
                    "context_id, provider, task_id, role, status, generation, "
                    "parent_context_id, superseded_by, created_at, updated_at"
                    ") VALUES (?,?,?,?,?,?,?,NULL,?,?)",
                    (tgt_cid, tgt_prov, hrow["task_id"], hrow["role"], "ACTIVE", next_gen, src_cid, now_iso, now_iso),
                )
                role = hrow["role"]
                contract[role] = {"context_id": tgt_cid, "provider": tgt_prov}
                contract["authorization"]["session_grant_id"] = ledger_target_scope["session_grant_id"]
                contract["authorization"]["stop_epoch"] = ledger_target_scope["epoch"]
                contract["authorization"]["expires_at"] = datetime.fromtimestamp(
                    ledger_target_scope["expires_at"], tz=timezone.utc
                ).strftime("%Y-%m-%dT%H:%M:%SZ")
                db.execute(
                    "UPDATE collab_tasks SET contract_json=?, updated_at=? WHERE task_id=?",
                    (_canonical_json(contract), now_iso, hrow["task_id"]),
                )
                pkg["target_context_id"] = tgt_cid
                pkg["target_provider"] = tgt_prov
                pkg["target_generation"] = next_gen
                db.execute(
                    "UPDATE context_handoffs SET status='CONFIRMED', package_json=?, updated_at=? "
                    "WHERE handoff_id=?",
                    (_canonical_json(pkg), now_iso, handoff_id),
                )
                db.execute(
                    "UPDATE context_handoffs SET status='SUPERSEDED', updated_at=? "
                    "WHERE source_context_id=? AND handoff_id!=? AND status IN ('PENDING','LAUNCHED','RESTORE_VERIFIED')",
                    (now_iso, src_cid, handoff_id),
                )

            # Record grant binding audit inside action_grants.sqlite3 before releasing Lock 1
            ldb.execute(
                "INSERT INTO scoped_session_audit("
                "event_type, grant_id, actor, epoch, detail_json, created_at"
                ") VALUES (?,?,?,?,?,?)",
                (
                    "HANDOFF_CONFIRMED",
                    ledger_target_scope["session_grant_id"],
                    "operator",
                    ledger_target_scope["epoch"],
                    _canonical_json(
                        {
                            "handoff_id": handoff_id,
                            "task_id": hrow["task_id"],
                            "retired_context_id": src_cid,
                            "active_context_id": tgt_cid,
                            "document_binding": launch_att.get("document_binding"),
                        }
                    ),
                    now_iso,
                ),
            )

        retired_tab_closed = False
        retired_tab_id: str | None = None
        retired_tab_close_reason: str | None = None
        if close_retired_tab:
            if tab_closer_fn is None:
                retired_tab_close_reason = "no_tab_closer_configured"
            elif retired_tab_att is None:
                retired_tab_close_reason = "source_tab_not_relay_launched"
            else:
                retired_tab_id = str(retired_tab_att["tab_id"])
                try:
                    close_out = tab_closer_fn(
                        {
                            "tab_id": retired_tab_id,
                            "expected_url": str(retired_tab_att.get("url") or ""),
                            "expected_document_binding": str(retired_tab_att["document_binding"]),
                        }
                    )
                    retired_tab_closed = bool(isinstance(close_out, dict) and close_out.get("closed") is True)
                    if not retired_tab_closed:
                        retired_tab_close_reason = "relay_close_unconfirmed"
                except Exception as exc:
                    retired_tab_closed = False
                    retired_tab_close_reason = str(exc)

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
            "verified_session_grant_id": ledger_target_scope["session_grant_id"],
            "verified_document_binding": launch_att.get("document_binding"),
            "retired_tab_closed": retired_tab_closed,
            "retired_tab_id": retired_tab_id,
            "retired_tab_close_reason": retired_tab_close_reason,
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
            if hrow["status"] not in ("PENDING", "LAUNCHED", "RESTORE_VERIFIED"):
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
                    "has_launch_attestation": bool(r["launch_attestation_hmac"]),
                    "has_restore_ack": bool(r["restore_ack_hmac"]),
                    "created_at": r["created_at"],
                    "updated_at": r["updated_at"],
                }
                for r in db.execute(
                    "SELECT * FROM context_handoffs WHERE task_id = ? ORDER BY created_at ASC",
                    (task_id,),
                ).fetchall()
            ]
        return {"task_id": task_id, "contexts": contexts, "handoffs": handoffs}
