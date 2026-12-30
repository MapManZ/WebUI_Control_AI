"""Operator-issued, single-use authorization for active MCP dispatch.

The signing key and ledger must be writable only by trusted control-plane
processes. This module does not provide OS-level isolation.
"""
from __future__ import annotations

import base64
from contextlib import closing, contextmanager
from dataclasses import dataclass
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
from pathlib import Path

MAX_TTL = 300


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def _digest(value):
    return hashlib.sha256(_canonical(value)).hexdigest()


def valid_secret(value):
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_-]{43,128}", value) is not None


def check_secret(expected, supplied):
    return valid_secret(expected) and valid_secret(supplied) and hmac.compare_digest(expected, supplied)


@dataclass(frozen=True)
class DispatchReceipt:
    nonce: str
    epoch: int
    expires: int


class ActionPolicy:
    def __init__(self, ledger: Path, key: str, audience: str):
        self.ledger = Path(ledger)
        self.key = key
        self.audience = audience

    @classmethod
    def for_runtime(cls, runtime: Path, key: str):
        runtime = Path(runtime).resolve()
        audience = hashlib.sha256(os.path.normcase(str(runtime)).encode("utf-8")).hexdigest()
        return cls(runtime / "state" / "action_grants.sqlite3", key, audience)

    @staticmethod
    def _initialize(db):
        db.execute("CREATE TABLE IF NOT EXISTS used_grants (nonce TEXT PRIMARY KEY, expires INTEGER NOT NULL)")
        db.execute("CREATE TABLE IF NOT EXISTS policy_control (id INTEGER PRIMARY KEY CHECK(id=1), stopped INTEGER NOT NULL, epoch INTEGER NOT NULL)")

    def _signature(self, raw):
        if not valid_secret(self.key):
            raise PermissionError("Operator action signing key not configured")
        return hmac.new(self.key.encode("ascii"), raw, hashlib.sha256).hexdigest()

    def issue(self, action: str, arguments: dict, *, ttl: int = 120):
        """Trusted operator only; never expose this method as a model tool."""
        if type(ttl) is not int or not 1 <= ttl <= MAX_TTL:
            raise ValueError("Invalid grant lifetime")
        if "action_grant" in arguments:
            raise ValueError("Remove existing grant before approval")
        self._signature(b"operator-issue")
        self.ledger.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.ledger, timeout=5)) as db, db:
            self._initialize(db)
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT stopped, epoch FROM policy_control WHERE id=1").fetchone()
            if row and row[0]:
                raise PermissionError("Action dispatch stopped by operator")
            epoch = row[1] if row else 0
        claims = {"v": 2, "aud": self.audience, "action": action, "epoch": epoch,
                  "digest": _digest(arguments), "nonce": secrets.token_hex(16),
                  "exp": int(time.time()) + ttl}
        raw = _canonical(claims)
        return base64.urlsafe_b64encode(raw).decode("ascii") + "." + self._signature(raw)

    def consume(self, action: str, arguments: dict, token: str):
        try:
            if not isinstance(token, str) or len(token) > 4096:
                raise ValueError()
            encoded, signature = token.split(".")
            raw = base64.b64decode(encoded, altchars=b"-_", validate=True)
            if not hmac.compare_digest(self._signature(raw), signature):
                raise ValueError()
            claims = json.loads(raw)
            now = int(time.time())
            if (claims["v"] != 2 or claims["aud"] != self.audience or claims["action"] != action
                    or claims["digest"] != _digest(arguments) or type(claims["exp"]) is not int
                    or not now < claims["exp"] <= now + MAX_TTL
                    or not re.fullmatch(r"[0-9a-f]{32}", claims["nonce"])):
                raise ValueError()
        except (ValueError, TypeError, KeyError, UnicodeError, AttributeError):
            raise PermissionError("Missing, invalid or expired operator action grant") from None
        self.ledger.parent.mkdir(parents=True, exist_ok=True)
        # SQLite serializes consumption across processes; fail closed on ledger errors.
        try:
            with closing(sqlite3.connect(self.ledger, timeout=5)) as db, db:
                self._initialize(db)
                db.execute("BEGIN IMMEDIATE")
                row = db.execute("SELECT stopped, epoch FROM policy_control WHERE id=1").fetchone()
                if row and row[0]:
                    raise PermissionError("Action dispatch stopped by operator")
                if claims.get("epoch") != (row[1] if row else 0):
                    raise PermissionError("Action grant invalidated by operator policy change")
                now = int(time.time())
                if not now < claims["exp"] <= now + MAX_TTL:
                    raise PermissionError("Action grant expired")
                db.execute("DELETE FROM used_grants WHERE expires <= ?", (now,))
                db.execute("INSERT INTO used_grants VALUES (?, ?)", (claims["nonce"], claims["exp"]))
        except sqlite3.Error:
            raise PermissionError("Action grant already consumed or ledger unavailable") from None
        return DispatchReceipt(claims["nonce"], claims["epoch"], claims["exp"])

    def check_current(self, receipt: DispatchReceipt):
        """Recheck a consumed grant at a later dispatch boundary."""
        with self.dispatch_scope(receipt):
            pass

    @contextmanager
    def dispatch_scope(self, receipt: DispatchReceipt):
        """Serialize a short dispatch operation against stop/resume in this ledger.

        Never hold this scope around an entire worker run. The caller must
        bound blocking I/O and must not call another ledger writer inside it.
        """
        if not isinstance(receipt, DispatchReceipt):
            raise PermissionError("Missing authorization receipt")
        try:
            with closing(sqlite3.connect(self.ledger, timeout=5)) as db, db:
                self._initialize(db)
                db.execute("BEGIN IMMEDIATE")
                row = db.execute("SELECT stopped, epoch FROM policy_control WHERE id=1").fetchone()
                used = db.execute("SELECT expires FROM used_grants WHERE nonce=?", (receipt.nonce,)).fetchone()
                now = int(time.time())
                if ((row and row[0]) or receipt.epoch != (row[1] if row else 0)
                        or not now < receipt.expires <= now + MAX_TTL
                        or used != (receipt.expires,)):
                    raise PermissionError("Action authorization is no longer current")
                yield
        except sqlite3.Error:
            raise PermissionError("Action authorization ledger unavailable") from None

    def check_running(self, receipt: DispatchReceipt):
        """Observe emergency stop for an already dispatched operation.

        Expiration limits new dispatch, not execution duration. The epoch
        remains invalid after resume, even if an expired nonce is pruned.
        """
        if not isinstance(receipt, DispatchReceipt):
            raise PermissionError("Missing authorization receipt")
        try:
            uri = self.ledger.resolve().as_uri() + "?mode=ro"
            with closing(sqlite3.connect(uri, uri=True, timeout=1)) as db:
                row = db.execute("SELECT stopped, epoch FROM policy_control WHERE id=1").fetchone()
                if (row and row[0]) or receipt.epoch != (row[1] if row else 0):
                    raise PermissionError("Active action revoked by operator")
        except sqlite3.Error:
            raise PermissionError("Action authorization ledger unavailable") from None

    @contextmanager
    def running_scope(self, receipt: DispatchReceipt):
        """Serialize final publication of an already dispatched result with stop."""
        if not isinstance(receipt, DispatchReceipt):
            raise PermissionError("Missing authorization receipt")
        try:
            uri = self.ledger.resolve().as_uri() + "?mode=rw"
            with closing(sqlite3.connect(uri, uri=True, timeout=5)) as db, db:
                db.execute("BEGIN IMMEDIATE")
                row = db.execute("SELECT stopped, epoch FROM policy_control WHERE id=1").fetchone()
                if (row and row[0]) or receipt.epoch != (row[1] if row else 0):
                    raise PermissionError("Active action revoked by operator")
                yield
        except sqlite3.Error:
            raise PermissionError("Action authorization ledger unavailable") from None

    def set_stopped(self, stopped: bool):
        """Change runtime epoch; monitoring dispatchers abort on revocation."""
        if type(stopped) is not bool:
            raise ValueError("Expected boolean")
        self._signature(b"operator-control")
        self.ledger.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.ledger, timeout=5)) as db, db:
            self._initialize(db)
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT epoch FROM policy_control WHERE id=1").fetchone()
            db.execute("INSERT OR REPLACE INTO policy_control VALUES (1, ?, ?)", (int(stopped), (row[0] if row else 0) + 1))


def operator_auth_header(token: str) -> str:
    if not valid_secret(token):
        raise PermissionError("Operator credential is not configured")
    return "Basic " + base64.b64encode(("operator:" + token).encode("ascii")).decode("ascii")


def control_plane_free_env(source=None):
    """Preserve existing provider configuration but never forward control-plane grants/keys."""
    source = os.environ if source is None else source
    blocked = {"ORCHESTRA_ACTION_SIGNING_KEY", "ORCHESTRA_MCP_ALLOW_ACTIVE_EXECUTION",
               "ORCHESTRA_DASHBOARD_OPERATOR_TOKEN", "ORCHESTRA_REVIEWER_TOKEN",
               "ORCHESTRA_CDP_WORKER_TOKEN", "ORCHESTRA_CDP_BRIDGE_TOKEN"}
    return {key: value for key, value in source.items() if key.upper() not in blocked}
