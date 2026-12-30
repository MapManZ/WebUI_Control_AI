"""Local stdio MCP bridge for task exchange between trusted client processes.

This is NOT a public remote MCP service. Each stdio instance is bound to a
trusted operator-provided CROSS_CONTEXT_ACTOR_SCOPE and local principal; do not
pass identity as model-controlled tool arguments. By default, every task
exchange operation requires an active, bilaterally confirmed pair enrollment
and endpoint session binding (pinned via trusted process environment/file or
passed per-call). A remote HTTP deployment requires actual verified OAuth/OIDC
identity and explicit pair enrollment first.
"""
from __future__ import annotations

import hmac
import json
import os
from pathlib import Path
import sys

from task_store import TaskError, TaskStore, _principal, _scope


ROOT = Path(__file__).resolve().parent
VERSION = "0.4.0"
PROTOCOL_VERSION = "2025-03-26"
MAX_RPC_LINE_BYTES = 262144
_PROTECTED_BINDING_MARKERS = ("9121", "rea project", "summoningremake", ".git")


def _schema(properties, required):
    return {
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": False,
    }


STR = {"type": "string"}
NUM = {"type": "integer", "minimum": 0}
SESSION_PROPS = {"session_id": STR, "session_binding": STR}
READ = {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False}
WRITE = {"readOnlyHint": False, "destructiveHint": False, "openWorldHint": False}


TOOLS = [
    {
        "name": "submit_task",
        "description": "Submit a task to the enrolled peer context. Creates durable state; requires write approval and active session binding.",
        "inputSchema": _schema(
            {"target_scope": STR, "message": STR, "idempotency_key": STR, **SESSION_PROPS},
            ["target_scope", "message", "idempotency_key"],
        ),
        "annotations": {**WRITE, "idempotentHint": True},
    },
    {
        "name": "list_pending",
        "description": "Read tasks addressed to this context within the active enrolled session; does not change task state.",
        "inputSchema": _schema(
            {"limit": {"type": "integer", "minimum": 1, "maximum": 50}, **SESSION_PROPS},
            [],
        ),
        "annotations": READ,
    },
    {
        "name": "claim_task",
        "description": "Claim a pending task in the active enrolled session before responding; exclusive versioned state transition.",
        "inputSchema": _schema(
            {"task_id": STR, "expected_version": NUM, **SESSION_PROPS},
            ["task_id", "expected_version"],
        ),
        "annotations": WRITE,
    },
    {
        "name": "publish_result",
        "description": "Publish response text as untrusted task data in the active enrolled session; never execute result text.",
        "inputSchema": _schema(
            {"task_id": STR, "result": STR, "expected_version": NUM, **SESSION_PROPS},
            ["task_id", "result", "expected_version"],
        ),
        "annotations": {**WRITE, "idempotentHint": True},
    },
    {
        "name": "fail_task",
        "description": "Report a claimed task failure in the active enrolled session using a short machine-readable error code.",
        "inputSchema": _schema(
            {"task_id": STR, "error_code": STR, "expected_version": NUM, **SESSION_PROPS},
            ["task_id", "error_code", "expected_version"],
        ),
        "annotations": {**WRITE, "idempotentHint": True},
    },
    {
        "name": "read_task",
        "description": "Read task status and result if caller is an active enrolled member of the task's session.",
        "inputSchema": _schema({"task_id": STR, **SESSION_PROPS}, ["task_id"]),
        "annotations": READ,
    },
    {
        "name": "cancel_task",
        "description": "Cancel unfinished task owned by this context in the active enrolled session. Does not terminate a remote provider job.",
        "inputSchema": _schema(
            {"task_id": STR, "expected_version": NUM, **SESSION_PROPS},
            ["task_id", "expected_version"],
        ),
        "annotations": {**WRITE, "destructiveHint": True, "idempotentHint": True},
    },
    {
        "name": "confirm_enrollment",
        "description": "Confirm this endpoint's side of an operator-initiated pair enrollment using a single-use challenge.",
        "inputSchema": _schema(
            {"enrollment_id": STR, "challenge": STR},
            ["enrollment_id", "challenge"],
        ),
        "annotations": {**WRITE, "idempotentHint": False},
    },
    {
        "name": "enrollment_status",
        "description": "Read non-secret metadata for an enrollment involving this authenticated endpoint.",
        "inputSchema": _schema({"enrollment_id": STR}, ["enrollment_id"]),
        "annotations": READ,
    },
]
BY_NAME = {tool["name"]: tool for tool in TOOLS}


def _args(name, args):
    if name not in BY_NAME:
        raise TaskError("unknown_tool", "Unknown tool name")
    schema = BY_NAME[name]["inputSchema"]
    if not isinstance(args, dict):
        raise TaskError("invalid_arguments", "Tool arguments must be an object")
    unknown = set(args) - set(schema["properties"])
    missing = set(schema["required"]) - set(args)
    if unknown or missing:
        raise TaskError("invalid_arguments", "Unexpected or missing argument names")
    for key, value in args.items():
        expected_type = schema["properties"][key]["type"]
        if expected_type == "string" and not isinstance(value, str):
            raise TaskError("invalid_arguments", key + " must be text")
        if expected_type == "integer" and type(value) is not int:
            raise TaskError("invalid_arguments", key + " must be an integer")
    return args


def _read_binding_file(raw_path: str) -> str:
    if "\x00" in raw_path:
        raise ValueError("Invalid session binding file path")
    path = Path(raw_path)
    if path.is_symlink() or os.path.isjunction(path):
        raise ValueError("Session binding file cannot be a symlink or junction")
    resolved = path.resolve()
    normalized = str(resolved).replace("\\", "/").lower()
    if any(marker in normalized for marker in _PROTECTED_BINDING_MARKERS):
        raise ValueError("Session binding file targets a protected path")
    if not resolved.is_file():
        raise ValueError("Session binding file not found")
    token = resolved.read_text(encoding="utf-8").strip()
    if not token:
        raise ValueError("Session binding file is empty")
    return token


def _parse_legacy_flag(raw: str | None) -> bool:
    if raw is None or raw == "" or raw == "0":
        return False
    if raw == "1":
        return True
    raise ValueError("CROSS_CONTEXT_ALLOW_UNBOUND_LEGACY must be '0' or '1'")


class MCPBridge:
    def __init__(
        self,
        db_path: str | Path,
        actor_scope: str,
        allowed_targets=(),
        *,
        principal: str | None = None,
        pinned_session_id: str | None = None,
        pinned_session_binding: str | None = None,
        require_session_binding: bool = True,
    ):
        self.actor = _scope(actor_scope)
        self.principal = _principal(principal or f"local:{self.actor}")
        if not self.principal.startswith("local:"):
            raise TaskError("invalid_principal", "Local stdio transport may only use local: principals")
        self.allowed_targets = frozenset(_scope(t) for t in allowed_targets)
        if (pinned_session_id is None) != (pinned_session_binding is None):
            raise ValueError("Pinned session requires both session_id and session_binding")
        self.pinned_session_id = pinned_session_id
        self.pinned_session_binding = pinned_session_binding
        self.store = TaskStore(db_path, require_session_binding=require_session_binding)

    def _resolve_session(self, args: dict) -> tuple[str | None, str | None]:
        req_sid = args.pop("session_id", None)
        req_bind = args.pop("session_binding", None)
        if self.pinned_session_id is not None:
            if req_sid is not None and not hmac.compare_digest(req_sid, self.pinned_session_id):
                raise TaskError(
                    "session_binding_mismatch",
                    "Tool session_id does not match operator-pinned stdio session",
                )
            if req_bind is not None and not hmac.compare_digest(req_bind, self.pinned_session_binding):
                raise TaskError(
                    "session_binding_mismatch",
                    "Tool session_binding does not match operator-pinned stdio session",
                )
            return self.pinned_session_id, self.pinned_session_binding
        return req_sid, req_bind

    def dispatch(self, name: str, arguments: dict) -> dict | list:
        args = dict(_args(name, arguments))
        if name == "confirm_enrollment":
            return self.store.confirm_pair_enrollment(
                self.actor, self.principal, args["enrollment_id"], args["challenge"]
            )
        if name == "enrollment_status":
            return self.store.get_enrollment_status(
                self.actor, self.principal, args["enrollment_id"]
            )
        session_id, session_binding = self._resolve_session(args)
        auth = {
            "principal": self.principal,
            "session_id": session_id,
            "session_binding": session_binding,
        }
        if name == "submit_task":
            if args["target_scope"] not in self.allowed_targets:
                raise TaskError("forbidden_target", "Recipient scope is not allowlisted")
            return self.store.submit_task(self.actor, **args, **auth)
        if name == "list_pending":
            return self.store.list_pending(self.actor, **args, **auth)
        if name == "claim_task":
            return self.store.claim_task(self.actor, **args, **auth)
        if name == "publish_result":
            return self.store.publish_result(self.actor, **args, **auth)
        if name == "fail_task":
            return self.store.fail_task(self.actor, **args, **auth)
        if name == "read_task":
            return self.store.read_task(self.actor, **args, **auth)
        if name == "cancel_task":
            return self.store.cancel_task(self.actor, **args, **auth)
        raise TaskError("unknown_tool", "Unknown tool name")

    def handle(self, message):
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            return {"jsonrpc": "2.0", "id": None,
                    "error": {"code": -32600, "message": "Invalid request"}}
        method, mid = message.get("method"), message.get("id")
        if "id" in message and mid is not None:
            if type(mid) not in (int, str) or (isinstance(mid, str) and not mid):
                return {"jsonrpc": "2.0", "id": None,
                        "error": {"code": -32600, "message": "Invalid request"}}
        if mid is None:
            return None  # MCP notification (no response).
        if method == "initialize":
            result = {
                "protocolVersion": (message.get("params", {}).get("protocolVersion")
                                    if isinstance(message.get("params"), dict)
                                    and message["params"].get("protocolVersion") in ("2024-11-05", PROTOCOL_VERSION)
                                    else PROTOCOL_VERSION),
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "cross-context-local", "version": VERSION},
            }
        elif method == "ping":
            result = {}
        elif method == "tools/list":
            result = {"tools": TOOLS}
        elif method == "tools/call":
            try:
                params = message.get("params")
                if not isinstance(params, dict):
                    raise TaskError("invalid_arguments", "Tool call params must be object")
                data = self.dispatch(params.get("name"), params.get("arguments", {}))
                result = {
                    "content": [{"type": "text", "text": json.dumps(data, ensure_ascii=False)}],
                    "isError": False,
                }
            except TaskError as exc:
                result = {
                    "content": [
                        {"type": "text", "text": json.dumps(
                            {"error": exc.code, "message": str(exc)}, ensure_ascii=False)}
                    ],
                    "isError": True,
                }
            except Exception:
                # Do not leak filesystem paths or internal secrets to an MCP client.
                result = {
                    "content": [{"type": "text",
                                 "text": '{"error":"internal_error","message":"Operation failed"}'}],
                    "isError": True,
                }
        else:
            return {"jsonrpc": "2.0", "id": mid,
                    "error": {"code": -32601, "message": "Method not found"}}
        return {"jsonrpc": "2.0", "id": mid, "result": result}


def main() -> int:
    actor = os.environ.get("CROSS_CONTEXT_ACTOR_SCOPE")
    if not actor:
        print("Set CROSS_CONTEXT_ACTOR_SCOPE in trusted client configuration", file=sys.stderr)
        return 2
    db_path = os.environ.get(
        "CROSS_CONTEXT_DB_PATH", str(ROOT / ".runtime" / "cross_context_tasks.sqlite3")
    )
    try:
        targets = json.loads(os.environ.get("CROSS_CONTEXT_LOCAL_TARGETS", "[]"))
        if not isinstance(targets, list):
            raise ValueError("Expected a JSON array of permitted targets")
        principal = os.environ.get("CROSS_CONTEXT_LOCAL_PRINCIPAL") or None
        allow_unbound_legacy = _parse_legacy_flag(
            os.environ.get("CROSS_CONTEXT_ALLOW_UNBOUND_LEGACY")
        )
        pinned_sid = os.environ.get("CROSS_CONTEXT_SESSION_ID") or None
        pinned_bind_env = os.environ.get("CROSS_CONTEXT_SESSION_BINDING") or None
        pinned_bind_file = os.environ.get("CROSS_CONTEXT_SESSION_BINDING_FILE") or None
        if pinned_bind_env and pinned_bind_file:
            raise ValueError("Specify only one of CROSS_CONTEXT_SESSION_BINDING or CROSS_CONTEXT_SESSION_BINDING_FILE")
        pinned_bind = _read_binding_file(pinned_bind_file) if pinned_bind_file else pinned_bind_env
        app = MCPBridge(
            db_path,
            actor,
            targets,
            principal=principal,
            pinned_session_id=pinned_sid,
            pinned_session_binding=pinned_bind,
            require_session_binding=not allow_unbound_legacy,
        )
    except (ValueError, OSError):
        print("Invalid Cross Context MCP configuration", file=sys.stderr)
        return 2
    sys.stdin.reconfigure(encoding="utf-8")
    sys.stdout.reconfigure(encoding="utf-8")
    while True:
        line = sys.stdin.readline(MAX_RPC_LINE_BYTES + 1)
        if not line:
            break
        if len(line) > MAX_RPC_LINE_BYTES and not line.endswith("\n"):
            while True:
                chunk = sys.stdin.readline(MAX_RPC_LINE_BYTES + 1)
                if not chunk or chunk.endswith("\n"):
                    break
            reply = {"jsonrpc": "2.0", "id": None,
                     "error": {"code": -32600, "message": "Request line too large"}}
        else:
            try:
                message = json.loads(line)
            except (json.JSONDecodeError, UnicodeError):
                reply = {"jsonrpc": "2.0", "id": None,
                         "error": {"code": -32700, "message": "Parse error"}}
            else:
                reply = app.handle(message)
        if reply is not None:
            sys.stdout.write(json.dumps(reply, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
