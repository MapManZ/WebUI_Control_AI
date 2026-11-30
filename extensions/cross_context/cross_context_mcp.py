"""Local stdio MCP bridge for task exchange between trusted WebUI client processes.

This is NOT a public remote MCP service. Each stdio instance is bound to a
trusted operator-provided CROSS_CONTEXT_ACTOR_SCOPE; do not pass identity as
model-controlled tool arguments. A remote HTTP deployment requires actual
verified OAuth/connector identity and per-user authorization first.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import sys

from task_store import TaskError, TaskStore, _scope


ROOT = Path(__file__).resolve().parent
VERSION = "0.3.0"
PROTOCOL_VERSION = "2025-03-26"
MAX_RPC_LINE_BYTES = 262144


def _schema(properties, required):
    return {
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": False,
    }


STR = {"type": "string"}
NUM = {"type": "integer", "minimum": 0}
READ = {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False}
WRITE = {"readOnlyHint": False, "destructiveHint": False, "openWorldHint": False}


TOOLS = [
    {
        "name": "submit_task",
        "description": "Submit a task to another registered context. Creates durable state; requires write approval.",
        "inputSchema": _schema(
            {"target_scope": STR, "message": STR, "idempotency_key": STR},
            ["target_scope", "message", "idempotency_key"],
        ),
        "annotations": {**WRITE, "idempotentHint": True},
    },
    {
        "name": "list_pending",
        "description": "Read tasks addressed to this context; does not change task state.",
        "inputSchema": _schema({"limit": {"type": "integer", "minimum": 1, "maximum": 50}}, []),
        "annotations": READ,
    },
    {
        "name": "claim_task",
        "description": "Claim a pending task before responding; exclusive versioned state transition.",
        "inputSchema": _schema({"task_id": STR, "expected_version": NUM},
                               ["task_id", "expected_version"]),
        "annotations": WRITE,
    },
    {
        "name": "publish_result",
        "description": "Publish response text as untrusted task data; never execute result text.",
        "inputSchema": _schema(
            {"task_id": STR, "result": STR, "expected_version": NUM},
            ["task_id", "result", "expected_version"],
        ),
        "annotations": {**WRITE, "idempotentHint": True},
    },
    {
        "name": "fail_task",
        "description": "Report a claimed task failure using a short machine-readable error code.",
        "inputSchema": _schema(
            {"task_id": STR, "error_code": STR, "expected_version": NUM},
            ["task_id", "error_code", "expected_version"],
        ),
        "annotations": {**WRITE, "idempotentHint": True},
    },
    {
        "name": "read_task",
        "description": "Read task status and result if caller owns or is target of the task.",
        "inputSchema": _schema({"task_id": STR}, ["task_id"]),
        "annotations": READ,
    },
    {
        "name": "cancel_task",
        "description": "Cancel unfinished task owned by this context. Does not terminate a remote provider job.",
        "inputSchema": _schema({"task_id": STR, "expected_version": NUM},
                               ["task_id", "expected_version"]),
        "annotations": {**WRITE, "destructiveHint": True, "idempotentHint": True},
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


class MCPBridge:
    def __init__(self, db_path: str | Path, actor_scope: str, allowed_targets=()):
        self.actor = _scope(actor_scope)
        self.allowed_targets = frozenset(_scope(t) for t in allowed_targets)
        self.store = TaskStore(db_path)

    def dispatch(self, name: str, arguments: dict) -> dict | list:
        args = _args(name, arguments)
        if name == "submit_task":
            if args["target_scope"] not in self.allowed_targets:
                raise TaskError("forbidden_target", "Recipient scope is not allowlisted")
            return self.store.submit_task(self.actor, **args)
        if name == "list_pending":
            return self.store.list_pending(self.actor, **args)
        if name == "claim_task":
            return self.store.claim_task(self.actor, **args)
        if name == "publish_result":
            return self.store.publish_result(self.actor, **args)
        if name == "fail_task":
            return self.store.fail_task(self.actor, **args)
        if name == "read_task":
            return self.store.read_task(self.actor, **args)
        if name == "cancel_task":
            return self.store.cancel_task(self.actor, **args)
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
        app = MCPBridge(db_path, actor, targets)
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
