"""Opt-in local configuration for the existing Orchestra ExternalMCPRegistry.

Prints JSON for one trusted local actor; does not edit the registry or start a
server. Use only in a trusted operator environment. OAuth callers must use the
separate HTTP resource server, never this local identity mechanism.
"""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import re
import sys
from task_store import SESSION_ID_RE, _principal, _scope

ROOT = Path(__file__).resolve().parent
_NAME_RE = re.compile(r"^[0-9a-zA-Z_-]{2,64}$")
_PROTECTED_DB_MARKERS = ("9121", "rea project", "summoningremake", ".git", ".runtime/keys")
_PROTECTED_BINDING_MARKERS = ("9121", "rea project", "summoningremake", ".git")


def _validated_path(raw_path: Path | str, markers: tuple[str, ...], label: str) -> Path:
    raw_text = os.fspath(raw_path)
    if "\x00" in raw_text:
        raise ValueError(f"Invalid {label}")
    path = Path(raw_text)
    if path.is_symlink() or os.path.isjunction(path):
        raise ValueError(f"{label} cannot be a symlink or junction")
    resolved = path.resolve()
    normalized = str(resolved).replace("\\", "/").lower()
    if any(marker in normalized for marker in markers):
        raise ValueError(f"{label} targets a protected path")
    return resolved


def _validated_db_path(db_path: Path | str | None) -> Path:
    raw_db = db_path or (ROOT / ".runtime" / "cross_context_tasks.sqlite3")
    return _validated_path(raw_db, _PROTECTED_DB_MARKERS, "db_path")


def make_config(
    actor: str,
    targets: list[str],
    *,
    db_path: Path | str | None = None,
    python: Path | str | None = None,
    name: str = "cross_context",
    principal: str | None = None,
    session_id: str | None = None,
    session_binding_file: Path | str | None = None,
) -> dict:
    if not isinstance(name, str) or not _NAME_RE.fullmatch(name):
        raise ValueError("Invalid server name")
    actor = _scope(actor)
    allowed = sorted({_scope(target) for target in targets})
    db = _validated_db_path(db_path)
    if (session_id is None) != (session_binding_file is None):
        raise ValueError("session_id and session_binding_file must be provided together")
    env = {
        "CROSS_CONTEXT_ACTOR_SCOPE": actor,
        "CROSS_CONTEXT_LOCAL_TARGETS": json.dumps(allowed),
        "CROSS_CONTEXT_DB_PATH": str(db),
    }
    if principal is not None:
        validated_principal = _principal(principal)
        if not validated_principal.startswith("local:"):
            raise ValueError("Local stdio principal must start with local:")
        env["CROSS_CONTEXT_LOCAL_PRINCIPAL"] = validated_principal
    if session_id is not None and session_binding_file is not None:
        if not isinstance(session_id, str) or not SESSION_ID_RE.fullmatch(session_id):
            raise ValueError("Invalid session_id format")
        binding_file = _validated_path(
            session_binding_file, _PROTECTED_BINDING_MARKERS, "session_binding_file"
        )
        env["CROSS_CONTEXT_SESSION_ID"] = session_id
        env["CROSS_CONTEXT_SESSION_BINDING_FILE"] = str(binding_file)
    return {
        "name": name,
        "command": str(Path(python or sys.executable).resolve()),
        "args": [str(ROOT / "cross_context_mcp.py")],
        "env": env,
        "working_directory": str(ROOT),
        "enabled": True,
        "description": "Trusted local task exchange. No shell, browser or workspace write tools.",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--actor", required=True)
    parser.add_argument("--target", action="append", default=[])
    parser.add_argument("--db", type=Path)
    parser.add_argument("--name", default="cross_context")
    parser.add_argument("--principal", help="Optional local:<scope> principal override")
    parser.add_argument("--session-id", help="Optional enrolled session_id (requires --session-binding-file)")
    parser.add_argument("--session-binding-file", type=Path, help="Restricted file containing one-time session_binding")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--register", action="store_true",
                      help="Explicitly add a NEW entry and approve bundled reviewed tools")
    mode.add_argument("--approve-existing", action="store_true",
                      help="Approve bundled tools only if the existing launch configuration matches")
    args = parser.parse_args()
    cfg = make_config(
        args.actor,
        args.target,
        db_path=args.db,
        name=args.name,
        principal=args.principal,
        session_id=args.session_id,
        session_binding_file=args.session_binding_file,
    )
    if args.register or args.approve_existing:
        repo = ROOT.parents[1]
        sys.path.insert(0, str(repo))
        from src.mcp.proxy_mcp import ExternalMCPRegistry, ExternalToolPolicy
        from cross_context_mcp import TOOLS
        registry = ExternalMCPRegistry(workspace_root=repo)
        existing = registry.get_server(cfg["name"])
        if args.register:
            if existing is not None:
                parser.error("Registry entry already exists; review or remove it explicitly first")
            cfg = registry.register_server(cfg)
        else:
            if existing is None or any(existing.get(key) != cfg[key] for key in
                    ("name", "command", "args", "env", "working_directory", "enabled")):
                parser.error("Existing launch configuration differs from the reviewed configuration")
            cfg = registry.get_server(cfg["name"], redact_secrets=True)
        ExternalToolPolicy(registry, str(repo)).approve(cfg["name"], TOOLS)
    print(json.dumps(cfg, indent=2))


if __name__ == "__main__":
    main()
