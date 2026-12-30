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
from task_store import _scope

ROOT = Path(__file__).resolve().parent
_NAME_RE = re.compile(r"^[0-9a-zA-Z_-]{2,64}$")
_PROTECTED_DB_MARKERS = ("9121", "rea project", "summoningremake", ".git", ".runtime/keys")


def _validated_db_path(db_path: Path | str | None) -> Path:
    raw_db = db_path or (ROOT / ".runtime" / "cross_context_tasks.sqlite3")
    raw_text = os.fspath(raw_db)
    if "\x00" in raw_text:
        raise ValueError("Invalid db_path")
    raw_path = Path(raw_text)
    if raw_path.is_symlink() or os.path.isjunction(raw_path):
        raise ValueError("db_path cannot be a symlink or junction")
    resolved = raw_path.resolve()
    normalized = str(resolved).replace("\\", "/").lower()
    if any(marker in normalized for marker in _PROTECTED_DB_MARKERS):
        raise ValueError("db_path targets a protected path")
    return resolved


def make_config(actor: str, targets: list[str], *, db_path: Path | str | None = None,
                python: Path | str | None = None, name: str = "cross_context") -> dict:
    if not isinstance(name, str) or not _NAME_RE.fullmatch(name):
        raise ValueError("Invalid server name")
    actor = _scope(actor)
    allowed = sorted({_scope(target) for target in targets})
    db = _validated_db_path(db_path)
    return {
        "name": name,
        "command": str(Path(python or sys.executable).resolve()),
        "args": [str(ROOT / "cross_context_mcp.py")],
        "env": {
            "CROSS_CONTEXT_ACTOR_SCOPE": actor,
            "CROSS_CONTEXT_LOCAL_TARGETS": json.dumps(allowed),
            "CROSS_CONTEXT_DB_PATH": str(db),
        },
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
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--register", action="store_true",
                      help="Explicitly add a NEW entry and approve bundled reviewed tools")
    mode.add_argument("--approve-existing", action="store_true",
                      help="Approve bundled tools only if the existing launch configuration matches")
    args = parser.parse_args()
    cfg = make_config(args.actor, args.target, db_path=args.db, name=args.name)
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
