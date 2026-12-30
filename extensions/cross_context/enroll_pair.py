"""Operator-only CLI for explicit conversation-pair enrollment and revocation.

Stdlib-only (zero pip dependencies). Never stores or prints OAuth bearer tokens.
Challenges and one-time session binding secrets are returned once; only SHA-256
digests are stored in the SQLite ledger.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys

from task_store import (
    DEFAULT_CHALLENGE_TTL_SECONDS,
    DEFAULT_SESSION_TTL_SECONDS,
    TaskError,
    TaskStore,
)


ROOT = Path(__file__).resolve().parent
DEFAULT_DB = ROOT / ".runtime" / "cross_context_tasks.sqlite3"
_PROTECTED_MARKERS = ("9121", "rea project", "summoningremake", ".git")


def _safe_path(raw: str | Path) -> Path:
    text = os.fspath(raw)
    if "\x00" in text:
        raise ValueError("Invalid path")
    p = Path(text)
    if p.is_symlink() or os.path.isjunction(p):
        raise ValueError("Symlink or junction path is disallowed")
    resolved = p.resolve()
    normalized = str(resolved).replace("\\", "/").lower()
    if any(marker in normalized for marker in _PROTECTED_MARKERS):
        raise ValueError("Target path touches a protected location")
    return resolved


def _preflight_binding_file(target_path: Path) -> Path:
    safe = _safe_path(target_path)
    if safe.exists() or safe.is_symlink() or os.path.isjunction(safe):
        raise ValueError(
            "Binding file already exists or is a symlink; remove it explicitly before confirming"
        )
    return safe


def _write_binding_file(target_path: Path, binding_token: str) -> None:
    safe = _preflight_binding_file(target_path)
    safe.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    try:
        fd = os.open(str(safe), flags, 0o600)
    except FileExistsError as exc:
        raise ValueError(
            "Binding file already exists; remove it explicitly before writing a new binding"
        ) from exc
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(binding_token + "\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_create = sub.add_parser("create", help="Create a pending bilateral pair enrollment")
    p_create.add_argument("--db", type=Path, default=DEFAULT_DB)
    p_create.add_argument("--endpoint-a", required=True)
    p_create.add_argument("--principal-a", required=True, help="e.g. local:chat.parent or oauth:client|sub")
    p_create.add_argument("--endpoint-b", required=True)
    p_create.add_argument("--principal-b", required=True, help="e.g. oauth:client|sub or local:chat.child")
    p_create.add_argument("--challenge-ttl", type=int, default=DEFAULT_CHALLENGE_TTL_SECONDS)
    p_create.add_argument("--session-ttl", type=int, default=DEFAULT_SESSION_TTL_SECONDS)
    p_create.add_argument("--label", default="")

    p_confirm = sub.add_parser("confirm", help="Confirm one endpoint of a pending enrollment")
    p_confirm.add_argument("--db", type=Path, default=DEFAULT_DB)
    p_confirm.add_argument("--enrollment-id", required=True)
    p_confirm.add_argument("--endpoint", required=True)
    p_confirm.add_argument("--principal", required=True)
    src = p_confirm.add_mutually_exclusive_group(required=True)
    src.add_argument("--challenge", help="One-time challenge (prefer --challenge-stdin to avoid shell history)")
    src.add_argument("--challenge-stdin", action="store_true", help="Read one-time challenge from stdin")
    p_confirm.add_argument(
        "--write-binding-file",
        type=Path,
        help="Write one-time session_binding to a new file and omit it from stdout",
    )

    p_status = sub.add_parser("status", help="Inspect enrollment status (metadata only)")
    p_status.add_argument("--db", type=Path, default=DEFAULT_DB)
    p_status.add_argument("--enrollment-id", required=True)
    p_status.add_argument("--endpoint", required=True)
    p_status.add_argument("--principal", required=True)

    p_list = sub.add_parser("list", help="List pair enrollments (metadata only)")
    p_list.add_argument("--db", type=Path, default=DEFAULT_DB)
    p_list.add_argument("--status", choices=["pending", "active", "revoked", "superseded"])
    p_list.add_argument("--limit", type=int, default=50)

    p_revoke = sub.add_parser("revoke", help="Immediately revoke an enrollment and invalidate its session")
    p_revoke.add_argument("--db", type=Path, default=DEFAULT_DB)
    p_revoke.add_argument("--enrollment-id", required=True)
    p_revoke.add_argument("--revoked-by", default="operator")
    p_revoke.add_argument("--reason", default="operator_revoked")

    args = parser.parse_args(argv)
    try:
        db_path = _safe_path(args.db)
        store = TaskStore(db_path)
        if args.command == "create":
            result = store.create_pair_enrollment(
                args.endpoint_a,
                args.principal_a,
                args.endpoint_b,
                args.principal_b,
                challenge_ttl_seconds=args.challenge_ttl,
                session_ttl_seconds=args.session_ttl,
                label=args.label,
            )
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 0
        if args.command == "confirm":
            if args.write_binding_file is not None:
                _preflight_binding_file(args.write_binding_file)
            challenge = sys.stdin.readline().strip() if args.challenge_stdin else args.challenge
            result = store.confirm_pair_enrollment(
                args.endpoint, args.principal, args.enrollment_id, challenge
            )
            if args.write_binding_file is not None:
                token = result.pop("session_binding")
                _write_binding_file(args.write_binding_file, token)
                result["session_binding_written_to"] = str(_safe_path(args.write_binding_file))
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 0
        if args.command == "status":
            result = store.get_enrollment_status(args.endpoint, args.principal, args.enrollment_id)
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 0
        if args.command == "list":
            result = store.list_enrollments(status=args.status, limit=args.limit)
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 0
        if args.command == "revoke":
            result = store.revoke_pair_enrollment(
                args.enrollment_id, revoked_by=args.revoked_by, reason=args.reason
            )
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return 0
    except (TaskError, ValueError, OSError) as exc:
        print(json.dumps({"error": getattr(exc, "code", "cli_error"), "message": str(exc)}), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
