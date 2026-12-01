"""Trusted local operator utility. Never register this module as an agent tool."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from src.orchestra.action_policy import ActionPolicy, valid_secret


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path, default=Path(".runtime"))
    subs = parser.add_subparsers(dest="command", required=True)
    issue = subs.add_parser("issue")
    issue.add_argument("--arguments", type=Path, required=True, help="Reviewed exact MCP argument JSON object")
    issue.add_argument("--ttl", type=int, default=120)
    subs.add_parser("stop")
    subs.add_parser("resume")
    args = parser.parse_args()
    key = os.environ.get("ORCHESTRA_ACTION_SIGNING_KEY", "")
    if not valid_secret(key):
        parser.error("Configure a trusted operator signing key")
    policy = ActionPolicy.for_runtime(args.runtime, key)
    if args.command == "issue":
        if args.arguments.stat().st_size > 256 * 1024:
            parser.error("Reviewed arguments exceed size budget")
        request = json.loads(args.arguments.read_text(encoding="utf-8"))
        if not isinstance(request, dict) or not isinstance(request.get("job_id"), str):
            parser.error("Review a complete argument object with an explicit job_id")
        print(policy.issue("orchestra_run_job", request, ttl=args.ttl))
    else:
        policy.set_stopped(args.command == "stop")
        print("Dispatch policy updated; previous grants invalidated")


if __name__ == "__main__":
    main()
