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
    issue.add_argument("--action", choices=("orchestra_run_job", "external_mcp_call"), default="orchestra_run_job")
    issue.add_argument("--registry", type=Path, help="External MCP registry used by the proxy")
    issue.add_argument("--workspace-root", type=Path, help="External proxy workspace root")
    issue.add_argument("--external-cwd", help="External proxy default working directory")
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
        if not isinstance(request, dict):
            parser.error("Review a complete argument object")
        if args.action == "external_mcp_call":
            from src.mcp.proxy_mcp import ExternalMCPProxy, REPO_ROOT
            if set(request) != {"tool", "arguments"} or not isinstance(request["arguments"], dict):
                parser.error("Review an object containing tool and arguments")
            proxy = ExternalMCPProxy(config_path=args.registry,
                                     workspace_root=args.workspace_root or REPO_ROOT,
                                     default_cwd=args.external_cwd,
                                     action_runtime=args.runtime)
            request = proxy.reviewed_call_claims(request["tool"], request["arguments"])
        elif not isinstance(request.get("job_id"), str):
            parser.error("Review a complete argument object with an explicit job_id")
        print(policy.issue(args.action, request, ttl=args.ttl))
    else:
        policy.set_stopped(args.command == "stop")
        print("Dispatch policy updated; previous grants invalidated")


if __name__ == "__main__":
    main()
