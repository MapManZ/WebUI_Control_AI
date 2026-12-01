"""Approve a reviewed external MCP capability manifest from a trusted local terminal.

No remote discovery or server execution is performed by this command.
Stop registry writers before running it. Never approve unreviewed model output.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from src.mcp.proxy_mcp import ExternalMCPRegistry, ExternalToolPolicy, REPO_ROOT


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--name", required=True)
    parser.add_argument("--manifest", type=Path, required=True,
                        help="Reviewed JSON array of tool contracts")
    args = parser.parse_args()
    if args.manifest.stat().st_size > 2 * 1024 * 1024:
        parser.error("Manifest exceeds size budget")
    tools = json.loads(args.manifest.read_text(encoding="utf-8"))
    registry = ExternalMCPRegistry()
    ExternalToolPolicy(registry, str(REPO_ROOT)).approve(args.name, tools)
    print("Approved reviewed capabilities for", args.name)


if __name__ == "__main__":
    main()
