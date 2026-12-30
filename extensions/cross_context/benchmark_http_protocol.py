"""Measured local HTTP MCP transport benchmark with 50 real network round trips.

Uses test-only fixture OAuth tokens, NOT a consumer WebUI or real model.
Never exposes any network listener beyond 127.0.0.1.
"""
from __future__ import annotations

import asyncio
from contextlib import AsyncExitStack
import json
from pathlib import Path
import statistics
import time
import subprocess
import sys

from mcp import ClientSession
from mcp.client.streamable_http import create_mcp_http_client, streamable_http_client

from test_cross_context_http import HTTPIntegrationTests, payload


def server_process_stats(pid: int):
    """Best-effort Windows OS RSS for the venv launcher AND descendant workers."""
    if sys.platform != "win32":
        return None
    script = (
        f"$rootProcessId={pid};"
        "$all=@(Get-CimInstance Win32_Process);"
        "$ids=@($rootProcessId);"
        "for($i=0;$i -lt 4;$i++){"
        "  $new=@($all | Where-Object {$ids -contains $_.ParentProcessId}"
        "    | Select-Object -ExpandProperty ProcessId);"
        "  if($new.Count -eq 0){break};"
        "  $ids=@($ids+$new|Select-Object -Unique)"
        "};"
        "Get-Process -Id $ids -ErrorAction SilentlyContinue "
        "| Select-Object Id,ProcessName,WorkingSet64,PeakWorkingSet64,CPU "
        "| ConvertTo-Json -Compress"
    )
    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-Command", script],
            capture_output=True, text=True, timeout=9,
        )
        if result.returncode:
            return None
        found = json.loads(result.stdout)
        if not isinstance(found, list):
            found = [found]
        return {
            "processes": found,
            "total_rss_bytes": sum(int(p.get("WorkingSet64") or 0) for p in found),
            "total_cpu_seconds": round(sum(float(p.get("CPU") or 0) for p in found), 3),
        }
    except (subprocess.SubprocessError, ValueError):
        return None


async def benchmark(url: str, parent_session: dict, child_session: dict, rounds: int = 50):
    timings = []
    async with AsyncExitStack() as stack:
        parent_client = await stack.enter_async_context(
            create_mcp_http_client(headers={"Authorization": "Bearer test-parent"})
        )
        child_client = await stack.enter_async_context(
            create_mcp_http_client(headers={"Authorization": "Bearer test-child"})
        )
        parent_streams = await stack.enter_async_context(
            streamable_http_client(url, http_client=parent_client)
        )
        child_streams = await stack.enter_async_context(
            streamable_http_client(url, http_client=child_client)
        )
        parent = await stack.enter_async_context(ClientSession(*parent_streams))
        child = await stack.enter_async_context(ClientSession(*child_streams))
        await parent.initialize()
        await child.initialize()

        for index in range(rounds):
            started = time.perf_counter()
            task = await parent.call_tool("submit_task", {
                "target_scope": "chat.child",
                "message": f"independent sample {index}",
                "idempotency_key": f"benchmark-real-http-{index}",
                **parent_session,
            })
            assert not task.is_error
            task_id = payload(task)["task_id"]
            claimed = await child.call_tool(
                "claim_task", {"task_id": task_id, "expected_version": 0, **child_session}
            )
            assert not claimed.is_error
            published = await child.call_tool("publish_result", {
                "task_id": task_id,
                "result": f"finished sample {index}",
                "expected_version": 1,
                **child_session,
            })
            assert not published.is_error
            fetched = await parent.call_tool("read_task", {"task_id": task_id, **parent_session})
            assert not fetched.is_error
            assert payload(fetched)["result"] == f"finished sample {index}"
            timings.append(1000 * (time.perf_counter() - started))

    timings.sort()
    p95 = timings[max(0, int(len(timings) * .95 + .9999) - 1)]
    return {
        "scope": "Real localhost HTTP + official MCP SDK + fake OAuth verifier, no actual WebUI/model",
        "rounds": rounds,
        "success": len(timings),
        "per_round_http_mcp_tools": 4,
        "median_ms": round(statistics.median(timings), 2),
        "p95_ms": round(p95, 2),
        "max_ms": round(max(timings), 2),
    }


def main():
    HTTPIntegrationTests.setUpClass()
    try:
        before = server_process_stats(HTTPIntegrationTests.server.pid)
        parent_session = {
            "session_id": HTTPIntegrationTests.session_id,
            "session_binding": HTTPIntegrationTests.parent_binding,
        }
        child_session = {
            "session_id": HTTPIntegrationTests.session_id,
            "session_binding": HTTPIntegrationTests.child_binding,
        }
        result = asyncio.run(benchmark(HTTPIntegrationTests.url, parent_session, child_session))
        after = server_process_stats(HTTPIntegrationTests.server.pid)
        result["http_server_process_before"] = before
        result["http_server_process_after"] = after
        file_path = Path(__file__).resolve().parent / ".runtime" / "bench_http_result.json"
        file_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
        print(json.dumps(result, indent=2))
    finally:
        HTTPIntegrationTests.tearDownClass()


if __name__ == "__main__":
    main()
