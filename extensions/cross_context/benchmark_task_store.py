"""Small, repeatable local task-store benchmark (not a provider/WebUI SLA test)."""
from __future__ import annotations

import json
from pathlib import Path
import statistics
import tempfile
import time
import tracemalloc

from task_store import TaskStore


def main():
    rounds = 50
    runtime_dir = Path(__file__).resolve().parent / ".runtime"
    runtime_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="bench-", dir=runtime_dir) as tmp:
        path = Path(tmp) / "task-benchmark.sqlite3"
        store = TaskStore(path, max_pending_per_owner=rounds + 1)
        durations_ms = []
        cpu_start = time.process_time()
        tracemalloc.start()
        for n in range(rounds):
            started = time.perf_counter()
            task = store.submit_task(
                "bench.parent", "bench.child", f"research task {n}", f"round-{n}",
            )
            claimed = store.claim_task("bench.child", task["task_id"], task["version"])
            finished = store.publish_result(
                "bench.child", task["task_id"], f"result {n}", claimed["version"],
            )
            assert finished["status"] == "completed"
            read = store.read_task("bench.parent", task["task_id"])
            assert read["result"] == f"result {n}"
            durations_ms.append((time.perf_counter() - started) * 1000)
        _, python_peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        durations_ms.sort()
        size = sum(p.stat().st_size for p in path.parent.glob("task-benchmark.sqlite3*"))
        report = {
            "scope": "SQLite local mock, NOT WebUI/network/LLM",
            "rounds": rounds,
            "operations_per_round": 4,
            "success": rounds,
            "median_ms": round(statistics.median(durations_ms), 2),
            "p95_ms": round(durations_ms[int(rounds * .95) - 1], 2),
            "max_ms": round(max(durations_ms), 2),
            "process_cpu_seconds": round(time.process_time() - cpu_start, 3),
            "python_tracemalloc_peak_bytes": python_peak,
            "sqlite_files_bytes": size,
            "limitations": "Python heap excludes native RSS and child processes",
        }
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
