"""Reproducible SQLite serialized-read contention benchmark for TaskStore (Workstream F).

Characterizes the performance and contention profile of TaskStore's explicit
BEGIN IMMEDIATE read serialization (_serialized_read()) introduced in PR #7
(c1a7a1c) WITHOUT modifying or weakening revocation semantics.

Measures five separate dimensions required by PARALLEL_DEVELOPMENT_PLAN_2026-12-30.md:
  1. Read-only task throughput without concurrent writes (single & concurrent readers)
  2. Read latency with concurrent task writers (submit / claim / publish)
  3. Revocation latency under active readers (plus post-revocation fail-closed check)
  4. Multi-process contention, lock wait, and timeout behavior (real OS processes)
  5. WAL growth and checkpoint behavior under sustained load

Scope disclaimer:
  Local single-machine SQLite synthetic workload only; NOT live network, OAuth,
  or WebUI provider performance. Stdlib-only (Python 3.14+).
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import math
import os
from pathlib import Path
import platform
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from task_store import TaskError, TaskStore  # noqa: E402


def _percentiles(samples_ms: list[float]) -> dict[str, float | int | str]:
    """Compute latency summary using the standard nearest-rank percentile method.

    For sorted 1-indexed samples of length n, percentile p in (0, 1] selects
    index ceil(p * n) - 1 (clamped to [0, n - 1]), avoiding floor-based
    understatement of tail latency on small sample sizes.
    """
    if not samples_ms:
        return {
            "method": "nearest_rank",
            "count": 0,
            "mean_ms": 0.0,
            "p50_ms": 0.0,
            "p95_ms": 0.0,
            "p99_ms": 0.0,
            "max_ms": 0.0,
        }
    ordered = sorted(samples_ms)
    n = len(ordered)

    def nearest_rank(p: float) -> float:
        idx = min(n - 1, max(0, math.ceil(p * n) - 1))
        return round(ordered[idx], 3)

    return {
        "method": "nearest_rank",
        "count": n,
        "mean_ms": round(statistics.fmean(ordered), 3),
        "p50_ms": nearest_rank(0.50),
        "p95_ms": nearest_rank(0.95),
        "p99_ms": nearest_rank(0.99),
        "max_ms": round(ordered[-1], 3),
    }


def _classify_successful_read(
    *,
    started_mono: float,
    linearized_mono: float,
    completed_mono: float,
    revoke_completed_mono: float,
) -> tuple[bool, bool]:
    """Classify a successful read relative to revocation completion.

    Returns ``(is_leak, completed_after_revoke_return)``:
    - ``linearized_mono`` is captured inside ``TaskStore._visible()`` while
      ``_serialized_read()`` STILL holds SQLite's ``BEGIN IMMEDIATE`` lock
      (strictly before ``ROLLBACK`` releases it).
    - If ``revoke_completed_mono > 0`` and either ``started_mono >= revoke_completed_mono``
      OR ``linearized_mono >= revoke_completed_mono``, the read observed or completed
      its SQLite transaction after revocation returned -> classified as a **leak**.
    - ``completed_after_revoke_return`` additionally tracks reads whose SQLite
      transaction linearized before revocation (``linearized_mono < revoke_completed_mono``)
      but whose Python thread return timestamp occurred after revocation returned due to
      post-ROLLBACK OS thread scheduling.
    """
    if revoke_completed_mono <= 0.0:
        return False, False
    is_leak = (started_mono >= revoke_completed_mono) or (linearized_mono >= revoke_completed_mono)
    completed_after = (not is_leak) and (completed_mono >= revoke_completed_mono)
    return is_leak, completed_after


def _enroll_pair(store: TaskStore, ep_a: str, ep_b: str, *, label: str = "bench") -> dict[str, Any]:
    pr_a = f"local:{ep_a}"
    pr_b = f"local:{ep_b}"
    created = store.create_pair_enrollment(
        ep_a, pr_a, ep_b, pr_b, session_ttl_seconds=86400, label=label
    )
    ca = store.confirm_pair_enrollment(ep_a, pr_a, created["enrollment_id"], created["challenge_a"])
    cb = store.confirm_pair_enrollment(ep_b, pr_b, created["enrollment_id"], created["challenge_b"])
    return {
        "enrollment_id": created["enrollment_id"],
        "session_id": created["session_id"],
        "auth_a": {"principal": pr_a, "session_id": created["session_id"], "session_binding": ca["session_binding"]},
        "auth_b": {"principal": pr_b, "session_id": created["session_id"], "session_binding": cb["session_binding"]},
    }


def _sqlite_file_sizes(db_path: Path) -> dict[str, int]:
    def sz(p: Path) -> int:
        return p.stat().st_size if p.exists() else 0

    main_b = sz(db_path)
    wal_b = sz(Path(str(db_path) + "-wal"))
    shm_b = sz(Path(str(db_path) + "-shm"))
    return {
        "db_bytes": main_b,
        "wal_bytes": wal_b,
        "shm_bytes": shm_b,
        "total_bytes": main_b + wal_b + shm_b,
    }


def _stop_processes(
    procs: list[subprocess.Popen[str]], *, grace_seconds: float = 2.0
) -> None:
    """Best-effort termination and pipe cleanup for every started worker.

    Cleanup must never replace the exception that caused the benchmark to abort.
    """
    for proc in procs:
        try:
            if proc.poll() is None:
                proc.terminate()
        except Exception:
            # The process may have exited between poll() and terminate(), or the
            # platform/process wrapper may reject termination. Continue to peers.
            pass

    for proc in procs:
        try:
            if proc.poll() is None:
                try:
                    proc.wait(timeout=grace_seconds)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=grace_seconds)
        except Exception:
            # Preserve the original benchmark failure; cleanup is best-effort.
            pass
        try:
            # Drain/close stdout and stderr even when an earlier communicate failed.
            proc.communicate(timeout=grace_seconds)
        except Exception:
            # Decode/pipe/process errors during cleanup must not mask the root cause.
            pass


def _communicate_workers(
    procs: list[subprocess.Popen[str]], *, timeout_seconds: float = 120.0
) -> list[tuple[subprocess.Popen[str], str, str]]:
    """Collect all worker output, terminating every peer if one worker fails."""
    try:
        return [
            (proc, *proc.communicate(timeout=timeout_seconds))
            for proc in procs
        ]
    except BaseException:
        _stop_processes(procs)
        raise

# ---------------------------------------------------------------------------
# Scenario 1: Read-only throughput without concurrent writes
# ---------------------------------------------------------------------------

def bench_readonly_throughput(base_dir: Path, *, ops_per_reader: int, reader_counts: tuple[int, ...]) -> dict[str, Any]:
    db_path = base_dir / "s1_readonly.sqlite3"
    store = TaskStore(db_path, max_pending_per_owner=200, max_retained_per_owner=5000)
    pair = _enroll_pair(store, "bench.parent", "bench.child", label="s1")
    tasks = [
        store.submit_task("bench.parent", "bench.child", f"seed task {i}", f"s1-seed-{i}", **pair["auth_a"])
        for i in range(10)
    ]
    target_task_id = tasks[0]["task_id"]

    results: list[dict[str, Any]] = []
    for n_readers in reader_counts:
        barrier = threading.Barrier(n_readers)
        latencies_read: list[float] = []
        latencies_list: list[float] = []
        errors: list[str] = []
        lock = threading.Lock()

        def worker(idx: int) -> None:
            local_store = TaskStore(db_path, max_pending_per_owner=200, max_retained_per_owner=5000)
            local_read: list[float] = []
            local_list: list[float] = []
            local_err: list[str] = []
            barrier.wait(timeout=15)
            for i in range(ops_per_reader):
                t0 = time.perf_counter()
                try:
                    if i % 2 == 0:
                        res = local_store.read_task("bench.parent", target_task_id, **pair["auth_a"])
                        if res["task_id"] != target_task_id:
                            local_err.append("unexpected_task_id")
                        local_read.append((time.perf_counter() - t0) * 1000.0)
                    else:
                        rows = local_store.list_pending("bench.child", limit=10, **pair["auth_b"])
                        if len(rows) != 10:
                            local_err.append(f"unexpected_pending_count:{len(rows)}")
                        local_list.append((time.perf_counter() - t0) * 1000.0)
                except BaseException as exc:
                    local_err.append(f"{type(exc).__name__}:{exc}")
            with lock:
                latencies_read.extend(local_read)
                latencies_list.extend(local_list)
                errors.extend(local_err)

        wall_start = time.perf_counter()
        with concurrent.futures.ThreadPoolExecutor(max_workers=n_readers) as pool:
            futs = [pool.submit(worker, idx) for idx in range(n_readers)]
            for f in futs:
                f.result()
        wall_s = time.perf_counter() - wall_start
        total_ops = len(latencies_read) + len(latencies_list)
        results.append({
            "concurrent_readers": n_readers,
            "ops_per_reader": ops_per_reader,
            "total_ops": total_ops,
            "wall_seconds": round(wall_s, 3),
            "throughput_ops_per_sec": round(total_ops / wall_s, 2) if wall_s > 0 else 0.0,
            "read_task_latency": _percentiles(latencies_read),
            "list_pending_latency": _percentiles(latencies_list),
            "error_count": len(errors),
            "sample_errors": errors[:5],
        })

    return {"scenario": "readonly_throughput_no_writers", "runs": results}


# ---------------------------------------------------------------------------
# Scenario 2: Read latency with concurrent task writers
# ---------------------------------------------------------------------------

def bench_reads_with_concurrent_writers(
    base_dir: Path, *, reader_threads: int, writer_threads: int, write_rounds_per_writer: int
) -> dict[str, Any]:
    db_path = base_dir / "s2_read_write.sqlite3"
    store = TaskStore(db_path, max_pending_per_owner=2000, max_retained_per_owner=10000)
    pair = _enroll_pair(store, "bench.parent", "bench.child", label="s2")
    seed = store.submit_task("bench.parent", "bench.child", "steady task", "s2-steady", **pair["auth_a"])
    seed_id = seed["task_id"]

    stop_readers = threading.Event()
    start_barrier = threading.Barrier(reader_threads + writer_threads)
    read_task_ms: list[float] = []
    list_pending_ms: list[float] = []
    write_cycle_ms: list[float] = []
    errors: list[str] = []
    lock = threading.Lock()

    def writer(wid: int) -> None:
        wstore = TaskStore(db_path, max_pending_per_owner=2000, max_retained_per_owner=10000)
        local_ms: list[float] = []
        local_err: list[str] = []
        start_barrier.wait(timeout=15)
        for r in range(write_rounds_per_writer):
            t0 = time.perf_counter()
            try:
                t = wstore.submit_task(
                    "bench.parent", "bench.child", f"w{wid}-r{r}", f"s2-w{wid}-r{r}", **pair["auth_a"]
                )
                c = wstore.claim_task("bench.child", t["task_id"], t["version"], **pair["auth_b"])
                wstore.publish_result("bench.child", t["task_id"], f"done-{wid}-{r}", c["version"], **pair["auth_b"])
                local_ms.append((time.perf_counter() - t0) * 1000.0)
            except BaseException as exc:
                local_err.append(f"writer:{type(exc).__name__}:{exc}")
        with lock:
            write_cycle_ms.extend(local_ms)
            errors.extend(local_err)

    def reader(rid: int) -> None:
        rstore = TaskStore(db_path, max_pending_per_owner=2000, max_retained_per_owner=10000)
        local_rt: list[float] = []
        local_lp: list[float] = []
        local_err: list[str] = []
        start_barrier.wait(timeout=15)
        i = 0
        while not stop_readers.is_set():
            t0 = time.perf_counter()
            try:
                if i % 2 == 0:
                    rstore.read_task("bench.parent", seed_id, **pair["auth_a"])
                    local_rt.append((time.perf_counter() - t0) * 1000.0)
                else:
                    rstore.list_pending("bench.child", limit=20, **pair["auth_b"])
                    local_lp.append((time.perf_counter() - t0) * 1000.0)
            except BaseException as exc:
                local_err.append(f"reader:{type(exc).__name__}:{exc}")
            i += 1
        with lock:
            read_task_ms.extend(local_rt)
            list_pending_ms.extend(local_lp)
            errors.extend(local_err)

    wall_start = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=reader_threads + writer_threads) as pool:
        r_futs = [pool.submit(reader, i) for i in range(reader_threads)]
        w_futs = [pool.submit(writer, i) for i in range(writer_threads)]
        for wf in w_futs:
            wf.result()
        stop_readers.set()
        for rf in r_futs:
            rf.result()
    wall_s = time.perf_counter() - wall_start

    total_reads = len(read_task_ms) + len(list_pending_ms)
    total_write_ops = len(write_cycle_ms) * 3  # submit + claim + publish
    return {
        "scenario": "read_latency_with_concurrent_writers",
        "reader_threads": reader_threads,
        "writer_threads": writer_threads,
        "write_rounds_per_writer": write_rounds_per_writer,
        "wall_seconds": round(wall_s, 3),
        "total_reads": total_reads,
        "read_throughput_ops_per_sec": round(total_reads / wall_s, 2) if wall_s > 0 else 0.0,
        "completed_write_cycles": len(write_cycle_ms),
        "write_ops_per_sec": round(total_write_ops / wall_s, 2) if wall_s > 0 else 0.0,
        "read_task_latency": _percentiles(read_task_ms),
        "list_pending_latency": _percentiles(list_pending_ms),
        "write_cycle_3op_latency": _percentiles(write_cycle_ms),
        "error_count": len(errors),
        "sample_errors": errors[:5],
    }


# ---------------------------------------------------------------------------
# Scenario 3: Revocation latency under active readers
# ---------------------------------------------------------------------------

def bench_revocation_under_active_readers(
    base_dir: Path, *, reader_threads: int, repetitions: int
) -> dict[str, Any]:
    db_path = base_dir / "s3_revocation.sqlite3"
    store = TaskStore(db_path, max_pending_per_owner=200, max_retained_per_owner=5000)

    revoke_ms: list[float] = []
    pre_revoke_reads_total = 0
    post_revoke_rejected_total = 0
    post_revoke_leaks = 0
    pre_revoke_linearized_returned_after_revoke = 0
    unexpected_errors: list[str] = []

    for rep in range(repetitions):
        pair = _enroll_pair(store, "bench.parent", "bench.child", label=f"s3-{rep}")
        task = store.submit_task(
            "bench.parent", "bench.child", f"revoke-target-{rep}", f"s3-k-{rep}", **pair["auth_a"]
        )
        tid = task["task_id"]

        readers_active = threading.Barrier(reader_threads + 1)
        stop_event = threading.Event()
        revoked_at_mono = [0.0]
        lock = threading.Lock()
        rep_pre = 0
        rep_rej = 0
        rep_leaks = 0
        rep_post_return = 0

        def active_reader(idx: int) -> None:
            nonlocal rep_pre, rep_rej, rep_leaks, rep_post_return
            rstore = TaskStore(db_path)
            last_linearized = [0.0]
            orig_visible = rstore._visible

            def tracked_visible(row):
                # Runs inside _serialized_read() (BEGIN IMMEDIATE) strictly before ROLLBACK.
                last_linearized[0] = time.perf_counter()
                return orig_visible(row)

            rstore._visible = tracked_visible
            readers_active.wait(timeout=15)
            i = 0
            local_pre = 0
            local_rej = 0
            local_leaks = 0
            local_post_return = 0
            while not stop_event.is_set():
                last_linearized[0] = 0.0
                started = time.perf_counter()
                try:
                    if i % 2 == 0:
                        rstore.read_task("bench.parent", tid, **pair["auth_a"])
                    else:
                        rstore.list_pending("bench.child", limit=10, **pair["auth_b"])
                    completed = time.perf_counter()
                    lin_ts = last_linearized[0] or completed
                    is_leak, returned_after = _classify_successful_read(
                        started_mono=started,
                        linearized_mono=lin_ts,
                        completed_mono=completed,
                        revoke_completed_mono=revoked_at_mono[0],
                    )
                    if is_leak:
                        local_leaks += 1
                    else:
                        local_pre += 1
                        if returned_after:
                            local_post_return += 1
                except TaskError as exc:
                    if exc.code == "enrollment_revoked":
                        local_rej += 1
                    else:
                        with lock:
                            unexpected_errors.append(f"rep{rep}:TaskError:{exc.code}")
                except BaseException as exc:
                    with lock:
                        unexpected_errors.append(f"rep{rep}:{type(exc).__name__}:{exc}")
                i += 1
            with lock:
                rep_pre += local_pre
                rep_rej += local_rej
                rep_leaks += local_leaks
                rep_post_return += local_post_return

        with concurrent.futures.ThreadPoolExecutor(max_workers=reader_threads) as pool:
            futs = [pool.submit(active_reader, i) for i in range(reader_threads)]
            readers_active.wait(timeout=15)
            # Let readers hammer _serialized_read() actively before revoking
            time.sleep(0.03)
            t0 = time.perf_counter()
            revoked = store.revoke_pair_enrollment(pair["enrollment_id"], reason=f"bench_rep_{rep}")
            revoked_at_mono[0] = time.perf_counter()
            dt_ms = (revoked_at_mono[0] - t0) * 1000.0
            if revoked["status"] != "revoked":
                unexpected_errors.append(f"rep{rep}:unexpected_status:{revoked['status']}")
            # Keep readers running briefly after revocation to prove immediate fail-closed
            time.sleep(0.02)
            stop_event.set()
            for f in futs:
                f.result()

        revoke_ms.append(dt_ms)
        pre_revoke_reads_total += rep_pre
        post_revoke_rejected_total += rep_rej
        post_revoke_leaks += rep_leaks
        pre_revoke_linearized_returned_after_revoke += rep_post_return

    return {
        "scenario": "revocation_latency_under_active_readers",
        "active_reader_threads": reader_threads,
        "repetitions": repetitions,
        "classification_rule": (
            "Each read records start, in-transaction linearization (inside _visible() before "
            "BEGIN IMMEDIATE ROLLBACK), and return timestamps. A successful read with "
            "start >= revoke_completed or linearized >= revoke_completed is classified as a leak; "
            "reads linearized strictly before revocation whose Python return was scheduled after "
            "revoke returned are counted separately in pre_revoke_linearized_returned_after_revoke."
        ),
        "revocation_latency": _percentiles(revoke_ms),
        "pre_revoke_successful_reads": pre_revoke_reads_total,
        "pre_revoke_linearized_returned_after_revoke": pre_revoke_linearized_returned_after_revoke,
        "post_revoke_rejected_reads": post_revoke_rejected_total,
        "post_revoke_leaks": post_revoke_leaks,
        "unexpected_error_count": len(unexpected_errors),
        "sample_errors": unexpected_errors[:5],
    }


# ---------------------------------------------------------------------------
# Scenario 4: Multi-process contention, lock wait, and timeout behavior
# ---------------------------------------------------------------------------

def _mp_worker_main(cfg: dict[str, Any]) -> dict[str, Any]:
    db_path = cfg["db_path"]
    role = cfg["role"]
    wid = cfg["worker_id"]
    ops = cfg["ops"]
    auth_a = cfg["auth_a"]
    auth_b = cfg["auth_b"]
    seed_id = cfg["seed_id"]
    start_at = cfg["start_at_epoch"]

    store = TaskStore(db_path, max_pending_per_owner=5000, max_retained_per_owner=20000)
    delay = start_at - time.time()
    if delay > 0:
        time.sleep(delay)

    latencies_ms: list[float] = []
    lock_timeouts = 0
    other_errors: list[str] = []

    for i in range(ops):
        t0 = time.perf_counter()
        try:
            if role == "reader":
                if i % 2 == 0:
                    store.read_task("bench.parent", seed_id, **auth_a)
                else:
                    store.list_pending("bench.child", limit=10, **auth_b)
            else:
                t = store.submit_task(
                    "bench.parent", "bench.child", f"mp-w{wid}-{i}", f"mp-w{wid}-{i}", **auth_a
                )
                c = store.claim_task("bench.child", t["task_id"], t["version"], **auth_b)
                store.publish_result("bench.child", t["task_id"], f"mp-res-{wid}-{i}", c["version"], **auth_b)
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        except sqlite3.OperationalError as exc:
            if "locked" in str(exc).lower() or "busy" in str(exc).lower():
                lock_timeouts += 1
            else:
                other_errors.append(f"OperationalError:{exc}")
        except BaseException as exc:
            other_errors.append(f"{type(exc).__name__}:{exc}")

    return {
        "worker_id": wid,
        "role": role,
        "completed_ops": len(latencies_ms),
        "latencies_ms": latencies_ms,
        "lock_timeouts": lock_timeouts,
        "other_errors": other_errors[:5],
    }


def _probe_busy_timeout_behavior(base_dir: Path) -> dict[str, Any]:
    """Deterministically characterize SQLite busy_timeout wait vs timeout failure."""
    db_path = base_dir / "s4_timeout_probe.sqlite3"
    store = TaskStore(db_path)
    pair = _enroll_pair(store, "bench.parent", "bench.child", label="s4-timeout")
    task = store.submit_task("bench.parent", "bench.child", "timeout probe", "s4-tp", **pair["auth_a"])

    # 1) Hold a real BEGIN IMMEDIATE write lock for ~180ms in a dedicated thread ->
    #    serialized reader must wait and SUCCEED cleanly within busy_timeout.
    lock_held = threading.Event()
    holder_err: list[BaseException] = []

    def hold_briefly() -> None:
        h = sqlite3.connect(str(db_path), timeout=5, isolation_level=None)
        try:
            h.execute("BEGIN IMMEDIATE")
            lock_held.set()
            time.sleep(0.18)
            h.execute("ROLLBACK")
        except BaseException as exc:  # pragma: no cover
            holder_err.append(exc)
            lock_held.set()
        finally:
            h.close()

    rel_thread = threading.Thread(target=hold_briefly, daemon=True)
    rel_thread.start()
    lock_held.wait(timeout=5)
    t_wait_start = time.perf_counter()
    res = store.read_task("bench.parent", task["task_id"], **pair["auth_a"])
    wait_succeed_ms = (time.perf_counter() - t_wait_start) * 1000.0
    rel_thread.join(timeout=5)
    wait_succeeded = (not holder_err) and (res["task_id"] == task["task_id"])

    # 2) Hold BEGIN IMMEDIATE across a short-busy-timeout connection -> must fail cleanly with OperationalError.
    holder2 = sqlite3.connect(str(db_path), timeout=5, isolation_level=None)
    timeout_error = None
    timeout_elapsed_ms = 0.0
    try:
        holder2.execute("BEGIN IMMEDIATE")
        short_db = sqlite3.connect(str(db_path), timeout=0.15, isolation_level=None)
        try:
            short_db.execute("PRAGMA busy_timeout=150")
            t0 = time.perf_counter()
            try:
                short_db.execute("BEGIN IMMEDIATE")
            except sqlite3.OperationalError as exc:
                timeout_elapsed_ms = (time.perf_counter() - t0) * 1000.0
                timeout_error = str(exc)
        finally:
            short_db.close()
        holder2.execute("ROLLBACK")
    finally:
        holder2.close()

    return {
        "short_lock_hold_wait_succeeded": wait_succeeded,
        "short_lock_hold_wait_ms": round(wait_succeed_ms, 2),
        "exceeded_busy_timeout_raised_operational_error": timeout_error is not None,
        "exceeded_busy_timeout_ms": round(timeout_elapsed_ms, 2),
        "exceeded_busy_timeout_message": timeout_error,
        "task_store_configured_busy_timeout_ms": 5000,
    }


def bench_multiprocess_contention(
    base_dir: Path, *, reader_procs: int, writer_procs: int, ops_per_reader: int, rounds_per_writer: int
) -> dict[str, Any]:
    db_path = base_dir / "s4_multiproc.sqlite3"
    store = TaskStore(db_path, max_pending_per_owner=5000, max_retained_per_owner=20000)
    pair = _enroll_pair(store, "bench.parent", "bench.child", label="s4")
    seed = store.submit_task("bench.parent", "bench.child", "mp steady", "s4-seed", **pair["auth_a"])

    start_at = time.time() + 0.6
    worker_cfgs: list[dict[str, Any]] = []
    for i in range(reader_procs):
        worker_cfgs.append({
            "db_path": str(db_path),
            "role": "reader",
            "worker_id": i,
            "ops": ops_per_reader,
            "auth_a": pair["auth_a"],
            "auth_b": pair["auth_b"],
            "seed_id": seed["task_id"],
            "start_at_epoch": start_at,
        })
    for j in range(writer_procs):
        worker_cfgs.append({
            "db_path": str(db_path),
            "role": "writer",
            "worker_id": j,
            "ops": rounds_per_writer,
            "auth_a": pair["auth_a"],
            "auth_b": pair["auth_b"],
            "seed_id": seed["task_id"],
            "start_at_epoch": start_at,
        })

    procs: list[subprocess.Popen[str]] = []
    wall_start = time.perf_counter()
    try:
        for cfg in worker_cfgs:
            p = subprocess.Popen(
                [sys.executable, str(Path(__file__).resolve()), "--mp-worker"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            # Track immediately so a stdin/write failure cannot orphan this worker.
            procs.append(p)
            assert p.stdin is not None
            p.stdin.write(json.dumps(cfg))
            p.stdin.close()
    except BaseException:
        _stop_processes(procs)
        raise

    reader_ms: list[float] = []
    writer_ms: list[float] = []
    lock_timeouts = 0
    other_errors: list[str] = []

    for p, out, err in _communicate_workers(procs):
        if p.returncode != 0:
            other_errors.append(f"worker_rc={p.returncode}:{(err or out).strip()[:200]}")
            continue
        payload = json.loads(out)
        lock_timeouts += payload["lock_timeouts"]
        other_errors.extend(payload["other_errors"])
        if payload["role"] == "reader":
            reader_ms.extend(payload["latencies_ms"])
        else:
            writer_ms.extend(payload["latencies_ms"])

    wall_s = max(0.001, time.perf_counter() - max(wall_start, wall_start))
    # Measure effective active window from intended start_at when available
    active_s = max(0.001, time.time() - start_at)

    timeout_probe = _probe_busy_timeout_behavior(base_dir)
    return {
        "scenario": "multiprocess_contention_lock_wait_and_timeout",
        "reader_processes": reader_procs,
        "writer_processes": writer_procs,
        "ops_per_reader": ops_per_reader,
        "write_rounds_per_writer": rounds_per_writer,
        "wall_seconds_including_spawn": round(wall_s, 3),
        "active_window_seconds": round(active_s, 3),
        "reader_latency": _percentiles(reader_ms),
        "writer_cycle_3op_latency": _percentiles(writer_ms),
        "lock_timeout_errors": lock_timeouts,
        "other_error_count": len(other_errors),
        "sample_errors": other_errors[:5],
        "busy_timeout_probe": timeout_probe,
    }


# ---------------------------------------------------------------------------
# Scenario 5: WAL growth and checkpoint behavior under sustained load
# ---------------------------------------------------------------------------

def bench_wal_growth_and_checkpoint(base_dir: Path, *, sustained_cycles: int, payload_bytes: int) -> dict[str, Any]:
    """Measure real WAL growth under load using an active read-snapshot observer connection.

    Because TaskStore opens and closes a SQLite connection per operation, SQLite
    normally auto-checkpoints/truncates the WAL when the last connection closes.
    Holding a separate read-only observer snapshot open during the write load
    prevents last-connection close truncation so sampled WAL growth reflects real
    in-flight WAL frames, followed by observer release and explicit TRUNCATE checkpoint.
    """
    db_path = base_dir / "s5_wal_growth.sqlite3"
    store = TaskStore(db_path, max_pending_per_owner=2000, max_retained_per_owner=10000)
    pair = _enroll_pair(store, "bench.parent", "bench.child", label="s5")
    body = "x" * payload_bytes
    before = _sqlite_file_sizes(db_path)

    # Anchor read-only observer snapshot so WAL frames accumulate during load instead of
    # being truncated on every per-call TaskStore connection close.
    observer = sqlite3.connect(str(db_path), timeout=5, isolation_level=None)
    try:
        observer.execute("PRAGMA busy_timeout=5000")
        observer.execute("BEGIN DEFERRED")
        observer.execute("SELECT 1 FROM pair_enrollments LIMIT 1").fetchall()

        sampled_peak_wal_bytes = before["wal_bytes"]
        sampled_peak_total_bytes = before["total_bytes"]
        samples: list[dict[str, int]] = []
        sample_every = max(1, sustained_cycles // 5)

        t0 = time.perf_counter()
        for i in range(sustained_cycles):
            t = store.submit_task("bench.parent", "bench.child", body, f"s5-{i}", **pair["auth_a"])
            c = store.claim_task("bench.child", t["task_id"], t["version"], **pair["auth_b"])
            store.publish_result("bench.child", t["task_id"], body, c["version"], **pair["auth_b"])
            store.read_task("bench.parent", t["task_id"], **pair["auth_a"])
            if (i + 1) % sample_every == 0 or i == sustained_cycles - 1:
                sz = _sqlite_file_sizes(db_path)
                sampled_peak_wal_bytes = max(sampled_peak_wal_bytes, sz["wal_bytes"])
                sampled_peak_total_bytes = max(sampled_peak_total_bytes, sz["total_bytes"])
                samples.append({"cycle": i + 1, **sz})
        load_s = time.perf_counter() - t0
        after_load_with_observer = _sqlite_file_sizes(db_path)
        sampled_peak_wal_bytes = max(sampled_peak_wal_bytes, after_load_with_observer["wal_bytes"])
        sampled_peak_total_bytes = max(sampled_peak_total_bytes, after_load_with_observer["total_bytes"])
    finally:
        if observer.in_transaction:
            observer.execute("ROLLBACK")
        observer.close()

    after_observer_close = _sqlite_file_sizes(db_path)

    con = sqlite3.connect(str(db_path), timeout=5, isolation_level=None)
    try:
        ck_t0 = time.perf_counter()
        busy, log_frames, checkpointed_frames = con.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        ck_ms = (time.perf_counter() - ck_t0) * 1000.0
        integrity = con.execute("PRAGMA integrity_check").fetchone()[0]
    finally:
        con.close()
    after_checkpoint = _sqlite_file_sizes(db_path)

    return {
        "scenario": "wal_growth_and_checkpoint_sustained_load",
        "sustained_cycles": sustained_cycles,
        "payload_bytes_per_message_and_result": payload_bytes,
        "measurement_note": (
            "A read-only observer snapshot remained open during load to prevent SQLite "
            "last-connection close auto-checkpointing; sampled_peak_wal_bytes reflects "
            "observed WAL growth under active-reader retention, distinct from post-close "
            "and post-checkpoint sizes."
        ),
        "load_seconds": round(load_s, 3),
        "sizes_before_load": before,
        "sampled_peak_wal_bytes_with_active_observer": sampled_peak_wal_bytes,
        "sampled_peak_total_bytes_with_active_observer": sampled_peak_total_bytes,
        "sizes_after_load_with_observer": after_load_with_observer,
        "sizes_after_observer_close": after_observer_close,
        "wal_checkpoint_truncate": {
            "busy": busy,
            "log_frames": log_frames,
            "checkpointed_frames": checkpointed_frames,
            "checkpoint_ms": round(ck_ms, 3),
            "integrity_check": integrity,
        },
        "sizes_after_checkpoint": after_checkpoint,
        "growth_samples": samples,
    }


def run_all(*, quick: bool = False, tmp_parent: Path | None = None) -> dict[str, Any]:
    parent = tmp_parent or (ROOT / ".runtime")
    parent.mkdir(parents=True, exist_ok=True)

    if quick:
        s1_ops, s1_readers = 20, (1, 2)
        s2_readers, s2_writers, s2_rounds = 2, 2, 10
        s3_readers, s3_reps = 2, 3
        s4_rprocs, s4_wprocs, s4_rops, s4_wrounds = 2, 1, 15, 8
        s5_cycles, s5_payload = 25, 1024
    else:
        s1_ops, s1_readers = 120, (1, 4, 8)
        s2_readers, s2_writers, s2_rounds = 4, 2, 40
        s3_readers, s3_reps = 6, 15
        s4_rprocs, s4_wprocs, s4_rops, s4_wrounds = 3, 2, 60, 25
        s5_cycles, s5_payload = 150, 4096

    started_utc = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    t_total = time.perf_counter()

    with tempfile.TemporaryDirectory(prefix="bench-contention-", dir=parent) as tmp:
        base = Path(tmp)
        s1 = bench_readonly_throughput(base, ops_per_reader=s1_ops, reader_counts=s1_readers)
        s2 = bench_reads_with_concurrent_writers(
            base, reader_threads=s2_readers, writer_threads=s2_writers, write_rounds_per_writer=s2_rounds
        )
        s3 = bench_revocation_under_active_readers(base, reader_threads=s3_readers, repetitions=s3_reps)
        s4 = bench_multiprocess_contention(
            base,
            reader_procs=s4_rprocs,
            writer_procs=s4_wprocs,
            ops_per_reader=s4_rops,
            rounds_per_writer=s4_wrounds,
        )
        s5 = bench_wal_growth_and_checkpoint(base, sustained_cycles=s5_cycles, payload_bytes=s5_payload)

    return {
        "benchmark": "TaskStore SQLite _serialized_read() (BEGIN IMMEDIATE) Contention Characterization",
        "workstream": "F",
        "profile": "quick" if quick else "standard",
        "started_utc": started_utc,
        "total_duration_seconds": round(time.perf_counter() - t_total, 3),
        "environment": {
            "platform": platform.platform(),
            "python_version": platform.python_version(),
            "sqlite_version": sqlite3.sqlite_version,
            "cpu_count": os.cpu_count(),
        },
        "scope_note": (
            "Local single-machine SQLite synthetic contention benchmark only. "
            "Not live provider, network, or OAuth SLA evidence. "
            "TaskStore revocation semantics are untouched."
        ),
        "scenarios": {
            "1_readonly_throughput": s1,
            "2_reads_with_concurrent_writers": s2,
            "3_revocation_under_active_readers": s3,
            "4_multiprocess_contention": s4,
            "5_wal_growth_and_checkpoint": s5,
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="TaskStore SQLite serialized-read contention benchmark")
    parser.add_argument("--quick", action="store_true", help="Run reduced iteration counts for fast CI/unit validation")
    parser.add_argument("--json-out", type=Path, default=None, help="Optional path to write full raw JSON report")
    parser.add_argument("--tmp-dir", type=Path, default=None, help="Parent directory for temporary SQLite files")
    parser.add_argument("--mp-worker", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)

    if args.mp_worker:
        cfg = json.loads(sys.stdin.read())
        result = _mp_worker_main(cfg)
        print(json.dumps(result))
        return 0

    report = run_all(quick=args.quick, tmp_parent=args.tmp_dir)
    rendered = json.dumps(report, indent=2)
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
