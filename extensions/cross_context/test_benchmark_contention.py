"""Deterministic smoke, WAL-observer, revocation-interleaving, and percentile tests
for benchmark_contention.py (Workstream F).
"""
from __future__ import annotations

from contextlib import contextmanager
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest

import benchmark_contention
from task_store import TaskError, TaskStore

ROOT = Path(__file__).resolve().parent


class ContentionBenchmarkTests(unittest.TestCase):
    def test_quick_profile_runs_all_five_scenarios_cleanly(self):
        runtime_dir = ROOT / ".runtime"
        runtime_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="test-bench-f-", dir=runtime_dir) as tmp:
            out_file = Path(tmp) / "report.json"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "benchmark_contention.py"),
                    "--quick",
                    "--tmp-dir",
                    tmp,
                    "--json-out",
                    str(out_file),
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=90,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue(out_file.is_file())
            report = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(report["workstream"], "F")
            self.assertEqual(report["profile"], "quick")
            self.assertIn("sqlite_version", report["environment"])

            sc = report["scenarios"]
            # 1) Read-only throughput
            s1 = sc["1_readonly_throughput"]
            self.assertEqual(len(s1["runs"]), 2)
            for run in s1["runs"]:
                self.assertEqual(run["error_count"], 0, run)
                self.assertGreater(run["throughput_ops_per_sec"], 0.0)
                self.assertEqual(run["read_task_latency"]["method"], "nearest_rank")
                self.assertGreater(run["read_task_latency"]["count"], 0)
                self.assertGreater(run["list_pending_latency"]["count"], 0)

            # 2) Read latency with concurrent writers
            s2 = sc["2_reads_with_concurrent_writers"]
            self.assertEqual(s2["error_count"], 0, s2)
            self.assertEqual(s2["completed_write_cycles"], 20)
            self.assertGreater(s2["total_reads"], 0)

            # 3) Revocation latency under active readers — zero post-revocation leaks
            s3 = sc["3_revocation_under_active_readers"]
            self.assertEqual(s3["unexpected_error_count"], 0, s3)
            self.assertEqual(s3["post_revoke_leaks"], 0, s3)
            self.assertGreater(s3["post_revoke_rejected_reads"], 0)
            self.assertEqual(s3["revocation_latency"]["count"], 3)
            self.assertEqual(s3["revocation_latency"]["method"], "nearest_rank")
            self.assertIn("pre_revoke_linearized_returned_after_revoke", s3)

            # 4) Multi-process contention & busy_timeout probe
            s4 = sc["4_multiprocess_contention"]
            self.assertEqual(s4["other_error_count"], 0, s4)
            self.assertEqual(s4["lock_timeout_errors"], 0, s4)
            self.assertEqual(s4["reader_latency"]["count"], 30)
            self.assertEqual(s4["writer_cycle_3op_latency"]["count"], 8)
            probe = s4["busy_timeout_probe"]
            self.assertTrue(probe["short_lock_hold_wait_succeeded"])
            self.assertTrue(probe["exceeded_busy_timeout_raised_operational_error"])

            # 5) WAL growth with active observer MUST observe non-zero WAL bytes before checkpoint
            s5 = sc["5_wal_growth_and_checkpoint"]
            self.assertGreater(
                s5["sampled_peak_wal_bytes_with_active_observer"],
                0,
                "Expected non-zero sampled WAL bytes while read-only observer snapshot is held",
            )
            self.assertGreater(s5["sizes_after_load_with_observer"]["wal_bytes"], 0)
            ck = s5["wal_checkpoint_truncate"]
            self.assertEqual(ck["busy"], 0)
            self.assertEqual(ck["integrity_check"], "ok")
            self.assertEqual(s5["sizes_after_checkpoint"]["wal_bytes"], 0)

    def test_blocked_reader_released_after_revocation_is_rejected_not_pre_revocation(self):
        """Deterministic interleaving test (Gatekeeper Finding 2):
        A reader that starts BEFORE revocation commits, blocks behind revocation's
        BEGIN IMMEDIATE lock, and resumes after revocation commits MUST fail closed
        with TaskError('enrollment_revoked') — never counted as pre-revocation success.
        """
        runtime_dir = ROOT / ".runtime"
        runtime_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="test-bench-rev-", dir=runtime_dir) as tmp:
            db_path = Path(tmp) / "rev_interleave.sqlite3"
            store = TaskStore(db_path)
            pair = benchmark_contention._enroll_pair(store, "bench.parent", "bench.child", label="rev-test")
            task = store.submit_task("bench.parent", "bench.child", "secret", "k1", **pair["auth_a"])

            revoker = TaskStore(db_path)
            reader = TaskStore(db_path)
            revoke_holding_lock = threading.Event()
            allow_revoke_commit = threading.Event()
            reader_attempting_begin = threading.Event()
            reader_acquired_begin = threading.Event()
            reader_done = threading.Event()
            timestamps = {}
            outcome = {}

            orig_event = revoker._enrollment_event

            def paused_event(*args, **kwargs):
                orig_event(*args, **kwargs)
                revoke_holding_lock.set()
                self.assertTrue(allow_revoke_commit.wait(timeout=5))
                timestamps["revoke_commit_released"] = time.perf_counter()

            revoker._enrollment_event = paused_event

            orig_reader_read = reader._read

            class _BeginProbeConnection:
                def __init__(self, inner):
                    self._inner = inner

                def execute(self, sql, *args, **kwargs):
                    if isinstance(sql, str) and sql.strip().upper() == "BEGIN IMMEDIATE":
                        timestamps["reader_begin_attempt"] = time.perf_counter()
                        reader_attempting_begin.set()
                        res = self._inner.execute(sql, *args, **kwargs)
                        timestamps["reader_begin_acquired"] = time.perf_counter()
                        reader_acquired_begin.set()
                        return res
                    return self._inner.execute(sql, *args, **kwargs)

                def __getattr__(self, name):
                    return getattr(self._inner, name)

            @contextmanager
            def instrumented_reader_read():
                with orig_reader_read() as db:
                    yield _BeginProbeConnection(db)

            reader._read = instrumented_reader_read

            def run_revoke():
                revoker.revoke_pair_enrollment(pair["enrollment_id"], reason="deterministic_check")
                timestamps["revoke_completed"] = time.perf_counter()

            def run_reader():
                timestamps["reader_started"] = time.perf_counter()
                try:
                    reader.read_task("bench.parent", task["task_id"], **pair["auth_a"])
                    outcome["result"] = ("ok", None)
                except TaskError as exc:
                    outcome["result"] = ("err", exc.code)
                finally:
                    timestamps["reader_completed"] = time.perf_counter()
                    reader_done.set()

            t_rev = threading.Thread(target=run_revoke, daemon=True)
            t_read = threading.Thread(target=run_reader, daemon=True)
            t_rev.start()
            self.assertTrue(revoke_holding_lock.wait(timeout=5))
            t_read.start()
            # Prove the reader actually reached SQLite's BEGIN IMMEDIATE boundary.
            self.assertTrue(reader_attempting_begin.wait(timeout=5))
            # Reader must remain blocked inside BEGIN IMMEDIATE while revocation holds the write lock.
            self.assertFalse(reader_acquired_begin.wait(timeout=0.15))
            self.assertFalse(reader_done.is_set())

            allow_revoke_commit.set()
            t_rev.join(timeout=5)
            t_read.join(timeout=5)

            self.assertTrue(reader_acquired_begin.is_set())
            self.assertLess(timestamps["reader_begin_attempt"], timestamps["revoke_commit_released"])
            self.assertGreaterEqual(timestamps["reader_begin_acquired"], timestamps["revoke_commit_released"])
            self.assertEqual(outcome["result"], ("err", "enrollment_revoked"))

        # Classifier unit check: even if started < revoke_completed, linearizing >= revoke_completed is a LEAK.
        is_leak, ret_after = benchmark_contention._classify_successful_read(
            started_mono=10.0, linearized_mono=12.5, completed_mono=12.6, revoke_completed_mono=12.0
        )
        self.assertTrue(is_leak)
        self.assertFalse(ret_after)

        # Read linearized strictly before revocation but scheduled to return after is NOT a leak,
        # and is explicitly tracked in completed_after_revoke_return.
        is_leak2, ret_after2 = benchmark_contention._classify_successful_read(
            started_mono=10.0, linearized_mono=11.5, completed_mono=12.5, revoke_completed_mono=12.0
        )
        self.assertFalse(is_leak2)
        self.assertTrue(ret_after2)

    def test_worker_timeout_terminates_all_started_processes(self):
        class FakeProcess:
            def __init__(self, *, timeout_first=False, ignore_terminate=False):
                self.timeout_first = timeout_first
                self.ignore_terminate = ignore_terminate
                self.terminated = False
                self.killed = False
                self.returncode = None

            def poll(self):
                return self.returncode

            def communicate(self, timeout=None):
                if self.timeout_first and not self.terminated:
                    raise subprocess.TimeoutExpired("fake-worker", timeout)
                return "", ""

            def terminate(self):
                self.terminated = True
                if not self.ignore_terminate:
                    self.returncode = -15

            def wait(self, timeout=None):
                if self.returncode is None:
                    raise subprocess.TimeoutExpired("fake-worker", timeout)
                return self.returncode

            def kill(self):
                self.killed = True
                self.returncode = -9

        timed_out = FakeProcess(timeout_first=True)
        stubborn_peer = FakeProcess(ignore_terminate=True)
        with self.assertRaises(subprocess.TimeoutExpired):
            benchmark_contention._communicate_workers(
                [timed_out, stubborn_peer], timeout_seconds=0.01
            )

        self.assertTrue(timed_out.terminated)
        self.assertTrue(stubborn_peer.terminated)
        self.assertTrue(stubborn_peer.killed)
        self.assertEqual(timed_out.returncode, -15)
        self.assertEqual(stubborn_peer.returncode, -9)

    def test_percentiles_nearest_rank_convention(self):
        empty = benchmark_contention._percentiles([])
        self.assertEqual(empty["count"], 0)
        self.assertEqual(empty["method"], "nearest_rank")

        # For n=10 sorted [1..10], nearest-rank ceil(p * 10):
        # p50 -> 5th element (5.0), p95 -> 10th element (10.0), p99 -> 10th element (10.0)
        stats = benchmark_contention._percentiles([10.0, 2.0, 4.0, 8.0, 6.0, 1.0, 3.0, 5.0, 7.0, 9.0])
        self.assertEqual(stats["method"], "nearest_rank")
        self.assertEqual(stats["count"], 10)
        self.assertEqual(stats["p50_ms"], 5.0)
        self.assertEqual(stats["p95_ms"], 10.0)
        self.assertEqual(stats["p99_ms"], 10.0)
        self.assertEqual(stats["max_ms"], 10.0)


if __name__ == "__main__":
    unittest.main()
