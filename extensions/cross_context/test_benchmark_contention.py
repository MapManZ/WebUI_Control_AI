"""Deterministic smoke and invariant tests for benchmark_contention.py (Workstream F)."""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import benchmark_contention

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

            # 4) Multi-process contention & busy_timeout probe
            s4 = sc["4_multiprocess_contention"]
            self.assertEqual(s4["other_error_count"], 0, s4)
            self.assertEqual(s4["lock_timeout_errors"], 0, s4)
            self.assertEqual(s4["reader_latency"]["count"], 30)
            self.assertEqual(s4["writer_cycle_3op_latency"]["count"], 8)
            probe = s4["busy_timeout_probe"]
            self.assertTrue(probe["short_lock_hold_wait_succeeded"])
            self.assertTrue(probe["exceeded_busy_timeout_raised_operational_error"])

            # 5) WAL growth and checkpoint
            s5 = sc["5_wal_growth_and_checkpoint"]
            ck = s5["wal_checkpoint_truncate"]
            self.assertEqual(ck["busy"], 0)
            self.assertEqual(ck["integrity_check"], "ok")
            self.assertEqual(s5["sizes_after_checkpoint"]["wal_bytes"], 0)

    def test_percentiles_helper_handles_empty_and_ordered_values(self):
        self.assertEqual(benchmark_contention._percentiles([])["count"], 0)
        stats = benchmark_contention._percentiles([10.0, 2.0, 4.0, 8.0, 6.0])
        self.assertEqual(stats["count"], 5)
        self.assertEqual(stats["p50_ms"], 6.0)
        self.assertEqual(stats["max_ms"], 10.0)


if __name__ == "__main__":
    unittest.main()
