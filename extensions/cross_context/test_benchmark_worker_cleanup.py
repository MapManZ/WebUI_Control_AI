"""Failure-path regressions for multi-process benchmark worker cleanup."""
from __future__ import annotations

from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import benchmark_contention


class _FakeStdin:
    def __init__(self, *, write_error: BaseException | None = None):
        self.write_error = write_error
        self.closed = False

    def write(self, _value: str) -> int:
        if self.write_error is not None:
            raise self.write_error
        return len(_value)

    def close(self) -> None:
        self.closed = True


class _FakeProcess:
    def __init__(
        self,
        *,
        write_error: BaseException | None = None,
        communicate_error: BaseException | None = None,
        cleanup_communicate_error: BaseException | None = None,
    ):
        self.stdin = _FakeStdin(write_error=write_error)
        self.communicate_error = communicate_error
        self.cleanup_communicate_error = cleanup_communicate_error
        self.returncode: int | None = None
        self.terminated = False
        self.killed = False
        self.communicate_calls = 0

    def poll(self):
        return self.returncode

    def terminate(self):
        self.terminated = True
        self.returncode = -15

    def wait(self, timeout=None):
        if self.returncode is None:
            raise subprocess.TimeoutExpired("fake-worker", timeout)
        return self.returncode

    def kill(self):
        self.killed = True
        self.returncode = -9

    def communicate(self, timeout=None):
        self.communicate_calls += 1
        if self.communicate_calls > 1 and self.cleanup_communicate_error is not None:
            raise self.cleanup_communicate_error
        if self.communicate_error is not None:
            raise self.communicate_error
        if self.returncode is None:
            self.returncode = 0
        return "{}", ""


class BenchmarkWorkerCleanupFailureTests(unittest.TestCase):
    def _run_benchmark_with_popen(self, popen_side_effect):
        with tempfile.TemporaryDirectory(prefix="test-bench-worker-cleanup-") as tmp:
            with patch.object(
                benchmark_contention.subprocess, "Popen", side_effect=popen_side_effect
            ):
                return benchmark_contention.bench_multiprocess_contention(
                    Path(tmp),
                    reader_procs=1,
                    writer_procs=1,
                    ops_per_reader=1,
                    rounds_per_writer=1,
                )

    def test_spawn_failure_terminates_previously_started_worker(self):
        started = _FakeProcess()
        with self.assertRaisesRegex(OSError, "spawn failed"):
            self._run_benchmark_with_popen([started, OSError("spawn failed")])

        self.assertTrue(started.stdin.closed)
        self.assertTrue(started.terminated)
        self.assertGreaterEqual(started.communicate_calls, 1)

    def test_stdin_write_failure_terminates_just_started_worker(self):
        started = _FakeProcess(write_error=BrokenPipeError("stdin closed"))
        with self.assertRaisesRegex(BrokenPipeError, "stdin closed"):
            self._run_benchmark_with_popen([started])

        self.assertTrue(started.terminated)
        self.assertGreaterEqual(started.communicate_calls, 1)

    def test_communication_failure_terminates_remaining_workers(self):
        failed = _FakeProcess(communicate_error=OSError("pipe read failed"))
        sibling = _FakeProcess()

        with self.assertRaisesRegex(OSError, "pipe read failed"):
            benchmark_contention._communicate_workers(
                [failed, sibling], timeout_seconds=0.01
            )

        self.assertTrue(failed.terminated)
        self.assertTrue(sibling.terminated)
        self.assertGreaterEqual(failed.communicate_calls, 2)
        self.assertGreaterEqual(sibling.communicate_calls, 1)

    def test_cleanup_decode_error_does_not_mask_original_worker_error(self):
        failed = _FakeProcess(
            communicate_error=OSError("primary pipe failure"),
            cleanup_communicate_error=ValueError("cleanup decode failure"),
        )
        sibling = _FakeProcess()

        with self.assertRaisesRegex(OSError, "primary pipe failure"):
            benchmark_contention._communicate_workers(
                [failed, sibling], timeout_seconds=0.01
            )

        self.assertTrue(failed.terminated)
        self.assertTrue(sibling.terminated)
        self.assertGreaterEqual(sibling.communicate_calls, 1)


if __name__ == "__main__":
    unittest.main()
