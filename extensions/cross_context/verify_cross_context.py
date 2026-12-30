"""Reproducible release tests; independent of the caller's working directory."""
from __future__ import annotations

from pathlib import Path
import os
import tempfile
import py_compile
import sys
import unittest


ROOT = Path(__file__).resolve().parent

TEST_MODULES = (
    "test_task_store",
    "test_pair_enrollment",
    "test_cross_context_mcp",
    "test_jwt_verifier",
    "test_cross_context_http",
    "test_production_startup",
    "test_orchestra_proxy_bridge",
    "test_signed_http",
)

SOURCE_FILES = (
    "task_store.py",
    "enroll_pair.py",
    "cross_context_mcp.py",
    "cross_context_http.py",
    "make_proxy_config.py",
    "benchmark_http_protocol.py",
    "test_support_http_fixture.py",
    "test_production_startup.py",
)


def main() -> int:
    # Do not depend on the host TEMP drive; keep test files in ignored runtime.
    tmp = ROOT / ".runtime" / "tmp"
    tmp.mkdir(parents=True, exist_ok=True)
    os.environ.update(TEMP=str(tmp), TMP=str(tmp), TMPDIR=str(tmp))
    tempfile.tempdir = str(tmp)
    for filename in SOURCE_FILES:
        py_compile.compile(str(ROOT / filename), doraise=True)
    suite = unittest.defaultTestLoader.loadTestsFromNames(TEST_MODULES)
    outcome = unittest.TextTestRunner(verbosity=1).run(suite)
    print(
        f"Release tests: {outcome.testsRun} total; "
        f"{len(outcome.failures)} failures; {len(outcome.errors)} errors."
    )
    return 0 if outcome.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
