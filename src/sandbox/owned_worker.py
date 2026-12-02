"""Verified Windows process ownership for grant-gated worker launches.

Not an OS identity or filesystem sandbox. No PID-based tree killing.
"""
from __future__ import annotations

import subprocess
import sys
import time
from contextlib import nullcontext

from src.sandbox.win_job_object import IS_WINDOWS, JobObject


class CleanupUnverified(RuntimeError):
    """The control plane cannot attest that the owned process job is empty."""


_BOOTSTRAP = (
    "import os,subprocess,sys;"
    "gate=os.read(0,1);"
    "sys.exit(subprocess.Popen(sys.argv[1:],stdin=subprocess.DEVNULL,shell=False).wait()"
    " if gate==b'G' else 125)"
)


class OwnedWorker:
    def __init__(self, cmd, *, cwd, env, scope=None):
        if not IS_WINDOWS:
            raise PermissionError("Verified worker containment requires Windows Job Object")
        self.job = JobObject()
        self.proc = None
        self.assigned = False
        self.closed = False
        self.cleanup_verified = False
        try:
            if not self.job.available:
                raise PermissionError("Owned worker process job unavailable")
            with (scope or nullcontext)():
                self.proc = subprocess.Popen(
                    [sys.executable, "-I", "-S", "-c", _BOOTSTRAP, *cmd],
                    cwd=cwd, env=env, stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    text=True, encoding="utf-8", errors="replace", shell=False,
                )
                self.assigned = self.job.assign_pid(self.proc.pid)
                if not self.assigned:
                    raise PermissionError("Owned worker process assignment failed")
                self.proc.stdin.write("G")
                self.proc.stdin.flush()
                self.proc.stdin.close()
                self.proc.stdin = None
        except BaseException:
            self.close()
            raise

    def close(self):
        if self.closed:
            if not self.cleanup_verified:
                raise CleanupUnverified("Owned worker cleanup unverified")
            return
        self.closed = True
        try:
            if self.proc is None:
                self.cleanup_verified = True
            elif self.assigned:
                if not self.job.wait_empty(0):
                    self.job.terminate()
                self.cleanup_verified = self.job.wait_empty(3)
            else:
                # Only the unreleased bootstrap exists; it cannot launch a target.
                if self.proc.poll() is None:
                    self.proc.kill()
                self.proc.wait(timeout=3)
                self.cleanup_verified = self.proc.poll() is not None
            if self.proc is not None:
                self.proc.wait(timeout=3)
        except (OSError, subprocess.SubprocessError) as exc:
            self.cleanup_verified = False
            raise CleanupUnverified("Owned worker cleanup unverified") from exc
        finally:
            self.job.close()
        if not self.cleanup_verified:
            raise CleanupUnverified("Owned worker cleanup unverified")

    def communicate(self, *, timeout, running_guard):
        deadline = time.monotonic() + timeout
        while True:
            running_guard()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(self.proc.args[0], timeout)
            try:
                out, err = self.proc.communicate(timeout=min(0.15, remaining))
            except subprocess.TimeoutExpired:
                continue
            running_guard()
            return out, err

    def wait(self, *, timeout, running_guard):
        deadline = time.monotonic() + timeout
        while True:
            running_guard()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(self.proc.args[0], timeout)
            try:
                code = self.proc.wait(timeout=min(0.15, remaining))
            except subprocess.TimeoutExpired:
                continue
            running_guard()
            return code


def run_owned_worker(cmd, *, cwd, env, timeout, dispatch_scope, running_guard):
    """Return a CompletedProcess only after verified owned-job cleanup."""
    owned = OwnedWorker(cmd, cwd=cwd, env=env, scope=dispatch_scope)
    try:
        out, err = owned.communicate(timeout=timeout, running_guard=running_guard)
        return subprocess.CompletedProcess(cmd, owned.proc.returncode, out, err)
    finally:
        owned.close()
