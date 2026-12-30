"""Security regressions for owned CLI/QA subprocesses and job cancellation.

Only synthetic commands and temporary directories; no live harness accounts.
"""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from src.orchestra.action_policy import ActionPolicy
from src.sandbox.owned_worker import OwnedWorker, run_owned_worker, CleanupUnverified
from src.sandbox.win_job_object import pid_alive, run_bounded
from src.state import fsm
from src.workers.cli_harness_worker import CLIHarnessWorker
from tests.e2e import Env, ScriptedWorker, good_result

SCRIPT = (
    "import json,os,pathlib,subprocess,sys,time;"
    "child=subprocess.Popen([sys.executable,'-c','import time; time.sleep(30)']);"
    "pathlib.Path(sys.argv[1]).write_text(json.dumps([os.getpid(),child.pid]));"
    "print('SYNTHETIC_BOOT',flush=True);time.sleep(30)"
)


@unittest.skipUnless(os.name == "nt", "Windows Job Object acceptance")
class OwnedProcessTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.marker = self.root / "pids.json"
        self.policy = ActionPolicy.for_runtime(self.root, "k" * 43)
        self.args = {"job_id": "SYNTHETIC"}
        self.receipt = self.policy.consume("orchestra_run_job", self.args,
            self.policy.issue("orchestra_run_job", self.args))
        self.scope = lambda: self.policy.dispatch_scope(self.receipt)
        self.running = lambda: self.policy.check_running(self.receipt)

    def _stop(self, invoke):
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(invoke)
            pids = None
            try:
                end = time.monotonic() + 10
                while time.monotonic() < end and not future.done():
                    try:
                        pids = json.loads(self.marker.read_text())
                        break
                    except (ValueError, OSError):
                        time.sleep(0.025)
            finally:
                self.policy.set_stopped(True)
            if pids is None:
                self.fail(f"Synthetic process did not start: {future.result(timeout=8)!r}")
            with self.assertRaisesRegex(PermissionError, "revoked"):
                future.result(timeout=8)
        self.assertTrue(all(not pid_alive(pid) for pid in pids), pids)

    def test_assignment_failure_never_runs_target(self):
        with patch("src.sandbox.owned_worker.JobObject.assign_pid", return_value=False):
            with self.assertRaisesRegex(PermissionError, "assignment failed"):
                OwnedWorker([sys.executable, "-c",
                    "import pathlib,sys;pathlib.Path(sys.argv[1]).write_text('started')",
                    str(self.marker)], cwd=str(self.root), env=None, scope=self.scope)
        self.assertFalse(self.marker.exists())

    def test_owned_node_worker_transport_helper_revocation(self):
        self._stop(lambda: run_owned_worker([sys.executable, "-c", SCRIPT, str(self.marker)],
            cwd=str(self.root), env=None, timeout=25, dispatch_scope=self.scope,
            running_guard=self.running))

    def test_guarded_qa_process_revocation(self):
        self._stop(lambda: run_bounded([sys.executable, "-c", SCRIPT, str(self.marker)],
            cwd=str(self.root), timeout=25, dispatch_scope=self.scope, running_guard=self.running))

    def test_actual_cli_worker_revocation(self):
        worker = CLIHarnessWorker("hermes")
        probe = {"available": True, "executable": sys.executable,
                 "version": "", "is_cmd_wrapper": False}
        def fixture_launch(cmd, **kwargs):
            self.assertEqual(cmd[0], sys.executable)
            return OwnedWorker([sys.executable, "-c", SCRIPT, str(self.marker)], **kwargs)

        with patch("src.workers.cli_harness_worker.probe_harness", return_value=probe) as discovery, \
                patch("src.workers.cli_harness_worker._read_hermes_configured_model", return_value="upstage/solar-mini4:free"), patch("src.workers.cli_harness_worker.OwnedWorker", side_effect=fixture_launch):
            self._stop(lambda: worker.start(
                {"job_id": "SYNTHETIC", "goal": "synthetic test",
                 "allowed_write_paths": [], "timeout_seconds": 25,
                 "wait_for_startup_output": True, "startup_timeout_seconds": 8},
                str(self.root / "sandbox"), "attempt-synthetic",
                execution_log_dir=str(self.root / "evidence"),
                dispatch_guard=lambda: self.policy.check_current(self.receipt),
                dispatch_scope=self.scope, running_guard=self.running))
            self.assertIs(discovery.call_args.kwargs["live"], False)


class SupervisorRevocationTests(unittest.TestCase):
    def setUp(self):
        self.env = Env()
        self.addCleanup(self.env.cleanup)
        self.policy = ActionPolicy.for_runtime(self.env.sup.runtime_root, "k" * 43)

    def _guards(self, job):
        args = {"job_id": job}
        receipt = self.policy.consume("orchestra_run_job", args,
            self.policy.issue("orchestra_run_job", args))
        return dict(dispatch_guard=lambda: self.policy.check_current(receipt),
                    dispatch_scope=lambda: self.policy.dispatch_scope(receipt),
                    running_guard=lambda: self.policy.check_running(receipt),
                    running_scope=lambda: self.policy.running_scope(receipt))

    def test_stop_before_qa_denies_process(self):
        self.env.job("STOP-QA")
        sup = self.env.sup
        original = sup._hook

        def hook(name, **ctx):
            if name == "before_qa":
                self.policy.set_stopped(True)
            return original(name, **ctx)

        with patch.object(sup, "_hook", side_effect=hook), patch.object(sup.qa, "run_checks") as qa:
            outcome = sup.run_job_attempt("STOP-QA", ScriptedWorker(good_result), **self._guards("STOP-QA"))
        qa.assert_not_called()
        self.assertEqual(outcome.final_state, fsm.BLOCKED)
        self.assertEqual(outcome.failure_class, "POLICY_BLOCK")

    def test_stop_before_acceptance_does_not_publish_accepted(self):
        self.env.job("STOP-GATE")
        sup = self.env.sup
        original = sup._hook

        def hook(name, **ctx):
            if name == "before_gate":
                self.policy.set_stopped(True)
            return original(name, **ctx)

        with patch.object(sup, "_hook", side_effect=hook):
            outcome = sup.run_job_attempt("STOP-GATE", ScriptedWorker(good_result), **self._guards("STOP-GATE"))
        self.assertEqual(outcome.final_state, fsm.BLOCKED)

    def test_cancel_request_is_scoped_to_job_lease(self):
        self.env.job("CANCEL-ONE", batch="B1")
        self.env.job("OTHER-JOB", batch="B2", project="other")
        sup = self.env.sup
        original = sup._hook

        def hook(name, **ctx):
            if name == "after_preflight":
                with self.assertRaisesRegex(fsm.FSMError, "verified process cleanup"):
                    sup.cancel_job("CANCEL-ONE")
            return original(name, **ctx)

        with patch.object(sup, "_hook", side_effect=hook):
            worker = ScriptedWorker(good_result)
            with patch.object(worker, "start", wraps=worker.start) as start:
                outcome = sup.run_job_attempt("CANCEL-ONE", worker, **self._guards("CANCEL-ONE"))
                start.assert_not_called()
        self.assertEqual(outcome.final_state, fsm.BLOCKED)
        self.assertEqual(sup.fsm.state("OTHER-JOB"), fsm.QUEUED)
        self.assertTrue(any(e["event_type"] == "CANCELLATION_REQUESTED"
                            for e in sup.db.audit_events("CANCEL-ONE")))

    def test_cleanup_unverified_pauses_for_reconciliation(self):
        self.env.job("UNVERIFIED")
        sup = self.env.sup
        worker = ScriptedWorker()
        with patch.object(worker, "start", side_effect=CleanupUnverified("fixture")):
            outcome = sup.run_job_attempt("UNVERIFIED", worker, **self._guards("UNVERIFIED"))
        self.assertEqual(outcome.final_state, fsm.PAUSED_NEEDS_RECONCILIATION)
        self.assertEqual(outcome.failure_class, "AMBIGUOUS")
        from src.state.reconciler import Reconciler
        with self.assertRaisesRegex(fsm.GuardError, "cleanup unverified"):
            Reconciler(sup.db, sup.fsm).resolve("UNVERIFIED", "requeue")
        with self.assertRaisesRegex(fsm.GuardError, "cleanup unverified"):
            sup.fsm.transition("UNVERIFIED", fsm.QUEUED)
        self.assertEqual(sup.fsm.state("UNVERIFIED"), fsm.PAUSED_NEEDS_RECONCILIATION)
