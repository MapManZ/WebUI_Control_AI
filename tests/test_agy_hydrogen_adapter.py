"""Unit tests for the Antigravity (AGY) Hydrogen worker adapter and model policy."""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from src.cli.doctor import ensure_healthy_tempdir, print_doctor_report, run_doctor
from src.cli.main import main as cli_main
from src.orchestra.supervisor import ContractRejected, Supervisor
from src.workers.base import (
    STATUS_BLOCKED_TOOL_UNAVAILABLE,
    STATUS_COMPLETED,
    STATUS_FAILED,
    STATUS_TIMEOUT,
)
from src.workers.cli_harness_worker import (
    ARGON_BLOCK_MESSAGE,
    CLIHarnessWorker,
    normalize_model_name,
    validate_model_policy,
)
from tests.e2e import make_junction, rmtree_retry


def _fake_agy_probe(executable: str = r"C:\fake\agy.exe") -> dict:
    return {
        "name": "antigravity",
        "available": True,
        "version": "agy 1.0.0",
        "executable": executable,
        "is_cmd_wrapper": False,
        "error": None,
        "optional": False,
    }


class TestAGYHydrogenAdapter(unittest.TestCase):
    """Tests for AGY CLI argv construction, policy enforcement, and error handling."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.sandbox = Path(self.temp_dir.name)

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_hydrogen_alias_and_exact_agy_argv(self) -> None:
        worker = CLIHarnessWorker(harness_name="antigravity")
        contract = {
            "job_id": "job-agy-1",
            "goal": "Implement feature X",
            "model": "gemini-4-hydrogen",
            "timeout_seconds": 120,
        }

        mock_proc = MagicMock()
        mock_proc.pid = 4242
        mock_proc.returncode = 0
        mock_proc.communicate.return_value = ("ok", "")

        with patch("src.workers.cli_harness_worker.probe_harness", return_value=_fake_agy_probe()), \
             patch("src.workers.cli_harness_worker.subprocess.Popen", return_value=mock_proc) as mock_popen:
            res = worker.start(contract, str(self.sandbox), "att-agy-1")

        self.assertEqual(res.status, STATUS_COMPLETED)
        self.assertEqual(res.exit_code, 0)
        mock_popen.assert_called_once()
        cmd = mock_popen.call_args.args[0]
        kwargs = mock_popen.call_args.kwargs

        self.assertEqual(
            cmd,
            [
                r"C:\fake\agy.exe",
                "--model",
                "gemini-4-hydrogen-medium",
                "--sandbox",
                "--settings",
                json.dumps({"permissions": {"allow": []}}),
                "--print-timeout",
                "120s",
                "--print=Implement feature X",
            ],
        )
        self.assertFalse(kwargs.get("shell"))
        self.assertNotIn("--dangerously-skip-permissions", cmd)
        self.assertNotIn("-e", cmd)
        self.assertNotIn("eval", cmd)

    def test_concrete_hydrogen_medium_id_accepted_and_preserved(self) -> None:
        self.assertEqual(normalize_model_name("gemini 4 hydrogen"), "gemini-4-hydrogen")
        self.assertEqual(normalize_model_name("gemini-4-hydrogen-medium"), "gemini-4-hydrogen")

        allowed, resolved, err = validate_model_policy("gemini-4-hydrogen-medium", role="worker")
        self.assertTrue(allowed)
        self.assertEqual(resolved, "gemini-4-hydrogen")
        self.assertIsNone(err)

        worker = CLIHarnessWorker(harness_name="antigravity")
        contract = {
            "job_id": "job-agy-2",
            "goal": "Check concrete id",
            "model": "gemini-4-hydrogen-medium",
            "timeout_seconds": 45,
        }

        mock_proc = MagicMock()
        mock_proc.pid = 4243
        mock_proc.returncode = 0
        mock_proc.communicate.return_value = ("done", "")

        with patch("src.workers.cli_harness_worker.probe_harness", return_value=_fake_agy_probe()), \
             patch("src.workers.cli_harness_worker.subprocess.Popen", return_value=mock_proc) as mock_popen:
            res = worker.start(contract, str(self.sandbox), "att-agy-2")

        self.assertEqual(res.status, STATUS_COMPLETED)
        cmd = mock_popen.call_args.args[0]
        self.assertEqual(
            cmd,
            [
                r"C:\fake\agy.exe",
                "--model",
                "gemini-4-hydrogen-medium",
                "--sandbox",
                "--settings",
                json.dumps({"permissions": {"allow": []}}),
                "--print-timeout",
                "45s",
                "--print=Check concrete id",
            ],
        )

    def test_invalid_unknown_concrete_model_rejected_by_policy(self) -> None:
        for bad_model in ("gemini-4-hydrogen-ultra", "unknown-concrete-id", "gpt-99-bogus"):
            allowed, resolved, err = validate_model_policy(bad_model, role="worker")
            self.assertFalse(allowed, f"Expected {bad_model} to be rejected")
            self.assertEqual(resolved, bad_model)
            self.assertIsNotNone(err)

        worker = CLIHarnessWorker(harness_name="antigravity")
        contract = {
            "job_id": "job-agy-bad-model",
            "goal": "Should not run",
            "model": "gemini-4-hydrogen-invalid",
        }
        with patch("src.workers.cli_harness_worker.subprocess.Popen") as mock_popen:
            res = worker.start(contract, str(self.sandbox), "att-agy-bad")

        self.assertEqual(res.status, STATUS_BLOCKED_TOOL_UNAVAILABLE)
        self.assertEqual(res.exit_code, 1)
        self.assertTrue(res.metadata.get("policy_blocked"))
        mock_popen.assert_not_called()

    def test_argon_blocked_for_coding_worker(self) -> None:
        allowed, resolved, err = validate_model_policy("gemini-4-argon", role="worker")
        self.assertFalse(allowed)
        self.assertEqual(resolved, "gemini-4-argon")
        self.assertEqual(err, ARGON_BLOCK_MESSAGE)

        worker = CLIHarnessWorker(harness_name="antigravity")
        # Even if caller attempts to spoof role="reviewer" without _trusted_reviewer_adapter, it must be blocked.
        contract = {
            "job_id": "job-agy-argon",
            "goal": "Write production code",
            "model": "gemini-4-argon",
            "role": "reviewer",
        }
        with patch("src.workers.cli_harness_worker.subprocess.Popen") as mock_popen:
            res = worker.start(contract, str(self.sandbox), "att-agy-argon")

        self.assertEqual(res.status, STATUS_BLOCKED_TOOL_UNAVAILABLE)
        self.assertEqual(res.exit_code, 1)
        self.assertTrue(res.metadata.get("policy_blocked"))
        self.assertIn("Argon", res.stderr)
        mock_popen.assert_not_called()

    def test_nonzero_exit_returns_failed(self) -> None:
        worker = CLIHarnessWorker(harness_name="antigravity")
        contract = {
            "job_id": "job-agy-fail",
            "goal": "Failing task",
            "model": "gemini-4-hydrogen",
        }

        mock_proc = MagicMock()
        mock_proc.pid = 5150
        mock_proc.returncode = 2
        mock_proc.communicate.return_value = ("partial out", "cli error")

        with patch("src.workers.cli_harness_worker.probe_harness", return_value=_fake_agy_probe()), \
             patch("src.workers.cli_harness_worker.subprocess.Popen", return_value=mock_proc):
            res = worker.start(contract, str(self.sandbox), "att-agy-fail")

        self.assertEqual(res.status, STATUS_FAILED)
        self.assertEqual(res.exit_code, 2)
        self.assertEqual(res.stdout, "partial out")
        self.assertEqual(res.stderr, "cli error")

    def test_timeout_kills_process_and_returns_timeout(self) -> None:
        worker = CLIHarnessWorker(harness_name="antigravity")
        contract = {
            "job_id": "job-agy-timeout",
            "goal": "Slow task",
            "model": "gemini-4-hydrogen",
            "timeout_seconds": 15,
        }

        mock_proc = MagicMock()
        mock_proc.pid = 6160
        mock_proc.communicate.side_effect = [
            subprocess.TimeoutExpired(cmd="agy", timeout=15),
            ("", "timed out"),
        ]

        with patch("src.workers.cli_harness_worker.probe_harness", return_value=_fake_agy_probe()), \
             patch("src.workers.cli_harness_worker.subprocess.Popen", return_value=mock_proc), \
             patch("src.workers.cli_harness_worker.kill_process_tree") as mock_kill:
            res = worker.start(contract, str(self.sandbox), "att-agy-timeout")

        self.assertEqual(res.status, STATUS_TIMEOUT)
        self.assertEqual(res.exit_code, 124)
        mock_kill.assert_called_once_with(6160)

    def test_allowed_write_paths_sets_settings_allow_only_write_file(self) -> None:
        worker = CLIHarnessWorker(harness_name="antigravity")
        contract = {
            "job_id": "job-agy-awp",
            "goal": "Write result",
            "model": "gemini-4-hydrogen",
            "allowed_write_paths": ["result.txt"],
        }

        mock_proc = MagicMock()
        mock_proc.pid = 7170
        mock_proc.returncode = 0
        mock_proc.communicate.return_value = ("ok", "")

        with patch("src.workers.cli_harness_worker.probe_harness", return_value=_fake_agy_probe()), \
             patch("src.workers.cli_harness_worker.subprocess.Popen", return_value=mock_proc) as mock_popen:
            res = worker.start(contract, str(self.sandbox), "att-agy-awp")

        self.assertEqual(res.status, STATUS_COMPLETED)
        cmd = mock_popen.call_args.args[0]
        settings_idx = cmd.index("--settings")
        settings = json.loads(cmd[settings_idx + 1])
        self.assertEqual(settings, {"permissions": {"allow": ["write_file(result.txt)"]}})

    def test_exit_zero_empty_stdout_with_jetski_permission_denied_returns_failed(self) -> None:
        worker = CLIHarnessWorker(harness_name="antigravity")
        contract = {
            "job_id": "job-agy-perm",
            "goal": "Write result",
            "model": "gemini-4-hydrogen",
        }

        mock_proc = MagicMock()
        mock_proc.pid = 7171
        mock_proc.returncode = 0
        mock_proc.communicate.return_value = ("", "jetski permission auto-denied")

        with patch("src.workers.cli_harness_worker.probe_harness", return_value=_fake_agy_probe()), \
             patch("src.workers.cli_harness_worker.subprocess.Popen", return_value=mock_proc):
            res = worker.start(contract, str(self.sandbox), "att-agy-perm")

        self.assertEqual(res.status, STATUS_FAILED)
        self.assertEqual(res.exit_code, 0)
        self.assertEqual(res.stdout, "")
        self.assertEqual(res.stderr, "jetski permission auto-denied")

    def test_structured_json_denial_with_exit_zero_fails_closed(self) -> None:
        worker = CLIHarnessWorker(harness_name="antigravity")
        contract = {
            "job_id": "job-agy-json-deny",
            "goal": "Write result",
            "model": "gemini-4-hydrogen",
        }
        payload = json.dumps(
            {
                "status": "FAILED",
                "denied_actions": ["write_file(result.txt)"],
                "permission_denials": ["required the \"write_file\" permission"],
                "errors": ["Write blocked by sandbox policy"],
            }
        )
        mock_proc = MagicMock()
        mock_proc.pid = 7172
        mock_proc.returncode = 0
        mock_proc.communicate.return_value = (payload, "")

        with patch("src.workers.cli_harness_worker.probe_harness", return_value=_fake_agy_probe()), \
             patch("src.workers.cli_harness_worker.subprocess.Popen", return_value=mock_proc):
            res = worker.start(contract, str(self.sandbox), "att-agy-json-deny")

        self.assertEqual(res.status, STATUS_FAILED)
        self.assertEqual(res.exit_code, 0)
        self.assertIn("write_file(result.txt)", res.metadata.get("denied_actions", []))
        self.assertFalse(res.metadata.get("model_selection_verified"))

    def test_nonempty_stdout_with_denied_action_fails_closed(self) -> None:
        worker = CLIHarnessWorker(harness_name="antigravity")
        contract = {
            "job_id": "job-agy-nonempty-deny",
            "goal": "Edit result",
            "model": "gemini-4-hydrogen",
        }
        for out_text, err_text in (
            ("I tried to write the file.", 'Tool required the "write_file" permission'),
            ('Partial output\nrequired the "edit_file" permission', ""),
            ("Done?", "jetski: no output produced"),
            ("Attempted action", "tool execution denied"),
        ):
            mock_proc = MagicMock()
            mock_proc.pid = 7173
            mock_proc.returncode = 0
            mock_proc.communicate.return_value = (out_text, err_text)

            with patch("src.workers.cli_harness_worker.probe_harness", return_value=_fake_agy_probe()), \
                 patch("src.workers.cli_harness_worker.subprocess.Popen", return_value=mock_proc):
                res = worker.start(contract, str(self.sandbox), "att-agy-nonempty-deny")

            self.assertEqual(res.status, STATUS_FAILED)
            self.assertEqual(res.exit_code, 0)
            self.assertTrue(len(res.metadata.get("denied_actions", [])) >= 1)

        # Also fail closed on empty stdout with no file changes even if stderr is empty
        mock_proc_empty = MagicMock()
        mock_proc_empty.pid = 7174
        mock_proc_empty.returncode = 0
        mock_proc_empty.communicate.return_value = ("   ", "")
        with patch("src.workers.cli_harness_worker.probe_harness", return_value=_fake_agy_probe()), \
             patch("src.workers.cli_harness_worker.subprocess.Popen", return_value=mock_proc_empty):
            res_empty = worker.start(contract, str(self.sandbox), "att-agy-empty")
        self.assertEqual(res_empty.status, STATUS_FAILED)
        self.assertEqual(res_empty.exit_code, 0)

    def test_missing_or_unsupported_model_and_unavailable_cli(self) -> None:
        worker = CLIHarnessWorker(harness_name="antigravity")

        # Empty/missing model string and unsupported harness model rejected before Popen
        for bad_model in ("", "   ", "claude-sonnet-5.5", "gemini-4-hydrogen-bogus"):
            with patch("src.workers.cli_harness_worker.subprocess.Popen") as mock_popen:
                res = worker.start(
                    {"job_id": "job-agy-missing-model", "goal": "Run task", "model": bad_model},
                    str(self.sandbox),
                    "att-missing-model",
                )
            self.assertEqual(res.status, STATUS_BLOCKED_TOOL_UNAVAILABLE)
            self.assertEqual(res.exit_code, 1)
            self.assertFalse(res.metadata.get("model_selection_verified"))
            mock_popen.assert_not_called()

        # Unavailable CLI probe returns STATUS_BLOCKED_TOOL_UNAVAILABLE (127)
        unavail_probe = {
            "name": "antigravity",
            "available": False,
            "version": "",
            "executable": r"C:\missing\agy.exe",
            "error": "Binary not found",
            "optional": False,
        }
        with patch("src.workers.cli_harness_worker.probe_harness", return_value=unavail_probe), \
             patch("src.workers.cli_harness_worker.subprocess.Popen") as mock_popen:
            res_unavail = worker.start(
                {"job_id": "job-agy-no-cli", "goal": "Run task", "model": "gemini-4-hydrogen"},
                str(self.sandbox),
                "att-no-cli",
            )
        self.assertEqual(res_unavail.status, STATUS_BLOCKED_TOOL_UNAVAILABLE)
        self.assertEqual(res_unavail.exit_code, 127)
        self.assertEqual(res_unavail.metadata.get("model_requested"), "gemini-4-hydrogen")
        self.assertEqual(res_unavail.metadata.get("model_provider_id"), "gemini-4-hydrogen-medium")
        self.assertFalse(res_unavail.metadata.get("model_selection_verified"))
        mock_popen.assert_not_called()

    def test_permission_grants_exact_file_vs_glob_traversal_symlink_fail_closed(self) -> None:
        worker = CLIHarnessWorker(harness_name="antigravity")
        mock_proc = MagicMock()
        mock_proc.pid = 7180
        mock_proc.returncode = 0
        mock_proc.communicate.return_value = ("ok", "")

        # Nested exact relative path works
        with patch("src.workers.cli_harness_worker.probe_harness", return_value=_fake_agy_probe()), \
             patch("src.workers.cli_harness_worker.subprocess.Popen", return_value=mock_proc) as mock_popen:
            res_ok = worker.start(
                {
                    "job_id": "job-agy-nested-file",
                    "goal": "Write nested output",
                    "model": "gemini-4-hydrogen",
                    "allowed_write_paths": ["sub/out.txt"],
                },
                str(self.sandbox),
                "att-nested-ok",
            )
        self.assertEqual(res_ok.status, STATUS_COMPLETED)
        cmd = mock_popen.call_args.args[0]
        settings = json.loads(cmd[cmd.index("--settings") + 1])
        self.assertEqual(settings, {"permissions": {"allow": ["write_file(sub/out.txt)"]}})

        # Bad grant shapes must fail closed BEFORE spawning agy.exe
        bad_grants = [
            ["*.txt"],
            ["src/**"],
            ["src/[a].txt"],
            ["dir/"],
            ["dir\\"],
            ["../escape.txt"],
            [r"C:\temp\evil.txt"],
            ["//server/share/evil.txt"],
            ["a.txt:ads"],
            ["a(1).txt"],
            ["a{1}.txt"],
            [""],
        ]
        for awp in bad_grants:
            with patch("src.workers.cli_harness_worker.probe_harness", return_value=_fake_agy_probe()), \
                 patch("src.workers.cli_harness_worker.subprocess.Popen") as mock_bad_popen:
                res_bad = worker.start(
                    {
                        "job_id": "job-agy-bad-grant",
                        "goal": "Should not run",
                        "model": "gemini-4-hydrogen",
                        "allowed_write_paths": awp,
                    },
                    str(self.sandbox),
                    "att-bad-grant",
                )
            self.assertEqual(res_bad.status, STATUS_FAILED, f"Expected fail closed for {awp!r}")
            self.assertEqual(res_bad.exit_code, 1)
            self.assertTrue(res_bad.metadata.get("permission_grant_rejected"))
            mock_bad_popen.assert_not_called()

        # Symlink / NTFS junction inside sandbox must also fail closed BEFORE spawning agy.exe
        outside_dir = tempfile.TemporaryDirectory()
        try:
            link_path = self.sandbox / "linked_dir"
            if make_junction(str(link_path), outside_dir.name):
                try:
                    with patch("src.workers.cli_harness_worker.probe_harness", return_value=_fake_agy_probe()), \
                         patch("src.workers.cli_harness_worker.subprocess.Popen") as mock_link_popen:
                        res_link = worker.start(
                            {
                                "job_id": "job-agy-link-grant",
                                "goal": "Should not follow junction",
                                "model": "gemini-4-hydrogen",
                                "allowed_write_paths": ["linked_dir/out.txt"],
                            },
                            str(self.sandbox),
                            "att-link-grant",
                        )
                    self.assertEqual(res_link.status, STATUS_FAILED)
                    self.assertEqual(res_link.exit_code, 1)
                    self.assertTrue(res_link.metadata.get("permission_grant_rejected"))
                    mock_link_popen.assert_not_called()
                finally:
                    rmtree_retry(str(link_path))
        finally:
            outside_dir.cleanup()

    def test_timeout_tree_kill_and_metadata_fields(self) -> None:
        worker = CLIHarnessWorker(harness_name="antigravity")
        contract = {
            "job_id": "job-agy-timeout-meta",
            "goal": "Long task",
            "model": "gemini-4-hydrogen-high",
            "timeout_seconds": 12,
        }
        mock_proc = MagicMock()
        mock_proc.pid = 8282
        mock_proc.communicate.side_effect = [
            subprocess.TimeoutExpired(cmd="agy", timeout=12),
            ("", "timed out"),
        ]
        with patch("src.workers.cli_harness_worker.probe_harness", return_value=_fake_agy_probe()), \
             patch("src.workers.cli_harness_worker.subprocess.Popen", return_value=mock_proc), \
             patch("src.workers.cli_harness_worker.kill_process_tree") as mock_kill:
            res = worker.start(contract, str(self.sandbox), "att-agy-timeout-meta")

        self.assertEqual(res.status, STATUS_TIMEOUT)
        self.assertEqual(res.exit_code, 124)
        mock_kill.assert_called_once_with(8282)
        self.assertEqual(res.metadata.get("model_requested"), "gemini-4-hydrogen-high")
        self.assertEqual(res.metadata.get("model_resolved"), "gemini-4-hydrogen")
        self.assertEqual(res.metadata.get("model_provider_id"), "gemini-4-hydrogen-high")
        self.assertIs(res.metadata.get("model_selection_verified"), False)
        self.assertEqual(res.metadata.get("cli_version"), "agy 1.0.0")

    def test_requested_vs_effective_model_metadata_and_mismatch_blocked(self) -> None:
        worker = CLIHarnessWorker(harness_name="antigravity")
        cases = [
            ("gemini-4-hydrogen", "gemini-4-hydrogen", "gemini-4-hydrogen-medium"),
            ("gemini-4-hydrogen-medium", "gemini-4-hydrogen", "gemini-4-hydrogen-medium"),
            ("gemini-4-hydrogen-high", "gemini-4-hydrogen", "gemini-4-hydrogen-high"),
            ("gemini-3.8-flash-high", "gemini-3.8-flash", "gemini-3.8-flash-high"),
            ("gemini-3.8-flash-medium", "gemini-3.8-flash", "gemini-3.8-flash-medium"),
        ]
        for req, exp_res, exp_prov in cases:
            mock_proc = MagicMock()
            mock_proc.pid = 9001
            mock_proc.returncode = 0
            mock_proc.communicate.return_value = ("ok", "")

            with patch("src.workers.cli_harness_worker.probe_harness", return_value=_fake_agy_probe()), \
                 patch("src.workers.cli_harness_worker.subprocess.Popen", return_value=mock_proc) as mock_popen:
                res = worker.start(
                    {"job_id": f"job-meta-{req}", "goal": "Check model", "model": req},
                    str(self.sandbox),
                    f"att-{req}",
                )
            self.assertEqual(res.status, STATUS_COMPLETED)
            cmd = mock_popen.call_args.args[0]
            self.assertEqual(cmd[cmd.index("--model") + 1], exp_prov)
            self.assertEqual(res.metadata.get("model_requested"), req)
            self.assertEqual(res.metadata.get("model_resolved"), exp_res)
            self.assertEqual(res.metadata.get("model_provider_id"), exp_prov)
            self.assertIs(res.metadata.get("model_selection_verified"), False)
            self.assertEqual(res.metadata.get("cli_version"), "agy 1.0.0")

            # Structured JSON output confirming exact active model sets model_selection_verified=True
            mock_proc_json = MagicMock()
            mock_proc_json.pid = 9003
            mock_proc_json.returncode = 0
            mock_proc_json.communicate.return_value = (
                json.dumps({"status": "SUCCESS", "model": exp_prov, "response": "done"}),
                "",
            )
            with patch("src.workers.cli_harness_worker.probe_harness", return_value=_fake_agy_probe()), \
                 patch("src.workers.cli_harness_worker.subprocess.Popen", return_value=mock_proc_json):
                res_json = worker.start(
                    {"job_id": f"job-meta-json-{req}", "goal": "Check model JSON", "model": req},
                    str(self.sandbox),
                    f"att-json-{req}",
                )
            self.assertEqual(res_json.status, STATUS_COMPLETED)
            self.assertIs(res_json.metadata.get("model_selection_verified"), True)

        # If structured JSON output reports a silently downgraded model, fail closed
        mock_proc_swap = MagicMock()
        mock_proc_swap.pid = 9002
        mock_proc_swap.returncode = 0
        mock_proc_swap.communicate.return_value = (
            json.dumps({"status": "SUCCESS", "model": "gemini-3.8-flash-medium"}),
            "",
        )
        with patch("src.workers.cli_harness_worker.probe_harness", return_value=_fake_agy_probe()), \
             patch("src.workers.cli_harness_worker.subprocess.Popen", return_value=mock_proc_swap):
            res_swap = worker.start(
                {"job_id": "job-silent-swap", "goal": "Check swap", "model": "gemini-4-hydrogen"},
                str(self.sandbox),
                "att-swap",
            )
        self.assertEqual(res_swap.status, STATUS_FAILED)
        self.assertIs(res_swap.metadata.get("model_selection_verified"), False)

    def test_malformed_print_or_empty_goal_rejected_before_spawn(self) -> None:
        worker = CLIHarnessWorker(harness_name="antigravity")
        for bad_goal in ("", "   ", None, 123, "bad\x00goal"):
            with patch("src.workers.cli_harness_worker.probe_harness", return_value=_fake_agy_probe()), \
                 patch("src.workers.cli_harness_worker.subprocess.Popen") as mock_popen:
                res = worker.start(
                    {"job_id": "job-bad-goal", "goal": bad_goal, "model": "gemini-4-hydrogen"},
                    str(self.sandbox),
                    "att-bad-goal",
                )
            self.assertEqual(res.status, STATUS_FAILED)
            self.assertEqual(res.exit_code, 1)
            mock_popen.assert_not_called()

    def test_runtime_model_override_mismatch_and_supervisor_cli_seal_blocked(self) -> None:
        worker = CLIHarnessWorker(harness_name="antigravity")

        # 1. Worker rejects runtime kwargs["model"] differing from contract["model"] (canonical or variant)
        for c_model, kw_model in (
            ("gemini-4-hydrogen", "gemini-3.8-flash"),
            ("gemini-4-hydrogen-medium", "gemini-4-hydrogen-high"),
            ("gemini-4-hydrogen", "gemini-4-hydrogen-high"),
        ):
            with patch("src.workers.cli_harness_worker.probe_harness", return_value=_fake_agy_probe()), \
                 patch("src.workers.cli_harness_worker.subprocess.Popen") as mock_popen:
                res = worker.start(
                    {"job_id": "job-override-1", "goal": "Sealed task", "model": c_model},
                    str(self.sandbox),
                    "att-override-1",
                    model=kw_model,
                )
            self.assertEqual(res.status, STATUS_FAILED)
            self.assertEqual(res.exit_code, 1)
            self.assertTrue(res.metadata.get("model_override_rejected"))
            mock_popen.assert_not_called()

        # 2. Supervisor.validate_contract + worker_result.json safe metadata + CLI --model conflict check
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "ws"
            ws.mkdir()
            sup = Supervisor(ws, runtime_root=ws / ".rt")
            try:
                base_contract = {
                    "schema_version": "1.0.0",
                    "plan_id": "P",
                    "phase_id": "PH",
                    "batch_id": "B-MOD",
                    "batch_ordinal": 1,
                    "project_id": "PR",
                    "workspace_root_ref": ".",
                    "goal": "Create result sk-secret-1234567890abcdef",
                    "allowed_write_paths": ["result.txt"],
                    "forbidden_write_roots": [],
                    "acceptance_checks": ['python -c "import pathlib; assert pathlib.Path(\'result.txt\').exists()"'],
                    "timeout_seconds": 30,
                }
                with self.assertRaises(ContractRejected):
                    sup.submit_contract({**base_contract, "job_id": "J-ARGON-BAD", "model": "gemini-4-argon"})
                with self.assertRaises(ContractRejected):
                    sup.submit_contract({**base_contract, "job_id": "J-UNK-BAD", "model": "nonexistent-model"})

                good_contract = {**base_contract, "job_id": "J-HYD-SEALED", "model": "gemini-4-hydrogen"}
                sup.submit_contract(good_contract)
                sup.approve_contract("J-HYD-SEALED", "qa-lead")

                mock_proc = MagicMock()
                mock_proc.pid = 9191
                mock_proc.returncode = 0

                def _fake_popen(cmd, **kw):
                    Path(kw["cwd"], "result.txt").write_text("ok", encoding="utf-8")
                    return mock_proc

                mock_proc.communicate.return_value = (
                    json.dumps({"status": "SUCCESS", "model": "gemini-4-hydrogen-medium", "response": "ok"}),
                    "",
                )

                with patch("src.workers.cli_harness_worker.probe_harness", return_value=_fake_agy_probe()), \
                     patch("src.workers.cli_harness_worker.subprocess.Popen", side_effect=_fake_popen):
                    out = sup.run_job_attempt("J-HYD-SEALED", CLIHarnessWorker(harness_name="antigravity"))
                self.assertTrue(out.accepted)
                wr_path = ws / ".rt" / "evidence" / "J-HYD-SEALED" / "attempt-1" / "worker_result.json"
                wr_raw = wr_path.read_text(encoding="utf-8")
                wr_json = json.loads(wr_raw)
                self.assertNotIn("sk-secret-1234567890abcdef", wr_raw)
                self.assertNotIn("Create result", wr_raw)
                self.assertNotIn("command", wr_json["metadata"])
                self.assertEqual(wr_json["metadata"]["model_requested"], "gemini-4-hydrogen")
                self.assertEqual(wr_json["metadata"]["model_resolved"], "gemini-4-hydrogen")
                self.assertEqual(wr_json["metadata"]["model_provider_id"], "gemini-4-hydrogen-medium")
                self.assertIs(wr_json["metadata"]["model_selection_verified"], True)
                self.assertEqual(wr_json["metadata"]["cli_version"], "agy 1.0.0")
            finally:
                sup.close()

            # CLI run-job --model mismatch fails closed and does not mutate approved contract
            rc_bad = cli_main([
                "--runtime",
                str(ws / ".rt"),
                "run-job",
                "--job",
                "J-HYD-SEALED",
                "--worker",
                "antigravity",
                "--model",
                "gemini-3.8-flash",
            ])
            self.assertEqual(rc_bad, 1)

    def test_broken_system_temp_fallback_to_runtime_tmp(self) -> None:
        blocker_file = self.sandbox / "not_a_dir_blocker.txt"
        blocker_file.write_text("blocker", encoding="utf-8")
        broken_temp = str(blocker_file / "missing_G_Temp_1392")
        old_temp = os.environ.get("TEMP")
        old_tmp = os.environ.get("TMP")
        old_tempdir = tempfile.tempdir
        try:
            with tempfile.TemporaryDirectory() as fake_repo:
                fake_root = Path(fake_repo)
                with patch.dict(os.environ, {"TEMP": broken_temp, "TMP": broken_temp}):
                    tempfile.tempdir = None
                    info = ensure_healthy_tempdir(fake_root, apply_env=True)
                    expected_fb = str((fake_root / ".runtime" / "tmp").resolve())
                    self.assertTrue(info["ok"])
                    self.assertFalse(info["system_temp_ok"])
                    self.assertTrue(info["fallback_used"])
                    self.assertEqual(info["effective_temp"], expected_fb)
                    self.assertEqual(os.environ.get("TEMP"), expected_fb)
                    self.assertEqual(os.environ.get("TMP"), expected_fb)
                    self.assertEqual(tempfile.tempdir, expected_fb)

            # Doctor reports temp_directory health and prints fallback warning cleanly when TEMP is broken
            with patch.dict(os.environ, {"TEMP": broken_temp, "TMP": broken_temp}):
                tempfile.tempdir = None
                report = run_doctor(Path(__file__).resolve().parents[1])
                self.assertIn("temp_directory", report)
                self.assertTrue(report["temp_directory"]["ok"])
                self.assertTrue(report["temp_directory"]["fallback_used"])
                print_doctor_report(report)

            # CLIHarnessWorker falls back to <repo>/.runtime/tmp and passes healthy TEMP/TMP in subprocess env
            worker = CLIHarnessWorker(harness_name="antigravity")
            mock_proc = MagicMock()
            mock_proc.pid = 9292
            mock_proc.returncode = 0
            mock_proc.communicate.return_value = ("ok", "")

            repo_sandbox = Path(__file__).resolve().parents[1] / ".runtime" / "sandboxes" / "test_tmp_fallback_sb"
            repo_sandbox.mkdir(parents=True, exist_ok=True)
            try:
                with patch.dict(os.environ, {"TEMP": broken_temp, "TMP": broken_temp}), \
                     patch("src.workers.cli_harness_worker.probe_harness", return_value=_fake_agy_probe()), \
                     patch("src.workers.cli_harness_worker.subprocess.Popen", return_value=mock_proc) as mock_popen:
                    tempfile.tempdir = None
                    res = worker.start(
                        {"job_id": "job-agy-tmp", "goal": "Verify temp env", "model": "gemini-4-hydrogen"},
                        str(repo_sandbox),
                        "att-tmp",
                    )
                self.assertEqual(res.status, STATUS_COMPLETED)
                sub_env = mock_popen.call_args.kwargs["env"]
                expected_repo_tmp = str((Path(__file__).resolve().parents[1] / ".runtime" / "tmp").resolve())
                self.assertEqual(sub_env["TEMP"], expected_repo_tmp)
                self.assertEqual(sub_env["TMP"], expected_repo_tmp)
                self.assertTrue(Path(sub_env["TEMP"]).is_dir())
            finally:
                rmtree_retry(str(repo_sandbox))
        finally:
            tempfile.tempdir = old_tempdir
            if old_temp is None:
                os.environ.pop("TEMP", None)
            else:
                os.environ["TEMP"] = old_temp
            if old_tmp is None:
                os.environ.pop("TMP", None)
            else:
                os.environ["TMP"] = old_tmp

    def test_adversarial_hardening_regressions(self) -> None:
        # 1. Untrusted contract cannot bypass argon ban via allow_argon_override or role="reviewer"
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "ws"
            ws.mkdir()
            sup = Supervisor(ws, runtime_root=ws / ".rt")
            try:
                bad_contract = {
                    "job_id": "J-ARGON-BYPASS",
                    "schema_version": "1.0.0",
                    "plan_id": "P",
                    "phase_id": "PH",
                    "batch_id": "B",
                    "batch_ordinal": 1,
                    "project_id": "PR",
                    "workspace_root_ref": ".",
                    "goal": "Do work",
                    "allowed_write_paths": ["result.txt"],
                    "forbidden_write_roots": [],
                    "acceptance_checks": ['python -c "assert True"'],
                    "timeout_seconds": 30,
                    "model": "gemini-4-argon",
                    "allow_argon_override": True,
                    "role": "reviewer",
                }
                with self.assertRaises(ContractRejected):
                    sup.submit_contract(bad_contract)

                # CLI --model "" and --contract --model mismatch must fail before mutating/submitting
                c_file = Path(td) / "sealed_contract.json"
                c_file.write_text(
                    json.dumps({**bad_contract, "job_id": "J-CLI-SEAL", "model": "gemini-4-hydrogen"}),
                    encoding="utf-8",
                )
                rc_empty = cli_main([
                    "--runtime", str(ws / ".rt"),
                    "run-job", "--job", "J-CLI-SEAL", "--model", "",
                ])
                self.assertEqual(rc_empty, 1)
                rc_conflict = cli_main([
                    "--runtime", str(ws / ".rt"),
                    "run-job", "--job", "J-CLI-SEAL", "--contract", str(c_file), "--model", "gemini-3.8-flash",
                ])
                self.assertEqual(rc_conflict, 1)
                self.assertIsNone(sup.db.get_contract_row("J-CLI-SEAL"))

                # Direct worker metadata redacts --print=<prompt> body and preserves literal {sandbox} in goal
                mp_cmd = MagicMock()
                mp_cmd.pid = 9300
                mp_cmd.returncode = 0
                mp_cmd.communicate.return_value = (json.dumps({"status": "SUCCESS", "response": "ok"}), "")
                with patch("src.workers.cli_harness_worker.probe_harness", return_value=_fake_agy_probe()), \
                     patch("src.workers.cli_harness_worker.subprocess.Popen", return_value=mp_cmd) as mock_popen_tpl:
                    res_cmd = CLIHarnessWorker(harness_name="antigravity").start(
                        {"job_id": "job-cmd-redact", "goal": "TopSecretGoalBody {sandbox}", "model": "gemini-4-hydrogen"},
                        str(self.sandbox),
                        "att-cmd-redact",
                    )
                self.assertIn("--print=[REDACTED_PROMPT]", res_cmd.metadata.get("command", []))
                self.assertNotIn("TopSecretGoalBody", json.dumps(res_cmd.metadata))
                self.assertIn("--print=TopSecretGoalBody {sandbox}", mock_popen_tpl.call_args.args[0])

                # CLI --contract with mismatched job_id fails closed before submitting
                rc_job_mismatch = cli_main([
                    "--runtime", str(ws / ".rt"),
                    "run-job", "--job", "J-DIFFERENT-JOB", "--contract", str(c_file),
                ])
                self.assertEqual(rc_job_mismatch, 1)
                self.assertIsNone(sup.db.get_contract_row("J-CLI-SEAL"))

                # Worker exception message in worker_result.json must be secret-redacted
                sup.submit_contract({**bad_contract, "job_id": "J-REDACT-EXC", "model": "gemini-4-hydrogen"})
                sup.approve_contract("J-REDACT-EXC", "qa-lead")
                boom_worker = MagicMock()
                boom_worker.start.side_effect = RuntimeError("boom token sk-topsecret1234567890abcdef")
                out = sup.run_job_attempt("J-REDACT-EXC", boom_worker)
                self.assertFalse(out.accepted)
                wr_raw = (ws / ".rt" / "evidence" / "J-REDACT-EXC" / "attempt-1" / "worker_result.json").read_text(
                    encoding="utf-8"
                )
                self.assertNotIn("sk-topsecret1234567890abcdef", wr_raw)
            finally:
                sup.close()

        # 2. Explicit disabled concrete variant must NOT silently downgrade to -medium
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "harnesses.json"
            cfg_path.write_text(
                json.dumps({
                    "harnesses": {
                        "antigravity": {
                            "executable": "agy.exe",
                            "supported_models": ["gemini-4-hydrogen", "gemini-4-hydrogen-medium"],
                            "model_id_map": {
                                "gemini-4-hydrogen": "gemini-4-hydrogen-medium",
                                "gemini-4-hydrogen-medium": "gemini-4-hydrogen-medium",
                            },
                        }
                    }
                }),
                encoding="utf-8",
            )
            custom_worker = CLIHarnessWorker(harness_name="antigravity", config_path=cfg_path)
            with patch("src.workers.cli_harness_worker.probe_harness", return_value=_fake_agy_probe()), \
                 patch("src.workers.cli_harness_worker.subprocess.Popen") as mock_popen:
                res_no_downgrade = custom_worker.start(
                    {"job_id": "job-no-down", "goal": "Test", "model": "gemini-4-hydrogen-high"},
                    str(self.sandbox),
                    "att-no-down",
                )
            self.assertNotEqual(res_no_downgrade.status, STATUS_COMPLETED)
            self.assertEqual(res_no_downgrade.metadata.get("model_provider_id"), "gemini-4-hydrogen-high")
            mock_popen.assert_not_called()

        # 3 & 4. Path grant whitespace/dir/dot-segment/forbidden_write_roots + empty [] scope check + harness mismatch
        worker = CLIHarnessWorker(harness_name="antigravity")
        (self.sandbox / "sub").mkdir(exist_ok=True)
        for bad_entry, f_roots in (
            ("result.txt ", []),
            (" result.txt", []),
            ("sub", []),
            ("sub/.", []),
            ("secret/out.txt", ["secret"]),
        ):
            with patch("src.workers.cli_harness_worker.probe_harness", return_value=_fake_agy_probe()), \
                 patch("src.workers.cli_harness_worker.subprocess.Popen") as mock_popen:
                res_bad_awp = worker.start(
                    {
                        "job_id": "job-bad-awp",
                        "goal": "Test",
                        "model": "gemini-4-hydrogen",
                        "allowed_write_paths": [bad_entry],
                        "forbidden_write_roots": f_roots,
                    },
                    str(self.sandbox),
                    "att-bad-awp",
                )
            self.assertEqual(res_bad_awp.status, STATUS_FAILED)
            self.assertTrue(res_bad_awp.metadata.get("permission_grant_rejected"))
            mock_popen.assert_not_called()

        # Empty allowed_write_paths=[] blocks file creation in sandbox
        mock_proc_write = MagicMock()
        mock_proc_write.pid = 9301
        mock_proc_write.returncode = 0
        mock_proc_write.communicate.return_value = (json.dumps({"status": "SUCCESS", "response": "ok"}), "")

        def _write_unwanted(cmd, **kw):
            Path(kw["cwd"], "unexpected.txt").write_text("oops", encoding="utf-8")
            return mock_proc_write

        with patch("src.workers.cli_harness_worker.probe_harness", return_value=_fake_agy_probe()), \
             patch("src.workers.cli_harness_worker.subprocess.Popen", side_effect=_write_unwanted):
            res_empty_awp = worker.start(
                {"job_id": "job-empty-awp", "goal": "No writes allowed", "model": "gemini-4-hydrogen", "allowed_write_paths": []},
                str(self.sandbox),
                "att-empty-awp",
            )
        self.assertEqual(res_empty_awp.status, STATUS_FAILED)
        self.assertTrue(res_empty_awp.metadata.get("scope_violation"))

        # Harness hijack rejected pre-spawn
        with patch("src.workers.cli_harness_worker.probe_harness", return_value=_fake_agy_probe()), \
             patch("src.workers.cli_harness_worker.subprocess.Popen") as mock_popen:
            res_h = worker.start(
                {"job_id": "job-hijack", "goal": "Test", "model": "gemini-4-hydrogen", "harness_name": "opencode"},
                str(self.sandbox),
                "att-hijack",
            )
        self.assertEqual(res_h.status, STATUS_FAILED)
        self.assertTrue(res_h.metadata.get("harness_mismatch"))
        mock_popen.assert_not_called()

        # 5. Soft failure edge cases: empty/statusless JSON, malformed JSON, CANCELED status, preamble+malformed JSON, bare model mismatch
        for stdout_payload, expect_denied in (
            ("{}", False),
            (json.dumps({"conversation_id": "c1"}), False),
            ("{broken json", False),
            (json.dumps({"status": "CANCELED"}), False),
            (json.dumps({"status": "SUCCESS", "response": ""}), False),
            ('Init...\n{"status": "FAILED"', False),
            ("Starting...\n" + json.dumps({"status": "SUCCESS", "denied_actions": ["edit_file"]}), True),
            ('Agent aborted: required the "command" permission', True),
        ):
            mp = MagicMock()
            mp.pid = 9302
            mp.returncode = 0
            mp.communicate.return_value = (stdout_payload, "")
            with patch("src.workers.cli_harness_worker.probe_harness", return_value=_fake_agy_probe()), \
                 patch("src.workers.cli_harness_worker.subprocess.Popen", return_value=mp):
                r_soft = worker.start(
                    {"job_id": "job-soft-edge", "goal": "Check", "model": "gemini-4-hydrogen"},
                    str(self.sandbox),
                    "att-soft-edge",
                )
            self.assertEqual(r_soft.status, STATUS_FAILED, msg=f"payload={stdout_payload!r}")
            if expect_denied:
                self.assertTrue(r_soft.metadata.get("denied_actions"), msg=f"payload={stdout_payload!r}")

        # Bare canonical model in JSON must NOT confirm a concrete -high tier
        mp_tier = MagicMock()
        mp_tier.pid = 9303
        mp_tier.returncode = 0
        mp_tier.communicate.return_value = (
            json.dumps({"status": "SUCCESS", "model": "gemini-4-hydrogen", "response": "ok"}),
            "",
        )
        with patch("src.workers.cli_harness_worker.probe_harness", return_value=_fake_agy_probe()), \
             patch("src.workers.cli_harness_worker.subprocess.Popen", return_value=mp_tier):
            r_tier = worker.start(
                {"job_id": "job-tier-strict", "goal": "Check tier", "model": "gemini-4-hydrogen-high"},
                str(self.sandbox),
                "att-tier-strict",
            )
        self.assertEqual(r_tier.status, STATUS_FAILED)
        self.assertIs(r_tier.metadata.get("model_selection_verified"), False)

        # 7. Real NTFS junction at <repo>/.runtime/tmp (and .runtime) must fail closed without mocking _is_reparse_or_link
        blocker_f = self.sandbox / "tmp_blocker_junc.txt"
        blocker_f.write_text("blocker", encoding="utf-8")
        bad_sys_tmp = str(blocker_f / "missing_temp")
        for junction_target_rel in (".runtime/tmp", ".runtime"):
            fake_root = self.sandbox / f"junc_repo_{junction_target_rel.replace('/', '_').strip('.')}"
            outside_target = self.sandbox / f"junc_outside_{junction_target_rel.replace('/', '_').strip('.')}"
            fake_root.mkdir(parents=True, exist_ok=True)
            outside_target.mkdir(parents=True, exist_ok=True)
            junc_path = fake_root / junction_target_rel
            junc_path.parent.mkdir(parents=True, exist_ok=True)
            if not make_junction(junc_path, outside_target):
                junc_path.symlink_to(outside_target, target_is_directory=True)
            try:
                with patch.dict(os.environ, {"TMPDIR": bad_sys_tmp, "TEMP": bad_sys_tmp, "TMP": bad_sys_tmp}):
                    info = ensure_healthy_tempdir(fake_root, apply_env=False)
                self.assertFalse(info["ok"], msg=f"Expected failure for junction at {junction_target_rel}")
                self.assertFalse(info["fallback_ok"], msg=f"Expected fallback_ok=False for {junction_target_rel}")
                self.assertIn("junction", (info.get("error") or "").lower())
            finally:
                if junc_path.exists():
                    try:
                        os.rmdir(junc_path)
                    except OSError:
                        rmtree_retry(str(junc_path))



if __name__ == "__main__":
    unittest.main()
