"""Real Windows NTFS DACL & Secret-File Hardening Tests (Tier 2 P0-E).

Verifies `src/sandbox/secret_file_acl.py` and its integration with
`extensions/cross_context/enroll_pair.py` (`--write-binding-file`).
"""
from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parent.parent
CC_DIR = REPO_ROOT / "extensions" / "cross_context"
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(CC_DIR) not in sys.path:
    sys.path.insert(0, str(CC_DIR))

from src.sandbox.secret_file_acl import (
    SecretFileACLError,
    _system32_exe,
    get_current_windows_sid,
    harden_owner_only_acl,
    read_secret_file_verified,
    validate_owner_only_sddl,
    verify_owner_only_acl,
    write_secret_file_owner_only,
)
import enroll_pair


class SecretFileACLTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="test-p0e-acl-")
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name).resolve()

    def test_01_write_secret_file_enforces_and_verifies_owner_only_acl(self):
        target = self.tmp / "nested" / "session.binding"
        secret_value = "s3cr3t_binding_token_0123456789abcdef"
        info = write_secret_file_owner_only(target, secret_value)
        if os.name == "nt":
            self.assertEqual(info["platform"], "windows")
            self.assertEqual(info["owner_sid"], get_current_windows_sid())
            self.assertIn("D:P", info["sddl"])
        else:
            self.assertEqual(info["platform"], "posix")

        verified = verify_owner_only_acl(target)
        self.assertEqual(verified["platform"], info["platform"])
        self.assertEqual(read_secret_file_verified(target), secret_value)

    def test_02_unhardened_inherited_acl_and_extra_principal_rejected(self):
        plain = self.tmp / "plain_inherited.binding"
        plain.write_text("leaked-if-accepted\n", encoding="utf-8")

        if os.name == "nt":
            # Default Windows file inherits parent ACEs (missing P flag / includes non-owner SIDs)
            with self.assertRaises(SecretFileACLError):
                verify_owner_only_acl(plain)
            with self.assertRaises(SecretFileACLError):
                read_secret_file_verified(plain)

            # Harden it -> passes
            harden_owner_only_acl(plain)
            self.assertEqual(read_secret_file_verified(plain), "leaked-if-accepted")

            # Tamper: grant BUILTIN\Users (*S-1-5-32-545) read access -> MUST fail closed
            icacls = _system32_exe("icacls.exe")
            proc = subprocess.run(
                [icacls, str(plain), "/grant", "*S-1-5-32-545:(R)", "/c"],
                capture_output=True,
                text=True,
                check=False,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
            with self.assertRaisesRegex(SecretFileACLError, "non-owner principal"):
                verify_owner_only_acl(plain)
            with self.assertRaises(SecretFileACLError):
                read_secret_file_verified(plain)

            # Explicit SYSTEM (*S-1-5-18) + OWNER RIGHTS (*S-1-3-4) ACEs (Windows Temp DefaultDacl)
            # are dynamically stripped by harden_owner_only_acl()
            proc_sy = subprocess.run(
                [icacls, str(plain), "/grant", "*S-1-5-18:(F)", "*S-1-3-4:(F)", "/c"],
                capture_output=True,
                text=True,
                check=False,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            self.assertEqual(proc_sy.returncode, 0, proc_sy.stderr or proc_sy.stdout)
            with self.assertRaisesRegex(SecretFileACLError, "non-owner principal"):
                verify_owner_only_acl(plain)
            harden_owner_only_acl(plain)
            self.assertEqual(read_secret_file_verified(plain), "leaked-if-accepted")
        else:
            os.chmod(plain, 0o644)
            with self.assertRaises(SecretFileACLError):
                verify_owner_only_acl(plain)
            harden_owner_only_acl(plain)
            self.assertEqual(read_secret_file_verified(plain), "leaked-if-accepted")

    def test_03_sddl_parser_rejects_unprotected_non_owner_empty_and_malformed(self):
        owner = "S-1-5-21-111111-222222-333333-1001"
        # Valid owner-only protected DACL
        validate_owner_only_sddl(f"D:PAI(A;;FA;;;{owner})", owner)
        # Valid owner-only + explicit deny ACE
        validate_owner_only_sddl(f"D:P(D;;FA;;;WD)(A;;FA;;;{owner})", owner)

        # Missing P flag (inheritance enabled)
        with self.assertRaisesRegex(SecretFileACLError, "not protected"):
            validate_owner_only_sddl(f"D:AI(A;;FA;;;{owner})", owner)

        # Extra Allow ACE for Everyone (WD), Authenticated Users (AU), BUILTIN\Users (BU), LA (for non-500 user)
        for bad_sid in ("WD", "AU", "BU", "BA", "LA", "S-1-5-32-545", "S-1-5-18"):
            with self.assertRaisesRegex(SecretFileACLError, "non-owner principal"):
                validate_owner_only_sddl(
                    f"D:P(A;;FA;;;{owner})(A;;FR;;;{bad_sid})", owner
                )

        # RID-500 local administrator SID maps to Microsoft SDDL constant 'LA' (e.g. GitHub windows-latest)
        admin_sid = "S-1-5-21-1326781838-1725453237-3268527573-500"
        validate_owner_only_sddl("D:PAI(A;;FA;;;LA)", admin_sid)
        with self.assertRaisesRegex(SecretFileACLError, "non-owner principal"):
            validate_owner_only_sddl("D:PAI(A;;FA;;;LA)(A;;FR;;;BU)", admin_sid)
        # Non-500 user must NEVER accept 'LA'
        with self.assertRaisesRegex(SecretFileACLError, "non-owner principal"):
            validate_owner_only_sddl("D:PAI(A;;FA;;;LA)", owner)

        # Missing DACL / empty ACEs / malformed ACE
        with self.assertRaises(SecretFileACLError):
            validate_owner_only_sddl("O:SYG:SY", owner)
        with self.assertRaises(SecretFileACLError):
            validate_owner_only_sddl("D:P", owner)
        with self.assertRaises(SecretFileACLError):
            validate_owner_only_sddl("D:P(A;;FA)", owner)

    def test_04_exclusive_create_hardlink_and_fail_closed_cleanup(self):
        target = self.tmp / "exclusive.binding"
        write_secret_file_owner_only(target, "first-secret")

        # 1) Refuses to overwrite existing file
        with self.assertRaises(SecretFileACLError):
            write_secret_file_owner_only(target, "second-secret")
        self.assertEqual(read_secret_file_verified(target), "first-secret")

        # 2) Refuses hard-linked secret file (st_nlink > 1)
        hardlink = self.tmp / "hardlink.binding"
        os.link(target, hardlink)
        try:
            with self.assertRaisesRegex(SecretFileACLError, "Hard-linked"):
                verify_owner_only_acl(target)
            with self.assertRaisesRegex(SecretFileACLError, "Hard-linked"):
                read_secret_file_verified(hardlink)
        finally:
            hardlink.unlink(missing_ok=True)

        # 3) Fail-closed cleanup: if handle ACL validation fails, zero file is left behind
        doomed = self.tmp / "doomed.binding"
        with patch(
            "src.sandbox.secret_file_acl.validate_owner_only_sddl",
            side_effect=SecretFileACLError("simulated handle acl failure"),
        ):
            with self.assertRaisesRegex(SecretFileACLError, "simulated handle acl failure"):
                write_secret_file_owner_only(doomed, "must-never-be-written")
        self.assertFalse(doomed.exists(), "Unhardened secret file must be deleted on close on failure")

    def test_05_enroll_pair_write_binding_file_enforces_owner_only_acl(self):
        db_path = self.tmp / "enroll_acl.sqlite3"
        binding_file = self.tmp / "side_a.binding"

        buf_create = io.StringIO()
        with contextlib.redirect_stdout(buf_create):
            rc1 = enroll_pair.main(
                [
                    "create",
                    "--db",
                    str(db_path),
                    "--endpoint-a",
                    "chat.parent",
                    "--principal-a",
                    "local:chat.parent",
                    "--endpoint-b",
                    "chat.child",
                    "--principal-b",
                    "local:chat.child",
                ]
            )
        self.assertEqual(rc1, 0)
        created = json.loads(buf_create.getvalue())

        buf_confirm = io.StringIO()
        with patch.object(sys, "stdin", io.StringIO(created["challenge_a"] + "\n")), \
                contextlib.redirect_stdout(buf_confirm):
            rc2 = enroll_pair.main(
                [
                    "confirm",
                    "--db",
                    str(db_path),
                    "--enrollment-id",
                    created["enrollment_id"],
                    "--endpoint",
                    "chat.parent",
                    "--principal",
                    "local:chat.parent",
                    "--challenge-stdin",
                    "--write-binding-file",
                    str(binding_file),
                ]
            )
        self.assertEqual(rc2, 0)
        confirmed = json.loads(buf_confirm.getvalue())
        self.assertNotIn("session_binding", confirmed)

        # Verify the written binding file has a real owner-only OS ACL
        acl_info = verify_owner_only_acl(binding_file)
        if os.name == "nt":
            self.assertEqual(acl_info["owner_sid"], get_current_windows_sid())
        secret_on_disk = read_secret_file_verified(binding_file)
        self.assertGreaterEqual(len(secret_on_disk), 32)

    def test_06_write_never_truncates_existing_file_junction_or_substituted_path(self):
        """Deterministic TOCTOU / anti-truncation regression (Gatekeeper Finding):
        1) Existing target file is never truncated when exclusive create fails.
        2) NTFS junction parent is rejected without touching victim directory.
        3) While write_secret_file_owner_only holds its single exclusive handle,
           an attacker attempting to replace/truncate the path cannot swap or
           corrupt the target object.
        """
        victim = self.tmp / "victim.txt"
        victim.write_text("IMPORTANT_VICTIM_DATA", encoding="utf-8")

        # 1) Must fail closed and NEVER truncate victim
        with self.assertRaises(SecretFileACLError):
            write_secret_file_owner_only(victim, "overwrite-attempt")
        self.assertEqual(victim.read_text(encoding="utf-8"), "IMPORTANT_VICTIM_DATA")

        # 2) NTFS directory junction (requires no admin rights on Windows) rejected
        if os.name == "nt":
            real_dir = self.tmp / "real_target_dir"
            real_dir.mkdir()
            victim_in_dir = real_dir / "secret.binding"
            victim_in_dir.write_text("DO_NOT_TRUNCATE", encoding="utf-8")
            junction_dir = self.tmp / "junction_parent"
            mk = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(junction_dir), str(real_dir)],
                capture_output=True,
                text=True,
                check=False,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            self.assertEqual(mk.returncode, 0, mk.stderr or mk.stdout)
            self.addCleanup(lambda: os.rmdir(junction_dir) if junction_dir.exists() else None)

            with self.assertRaisesRegex(SecretFileACLError, "junction"):
                write_secret_file_owner_only(junction_dir / "secret.binding", "pwned")
            self.assertEqual(victim_in_dir.read_text(encoding="utf-8"), "DO_NOT_TRUNCATE")

        # 3) Mid-write substitution hook: attacker cannot swap or open the path while
        #    the exclusive single handle is open.
        target = self.tmp / "single_handle.binding"
        attacker_blocked = []

        def _try_substitute(p: Path) -> None:
            if os.name == "nt":
                try:
                    os.replace(victim, p)
                    attacker_blocked.append(False)
                except PermissionError:
                    attacker_blocked.append(True)
            else:
                # Even if unlinked on POSIX, the write goes strictly to the already-opened fd.
                attacker_blocked.append(True)

        write_secret_file_owner_only(
            target,
            "EXCLUSIVE_SINGLE_HANDLE_SECRET",
            _test_after_create_hook=_try_substitute,
        )
        self.assertEqual(attacker_blocked, [True])
        self.assertEqual(read_secret_file_verified(target), "EXCLUSIVE_SINGLE_HANDLE_SECRET")
        self.assertEqual(victim.read_text(encoding="utf-8"), "IMPORTANT_VICTIM_DATA")

    def test_07_read_bound_to_opened_handle_rejects_reparse_and_substitution(self):
        """Deterministic read TOCTOU & reparse-point regression (Gatekeeper Finding):
        1) Reading through a junction/reparse point fails closed.
        2) Mid-read path substitution after open cannot redirect ReadFile to an
           unhardened attacker file.
        """
        legit = self.tmp / "legit.binding"
        write_secret_file_owner_only(legit, "LEGIT_OWNER_SECRET")

        attacker = self.tmp / "attacker_unhardened.binding"
        attacker.write_text("ATTACKER_UNHARDENED_DATA\n", encoding="utf-8")

        # 1) NTFS junction parent rejected on read
        if os.name == "nt":
            real_dir = self.tmp / "read_real_dir"
            real_dir.mkdir()
            secret_in_dir = real_dir / "s.binding"
            write_secret_file_owner_only(secret_in_dir, "SECRET_INSIDE")
            junction_dir = self.tmp / "read_junction"
            mk = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(junction_dir), str(real_dir)],
                capture_output=True,
                text=True,
                check=False,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            self.assertEqual(mk.returncode, 0, mk.stderr or mk.stdout)
            self.addCleanup(lambda: os.rmdir(junction_dir) if junction_dir.exists() else None)

            with self.assertRaisesRegex(SecretFileACLError, "junction"):
                read_secret_file_verified(junction_dir / "s.binding")

        # 2) Mid-read substitution probe: after handle open, attacker tries to swap
        #    target with an unhardened file; read MUST stay bound to the opened handle.
        swap_events = []

        def _try_swap_during_read(p: Path) -> None:
            try:
                os.replace(attacker, p)
                swap_events.append("replaced")
            except PermissionError:
                swap_events.append("blocked_by_os_handle_share")

        value = read_secret_file_verified(legit, _test_after_open_hook=_try_swap_during_read)
        self.assertEqual(value, "LEGIT_OWNER_SECRET")
        self.assertEqual(len(swap_events), 1)
        if os.name == "nt":
            # FILE_SHARE_READ prevents attacker rename/overwrite while handle is open
            self.assertEqual(swap_events[0], "blocked_by_os_handle_share")

    @unittest.skipUnless(os.name == "nt", "Windows Win32 handle disposition fault-injection test")
    def test_08_cleanup_disposition_api_failure_is_surfaced_without_hiding_primary_error(self):
        """P1 regression: when SetFileInformationByHandle(FileDispositionInfo) returns FALSE,
        write_secret_file_owner_only surfaces cleanup failure while chaining the primary error."""
        import src.sandbox.secret_file_acl as acl_mod

        doomed = self.tmp / "disposition_fail.binding"
        try:
            with patch(
                "src.sandbox.secret_file_acl.validate_owner_only_sddl",
                side_effect=SecretFileACLError("primary_acl_validation_error"),
            ), patch.object(acl_mod._kernel32, "SetFileInformationByHandle", return_value=0):
                with self.assertRaises(SecretFileACLError) as ctx:
                    write_secret_file_owner_only(doomed, "must-never-be-treated-as-valid")
            self.assertIn("Delete-on-close cleanup failed", str(ctx.exception))
            self.assertIn("primary_acl_validation_error", str(ctx.exception))
            self.assertIsNotNone(ctx.exception.__cause__)
            self.assertIn("primary_acl_validation_error", str(ctx.exception.__cause__))
            # Because disposition API was forced to fail, empty residual file exists on disk
            # and contains zero secret bytes.
            self.assertTrue(doomed.exists())
            self.assertEqual(doomed.stat().st_size, 0)
        finally:
            doomed.unlink(missing_ok=True)

    @unittest.skipUnless(os.name == "nt", "Windows Win32 I/O failure-path test")
    def test_09_win32_write_flush_and_read_failure_paths(self):
        """P2 regression: deterministic failure coverage for WriteFile (fail & partial),
        FlushFileBuffers, and ReadFile."""
        import src.sandbox.secret_file_acl as acl_mod

        # 1) WriteFile returns FALSE -> fails closed and deletes created file on close
        f_write_fail = self.tmp / "write_fail.binding"
        with patch.object(acl_mod._kernel32, "WriteFile", return_value=0):
            with self.assertRaisesRegex(SecretFileACLError, "WriteFile failed"):
                write_secret_file_owner_only(f_write_fail, "secret-write-fail")
        self.assertFalse(f_write_fail.exists())

        # 2) WriteFile partial write (returns TRUE with fewer bytes written) -> fails closed & deletes
        f_partial = self.tmp / "write_partial.binding"

        def _partial_write(_h, _buf, _n, written_ptr, _ov):
            written_ptr._obj.value = 3
            return 1

        with patch.object(acl_mod._kernel32, "WriteFile", side_effect=_partial_write):
            with self.assertRaisesRegex(SecretFileACLError, "partial write"):
                write_secret_file_owner_only(f_partial, "secret-partial-write")
        self.assertFalse(f_partial.exists())

        # 3) FlushFileBuffers returns FALSE -> fails closed and deletes created file on close
        f_flush_fail = self.tmp / "flush_fail.binding"
        with patch.object(acl_mod._kernel32, "FlushFileBuffers", return_value=0):
            with self.assertRaisesRegex(SecretFileACLError, "FlushFileBuffers failed"):
                write_secret_file_owner_only(f_flush_fail, "secret-flush-fail")
        self.assertFalse(f_flush_fail.exists())

        # 4) ReadFile returns FALSE -> fails closed with SecretFileACLError
        f_read_fail = self.tmp / "read_fail.binding"
        write_secret_file_owner_only(f_read_fail, "secret-read-fail")
        with patch.object(acl_mod._kernel32, "ReadFile", return_value=0):
            with self.assertRaisesRegex(SecretFileACLError, "ReadFile failed"):
                read_secret_file_verified(f_read_fail)


if __name__ == "__main__":
    unittest.main()
