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

        # 3) Fail-closed cleanup: if ACL hardening fails, zero file is left behind
        doomed = self.tmp / "doomed.binding"
        with patch(
            "src.sandbox.secret_file_acl.harden_owner_only_acl",
            side_effect=SecretFileACLError("simulated acl failure"),
        ):
            with self.assertRaisesRegex(SecretFileACLError, "simulated acl failure"):
                write_secret_file_owner_only(doomed, "must-never-be-written")
        self.assertFalse(doomed.exists(), "Unhardened secret file must be unlinked on failure")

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


if __name__ == "__main__":
    unittest.main()
