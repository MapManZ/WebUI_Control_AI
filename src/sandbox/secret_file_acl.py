"""Owner-only OS ACL hardening and fail-closed verification for secret files (P0-E).

Addresses Windows NTFS DACL gaps where ``os.chmod(..., 0o600)`` only toggles the
read-only attribute and leaves inherited ``BUILTIN\\Users`` / ``Authenticated Users``
read permissions intact.

Design properties (stdlib-only):
- Rejects NUL bytes, symlinks, NTFS junctions, non-regular files, and hard links
  (``st_nlink > 1``).
- Never writes secret bytes to disk before an owner-only ACL is applied and verified:
  creates an empty file exclusively (``O_CREAT | O_EXCL``), applies and verifies
  owner-only ACL, re-opens verifying ``(st_dev, st_ino)`` identity, then writes
  and ``fsync``s the secret. On any failure, unlinks the newly created file.
- On Windows, resolves the current user's SID via ``%SystemRoot%\\System32\\whoami.exe``
  and enforces/verifies locale-independent SDDL via ``%SystemRoot%\\System32\\icacls.exe``:
  requires ``SE_DACL_PROTECTED`` (``P`` flag, inheritance disabled) and requires
  every Allow ACE in the DACL to target ONLY the current user's SID.
- On POSIX, enforces ``0o600`` and verifies ``st_uid == os.getuid()`` and
  ``(st_mode & 0o077) == 0``.

Scope note: This establishes single-user OS DACL hygiene for local secret files
(e.g., enrollment session bindings, local signing keys). It does NOT claim
multi-account OS privilege separation or VM-level sandbox isolation (P0-A).
"""
from __future__ import annotations

import csv
import io
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

DEFAULT_MAX_SECRET_BYTES = 4096
_SID_RE = re.compile(r"^S-1-\d+(?:-\d+)+$")
_ACE_RE = re.compile(r"\(([^()]+)\)")
_SDDL_ALIAS_TO_SID: dict[str, str] = {
    "WD": "S-1-1-0",        # Everyone
    "CO": "S-1-3-0",        # Creator Owner
    "CG": "S-1-3-1",        # Creator Group
    "OW": "S-1-3-4",        # Owner Rights
    "IU": "S-1-5-4",        # Interactive
    "AN": "S-1-5-7",        # Anonymous
    "AU": "S-1-5-11",       # Authenticated Users
    "SY": "S-1-5-18",       # Local System
    "LS": "S-1-5-19",       # Local Service
    "NS": "S-1-5-20",       # Network Service
    "BA": "S-1-5-32-544",   # Built-in Administrators
    "BU": "S-1-5-32-545",   # Built-in Users
    "BG": "S-1-5-32-546",   # Built-in Guests
    "PU": "S-1-5-32-547",   # Power Users
    "AC": "S-1-15-2-1",     # All Application Packages
}
_CREATION_FLAGS = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_CACHED_WINDOWS_SID: str | None = None


class SecretFileACLError(PermissionError):
    """Raised when a secret file fails path, link, identity, or OS ACL checks."""


def _system32_exe(name: str) -> str:
    sysroot = os.environ.get("SystemRoot") or r"C:\Windows"
    exe = Path(sysroot) / "System32" / name
    if not exe.is_file():
        raise SecretFileACLError(f"Required Windows system utility not found: {exe}")
    return str(exe)


def get_current_windows_sid() -> str:
    """Return the current process user's Windows SID (cached per process)."""
    global _CACHED_WINDOWS_SID
    if _CACHED_WINDOWS_SID is not None:
        return _CACHED_WINDOWS_SID
    if os.name != "nt":
        raise SecretFileACLError("Windows SID lookup is only supported on Windows")
    whoami = _system32_exe("whoami.exe")
    proc = subprocess.run(
        [whoami, "/user", "/fo", "csv", "/nh"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15,
        check=False,
        creationflags=_CREATION_FLAGS,
    )
    if proc.returncode != 0:
        raise SecretFileACLError(
            f"whoami /user failed (rc={proc.returncode}): {(proc.stderr or proc.stdout).strip()}"
        )
    rows = list(csv.reader(io.StringIO(proc.stdout.strip())))
    if not rows or len(rows[0]) < 2:
        raise SecretFileACLError("Unexpected whoami /user output format")
    sid = rows[0][1].strip()
    if not _SID_RE.fullmatch(sid):
        raise SecretFileACLError(f"Invalid Windows SID format returned by whoami: {sid!r}")
    _CACHED_WINDOWS_SID = sid
    return sid


def parse_sddl_dacl(sddl: str) -> tuple[str, list[dict[str, str]]]:
    """Parse the ``D:...`` DACL section of a Windows SDDL string.

    Returns ``(flags, aces)`` where each ACE dict has keys
    ``type``, ``flags``, ``rights``, ``object_guid``, ``inherit_object_guid``, ``sid``.
    Raises ``SecretFileACLError`` on malformed or missing DACL.
    """
    if not isinstance(sddl, str) or "D:" not in sddl:
        raise SecretFileACLError("Missing DACL section ('D:') in SDDL descriptor")
    after_d = sddl.split("D:", 1)[1]
    # Stop before SACL ('S:') if present
    dacl_part = after_d.split("S:", 1)[0].strip()
    first_paren = dacl_part.find("(")
    if first_paren == -1:
        flags = dacl_part
        ace_blob = ""
    else:
        flags = dacl_part[:first_paren].strip()
        ace_blob = dacl_part[first_paren:]

    aces: list[dict[str, str]] = []
    for match in _ACE_RE.finditer(ace_blob):
        parts = match.group(1).split(";")
        if len(parts) != 6:
            raise SecretFileACLError(f"Malformed SDDL ACE entry: {match.group(0)!r}")
        aces.append(
            {
                "type": parts[0].strip(),
                "flags": parts[1].strip(),
                "rights": parts[2].strip(),
                "object_guid": parts[3].strip(),
                "inherit_object_guid": parts[4].strip(),
                "sid": parts[5].strip(),
            }
        )
    return flags, aces


def _accepted_owner_sddl_sids(owner_sid: str) -> set[str]:
    """Return the exact SDDL principal tokens that represent ``owner_sid``.

    Windows ``ConvertSecurityDescriptorToStringSecurityDescriptor`` (used by
    ``icacls /save``) abbreviates well-known single-account SIDs — notably
    ``S-1-5-21-<machine>-500`` as ``LA`` (Local Administrator, used by
    GitHub Actions ``windows-latest`` ``runneradmin``). Non-500 users NEVER
    accept ``LA``.
    """
    accepted = {owner_sid}
    if owner_sid == "S-1-5-18":
        accepted.add("SY")
    elif owner_sid == "S-1-5-19":
        accepted.add("LS")
    elif owner_sid == "S-1-5-20":
        accepted.add("NS")
    elif owner_sid.startswith("S-1-5-21-") and owner_sid.endswith("-500"):
        accepted.add("LA")
    elif owner_sid.startswith("S-1-5-21-") and owner_sid.endswith("-501"):
        accepted.add("LG")
    return accepted


def validate_owner_only_sddl(sddl: str, owner_sid: str) -> None:
    """Validate that an SDDL DACL is protected and grants access ONLY to ``owner_sid``."""
    if not _SID_RE.fullmatch(owner_sid):
        raise SecretFileACLError(f"Invalid expected owner SID: {owner_sid!r}")
    flags, aces = parse_sddl_dacl(sddl)
    if "P" not in flags:
        raise SecretFileACLError(
            f"NTFS DACL inheritance is not protected (missing 'P' flag in D:{flags})"
        )
    if not aces:
        raise SecretFileACLError("NTFS DACL has no ACE entries")

    accepted_owner_sids = _accepted_owner_sddl_sids(owner_sid)
    owner_allow_count = 0
    for ace in aces:
        ace_type = ace["type"]
        ace_sid = ace["sid"]
        if ace_type in ("A", "OA"):
            if ace_sid not in accepted_owner_sids:
                raise SecretFileACLError(
                    f"NTFS DACL grants access to non-owner principal {ace_sid!r} (expected only {owner_sid!r})"
                )
            owner_allow_count += 1
        elif ace_type in ("D", "OD"):
            # Explicit deny ACEs do not widen access.
            continue
        else:
            raise SecretFileACLError(f"Unsupported SDDL ACE type in secret file DACL: {ace_type!r}")

    if owner_allow_count == 0:
        raise SecretFileACLError(f"NTFS DACL does not grant access to owner SID {owner_sid!r}")


def _validate_path_not_link(raw_path: str | os.PathLike[str]) -> Path:
    text = os.fspath(raw_path)
    if not isinstance(text, str) or not text.strip() or "\x00" in text:
        raise SecretFileACLError("Invalid secret file path")
    p = Path(text)
    if p.is_symlink() or (hasattr(os.path, "isjunction") and os.path.isjunction(p)):
        raise SecretFileACLError(f"Symlink or NTFS junction is disallowed: {p}")
    # Also ensure no existing parent component is a symlink/junction.
    for parent in p.parents:
        if parent.exists() and (
            parent.is_symlink()
            or (hasattr(os.path, "isjunction") and os.path.isjunction(parent))
        ):
            raise SecretFileACLError(f"Symlink or junction parent directory is disallowed: {parent}")
    return p.resolve()


def _check_regular_single_link(st: os.stat_result, path: Path) -> None:
    if not stat.S_ISREG(st.st_mode):
        raise SecretFileACLError(f"Secret path is not a regular file: {path}")
    if st.st_nlink > 1:
        raise SecretFileACLError(
            f"Hard-linked secret file is disallowed (st_nlink={st.st_nlink}): {path}"
        )


def _read_windows_sddl(path: Path) -> str:
    icacls = _system32_exe("icacls.exe")
    with tempfile.TemporaryDirectory(prefix="acl-verify-", dir=path.parent) as tmp_dir:
        sddl_file = Path(tmp_dir) / "acl.sddl"
        proc = subprocess.run(
            [icacls, str(path), "/save", str(sddl_file), "/c"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            check=False,
            creationflags=_CREATION_FLAGS,
        )
        if proc.returncode != 0 or not sddl_file.is_file():
            raise SecretFileACLError(
                f"icacls /save failed (rc={proc.returncode}): {(proc.stderr or proc.stdout).strip()}"
            )
        raw_bytes = sddl_file.read_bytes()
    # icacls /save writes UTF-16LE (with or without BOM)
    if raw_bytes.startswith(b"\xff\xfe") or raw_bytes.startswith(b"\xfe\xff"):
        decoded = raw_bytes.decode("utf-16")
    else:
        decoded = raw_bytes.decode("utf-16-le", errors="strict")
    lines = [line.strip() for line in decoded.splitlines() if line.strip()]
    if len(lines) < 2:
        raise SecretFileACLError(f"Unexpected icacls /save output for {path}")
    return lines[1]


def harden_owner_only_acl(path: str | os.PathLike[str]) -> dict[str, str]:
    """Enforce owner-only ACL on an existing regular, non-linked file and verify it."""
    resolved = _validate_path_not_link(path)
    st = os.lstat(resolved)
    _check_regular_single_link(st, resolved)

    if os.name == "nt":
        sid = get_current_windows_sid()
        icacls = _system32_exe("icacls.exe")
        # Step 1: disable inheritance and ensure owner has Full Control.
        proc = subprocess.run(
            [icacls, str(resolved), "/inheritance:r", "/grant:r", f"*{sid}:(F)", "/c"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            check=False,
            creationflags=_CREATION_FLAGS,
        )
        if proc.returncode != 0:
            raise SecretFileACLError(
                f"icacls hardening failed (rc={proc.returncode}): {(proc.stderr or proc.stdout).strip()}"
            )
        # Step 2: dynamically inspect remaining explicit ACEs (e.g., SY/OW/BA/BU from Windows
        # DefaultDacl under AppData\Local\Temp) and strip every non-owner principal.
        accepted_owner = _accepted_owner_sddl_sids(sid)
        _, aces = parse_sddl_dacl(_read_windows_sddl(resolved))
        remove_targets: list[str] = []
        seen_remove: set[str] = set()
        for ace in aces:
            ace_sid = ace["sid"]
            if ace_sid in accepted_owner:
                continue
            resolved_sid = _SDDL_ALIAS_TO_SID.get(ace_sid, ace_sid)
            if _SID_RE.fullmatch(resolved_sid) and resolved_sid not in seen_remove:
                seen_remove.add(resolved_sid)
                remove_targets.append(resolved_sid)
        if remove_targets:
            rm_cmd = [icacls, str(resolved)]
            for target_sid in remove_targets:
                rm_cmd.extend(["/remove:g", f"*{target_sid}"])
            rm_cmd.extend(["/grant:r", f"*{sid}:(F)", "/c"])
            proc2 = subprocess.run(
                rm_cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
                check=False,
                creationflags=_CREATION_FLAGS,
            )
            if proc2.returncode != 0:
                raise SecretFileACLError(
                    f"icacls strip non-owner ACEs failed (rc={proc2.returncode}): "
                    f"{(proc2.stderr or proc2.stdout).strip()}"
                )
        return verify_owner_only_acl(resolved)

    os.chmod(resolved, 0o600)
    return verify_owner_only_acl(resolved)


def verify_owner_only_acl(path: str | os.PathLike[str]) -> dict[str, str]:
    """Fail-closed verification that ``path`` is a regular, non-linked, owner-only file."""
    resolved = _validate_path_not_link(path)
    st = os.lstat(resolved)
    _check_regular_single_link(st, resolved)

    if os.name == "nt":
        sid = get_current_windows_sid()
        sddl = _read_windows_sddl(resolved)
        validate_owner_only_sddl(sddl, sid)
        return {"platform": "windows", "owner_sid": sid, "sddl": sddl}

    uid = os.getuid()
    if st.st_uid != uid:
        raise SecretFileACLError(
            f"Secret file owned by uid={st.st_uid}, expected current uid={uid}: {resolved}"
        )
    if (st.st_mode & 0o077) != 0:
        raise SecretFileACLError(
            f"Secret file mode {oct(stat.S_IMODE(st.st_mode))} permits group/other access: {resolved}"
        )
    return {"platform": "posix", "owner_uid": str(uid), "mode": oct(stat.S_IMODE(st.st_mode))}


def write_secret_file_owner_only(
    target_path: str | os.PathLike[str],
    secret_text: str,
    *,
    trailing_newline: bool = True,
) -> dict[str, str]:
    """Exclusively create a new secret file with verified owner-only OS ACL before writing bytes.

    Fails closed if the target already exists, is a symlink/junction, or if ACL
    hardening/verification fails (cleaning up the empty file on failure).
    """
    if not isinstance(secret_text, str) or not secret_text:
        raise ValueError("Secret text must be a non-empty string")
    resolved = _validate_path_not_link(target_path)
    if resolved.exists() or resolved.is_symlink() or (
        hasattr(os.path, "isjunction") and os.path.isjunction(resolved)
    ):
        raise SecretFileACLError(
            f"Secret file already exists or is a link; remove it explicitly first: {resolved}"
        )
    resolved.parent.mkdir(parents=True, exist_ok=True)

    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    try:
        fd = os.open(str(resolved), flags, 0o600)
    except FileExistsError as exc:
        raise SecretFileACLError(
            f"Secret file already exists; remove it explicitly first: {resolved}"
        ) from exc

    try:
        created_st = os.fstat(fd)
        _check_regular_single_link(created_st, resolved)
        os.close(fd)
        fd = -1

        # Enforce and verify owner-only ACL while the file is still 0 bytes.
        acl_info = harden_owner_only_acl(resolved)

        # Re-open and confirm exact inode/device identity before writing secret bytes.
        write_fd = os.open(str(resolved), os.O_WRONLY | os.O_TRUNC, 0o600)
        try:
            reopened_st = os.fstat(write_fd)
            _check_regular_single_link(reopened_st, resolved)
            if (reopened_st.st_dev, reopened_st.st_ino) != (created_st.st_dev, created_st.st_ino):
                raise SecretFileACLError(
                    f"Secret file identity changed between creation and write: {resolved}"
                )
            payload = (secret_text + "\n") if trailing_newline else secret_text
            with os.fdopen(write_fd, "w", encoding="utf-8", closefd=True) as fh:
                write_fd = -1
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
        finally:
            if write_fd >= 0:
                os.close(write_fd)
        return acl_info
    except BaseException:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            resolved.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def read_secret_file_verified(
    path: str | os.PathLike[str],
    *,
    max_bytes: int = DEFAULT_MAX_SECRET_BYTES,
) -> str:
    """Verify owner-only OS ACL, single-link regular identity, and read trimmed secret text."""
    resolved = _validate_path_not_link(path)
    verify_owner_only_acl(resolved)
    fd = os.open(str(resolved), os.O_RDONLY)
    try:
        st = os.fstat(fd)
        _check_regular_single_link(st, resolved)
        if st.st_size > max_bytes:
            raise SecretFileACLError(
                f"Secret file exceeds max_bytes={max_bytes} (size={st.st_size}): {resolved}"
            )
        with os.fdopen(fd, "r", encoding="utf-8", closefd=True) as fh:
            fd = -1
            content = fh.read().strip()
    finally:
        if fd >= 0:
            os.close(fd)
    if not content:
        raise SecretFileACLError(f"Secret file is empty: {resolved}")
    return content
