"""Handle-bound OS ACL hardening and fail-closed verification for secret files (P0-E).

Addresses Windows NTFS DACL gaps where ``os.chmod(..., 0o600)`` only toggles the
read-only attribute and leaves inherited ``BUILTIN\\Users`` / ``Authenticated Users``
/ ``DefaultDacl`` ACEs intact, while eliminating path-reopen TOCTOU races and
destructive ``O_TRUNC`` opens.

Design properties (stdlib-only):
- **Single-handle binding (Windows & POSIX):** Validation, ACL enforcement/inspection,
  and secret read/write all operate on the **same opened OS handle/fd** — never
  closing and reopening by path, and never calling ``O_TRUNC`` before identity checks.
- **Windows (Win32 handle-based APIs via ``ctypes``):**
  - ``write_secret_file_owner_only`` builds an explicit ``SECURITY_DESCRIPTOR`` from
    ``D:P(A;;FA;;;<owner_sid>)`` via ``ConvertStringSecurityDescriptorToSecurityDescriptorW``
    and calls ``CreateFileW`` with ``CREATE_NEW``, ``dwShareMode=0`` (exclusive),
    ``FILE_FLAG_OPEN_REPARSE_POINT``, and ``lpSecurityAttributes``. The file is born
    with an owner-only protected DACL; ``GetFileInformationByHandle`` and
    ``GetSecurityInfo`` verify the opened ``HANDLE`` before ``WriteFile`` +
    ``FlushFileBuffers`` write directly to that exact ``HANDLE``.
  - ``read_secret_file_verified`` opens once with ``CreateFileW(..., OPEN_EXISTING,
    FILE_FLAG_OPEN_REPARSE_POINT)``, rejects reparse points / directories / hard links
    via ``GetFileInformationByHandle``, verifies the DACL directly on that ``HANDLE``
    via ``GetSecurityInfo``, and reads bytes via ``ReadFile`` from that same ``HANDLE``.
  - ``harden_owner_only_acl`` / ``verify_owner_only_acl`` open with
    ``FILE_FLAG_OPEN_REPARSE_POINT``, reject reparse points / hard links, and call
    ``SetSecurityInfo`` / ``GetSecurityInfo`` directly on the opened ``HANDLE``.
- **POSIX:** Uses ``O_NOFOLLOW`` + single-fd ``os.fstat`` / ``os.fchmod`` / read / write
  with zero close-and-reopen and zero ``O_TRUNC``.

Scope note: Establishes single-user OS DACL hygiene for local secret files (e.g.,
enrollment session bindings, local signing keys). Does NOT claim multi-account OS
privilege separation or VM-level sandbox isolation (P0-A).
"""
from __future__ import annotations

import csv
import ctypes
from ctypes import wintypes
import io
import os
from pathlib import Path
import re
import stat
import subprocess
from typing import Callable

DEFAULT_MAX_SECRET_BYTES = 4096
_SID_RE = re.compile(r"^S-1-\d+(?:-\d+)+$")
_ACE_RE = re.compile(r"\(([^()]+)\)")
_CREATION_FLAGS = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_CACHED_WINDOWS_SID: str | None = None


class SecretFileACLError(PermissionError):
    """Raised when a secret file fails path, link, identity, or OS ACL checks."""


# ---------------------------------------------------------------------------
# SDDL parsing & owner-only validation (platform-independent, unit-testable)
# ---------------------------------------------------------------------------

def parse_sddl_dacl(sddl: str) -> tuple[str, list[dict[str, str]]]:
    """Parse the ``D:...`` DACL section of a Windows SDDL string."""
    if not isinstance(sddl, str) or "D:" not in sddl:
        raise SecretFileACLError("Missing DACL section ('D:') in SDDL descriptor")
    after_d = sddl.split("D:", 1)[1]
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
    """Return exact SDDL principal tokens representing ``owner_sid``.

    Windows ``ConvertSecurityDescriptorToStringSecurityDescriptorW`` abbreviates
    well-known single-account SIDs — notably ``S-1-5-21-<machine>-500`` as ``LA``
    (Local Administrator, used by GitHub Actions ``windows-latest`` ``runneradmin``).
    Non-500 users NEVER accept ``LA``.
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
            continue
        else:
            raise SecretFileACLError(f"Unsupported SDDL ACE type in secret file DACL: {ace_type!r}")

    if owner_allow_count == 0:
        raise SecretFileACLError(f"NTFS DACL does not grant access to owner SID {owner_sid!r}")


# ---------------------------------------------------------------------------
# Path sanity checks (defense-in-depth; handle checks remain authoritative)
# ---------------------------------------------------------------------------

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


def _validate_path_components(raw_path: str | os.PathLike[str]) -> Path:
    """Validate path string and reject any symlink/junction component without resolving target."""
    text = os.fspath(raw_path)
    if not isinstance(text, str) or not text.strip() or "\x00" in text:
        raise SecretFileACLError("Invalid secret file path")
    p = Path(os.path.abspath(text))
    if p.is_symlink() or (hasattr(os.path, "isjunction") and os.path.isjunction(p)):
        raise SecretFileACLError(f"Symlink or NTFS junction is disallowed: {p}")
    for parent in p.parents:
        if parent.exists() and (
            parent.is_symlink()
            or (hasattr(os.path, "isjunction") and os.path.isjunction(parent))
        ):
            raise SecretFileACLError(f"Symlink or junction parent directory is disallowed: {parent}")
    return p


# ---------------------------------------------------------------------------
# Windows handle-based Win32 implementation (zero path reopen, zero O_TRUNC)
# ---------------------------------------------------------------------------

if os.name == "nt":
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

    _INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value
    _GENERIC_READ = 0x80000000
    _GENERIC_WRITE = 0x40000000
    _READ_CONTROL = 0x00020000
    _WRITE_DAC = 0x00040000
    _DELETE = 0x00010000
    _FILE_SHARE_READ = 0x00000001
    _CREATE_NEW = 1
    _OPEN_EXISTING = 3
    _FILE_ATTRIBUTE_DIRECTORY = 0x00000010
    _FILE_ATTRIBUTE_NORMAL = 0x00000080
    _FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400
    _FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
    _SDDL_REVISION_1 = 1
    _SE_FILE_OBJECT = 1
    _DACL_SECURITY_INFORMATION = 0x00000004
    _PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000
    _FILE_DISPOSITION_INFO = 4

    class _SECURITY_ATTRIBUTES(ctypes.Structure):
        _fields_ = [
            ("nLength", wintypes.DWORD),
            ("lpSecurityDescriptor", ctypes.c_void_p),
            ("bInheritHandle", wintypes.BOOL),
        ]

    class _FILETIME(ctypes.Structure):
        _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]

    class _BY_HANDLE_FILE_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("dwFileAttributes", wintypes.DWORD),
            ("ftCreationTime", _FILETIME),
            ("ftLastAccessTime", _FILETIME),
            ("ftLastWriteTime", _FILETIME),
            ("dwVolumeSerialNumber", wintypes.DWORD),
            ("nFileSizeHigh", wintypes.DWORD),
            ("nFileSizeLow", wintypes.DWORD),
            ("nNumberOfLinks", wintypes.DWORD),
            ("nFileIndexHigh", wintypes.DWORD),
            ("nFileIndexLow", wintypes.DWORD),
        ]

    class _FILE_DISPOSITION_STRUCT(ctypes.Structure):
        _fields_ = [("DeleteFile", ctypes.c_ubyte)]

    _kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    _kernel32.CreateFileW.restype = wintypes.HANDLE

    _kernel32.GetFileInformationByHandle.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(_BY_HANDLE_FILE_INFORMATION),
    ]
    _kernel32.GetFileInformationByHandle.restype = wintypes.BOOL

    _kernel32.ReadFile.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
    ]
    _kernel32.ReadFile.restype = wintypes.BOOL

    _kernel32.WriteFile.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
    ]
    _kernel32.WriteFile.restype = wintypes.BOOL

    _kernel32.FlushFileBuffers.argtypes = [wintypes.HANDLE]
    _kernel32.FlushFileBuffers.restype = wintypes.BOOL

    _kernel32.SetFileInformationByHandle.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
    ]
    _kernel32.SetFileInformationByHandle.restype = wintypes.BOOL

    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.CloseHandle.restype = wintypes.BOOL

    _kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    _kernel32.LocalFree.restype = ctypes.c_void_p

    _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.ULONG),
    ]
    _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL

    _advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.ULONG),
    ]
    _advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW.restype = wintypes.BOOL

    _advapi32.GetSecurityDescriptorDacl.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.BOOL),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.BOOL),
    ]
    _advapi32.GetSecurityDescriptorDacl.restype = wintypes.BOOL

    _advapi32.GetSecurityInfo.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    _advapi32.GetSecurityInfo.restype = wintypes.DWORD

    _advapi32.SetSecurityInfo.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    _advapi32.SetSecurityInfo.restype = wintypes.DWORD

    def _win_build_owner_only_sd(owner_sid: str) -> ctypes.c_void_p:
        sddl = f"D:P(A;;FA;;;{owner_sid})"
        sd_ptr = ctypes.c_void_p()
        ok = _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, _SDDL_REVISION_1, ctypes.byref(sd_ptr), None
        )
        if not ok or not sd_ptr.value:
            err = ctypes.get_last_error()
            raise SecretFileACLError(
                f"ConvertStringSecurityDescriptorToSecurityDescriptorW failed (winerr={err})"
            )
        return sd_ptr

    def _win_get_handle_sddl(handle: int) -> str:
        sd_ptr = ctypes.c_void_p()
        rc = _advapi32.GetSecurityInfo(
            handle,
            _SE_FILE_OBJECT,
            _DACL_SECURITY_INFORMATION,
            None,
            None,
            None,
            None,
            ctypes.byref(sd_ptr),
        )
        if rc != 0 or not sd_ptr.value:
            raise SecretFileACLError(f"GetSecurityInfo(HANDLE) failed (winerr={rc})")
        try:
            sddl_ptr = ctypes.c_void_p()
            ok = _advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd_ptr,
                _SDDL_REVISION_1,
                _DACL_SECURITY_INFORMATION,
                ctypes.byref(sddl_ptr),
                None,
            )
            if not ok or not sddl_ptr.value:
                err = ctypes.get_last_error()
                raise SecretFileACLError(
                    f"ConvertSecurityDescriptorToStringSecurityDescriptorW failed (winerr={err})"
                )
            try:
                return ctypes.wstring_at(sddl_ptr.value)
            finally:
                _kernel32.LocalFree(sddl_ptr)
        finally:
            _kernel32.LocalFree(sd_ptr)

    def _win_set_handle_owner_only_dacl(handle: int, owner_sid: str) -> None:
        sd_ptr = _win_build_owner_only_sd(owner_sid)
        try:
            dacl_present = wintypes.BOOL()
            dacl_ptr = ctypes.c_void_p()
            dacl_defaulted = wintypes.BOOL()
            ok = _advapi32.GetSecurityDescriptorDacl(
                sd_ptr,
                ctypes.byref(dacl_present),
                ctypes.byref(dacl_ptr),
                ctypes.byref(dacl_defaulted),
            )
            if not ok or not dacl_present.value or not dacl_ptr.value:
                err = ctypes.get_last_error()
                raise SecretFileACLError(f"GetSecurityDescriptorDacl failed (winerr={err})")
            rc = _advapi32.SetSecurityInfo(
                handle,
                _SE_FILE_OBJECT,
                _DACL_SECURITY_INFORMATION | _PROTECTED_DACL_SECURITY_INFORMATION,
                None,
                None,
                dacl_ptr,
                None,
            )
            if rc != 0:
                raise SecretFileACLError(f"SetSecurityInfo(HANDLE) failed (winerr={rc})")
        finally:
            _kernel32.LocalFree(sd_ptr)

    def _win_check_handle_regular_single_link(handle: int, path: Path) -> _BY_HANDLE_FILE_INFORMATION:
        info = _BY_HANDLE_FILE_INFORMATION()
        ok = _kernel32.GetFileInformationByHandle(handle, ctypes.byref(info))
        if not ok:
            err = ctypes.get_last_error()
            raise SecretFileACLError(f"GetFileInformationByHandle failed (winerr={err}): {path}")
        if info.dwFileAttributes & _FILE_ATTRIBUTE_REPARSE_POINT:
            raise SecretFileACLError(f"Symlink or NTFS reparse point is disallowed: {path}")
        if info.dwFileAttributes & _FILE_ATTRIBUTE_DIRECTORY:
            raise SecretFileACLError(f"Secret path is a directory, not a regular file: {path}")
        if info.nNumberOfLinks > 1:
            raise SecretFileACLError(
                f"Hard-linked secret file is disallowed (st_nlink={info.nNumberOfLinks}): {path}"
            )
        return info

    def _win_mark_handle_delete_on_close(handle: int) -> tuple[bool, int]:
        disp = _FILE_DISPOSITION_STRUCT(DeleteFile=1)
        ok = bool(
            _kernel32.SetFileInformationByHandle(
                handle, _FILE_DISPOSITION_INFO, ctypes.byref(disp), ctypes.sizeof(disp)
            )
        )
        err = 0 if ok else int(ctypes.get_last_error())
        return ok, err


# ---------------------------------------------------------------------------
# Public API (handle-bound on Windows and single-fd O_NOFOLLOW on POSIX)
# ---------------------------------------------------------------------------

def harden_owner_only_acl(path: str | os.PathLike[str]) -> dict[str, str]:
    """Enforce owner-only ACL directly on the opened handle of an existing regular file."""
    target = _validate_path_components(path)
    if os.name == "nt":
        sid = get_current_windows_sid()
        handle = _kernel32.CreateFileW(
            str(target),
            _READ_CONTROL | _WRITE_DAC,
            0,
            None,
            _OPEN_EXISTING,
            _FILE_ATTRIBUTE_NORMAL | _FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
        if handle == _INVALID_HANDLE_VALUE:
            err = ctypes.get_last_error()
            raise SecretFileACLError(f"Cannot open secret file for ACL hardening (winerr={err}): {target}")
        try:
            _win_check_handle_regular_single_link(handle, target)
            _win_set_handle_owner_only_dacl(handle, sid)
            sddl = _win_get_handle_sddl(handle)
            validate_owner_only_sddl(sddl, sid)
            return {"platform": "windows", "owner_sid": sid, "sddl": sddl}
        finally:
            _kernel32.CloseHandle(handle)

    fd = os.open(str(target), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SecretFileACLError(f"Secret path is not a regular file: {target}")
        if st.st_nlink > 1:
            raise SecretFileACLError(f"Hard-linked secret file is disallowed (st_nlink={st.st_nlink}): {target}")
        os.fchmod(fd, 0o600)
        st2 = os.fstat(fd)
        uid = os.getuid()
        if st2.st_uid != uid or (st2.st_mode & 0o077) != 0:
            raise SecretFileACLError(f"Failed to enforce owner-only POSIX mode on: {target}")
        return {"platform": "posix", "owner_uid": str(uid), "mode": oct(stat.S_IMODE(st2.st_mode))}
    finally:
        os.close(fd)


def verify_owner_only_acl(path: str | os.PathLike[str]) -> dict[str, str]:
    """Fail-closed handle-based verification that ``path`` is a regular, non-linked, owner-only file."""
    target = _validate_path_components(path)
    if os.name == "nt":
        sid = get_current_windows_sid()
        handle = _kernel32.CreateFileW(
            str(target),
            _READ_CONTROL,
            _FILE_SHARE_READ,
            None,
            _OPEN_EXISTING,
            _FILE_ATTRIBUTE_NORMAL | _FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
        if handle == _INVALID_HANDLE_VALUE:
            err = ctypes.get_last_error()
            raise SecretFileACLError(f"Cannot open secret file for ACL verification (winerr={err}): {target}")
        try:
            _win_check_handle_regular_single_link(handle, target)
            sddl = _win_get_handle_sddl(handle)
            validate_owner_only_sddl(sddl, sid)
            return {"platform": "windows", "owner_sid": sid, "sddl": sddl}
        finally:
            _kernel32.CloseHandle(handle)

    fd = os.open(str(target), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SecretFileACLError(f"Secret path is not a regular file: {target}")
        if st.st_nlink > 1:
            raise SecretFileACLError(f"Hard-linked secret file is disallowed (st_nlink={st.st_nlink}): {target}")
        uid = os.getuid()
        if st.st_uid != uid:
            raise SecretFileACLError(
                f"Secret file owned by uid={st.st_uid}, expected current uid={uid}: {target}"
            )
        if (st.st_mode & 0o077) != 0:
            raise SecretFileACLError(
                f"Secret file mode {oct(stat.S_IMODE(st.st_mode))} permits group/other access: {target}"
            )
        return {"platform": "posix", "owner_uid": str(uid), "mode": oct(stat.S_IMODE(st.st_mode))}
    finally:
        os.close(fd)


def write_secret_file_owner_only(
    target_path: str | os.PathLike[str],
    secret_text: str,
    *,
    trailing_newline: bool = True,
    _test_after_create_hook: Callable[[Path], None] | None = None,
) -> dict[str, str]:
    """Exclusively create a new secret file with owner-only OS ACL on one single handle.

    - Never uses ``O_TRUNC`` and never closes/reopens by path.
    - On Windows, passes the owner-only ``SECURITY_DESCRIPTOR`` directly to
      ``CreateFileW(..., CREATE_NEW, dwShareMode=0, FILE_FLAG_OPEN_REPARSE_POINT)``,
      verifies the opened handle's SDDL and link count, then writes and flushes
      through that exact handle. On any error, marks the created handle for
      deletion-on-close so no unhardened or partial file remains.
    """
    if not isinstance(secret_text, str) or not secret_text:
        raise ValueError("Secret text must be a non-empty string")
    target = _validate_path_components(target_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    payload_bytes = ((secret_text + "\n") if trailing_newline else secret_text).encode("utf-8")

    if os.name == "nt":
        sid = get_current_windows_sid()
        sd_ptr = _win_build_owner_only_sd(sid)
        try:
            sa = _SECURITY_ATTRIBUTES(
                nLength=ctypes.sizeof(_SECURITY_ATTRIBUTES),
                lpSecurityDescriptor=sd_ptr,
                bInheritHandle=False,
            )
            handle = _kernel32.CreateFileW(
                str(target),
                _GENERIC_WRITE | _READ_CONTROL | _DELETE,
                0,  # Exclusive share mode: prevents concurrent open/rename/delete
                ctypes.byref(sa),
                _CREATE_NEW,
                _FILE_ATTRIBUTE_NORMAL | _FILE_FLAG_OPEN_REPARSE_POINT,
                None,
            )
        finally:
            _kernel32.LocalFree(sd_ptr)

        if handle == _INVALID_HANDLE_VALUE:
            err = ctypes.get_last_error()
            if err in (80, 183):  # ERROR_FILE_EXISTS / ERROR_ALREADY_EXISTS
                raise SecretFileACLError(
                    f"Secret file already exists; remove it explicitly first: {target}"
                )
            raise SecretFileACLError(
                f"Exclusive secret file creation failed (winerr={err}): {target}"
            )

        succeeded = False
        primary_exc: BaseException | None = None
        cleanup_err: SecretFileACLError | None = None
        try:
            if _test_after_create_hook is not None:
                _test_after_create_hook(target)
            _win_check_handle_regular_single_link(handle, target)
            sddl = _win_get_handle_sddl(handle)
            validate_owner_only_sddl(sddl, sid)

            written = wintypes.DWORD(0)
            ok = _kernel32.WriteFile(
                handle, payload_bytes, len(payload_bytes), ctypes.byref(written), None
            )
            if not ok or written.value != len(payload_bytes):
                err = ctypes.get_last_error()
                raise SecretFileACLError(
                    f"WriteFile failed or partial write (ok={bool(ok)}, written={written.value}/{len(payload_bytes)}, winerr={err}): {target}"
                )
            if not _kernel32.FlushFileBuffers(handle):
                err = ctypes.get_last_error()
                raise SecretFileACLError(f"FlushFileBuffers failed (winerr={err}): {target}")
            succeeded = True
            return {"platform": "windows", "owner_sid": sid, "sddl": sddl}
        except BaseException as exc:
            primary_exc = exc
            raise
        finally:
            if not succeeded:
                disp_ok, disp_err = _win_mark_handle_delete_on_close(handle)
                if not disp_ok:
                    cleanup_err = SecretFileACLError(
                        f"Delete-on-close cleanup failed (SetFileInformationByHandle winerr={disp_err}) "
                        f"after primary error ({primary_exc!r}): {target}"
                    )
            _kernel32.CloseHandle(handle)
            if cleanup_err is not None:
                raise cleanup_err from primary_exc

    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(target), flags, 0o600)
    except FileExistsError as exc:
        raise SecretFileACLError(
            f"Secret file already exists; remove it explicitly first: {target}"
        ) from exc

    succeeded = False
    try:
        if _test_after_create_hook is not None:
            _test_after_create_hook(target)
        os.fchmod(fd, 0o600)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink > 1 or (st.st_mode & 0o077) != 0:
            raise SecretFileACLError(f"Created secret file failed POSIX identity/ACL checks: {target}")
        os.write(fd, payload_bytes)
        os.fsync(fd)
        succeeded = True
        return {"platform": "posix", "owner_uid": str(st.st_uid), "mode": oct(stat.S_IMODE(st.st_mode))}
    finally:
        os.close(fd)
        if not succeeded:
            try:
                target.unlink(missing_ok=True)
            except OSError:
                pass


def read_secret_file_verified(
    path: str | os.PathLike[str],
    *,
    max_bytes: int = DEFAULT_MAX_SECRET_BYTES,
    _test_after_open_hook: Callable[[Path], None] | None = None,
) -> str:
    """Open once without following links, verify ACL on that handle, and read from it."""
    target = _validate_path_components(path)
    if os.name == "nt":
        sid = get_current_windows_sid()
        handle = _kernel32.CreateFileW(
            str(target),
            _GENERIC_READ | _READ_CONTROL,
            _FILE_SHARE_READ,
            None,
            _OPEN_EXISTING,
            _FILE_ATTRIBUTE_NORMAL | _FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
        if handle == _INVALID_HANDLE_VALUE:
            err = ctypes.get_last_error()
            raise SecretFileACLError(f"Cannot open secret file (winerr={err}): {target}")
        try:
            if _test_after_open_hook is not None:
                _test_after_open_hook(target)
            info = _win_check_handle_regular_single_link(handle, target)
            file_size = (info.nFileSizeHigh << 32) | info.nFileSizeLow
            if file_size > max_bytes:
                raise SecretFileACLError(
                    f"Secret file exceeds max_bytes={max_bytes} (size={file_size}): {target}"
                )
            sddl = _win_get_handle_sddl(handle)
            validate_owner_only_sddl(sddl, sid)

            buf = ctypes.create_string_buffer(max_bytes + 1)
            n_read = wintypes.DWORD(0)
            ok = _kernel32.ReadFile(handle, buf, max_bytes + 1, ctypes.byref(n_read), None)
            if not ok:
                err = ctypes.get_last_error()
                raise SecretFileACLError(f"ReadFile failed (winerr={err}): {target}")
            if n_read.value > max_bytes:
                raise SecretFileACLError(
                    f"Secret file exceeds max_bytes={max_bytes}: {target}"
                )
            content = buf.raw[: n_read.value].decode("utf-8").strip()
        finally:
            _kernel32.CloseHandle(handle)
        if not content:
            raise SecretFileACLError(f"Secret file is empty: {target}")
        return content

    fd = os.open(str(target), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        if _test_after_open_hook is not None:
            _test_after_open_hook(target)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SecretFileACLError(f"Secret path is not a regular file: {target}")
        if st.st_nlink > 1:
            raise SecretFileACLError(f"Hard-linked secret file is disallowed (st_nlink={st.st_nlink}): {target}")
        uid = os.getuid()
        if st.st_uid != uid or (st.st_mode & 0o077) != 0:
            raise SecretFileACLError(f"Secret file failed POSIX owner-only ACL check: {target}")
        if st.st_size > max_bytes:
            raise SecretFileACLError(f"Secret file exceeds max_bytes={max_bytes}: {target}")
        data = os.read(fd, max_bytes + 1)
        if len(data) > max_bytes:
            raise SecretFileACLError(f"Secret file exceeds max_bytes={max_bytes}: {target}")
        content = data.decode("utf-8").strip()
    finally:
        os.close(fd)
    if not content:
        raise SecretFileACLError(f"Secret file is empty: {target}")
    return content
