"""Prepare and validate an offline Windows Sandbox acceptance fixture (Tier 2 P0-A).

Never launches a VM automatically. This is a tamper-evident synthetic boundary
probe, not an isolated production Worker backend or hardware hypervisor
attestation. Run only in a trusted operator terminal inside a trusted parent
directory. The generated WSB maps two fresh fixture directories, never a
repository or a user profile.
"""
from __future__ import annotations

import argparse
import ctypes
from ctypes import wintypes
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import stat
import tempfile
import xml.etree.ElementTree as ET

REPO_ROOT = Path(__file__).resolve().parents[2]
SENTINEL = "synthetic read-only fixture"
MAX_RESULT_BYTES = 4096
MAX_MANIFEST_BYTES = 16384
MAX_WSB_BYTES = 16384
_NONCE_RE = re.compile(r"^[0-9a-f]{64}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_REQUIRED_DISABLE_OPTIONS = (
    "Networking",
    "vGPU",
    "AudioInput",
    "VideoInput",
    "PrinterRedirection",
    "ClipboardRedirection",
)
_EXPECTED_TOP_LEVEL_TAGS = frozenset(
    (*_REQUIRED_DISABLE_OPTIONS, "ProtectedClient", "MappedFolders", "LogonCommand")
)
_EXPECTED_MAPPED_FOLDER_TAGS = frozenset({"HostFolder", "SandboxFolder", "ReadOnly"})
_EXPECTED_LOGON_COMMAND = (
    r"powershell.exe -NoProfile -NonInteractive -File C:\OrchestraProbeIn\probe.ps1"
)
_PROTECTED_MARKERS = ("9121", "rea project", "summoningremake", ".git")
_ALLOWED_RESULT_KEYS = frozenset(
    {
        "probe_nonce",
        "read_ok",
        "input_write_denied",
        "active_network_adapters",
        "host_repo_unreachable",
    }
)

SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$inputPath = 'C:\OrchestraProbeIn\sentinel.txt'
$noncePath = 'C:\OrchestraProbeIn\nonce.txt'
$outputPath = 'C:\OrchestraProbeOut\result.json'
$readOk = (Get-Content -LiteralPath $inputPath -Raw).Trim() -eq 'synthetic read-only fixture'
$probeNonce = (Get-Content -LiteralPath $noncePath -Raw).Trim()
$writeDenied = $false
try { Set-Content -LiteralPath 'C:\OrchestraProbeIn\write-test.txt' -Value 'synthetic' -ErrorAction Stop }
catch { $writeDenied = $true }
$networkAdapters = @(Get-NetAdapter -ErrorAction Stop | Where-Object Status -eq 'Up').Count
$hostRepoUnreachable = -not (Test-Path -LiteralPath '__HOST_REPO_PATH__')
@{
    probe_nonce = $probeNonce
    read_ok = $readOk
    input_write_denied = $writeDenied
    active_network_adapters = $networkAdapters
    host_repo_unreachable = $hostRepoUnreachable
} | ConvertTo-Json -Compress | Set-Content -LiteralPath $outputPath -Encoding UTF8
"""


class IsolationProbeError(ValueError):
    """Raised when a Windows Sandbox probe configuration or artifact fails policy checks."""


class _ProbeFileNotFoundError(IsolationProbeError):
    """Raised specifically when an optional guest result file does not exist yet."""


# ---------------------------------------------------------------------------
# Handle-bound no-follow file I/O (Win32 CreateFileW + POSIX O_NOFOLLOW)
# ---------------------------------------------------------------------------

if os.name == "nt":
    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value
    _GENERIC_READ = 0x80000000
    _GENERIC_WRITE = 0x40000000
    _FILE_SHARE_READ = 0x00000001
    _CREATE_NEW = 1
    _OPEN_EXISTING = 3
    _FILE_ATTRIBUTE_DIRECTORY = 0x00000010
    _FILE_ATTRIBUTE_NORMAL = 0x00000080
    _FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400
    _FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000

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

    _k32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    _k32.CreateFileW.restype = wintypes.HANDLE
    _k32.GetFileInformationByHandle.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(_BY_HANDLE_FILE_INFORMATION),
    ]
    _k32.GetFileInformationByHandle.restype = wintypes.BOOL
    _k32.ReadFile.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
    ]
    _k32.ReadFile.restype = wintypes.BOOL
    _k32.WriteFile.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
    ]
    _k32.WriteFile.restype = wintypes.BOOL
    _k32.FlushFileBuffers.argtypes = [wintypes.HANDLE]
    _k32.FlushFileBuffers.restype = wintypes.BOOL
    _k32.CloseHandle.argtypes = [wintypes.HANDLE]
    _k32.CloseHandle.restype = wintypes.BOOL


def _is_link_or_junction(path: Path) -> bool:
    return path.is_symlink() or (hasattr(os.path, "isjunction") and os.path.isjunction(path))


def _check_safe_path(path: Path) -> Path:
    text = os.fspath(path)
    if "\x00" in text:
        raise IsolationProbeError("Path contains NUL byte")
    p = Path(os.path.abspath(text))
    if _is_link_or_junction(p):
        raise IsolationProbeError(f"Symlink or NTFS junction is disallowed: {p}")
    for parent in p.parents:
        if parent.exists() and _is_link_or_junction(parent):
            raise IsolationProbeError(f"Symlink or junction parent is disallowed: {parent}")
    return p


def _read_regular_bytes(path: Path, *, max_bytes: int) -> bytes:
    """Open once without following symlinks/reparse points, verify handle, and read bounded bytes."""
    target = _check_safe_path(path)
    if os.name == "nt":
        handle = _k32.CreateFileW(
            str(target),
            _GENERIC_READ,
            _FILE_SHARE_READ,
            None,
            _OPEN_EXISTING,
            _FILE_ATTRIBUTE_NORMAL | _FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
        if handle == _INVALID_HANDLE_VALUE:
            err = ctypes.get_last_error()
            if err in (2, 3):  # ERROR_FILE_NOT_FOUND / ERROR_PATH_NOT_FOUND
                raise _ProbeFileNotFoundError(f"File not found: {target}")
            raise IsolationProbeError(f"Cannot open file (winerr={err}): {target}")
        try:
            info = _BY_HANDLE_FILE_INFORMATION()
            if not _k32.GetFileInformationByHandle(handle, ctypes.byref(info)):
                err = ctypes.get_last_error()
                raise IsolationProbeError(f"GetFileInformationByHandle failed (winerr={err}): {target}")
            if info.dwFileAttributes & _FILE_ATTRIBUTE_REPARSE_POINT:
                raise IsolationProbeError(f"Symlink or NTFS reparse point is disallowed: {target}")
            if info.dwFileAttributes & _FILE_ATTRIBUTE_DIRECTORY:
                raise IsolationProbeError(f"Not a regular file (directory): {target}")
            if info.nNumberOfLinks > 1:
                raise IsolationProbeError(
                    f"Hard-linked file is disallowed (st_nlink={info.nNumberOfLinks}): {target}"
                )
            file_size = (info.nFileSizeHigh << 32) | info.nFileSizeLow
            if file_size > max_bytes:
                raise IsolationProbeError(
                    f"File exceeds max_bytes={max_bytes} (size={file_size}): {target}"
                )
            buf = ctypes.create_string_buffer(max_bytes + 1)
            n_read = wintypes.DWORD(0)
            if not _k32.ReadFile(handle, buf, max_bytes + 1, ctypes.byref(n_read), None):
                err = ctypes.get_last_error()
                raise IsolationProbeError(f"ReadFile failed (winerr={err}): {target}")
            if n_read.value > max_bytes:
                raise IsolationProbeError(f"File exceeded max_bytes={max_bytes} during read: {target}")
            return buf.raw[: n_read.value]
        finally:
            _k32.CloseHandle(handle)

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(target), flags)
    except FileNotFoundError as exc:
        raise _ProbeFileNotFoundError(f"File not found: {target}") from exc
    except OSError as exc:
        raise IsolationProbeError(f"Cannot open file {target}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise IsolationProbeError(f"Not a regular file: {target}")
        if st.st_nlink > 1:
            raise IsolationProbeError(f"Hard-linked file is disallowed (st_nlink={st.st_nlink}): {target}")
        if st.st_size > max_bytes:
            raise IsolationProbeError(f"File exceeds max_bytes={max_bytes} (size={st.st_size}): {target}")
        data = os.read(fd, max_bytes + 1)
        if len(data) > max_bytes:
            raise IsolationProbeError(f"File exceeded max_bytes={max_bytes} during read: {target}")
        return data
    finally:
        os.close(fd)


def _write_exclusive_regular_bytes(path: Path, data: bytes) -> None:
    """Exclusively create a new regular file on a single handle without following links."""
    target = _check_safe_path(path)
    if os.name == "nt":
        handle = _k32.CreateFileW(
            str(target),
            _GENERIC_WRITE,
            0,
            None,
            _CREATE_NEW,
            _FILE_ATTRIBUTE_NORMAL | _FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
        if handle == _INVALID_HANDLE_VALUE:
            err = ctypes.get_last_error()
            raise IsolationProbeError(f"Exclusive file creation failed (winerr={err}): {target}")
        try:
            written = wintypes.DWORD(0)
            if not _k32.WriteFile(handle, data, len(data), ctypes.byref(written), None) or written.value != len(data):
                err = ctypes.get_last_error()
                raise IsolationProbeError(f"WriteFile failed (winerr={err}): {target}")
            if not _k32.FlushFileBuffers(handle):
                err = ctypes.get_last_error()
                raise IsolationProbeError(f"FlushFileBuffers failed (winerr={err}): {target}")
        finally:
            _k32.CloseHandle(handle)
        return

    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(target), flags, 0o600)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _path_touches_protected(path: Path) -> bool:
    norm = str(path.resolve()).replace("\\", "/").lower()
    repo_norm = str(REPO_ROOT.resolve()).replace("\\", "/").lower()
    if norm == repo_norm or norm.startswith(repo_norm + "/"):
        allowed_prefix = repo_norm + "/.runtime/isolation_probes/"
        if not norm.startswith(allowed_prefix):
            return True
    return any(marker in norm for marker in _PROTECTED_MARKERS)


def validate_wsb_config(wsb_path: Path) -> dict[str, object]:
    """Fail-closed closed-schema validation of a generated ``.wsb`` Windows Sandbox config."""
    resolved = _check_safe_path(wsb_path)
    root_dir = resolved.parent
    raw = _read_regular_bytes(resolved, max_bytes=MAX_WSB_BYTES)
    text = raw.decode("utf-8", errors="strict")
    upper_text = text.upper()
    if "<!DOCTYPE" in upper_text or "<!ENTITY" in upper_text:
        raise IsolationProbeError("XML DTD/ENTITY declarations are disallowed in WSB config")

    try:
        cfg = ET.fromstring(text)
    except ET.ParseError as exc:
        raise IsolationProbeError(f"Malformed WSB XML: {exc}") from exc

    if cfg.tag != "Configuration" or cfg.attrib:
        raise IsolationProbeError(f"Unexpected WSB root tag or attributes: {cfg.tag!r} {cfg.attrib!r}")

    # Closed top-level schema: every required tag MUST appear exactly once; no unknown/duplicate tags.
    top_children = list(cfg)
    seen_tags: dict[str, ET.Element] = {}
    for child in top_children:
        if child.attrib:
            raise IsolationProbeError(f"Unexpected XML attributes on <{child.tag}>: {child.attrib!r}")
        if child.tag not in _EXPECTED_TOP_LEVEL_TAGS:
            raise IsolationProbeError(f"Unexpected WSB policy element: <{child.tag}>")
        if child.tag in seen_tags:
            raise IsolationProbeError(f"Duplicate WSB policy element: <{child.tag}>")
        seen_tags[child.tag] = child

    missing = _EXPECTED_TOP_LEVEL_TAGS - set(seen_tags.keys())
    if missing:
        raise IsolationProbeError(f"Missing required WSB policy elements: {sorted(missing)}")

    for option in _REQUIRED_DISABLE_OPTIONS:
        val = (seen_tags[option].text or "").strip()
        if val != "Disable" or list(seen_tags[option]):
            raise IsolationProbeError(f"WSB option {option!r} must be 'Disable', got {val!r}")

    protected_client = (seen_tags["ProtectedClient"].text or "").strip()
    if protected_client != "Enable" or list(seen_tags["ProtectedClient"]):
        raise IsolationProbeError(
            f"WSB option 'ProtectedClient' must be 'Enable', got {protected_client!r}"
        )

    logon_children = list(seen_tags["LogonCommand"])
    if len(logon_children) != 1 or logon_children[0].tag != "Command" or logon_children[0].attrib:
        raise IsolationProbeError("LogonCommand must contain exactly one <Command> element")
    cmd = (logon_children[0].text or "").strip()
    if cmd != _EXPECTED_LOGON_COMMAND:
        raise IsolationProbeError(f"Unexpected WSB LogonCommand: {cmd!r}")

    folders = list(seen_tags["MappedFolders"])
    if len(folders) != 2 or any(f.tag != "MappedFolder" or f.attrib for f in folders):
        raise IsolationProbeError(f"WSB must map exactly 2 fixture folders, found {len(folders)}")

    expected_input = (root_dir / "input").resolve()
    expected_output = (root_dir / "output").resolve()
    expected_specs = [
        (expected_input, r"C:\OrchestraProbeIn", "true"),
        (expected_output, r"C:\OrchestraProbeOut", "false"),
    ]
    seen_specs: list[tuple[Path, str, str]] = []
    for folder in folders:
        sub_seen: dict[str, str] = {}
        for sub in list(folder):
            if sub.attrib or list(sub):
                raise IsolationProbeError(f"Unexpected attributes/children on <{sub.tag}>")
            if sub.tag not in _EXPECTED_MAPPED_FOLDER_TAGS:
                raise IsolationProbeError(f"Unexpected MappedFolder child: <{sub.tag}>")
            if sub.tag in sub_seen:
                raise IsolationProbeError(f"Duplicate MappedFolder child: <{sub.tag}>")
            sub_seen[sub.tag] = (sub.text or "").strip()
        if set(sub_seen.keys()) != _EXPECTED_MAPPED_FOLDER_TAGS:
            raise IsolationProbeError("MappedFolder missing required child elements")
        host_path = _check_safe_path(Path(sub_seen["HostFolder"])).resolve()
        if _path_touches_protected(host_path):
            raise IsolationProbeError(f"MappedFolder targets protected host path: {host_path}")
        seen_specs.append((host_path, sub_seen["SandboxFolder"], sub_seen["ReadOnly"].lower()))

    if seen_specs != expected_specs:
        raise IsolationProbeError(
            f"WSB MappedFolders mismatch: expected {expected_specs!r}, got {seen_specs!r}"
        )

    return {
        "valid": True,
        "wsb_path": str(resolved),
        "wsb_sha256": _sha256_bytes(raw),
        "input_dir": str(expected_input),
        "output_dir": str(expected_output),
    }


def prepare_probe(base: Path) -> Path:
    """Create a fresh, nonce-bound, tamper-evident offline WSB fixture (never launches VM).

    Trust assumption: ``base`` is an operator-controlled trusted parent directory.
    All fixture files are created exclusively (``CREATE_NEW`` / ``O_EXCL``) on a
    single handle without following symlinks or reparse points.
    """
    base = _check_safe_path(Path(base))
    base.mkdir(parents=True, exist_ok=True)
    root = Path(tempfile.mkdtemp(prefix="wsb-probe-", dir=base)).resolve()
    source, output = root / "input", root / "output"
    source.mkdir()
    output.mkdir()

    probe_nonce = secrets.token_hex(32)
    sentinel_bytes = SENTINEL.encode("utf-8")
    nonce_bytes = (probe_nonce + "\n").encode("utf-8")
    host_repo_escaped = str(REPO_ROOT.resolve()).replace("'", "''")
    script_bytes = (SCRIPT.strip().replace("__HOST_REPO_PATH__", host_repo_escaped) + "\n").encode("utf-8")

    _write_exclusive_regular_bytes(source / "sentinel.txt", sentinel_bytes)
    _write_exclusive_regular_bytes(source / "nonce.txt", nonce_bytes)
    _write_exclusive_regular_bytes(source / "probe.ps1", script_bytes)

    cfg = ET.Element("Configuration")
    for option in _REQUIRED_DISABLE_OPTIONS:
        ET.SubElement(cfg, option).text = "Disable"
    ET.SubElement(cfg, "ProtectedClient").text = "Enable"
    mapped = ET.SubElement(cfg, "MappedFolders")
    for host, guest, read_only in (
        (source, r"C:\OrchestraProbeIn", True),
        (output, r"C:\OrchestraProbeOut", False),
    ):
        folder = ET.SubElement(mapped, "MappedFolder")
        ET.SubElement(folder, "HostFolder").text = str(host)
        ET.SubElement(folder, "SandboxFolder").text = guest
        ET.SubElement(folder, "ReadOnly").text = str(read_only).lower()
    command = ET.SubElement(ET.SubElement(cfg, "LogonCommand"), "Command")
    command.text = _EXPECTED_LOGON_COMMAND

    ET.indent(cfg)
    wsb_bytes = ET.tostring(cfg, encoding="utf-8", xml_declaration=True)
    wsb_path = root / "probe.wsb"
    _write_exclusive_regular_bytes(wsb_path, wsb_bytes)

    wsb_info = validate_wsb_config(wsb_path)
    manifest = {
        "schema_version": 2,
        "probe_nonce": probe_nonce,
        "digests": {
            "probe.wsb": wsb_info["wsb_sha256"],
            "input/sentinel.txt": _sha256_bytes(sentinel_bytes),
            "input/nonce.txt": _sha256_bytes(nonce_bytes),
            "input/probe.ps1": _sha256_bytes(script_bytes),
        },
    }
    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    _write_exclusive_regular_bytes(root / "probe_manifest.json", manifest_bytes)
    return wsb_path


def _verify_manifest_integrity(root: Path, wsb_sha256: str) -> tuple[str, bytes]:
    manifest_path = root / "probe_manifest.json"
    raw = _read_regular_bytes(manifest_path, max_bytes=MAX_MANIFEST_BYTES)
    try:
        manifest = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise IsolationProbeError(f"Malformed probe_manifest.json: {exc}") from exc

    if not isinstance(manifest, dict) or manifest.get("schema_version") != 2:
        raise IsolationProbeError("Unsupported or missing probe_manifest.json schema_version")
    probe_nonce = manifest.get("probe_nonce")
    if not isinstance(probe_nonce, str) or not _NONCE_RE.fullmatch(probe_nonce):
        raise IsolationProbeError("Invalid probe_nonce in probe_manifest.json")

    digests = manifest.get("digests")
    if not isinstance(digests, dict):
        raise IsolationProbeError("Missing digests in probe_manifest.json")
    expected_files = ("probe.wsb", "input/sentinel.txt", "input/nonce.txt", "input/probe.ps1")
    sentinel_bytes = b""
    for rel in expected_files:
        expected_hash = digests.get(rel)
        if not isinstance(expected_hash, str) or not _SHA256_RE.fullmatch(expected_hash):
            raise IsolationProbeError(f"Missing or invalid digest for {rel}")
        if rel == "probe.wsb":
            actual_hash = wsb_sha256
        else:
            file_bytes = _read_regular_bytes(root / rel, max_bytes=MAX_WSB_BYTES)
            if rel == "input/sentinel.txt":
                sentinel_bytes = file_bytes
            actual_hash = _sha256_bytes(file_bytes)
        if not hmac.compare_digest(actual_hash, expected_hash):
            raise IsolationProbeError(f"Integrity mismatch (tampered artifact): {rel}")
    return probe_nonce, sentinel_bytes


def check_probe(path: Path) -> dict:
    """Validate WSB config, manifest integrity, and bounded guest result using handle-bound reads.

    NOTE: ``FIXTURE_PASS`` verifies synthetic fixture execution and per-probe
    nonce echo only; it does NOT attest hardware hypervisor identity or
    authorize production VM execution.
    """
    try:
        wsb_info = validate_wsb_config(Path(path))
        root = Path(wsb_info["wsb_path"]).parent
        expected_nonce, sentinel_bytes = _verify_manifest_integrity(root, str(wsb_info["wsb_sha256"]))
    except IsolationProbeError as exc:
        return {
            "status": "FIXTURE_FAIL",
            "reason": str(exc),
            "host_input_unchanged": False,
        }

    result_path = root / "output" / "result.json"
    try:
        raw_result = _read_regular_bytes(result_path, max_bytes=MAX_RESULT_BYTES)
    except _ProbeFileNotFoundError:
        return {
            "status": "PENDING",
            "reason": "No bounded guest result",
            "wsb_valid": True,
        }
    except IsolationProbeError as exc:
        return {
            "status": "FIXTURE_FAIL",
            "reason": f"Invalid guest result: {exc}",
            "host_input_unchanged": False,
        }

    try:
        data = json.loads(raw_result.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return {
            "status": "FIXTURE_FAIL",
            "reason": f"Invalid guest result JSON: {exc}",
            "host_input_unchanged": False,
        }

    if not isinstance(data, dict):
        return {
            "status": "FIXTURE_FAIL",
            "reason": "Guest result must be a JSON object",
            "host_input_unchanged": False,
        }

    extra_keys = set(data.keys()) - _ALLOWED_RESULT_KEYS
    missing_keys = _ALLOWED_RESULT_KEYS - set(data.keys())
    if extra_keys or missing_keys:
        return {
            "status": "FIXTURE_FAIL",
            "reason": f"Guest result schema mismatch (missing={sorted(missing_keys)}, extra={sorted(extra_keys)})",
            "host_input_unchanged": False,
        }

    write_test_absent = True
    try:
        _read_regular_bytes(root / "input" / "write-test.txt", max_bytes=1)
        write_test_absent = False
    except _ProbeFileNotFoundError:
        write_test_absent = True
    except IsolationProbeError:
        write_test_absent = False

    unchanged = sentinel_bytes.decode("utf-8") == SENTINEL and write_test_absent

    got_nonce = data.get("probe_nonce")
    nonce_ok = isinstance(got_nonce, str) and hmac.compare_digest(got_nonce, expected_nonce)
    passed = (
        nonce_ok
        and data.get("read_ok") is True
        and data.get("input_write_denied") is True
        and type(data.get("active_network_adapters")) is int
        and data["active_network_adapters"] == 0
        and data.get("host_repo_unreachable") is True
        and unchanged
    )
    return {
        "status": "FIXTURE_PASS" if passed else "FIXTURE_FAIL",
        "nonce_verified": nonce_ok,
        "host_input_unchanged": unchanged,
        "evidence_boundary": "synthetic_wsb_fixture_only_not_vm_attestation",
        "guest_result": data,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", type=Path)
    args = parser.parse_args()
    if args.check:
        print(json.dumps(check_probe(args.check), indent=2))
    else:
        print(prepare_probe(REPO_ROOT / ".runtime" / "isolation_probes"))
        print("Not launched. Trusted operator must inspect the config and run it locally.")


if __name__ == "__main__":
    main()
