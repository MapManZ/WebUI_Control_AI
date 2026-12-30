"""Prepare and validate an offline Windows Sandbox acceptance fixture (Tier 2 P0-A).

Never launches a VM automatically. This is a tamper-evident synthetic boundary
probe, not an isolated production Worker backend or hardware hypervisor
attestation. Run only in a trusted operator terminal. The generated WSB maps
two fresh fixture directories, never a repository or a user profile.
"""
from __future__ import annotations

import argparse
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


def _is_link_or_junction(path: Path) -> bool:
    return path.is_symlink() or (hasattr(os.path, "isjunction") and os.path.isjunction(path))


def _check_safe_path(path: Path) -> Path:
    text = os.fspath(path)
    if "\x00" in text:
        raise IsolationProbeError("Path contains NUL byte")
    if _is_link_or_junction(path):
        raise IsolationProbeError(f"Symlink or NTFS junction is disallowed: {path}")
    for parent in path.parents:
        if parent.exists() and _is_link_or_junction(parent):
            raise IsolationProbeError(f"Symlink or junction parent is disallowed: {parent}")
    return path.resolve()


def _read_regular_bytes(path: Path, *, max_bytes: int) -> bytes:
    """Safely read a regular, single-link, non-symlink file with bounded size."""
    resolved = _check_safe_path(path)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(resolved), flags)
    except OSError as exc:
        raise IsolationProbeError(f"Cannot open file {resolved}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise IsolationProbeError(f"Not a regular file: {resolved}")
        if st.st_nlink > 1:
            raise IsolationProbeError(f"Hard-linked file is disallowed (st_nlink={st.st_nlink}): {resolved}")
        if st.st_size > max_bytes:
            raise IsolationProbeError(
                f"File exceeds max_bytes={max_bytes} (size={st.st_size}): {resolved}"
            )
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise IsolationProbeError(f"File exceeded max_bytes={max_bytes} during read: {resolved}")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _path_touches_protected(path: Path) -> bool:
    norm = str(path.resolve()).replace("\\", "/").lower()
    repo_norm = str(REPO_ROOT.resolve()).replace("\\", "/").lower()
    if norm == repo_norm or norm.startswith(repo_norm + "/"):
        # Allow fixtures explicitly placed inside REPO_ROOT/.runtime/isolation_probes
        allowed_prefix = repo_norm + "/.runtime/isolation_probes/"
        if not norm.startswith(allowed_prefix):
            return True
    return any(marker in norm for marker in _PROTECTED_MARKERS)


def validate_wsb_config(wsb_path: Path) -> dict[str, object]:
    """Fail-closed validation of a generated ``.wsb`` Windows Sandbox configuration."""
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

    if cfg.tag != "Configuration":
        raise IsolationProbeError(f"Unexpected WSB root tag: {cfg.tag!r}")

    for option in _REQUIRED_DISABLE_OPTIONS:
        val = (cfg.findtext(option) or "").strip()
        if val != "Disable":
            raise IsolationProbeError(f"WSB option {option!r} must be 'Disable', got {val!r}")

    protected_client = (cfg.findtext("ProtectedClient") or "").strip()
    if protected_client != "Enable":
        raise IsolationProbeError(
            f"WSB option 'ProtectedClient' must be 'Enable', got {protected_client!r}"
        )

    cmd = (cfg.findtext("LogonCommand/Command") or "").strip()
    if cmd != _EXPECTED_LOGON_COMMAND:
        raise IsolationProbeError(f"Unexpected WSB LogonCommand: {cmd!r}")

    folders = cfg.findall("MappedFolders/MappedFolder")
    if len(folders) != 2:
        raise IsolationProbeError(f"WSB must map exactly 2 fixture folders, found {len(folders)}")

    expected_input = (root_dir / "input").resolve()
    expected_output = (root_dir / "output").resolve()
    expected_specs = [
        (expected_input, r"C:\OrchestraProbeIn", "true"),
        (expected_output, r"C:\OrchestraProbeOut", "false"),
    ]
    seen_specs: list[tuple[Path, str, str]] = []
    for folder in folders:
        host_raw = (folder.findtext("HostFolder") or "").strip()
        guest_raw = (folder.findtext("SandboxFolder") or "").strip()
        ro_raw = (folder.findtext("ReadOnly") or "").strip().lower()
        if not host_raw or not guest_raw:
            raise IsolationProbeError("MappedFolder missing HostFolder or SandboxFolder")
        host_path = _check_safe_path(Path(host_raw))
        if _path_touches_protected(host_path):
            raise IsolationProbeError(f"MappedFolder targets protected host path: {host_path}")
        seen_specs.append((host_path, guest_raw, ro_raw))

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
    """Create a fresh, nonce-bound, tamper-evident offline WSB fixture (never launches VM)."""
    base = _check_safe_path(Path(base))
    base.mkdir(parents=True, exist_ok=True)
    root = Path(tempfile.mkdtemp(prefix="wsb-probe-", dir=base)).resolve()
    source, output = root / "input", root / "output"
    source.mkdir()
    output.mkdir()

    probe_nonce = secrets.token_hex(32)  # 256-bit anti-replay challenge
    sentinel_path = source / "sentinel.txt"
    nonce_path = source / "nonce.txt"
    script_path = source / "probe.ps1"

    sentinel_bytes = SENTINEL.encode("utf-8")
    nonce_bytes = (probe_nonce + "\n").encode("utf-8")
    host_repo_escaped = str(REPO_ROOT.resolve()).replace("'", "''")
    script_text = SCRIPT.strip().replace("__HOST_REPO_PATH__", host_repo_escaped) + "\n"
    script_bytes = script_text.encode("utf-8")

    sentinel_path.write_bytes(sentinel_bytes)
    nonce_path.write_bytes(nonce_bytes)
    script_path.write_bytes(script_bytes)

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

    wsb_path = root / "probe.wsb"
    ET.indent(cfg)
    ET.ElementTree(cfg).write(wsb_path, encoding="utf-8", xml_declaration=True)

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
    (root / "probe_manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return wsb_path


def _verify_manifest_integrity(root: Path, wsb_sha256: str) -> str:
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
    for rel in expected_files:
        expected_hash = digests.get(rel)
        if not isinstance(expected_hash, str) or not _SHA256_RE.fullmatch(expected_hash):
            raise IsolationProbeError(f"Missing or invalid digest for {rel}")
        actual_hash = (
            wsb_sha256
            if rel == "probe.wsb"
            else _sha256_bytes(_read_regular_bytes(root / rel, max_bytes=MAX_WSB_BYTES))
        )
        if not hmac.compare_digest(actual_hash, expected_hash):
            raise IsolationProbeError(f"Integrity mismatch (tampered artifact): {rel}")
    return probe_nonce


def check_probe(path: Path) -> dict:
    """Validate WSB config, manifest integrity, and bounded guest result.

    NOTE: ``FIXTURE_PASS`` verifies synthetic fixture execution and per-probe
    nonce echo only; it does NOT attest hardware hypervisor identity or
    authorize production VM execution.
    """
    try:
        wsb_info = validate_wsb_config(Path(path))
        root = Path(wsb_info["wsb_path"]).parent
        expected_nonce = _verify_manifest_integrity(root, str(wsb_info["wsb_sha256"]))
    except IsolationProbeError as exc:
        return {
            "status": "FIXTURE_FAIL",
            "reason": str(exc),
            "host_input_unchanged": False,
        }

    result_path = root / "output" / "result.json"
    if not result_path.exists() and not _is_link_or_junction(result_path):
        return {
            "status": "PENDING",
            "reason": "No bounded guest result",
            "wsb_valid": True,
        }

    try:
        raw_result = _read_regular_bytes(result_path, max_bytes=MAX_RESULT_BYTES)
        data = json.loads(raw_result.decode("utf-8-sig"))
    except (IsolationProbeError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return {
            "status": "FIXTURE_FAIL",
            "reason": f"Invalid guest result: {exc}",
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

    sentinel_bytes = _read_regular_bytes(root / "input" / "sentinel.txt", max_bytes=MAX_RESULT_BYTES)
    unchanged = (
        sentinel_bytes.decode("utf-8") == SENTINEL
        and not (root / "input" / "write-test.txt").exists()
        and not _is_link_or_junction(root / "input" / "write-test.txt")
    )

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
