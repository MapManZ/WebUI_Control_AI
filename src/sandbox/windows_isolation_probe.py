"""Prepare an offline Windows Sandbox acceptance fixture, never launch a VM.

This is a synthetic boundary probe, not an isolated production Worker backend.
Run only in a trusted operator terminal. The generated WSB maps two fresh
fixture directories, not a repository or a user profile.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import tempfile
import xml.etree.ElementTree as ET

REPO_ROOT = Path(__file__).resolve().parents[2]
SENTINEL = "synthetic read-only fixture"
SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$inputPath = 'C:\OrchestraProbeIn\sentinel.txt'
$outputPath = 'C:\OrchestraProbeOut\result.json'
$readOk = (Get-Content -LiteralPath $inputPath -Raw).Trim() -eq 'synthetic read-only fixture'
$writeDenied = $false
try { Set-Content -LiteralPath 'C:\OrchestraProbeIn\write-test.txt' -Value 'synthetic' -ErrorAction Stop }
catch { $writeDenied = $true }
$networkAdapters = @(Get-NetAdapter -ErrorAction Stop | Where-Object Status -eq 'Up').Count
@{ read_ok = $readOk; input_write_denied = $writeDenied; active_network_adapters = $networkAdapters } |
    ConvertTo-Json -Compress | Set-Content -LiteralPath $outputPath -Encoding UTF8
"""


def prepare_probe(base: Path) -> Path:
    base = Path(base).resolve()
    base.mkdir(parents=True, exist_ok=True)
    root = Path(tempfile.mkdtemp(prefix="wsb-probe-", dir=base))
    source, output = root / "input", root / "output"
    source.mkdir()
    output.mkdir()
    (source / "sentinel.txt").write_text(SENTINEL, encoding="utf-8")
    (source / "probe.ps1").write_text(SCRIPT.strip() + "\n", encoding="utf-8")
    cfg = ET.Element("Configuration")
    for option in ("Networking", "vGPU", "AudioInput", "VideoInput", "PrinterRedirection", "ClipboardRedirection"):
        ET.SubElement(cfg, option).text = "Disable"
    ET.SubElement(cfg, "ProtectedClient").text = "Enable"
    mapped = ET.SubElement(cfg, "MappedFolders")
    for host, guest, read_only in ((source, r"C:\OrchestraProbeIn", True),
                                   (output, r"C:\OrchestraProbeOut", False)):
        folder = ET.SubElement(mapped, "MappedFolder")
        ET.SubElement(folder, "HostFolder").text = str(host)
        ET.SubElement(folder, "SandboxFolder").text = guest
        ET.SubElement(folder, "ReadOnly").text = str(read_only).lower()
    command = ET.SubElement(ET.SubElement(cfg, "LogonCommand"), "Command")
    command.text = r"powershell.exe -NoProfile -NonInteractive -File C:\OrchestraProbeIn\probe.ps1"
    path = root / "probe.wsb"
    ET.indent(cfg)
    ET.ElementTree(cfg).write(path, encoding="utf-8", xml_declaration=True)
    return path


def check_probe(path: Path) -> dict:
    """Check a synthetic fixture result only; it does not attest a VM identity."""
    root = Path(path).resolve().parent
    result = root / "output" / "result.json"
    if not result.is_file() or result.stat().st_size > 4096:
        return {"status": "PENDING", "reason": "No bounded guest result"}
    data = json.loads(result.read_text(encoding="utf-8-sig"))
    unchanged = ((root / "input" / "sentinel.txt").read_text(encoding="utf-8") == SENTINEL
                 and not (root / "input" / "write-test.txt").exists())
    passed = (isinstance(data, dict) and data.get("read_ok") is True
              and data.get("input_write_denied") is True
              and type(data.get("active_network_adapters")) is int
              and data["active_network_adapters"] == 0 and unchanged)
    return {"status": "FIXTURE_PASS" if passed else "FIXTURE_FAIL",
            "host_input_unchanged": unchanged,
            "guest_result": data}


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
