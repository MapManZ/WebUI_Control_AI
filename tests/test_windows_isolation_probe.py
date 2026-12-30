"""Tests for Tier 2 P0-A offline Windows Sandbox probe hardening."""
from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import unittest
import xml.etree.ElementTree as ET

from src.sandbox.windows_isolation_probe import (
    IsolationProbeError,
    REPO_ROOT,
    check_probe,
    prepare_probe,
    validate_wsb_config,
)


class WindowsIsolationProbeTests(unittest.TestCase):
    def _write_valid_guest_result(self, wsb_path: Path, **overrides) -> Path:
        manifest = json.loads((wsb_path.parent / "probe_manifest.json").read_text(encoding="utf-8"))
        payload = {
            "probe_nonce": manifest["probe_nonce"],
            "read_ok": True,
            "input_write_denied": True,
            "active_network_adapters": 0,
            "host_repo_unreachable": True,
        }
        payload.update(overrides)
        result_path = wsb_path.parent / "output" / "result.json"
        result_path.write_text(json.dumps(payload), encoding="utf-8")
        return result_path

    def test_only_fresh_fixture_folders_and_offline_settings(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = prepare_probe(Path(tmp))
            cfg = ET.parse(path).getroot()
            for key in (
                "Networking",
                "vGPU",
                "ClipboardRedirection",
                "AudioInput",
                "VideoInput",
                "PrinterRedirection",
            ):
                self.assertEqual(cfg.findtext(key), "Disable")
            self.assertEqual(cfg.findtext("ProtectedClient"), "Enable")
            folders = cfg.findall("MappedFolders/MappedFolder")
            self.assertEqual(len(folders), 2)
            self.assertEqual([f.findtext("ReadOnly") for f in folders], ["true", "false"])
            self.assertEqual(
                [Path(f.findtext("HostFolder")) for f in folders],
                [path.parent / "input", path.parent / "output"],
            )
            pending = check_probe(path)
            self.assertEqual(pending["status"], "PENDING")
            self.assertTrue(pending["wsb_valid"])

    def test_valid_nonce_bound_result_passes_and_marks_synthetic_boundary(self):
        with tempfile.TemporaryDirectory() as tmp:
            wsb = prepare_probe(Path(tmp))
            self._write_valid_guest_result(wsb)
            res = check_probe(wsb)
            self.assertEqual(res["status"], "FIXTURE_PASS")
            self.assertTrue(res["nonce_verified"])
            self.assertTrue(res["host_input_unchanged"])
            self.assertEqual(res["evidence_boundary"], "synthetic_wsb_fixture_only_not_vm_attestation")

    def test_replayed_or_wrong_nonce_and_extra_schema_keys_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            wsb = prepare_probe(Path(tmp))
            # 1) Wrong / replayed nonce
            self._write_valid_guest_result(wsb, probe_nonce="0" * 64)
            res_bad_nonce = check_probe(wsb)
            self.assertEqual(res_bad_nonce["status"], "FIXTURE_FAIL")
            self.assertFalse(res_bad_nonce["nonce_verified"])

            # 2) Unknown extra key in result.json
            self._write_valid_guest_result(wsb, unexpected_key=True)
            res_extra = check_probe(wsb)
            self.assertEqual(res_extra["status"], "FIXTURE_FAIL")

            # 3) Active network adapter > 0 or bool-as-int (True == 1) rejected
            self._write_valid_guest_result(wsb, active_network_adapters=1)
            self.assertEqual(check_probe(wsb)["status"], "FIXTURE_FAIL")
            self._write_valid_guest_result(wsb, active_network_adapters=False)
            self.assertEqual(check_probe(wsb)["status"], "FIXTURE_FAIL")

            # 4) Host repo reachable -> fail
            self._write_valid_guest_result(wsb, host_repo_unreachable=False)
            self.assertEqual(check_probe(wsb)["status"], "FIXTURE_FAIL")

    def test_tampered_wsb_networking_dtd_or_protected_mount_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            wsb = prepare_probe(Path(tmp))
            orig = wsb.read_text(encoding="utf-8")

            # 1) Enabling Networking in WSB rejected
            wsb.write_text(orig.replace("<Networking>Disable</Networking>", "<Networking>Enable</Networking>"), encoding="utf-8")
            with self.assertRaisesRegex(IsolationProbeError, "Networking"):
                validate_wsb_config(wsb)
            self.assertEqual(check_probe(wsb)["status"], "FIXTURE_FAIL")

            # 2) Mapping REPO_ROOT rejected
            wsb.write_text(orig.replace(str(wsb.parent / "input"), str(REPO_ROOT)), encoding="utf-8")
            with self.assertRaisesRegex(IsolationProbeError, "protected host path"):
                validate_wsb_config(wsb)

            # 3) XML DTD/ENTITY injection rejected
            wsb.write_text("<!DOCTYPE Configuration><Configuration/>", encoding="utf-8")
            with self.assertRaisesRegex(IsolationProbeError, "DTD/ENTITY"):
                validate_wsb_config(wsb)

    def test_tampered_sentinel_or_hardlinked_or_oversized_result_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            wsb = prepare_probe(Path(tmp))
            result_path = self._write_valid_guest_result(wsb)

            # 1) Hard-linked result.json rejected
            alias = wsb.parent / "output" / "alias.json"
            os.link(result_path, alias)
            try:
                self.assertEqual(check_probe(wsb)["status"], "FIXTURE_FAIL")
            finally:
                alias.unlink(missing_ok=True)
            self.assertEqual(check_probe(wsb)["status"], "FIXTURE_PASS")

            # 2) Oversized result.json (> 4096 bytes) rejected
            result_path.write_text(" " * 5000, encoding="utf-8")
            self.assertEqual(check_probe(wsb)["status"], "FIXTURE_FAIL")

            # 3) Tampered input/sentinel.txt fails manifest digest verification
            self._write_valid_guest_result(wsb)
            (wsb.parent / "input" / "sentinel.txt").write_text("tampered", encoding="utf-8")
            res = check_probe(wsb)
            self.assertEqual(res["status"], "FIXTURE_FAIL")
            self.assertIn("tampered", res["reason"].lower())

    def test_duplicate_and_unexpected_xml_elements_and_attributes_rejected(self):
        """P2 regression: closed XML schema rejects duplicate/conflicting policy elements,
        unexpected elements, and unexpected XML attributes."""
        with tempfile.TemporaryDirectory() as tmp:
            wsb = prepare_probe(Path(tmp))
            orig = wsb.read_text(encoding="utf-8")

            # 1) Duplicate conflicting <Networking> element
            dup_net = orig.replace(
                "<Networking>Disable</Networking>",
                "<Networking>Disable</Networking><Networking>Enable</Networking>",
            )
            wsb.write_text(dup_net, encoding="utf-8")
            with self.assertRaisesRegex(IsolationProbeError, "Duplicate WSB policy element"):
                validate_wsb_config(wsb)

            # 2) Unexpected top-level element
            extra_el = orig.replace("</Configuration>", "<MemoryInMB>4096</MemoryInMB></Configuration>")
            wsb.write_text(extra_el, encoding="utf-8")
            with self.assertRaisesRegex(IsolationProbeError, "Unexpected WSB policy element"):
                validate_wsb_config(wsb)

            # 3) Unexpected XML attribute on policy element
            attr_el = orig.replace("<Networking>Disable</Networking>", '<Networking x="1">Disable</Networking>')
            wsb.write_text(attr_el, encoding="utf-8")
            with self.assertRaisesRegex(IsolationProbeError, "Unexpected XML attributes"):
                validate_wsb_config(wsb)

    def test_windows_reparse_point_and_exclusive_write_guards(self):
        """P1/P2 regression: NTFS junction in output/path fails closed at handle level,
        and _write_exclusive_regular_bytes refuses to overwrite existing files."""
        import subprocess
        from src.sandbox.windows_isolation_probe import _write_exclusive_regular_bytes

        with tempfile.TemporaryDirectory() as tmp:
            wsb = prepare_probe(Path(tmp))
            # Exclusive write refuses existing file
            with self.assertRaises(IsolationProbeError):
                _write_exclusive_regular_bytes(wsb, b"overwrite")

            if os.name == "nt":
                # Replace output dir with an NTFS junction pointing elsewhere -> check_probe fails closed
                other = Path(tmp) / "other_output"
                other.mkdir()
                self._write_valid_guest_result(wsb)
                result_copy = (wsb.parent / "output" / "result.json").read_bytes()
                (other / "result.json").write_bytes(result_copy)
                (wsb.parent / "output" / "result.json").unlink()
                (wsb.parent / "output").rmdir()
                mk = subprocess.run(
                    ["cmd", "/c", "mklink", "/J", str(wsb.parent / "output"), str(other)],
                    capture_output=True,
                    text=True,
                    check=False,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
                self.assertEqual(mk.returncode, 0, mk.stderr or mk.stdout)
                try:
                    res = check_probe(wsb)
                    self.assertEqual(res["status"], "FIXTURE_FAIL")
                finally:
                    if (wsb.parent / "output").exists():
                        os.rmdir(wsb.parent / "output")


if __name__ == "__main__":
    unittest.main()
