import tempfile
from pathlib import Path
import unittest
import xml.etree.ElementTree as ET
from src.sandbox.windows_isolation_probe import prepare_probe, check_probe


class WindowsIsolationProbeTests(unittest.TestCase):
    def test_only_fresh_fixture_folders_and_offline_settings(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = prepare_probe(Path(tmp))
            cfg = ET.parse(path).getroot()
            for key in ("Networking", "vGPU", "ClipboardRedirection", "AudioInput", "VideoInput", "PrinterRedirection"):
                self.assertEqual(cfg.findtext(key), "Disable")
            self.assertEqual(cfg.findtext("ProtectedClient"), "Enable")
            folders = cfg.findall("MappedFolders/MappedFolder")
            self.assertEqual(len(folders), 2)
            self.assertEqual([f.findtext("ReadOnly") for f in folders], ["true", "false"])
            self.assertEqual([Path(f.findtext("HostFolder")) for f in folders],
                             [path.parent / "input", path.parent / "output"])
            self.assertEqual(check_probe(path)["status"], "PENDING")
