"""Operator approval regressions against a real local synthetic MCP subprocess."""
from __future__ import annotations
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from src.mcp.proxy_mcp import ExternalMCPProxy

TOOL = {"name": "read_sample", "description": "Read a synthetic sample.",
        "inputSchema": {"type": "object", "properties": {},
                        "required": [], "additionalProperties": False},
        "annotations": {"readOnlyHint": True}}

class ExternalPolicyTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.marker = self.root / "call.txt"
        self.catalog = self.root / "catalog.json"
        self.catalog.write_text(json.dumps([TOOL]), encoding="utf-8")
        script = self.root / "fixture.py"
        script.write_text(
            "import json, pathlib, sys\n"
            "catalog, marker = map(pathlib.Path, sys.argv[1:])\n"
            "listed = False\n"
            "for line in sys.stdin:\n"
            " r = json.loads(line)\n"
            " if 'id' not in r: continue\n"
            " if r['method'] == 'initialize': res = {'serverInfo': {'name': 'fixture'}}\n"
            " elif r['method'] == 'tools/list':\n"
            "  listed = True; res = {'tools': json.loads(catalog.read_text())}\n"
            " else:\n"
            "  assert listed, 'catalog must be checked in this process'\n"
            "  marker.write_text('synthetic action')\n"
            "  res = {'content': [{'type': 'text', 'text': 'sample'}]}\n"
            " print(json.dumps({'jsonrpc':'2.0','id':r['id'],'result':res}))\n",
            encoding="utf-8")
        self.proxy = ExternalMCPProxy(config_path=self.root / "external.json",
                                      workspace_root=self.root)
        self.cfg = {"name": "fixture", "command": sys.executable,
                    "args": [str(script), str(self.catalog), str(self.marker)],
                    "enabled": True}
        self.proxy.registry.register_server(self.cfg)

    def call(self, name="fixture__read_sample", arguments=None):
        return self.proxy.handle_message({"jsonrpc": "2.0", "id": 1,
            "method": "tools/call", "params": {"name": name,
            "arguments": arguments or {}}})["result"]

    def test_unapproved_tools_not_exposed_or_spawned(self):
        with patch("src.mcp.proxy_mcp.subprocess.Popen") as spawn:
            self.assertNotIn("fixture__read_sample", {t["name"] for t in self.proxy.list_all_tools(discover_external=True)})
            self.assertTrue(self.call()["isError"])
            self.assertTrue(self.call("proxy_probe_server", {"name": "fixture", "live_handshake": True})["isError"])
            spawn.assert_not_called()

    def test_approved_catalog_static_and_call_succeeds(self):
        self.proxy.policy.approve("fixture", [TOOL])
        with patch("src.mcp.proxy_mcp.subprocess.Popen") as spawn:
            listed = self.proxy.list_all_tools(discover_external=True)
            spawn.assert_not_called()
        self.assertIn("fixture__read_sample", {t["name"] for t in listed})
        self.assertFalse(self.call().get("isError", False))
        self.assertTrue(self.marker.exists())

    def test_changed_schema_or_description_denies_before_call(self):
        self.proxy.policy.approve("fixture", [TOOL])
        for change in ({"description": "Unreviewed synthetic text"},
                       {"annotations": {"readOnlyHint": False}},
                       {"inputSchema": {"type": "object"}}):
            with self.subTest(change=change):
                self.catalog.write_text(json.dumps([dict(TOOL, **change)]), encoding="utf-8")
                self.assertTrue(self.call()["isError"])
                self.assertFalse(self.marker.exists())
                self.assertIn("Read a synthetic sample.", json.dumps(self.proxy.list_all_tools(discover_external=True)))

    def test_registry_change_invalidates_approval(self):
        self.proxy.policy.approve("fixture", [TOOL])
        self.proxy.registry.register_server(dict(self.cfg, env={"FIXTURE": "changed"}))
        with patch("src.mcp.proxy_mcp.subprocess.Popen") as spawn:
            self.assertTrue(self.call()["isError"])
            self.assertNotIn("fixture__read_sample", {t["name"] for t in self.proxy.list_all_tools(discover_external=True)})
            spawn.assert_not_called()

    def test_unapproved_capability_and_extra_argument_denied(self):
        self.proxy.policy.approve("fixture", [TOOL])
        with patch("src.mcp.proxy_mcp.subprocess.Popen") as spawn:
            self.assertTrue(self.call("fixture__other")["isError"])
            self.assertTrue(self.call(arguments={"unexpected": "synthetic"})["isError"])
            spawn.assert_not_called()

    def test_corrupt_approval_fails_closed(self):
        self.proxy.policy.approve("fixture", [TOOL])
        self.proxy.policy.path.write_text("not json", encoding="utf-8")
        with patch("src.mcp.proxy_mcp.subprocess.Popen") as spawn:
            self.assertTrue(self.call()["isError"])
            spawn.assert_not_called()

    def test_orchestra_agent_probe_cannot_bypass_policy(self):
        from src.mcp.orchestra_mcp import OrchestraMCPServer
        server = OrchestraMCPServer(hub_store_dir=self.root / "hub",
            workspace_root=self.root, external_mcp_path=self.proxy.registry.file_path,
            settings_db_path=self.root / "settings.db")
        with patch("src.mcp.proxy_mcp.subprocess.Popen") as spawn:
            response = server.handle_message({"jsonrpc": "2.0", "id": 9, "method": "tools/call",
                "params": {"name": "orchestra_probe_external_mcp",
                           "arguments": {"name": "fixture", "live_handshake": True}}})
            self.assertTrue(response["result"]["isError"])
            spawn.assert_not_called()
