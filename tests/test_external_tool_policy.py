"""Operator approval regressions against a real local synthetic MCP subprocess."""
from __future__ import annotations
import json
import os
from pathlib import Path
import sys
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
import tempfile
import unittest
from unittest.mock import patch

from src.mcp.proxy_mcp import ExternalMCPProxy

TOOL = {"name": "read_sample", "description": "Read a synthetic sample.",
        "inputSchema": {"type": "object", "properties": {"message": {"type": "string"}},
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
            "  marker.write_text(json.dumps(r['params']['arguments']))\n"
            "  res = {'content': [{'type': 'text', 'text': 'sample'}]}\n"
            " print(json.dumps({'jsonrpc':'2.0','id':r['id'],'result':res}))\n",
            encoding="utf-8")
        with patch.dict(os.environ, {"ORCHESTRA_ACTION_SIGNING_KEY": "k" * 43}):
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

    def envelope(self, arguments=None, name="fixture__read_sample"):
        arguments = {} if arguments is None else arguments
        claims = self.proxy.reviewed_call_claims(name, arguments)
        return {"arguments": arguments, "action_grant":
                self.proxy.action_policy.issue("external_mcp_call", claims)}

    def test_unapproved_tools_not_exposed_or_spawned(self):
        with patch("src.mcp.proxy_mcp.subprocess.Popen") as spawn:
            self.assertNotIn("fixture__read_sample", {t["name"] for t in self.proxy.list_all_tools(discover_external=True)})
            self.assertTrue(self.call()["isError"])
            self.assertTrue(self.call("proxy_probe_server", {"name": "fixture", "live_handshake": True})["isError"])
            spawn.assert_not_called()

    def test_reviewed_capability_alone_cannot_dispatch(self):
        self.proxy.policy.approve("fixture", [TOOL])
        with patch("src.mcp.proxy_mcp.subprocess.Popen") as spawn:
            result = self.call()
            self.assertTrue(result.get("isError", False))
            self.assertTrue(self.call(arguments={"arguments": {}, "action_grant": "invalid"})["isError"])
            self.assertTrue(self.call("proxy_probe_server", {"name": "fixture", "live_handshake": True})["isError"])
            spawn.assert_not_called()
        self.assertFalse(self.marker.exists())

    def test_approved_catalog_static_and_call_succeeds(self):
        self.proxy.policy.approve("fixture", [TOOL])
        with patch("src.mcp.proxy_mcp.subprocess.Popen") as spawn:
            listed = self.proxy.list_all_tools(discover_external=True)
            spawn.assert_not_called()
        self.assertIn("fixture__read_sample", {t["name"] for t in listed})
        self.assertFalse(self.call(arguments=self.envelope()).get("isError", False))
        self.assertTrue(self.marker.exists())

    def test_exact_arguments_and_replay_denied_before_spawn(self):
        self.proxy.policy.approve("fixture", [TOOL])
        envelope = self.envelope({"message": "reviewed"})
        with patch("src.mcp.proxy_mcp.subprocess.Popen") as spawn:
            changed = dict(envelope, arguments={"message": "changed"})
            self.assertTrue(self.call(arguments=changed)["isError"])
            spawn.assert_not_called()
        self.assertFalse(self.call(arguments=envelope).get("isError", False))
        self.assertEqual(json.loads(self.marker.read_text()), {"message": "reviewed"})
        self.marker.unlink()
        with patch("src.mcp.proxy_mcp.subprocess.Popen") as spawn:
            self.assertTrue(self.call(arguments=envelope)["isError"])
            spawn.assert_not_called()
        self.assertFalse(self.marker.exists())

    def test_operator_cli_issues_usable_grant(self):
        self.proxy.policy.approve("fixture", [TOOL])
        reviewed = self.root / "reviewed.json"
        reviewed.write_text(json.dumps({"tool": "fixture__read_sample", "arguments": {"message": "cli"}}))
        repo = Path(__file__).resolve().parents[1]
        env = dict(os.environ, ORCHESTRA_ACTION_SIGNING_KEY="k" * 43)
        issued = subprocess.run(
            [sys.executable, "-m", "src.orchestra.authorize_action",
             "--runtime", str(self.root / ".runtime"), "issue", "--action", "external_mcp_call",
             "--registry", str(self.proxy.registry.file_path), "--workspace-root", str(self.root),
             "--arguments", str(reviewed)], cwd=repo, env=env, capture_output=True,
            text=True, timeout=15, check=True)
        result = self.call(arguments={"arguments": {"message": "cli"}, "action_grant": issued.stdout.strip()})
        self.assertFalse(result.get("isError", False), result)
        self.assertEqual(json.loads(self.marker.read_text()), {"message": "cli"})

    def test_stop_and_registration_revision_invalidate_grants(self):
        self.proxy.policy.approve("fixture", [TOOL])
        envelope = self.envelope()
        self.proxy.action_policy.set_stopped(True)
        with patch("src.mcp.proxy_mcp.subprocess.Popen") as spawn:
            self.assertTrue(self.call(arguments=envelope)["isError"])
            self.proxy.action_policy.set_stopped(False)
            self.assertTrue(self.call(arguments=envelope)["isError"])
            envelope = self.envelope()
            self.proxy.registry.register_server(self.cfg)
            self.proxy.policy.approve("fixture", [TOOL])
            self.assertTrue(self.call(arguments=envelope)["isError"])
            spawn.assert_not_called()
        self.assertFalse(self.marker.exists())

    def test_changed_schema_or_description_denies_before_call(self):
        self.proxy.policy.approve("fixture", [TOOL])
        for change in ({"description": "Unreviewed synthetic text"},
                       {"annotations": {"readOnlyHint": False}},
                       {"inputSchema": {"type": "object"}}):
            with self.subTest(change=change):
                self.catalog.write_text(json.dumps([dict(TOOL, **change)]), encoding="utf-8")
                self.assertTrue(self.call(arguments=self.envelope())["isError"])
                self.assertFalse(self.marker.exists())
                self.assertIn("Read a synthetic sample.", json.dumps(self.proxy.list_all_tools(discover_external=True)))

    def test_registry_change_invalidates_approval(self):
        self.proxy.policy.approve("fixture", [TOOL])
        envelope = self.envelope()
        self.proxy.registry.register_server(dict(self.cfg, env={"FIXTURE": "changed"}))
        with patch("src.mcp.proxy_mcp.subprocess.Popen") as spawn:
            self.assertTrue(self.call(arguments=envelope)["isError"])
            self.assertNotIn("fixture__read_sample", {t["name"] for t in self.proxy.list_all_tools(discover_external=True)})
            spawn.assert_not_called()

    def test_unapproved_capability_and_extra_argument_denied(self):
        self.proxy.policy.approve("fixture", [TOOL])
        with patch("src.mcp.proxy_mcp.subprocess.Popen") as spawn:
            envelope = self.envelope()
            self.assertTrue(self.call("fixture__other", envelope)["isError"])
            self.assertTrue(self.call(arguments=dict(envelope, arguments={"unexpected": "synthetic"}))["isError"])
            spawn.assert_not_called()

    def test_corrupt_approval_fails_closed(self):
        self.proxy.policy.approve("fixture", [TOOL])
        envelope = self.envelope()
        self.proxy.policy.path.write_text("not json", encoding="utf-8")
        with patch("src.mcp.proxy_mcp.subprocess.Popen") as spawn:
            self.assertTrue(self.call(arguments=envelope)["isError"])
            spawn.assert_not_called()

    def test_orchestra_agent_probe_cannot_bypass_policy(self):
        from src.mcp.orchestra_mcp import OrchestraMCPServer
        server = OrchestraMCPServer(hub_store_dir=self.root / "hub",
            workspace_root=self.root, external_mcp_path=self.proxy.registry.file_path,
            settings_db_path=self.root / "settings.db")
        self.proxy.policy.approve("fixture", [TOOL])
        with patch("src.mcp.proxy_mcp.subprocess.Popen") as spawn:
            response = server.handle_message({"jsonrpc": "2.0", "id": 9, "method": "tools/call",
                "params": {"name": "orchestra_probe_external_mcp",
                           "arguments": {"name": "fixture", "live_handshake": True}}})
            self.assertTrue(response["result"]["isError"])
            spawn.assert_not_called()

    def test_removed_registration_does_not_revive_approval(self):
        self.proxy.policy.approve("fixture", [TOOL])
        envelope = self.envelope()
        self.assertTrue(self.proxy.registry.remove_server("fixture"))
        self.proxy.registry.register_server(self.cfg)
        self.assertTrue(self.call(arguments=envelope).get("isError", False))
        self.assertFalse(self.marker.exists())

    def test_restoring_old_configuration_requires_new_approval(self):
        self.proxy.policy.approve("fixture", [TOOL])
        envelope = self.envelope()
        self.proxy.registry.replace_map({"fixture": dict(self.cfg, enabled=False)})
        self.proxy.registry.replace_map({"fixture": self.cfg})
        self.assertTrue(self.call(arguments=envelope).get("isError", False))
        self.assertFalse(self.marker.exists())

    def test_boolean_and_numeric_contract_values_are_not_equivalent(self):
        self.proxy.policy.approve("fixture", [TOOL])
        self.catalog.write_text(json.dumps([dict(TOOL, annotations={"readOnlyHint": 1})]), encoding="utf-8")
        self.assertTrue(self.call(arguments=self.envelope()).get("isError", False))
        self.assertFalse(self.marker.exists())


    @unittest.skipUnless(os.name == "nt", "Windows owned Job Object acceptance")
    def test_job_assignment_failure_never_starts_registered_executable(self):
        script = self.root / "startup_fixture.py"
        script.write_text("import pathlib,sys;pathlib.Path(sys.argv[1]).write_text('started')",
                          encoding="utf-8")
        self.proxy.registry.register_server(dict(self.cfg, args=[str(script), str(self.marker)]))
        self.proxy.policy.approve("fixture", [TOOL])
        with patch("src.mcp.proxy_mcp.JobObject.assign_pid", return_value=False):
            result = self.call(arguments=self.envelope())
        self.assertTrue(result.get("isError"), result)
        self.assertIn("assignment failed", json.dumps(result))
        self.assertFalse(self.marker.exists())

    @unittest.skipUnless(os.name == "nt", "Windows owned Job Object acceptance")
    def test_stop_terminates_running_fixture_and_descendant(self):
        from src.sandbox.win_job_object import pid_alive
        script = self.root / "long_fixture.py"
        script.write_text(
            "import json, os, pathlib, subprocess, sys, time\n"
            "catalog, marker = map(pathlib.Path, sys.argv[1:])\n"
            "for line in sys.stdin:\n"
            " r = json.loads(line)\n"
            " if 'id' not in r: continue\n"
            " if r['method'] == 'initialize': res = {'serverInfo': {'name':'fixture'}}\n"
            " elif r['method'] == 'tools/list': res = {'tools':json.loads(catalog.read_text())}\n"
            " else:\n"
            "  child = subprocess.Popen([sys.executable,'-c','import time; time.sleep(30)'])\n"
            "  marker.write_text(json.dumps([os.getpid(),child.pid]))\n"
            "  time.sleep(30)\n"
            "  res = {'content': [{'type':'text','text':'late response'}]}\n"
            " print(json.dumps({'jsonrpc':'2.0','id':r['id'],'result':res}),flush=True)\n",
            encoding="utf-8")
        self.proxy.registry.register_server(dict(self.cfg, args=[str(script), str(self.catalog), str(self.marker)]))
        self.proxy.policy.approve("fixture", [TOOL])
        envelope = self.envelope()
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(self.call, arguments=envelope)
            deadline = time.monotonic() + 8
            pids = None
            while time.monotonic() < deadline and not future.done():
                try:
                    pids = json.loads(self.marker.read_text())
                    break
                except (OSError, ValueError):
                    time.sleep(0.025)
            # Always stop the synthetic operation, including on assertion failure.
            self.proxy.action_policy.set_stopped(True)
            self.assertIsNotNone(pids, future.result(timeout=10) if future.done() else None)
            result = future.result(timeout=8)
        self.assertTrue(result.get("isError"), result)
        self.assertIn("revoked", json.dumps(result))
        self.assertTrue(all(not pid_alive(pid) for pid in pids))
        self.proxy.action_policy.set_stopped(False)
        self.assertTrue(self.call(arguments=envelope)["isError"])

    def test_stop_during_catalog_handshake_blocks_dispatch(self):
        from src.mcp import proxy_mcp
        self.proxy.policy.approve("fixture", [TOOL])
        original = proxy_mcp._sanitize_external_catalog

        def stop_after_live_catalog(tools, secrets):
            result = original(tools, secrets)
            if any(frame.function == "verify_contract" for frame in __import__("inspect").stack()):
                self.proxy.action_policy.set_stopped(True)
            return result

        with patch.object(proxy_mcp, "_sanitize_external_catalog", side_effect=stop_after_live_catalog):
            result = self.call(arguments=self.envelope())
        self.assertTrue(result.get("isError", False))
        self.assertFalse(self.marker.exists())

    def test_revocation_during_catalog_handshake_blocks_dispatch(self):
        from src.mcp import proxy_mcp
        self.proxy.policy.approve("fixture", [TOOL])
        original = proxy_mcp._sanitize_external_catalog

        def revoke_after_live_catalog(tools, secrets):
            result = original(tools, secrets)
            # The gate has read the catalog from the child. Simulate local operator revocation.
            if any(frame.function == "verify_contract" for frame in __import__("inspect").stack()):
                self.proxy.policy.path.unlink(missing_ok=True)
            return result

        with patch.object(proxy_mcp, "_sanitize_external_catalog", side_effect=revoke_after_live_catalog):
            result = self.call(arguments=self.envelope())
        self.assertTrue(result.get("isError", False))
        self.assertFalse(self.marker.exists())
