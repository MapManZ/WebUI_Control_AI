"""Actual Orchestra registry/proxy -> stdio -> SQLite -> authenticated HTTP.

Test-only loopback OAuth tokens; no provider, chat, tunnel or shell worker.
"""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
import sys
import unittest

import test_cross_context_http as http_tests
from make_proxy_config import make_config

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from src.mcp.proxy_mcp import ExternalMCPProxy


class OrchestraProxyBridgeTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        http_tests.HTTPIntegrationTests.setUpClass()

    @classmethod
    def tearDownClass(cls):
        http_tests.HTTPIntegrationTests.tearDownClass()

    async def test_cross_transport_task_roundtrip(self):
        fixture = http_tests.HTTPIntegrationTests()
        proxy = ExternalMCPProxy(
            config_path=Path(fixture.db).with_name("external.json"),
            workspace_root=REPO,
        )
        cfg = make_config("chat.parent", ["chat.child"], db_path=fixture.db)
        proxy.registry.register_server(cfg)
        from cross_context_mcp import TOOLS
        proxy.policy.approve(cfg["name"], TOOLS)
        tools = await asyncio.to_thread(proxy.list_all_tools, discover_external=True)
        names = {item["name"] for item in tools}
        self.assertIn("cross_context__submit_task", names)
        self.assertIn("cross_context__read_task", names)
        by_name = {item["name"]: item for item in tools}
        self.assertFalse(by_name["cross_context__submit_task"].get("annotations", {}).get("readOnlyHint", True))
        self.assertTrue(by_name["cross_context__read_task"].get("annotations", {}).get("readOnlyHint", False))
        self.assertTrue(by_name["cross_context__cancel_task"].get("annotations", {}).get("destructiveHint", False))

        def invoke(name, args):
            return proxy.handle_message({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "cross_context__" + name, "arguments": args},
            })["result"]

        bad = await asyncio.to_thread(invoke, "submit_task", {
            "target_scope": "chat.other", "message": "denied",
            "idempotency_key": "blocked-route",
        })
        self.assertTrue(bad["isError"])
        created = await asyncio.to_thread(invoke, "submit_task", {
            "target_scope": "chat.child", "message": "Review this task",
            "idempotency_key": "proxy-http-roundtrip",
        })
        self.assertFalse(created["isError"], created)
        task = json.loads(created["content"][0]["text"])
        tid = task["task_id"]
        inbox = await fixture.call("test-child", "list_pending", {})
        self.assertFalse(inbox.is_error)
        self.assertIn(tid, [row["task_id"] for row in http_tests.payload(inbox)])
        claimed = await fixture.call("test-child", "claim_task", {
            "task_id": tid, "expected_version": task["version"],
        })
        self.assertFalse(claimed.is_error)
        published = await fixture.call("test-child", "publish_result", {
            "task_id": tid, "result": "Reviewed as untrusted text",
            "expected_version": http_tests.payload(claimed)["version"],
        })
        self.assertFalse(published.is_error)
        fetched = await asyncio.to_thread(invoke, "read_task", {"task_id": tid})
        self.assertFalse(fetched["isError"])
        result = json.loads(fetched["content"][0]["text"])
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["result"], "Reviewed as untrusted text")
        denied = await fixture.call("test-untrusted", "read_task", {"task_id": tid})
        self.assertTrue(denied.is_error)

    def test_existing_registration_requires_exact_launch_configuration(self):
        import contextlib
        import io
        import tempfile
        from unittest.mock import patch
        from make_proxy_config import main
        from src.mcp.proxy_mcp import ExternalMCPRegistry, ExternalToolPolicy
        with tempfile.TemporaryDirectory() as tmp:
            registry = ExternalMCPRegistry(config_path=Path(tmp) / "external.json", workspace_root=REPO)
            db = Path(tmp) / "tasks.sqlite3"
            cfg = make_config("chat.parent", ["chat.child"], db_path=db)
            registry.register_server(cfg)
            argv = ["make_proxy_config", "--actor", "chat.parent", "--target", "chat.child",
                    "--db", str(db), "--approve-existing"]
            with patch("src.mcp.proxy_mcp.ExternalMCPRegistry", return_value=registry), \
                    patch.object(sys, "argv", argv), contextlib.redirect_stdout(io.StringIO()):
                main()
            policy = ExternalToolPolicy(registry, str(REPO))
            self.assertEqual(len(policy.approved_tools(registry.get_server(cfg["name"]))), 7)
            registry.register_server(dict(cfg, env=dict(cfg["env"], CROSS_CONTEXT_ACTOR_SCOPE="chat.changed")))
            with patch("src.mcp.proxy_mcp.ExternalMCPRegistry", return_value=registry), \
                    patch.object(sys, "argv", argv), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    main()
            self.assertEqual(policy.approved_tools(registry.get_server(cfg["name"])), [])

    def test_generated_config_has_no_model_supplied_identity(self):
        cfg = make_config("chat.parent", ["chat.child", "chat.child"])
        self.assertEqual(cfg["env"]["CROSS_CONTEXT_ACTOR_SCOPE"], "chat.parent")
        self.assertEqual(json.loads(cfg["env"]["CROSS_CONTEXT_LOCAL_TARGETS"]), ["chat.child"])
        self.assertEqual(len(cfg["args"]), 1)
        self.assertTrue(cfg["args"][0].endswith("cross_context_mcp.py"))

if __name__ == "__main__":
    unittest.main()
