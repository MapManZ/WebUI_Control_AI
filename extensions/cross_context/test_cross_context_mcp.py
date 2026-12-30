"""Protocol-level smoke tests using two separate trusted stdio MCP instances."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from task_store import TaskStore


SCRIPT = Path(__file__).with_name("cross_context_mcp.py")


class MCPProtocolTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "bridge.db")
        self.request_id = 0
        store = TaskStore(self.db)
        created = store.create_pair_enrollment(
            "chat.a", "local:chat.a", "chat.b", "local:chat.b", session_ttl_seconds=3600
        )
        conf_a = store.confirm_pair_enrollment("chat.a", "local:chat.a", created["enrollment_id"], created["challenge_a"])
        conf_b = store.confirm_pair_enrollment("chat.b", "local:chat.b", created["enrollment_id"], created["challenge_b"])
        self.session_id = created["session_id"]
        self.bindings = {
            "chat.a": conf_a["session_binding"],
            "chat.b": conf_b["session_binding"],
        }

    def tearDown(self):
        self.tmp.cleanup()

    def transport(self, actor, requests, *, set_actor=True, pin_session=True):
        env = os.environ.copy()
        env["CROSS_CONTEXT_DB_PATH"] = self.db
        env["CROSS_CONTEXT_LOCAL_TARGETS"] = json.dumps(["chat.b"] if actor == "chat.a" else ["chat.a"] if actor == "chat.b" else [])
        if set_actor:
            env["CROSS_CONTEXT_ACTOR_SCOPE"] = actor
        else:
            env.pop("CROSS_CONTEXT_ACTOR_SCOPE", None)
        if pin_session and actor in self.bindings:
            env["CROSS_CONTEXT_SESSION_ID"] = self.session_id
            env["CROSS_CONTEXT_SESSION_BINDING"] = self.bindings[actor]
        else:
            env.pop("CROSS_CONTEXT_SESSION_ID", None)
            env.pop("CROSS_CONTEXT_SESSION_BINDING", None)
        payload = "".join(json.dumps(m, ensure_ascii=False) + "\n" for m in requests)
        proc = subprocess.run(
            [sys.executable, str(SCRIPT)],
            input=payload,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            env=env,
            timeout=15,
        )
        return proc, [json.loads(line) for line in proc.stdout.splitlines() if line]

    def invoke(self, actor, name, arguments=None, *, pin_session=True):
        self.request_id += 1
        p, r = self.transport(
            actor, [{"jsonrpc": "2.0", "id": self.request_id,
                     "method": "tools/call",
                     "params": {"name": name, "arguments": arguments or {}}}],
            pin_session=pin_session,
        )
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(len(r), 1)
        return r[0]["result"]

    def test_initialize_tools_and_write_annotations(self):
        p, results = self.transport(
            "chat.a", [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                 "params": {"protocolVersion": "2025-03-26",
                            "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                {"jsonrpc": "2.0", "id": 3, "method": "ping"},
            ],
        )
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(len(results), 3)
        self.assertEqual(results[0]["result"]["protocolVersion"], "2025-03-26")
        tools = {tool["name"]: tool for tool in results[1]["result"]["tools"]}
        self.assertEqual(set(tools), {
            "submit_task", "list_pending", "claim_task",
            "publish_result", "fail_task", "read_task", "cancel_task",
            "confirm_enrollment", "enrollment_status",
        })
        self.assertFalse(tools["submit_task"]["annotations"]["readOnlyHint"])
        self.assertFalse(tools["publish_result"]["annotations"]["readOnlyHint"])
        self.assertFalse(tools["confirm_enrollment"]["annotations"]["readOnlyHint"])
        self.assertTrue(tools["read_task"]["annotations"]["readOnlyHint"])
        self.assertTrue(tools["list_pending"]["annotations"]["readOnlyHint"])
        self.assertTrue(tools["enrollment_status"]["annotations"]["readOnlyHint"])

    def test_two_contexts_exchange_task_and_result(self):
        sent = self.invoke(
            "chat.a", "submit_task",
            {"target_scope": "chat.b",
             "message": "Provide analysis using prior context of chat B",
             "idempotency_key": "roundtrip-1"},
        )
        self.assertFalse(sent["isError"], sent)
        task = json.loads(sent["content"][0]["text"])
        inbox = self.invoke("chat.b", "list_pending")
        self.assertFalse(inbox["isError"])
        pending = json.loads(inbox["content"][0]["text"])
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0]["task_id"], task["task_id"])
        claimed = self.invoke(
            "chat.b", "claim_task",
            {"task_id": task["task_id"], "expected_version": 0}
        )
        self.assertFalse(claimed["isError"])
        published = self.invoke(
            "chat.b", "publish_result",
            {"task_id": task["task_id"], "result": "Answer from existing chat B",
             "expected_version": 1},
        )
        self.assertFalse(published["isError"])
        read = self.invoke("chat.a", "read_task", {"task_id": task["task_id"]})
        self.assertEqual(json.loads(read["content"][0]["text"])["result"],
                         "Answer from existing chat B")

    def test_unbound_stdio_call_fails_closed_by_default(self):
        res = self.invoke(
            "chat.a", "submit_task",
            {"target_scope": "chat.b", "message": "unbound", "idempotency_key": "unbound-1"},
            pin_session=False,
        )
        self.assertTrue(res["isError"])
        self.assertEqual(json.loads(res["content"][0]["text"])["error"], "session_binding_required")

    def test_scopes_not_model_arguments(self):
        task_result = self.invoke("chat.a", "submit_task", {
            "target_scope": "chat.b", "message": "m", "idempotency_key": "a",
            "actor_scope": "administrator"
        })
        self.assertTrue(task_result["isError"])
        self.assertEqual(json.loads(task_result["content"][0]["text"])["error"],
                         "invalid_arguments")

    def test_unrelated_context_cannot_read(self):
        sent = self.invoke(
            "chat.a", "submit_task",
            {"target_scope": "chat.b", "message": "private", "idempotency_key": "a"})
        tid = json.loads(sent["content"][0]["text"])["task_id"]
        untrusted = self.invoke("chat.other", "read_task", {"task_id": tid})
        self.assertTrue(untrusted["isError"])
        self.assertEqual(json.loads(untrusted["content"][0]["text"])["error"], "session_binding_required")

    def test_forbidden_recipient(self):
        res = self.invoke("chat.a", "submit_task", {
            "target_scope": "chat.other", "message": "m", "idempotency_key": "deny"
        })
        self.assertTrue(res["isError"])
        self.assertEqual(json.loads(res["content"][0]["text"])["error"], "forbidden_target")

    def test_missing_actor_disables_server(self):
        p, res = self.transport("", [], set_actor=False)
        self.assertEqual(p.returncode, 2)
        self.assertEqual(res, [])

    def test_bad_json_parse_error(self):
        env = os.environ.copy()
        env.update(CROSS_CONTEXT_DB_PATH=self.db, CROSS_CONTEXT_ACTOR_SCOPE="chat.a")
        p = subprocess.run(
            [sys.executable, str(SCRIPT)], input="{bad json\n",
            capture_output=True, text=True, encoding="utf-8", env=env, timeout=15)
        self.assertEqual(p.returncode, 0)
        self.assertEqual(json.loads(p.stdout)["error"]["code"], -32700)

    def test_invalid_request_id_types_rejected(self):
        p, results = self.transport(
            "chat.a",
            [
                {"jsonrpc": "2.0", "id": True, "method": "ping"},
                {"jsonrpc": "2.0", "id": [1], "method": "ping"},
                {"jsonrpc": "2.0", "id": "", "method": "ping"},
            ],
        )
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(len(results), 3)
        for reply in results:
            self.assertIsNone(reply["id"])
            self.assertEqual(reply["error"]["code"], -32600)

    def test_oversized_stdin_line_rejected_cleanly(self):
        from cross_context_mcp import MAX_RPC_LINE_BYTES

        env = os.environ.copy()
        env.update(CROSS_CONTEXT_DB_PATH=self.db, CROSS_CONTEXT_ACTOR_SCOPE="chat.a")
        oversized = json.dumps({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "ping",
            "pad": "x" * (MAX_RPC_LINE_BYTES + 128),
        })
        follow_up = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"})
        p = subprocess.run(
            [sys.executable, str(SCRIPT)],
            input=oversized + "\n" + follow_up + "\n",
            capture_output=True,
            text=True,
            encoding="utf-8",
            env=env,
            timeout=15,
        )
        self.assertEqual(p.returncode, 0, p.stderr)
        replies = [json.loads(line) for line in p.stdout.splitlines() if line]
        self.assertEqual(len(replies), 2)
        self.assertIsNone(replies[0]["id"])
        self.assertEqual(replies[0]["error"]["code"], -32600)
        self.assertEqual(replies[0]["error"]["message"], "Request line too large")
        self.assertEqual(replies[1], {"jsonrpc": "2.0", "id": 2, "result": {}})

    def test_replay_submission_is_idempotent_across_processes(self):
        args = {"target_scope": "chat.b", "message": "hi", "idempotency_key": "same"}
        one = self.invoke("chat.a", "submit_task", args)
        two = self.invoke("chat.a", "submit_task", args)
        self.assertEqual(one["content"], two["content"])


if __name__ == "__main__":
    unittest.main()
