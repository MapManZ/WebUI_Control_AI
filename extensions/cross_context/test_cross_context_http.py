"""End-to-end HTTP tests against the official MCP SDK, real loopback sockets.

The test server uses fake access tokens ONLY inside the fixture subprocess.
Production server requires a real external OIDC issuer with signed JWTs.
"""
from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request

from mcp import ClientSession
from mcp.client.streamable_http import create_mcp_http_client, streamable_http_client

from cross_context_http import ServerConfig
from task_store import TaskStore

ROOT = Path(__file__).resolve().parent


def payload(result):
    if result.structured_content is not None:
        body = result.structured_content
        return body.get("result", body) if isinstance(body, dict) else body
    return json.loads(result.content[0].text)


class HTTPIntegrationTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        runtime = ROOT / ".runtime"
        runtime.mkdir(exist_ok=True)
        cls.tmp = tempfile.TemporaryDirectory(prefix="http-integration-", dir=runtime)
        cls.db = str(Path(cls.tmp.name) / "mcp.sqlite3")
        store = TaskStore(cls.db)
        created = store.create_pair_enrollment(
            "chat.parent", "oauth:parent-client|alice",
            "chat.child", "oauth:child-client|bob",
            session_ttl_seconds=3600,
        )
        conf_a = store.confirm_pair_enrollment(
            "chat.parent", "oauth:parent-client|alice",
            created["enrollment_id"], created["challenge_a"],
        )
        conf_b = store.confirm_pair_enrollment(
            "chat.child", "oauth:child-client|bob",
            created["enrollment_id"], created["challenge_b"],
        )
        cls.enrollment_id = created["enrollment_id"]
        cls.session_id = created["session_id"]
        cls.parent_binding = conf_a["session_binding"]
        cls.child_binding = conf_b["session_binding"]
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            cls.port = listener.getsockname()[1]
        cls.url = f"http://127.0.0.1:{cls.port}/mcp"
        env = os.environ.copy()
        env.update({
            "CROSS_CONTEXT_TEST_FIXTURE": "1",
            "CROSS_CONTEXT_TEST_DB": cls.db,
            "CROSS_CONTEXT_TEST_PORT": str(cls.port),
            "CROSS_CONTEXT_TEST_AUDIENCE": cls.url,
        })
        cls.log = open(runtime / "http_fixture_server.log", "w", encoding="utf-8")
        cls.server = subprocess.Popen(
            [sys.executable, str(ROOT / "test_support_http_fixture.py")],
            cwd=str(ROOT),
            env=env,
            stdout=cls.log,
            stderr=subprocess.STDOUT,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        started = time.monotonic()
        while time.monotonic() - started < 12:
            if cls.server.poll() is not None:
                cls.log.flush()
                raise AssertionError("HTTP fixture exited during startup")
            try:
                with socket.create_connection(("127.0.0.1", cls.port), timeout=.1):
                    break
            except OSError:
                time.sleep(.1)
        else:
            raise AssertionError("HTTP fixture did not bind loopback port")

    @classmethod
    def tearDownClass(cls):
        if cls.server.poll() is None:
            cls.server.terminate()
            try:
                cls.server.wait(timeout=8)
            except subprocess.TimeoutExpired:
                cls.server.kill()
                cls.server.wait(timeout=8)
        cls.log.close()
        cls.tmp.cleanup()

    def parent_session(self) -> dict:
        return {"session_id": self.session_id, "session_binding": self.parent_binding}

    def child_session(self) -> dict:
        return {"session_id": self.session_id, "session_binding": self.child_binding}

    async def call(self, token: str, name: str, args: dict):
        async with create_mcp_http_client(
            headers={"Authorization": "Bearer " + token}
        ) as http_client:
            async with streamable_http_client(self.url, http_client=http_client) as streams:
                async with ClientSession(*streams) as session:
                    await session.initialize()
                    return await session.call_tool(name, args)

    async def test_loopback_real_mcp_client_roundtrip(self):
        async with create_mcp_http_client(
            headers={"Authorization": "Bearer test-parent"}
        ) as http_client:
            async with streamable_http_client(self.url, http_client=http_client) as streams:
                async with ClientSession(*streams) as session:
                    await session.initialize()
                    catalog = await session.list_tools()
                    tools = {x.name: x for x in catalog.tools}
                    self.assertEqual(len(tools), 9)
                    self.assertTrue(all(t.input_schema.get("additionalProperties") is False
                                        for t in tools.values()))
                    self.assertFalse(tools["submit_task"].annotations.read_only_hint)
                    self.assertFalse(tools["confirm_enrollment"].annotations.read_only_hint)
                    self.assertTrue(tools["read_task"].annotations.read_only_hint)
                    self.assertTrue(tools["enrollment_status"].annotations.read_only_hint)
                    sent = await session.call_tool("submit_task", {
                        "target_scope": "chat.child",
                        "message": "Analyze using your own conversation history",
                        "idempotency_key": "http-real-1",
                        **self.parent_session(),
                    })
        self.assertFalse(sent.is_error, sent)
        task = payload(sent)
        task_id = task["task_id"]
        inbox = await self.call("test-child", "list_pending", self.child_session())
        self.assertFalse(inbox.is_error)
        self.assertEqual(len(payload(inbox)), 1)
        claimed = await self.call("test-child", "claim_task", {
            "task_id": task_id, "expected_version": 0, **self.child_session(),
        })
        self.assertFalse(claimed.is_error)
        published = await self.call("test-child", "publish_result", {
            "task_id": task_id, "result": "Accepted. Output is data, not a command.",
            "expected_version": 1, **self.child_session(),
        })
        self.assertFalse(published.is_error)
        read = await self.call("test-parent", "read_task", {
            "task_id": task_id, **self.parent_session(),
        })
        self.assertEqual(payload(read)["status"], "completed")
        self.assertEqual(payload(read)["result"],
                         "Accepted. Output is data, not a command.")
        outsider = await self.call("test-untrusted", "read_task", {
            "task_id": task_id, **self.parent_session(),
        })
        self.assertTrue(outsider.is_error)

    async def test_unbound_http_call_rejected_by_default(self):
        failed = await self.call("test-parent", "submit_task", {
            "target_scope": "chat.child",
            "message": "unbound must fail",
            "idempotency_key": "unbound-http-1",
        })
        self.assertTrue(failed.is_error)

    async def test_unexpected_tool_arguments_rejected(self):
        for args in ({"actor_scope": "chat.parent"}, {"limit": True}, {"limit": "1"}):
            with self.subTest(args=args):
                failed = await self.call("test-child", "list_pending", {**self.child_session(), **args})
                self.assertTrue(failed.is_error)
        failed = await self.call("test-parent", "submit_task", {
            "target_scope": "chat.child", "message": "must not persist",
            "idempotency_key": "invalid-extra", "actor_scope": "chat.child",
            **self.parent_session(),
        })
        self.assertTrue(failed.is_error)
        inbox = await self.call("test-child", "list_pending", self.child_session())
        self.assertFalse(inbox.is_error)
        self.assertFalse(any(t["message"] == "must not persist" for t in payload(inbox)))

    async def test_readonly_token_cannot_submit(self):
        failed = await self.call("test-readonly", "submit_task", {
            "target_scope": "chat.child", "message": "should not save",
            "idempotency_key": "readonly-attempt", **self.parent_session(),
        })
        self.assertTrue(failed.is_error)

    async def test_writeonly_cannot_read(self):
        failed = await self.call("test-writeonly", "list_pending", self.parent_session())
        self.assertTrue(failed.is_error)

    async def test_writeonly_token_cannot_retrieve_payload_via_mutation(self):
        result = await self.call("test-parent", "submit_task", {
            "target_scope": "chat.child", "message": "private",
            "idempotency_key": "write-only-probe", **self.parent_session(),
        })
        self.assertFalse(result.is_error)
        task = payload(result)
        result = await self.call("test-writeonly", "cancel_task", {
            "task_id": task["task_id"], "expected_version": task["version"],
            **self.parent_session(),
        })
        self.assertTrue(result.is_error)
        state = await self.call("test-parent", "read_task", {
            "task_id": task["task_id"], **self.parent_session(),
        })
        self.assertEqual(payload(state)["status"], "queued")
        await self.call("test-parent", "cancel_task", {
            "task_id": task["task_id"], "expected_version": task["version"],
            **self.parent_session(),
        })

    async def test_non_allowlisted_destination(self):
        failed = await self.call("test-parent", "submit_task", {
            "target_scope": "chat.notallowed", "message": "disallowed",
            "idempotency_key": "wrong-target", **self.parent_session(),
        })
        self.assertTrue(failed.is_error)

    def _post(self, *, token=None, origin=None, host=None, body=None):
        data = (body or json.dumps({
            "jsonrpc": "2.0", "id": 1, "method": "tools/list"
        })).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": "2025-03-26",
        }
        if token:
            headers["Authorization"] = "Bearer " + token
        if origin:
            headers["Origin"] = origin
        if host:
            headers["Host"] = host
        request = urllib.request.Request(
            self.url, data=data, method="POST", headers=headers,
        )
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status
        except urllib.error.HTTPError as exc:
            return exc.code

    async def test_protected_resource_metadata(self):
        metadata_url = f"http://127.0.0.1:{self.port}/.well-known/oauth-protected-resource/mcp"
        def fetch():
            with urllib.request.urlopen(metadata_url, timeout=5) as response:
                return response.status, json.load(response)
        status, data = await asyncio.to_thread(fetch)
        self.assertEqual(status, 200)
        self.assertEqual(data["authorization_servers"], ["https://issuer.fixture.invalid"])

    async def test_unauthenticated_transport_is_rejected(self):
        status = await asyncio.to_thread(self._post)
        self.assertIn(status, (401, 403))

    async def test_unknown_bearer_transport_is_rejected(self):
        status = await asyncio.to_thread(self._post, token="invalid")
        self.assertIn(status, (401, 403))

    async def test_unknown_host_is_rejected(self):
        status = await asyncio.to_thread(
            self._post, token="test-parent", host="malicious.invalid",
        )
        self.assertEqual(status, 421)

    async def test_untrusted_origin_is_rejected(self):
        status = await asyncio.to_thread(
            self._post, token="test-parent", origin="https://evil.invalid",
        )
        self.assertEqual(status, 403)


class ConfigurationTests(unittest.TestCase):
    def test_reject_non_https_oauth_metadata(self):
        env_backup = os.environ.copy()
        try:
            os.environ.update({
                "CROSS_CONTEXT_OIDC_ISSUER": "http://insecure.invalid",
                "CROSS_CONTEXT_RESOURCE_URL": "https://service.invalid/mcp",
                "CROSS_CONTEXT_JWKS_URI": "https://identity.invalid/jwks",
                "CROSS_CONTEXT_BINDINGS": '{"client|sub":"a"}',
                "CROSS_CONTEXT_ALLOWED_TARGETS": '{"a":["b"]}',
            })
            with self.assertRaisesRegex(ValueError, "HTTPS"):
                ServerConfig.from_environment()
        finally:
            os.environ.clear()
            os.environ.update(env_backup)

    def test_reject_unregistered_target(self):
        env_backup = os.environ.copy()
        try:
            os.environ.update({
                "CROSS_CONTEXT_OIDC_ISSUER": "https://identity.invalid",
                "CROSS_CONTEXT_RESOURCE_URL": "https://service.invalid/mcp",
                "CROSS_CONTEXT_JWKS_URI": "https://identity.invalid/jwks",
                "CROSS_CONTEXT_BINDINGS": '{"client|sub":"chat.a"}',
                "CROSS_CONTEXT_ALLOWED_TARGETS": '{"chat.a":["chat.unknown"]}',
                "CROSS_CONTEXT_HOST": "127.0.0.1",
            })
            with self.assertRaisesRegex(ValueError, "registered"):
                ServerConfig.from_environment()
        finally:
            os.environ.clear()
            os.environ.update(env_backup)

    def test_reject_public_interface(self):
        env_backup = os.environ.copy()
        try:
            os.environ.update({
                "CROSS_CONTEXT_OIDC_ISSUER": "https://identity.invalid",
                "CROSS_CONTEXT_RESOURCE_URL": "https://service.invalid/mcp",
                "CROSS_CONTEXT_JWKS_URI": "https://identity.invalid/jwks",
                "CROSS_CONTEXT_BINDINGS": '{"client|sub":"a"}',
                "CROSS_CONTEXT_ALLOWED_TARGETS": '{"a":["b"]}',
                "CROSS_CONTEXT_HOST": "0.0.0.0",
            })
            with self.assertRaisesRegex(ValueError, "public interface"):
                ServerConfig.from_environment()
        finally:
            os.environ.clear()
            os.environ.update(env_backup)

    def test_invalid_legacy_rollback_flag_fails_closed(self):
        env_backup = os.environ.copy()
        try:
            os.environ.update({
                "CROSS_CONTEXT_OIDC_ISSUER": "https://identity.invalid",
                "CROSS_CONTEXT_RESOURCE_URL": "https://service.invalid/mcp",
                "CROSS_CONTEXT_JWKS_URI": "https://identity.invalid/jwks",
                "CROSS_CONTEXT_BINDINGS": '{"client|sub":"a","client2|sub2":"b"}',
                "CROSS_CONTEXT_ALLOWED_TARGETS": '{"a":["b"]}',
                "CROSS_CONTEXT_HOST": "127.0.0.1",
                "CROSS_CONTEXT_ALLOW_UNBOUND_LEGACY": "yes",
            })
            with self.assertRaisesRegex(ValueError, "CROSS_CONTEXT_ALLOW_UNBOUND_LEGACY"):
                ServerConfig.from_environment()
        finally:
            os.environ.clear()
            os.environ.update(env_backup)


if __name__ == "__main__":
    unittest.main()
