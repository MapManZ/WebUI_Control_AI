"""End-to-end signed JWT / real JWKS fetch over loopback only.

This test is not a real IdP OAuth authorization-code or WebUI connector flow.
The fixture never exposes its ports outside localhost; private keys stay in RAM.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from mcp import ClientSession
from mcp.client.streamable_http import create_mcp_http_client, streamable_http_client

from task_store import TaskStore
from test_cross_context_http import payload

ROOT = Path(__file__).resolve().parent


class SignedHTTPTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        key = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(cls.key.public_key()))
        key.update(kid="test-key", alg="RS256", use="sig")
        body = json.dumps({"keys": [key]}).encode("utf-8")

        class JWKSHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path != "/jwks":
                    self.send_error(404)
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_):
                pass

        cls.jwks = ThreadingHTTPServer(("127.0.0.1", 0), JWKSHandler)
        cls.addClassCleanup(cls.jwks.server_close)
        cls.jwks_thread = threading.Thread(target=cls.jwks.serve_forever, daemon=True)
        cls.jwks_thread.start()
        cls.addClassCleanup(cls.jwks_thread.join, 5)
        cls.addClassCleanup(cls.jwks.shutdown)
        runtime = ROOT / ".runtime"
        runtime.mkdir(exist_ok=True)
        cls.tmp = tempfile.TemporaryDirectory(prefix="signed-http-", dir=runtime)
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.db_path = str(Path(cls.tmp.name) / "test.sqlite3")
        store = TaskStore(cls.db_path)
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
        cls.session_id = created["session_id"]
        cls.parent_session = {"session_id": cls.session_id, "session_binding": conf_a["session_binding"]}
        cls.child_session = {"session_id": cls.session_id, "session_binding": conf_b["session_binding"]}
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        cls.url = f"http://127.0.0.1:{port}/mcp"
        env = os.environ.copy()
        env.update(
            CROSS_CONTEXT_TEST_FIXTURE="1",
            CROSS_CONTEXT_TEST_DB=cls.db_path,
            CROSS_CONTEXT_TEST_PORT=str(port),
            CROSS_CONTEXT_TEST_AUDIENCE=cls.url,
            CROSS_CONTEXT_TEST_JWKS_URI=f"http://127.0.0.1:{cls.jwks.server_port}/jwks",
        )
        cls.log = open(runtime / "signed_http_fixture.log", "w", encoding="utf-8")
        cls.addClassCleanup(cls.log.close)
        cls.proc = subprocess.Popen(
            [sys.executable, str(ROOT / "test_support_http_fixture.py")],
            env=env, cwd=str(ROOT), stdout=cls.log, stderr=subprocess.STDOUT,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        cls.addClassCleanup(cls.stop_server)
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            if cls.proc.poll() is not None:
                raise RuntimeError("Signed HTTP fixture exited")
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=.2):
                    return
            except OSError:
                time.sleep(.1)
        raise RuntimeError("Signed HTTP fixture failed to bind")

    @classmethod
    def stop_server(cls):
        if cls.proc.poll() is None:
            cls.proc.terminate()
            try:
                cls.proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                cls.proc.kill()
                cls.proc.wait(timeout=8)

    def token(self, client="parent-client", subject="alice", **claims):
        fields = {
            "iss": "https://issuer.fixture.invalid",
            "aud": self.url,
            "sub": subject,
            "client_id": client,
            "exp": datetime.now(timezone.utc) + timedelta(minutes=5),
            "scope": "cross_context.read cross_context.write",
        }
        fields.update(claims)
        return jwt.encode(fields, self.key, algorithm="RS256", headers={"kid": "test-key"})

    async def call(self, token, name, args):
        async with create_mcp_http_client(headers={"Authorization": "Bearer " + token}) as http:
            async with streamable_http_client(self.url, http_client=http) as streams:
                async with ClientSession(*streams) as session:
                    await session.initialize()
                    return await session.call_tool(name, args)

    async def test_signed_task_exchange_and_wrong_principal(self):
        parent = self.token()
        child = self.token("child-client", "bob")
        sent = await self.call(parent, "submit_task", {
            "target_scope": "chat.child", "message": "signed task",
            "idempotency_key": "signed-http", **self.parent_session,
        })
        self.assertFalse(sent.is_error, sent)
        task = payload(sent)
        args = {"task_id": task["task_id"]}
        unauthorized = await self.call(
            self.token("unknown-client", "alice"), "read_task", {**args, **self.parent_session}
        )
        self.assertTrue(unauthorized.is_error)
        claim = await self.call(child, "claim_task", {**args, "expected_version": 0, **self.child_session})
        self.assertFalse(claim.is_error)
        # Replay an old version; it must not overwrite state.
        stale = await self.call(child, "publish_result", {
            **args, "result": "old result", "expected_version": 0, **self.child_session,
        })
        self.assertTrue(stale.is_error)
        completed = await self.call(child, "publish_result", {
            **args, "result": "signed result", "expected_version": 1, **self.child_session,
        })
        self.assertFalse(completed.is_error)
        read = await self.call(parent, "read_task", {**args, **self.parent_session})
        self.assertEqual(payload(read)["result"], "signed result")
        self.assertEqual(payload(read)["status"], "completed")

    async def test_concurrent_claim_and_strict_version(self):
        parent = self.token()
        child = self.token("child-client", "bob")
        sent = await self.call(parent, "submit_task", {
            "target_scope": "chat.child", "message": "race test",
            "idempotency_key": "signed-race", **self.parent_session,
        })
        self.assertFalse(sent.is_error)
        tid = payload(sent)["task_id"]
        args = {"task_id": tid, "expected_version": 0, **self.child_session}
        results = await asyncio.gather(
            self.call(child, "claim_task", args),
            self.call(child, "claim_task", args),
        )
        self.assertEqual(sum(not result.is_error for result in results), 1)
        # A bool must not be coerced into a valid version number.
        invalid = await self.call(child, "publish_result", {
            "task_id": tid, "expected_version": True, "result": "invalid", **self.child_session,
        })
        self.assertTrue(invalid.is_error)
        read = await self.call(parent, "read_task", {"task_id": tid, **self.parent_session})
        self.assertEqual(payload(read)["status"], "running")
        result = await self.call(child, "publish_result", {
            "task_id": tid, "expected_version": 1, "result": "valid", **self.child_session,
        })
        self.assertFalse(result.is_error)

    async def test_invalid_signed_bearers_rejected_at_transport(self):
        import urllib.error
        import urllib.request

        def status(token):
            req = urllib.request.Request(
                self.url,
                data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).encode(),
                headers={
                    "Content-Type": "application/json",
                    "Accept": "application/json, text/event-stream",
                    "Authorization": "Bearer " + token,
                    "MCP-Protocol-Version": "2025-03-26",
                },
            )
            try:
                with urllib.request.urlopen(req, timeout=5) as response:
                    return response.status
            except urllib.error.HTTPError as exc:
                return exc.code

        for token in (
            self.token(aud="https://wrong.invalid/mcp"),
            self.token(iss="https://wrong-issuer.invalid"),
            self.token(exp=datetime.now(timezone.utc) - timedelta(minutes=5)),
            self.token(client="parent|client"),
        ):
            self.assertEqual(await asyncio.to_thread(status, token), 401)


if __name__ == "__main__":
    unittest.main()
