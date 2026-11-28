"""Production HTTP server startup and OAuth discovery without any real account.

No external calls: only fake HTTPS issuer URL in config, and unauthenticated
loopback HTTP requests. Does NOT claim real IdP, ChatGPT or Claude integration.
"""
from __future__ import annotations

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


ROOT = Path(__file__).resolve().parent


class ProductionStartupTests(unittest.TestCase):
    def test_real_entrypoint_serves_oauth_metadata_and_rejects_unauthenticated(self):
        with tempfile.TemporaryDirectory(prefix="production-boot-", dir=ROOT / ".runtime") as tmp:
            with socket.socket() as test_socket:
                test_socket.bind(("127.0.0.1", 0))
                port = test_socket.getsockname()[1]
            audience = "https://mcp.example.invalid/mcp"
            env = os.environ.copy()
            env.update({
                "CROSS_CONTEXT_OIDC_ISSUER": "https://issuer.example.invalid",
                "CROSS_CONTEXT_RESOURCE_URL": audience,
                "CROSS_CONTEXT_JWKS_URI": "https://issuer.example.invalid/jwks",
                "CROSS_CONTEXT_BINDINGS": '{"client-a|alice":"chat.parent","client-b|bob":"chat.child"}',
                "CROSS_CONTEXT_ALLOWED_TARGETS": '{"chat.parent":["chat.child"]}',
                "CROSS_CONTEXT_DB_PATH": str(Path(tmp) / "db.sqlite3"),
                "CROSS_CONTEXT_HOST": "127.0.0.1",
                "CROSS_CONTEXT_PORT": str(port),
            })
            proc = subprocess.Popen(
                [sys.executable, str(ROOT / "cross_context_http.py")],
                cwd=str(ROOT), env=env,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            try:
                started = time.monotonic()
                while time.monotonic() - started < 10:
                    if proc.poll() is not None:
                        self.fail("Production HTTP entrypoint exited during startup")
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=.1):
                            break
                    except OSError:
                        time.sleep(.1)
                else:
                    self.fail("Production HTTP server failed to bind loopback")
                url = f"http://127.0.0.1:{port}/.well-known/oauth-protected-resource/mcp"
                with urllib.request.urlopen(url, timeout=5) as response:
                    metadata = json.load(response)
                self.assertEqual(metadata["resource"], audience)
                self.assertEqual(
                    metadata["authorization_servers"], ["https://issuer.example.invalid"]
                )
                payload = json.dumps({
                    "jsonrpc": "2.0", "id": 1, "method": "tools/list"
                }).encode()
                request = urllib.request.Request(
                    f"http://127.0.0.1:{port}/mcp", data=payload,
                    headers={
                        "Content-Type": "application/json",
                        "Accept": "application/json, text/event-stream",
                        "MCP-Protocol-Version": "2025-03-26",
                    },
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(request, timeout=5)
                self.assertEqual(ctx.exception.code, 401)
            finally:
                proc.terminate()
                proc.wait(timeout=10)


if __name__ == "__main__":
    unittest.main()
