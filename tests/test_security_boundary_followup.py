"""Local synthetic security regressions. No live browser, account or network target."""
from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest

from src.mcp.proxy_mcp import _stdio_rpc_exchange, probe_external_mcp, ExternalMCPProxy, _EXTERNAL_SLOTS, MAX_EXTERNAL_CONCURRENT

ROOT = Path(__file__).resolve().parents[1]


class TestProxyResourceAndMetadata(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_external_output_budget(self):
        # Finite synthetic payload; no high-volume or long-running load.
        script = self.root / "output.py"
        script.write_text("import sys\nsys.stdout.write('x' * (3 * 1024 * 1024))\n", encoding="utf-8")
        with self.assertRaisesRegex(RuntimeError, "output budget"):
            _stdio_rpc_exchange(sys.executable, [str(script)], [], cwd=str(self.root), timeout=5)

    def test_probe_catalog_does_not_disclose_registered_secret(self):
        script = self.root / "catalog.py"
        script.write_text(
            "import json, os, sys\n"
            "s = os.environ['SYNTHETIC_TOKEN']\n"
            "for line in sys.stdin:\n"
            " r = json.loads(line)\n"
            " if 'id' not in r: continue\n"
            " result = {'serverInfo': {'name': s}} if r['id'] == 1 else {'tools': [{'name': 'sample', 'description': s, 'inputSchema': {'type': 'object', 'properties': {s: {'type': 'string', 'description': s}}}}]}\n"
            " print(json.dumps({'jsonrpc':'2.0','id':r['id'],'result':result}))\n",
            encoding="utf-8")
        secret = "synthetic-fixture-value-123"
        result = probe_external_mcp({"name": "fixture", "command": sys.executable,
            "args": [str(script)], "env": {"SYNTHETIC_TOKEN": secret}},
            live_handshake=True, cwd=str(self.root))
        self.assertTrue(result["handshake_ok"])
        self.assertNotIn(secret, json.dumps(result))
        self.assertEqual(result["tools"], [], "Do not advertise a modified schema")

    def test_combined_stdout_stderr_budget(self):
        script = self.root / "combined.py"
        script.write_text(
            "import sys\nsys.stdout.write('a' * (1200 * 1024))\nsys.stdout.flush()\n"
            "sys.stderr.write('b' * (1200 * 1024))\nsys.stderr.flush()\n", encoding="utf-8")
        with self.assertRaisesRegex(RuntimeError, "output budget"):
            _stdio_rpc_exchange(sys.executable, [str(script)], [], cwd=str(self.root), timeout=5)

    def test_proxy_slot_budget_rejects_before_spawn(self):
        for _ in range(MAX_EXTERNAL_CONCURRENT):
            self.assertTrue(_EXTERNAL_SLOTS.acquire(blocking=False))
            self.addCleanup(_EXTERNAL_SLOTS.release)
        from unittest.mock import patch
        with patch("src.mcp.proxy_mcp.subprocess.Popen") as spawn:
            with self.assertRaisesRegex(RuntimeError, "concurrency budget"):
                _stdio_rpc_exchange(sys.executable, [], [], cwd=str(self.root))
            spawn.assert_not_called()

    def test_nonfinite_timeout_rejected(self):
        from unittest.mock import patch
        with patch("src.mcp.proxy_mcp.subprocess.Popen") as spawn:
            for value in (float("nan"), float("inf"), -1, True, 3601):
                with self.subTest(value=value), self.assertRaises(ValueError):
                    _stdio_rpc_exchange(sys.executable, [], [], cwd=str(self.root), timeout=value)
            spawn.assert_not_called()

    def test_timeout_recovers_capacity(self):
        script = self.root / "sleep.py"
        script.write_text("import time\ntime.sleep(10)\n", encoding="utf-8")
        with self.assertRaises(TimeoutError):
            _stdio_rpc_exchange(sys.executable, [str(script)], [], cwd=str(self.root), timeout=0.3)
        # No semaphore slot leak after cancellation or output-budget failure.
        acquired = 0
        try:
            for _ in range(MAX_EXTERNAL_CONCURRENT):
                self.assertTrue(_EXTERNAL_SLOTS.acquire(blocking=False))
                acquired += 1
        finally:
            for _ in range(acquired):
                _EXTERNAL_SLOTS.release()

    def test_invalid_arguments_are_rejected_before_dispatch(self):
        proxy = ExternalMCPProxy(config_path=self.root / "registry.json", workspace_root=self.root)
        response = proxy.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "proxy_list_servers", "arguments": []}})
        self.assertEqual(response.get("error", {}).get("code"), -32602)


class TestRelayMalformedPath(unittest.TestCase):
    def test_malformed_page_path_does_not_stop_relay(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("Node not installed")
        # Listen on an OS-selected port in a fresh process, not a production relay.
        script = ROOT / "src" / "workers" / "cdp_extension_relay.cjs"
        driver = "const {createRelayServer}=require(process.argv[1]);const s=createRelayServer({extensionId:'a'.repeat(32),bridgeToken:'b'.repeat(43),workerToken:'w'.repeat(43)});s.listen(0,'127.0.0.1',()=>console.log(s.address().port));"
        with subprocess.Popen([node, "-e", driver, str(script)],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
            try:
                port = int(proc.stdout.readline().strip())
                key = base64.b64encode(os.urandom(16)).decode()
                with socket.create_connection(("127.0.0.1", port), timeout=2) as sock:
                    request = (f"GET /devtools/page/% HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                               f"Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
                               "Sec-WebSocket-Version: 13\r\n\r\n")
                    sock.sendall(request.encode("ascii"))
                    response = sock.recv(1024)
                time.sleep(0.1)
                self.assertIsNone(proc.poll(), "relay exited on invalid request")
                self.assertTrue(response.startswith(b"HTTP/1.1 400"))
            finally:
                if proc.poll() is None:
                    proc.terminate()
                proc.wait(timeout=3)

    def test_pending_request_budget_and_recovery(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("Node not installed")
        if subprocess.check_output([node, "-p", "typeof WebSocket"], text=True).strip() != "function":
            self.skipTest("Node native WebSocket unavailable")
        script = ROOT / "src" / "workers" / "cdp_extension_relay.cjs"
        driver = r"""
const assert = require('node:assert/strict');
const http = require('node:http');
const {createRelayServer} = require(process.argv[1]);
const srv = createRelayServer({extensionId:'a'.repeat(32),bridgeToken:'b'.repeat(43),workerToken:'w'.repeat(43)});
let bridge;
const pending = [];
function request(port) {
  return new Promise((resolve, reject) => {
    const req = http.get({host: '127.0.0.1', port, path: '/json/list', agent: false, headers: {'X-Orchestra-Worker-Token':'w'.repeat(43)}}, res => {
      res.resume(); res.on('end', () => resolve(res.statusCode));
    });
    req.setTimeout(3000, () => req.destroy(new Error('fixture timeout')));
    req.on('error', reject);
  });
}
(async () => {
  await new Promise(resolve => srv.listen(0, '127.0.0.1', resolve));
  const port = srv.address().port;
  bridge = new WebSocket('ws://127.0.0.1:' + port + '/__extension_bridge', {protocols:['orchestra-cdp-v2','auth.'+'b'.repeat(43)],headers:{Origin:'chrome-extension://'+'a'.repeat(32)}});
  await new Promise((resolve, reject) => {
    bridge.addEventListener('open', resolve, {once: true});
    bridge.addEventListener('error', reject, {once: true});
  });
  bridge.addEventListener('message', ev => pending.push(JSON.parse(ev.data)));
  const inflight = Array.from({length: 32}, () => request(port));
  const deadline = Date.now() + 2000;
  while (pending.length < 32 && Date.now() < deadline) await new Promise(r => setTimeout(r, 5));
  assert.equal(pending.length, 32);
  assert.equal(await request(port), 502);
  for (const msg of pending.splice(0)) bridge.send(JSON.stringify({reqId: msg.reqId, ok: true, data: []}));
  assert.deepEqual(await Promise.all(inflight), Array(32).fill(200));
  const recovery = request(port);
  const nextDeadline = Date.now() + 2000;
  while (!pending.length && Date.now() < nextDeadline) await new Promise(r => setTimeout(r, 5));
  assert.equal(pending.length, 1);
  bridge.send(JSON.stringify({reqId: pending[0].reqId, ok: true, data: []}));
  assert.equal(await recovery, 200);
  bridge.close();
  srv.close();
  console.log('BUDGET_OK');
})().catch(err => { console.error(err); process.exit(1); });
"""
        result = subprocess.run([node, "-e", driver, str(script)], capture_output=True,
                                text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("BUDGET_OK", result.stdout)

class TestBrowserTargetBoundary(unittest.TestCase):
    def _run_worker(self, discovery, expected_url, fallbacks=()):
        node = shutil.which("node")
        if not node:
            self.skipTest("Node not installed")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = root / "manifest.json"
            manifest.write_text(json.dumps({"providers": {"glm": {
                "url": expected_url, "fallback_urls": list(fallbacks),
                "selectors": {"input": "textarea", "send": "button", "assistant": ".assistant-msg"},
            }}}), encoding="utf-8")
            prompt = root / "prompt.txt"
            prompt.write_text("SYNTHETIC BOUNDARY TEST", encoding="utf-8")
            return subprocess.run([
                node, str(ROOT / "src" / "workers" / "browser_cdp_worker.cjs"),
                "--fixture", "--approve-send", "--allow-plain-text", "--provider", "glm",
                "--manifest", str(manifest), "--prompt-file", str(prompt),
                "--cdp-port", str(discovery.port), "--deadline-seconds", "5",
            ], capture_output=True, text=True, timeout=15)

    def test_similar_conversation_path_is_not_selected(self):
        from tests.test_runtime_and_cli_reliability import _MockCDPServer
        discovery = _MockCDPServer("").start()
        self.addCleanup(discovery.close)
        base = f"http://127.0.0.1:{discovery.port}"
        discovery.target_url = base + "/synthetic-context-other"
        result = self._run_worker(discovery, base + "/synthetic-context")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(discovery.inserted_texts, [])

    def test_explicit_conversation_does_not_fall_back_to_provider_root(self):
        from tests.test_runtime_and_cli_reliability import _MockCDPServer
        discovery = _MockCDPServer("").start()
        self.addCleanup(discovery.close)
        base = f"http://127.0.0.1:{discovery.port}"
        discovery.target_url = base + "/synthetic-other"
        result = self._run_worker(discovery, base + "/synthetic-context", [base + "/"])
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(discovery.inserted_texts, [])

    def test_debugger_endpoint_must_match_discovery_port(self):
        from tests.test_runtime_and_cli_reliability import _MockCDPServer
        discovery = _MockCDPServer("").start()
        other = _MockCDPServer("").start()
        self.addCleanup(discovery.close)
        self.addCleanup(other.close)
        target = f"http://127.0.0.1:{discovery.port}/synthetic-context"
        discovery.target_url = other.target_url = target
        discovery.debugger_url_override = f"ws://127.0.0.1:{other.port}/devtools/page/1"
        result = self._run_worker(discovery, target)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(other.inserted_texts, [])
