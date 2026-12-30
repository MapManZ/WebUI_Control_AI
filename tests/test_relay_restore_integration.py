"""Real 3-Layer Integration Tests: Python Verifier <-> Real Node Relay <-> Real Extension JS.

Spawns a single Node.js host running:
  1. Real `src/workers/cdp_extension_relay.cjs` (`createRelayServer`) on a loopback port.
  2. Real `src/webui/cdp_extension/background.js` + `src/webui/cdp_extension/browser_actions.js`
     connected over an authenticated loopback WebSocket (`/__extension_bridge`,
     `orchestra-cdp-v2`, `chrome-extension://<extId>`, `bridgeToken`) against a
     controlled synthetic Chrome debugger/tab DOM harness.

Driven end-to-end from Python (`OrchestraMCPServer`, `RelayContextLauncher`,
`RelayRestoreVerifier`, `ContextContinuityManager`, `OperatorApprovalService`)
with zero mocked HTTP relay or mocked extension handlers.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import urllib.error
import urllib.request

REPO_ROOT = Path(__file__).resolve().parent.parent
CC_DIR = REPO_ROOT / "extensions" / "cross_context"
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(CC_DIR) not in sys.path:
    sys.path.insert(0, str(CC_DIR))

from cross_context_mcp import TOOLS as CROSS_CONTEXT_TOOLS
from make_proxy_config import make_config

from src.mcp.orchestra_mcp import OrchestraMCPServer
from src.mcp.proxy_mcp import ExternalMCPProxy
from src.orchestra.operator_approval import MIN_SESSION_TTL, OperatorApprovalService

EXT_ID = "a" * 32
BRIDGE_TOKEN = "b" * 44
WORKER_TOKEN = "w" * 44
SIGNING_KEY = "s" * 44

# Node harness: runs REAL cdp_extension_relay.cjs + REAL background.js + REAL browser_actions.js
# connected via real WebSocket bridge, plus a tiny local control endpoint ONLY to mutate
# the synthetic Chrome tab DOM / trigger a synthetic tab reload during tests.
_NODE_HARNESS = r"""
const http = require('node:http');
const net = require('node:net');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const repoRoot = process.argv[1];
const extId = process.env.ORCHESTRA_CDP_EXTENSION_ID;
const bridgeToken = process.env.ORCHESTRA_CDP_BRIDGE_TOKEN;
const workerToken = process.env.ORCHESTRA_CDP_WORKER_TOKEN;

const { createRelayServer } = require(path.join(repoRoot, 'src', 'workers', 'cdp_extension_relay.cjs'));
const extDir = path.join(repoRoot, 'src', 'webui', 'cdp_extension');
const actions = require(path.join(extDir, 'browser_actions.js'));

const ev = () => {
  const fns = [];
  return { addListener(f) { fns.push(f); }, emit(...a) { for (const f of fns) f(...a); } };
};
const dbgEvents = ev(), dbgDetach = ev(), tabRemoved = ev(), noop = { addListener() {} };

let nextTabId = 100;
const tabs = new Map();

function emitContext(tabId, uniqueId) {
  dbgEvents.emit({ tabId }, 'Runtime.executionContextCreated', {
    context: { id: 1, uniqueId, auxData: { isDefault: true, frameId: 'main-frame' } },
  });
}

function createFakeDom(tab) {
  return {
    querySelector(sel) {
      if (String(sel).includes('password')) return null;
      return { tagName: 'DIV', isContentEditable: true, disabled: false, readOnly: false };
    },
    querySelectorAll() { return []; },
    body: {
      get innerText() { return tab.bodyText; },
      get textContent() { return tab.bodyText; },
    },
  };
}

const chrome = {
  debugger: {
    onEvent: dbgEvents,
    onDetach: dbgDetach,
    async attach({ tabId }) {
      const t = tabs.get(tabId);
      if (!t) throw new Error('No such tab ' + tabId);
      t.attached = true;
    },
    async detach({ tabId }) {
      const t = tabs.get(tabId);
      if (t) t.attached = false;
      dbgDetach.emit({ tabId });
    },
    async sendCommand({ tabId }, method, params) {
      const t = tabs.get(tabId);
      if (!t) throw new Error('No such tab ' + tabId);
      if (method === 'Runtime.enable') {
        emitContext(tabId, t.uniqueId);
        return {};
      }
      if (method === 'Page.getFrameTree') {
        return { frameTree: { frame: { id: 'main-frame', url: t.url, loaderId: t.loaderId } } };
      }
      if (method === 'Runtime.evaluate') {
        if (params.uniqueContextId !== t.uniqueId) {
          throw new Error('Stale uniqueContextId rejected by browser');
        }
        if (t.verifyDelayMs && t.verifyDelayMs > 0) {
          await new Promise((r) => setTimeout(r, t.verifyDelayMs));
        }
        const evalCtx = vm.createContext({
          location: { href: t.url },
          document: createFakeDom(t),
          String, Boolean, Array, Object, Number,
        });
        const val = vm.runInContext(params.expression, evalCtx);
        return { result: { value: val } };
      }
      throw new Error('Unexpected debugger command: ' + method);
    },
  },
  tabs: {
    onRemoved: tabRemoved,
    async query() {
      return Array.from(tabs.values()).map((t) => ({ id: t.id, title: t.title, url: t.url, status: 'complete' }));
    },
    async create({ url }) {
      const id = ++nextTabId;
      const tab = {
        id,
        url,
        title: 'Synthetic Tab ' + id,
        status: 'complete',
        loaderId: 'loader-' + id + '-1',
        uniqueId: 'unique-' + id + '-1',
        attached: false,
        bodyText: '',
      };
      tabs.set(id, tab);
      return { id, url, title: tab.title, status: 'complete' };
    },
    async get(tabId) {
      const t = tabs.get(tabId);
      if (!t) throw new Error('Tab not found ' + tabId);
      return { id: t.id, url: t.url, title: t.title, status: 'complete' };
    },
    async remove(tabId) {
      const t = tabs.get(tabId);
      if (!t) throw new Error('Tab not found ' + tabId);
      if (t.closeDelayMs && t.closeDelayMs > 0) {
        await new Promise((r) => setTimeout(r, t.closeDelayMs));
      }
      tabs.delete(tabId);
      tabRemoved.emit(tabId);
    },
  },
  alarms: { create() {}, onAlarm: noop },
  runtime: { onInstalled: noop, onStartup: noop },
  storage: { local: { async get() { return {}; } }, onChanged: noop },
};

const bgCtx = vm.createContext({
  chrome, URL, Date, setTimeout, clearTimeout,
  OrchestraBrowserActions: actions,
});
vm.runInContext(fs.readFileSync(path.join(extDir, 'background.js'), 'utf8'), bgCtx);

// Minimal RFC 6455 client framing over raw net.Socket to connect REAL bridge WebSocket
function encodeClientFrame(text) {
  const payload = Buffer.from(text, 'utf8');
  const mask = crypto.randomBytes(4);
  const len = payload.length;
  let header;
  if (len < 126) {
    header = Buffer.alloc(6);
    header[0] = 0x81;
    header[1] = 0x80 | len;
    mask.copy(header, 2);
  } else {
    header = Buffer.alloc(8);
    header[0] = 0x81;
    header[1] = 0x80 | 126;
    header.writeUInt16BE(len, 2);
    mask.copy(header, 4);
  }
  const masked = Buffer.alloc(len);
  for (let i = 0; i < len; i++) masked[i] = payload[i] ^ mask[i & 3];
  return Buffer.concat([header, masked]);
}

function connectBridge(port) {
  return new Promise((resolve, reject) => {
    const sock = net.createConnection({ host: '127.0.0.1', port }, () => {
      const key = crypto.randomBytes(16).toString('base64');
      sock.write(
        'GET /__extension_bridge HTTP/1.1\r\n' +
        `Host: 127.0.0.1:${port}\r\n` +
        'Upgrade: websocket\r\n' +
        'Connection: Upgrade\r\n' +
        `Origin: chrome-extension://${extId}\r\n` +
        `Sec-WebSocket-Key: ${key}\r\n` +
        `Sec-WebSocket-Protocol: orchestra-cdp-v2, auth.${bridgeToken}\r\n` +
        'Sec-WebSocket-Version: 13\r\n\r\n'
      );
    });
    let upgraded = false;
    let buf = Buffer.alloc(0);
    sock.on('data', (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      if (!upgraded) {
        const idx = buf.indexOf('\r\n\r\n');
        if (idx === -1) return;
        const hdr = buf.subarray(0, idx).toString('utf8');
        if (!hdr.startsWith('HTTP/1.1 101')) {
          reject(new Error('Bridge upgrade rejected: ' + hdr));
          return;
        }
        upgraded = true;
        buf = buf.subarray(idx + 4);
        resolve(sock);
      }
      while (upgraded && buf.length >= 2) {
        const opcode = buf[0] & 0x0f;
        let len = buf[1] & 0x7f;
        let off = 2;
        if (len === 126) {
          if (buf.length < 4) return;
          len = buf.readUInt16BE(2);
          off = 4;
        }
        if (buf.length < off + len) return;
        const payload = buf.subarray(off, off + len);
        buf = buf.subarray(off + len);
        if (opcode === 0x1) {
          const msg = JSON.parse(payload.toString('utf8'));
          Promise.resolve(bgCtx.handleAction(msg.action, msg.payload || {}))
            .then((data) => sock.write(encodeClientFrame(JSON.stringify({ reqId: msg.reqId, ok: true, data }))))
            .catch((err) => sock.write(encodeClientFrame(JSON.stringify({ reqId: msg.reqId, ok: false, error: (err && err.message) || 'failed' }))));
        }
      }
    });
    sock.on('error', reject);
  });
}

const relay = createRelayServer({ host: '127.0.0.1', port: 0, extensionId: extId, bridgeToken, workerToken });
const ctrl = http.createServer((req, res) => {
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => {
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
    const t = tabs.get(Number(body.tab_id));
    if (!t) { res.writeHead(404); res.end('{}'); return; }
    if (req.url === '/set-dom') {
      t.bodyText = String(body.text || '');
    } else if (req.url === '/set-close-delay') {
      t.closeDelayMs = Number(body.delay_ms || 0);
    } else if (req.url === '/set-verify-delay') {
      t.verifyDelayMs = Number(body.delay_ms || 0);
    } else if (req.url === '/reload-tab') {
      dbgEvents.emit({ tabId: t.id }, 'Runtime.executionContextsCleared', {});
      t.loaderId = t.loaderId + '-reloaded';
      t.uniqueId = t.uniqueId + '-reloaded';
      emitContext(t.id, t.uniqueId);
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
  });
});

relay.listen(0, '127.0.0.1', async () => {
  const relayPort = relay.address().port;
  await connectBridge(relayPort);
  ctrl.listen(0, '127.0.0.1', () => {
    process.stdout.write(JSON.stringify({ relayPort, ctrlPort: ctrl.address().port }) + '\n');
  });
});
"""


class RelayRestoreRealIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.node = shutil.which("node")
        if not self.node:
            self.skipTest("Node.js unavailable")

        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()
        self.workspace = REPO_ROOT.resolve()
        self.runtime_root = self.root / "runtime"
        self.hub_dir = self.runtime_root / "webui_hub"
        self.external_cfg = self.runtime_root / "mcp_configs" / "external.json"
        self.settings_db = self.runtime_root / "settings.db"
        self.cc_db = self.runtime_root / "cross_context_tasks.sqlite3"

        env = dict(os.environ)
        env["ORCHESTRA_CDP_EXTENSION_ID"] = EXT_ID
        env["ORCHESTRA_CDP_BRIDGE_TOKEN"] = BRIDGE_TOKEN
        env["ORCHESTRA_CDP_WORKER_TOKEN"] = WORKER_TOKEN

        self.proc = subprocess.Popen(
            [self.node, "-e", _NODE_HARNESS, str(REPO_ROOT)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )
        self.addCleanup(self._stop_harness)
        line = self.proc.stdout.readline()
        if not line:
            err = self.proc.stderr.read()
            self.fail(f"Node relay+extension harness failed to start: {err}")
        ports = json.loads(line)
        self.relay_port = int(ports["relayPort"])
        self.ctrl_port = int(ports["ctrlPort"])

        proxy = ExternalMCPProxy(
            config_path=self.external_cfg,
            workspace_root=self.workspace,
            default_cwd=str(self.workspace),
            action_runtime=self.runtime_root,
        )
        cfg = make_config("context-a", ["context-b"], db_path=self.cc_db)
        proxy.registry.register_server(cfg)
        proxy.policy.approve(cfg["name"], CROSS_CONTEXT_TOOLS)

        self.env_patch = patch.dict(
            os.environ,
            {
                "ORCHESTRA_MCP_ALLOW_ACTIVE_EXECUTION": "1",
                "ORCHESTRA_ACTION_SIGNING_KEY": SIGNING_KEY,
                "ORCHESTRA_CDP_WORKER_TOKEN": WORKER_TOKEN,
                "ORCHESTRA_CDP_AUTH_PORT": str(self.relay_port),
            },
        )
        self.env_patch.start()
        self.addCleanup(self.env_patch.stop)

        self.mcp = OrchestraMCPServer(
            hub_store_dir=self.hub_dir,
            workspace_root=self.workspace,
            external_mcp_path=self.external_cfg,
            settings_db_path=self.settings_db,
        )
        self.addCleanup(self.mcp.hub_store.close)
        self.approval = OperatorApprovalService(
            self.runtime_root,
            repo_root=self.workspace,
            signing_key=SIGNING_KEY,
        )

    def _stop_harness(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        for s in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
            if s:
                try:
                    s.close()
                except Exception:
                    pass

    def _ctrl_post(self, path: str, body: dict) -> None:
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.ctrl_port}{path}",
            data=json.dumps(body).encode("utf-8"),
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            resp.read()

    def _call_mcp(self, tool_name: str, arguments: dict) -> dict:
        resp = self.mcp.handle_message(
            {
                "jsonrpc": "2.0",
                "id": f"int-{tool_name}",
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": arguments},
            }
        )
        result = resp["result"]
        if result.get("isError"):
            raise PermissionError(result["content"][0]["text"])
        return json.loads(result["content"][0]["text"])

    def _new_grant(self) -> dict:
        return self.approval.issue_session_grant(
            workspace=self.workspace,
            workers=["external_mcp"],
            actions=["external_mcp_call"],
            duration_seconds=MIN_SESSION_TTL,
            actor="operator",
        )

    def test_01_real_relay_version_auth_and_forged_binding_rejected(self):
        with urllib.request.urlopen(f"http://127.0.0.1:{self.relay_port}/json/version", timeout=5) as resp:
            ver = json.loads(resp.read().decode("utf-8"))
        self.assertTrue(ver["extension_connected"])
        self.assertTrue(ver["restore_verification_supported"])

        # Unauthenticated POST /orchestra/verify-restore -> 403
        req_unauth = urllib.request.Request(
            f"http://127.0.0.1:{self.relay_port}/orchestra/verify-restore",
            data=b"{}",
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req_unauth, timeout=5)
        self.assertEqual(ctx.exception.code, 403)
        ctx.exception.close()

        # Authenticated POST with unknown/forged document_binding_id -> 403
        req_forged = urllib.request.Request(
            f"http://127.0.0.1:{self.relay_port}/orchestra/verify-restore",
            data=json.dumps({
                "tab_id": "101",
                "expected_url": "https://claude.ai/new",
                "expected_document_binding": "f" * 48,
                "restore_challenge_nonce": "rc_fake",
                "expected_handoff_sha256": "a" * 64,
                "expected_task_snapshot_hash": "b" * 64,
                "expected_evidence_hash": None,
            }).encode("utf-8"),
            method="POST",
            headers={
                "Content-Type": "application/json",
                "X-Orchestra-Worker-Token": WORKER_TOKEN,
            },
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx2:
            urllib.request.urlopen(req_forged, timeout=5)
        self.assertEqual(ctx2.exception.code, 403)
        ctx2.exception.close()

    def test_02_real_python_relay_extension_negative_and_positive_restore_lifecycle(self):
        # Create Shared Task Contract
        contract = self._call_mcp(
            "orchestra_collab_create_task",
            {
                "source": {"context_id": "context-a", "provider": "chatgpt"},
                "target": {"context_id": "context-b", "provider": "claude"},
                "workspace": str(self.workspace),
                "objective": "Real 3-layer relay restore integration test",
                "acceptance_criteria": ["relay_verified == true"],
                "worker": "external_mcp",
                "allowed_actions": ["external_mcp_call"],
            },
        )["contract"]
        tid = contract["task_id"]
        grant_a = self._new_grant()

        # Negative A: Launch real tab via real Relay + real background.js, DO NOT restore DOM -> MUST DENY
        h_empty = self._call_mcp(
            "orchestra_context_create_handoff",
            {
                "task_id": tid,
                "project_id": "webui-control-ai",
                "source_context_id": "context-a",
                "next_action": "Verify empty DOM fails closed",
                "source_session_grant_id": grant_a["grant_id"],
            },
        )["handoff"]
        launched_empty = self._call_mcp(
            "orchestra_context_launch_target",
            {
                "handoff_id": h_empty["handoff_id"],
                "target_context_id": "ctx-empty",
                "target_provider": "claude",
            },
        )
        self.assertEqual(len(launched_empty["launch_attestation"]["document_binding"]), 48)
        with self.assertRaises(PermissionError):
            self._call_mcp(
                "orchestra_context_record_restore",
                {
                    "handoff_id": h_empty["handoff_id"],
                    "target_context_id": "ctx-empty",
                    "target_provider": "claude",
                },
            )
        self._call_mcp("orchestra_context_abort_handoff", {"handoff_id": h_empty["handoff_id"], "reason": "empty_dom"})

        # Negative B: Launch real tab, populate DOM, then RELOAD tab at same URL -> background.js bindDocument MUST REJECT
        h_reload = self._call_mcp(
            "orchestra_context_create_handoff",
            {
                "task_id": tid,
                "project_id": "webui-control-ai",
                "source_context_id": "context-a",
                "next_action": "Verify same-URL reload invalidates binding",
                "source_session_grant_id": grant_a["grant_id"],
            },
        )["handoff"]
        launched_reload = self._call_mcp(
            "orchestra_context_launch_target",
            {
                "handoff_id": h_reload["handoff_id"],
                "target_context_id": "ctx-reload",
                "target_provider": "claude",
            },
        )
        tab_reload = launched_reload["launch_attestation"]["tab_id"]
        self._ctrl_post(
            "/set-dom",
            {
                "tab_id": tab_reload,
                "text": f"{launched_reload['restore_challenge_nonce']} {h_reload['handoff_sha256']} {contract['task']['snapshot_hash']}",
            },
        )
        self._ctrl_post("/reload-tab", {"tab_id": tab_reload})
        with self.assertRaises(PermissionError):
            self._call_mcp(
                "orchestra_context_record_restore",
                {
                    "handoff_id": h_reload["handoff_id"],
                    "target_context_id": "ctx-reload",
                    "target_provider": "claude",
                },
            )
        self._call_mcp("orchestra_context_abort_handoff", {"handoff_id": h_reload["handoff_id"], "reason": "reloaded"})

        # Positive E2E: Launch real tab -> restore markers into target DOM -> real Relay+Extension verifies -> atomic confirm!
        h_ok = self._call_mcp(
            "orchestra_context_create_handoff",
            {
                "task_id": tid,
                "project_id": "webui-control-ai",
                "source_context_id": "context-a",
                "next_action": "Continue task in real verified Claude tab",
                "source_session_grant_id": grant_a["grant_id"],
            },
        )["handoff"]
        launched_ok = self._call_mcp(
            "orchestra_context_launch_target",
            {
                "handoff_id": h_ok["handoff_id"],
                "target_context_id": "context-a2",
                "target_provider": "claude",
            },
        )
        tab_ok = launched_ok["launch_attestation"]["tab_id"]
        self._ctrl_post(
            "/set-dom",
            {
                "tab_id": tab_ok,
                "text": (
                    f"Handoff Restored: nonce={launched_ok['restore_challenge_nonce']} "
                    f"handoff={h_ok['handoff_sha256']} snapshot={contract['task']['snapshot_hash']}"
                ),
            },
        )
        restored_ok = self._call_mcp(
            "orchestra_context_record_restore",
            {
                "handoff_id": h_ok["handoff_id"],
                "target_context_id": "context-a2",
                "target_provider": "claude",
            },
        )
        self.assertEqual(restored_ok["status"], "RESTORE_VERIFIED")
        self.assertEqual(
            restored_ok["restore_ack"]["document_binding"],
            launched_ok["launch_attestation"]["document_binding"],
        )

        grant_a2 = self._new_grant()
        confirmed = self._call_mcp(
            "orchestra_context_confirm_handoff",
            {
                "handoff_id": h_ok["handoff_id"],
                "target_context_id": "context-a2",
                "target_provider": "claude",
                "expected_handoff_sha256": h_ok["handoff_sha256"],
                "verified_task_snapshot_hash": contract["task"]["snapshot_hash"],
                "verified_evidence_hash": None,
                "target_session_grant_id": grant_a2["grant_id"],
                "restore_ack_hmac": restored_ok["restore_ack_hmac"],
            },
        )
        self.assertEqual(confirmed["status"], "CONFIRMED")
        self.assertEqual(confirmed["retired_context_id"], "context-a")
        self.assertEqual(confirmed["active_context_id"], "context-a2")

    def test_04_spa_one_way_transition_and_prosemirror_selectors(self) -> None:
        node = shutil.which("node")
        if not node:
            self.skipTest("Node unavailable")
        ext_dir = REPO_ROOT / "src" / "webui" / "cdp_extension"
        driver = r"""
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const ext = process.argv[1];
const actions = require(path.join(ext, 'browser_actions.js'));

// 1. Verify ChatGPT fallback ProseMirror contenteditable selector + scoped composer submit
let clicks = 0;
const sendBtn = {
  click() { clicks++; },
  getAttribute() { return null; },
  closest(sel) { return sel === 'form' ? composerForm : null; },
};
const composerForm = {
  id: 'chatgpt-composer',
  contains(el) { return el === pm || el === sendBtn; },
  querySelector(s) { return s === 'button#composer-submit-button' ? sendBtn : null; },
};
sendBtn.form = composerForm;
const pm = {
  tagName: 'DIV',
  isContentEditable: true,
  textContent: '',
  innerText: '',
  form: null,
  closest(sel) { return sel === 'form' ? composerForm : null; },
  focus() { doc.activeElement = this; },
  dispatchEvent() {},
};
const doc = {
  activeElement: null,
  execCommand(_cmd, _ui, val) { pm.textContent = val; pm.innerText = val + '\n'; return true; },
  querySelector(s) {
    if (s === "div.ProseMirror[contenteditable='true']") return pm;
    return null;
  },
  querySelectorAll() { return []; },
};
const domCtx = vm.createContext({
  document: doc,
  location: { href: 'https://chatgpt.com/' },
  HTMLTextAreaElement: class {},
  Event: class {},
  InputEvent: class {},
});
const runDom = (name, args, url) => vm.runInContext(actions.build(name, args, url).params.expression, domCtx);
assert.equal(runDom('snapshot', {}, 'https://chatgpt.com/').ready, true);
assert.equal(runDom('prepare_composer', {}, 'https://chatgpt.com/'), true);
assert.equal(runDom('write_prompt', { prompt: 'hello live e2e' }, 'https://chatgpt.com/'), true);
assert.equal(runDom('submit_prompt', { prompt: 'hello live e2e' }, 'https://chatgpt.com/'), true);
assert.equal(clicks, 1);

// 2. Verify One-Way Same-Document SPA Transition in background.js
const noop = { addListener() {} };
const ev = () => { let fn; return { addListener(f) { fn = f; }, emit(...a) { fn(...a); } }; };
const events = ev(), detach = ev(), removed = ev();
let curUrl = 'https://chatgpt.com/';
let loader = 'loader-spa-1', unique = 'unique-spa-1', attached = false;
const source = { tabId: 42 };
const emitCtx = () => events.emit(source, 'Runtime.executionContextCreated', {
  context: { id: 1, uniqueId: unique, auxData: { isDefault: true, frameId: 'main' } }
});
const chrome = {
  debugger: {
    onEvent: events, onDetach: detach,
    async attach() { attached = true; },
    async detach() { attached = false; detach.emit(source); },
    async sendCommand(_s, method, params) {
      if (method === 'Runtime.enable') { emitCtx(); return {}; }
      if (method === 'Page.getFrameTree') return { frameTree: { frame: { id: 'main', url: curUrl, loaderId: loader } } };
      if (method === 'Runtime.evaluate') {
        assert.equal(params.uniqueContextId, unique);
        return { result: { value: { url: curUrl, ready: true } } };
      }
      throw Error('Unexpected ' + method);
    }
  },
  tabs: { onRemoved: removed, async get() { return { id: 42, url: curUrl, status: 'complete' }; } },
  alarms: { create() {}, onAlarm: noop },
  runtime: { onInstalled: noop, onStartup: noop },
};
const bgCtx = vm.createContext({ chrome, URL, setTimeout, clearTimeout, OrchestraBrowserActions: actions });
vm.runInContext(fs.readFileSync(path.join(ext, 'background.js'), 'utf8'), bgCtx);
const bid = 'd'.repeat(48);
const call = (expectedUrl) => bgCtx.handleAction('cdp_command', {
  tabId: 42, expectedUrl, bindingId: bid, method: 'Orchestra.action', params: { name: 'snapshot', args: {} }
});
(async () => {
  // Initial bind at new-chat landing
  await call('https://chatgpt.com/');
  // SPA pushState -> /c/conv123456 with SAME frameId/loaderId/uniqueId MUST succeed and ratchet
  curUrl = 'https://chatgpt.com/c/conv123456';
  await call('https://chatgpt.com/');
  await call('https://chatgpt.com/c/conv123456');
  // Switching to a SECOND conversation /c/evil999999 MUST be DENIED even if caller passes /
  curUrl = 'https://chatgpt.com/c/evil999999';
  await assert.rejects(call('https://chatgpt.com/'), /document changed/);
  // Gemini /app?utm=1 -> /app/gem123456 with SAME loader/unique MUST succeed, reload MUST fail
  const bid2 = 'e'.repeat(48);
  curUrl = 'https://gemini.google.com/app?utm_source=test';
  await bgCtx.handleAction('cdp_command', {
    tabId: 42, expectedUrl: curUrl, bindingId: bid2, method: 'Orchestra.action', params: { name: 'snapshot', args: {} }
  });
  curUrl = 'https://gemini.google.com/app/gem123456';
  await bgCtx.handleAction('cdp_command', {
    tabId: 42, expectedUrl: 'https://gemini.google.com/app?utm_source=test', bindingId: bid2, method: 'Orchestra.action', params: { name: 'snapshot', args: {} }
  });
  loader = 'loader-spa-2'; unique = 'unique-spa-2'; emitCtx();
  await assert.rejects(bgCtx.handleAction('cdp_command', {
    tabId: 42, expectedUrl: curUrl, bindingId: bid2, method: 'Orchestra.action', params: { name: 'snapshot', args: {} }
  }), /document changed/);
  console.log('SPA_AND_PROSEMIRROR_OK');
})().catch((e) => { console.error(e); process.exit(1); });
"""
        proc = subprocess.run([node, "-e", driver, str(ext_dir)], capture_output=True, text=True, timeout=15)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("SPA_AND_PROSEMIRROR_OK", proc.stdout)

    def test_05_p1_unrelated_form_submit_never_clicked_and_scoped_prosemirror_fallback(self) -> None:
        """P1 adversarial regression: submit_prompt must NEVER click an unrelated form's submit button."""
        node = shutil.which("node")
        if not node:
            self.skipTest("Node unavailable")
        ext_dir = REPO_ROOT / "src" / "webui" / "cdp_extension"
        driver = r"""
const assert = require('node:assert/strict');
const path = require('node:path');
const vm = require('node:vm');
const actions = require(path.join(process.argv[1], 'browser_actions.js'));

// Case 1: Formless ChatGPT ProseMirror + unrelated <form><button type="submit"> (no KeyboardEvent)
{
  let unrelatedSubmitClicks = 0;
  const unrelatedForm = { id: 'unrelated-billing-form' };
  const unrelatedBtn = {
    form: unrelatedForm,
    closest(sel) { return sel === 'form' ? unrelatedForm : null; },
    click() { unrelatedSubmitClicks++; },
    getAttribute() { return null; },
  };
  const pm = {
    tagName: 'DIV',
    isContentEditable: true,
    textContent: 'hello world',
    innerText: 'hello world',
    closest() { return null; },
    focus() { doc.activeElement = this; },
    dispatchEvent() {},
  };
  const doc = {
    activeElement: pm,
    querySelector(s) {
      if (s === "div.ProseMirror[contenteditable='true']") return pm;
      if (s === "form button[type='submit']" || s === "button[data-testid='send-button']") return unrelatedBtn;
      return null;
    },
    querySelectorAll() { return []; },
  };
  const ctx = vm.createContext({
    document: doc,
    location: { href: 'https://chatgpt.com/' },
    HTMLTextAreaElement: class {},
    Event: class {},
    InputEvent: class {},
  });
  const res = vm.runInContext(
    actions.build('submit_prompt', { prompt: 'hello world' }, 'https://chatgpt.com/').params.expression,
    ctx
  );
  assert.equal(res, false, 'Must refuse clicking unrelated form submit button');
  assert.equal(unrelatedSubmitClicks, 0, 'Unrelated form submit button must NEVER be clicked');
}

// Case 2: Formless ChatGPT ProseMirror + unrelated form WITH KeyboardEvent -> Enter fires on composer only
{
  let unrelatedSubmitClicks = 0;
  let enterDispatched = 0;
  const unrelatedForm = { id: 'unrelated-form' };
  const unrelatedBtn = {
    form: unrelatedForm,
    closest(sel) { return sel === 'form' ? unrelatedForm : null; },
    click() { unrelatedSubmitClicks++; },
    getAttribute() { return null; },
  };
  const pm = {
    tagName: 'DIV',
    isContentEditable: true,
    textContent: 'prosemirror fallback',
    innerText: 'prosemirror fallback',
    closest() { return null; },
    focus() { doc.activeElement = this; },
    dispatchEvent(ev) { if (ev && ev.key === 'Enter') enterDispatched++; },
  };
  const doc = {
    activeElement: pm,
    querySelector(s) {
      if (s === "div.ProseMirror[contenteditable='true']") return pm;
      if (s === "button[data-testid='send-button']") return unrelatedBtn;
      return null;
    },
    querySelectorAll() { return []; },
  };
  class FakeKeyboardEvent {
    constructor(type, init) { this.type = type; Object.assign(this, init || {}); }
  }
  const ctx = vm.createContext({
    document: doc,
    location: { href: 'https://chatgpt.com/' },
    HTMLTextAreaElement: class {},
    Event: class {},
    InputEvent: class {},
    KeyboardEvent: FakeKeyboardEvent,
  });
  const res = vm.runInContext(
    actions.build('submit_prompt', { prompt: 'prosemirror fallback' }, 'https://chatgpt.com/').params.expression,
    ctx
  );
  assert.equal(res, true);
  assert.equal(unrelatedSubmitClicks, 0, 'Unrelated form submit must NEVER be clicked');
  assert.equal(enterDispatched, 1, 'ProseMirror Enter fallback must dispatch on composer');
}

// Case 3: Composer inside its OWN <form> + unrelated <form> earlier in document -> clicks ONLY composer submit
{
  let unrelatedSubmitClicks = 0;
  let composerSubmitClicks = 0;
  const unrelatedForm = { id: 'other-form' };
  const composerForm = {
    id: 'composer-form',
    contains(el) { return el === composerBtn || el === pm; },
    querySelector(s) {
      if (s.includes("button[type='submit']")) return composerBtn;
      return null;
    },
  };
  const unrelatedBtn = {
    form: unrelatedForm,
    closest(sel) { return sel === 'form' ? unrelatedForm : null; },
    click() { unrelatedSubmitClicks++; },
    getAttribute() { return null; },
  };
  const composerBtn = {
    form: composerForm,
    closest(sel) { return sel === 'form' ? composerForm : null; },
    click() { composerSubmitClicks++; },
    getAttribute() { return null; },
  };
  const pm = {
    tagName: 'DIV',
    isContentEditable: true,
    textContent: 'scoped composer submit',
    innerText: 'scoped composer submit',
    closest(sel) { return sel === 'form' ? composerForm : null; },
    focus() { doc.activeElement = this; },
    dispatchEvent() {},
  };
  const doc = {
    activeElement: pm,
    querySelector(s) {
      if (s === "div.ProseMirror[contenteditable='true']") return pm;
      if (s === "button[data-testid='send-button']") return unrelatedBtn;
      return null;
    },
    querySelectorAll() { return []; },
  };
  const ctx = vm.createContext({
    document: doc,
    location: { href: 'https://chatgpt.com/' },
    HTMLTextAreaElement: class {},
    Event: class {},
    InputEvent: class {},
  });
  const res = vm.runInContext(
    actions.build('submit_prompt', { prompt: 'scoped composer submit' }, 'https://chatgpt.com/').params.expression,
    ctx
  );
  assert.equal(res, true);
  assert.equal(composerSubmitClicks, 1, 'Composer form submit button must be clicked');
  assert.equal(unrelatedSubmitClicks, 0, 'Unrelated form submit button must NEVER be clicked');
}

// Case 4: Gemini input-area-v2 scoped button.send-button + unrelated feedback form button
{
  let unrelatedSubmitClicks = 0;
  let geminiClicks = 0;
  const unrelatedForm = { id: 'feedback-form' };
  const unrelatedBtn = {
    form: unrelatedForm,
    closest(sel) { return sel === 'form' ? unrelatedForm : null; },
    click() { unrelatedSubmitClicks++; },
    getAttribute() { return null; },
  };
  const geminiBtn = {
    closest() { return null; },
    click() { geminiClicks++; },
    getAttribute() { return null; },
  };
  const inputArea = {
    contains(el) { return el === geminiBtn || el === ql; },
    querySelector(s) { return s === 'button.send-button' ? geminiBtn : null; },
  };
  const ql = {
    tagName: 'DIV',
    isContentEditable: true,
    textContent: 'gemini live scoped',
    innerText: 'gemini live scoped',
    closest(sel) { return sel.includes('input-area-v2') ? inputArea : null; },
    focus() { doc.activeElement = this; },
    dispatchEvent() {},
  };
  const doc = {
    activeElement: ql,
    querySelector(s) {
      if (s === "div.ql-editor[contenteditable='true']") return ql;
      if (s === "button[aria-label='Send message']") return unrelatedBtn;
      return null;
    },
    querySelectorAll() { return []; },
  };
  const ctx = vm.createContext({
    document: doc,
    location: { href: 'https://gemini.google.com/app' },
    HTMLTextAreaElement: class {},
    Event: class {},
    InputEvent: class {},
  });
  const res = vm.runInContext(
    actions.build('submit_prompt', { prompt: 'gemini live scoped' }, 'https://gemini.google.com/app').params.expression,
    ctx
  );
  assert.equal(res, true);
  assert.equal(geminiClicks, 1);
  assert.equal(unrelatedSubmitClicks, 0);
}

// Case 5: Residual P1 adversarial probe — form-less ProseMirror, NO composerRoot, unrelated NON-FORM button[data-testid='send-button']
{
  let unrelatedNonFormButtonClicks = 0;
  const unrelatedBtn = {
    form: null,
    closest() { return null; },
    click() { unrelatedNonFormButtonClicks++; },
    getAttribute() { return null; },
  };
  const pm = {
    tagName: 'DIV',
    isContentEditable: true,
    textContent: 'no global fallback',
    innerText: 'no global fallback',
    closest() { return null; },
    focus() { doc.activeElement = this; },
    dispatchEvent() {},
  };
  const doc = {
    activeElement: pm,
    querySelector(s) {
      if (s === "div.ProseMirror[contenteditable='true']") return pm;
      if (s === "button[data-testid='send-button']") return unrelatedBtn;
      return null;
    },
    querySelectorAll() { return []; },
  };
  // 5a: without KeyboardEvent -> must fail closed (false, 0 clicks)
  const ctxNoKb = vm.createContext({
    document: doc,
    location: { href: 'https://chatgpt.com/' },
    HTMLTextAreaElement: class {},
    Event: class {},
    InputEvent: class {},
  });
  const resNoKb = vm.runInContext(
    actions.build('submit_prompt', { prompt: 'no global fallback' }, 'https://chatgpt.com/').params.expression,
    ctxNoKb
  );
  assert.equal(resNoKb, false, 'Must fail closed when no composerForm/composerRoot exists');
  assert.equal(unrelatedNonFormButtonClicks, 0, 'Unrelated non-form button must NEVER be clicked');

  // 5b: with KeyboardEvent -> Enter fires on composer only, 0 clicks on unrelated non-form button
  let enterDispatched = 0;
  pm.dispatchEvent = (ev) => { if (ev && ev.key === 'Enter') enterDispatched++; };
  class FakeKeyboardEvent {
    constructor(type, init) { this.type = type; Object.assign(this, init || {}); }
  }
  const ctxKb = vm.createContext({
    document: doc,
    location: { href: 'https://chatgpt.com/' },
    HTMLTextAreaElement: class {},
    Event: class {},
    InputEvent: class {},
    KeyboardEvent: FakeKeyboardEvent,
  });
  const resKb = vm.runInContext(
    actions.build('submit_prompt', { prompt: 'no global fallback' }, 'https://chatgpt.com/').params.expression,
    ctxKb
  );
  assert.equal(resKb, true);
  assert.equal(unrelatedNonFormButtonClicks, 0, 'Unrelated non-form button must NEVER be clicked even with KeyboardEvent');
  assert.equal(enterDispatched, 1, 'ProseMirror Enter fallback must dispatch on composer');
}

// Case 6: Real-DOM form-less <textarea> (has closest) + NO composerRoot + unrelated non-form send button -> fail closed
{
  let unrelatedNonFormButtonClicks = 0;
  const unrelatedBtn = {
    form: null,
    closest() { return null; },
    click() { unrelatedNonFormButtonClicks++; },
    getAttribute() { return null; },
  };
  const ta = {
    tagName: 'TEXTAREA',
    value: 'textarea no root',
    form: null,
    closest() { return null; },
    focus() { doc.activeElement = this; },
    dispatchEvent() {},
  };
  const doc = {
    activeElement: ta,
    querySelector(s) {
      if (s === '#prompt-textarea') return ta;
      if (s === "button[data-testid='send-button']") return unrelatedBtn;
      return null;
    },
    querySelectorAll() { return []; },
  };
  const ctx = vm.createContext({
    document: doc,
    location: { href: 'https://chatgpt.com/' },
    HTMLTextAreaElement: class {},
    Event: class {},
    InputEvent: class {},
  });
  const res = vm.runInContext(
    actions.build('submit_prompt', { prompt: 'textarea no root' }, 'https://chatgpt.com/').params.expression,
    ctx
  );
  assert.equal(res, false, 'Real-DOM textarea without composerForm/composerRoot must fail closed');
  assert.equal(unrelatedNonFormButtonClicks, 0, 'Unrelated non-form button must NEVER be clicked');
}

console.log('P1_SCOPED_SUBMIT_OK');
"""
        proc = subprocess.run([node, "-e", driver, str(ext_dir)], capture_output=True, text=True, timeout=15)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("P1_SCOPED_SUBMIT_OK", proc.stdout)

    def test_06_relay_tab_lifecycle_close_retired_only_after_confirm_and_deny_untracked(self) -> None:
        """Auto-close retired tab strictly AFTER confirm; deny unauthenticated/untracked/replayed tab close."""
        with urllib.request.urlopen(f"http://127.0.0.1:{self.relay_port}/json/version", timeout=5) as resp:
            ver = json.loads(resp.read().decode("utf-8"))
        self.assertTrue(ver.get("tab_close_supported"))

        # 1. Unauthenticated POST /orchestra/close-tab -> 403
        req_unauth = urllib.request.Request(
            f"http://127.0.0.1:{self.relay_port}/orchestra/close-tab",
            data=json.dumps({"tab_id": "101", "expected_document_binding": "a" * 48}).encode("utf-8"),
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx1:
            urllib.request.urlopen(req_unauth, timeout=5)
        self.assertEqual(ctx1.exception.code, 403)
        ctx1.exception.close()

        # 2. Authenticated POST with untracked/forged binding -> 403 (must NEVER close arbitrary tabs)
        req_forged = urllib.request.Request(
            f"http://127.0.0.1:{self.relay_port}/orchestra/close-tab",
            data=json.dumps(
                {
                    "tab_id": "999",
                    "expected_url": "https://chatgpt.com/",
                    "expected_document_binding": "f" * 48,
                }
            ).encode("utf-8"),
            method="POST",
            headers={
                "Content-Type": "application/json",
                "X-Orchestra-Worker-Token": WORKER_TOKEN,
            },
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx2:
            urllib.request.urlopen(req_forged, timeout=5)
        self.assertEqual(ctx2.exception.code, 403)
        ctx2.exception.close()

        def list_open_tab_ids() -> set[str]:
            req = urllib.request.Request(
                f"http://127.0.0.1:{self.relay_port}/json/list",
                headers={"X-Orchestra-Worker-Token": WORKER_TOKEN},
            )
            with urllib.request.urlopen(req, timeout=5) as r:
                return {str(t["id"]) for t in json.loads(r.read().decode("utf-8"))}

        # 3. Hop 1: context-a -> context-a2 (Relay opens tab_a2)
        contract = self._call_mcp(
            "orchestra_collab_create_task",
            {
                "source": {"context_id": "context-a", "provider": "chatgpt"},
                "target": {"context_id": "context-b", "provider": "gemini"},
                "workspace": str(self.workspace),
                "objective": "Tab lifecycle cleanup multi-hop test",
                "acceptance_criteria": ["Retired relay tab closes only after confirm"],
                "worker": "external_mcp",
                "allowed_actions": ["external_mcp_call"],
                "payload": {"hop": 1},
            },
        )["contract"]
        tid = contract["task_id"]
        snap = contract["task"]["snapshot_hash"]
        grant_1 = self._new_grant()

        h1 = self._call_mcp(
            "orchestra_context_create_handoff",
            {
                "task_id": tid,
                "project_id": "webui-control-ai",
                "source_context_id": "context-a",
                "next_action": "Hop 1 to context-a2",
                "source_session_grant_id": grant_1["grant_id"],
            },
        )["handoff"]
        l1 = self._call_mcp(
            "orchestra_context_launch_target",
            {"handoff_id": h1["handoff_id"], "target_context_id": "context-a2", "target_provider": "gemini"},
        )
        tab_a2 = l1["launch_attestation"]["tab_id"]
        bind_a2 = l1["launch_attestation"]["document_binding"]
        self._ctrl_post(
            "/set-dom",
            {"tab_id": tab_a2, "text": f"{l1['restore_challenge_nonce']} {h1['handoff_sha256']} {snap}"},
        )
        r1 = self._call_mcp(
            "orchestra_context_record_restore",
            {"handoff_id": h1["handoff_id"], "target_context_id": "context-a2", "target_provider": "gemini"},
        )
        grant_2 = self._new_grant()
        c1 = self._call_mcp(
            "orchestra_context_confirm_handoff",
            {
                "handoff_id": h1["handoff_id"],
                "target_context_id": "context-a2",
                "target_provider": "gemini",
                "expected_handoff_sha256": h1["handoff_sha256"],
                "verified_task_snapshot_hash": snap,
                "verified_evidence_hash": None,
                "target_session_grant_id": grant_2["grant_id"],
                "restore_ack_hmac": r1["restore_ack_hmac"],
            },
        )
        self.assertEqual(c1["status"], "CONFIRMED")
        self.assertIn(tab_a2, list_open_tab_ids())

        # 4. Hop 2: context-a2 -> context-a3 with close_retired_tab=True
        h2 = self._call_mcp(
            "orchestra_context_create_handoff",
            {
                "task_id": tid,
                "project_id": "webui-control-ai",
                "source_context_id": "context-a2",
                "next_action": "Hop 2 to context-a3 and auto-close retired tab_a2",
                "source_session_grant_id": grant_2["grant_id"],
            },
        )["handoff"]
        l2 = self._call_mcp(
            "orchestra_context_launch_target",
            {"handoff_id": h2["handoff_id"], "target_context_id": "context-a3", "target_provider": "gemini"},
        )
        tab_a3 = l2["launch_attestation"]["tab_id"]
        self._ctrl_post(
            "/set-dom",
            {"tab_id": tab_a3, "text": f"{l2['restore_challenge_nonce']} {h2['handoff_sha256']} {snap}"},
        )
        r2 = self._call_mcp(
            "orchestra_context_record_restore",
            {"handoff_id": h2["handoff_id"], "target_context_id": "context-a3", "target_provider": "gemini"},
        )
        # Before confirm, tab_a2 MUST still be open!
        self.assertIn(tab_a2, list_open_tab_ids())
        self.assertIn(tab_a3, list_open_tab_ids())

        grant_3 = self._new_grant()
        c2 = self._call_mcp(
            "orchestra_context_confirm_handoff",
            {
                "handoff_id": h2["handoff_id"],
                "target_context_id": "context-a3",
                "target_provider": "gemini",
                "expected_handoff_sha256": h2["handoff_sha256"],
                "verified_task_snapshot_hash": snap,
                "verified_evidence_hash": None,
                "target_session_grant_id": grant_3["grant_id"],
                "restore_ack_hmac": r2["restore_ack_hmac"],
                "close_retired_tab": True,
            },
        )
        self.assertEqual(c2["status"], "CONFIRMED")
        self.assertTrue(c2["retired_tab_closed"], f"Expected tab_a2 auto-closed: {c2}")
        self.assertEqual(c2["retired_tab_id"], tab_a2)
        open_after = list_open_tab_ids()
        self.assertNotIn(tab_a2, open_after, "Retired tab_a2 must be closed after confirm")
        self.assertIn(tab_a3, open_after, "New active tab_a3 must remain open")

        # 5. Replaying close-tab on already-closed tab_a2 must be denied (403)
        req_replay = urllib.request.Request(
            f"http://127.0.0.1:{self.relay_port}/orchestra/close-tab",
            data=json.dumps(
                {
                    "tab_id": tab_a2,
                    "expected_url": l1["launch_attestation"]["url"],
                    "expected_document_binding": bind_a2,
                }
            ).encode("utf-8"),
            method="POST",
            headers={
                "Content-Type": "application/json",
                "X-Orchestra-Worker-Token": WORKER_TOKEN,
            },
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx3:
            urllib.request.urlopen(req_replay, timeout=5)
        self.assertEqual(ctx3.exception.code, 403)
        ctx3.exception.close()

    def test_07_close_tab_local_binding_and_toctou_page_owner_reservation(self) -> None:
        """Prove Finding 1 (local documentBindings check) & Finding 2 (in-flight pageOwners TOCTOU guard)."""
        import concurrent.futures
        import time

        def open_tab(url: str) -> dict:
            encoded = urllib.parse.quote(url, safe="")
            req = urllib.request.Request(
                f"http://127.0.0.1:{self.relay_port}/json/new?{encoded}",
                method="PUT",
                headers={"X-Orchestra-Worker-Token": WORKER_TOKEN},
            )
            with urllib.request.urlopen(req, timeout=5) as r:
                return json.loads(r.read().decode("utf-8"))

        def list_open_tab_ids() -> set[str]:
            req = urllib.request.Request(
                f"http://127.0.0.1:{self.relay_port}/json/list",
                headers={"X-Orchestra-Worker-Token": WORKER_TOKEN},
            )
            with urllib.request.urlopen(req, timeout=5) as r:
                return {str(t["id"]) for t in json.loads(r.read().decode("utf-8"))}

        def post_relay(path: str, payload: dict) -> tuple[int, dict]:
            req = urllib.request.Request(
                f"http://127.0.0.1:{self.relay_port}{path}",
                data=json.dumps(payload).encode("utf-8"),
                method="POST",
                headers={
                    "Content-Type": "application/json",
                    "X-Orchestra-Worker-Token": WORKER_TOKEN,
                },
            )
            try:
                with urllib.request.urlopen(req, timeout=5) as r:
                    return r.status, json.loads(r.read().decode("utf-8"))
            except urllib.error.HTTPError as exc:
                code = exc.code
                body = json.loads(exc.read().decode("utf-8"))
                exc.close()
                return code, body

        # 1. Finding 1: Reloading tab invalidates local document binding -> close_tab MUST fail closed!
        t_reloaded = open_tab("https://gemini.google.com/app")
        tid_r = str(t_reloaded["id"])
        bind_r = str(t_reloaded["document_binding_id"])
        self._ctrl_post("/reload-tab", {"tab_id": tid_r})
        code_r, body_r = post_relay(
            "/orchestra/close-tab",
            {"tab_id": tid_r, "expected_url": t_reloaded["url"], "expected_document_binding": bind_r},
        )
        self.assertEqual(code_r, 502, f"Reloaded tab must be refused by extension: {code_r} {body_r}")
        self.assertFalse(body_r.get("closed"))
        self.assertIn(tid_r, list_open_tab_ids(), "Reloaded tab must NOT be closed")

        # 1b. Direct background.js unit check: missing, mismatched, and invalidated local documentBindings all rejected
        node = shutil.which("node")
        if node:
            ext_dir = REPO_ROOT / "src" / "webui" / "cdp_extension"
            driver = r"""
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const ext = process.argv[1];
const noop = { addListener() {} };
const ev = () => { let fn; return { addListener(f) { fn = f; }, emit(...a) { if (fn) fn(...a); } }; };
const dbgEvents = ev(), dbgDetach = ev(), tabRemoved = ev();
let removedCount = 0;
const tabUrl = 'https://gemini.google.com/app';
const chrome = {
  debugger: {
    onEvent: dbgEvents,
    onDetach: dbgDetach,
    async attach() {},
    async detach() {},
    async sendCommand(_s, method) {
      if (method === 'Runtime.enable') {
        dbgEvents.emit({ tabId: 7 }, 'Runtime.executionContextCreated', {
          context: { id: 1, uniqueId: 'u-7', auxData: { isDefault: true, frameId: 'f-7' } },
        });
        return {};
      }
      if (method === 'Page.getFrameTree') {
        return { frameTree: { frame: { id: 'f-7', url: tabUrl, loaderId: 'l-7' } } };
      }
      return {};
    },
  },
  tabs: {
    onRemoved: tabRemoved,
    async create({ url }) { return { id: 7, url, status: 'complete', title: 'Gemini' }; },
    async get() { return { id: 7, url: tabUrl, status: 'complete', title: 'Gemini' }; },
    async remove() { removedCount++; },
  },
  alarms: { create() {}, onAlarm: noop },
  runtime: { onInstalled: noop, onStartup: noop },
};
const ctx = vm.createContext({ chrome, URL, setTimeout, clearTimeout, OrchestraBrowserActions: require(path.join(ext, 'browser_actions.js')) });
vm.runInContext(fs.readFileSync(path.join(ext, 'background.js'), 'utf8'), ctx);
(async () => {
  // Case A: Missing local binding -> rejected
  await assert.rejects(
    ctx.handleAction('close_tab', { tabId: 7, bindingId: 'a'.repeat(48), expectedUrl: tabUrl }),
    /Local document binding missing, invalidated, or mismatched/
  );
  // Establish real local binding 'a'.repeat(48) via open_tab
  const opened = await ctx.handleAction('open_tab', { url: tabUrl, bindingId: 'a'.repeat(48) });
  assert.equal(opened.document_binding_id, 'a'.repeat(48));
  // Case B: Mismatched local binding ('b'.repeat(48) != 'a'.repeat(48)) -> rejected
  await assert.rejects(
    ctx.handleAction('close_tab', { tabId: 7, bindingId: 'b'.repeat(48), expectedUrl: tabUrl }),
    /Local document binding missing, invalidated, or mismatched/
  );
  // Case C: Invalidated local binding (debugger detached) -> rejected even with original bindingId
  dbgDetach.emit({ tabId: 7 });
  await assert.rejects(
    ctx.handleAction('close_tab', { tabId: 7, bindingId: 'a'.repeat(48), expectedUrl: tabUrl }),
    /Local document binding missing, invalidated, or mismatched/
  );
  assert.equal(removedCount, 0);
  console.log('LOCAL_BINDING_CLOSE_CHECK_OK');
})().catch((e) => { console.error(e); process.exit(1); });
"""
            proc = subprocess.run([node, "-e", driver, str(ext_dir)], capture_output=True, text=True, timeout=10)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("LOCAL_BINDING_CLOSE_CHECK_OK", proc.stdout)

        # 2. Finding 2: Real concurrent TOCTOU race during in-flight close-tab -> pageOwners reserves tab (409)
        t_race = open_tab("https://gemini.google.com/app")
        tid_c = str(t_race["id"])
        bind_c = str(t_race["document_binding_id"])
        self._ctrl_post("/set-close-delay", {"tab_id": tid_c, "delay_ms": 250})

        close_payload = {"tab_id": tid_c, "expected_url": t_race["url"], "expected_document_binding": bind_c}
        verify_payload = {
            "tab_id": tid_c,
            "expected_url": t_race["url"],
            "expected_document_binding": bind_c,
            "restore_challenge_nonce": "rc_race_probe",
            "expected_handoff_sha256": "a" * 64,
            "expected_task_snapshot_hash": "b" * 64,
            "expected_evidence_hash": None,
        }

        def delayed_racer(path: str, payload: dict) -> tuple[int, dict]:
            time.sleep(0.06)
            return post_relay(path, payload)

        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            f_primary = pool.submit(post_relay, "/orchestra/close-tab", close_payload)
            f_dup_close = pool.submit(delayed_racer, "/orchestra/close-tab", close_payload)
            f_verify = pool.submit(delayed_racer, "/orchestra/verify-restore", verify_payload)
            res_primary = f_primary.result(timeout=10)
            res_dup_close = f_dup_close.result(timeout=10)
            res_verify = f_verify.result(timeout=10)

        self.assertEqual(res_primary[0], 200, f"Primary close-tab failed: {res_primary}")
        self.assertTrue(res_primary[1].get("closed"))
        self.assertEqual(res_dup_close[0], 409, f"Concurrent close-tab must be blocked with 409: {res_dup_close}")
        self.assertEqual(res_verify[0], 409, f"Concurrent verify-restore mid-close must be blocked with 409: {res_verify}")
        self.assertNotIn(tid_c, list_open_tab_ids())

        # 3. Reverse TOCTOU race: verify-restore starts FIRST -> concurrent close-tab & verify-restore MUST get 409
        t_vfirst = open_tab("https://gemini.google.com/app")
        tid_v = str(t_vfirst["id"])
        bind_v = str(t_vfirst["document_binding_id"])
        nonce_v = "rc_verify_first_race_nonce"
        hsha_v = "c" * 64
        snap_v = "d" * 64
        self._ctrl_post("/set-dom", {"tab_id": tid_v, "text": f"{nonce_v} {hsha_v} {snap_v}"})
        self._ctrl_post("/set-verify-delay", {"tab_id": tid_v, "delay_ms": 250})

        verify_first_payload = {
            "tab_id": tid_v,
            "expected_url": t_vfirst["url"],
            "expected_document_binding": bind_v,
            "restore_challenge_nonce": nonce_v,
            "expected_handoff_sha256": hsha_v,
            "expected_task_snapshot_hash": snap_v,
            "expected_evidence_hash": None,
        }
        close_after_payload = {
            "tab_id": tid_v,
            "expected_url": t_vfirst["url"],
            "expected_document_binding": bind_v,
        }

        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            f_v_primary = pool.submit(post_relay, "/orchestra/verify-restore", verify_first_payload)
            f_c_mid = pool.submit(delayed_racer, "/orchestra/close-tab", close_after_payload)
            f_v_dup = pool.submit(delayed_racer, "/orchestra/verify-restore", verify_first_payload)
            res_v_primary = f_v_primary.result(timeout=10)
            res_c_mid = f_c_mid.result(timeout=10)
            res_v_dup = f_v_dup.result(timeout=10)

        self.assertEqual(res_v_primary[0], 200, f"Primary verify-restore failed: {res_v_primary}")
        self.assertTrue(res_v_primary[1].get("verified"))
        self.assertEqual(res_c_mid[0], 409, f"Concurrent close-tab mid-verify must be blocked with 409: {res_c_mid}")
        self.assertEqual(res_v_dup[0], 409, f"Concurrent verify-restore mid-verify must be blocked with 409: {res_v_dup}")
        self.assertIn(tid_v, list_open_tab_ids(), "Tab must remain open after blocked mid-verify close")

        # After verify-restore completes, owner reservation is released and close-tab succeeds cleanly
        self._ctrl_post("/set-verify-delay", {"tab_id": tid_v, "delay_ms": 0})
        code_post, body_post = post_relay("/orchestra/close-tab", close_after_payload)
        self.assertEqual(code_post, 200, f"Close-tab after verify-restore should succeed: {code_post} {body_post}")
        self.assertTrue(body_post.get("closed"))
        self.assertNotIn(tid_v, list_open_tab_ids())


if __name__ == "__main__":
    unittest.main()
