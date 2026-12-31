/* Zero-Restart MV3 Bridge Extension for WebUI Control AI. */
const AUTH_PROTOCOL = "orchestra-cdp-v2";
const TOKEN_RE = /^[A-Za-z0-9_-]{32,128}$/;
const KEEPALIVE_ALARM = "webui_cdp_keepalive";
const ALLOWED_WEBUI_HOSTS = new Set([
  "chatgpt.com",
  "claude.ai",
  "gemini.google.com",
  "chat.z.ai",
  "chatglm.cn",
  "chat.deepseek.com",
]);
if (typeof importScripts === "function") importScripts("browser_actions.js");
const ALLOWED_CDP_METHODS = new Set(["Orchestra.action"]);

function isAllowedWebUiUrl(rawUrl) {
  try {
    const u = new URL(String(rawUrl || "").trim());
    if (u.protocol !== "https:" || u.username || u.password || u.port) return false;
    const hostname = (u.hostname || "").toLowerCase();
    return ALLOWED_WEBUI_HOSTS.has(hostname) || hostname.endsWith(".chatglm.cn");
  } catch (_) {
    return false;
  }
}

// Same-document SPA transition check: only permits a provider's new-chat landing
// URL to transition one-way into a newly created conversation URL on the exact
// same allowlisted origin. Full reloads or conv-A -> conv-B switches are denied.
function isAllowedSpaTransition(expectedUrl, actualUrl) {
  if (typeof expectedUrl !== "string" || typeof actualUrl !== "string") return false;
  if (expectedUrl === actualUrl) return true;
  if (!isAllowedWebUiUrl(expectedUrl) || !isAllowedWebUiUrl(actualUrl)) return false;
  try {
    const a = new URL(expectedUrl);
    const b = new URL(actualUrl);
    if (a.origin !== b.origin || a.hostname !== b.hostname) return false;
    const host = a.hostname.toLowerCase();
    if (host === "chatgpt.com") {
      return (a.pathname === "/" || a.pathname === "") && /^\/c\/[A-Za-z0-9_-]{8,}$/.test(b.pathname);
    }
    if (host === "gemini.google.com") {
      return (a.pathname === "/" || a.pathname === "/app" || a.pathname === "/app/") &&
        /^\/app\/[A-Za-z0-9_-]{6,}$/.test(b.pathname);
    }
    if (host === "claude.ai") {
      return (a.pathname === "/" || a.pathname === "/new") && /^\/chat\/[A-Za-z0-9_-]{8,}$/.test(b.pathname);
    }
    if (host === "chat.deepseek.com") {
      return (a.pathname === "/" || a.pathname === "") && /^\/a\/chat\/s\/[A-Za-z0-9_-]{8,}$/.test(b.pathname);
    }
    if (host === "chat.z.ai" || host === "chatglm.cn" || host.endsWith(".chatglm.cn")) {
      return (a.pathname === "/" || a.pathname === "") && /^\/c\/[A-Za-z0-9_-]{6,}$/.test(b.pathname);
    }
    return false;
  } catch (_) {
    return false;
  }
}

let ws = null;
let connecting = false;
let configGeneration = 0;
let reconnectTimer = null;
let reconnectDelayMs = 2000;
const attachedTabs = new Set();
const runtimeContexts = new Map();
const documentBindings = new Map();
const MAX_DOCUMENT_BINDINGS = 256;

function invalidateTab(tabId) {
  attachedTabs.delete(tabId);
  runtimeContexts.delete(tabId);
  const binding = documentBindings.get(tabId);
  if (binding) binding.invalid = true;
}

chrome.debugger.onDetach.addListener((source) => {
  if (source && typeof source.tabId === "number" && !source.sessionId) {
    invalidateTab(source.tabId);
  }
});
chrome.tabs.onRemoved.addListener(invalidateTab);

// Only root debuggee events, not child protocol sessions or arbitrary page
// values. Numeric context ids alone are unsafe across renderer changes.
chrome.debugger.onEvent.addListener((source, method, params) => {
  if (!source || source.sessionId || !runtimeContexts.has(source.tabId)) return;
  const contexts = runtimeContexts.get(source.tabId);
  if (method === "Runtime.executionContextCreated") {
    const c = params && params.context;
    if (c && c.auxData && c.auxData.isDefault === true &&
        typeof c.auxData.frameId === "string" && typeof c.uniqueId === "string" && c.uniqueId) {
      if (!contexts.has(c.auxData.frameId) && contexts.size >= 256) {
        // A page creating excessive frames must not grow extension state forever.
        runtimeContexts.delete(source.tabId);
        const bound = documentBindings.get(source.tabId);
        if (bound) bound.invalid = true;
        return;
      }
      contexts.set(c.auxData.frameId, { id: c.id, uniqueId: c.uniqueId });
    }
  } else if (method === "Runtime.executionContextDestroyed") {
    for (const [frameId, c] of contexts) {
      if (c.uniqueId === params.executionContextUniqueId ||
          c.id === params.executionContextId) contexts.delete(frameId);
    }
  } else if (method === "Runtime.executionContextsCleared") {
    contexts.clear();
  }
});

async function ensureAttached(tabId) {
  if (attachedTabs.has(tabId)) return;
  // Never treat someone else's debugger attachment as our own session.
  await chrome.debugger.attach({ tabId }, "1.3");
  attachedTabs.add(tabId);
  runtimeContexts.set(tabId, new Map());
  try {
    await chrome.debugger.sendCommand({ tabId }, "Runtime.enable", {});
  } catch (err) {
    invalidateTab(tabId);
    try { await chrome.debugger.detach({ tabId }); } catch (_) {}
    throw err;
  }
}

async function bindDocument(tabId, bindingId, expectedUrl) {
  if (typeof bindingId !== "string" || !/^[a-f0-9]{48}$/.test(bindingId)) {
    throw new Error("Missing trusted relay document binding");
  }
  const previous = documentBindings.get(tabId);
  if (!previous && documentBindings.size >= MAX_DOCUMENT_BINDINGS) {
    throw new Error("Browser document binding budget exceeded");
  }
  if (previous && previous.bindingId === bindingId && previous.invalid) {
    throw new Error("Browser document binding invalidated");
  }
  await ensureAttached(tabId);
  const tree = await chrome.debugger.sendCommand({ tabId }, "Page.getFrameTree", {});
  const frame = tree && tree.frameTree && tree.frameTree.frame;
  const contexts = runtimeContexts.get(tabId);
  const context = frame && contexts && contexts.get(frame.id);
  if (!frame || frame.url !== expectedUrl || !frame.loaderId || !context) {
    if (previous && previous.bindingId === bindingId) previous.invalid = true;
    throw new Error("Browser main document identity unavailable or changed");
  }
  if (previous && previous.bindingId === bindingId) {
    const urlMatches = previous.url === expectedUrl || isAllowedSpaTransition(previous.url, expectedUrl);
    if (previous.invalid || previous.uniqueId !== context.uniqueId ||
        previous.frameId !== frame.id || previous.loaderId !== frame.loaderId ||
        !urlMatches) {
      previous.invalid = true;
      throw new Error("Browser document changed within bound session");
    }
    // One-way ratchet after verified same-document SPA new-chat -> conversation transition
    if (previous.url !== expectedUrl) {
      previous.url = expectedUrl;
    }
    return previous;
  }
  const bound = { bindingId, frameId: frame.id, loaderId: frame.loaderId,
                  uniqueId: context.uniqueId, url: expectedUrl, invalid: false };
  documentBindings.set(tabId, bound);
  return bound;
}

async function waitForTabComplete(tabId, timeoutMs = 4000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const tab = await chrome.tabs.get(tabId);
      if (tab && tab.status === "complete") {
        return tab;
      }
    } catch (_) {
      break;
    }
    await new Promise((r) => setTimeout(r, 250));
  }
  return await chrome.tabs.get(tabId);
}

async function handleAction(action, payload) {
  if (action === "list_tabs") {
    const tabs = await chrome.tabs.query({});
    return tabs
      .filter((t) => isAllowedWebUiUrl(t && t.url))
      .map((t) => ({
        id: String(t.id),
        type: "page",
        title: t.title || "",
        url: t.url || "",
      }));
  }

  if (action === "open_tab") {
    const targetUrl = String((payload && payload.url) || "").trim();
    if (!targetUrl) throw new Error("open_tab requires payload.url");
    if (!isAllowedWebUiUrl(targetUrl)) {
      throw new Error("Blocked target URL: host not in WebUI allowlist");
    }
    const created = await chrome.tabs.create({
      url: targetUrl,
      active: Boolean(payload && payload.active),
    });
    const finalTab = await waitForTabComplete(created.id, 4000);
    if (!finalTab || !isAllowedWebUiUrl(finalTab.url)) throw new Error("Tab redirected outside WebUI allowlist");
    const out = {
      id: String(finalTab.id),
      type: "page",
      title: finalTab.title || "",
      url: finalTab.url || targetUrl,
    };
    if (payload && typeof payload.bindingId === "string" && /^[a-f0-9]{48}$/.test(payload.bindingId)) {
      const bound = await bindDocument(finalTab.id, payload.bindingId, out.url);
      out.document_binding_id = bound.bindingId;
    }
    return out;
  }

  if (action === "close_tab") {
    const tabId = Number(payload && payload.tabId);
    if (!Number.isInteger(tabId) || tabId <= 0) {
      throw new Error("Invalid tabId for close_tab");
    }
    if (typeof payload.bindingId !== "string" || !/^[a-f0-9]{48}$/.test(payload.bindingId)) {
      throw new Error("Missing trusted relay document binding for close_tab");
    }
    const existing = documentBindings.get(tabId);
    if (!existing || existing.invalid || existing.bindingId !== payload.bindingId) {
      throw new Error("Local document binding missing, invalidated, or mismatched for close_tab");
    }
    const tab = await chrome.tabs.get(tabId);
    if (!tab || !isAllowedWebUiUrl(tab.url)) {
      throw new Error("Refusing to close non-allowlisted tab");
    }
    if (!isAllowedSpaTransition(existing.url, tab.url) ||
        (typeof payload.expectedUrl === "string" && payload.expectedUrl.trim() &&
         !isAllowedSpaTransition(payload.expectedUrl, tab.url)) ||
        (tab.pendingUrl && !isAllowedSpaTransition(existing.url, tab.pendingUrl))) {
      existing.invalid = true;
      throw new Error("Refusing to close tab whose URL diverged from bound WebUI origin");
    }
    // Re-verify live frameId, loaderId, and uniqueId against pinned local document binding
    await bindDocument(tabId, payload.bindingId, tab.url);
    if (attachedTabs.has(tabId)) {
      try { await chrome.debugger.detach({ tabId }); } catch (_) {}
    }
    invalidateTab(tabId);
    documentBindings.delete(tabId);
    await chrome.tabs.remove(tabId);
    return { closed: true, tab_id: String(tabId) };
  }

  if (action === "verify_restore") {
    const tabId = Number(payload && payload.tabId);
    if (!Number.isInteger(tabId) || tabId <= 0) {
      throw new Error("Invalid tabId for verify_restore");
    }
    const tab = await chrome.tabs.get(tabId);
    if (!tab || !isAllowedWebUiUrl(tab.url)) {
      throw new Error("Blocked tab origin: not an allowlisted WebUI tab");
    }
    if (!isAllowedSpaTransition(payload.expectedUrl, tab.url) ||
        (tab.pendingUrl && !isAllowedSpaTransition(payload.expectedUrl, tab.pendingUrl))) {
      throw new Error("Browser target binding missing or changed during verify_restore");
    }
    const bound = await bindDocument(tabId, payload.bindingId, tab.url);
    const command = globalThis.OrchestraBrowserActions.build(
      "verify_restore",
      {
        restore_challenge_nonce: payload.restore_challenge_nonce,
        expected_handoff_sha256: payload.expected_handoff_sha256,
        expected_task_snapshot_hash: payload.expected_task_snapshot_hash,
        expected_evidence_hash: payload.expected_evidence_hash === undefined ? null : payload.expected_evidence_hash,
      },
      tab.url
    );
    const current = await chrome.tabs.get(tabId);
    if (!current || current.url !== tab.url || (current.pendingUrl && current.pendingUrl !== current.url) ||
        bound.invalid || !attachedTabs.has(tabId)) {
      bound.invalid = true;
      throw new Error("Browser target changed before verify_restore evaluation");
    }
    const scoped = { ...command.params, uniqueContextId: bound.uniqueId };
    const evalResp = await chrome.debugger.sendCommand({ tabId }, command.method, scoped);
    const val = (evalResp && evalResp.result && evalResp.result.value) || {};
    return {
      verified: Boolean(val && val.verified === true),
      tab_id: String(tabId),
      url: tab.url,
      document_binding_id: bound.bindingId,
      echoed_challenge_nonce: String((val && val.echoed_challenge_nonce) || ""),
      restored_handoff_sha256: String((val && val.restored_handoff_sha256) || ""),
      restored_task_snapshot_hash: String((val && val.restored_task_snapshot_hash) || ""),
      restored_evidence_hash: (val && val.restored_evidence_hash !== undefined) ? val.restored_evidence_hash : null,
      verified_at: new Date().toISOString(),
    };
  }

  if (action === "deliver_wakeup_hint") {
    const tabId = Number(payload && payload.tabId);
    if (!Number.isInteger(tabId) || tabId <= 0) {
      throw new Error("Invalid tabId for deliver_wakeup_hint");
    }
    if (typeof payload.bindingId !== "string" || !/^[a-f0-9]{48}$/.test(payload.bindingId)) {
      throw new Error("Missing trusted relay document binding for deliver_wakeup_hint");
    }
    const wakeupHint = payload && payload.wakeup_hint;
    if (!wakeupHint || typeof wakeupHint !== "object" || Array.isArray(wakeupHint) ||
        typeof wakeupHint.wakeup_id !== "string" || !wakeupHint.wakeup_id.trim()) {
      throw new Error("Invalid wakeup_hint for deliver_wakeup_hint");
    }
    const existing = documentBindings.get(tabId);
    if (!existing || existing.invalid || existing.bindingId !== payload.bindingId) {
      throw new Error("Local document binding missing, invalidated, or mismatched for deliver_wakeup_hint");
    }
    const tab = await chrome.tabs.get(tabId);
    if (!tab || !isAllowedWebUiUrl(tab.url)) {
      throw new Error("Blocked tab origin: not an allowlisted WebUI tab");
    }
    if (!isAllowedSpaTransition(existing.url, tab.url) ||
        !isAllowedSpaTransition(payload.expectedUrl, tab.url) ||
        (tab.pendingUrl && !isAllowedSpaTransition(existing.url, tab.pendingUrl))) {
      existing.invalid = true;
      throw new Error("Browser target binding changed or stale navigation detected during deliver_wakeup_hint");
    }
    const bound = await bindDocument(tabId, payload.bindingId, tab.url);
    const current = await chrome.tabs.get(tabId);
    if (!current || current.url !== tab.url || (current.pendingUrl && current.pendingUrl !== current.url) ||
        bound.invalid || !attachedTabs.has(tabId)) {
      bound.invalid = true;
      throw new Error("Browser target changed before deliver_wakeup_hint evaluation");
    }
    const expr =
      "(async () => {" +
      "const hint = " + JSON.stringify(wakeupHint) + ";" +
      "const expectedUrl = " + JSON.stringify(tab.url) + ";" +
      "const actualUrl = String((typeof location !== 'undefined' && location.href) || '');" +
      "if (actualUrl && actualUrl !== expectedUrl) return { delivered: false, error: 'url_mismatch' };" +
      "if (typeof window === 'undefined' || typeof window.__orchestraA2AWakeupReceive !== 'function') {" +
      "  return { delivered: false, error: 'receiver_not_installed' };" +
      "}" +
      "const res = await window.__orchestraA2AWakeupReceive(hint);" +
      "const ack = Boolean(res && res.accepted === true && String(res.wakeup_id || '') === hint.wakeup_id && String(res.receiver_agent_id || '') === hint.target_agent_id);" +
      "return {" +
      "  delivered: ack," +
      "  wakeup_id: ack ? String(res.wakeup_id) : ''," +
      "  receiver_agent_id: ack ? String(res.receiver_agent_id) : ''," +
      "  control_plane_status: ack ? String(res.control_plane_status || '') : ''," +
      "  url: actualUrl || expectedUrl," +
      "  error: ack ? '' : String((res && res.error) || 'receiver_rejected')" +
      "};" +
      "})()";
    const evalResp = await chrome.debugger.sendCommand({ tabId }, "Runtime.evaluate", {
      expression: expr,
      returnByValue: true,
      awaitPromise: true,
      uniqueContextId: bound.uniqueId,
    });
    const val = (evalResp && evalResp.result && evalResp.result.value) || {};
    if (!val || val.delivered !== true ||
        String(val.wakeup_id || "") !== wakeupHint.wakeup_id ||
        String(val.receiver_agent_id || "") !== wakeupHint.target_agent_id) {
      throw new Error("Target document did not acknowledge wakeup_hint delivery: " + String((val && val.error) || "rejected"));
    }
    return {
      delivered: true,
      tab_id: String(tabId),
      url: tab.url,
      document_binding_id: bound.bindingId,
      wakeup_id: wakeupHint.wakeup_id,
      receiver_agent_id: String(val.receiver_agent_id),
      control_plane_status: String(val.control_plane_status || ""),
    };
  }

  if (action === "cdp_command") {
    const tabId = Number(payload && payload.tabId);
    const method = String((payload && payload.method) || "");
    const params = (payload && payload.params) || {};
    if (!Number.isInteger(tabId) || tabId <= 0) {
      throw new Error("Invalid tabId: " + String(payload && payload.tabId));
    }
    if (!method) {
      throw new Error("cdp_command requires method");
    }
    if (!ALLOWED_CDP_METHODS.has(method)) {
      throw new Error("Blocked CDP method: " + method);
    }
    const tab = await chrome.tabs.get(tabId);
    if (!tab || !isAllowedWebUiUrl(tab.url)) {
      throw new Error("Blocked tab origin: not an allowlisted WebUI tab");
    }
    if (!isAllowedSpaTransition(payload.expectedUrl, tab.url) ||
        (tab.pendingUrl && !isAllowedSpaTransition(payload.expectedUrl, tab.pendingUrl))) {
      throw new Error("Browser target binding missing or changed");
    }

    if (!params || typeof params !== "object" || Array.isArray(params) ||
        Object.keys(params).length !== 2 || typeof params.name !== "string" ||
        !Object.hasOwn(params, "args")) throw new Error("Invalid restricted browser action");
    const command = globalThis.OrchestraBrowserActions.build(params.name, params.args, tab.url);
    const bound = await bindDocument(tabId, payload.bindingId, tab.url);
    const current = await chrome.tabs.get(tabId);
    if (!current || current.url !== tab.url || (current.pendingUrl && current.pendingUrl !== current.url) ||
        bound.invalid || !attachedTabs.has(tabId)) {
      bound.invalid = true;
      throw new Error("Browser target changed before CDP operation");
    }
    // CDP's system-unique context id prevents evaluation in a reused numeric
    // context, even if navigation happens after the last URL/frame check.
    const scoped = command.method === "Runtime.evaluate"
      ? {...command.params, uniqueContextId: bound.uniqueId}
      : command.params;
    const result = await chrome.debugger.sendCommand({ tabId }, command.method, scoped);
    return { result: result || {} };
  }

  throw new Error("Unknown bridge action: " + action);
}

function scheduleReconnect() {
  if (reconnectTimer) return;
  reconnectTimer = setTimeout(() => {
    reconnectTimer = null;
    connectBridge();
  }, reconnectDelayMs);
  reconnectDelayMs = Math.min(5000, Math.round(reconnectDelayMs * 1.4));
}

async function connectBridge() {
  if (connecting || (ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING))) return;
  if (!chrome.storage?.local) return;
  connecting = true;
  const generation = configGeneration;
  let socket;
  try {
    const config = await chrome.storage.local.get(["bridgeToken", "relayPort"]);
    const port = Number(config.relayPort || 9222);
    if (generation !== configGeneration) return;
    if (!TOKEN_RE.test(config.bridgeToken || "") || !Number.isInteger(port) ||
        port < 1024 || port > 65535 || [8765, 9121, 9122, 19322].includes(port)) return;
    socket = new WebSocket(`ws://127.0.0.1:${port}/__extension_bridge`,
                           [AUTH_PROTOCOL, "auth." + config.bridgeToken]);
    ws = socket;
  } catch (_) {
    scheduleReconnect();
    return;
  } finally {
    connecting = false;
  }

  socket.addEventListener("open", () => {
    if (ws !== socket || socket.protocol !== AUTH_PROTOCOL) {
      socket.close();
      return;
    }
    reconnectDelayMs = 2000;
  });

  socket.addEventListener("message", async (ev) => {
    if (ws !== socket || socket.protocol !== AUTH_PROTOCOL) return;
    let msg;
    try {
      msg = JSON.parse(String(ev.data || ""));
    } catch (_) {
      return;
    }
    if (!msg || typeof msg.reqId !== "string") return;
    try {
      const data = await handleAction(msg.action, msg.payload || {});
      if (ws === socket && socket.readyState === WebSocket.OPEN) {
        socket.send(JSON.stringify({ reqId: msg.reqId, ok: true, data }));
      }
    } catch (err) {
      if (ws === socket && socket.readyState === WebSocket.OPEN) {
        socket.send(JSON.stringify({ reqId: msg.reqId, ok: false,
          error: (err && err.message) || "Extension action failed" }));
      }
    }
  });

  socket.addEventListener("close", () => {
    if (ws !== socket) return;
    ws = null;
    scheduleReconnect();
  });

  socket.addEventListener("error", () => {
    try { socket.close(); } catch (_) {}
  });
}

if (chrome.storage?.local?.setAccessLevel) {
  chrome.storage.local.setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" }).catch(() => {});
}
chrome.storage?.onChanged?.addListener((changes, area) => {
  if (area !== "local" || (!changes.bridgeToken && !changes.relayPort)) return;
  configGeneration += 1;
  const previous = ws;
  ws = null;
  if (previous) previous.close();
  if (reconnectTimer) clearTimeout(reconnectTimer);
  reconnectTimer = null;
  scheduleReconnect();
});

function ensureKeepaliveAlarm() {
  chrome.alarms.create(KEEPALIVE_ALARM, { periodInMinutes: 0.4 });
}

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm && alarm.name === KEEPALIVE_ALARM) {
    if (!ws || ws.readyState !== WebSocket.OPEN) {
      connectBridge();
    } else {
      try {
        ws.send(JSON.stringify({ type: "ping", ts: Date.now() }));
      } catch (_) {}
    }
  }
});

function validateLoopbackIpcUrl(rawUrl) {
  const u = new URL(String(rawUrl || "").trim());
  if (u.protocol !== "http:" || u.username || u.password || u.hostname !== "127.0.0.1") {
    throw new Error("Control-plane IPC URL must be strictly http://127.0.0.1:<port>");
  }
  const port = Number(u.port);
  if (!Number.isInteger(port) || port < 1 || port > 65535 || (u.pathname !== "" && u.pathname !== "/") || u.search || u.hash) {
    throw new Error("Invalid loopback control-plane IPC URL");
  }
  return `http://127.0.0.1:${port}`;
}

async function forwardWakeupAckToControlPlane(hint) {
  if (!chrome.storage?.local) throw new Error("chrome.storage.local unavailable");
  const cfg = await chrome.storage.local.get(["a2aIpcConfig"]);
  const ipc = cfg && cfg.a2aIpcConfig;
  if (!ipc || typeof ipc !== "object" || Array.isArray(ipc)) {
    throw new Error("missing_a2a_ipc_config");
  }
  const baseUrl = validateLoopbackIpcUrl(ipc.base_url);
  const endpoint = String(ipc.endpoint || "").trim();
  const principal = String(ipc.principal || "").trim();
  const sessionId = String(ipc.session_id || "").trim();
  const sessionBinding = String(ipc.session_binding || "").trim();
  const transportId = String(ipc.transport_id || "").trim();
  if (!endpoint || !principal || !sessionId || sessionBinding.length < 16 || !/^[A-Za-z0-9_.-]{1,64}$/.test(transportId)) {
    throw new Error("malformed_a2a_ipc_config");
  }
  const resp = await fetch(`${baseUrl}/a2a/agent/ack_wakeup`, {
    method: "POST",
    redirect: "error",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      auth: {
        endpoint,
        principal,
        session_id: sessionId,
        session_binding: sessionBinding,
        transport_id: transportId,
      },
      params: { hint },
    }),
  });
  const data = await resp.json();
  if (!resp.ok) {
    throw new Error((data && (data.error_code || data.message)) || `Control-plane IPC HTTP ${resp.status}`);
  }
  return data;
}

if (chrome.runtime?.onMessage?.addListener) {
  chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (!msg || msg.type !== "orchestra:a2a_wakeup_ack") return false;
    const tabId = sender && sender.tab && sender.tab.id;
    const tabUrl = sender && sender.tab && sender.tab.url;
    const bound = typeof tabId === "number" ? documentBindings.get(tabId) : null;
    if (!bound || bound.invalid || !isAllowedWebUiUrl(tabUrl) || !isAllowedSpaTransition(bound.url, tabUrl)) {
      sendResponse({ ok: false, error: "untrusted_wakeup_sender_tab" });
      return false;
    }
    forwardWakeupAckToControlPlane(msg.hint)
      .then((result) => sendResponse({ ok: true, result }))
      .catch((err) => sendResponse({ ok: false, error: (err && err.message) || "control_plane_ipc_failed" }));
    return true;
  });
}

chrome.runtime.onInstalled.addListener(() => {
  ensureKeepaliveAlarm();
  connectBridge();
});

chrome.runtime.onStartup.addListener(() => {
  ensureKeepaliveAlarm();
  connectBridge();
});

ensureKeepaliveAlarm();
connectBridge();
