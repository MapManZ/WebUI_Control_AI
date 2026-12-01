/* Zero-Restart MV3 Bridge Extension for WebUI Control AI. */
const AUTH_PROTOCOL = "orchestra-cdp-v1";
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
const ALLOWED_CDP_METHODS = new Set([
  "Runtime.evaluate",
  "Page.bringToFront",
  "Input.insertText",
  "Input.dispatchKeyEvent",
  "Input.dispatchMouseEvent",
]);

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

let ws = null;
let connecting = false;
let configGeneration = 0;
let reconnectTimer = null;
let reconnectDelayMs = 2000;
const attachedTabs = new Set();

chrome.debugger.onDetach.addListener((source) => {
  if (source && typeof source.tabId === "number") {
    attachedTabs.delete(source.tabId);
  }
});

chrome.tabs.onRemoved.addListener((tabId) => {
  attachedTabs.delete(tabId);
});

async function ensureAttached(tabId) {
  if (attachedTabs.has(tabId)) return;
  try {
    await chrome.debugger.attach({ tabId }, "1.3");
    attachedTabs.add(tabId);
  } catch (err) {
    const msg = String((err && err.message) || err || "");
    if (msg.toLowerCase().includes("already attached")) {
      attachedTabs.add(tabId);
      return;
    }
    throw err;
  }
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
    return {
      id: String(finalTab.id),
      type: "page",
      title: finalTab.title || "",
      url: finalTab.url || targetUrl,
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
    if (typeof payload.expectedUrl !== "string" || payload.expectedUrl !== tab.url ||
        (tab.pendingUrl && tab.pendingUrl !== tab.url)) {
      throw new Error("Browser target binding missing or changed");
    }

    try {
      await ensureAttached(tabId);
      const current = await chrome.tabs.get(tabId);
      if (!current || current.url !== tab.url || (current.pendingUrl && current.pendingUrl !== current.url)) {
        throw new Error("Browser target changed before CDP operation");
      }
      const result = await chrome.debugger.sendCommand({ tabId }, method, params);
      return { result: result || {} };
    } catch (dbgErr) {
      if (method === "Input.insertText" && typeof params.text === "string") {
        const current = await chrome.tabs.get(tabId);
        if (!current || current.url !== tab.url || (current.pendingUrl && current.pendingUrl !== current.url)) throw dbgErr;
        const execRes = await chrome.scripting.executeScript({
          target: { tabId },
          world: "MAIN",
          args: [params.text],
          func: (txt) => {
            const el = document.activeElement;
            if (!el) return false;
            if ("value" in el) {
              el.value = (el.value || "") + txt;
              el.dispatchEvent(new Event("input", { bubbles: true }));
              el.dispatchEvent(new Event("change", { bubbles: true }));
              return true;
            }
            if (el.isContentEditable) {
              el.focus();
              document.execCommand("insertText", false, txt);
              el.dispatchEvent(new InputEvent("input", { bubbles: true, data: txt }));
              return true;
            }
            return false;
          },
        });
        if (execRes && execRes[0] && execRes[0].result) {
          return { result: {} };
        }
      }
      throw dbgErr;
    }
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
