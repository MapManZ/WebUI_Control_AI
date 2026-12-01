"use strict";
/**
 * Read-only CDP Model Discovery helper for WebUI Control AI.
 *
 * Connects strictly to 127.0.0.1:<port>/json/list and open WebUI tabs to inspect
 * active and advertised model options without opening tabs, clicking send,
 * mutating state, or bypassing auth/CAPTCHA walls.
 */
const fs = require("node:fs");
const http = require("node:http");
const path = require("node:path");

function parseArgs(argv) {
  let port = 9222;
  let provider = "";
  let manifestPath = path.resolve(__dirname, "..", "..", "config", "browser_targets.example.json");
  let timeoutMs = 4500;
  for (let i = 0; i < argv.length; i++) {
    const k = argv[i];
    if (k === "--port" && i + 1 < argv.length) {
      port = Number(argv[++i]);
    } else if (k === "--provider" && i + 1 < argv.length) {
      provider = String(argv[++i] || "").trim().toLowerCase();
    } else if (k === "--manifest" && i + 1 < argv.length) {
      manifestPath = String(argv[++i] || manifestPath);
    } else if (k === "--timeout" && i + 1 < argv.length) {
      timeoutMs = Math.max(1000, Math.min(15000, Number(argv[++i]) || 4500));
    }
  }
  if (!Number.isInteger(port) || port < 1024 || port > 65535 || port === 9121) {
    throw new Error("Invalid or disallowed CDP port: " + port);
  }
  return { port, provider, manifestPath, timeoutMs };
}

function fetchJson(url, timeoutMs) {
  return new Promise((resolve, reject) => {
    const req = http.get(url, { timeout: timeoutMs }, (res) => {
      let data = "";
      res.setEncoding("utf8");
      res.on("data", (chunk) => { data += chunk; });
      res.on("end", () => {
        if (res.statusCode && res.statusCode >= 400) {
          reject(new Error("HTTP " + res.statusCode));
          return;
        }
        try {
          resolve(JSON.parse(data));
        } catch (err) {
          reject(err);
        }
      });
    });
    req.on("error", reject);
    req.on("timeout", () => {
      req.destroy(new Error("HTTP request timed out"));
    });
  });
}

function loadManifest(manifestPath) {
  try {
    const raw = fs.readFileSync(manifestPath, "utf8");
    const doc = JSON.parse(raw);
    return doc.providers || doc.targets || {};
  } catch (_) {
    return {};
  }
}

const ALLOWED_HOSTS = new Set([
  "chatgpt.com",
  "chat.openai.com",
  "claude.ai",
  "gemini.google.com",
  "chat.z.ai",
  "chatglm.cn",
  "chat.deepseek.com",
]);

function isAllowedLoopbackWsUrl(wsUrl, expectedPort) {
  try {
    const u = new URL(String(wsUrl || ""));
    if (u.protocol !== "ws:") return false;
    if (u.username || u.password) return false;
    if (u.hostname !== "127.0.0.1" && u.hostname !== "localhost") return false;
    if (expectedPort !== undefined && expectedPort !== null) {
      if (Number(u.port) !== Number(expectedPort)) return false;
    }
    return true;
  } catch (_) {
    return false;
  }
}

function isMatchingAllowedTabUrl(tabUrlStr, manifestUrls) {
  let tabUrl;
  try {
    tabUrl = new URL(String(tabUrlStr || ""));
  } catch (_) {
    return false;
  }
  if (tabUrl.protocol !== "https:") return false;
  if (!ALLOWED_HOSTS.has(tabUrl.hostname)) return false;
  for (const rawTarget of manifestUrls || []) {
    try {
      const targetUrl = new URL(String(rawTarget || ""));
      if (targetUrl.protocol === "https:" && targetUrl.hostname === tabUrl.hostname) {
        return true;
      }
    } catch (_) {
      continue;
    }
  }
  return false;
}

async function evalTabReadOnly(wsUrl, expression, timeoutMs, expectedPort) {
  if (!isAllowedLoopbackWsUrl(wsUrl, expectedPort)) {
    throw new Error("Disallowed CDP WebSocket URL");
  }
  const ws = new WebSocket(wsUrl);
  return await new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      try { ws.close(); } catch (_) {}
      reject(new Error("CDP tab inspection timeout"));
    }, timeoutMs);

    ws.addEventListener("open", () => {
      ws.send(JSON.stringify({
        id: 1,
        method: "Runtime.evaluate",
        params: { expression, returnByValue: true, awaitPromise: true },
      }));
    }, { once: true });

    ws.addEventListener("message", (ev) => {
      let msg;
      try { msg = JSON.parse(String(ev.data || "")); } catch (_) { return; }
      if (msg.id !== 1) return;
      clearTimeout(timer);
      try { ws.close(); } catch (_) {}
      if (msg.error) {
        reject(new Error(msg.error.message || "CDP Runtime.evaluate error"));
      } else if (msg.result && msg.result.exceptionDetails) {
        reject(new Error(msg.result.exceptionDetails.text || "Evaluation exception"));
      } else {
        resolve(msg.result && msg.result.result ? msg.result.result.value : null);
      }
    });

    ws.addEventListener("error", (err) => {
      clearTimeout(timer);
      try { ws.close(); } catch (_) {}
      reject(new Error((err && err.message) || "WebSocket error"));
    }, { once: true });
  });
}

const FALLBACK_SELECTORS = {
  chatgpt: "button[data-testid='model-switcher-dropdown'], button[aria-label*='Model selector']",
  claude: "button[data-testid='model-selector'], button[data-testid='model-selector-dropdown']",
  gemini: "button[aria-label='Model selector'], button[data-test-id='bard-mode-menu-button']",
  glm: "button.modelSelectorButton, button[aria-label='Select a model']",
  deepseek: "div.ds-toggle-button",
};

function buildInspectorScript(dropdownSelector, authSelector, providerName) {
  const fallbackSel = FALLBACK_SELECTORS[String(providerName || "").toLowerCase()] || "";
  const combinedSel = [dropdownSelector, fallbackSel].filter(Boolean).join(", ");
  return (
    "(async () => {" +
      "const href = String(location.href || '').toLowerCase();" +
      "const hasPass = Boolean(document.querySelector(" + JSON.stringify(authSelector || "input[type='password']") + "));" +
      "const authUrl = ['login','signin','sign_in','/auth','challenges.cloudflare.com'].some((k) => href.includes(k));" +
      "if (hasPass || authUrl) return { status: 'auth_required', active_model: null, models: [] };" +
      "const sel = " + JSON.stringify(combinedSel) + ";" +
      "const btn = sel ? document.querySelector(sel) : null;" +
      "const models = [];" +
      "const seen = new Set();" +
      "const pushVal = (v) => {" +
        "const line = String(v || '').split(/\\r?\\n/).map((x) => x.trim()).find(Boolean) || '';" +
        "const s = line.replace(/\\s+/g, ' ').trim();" +
        "if (!s || s.length < 2 || s.length > 64) return;" +
        "const k = s.toLowerCase();" +
        "if (seen.has(k)) return;" +
        "seen.add(k);" +
        "models.push(s);" +
      "};" +
      "const collectMenu = () => {" +
        "document.querySelectorAll('[role=\"option\"][data-value], [role=\"menuitem\"][data-value], select option').forEach((el) => {" +
          "pushVal(el.getAttribute('data-value') || el.value || el.textContent);" +
        "});" +
        "document.querySelectorAll('[role=\"menu\"] [role=\"menuitem\"], [role=\"menu\"] [role=\"menuitemradio\"], [role=\"listbox\"] [role=\"option\"], [data-radix-popper-content-wrapper] button, [data-radix-popper-content-wrapper] [role^=\"menuitem\"], mat-option').forEach((el) => {" +
          "const titleEl = el.querySelector('strong, [data-testid*=\"name\"], div > span:first-child, span:first-child') || el;" +
          "pushVal(el.getAttribute('data-value') || titleEl.textContent || el.textContent);" +
        "});" +
      "};" +
      "let active = null;" +
      "if (btn) {" +
        "active = (btn.textContent || '').replace(/\\s+/g, ' ').trim() || null;" +
        "if (active && active.length <= 64) pushVal(active);" +
        "const fKey = Object.keys(btn).find((k) => k.startsWith('__reactFiber$') || k.startsWith('__reactInternalInstance$'));" +
        "if (fKey) {" +
          "let cur = btn[fKey];" +
          "for (let i = 0; i < 35 && cur; i++, cur = cur.return) {" +
            "const p = cur.memoizedProps;" +
            "if (!p) continue;" +
            "if (Array.isArray(p.selectedModels)) p.selectedModels.forEach(pushVal);" +
            "if (Array.isArray(p.models)) p.models.forEach((m) => pushVal(typeof m === 'string' ? m : (m && (m.id || m.name || m.label))));" +
            "if (Array.isArray(p.items)) p.items.forEach((m) => pushVal(typeof m === 'string' ? m : (m && (m.id || m.value || m.label || m.name))));" +
          "}" +
        "}" +
      "}" +
      "collectMenu();" +
      "if (btn && models.length <= 1) {" +
        "try {" +
          "btn.click();" +
          "await new Promise((r) => setTimeout(r, 250));" +
          "collectMenu();" +
          "document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', code: 'Escape', bubbles: true }));" +
        "} catch (_) {}" +
      "}" +
      "return { status: 'ok', active_model: active, models: models.slice(0, 24) };" +
    "})()"
  );
}

async function main() {
  const { port, provider, manifestPath, timeoutMs } = parseArgs(process.argv.slice(2));
  const manifest = loadManifest(manifestPath);
  let tabs;
  try {
    tabs = await fetchJson(`http://127.0.0.1:${port}/json/list`, Math.min(timeoutMs, 2500));
  } catch (err) {
    process.stdout.write(JSON.stringify({
      ok: true,
      cdp_available: false,
      error: (err && err.message) || "CDP endpoint unreachable",
      providers: {},
    }) + "\n");
    return;
  }

  const pageTabs = Array.isArray(tabs) ? tabs.filter((t) => t && t.type === "page") : [];
  const providersOut = {};

  for (const [pname, pcfg] of Object.entries(manifest)) {
    if (provider && pname.toLowerCase() !== provider) continue;
    if (!pcfg || typeof pcfg !== "object") continue;
    const urls = [pcfg.url, ...(Array.isArray(pcfg.fallback_urls) ? pcfg.fallback_urls : [])]
      .filter((u) => typeof u === "string" && u.trim());
    const tab = pageTabs.find((t) => isMatchingAllowedTabUrl(t && t.url, urls));
    if (!tab || !tab.webSocketDebuggerUrl) {
      providersOut[pname] = { status: "tab_not_open", models: [] };
      continue;
    }
    try {
      const dropdown = pcfg.model_selection && pcfg.model_selection.dropdown ? pcfg.model_selection.dropdown : "";
      const authSel = pcfg.auth_selectors || "input[type='password']";
      const inspected = await evalTabReadOnly(
        tab.webSocketDebuggerUrl,
        buildInspectorScript(dropdown, authSel, pname),
        timeoutMs,
        port
      );
      providersOut[pname] = {
        status: (inspected && inspected.status) || "ok",
        tab_url: String(tab.url || ""),
        active_model: inspected ? inspected.active_model : null,
        models: inspected && Array.isArray(inspected.models) ? inspected.models : [],
      };
    } catch (err) {
      providersOut[pname] = {
        status: "inspect_error",
        error: (err && err.message) || "Inspection failed",
        models: [],
      };
    }
  }

  process.stdout.write(JSON.stringify({
    ok: true,
    cdp_available: true,
    port,
    providers: providersOut,
  }) + "\n");
}

if (require.main === module) {
  main().catch((err) => {
    process.stdout.write(JSON.stringify({
      ok: false,
      cdp_available: false,
      error: (err && err.message) || "Model discovery failed",
      providers: {},
    }) + "\n");
    process.exit(0);
  });
} else {
  module.exports = {
    ALLOWED_HOSTS,
    isAllowedLoopbackWsUrl,
    isMatchingAllowedTabUrl,
    parseArgs,
  };
}
