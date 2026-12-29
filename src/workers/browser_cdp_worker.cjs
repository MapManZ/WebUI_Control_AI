"use strict";
/**
 * Browser CDP Worker for WebUI Control AI.
 * Explicit, user-consented CDP tab transport supporting all 5 WebUI providers:
 * ChatGPT, Claude, Gemini, GLM, DeepSeek.
 * Never reads or stores cookies, credentials, or session tokens.
 */
const fs = require("node:fs");

const ALLOWED_HOSTS = [
  "chatgpt.com",
  "claude.ai",
  "gemini.google.com",
  "chat.z.ai",
  "chatglm.cn",
  "chat.deepseek.com",
];

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function fail(msg, code) {
  const err = new Error(msg);
  if (code) err.webuiCode = code;
  throw err;
}

function parseArgs(argsList) {
  const parsed = {};
  for (let i = 0; i < argsList.length; i++) {
    const key = argsList[i];
    if (!key.startsWith("--")) fail("Invalid option: " + key);
    if (
      key === "--approve-send" ||
      key === "--require-relay" ||
      key === "--fixture" ||
      key === "--allow-plain-text" ||
      key === "--auto-open-tab" ||
      key === "--deepthink" ||
      key === "--no-deepthink"
    ) {
      parsed[key] = true;
      continue;
    }
    if (i + 1 >= argsList.length) fail("Missing value for option: " + key);
    parsed[key] = argsList[++i];
  }
  return parsed;
}

const GLM_MODELS = {
  "x-preview-l": { id: "x-preview-l", label: "GLM-5.3-Flash" },
  "glm-5.3-flash": { id: "x-preview-l", label: "GLM-5.3-Flash" },
  "5.3-flash": { id: "x-preview-l", label: "GLM-5.3-Flash" },
  "flash": { id: "x-preview-l", label: "GLM-5.3-Flash" },
  "glm-5.3": { id: "glm-5.3", label: "GLM-5.3" },
  "5.3": { id: "glm-5.3", label: "GLM-5.3" },
  "glm-5.2": { id: "glm-5.2", label: "GLM-5.2" },
  "5.2": { id: "glm-5.2", label: "GLM-5.2" },
};

const GLM_ID_TO_LABEL = {
  "x-preview-l": "GLM-5.3-Flash",
  "glm-5.3": "GLM-5.3",
  "glm-5.2": "GLM-5.2",
};

function resolveGlmSteps(requestedModel, availableMap) {
  const raw = String(requestedModel || "").trim();
  if (!raw) return [];
  const parts = raw
    .split(/->|,/)
    .map((s) => s.trim())
    .filter(Boolean);
  if (parts.length === 0) fail("Empty GLM model specification", "SELECTOR_FAILED");
  return parts.map((part) => {
    const key = part.toLowerCase();
    const mappedId = availableMap && typeof availableMap === "object" ? availableMap[key] : null;
    if (mappedId && GLM_ID_TO_LABEL[mappedId]) {
      return { id: mappedId, label: GLM_ID_TO_LABEL[mappedId], requested: part };
    }
    if (GLM_MODELS[key]) {
      return { ...GLM_MODELS[key], requested: part };
    }
    fail("Unsupported GLM model: " + part + " (supported: GLM-5.3-Flash, GLM-5.3, GLM-5.2)", "SELECTOR_FAILED");
  });
}

function resolveDeepSeekDeepThink(requestedModel, args) {
  if (args["--deepthink"] && args["--no-deepthink"]) {
    fail("Conflicting flags: --deepthink and --no-deepthink", "SELECTOR_FAILED");
  }
  if (args["--deepthink"]) return true;
  if (args["--no-deepthink"]) return false;
  const raw = String(requestedModel || "").trim().toLowerCase();
  if (!raw) return null;
  if (["deepthink", "deepseek-reasoner", "deepseek-r1", "reasoner", "r1"].includes(raw)) return true;
  if (["deepseek-chat", "chat", "default", "v3"].includes(raw)) return false;
  fail("Unsupported DeepSeek model/mode: " + requestedModel, "SELECTOR_FAILED");
}

async function selectGlmModelSteps(cdpClient, steps, dropdownSelector) {
  const history = [];
  let lastResult = null;
  for (const step of steps) {
    const res = await cdpClient.evalAction("glm_select", { modelId: step.id },
      "(() => {" +
        "const GLM_SELECT_STEP = true;" +
        "const targetId = " + JSON.stringify(step.id) + ";" +
        "const targetLabel = " + JSON.stringify(step.label) + ";" +
        "const sel = " + JSON.stringify(dropdownSelector || "button.modelSelectorButton, button[aria-label='Select a model'], div.model-selector") + ";" +
        "const btn = document.querySelector(sel);" +
        "if (!btn) return { found: false, verified: false, error: 'Model selector button not found' };" +
        "const readActive = () => {" +
          "let fiberSelected = null;" +
          "const fKey = Object.keys(btn).find((k) => k.startsWith('__reactFiber$') || k.startsWith('__reactInternalInstance$'));" +
          "if (fKey) {" +
            "let cur = btn[fKey];" +
            "for (let i = 0; i < 40 && cur; i++, cur = cur.return) {" +
              "const p = cur.memoizedProps;" +
              "if (p && Array.isArray(p.selectedModels) && p.selectedModels.length) { fiberSelected = String(p.selectedModels[0]); break; }" +
              "if (p && typeof p.value === 'string' && Array.isArray(p.items)) { fiberSelected = p.value; break; }" +
            "}" +
          "}" +
          "const btnText = (btn.textContent || '').trim();" +
          "return { fiberSelected, btnText, btnId: btn.id || '' };" +
        "};" +
        "const before = readActive();" +
        "let methodUsed = null;" +
        "const fKey = Object.keys(btn).find((k) => k.startsWith('__reactFiber$') || k.startsWith('__reactInternalInstance$'));" +
        "if (fKey) {" +
          "let cur = btn[fKey];" +
          "let onModelsFn = null;" +
          "let onModelsProps = null;" +
          "let onValueFn = null;" +
          "for (let i = 0; i < 40 && cur; i++, cur = cur.return) {" +
            "const p = cur.memoizedProps;" +
            "if (!p) continue;" +
            "if (!onModelsFn && typeof p.onSelectedModelsChange === 'function' && (Array.isArray(p.selectedModels) || p.core || p.items)) {" +
              "onModelsFn = p.onSelectedModelsChange;" +
              "onModelsProps = p;" +
            "}" +
            "if (!onValueFn && typeof p.onValueChange === 'function' && Array.isArray(p.items)) {" +
              "onValueFn = p.onValueChange;" +
            "}" +
          "}" +
          "if (onModelsFn) {" +
            "if (onModelsProps && onModelsProps.core && onModelsProps.core.current) {" +
              "try { onModelsProps.core.current.selectedModels = [targetId]; } catch (_) {}" +
            "}" +
            "onModelsFn([targetId], { source: 'user' });" +
            "methodUsed = 'react_onSelectedModelsChange';" +
          "} else if (onValueFn) {" +
            "onValueFn(targetId);" +
            "methodUsed = 'react_onValueChange';" +
          "}" +
        "}" +
        "if (!methodUsed) {" +
          "try { btn.dispatchEvent(new PointerEvent('pointerdown', { bubbles: true, button: 0 })); } catch (_) {}" +
          "btn.click();" +
          "const items = Array.from(document.querySelectorAll('[role=\"menuitem\"], [role=\"option\"], [data-slot=\"dropdown-menu-item\"], li, button'));" +
          "const targetLow = targetLabel.toLowerCase();" +
          "const idLow = targetId.toLowerCase();" +
          "let pick = items.find((el) => String(el.getAttribute('data-value') || '').toLowerCase() === idLow);" +
          "if (!pick) pick = items.find((el) => (el.textContent || '').trim().toLowerCase() === targetLow);" +
          "if (!pick) pick = items.find((el) => { const t = (el.textContent || '').trim().toLowerCase(); return t.startsWith(targetLow) && !t.includes('flash'); });" +
          "if (!pick && targetLow.includes('flash')) pick = items.find((el) => (el.textContent || '').trim().toLowerCase().includes(targetLow));" +
          "if (pick) { pick.click(); methodUsed = 'dom_menu_click'; }" +
        "}" +
        "return { found: true, methodUsed, before, targetId, targetLabel };" +
      "})()"
    );
    await sleep(220);
    const verify = await cdpClient.evalAction("glm_verify", { modelId: step.id },
      "(() => {" +
        "const GLM_VERIFY_STEP = true;" +
        "const targetId = " + JSON.stringify(step.id) + ";" +
        "const targetLabel = " + JSON.stringify(step.label) + ";" +
        "const sel = " + JSON.stringify(dropdownSelector || "button.modelSelectorButton, button[aria-label='Select a model'], div.model-selector") + ";" +
        "const btn = document.querySelector(sel);" +
        "if (!btn) return { found: false, verified: false };" +
        "let fiberSelected = null;" +
        "const fKey = Object.keys(btn).find((k) => k.startsWith('__reactFiber$') || k.startsWith('__reactInternalInstance$'));" +
        "if (fKey) {" +
          "let cur = btn[fKey];" +
          "for (let i = 0; i < 40 && cur; i++, cur = cur.return) {" +
            "const p = cur.memoizedProps;" +
            "if (p && Array.isArray(p.selectedModels) && p.selectedModels.length) { fiberSelected = String(p.selectedModels[0]); break; }" +
            "if (p && typeof p.value === 'string' && Array.isArray(p.items)) { fiberSelected = p.value; break; }" +
          "}" +
        "}" +
        "const btnText = (btn.textContent || '').trim();" +
        "const btnId = btn.id || '';" +
        "const txtLow = btnText.toLowerCase();" +
        "const lblLow = targetLabel.toLowerCase();" +
        "const matchesText = txtLow === lblLow || (lblLow.includes('flash') ? txtLow.includes(lblLow) : (txtLow.includes(lblLow) && !txtLow.includes('flash')));" +
        "const matchesFiber = fiberSelected === targetId;" +
        "const matchesId = btnId.toLowerCase().includes(targetId.replace(/[.]/g, '_'));" +
        "return { found: true, verified: Boolean(matchesFiber || matchesText || matchesId), fiberSelected, btnText, btnId };" +
      "})()"
    );
    const verified = Boolean(verify && verify.verified);
    if (!res || !res.found || !verified) {
      fail(
        "Failed to select GLM model " + step.label + " (id=" + step.id + ", state=" + JSON.stringify(verify || res) + ")",
        "SELECTOR_FAILED"
      );
    }
    const stepRecord = {
      requested: step.requested,
      target_id: step.id,
      target_label: step.label,
      previous: res.before || null,
      method: res.methodUsed || "unknown",
      verified,
      active_after: {
        fiber_selected: verify.fiberSelected || null,
        button_text: verify.btnText || "",
        button_id: verify.btnId || "",
      },
    };
    history.push(stepRecord);
    lastResult = stepRecord;
  }
  return {
    selected_model: lastResult ? lastResult.target_label : null,
    model_provider_id: lastResult ? lastResult.target_id : null,
    model_selection_verified: Boolean(lastResult && lastResult.verified),
    model_transition_history: history,
  };
}

async function ensureDeepSeekDeepThink(cdpClient, wantDeepThink, toggleSelector) {
  const res = await cdpClient.evalAction("deepseek_inspect", { want: wantDeepThink },
    "(() => {" +
      "const DEEPSEEK_DEEPTHINK_INSPECT = true;" +
      "const want = " + JSON.stringify(wantDeepThink) + ";" +
      "const sel = " + JSON.stringify(toggleSelector || "div.ds-toggle-button") + ";" +
      "const candidates = Array.from(document.querySelectorAll(sel + ', button, [role=\"button\"]'));" +
      "const btn = candidates.find((el) => {" +
        "const t = (el.textContent || '').trim().toLowerCase();" +
        "const al = (el.getAttribute('aria-label') || '').trim().toLowerCase();" +
        "return t === 'deepthink' || al === 'deepthink' || (t.includes('deepthink') && t.length < 30);" +
      "});" +
      "if (!btn) return { found: false, enabled: null };" +
      "const readState = (el) => Boolean(el.classList.contains('ds-toggle-button--selected') || el.getAttribute('aria-pressed') === 'true');" +
      "const before = readState(btn);" +
      "let clicked = false;" +
      "if (want !== null && before !== want) {" +
        "btn.click();" +
        "clicked = true;" +
      "}" +
      "return { found: true, previous: before, clicked, immediateAfter: readState(btn) };" +
    "})()"
  );
  if (res === null || res === undefined) {
    if (wantDeepThink !== null) {
      fail("DeepSeek DeepThink toggle did not respond on target page", "SELECTOR_FAILED");
    }
    return {
      deepthink_enabled: null,
      previous_deepthink: null,
      selected_model: null,
      model_provider_id: null,
      model_selection_verified: false,
    };
  }
  if (!res.found) {
    if (wantDeepThink !== null) {
      fail("DeepSeek DeepThink toggle button not found", "SELECTOR_FAILED");
    }
    return {
      deepthink_enabled: null,
      previous_deepthink: null,
      selected_model: null,
      model_provider_id: null,
      model_selection_verified: false,
    };
  }
  let enabled = Boolean(res.immediateAfter);
  if (res.clicked) {
    await sleep(220);
    const verify = await cdpClient.evalAction("deepseek_verify", {},
      "(() => {" +
        "const DEEPSEEK_DEEPTHINK_VERIFY = true;" +
        "const sel = " + JSON.stringify(toggleSelector || "div.ds-toggle-button") + ";" +
        "const candidates = Array.from(document.querySelectorAll(sel + ', button, [role=\"button\"]'));" +
        "const btn = candidates.find((el) => {" +
          "const t = (el.textContent || '').trim().toLowerCase();" +
          "const al = (el.getAttribute('aria-label') || '').trim().toLowerCase();" +
          "return t === 'deepthink' || al === 'deepthink' || (t.includes('deepthink') && t.length < 30);" +
        "});" +
        "if (!btn) return { found: false, enabled: null };" +
        "return { found: true, enabled: Boolean(btn.classList.contains('ds-toggle-button--selected') || btn.getAttribute('aria-pressed') === 'true') };" +
      "})()"
    );
    if (verify && verify.found) {
      enabled = Boolean(verify.enabled);
    }
  }
  if (wantDeepThink !== null && enabled !== wantDeepThink) {
    fail("Failed to set DeepSeek DeepThink=" + wantDeepThink + " (observed=" + enabled + ")", "SELECTOR_FAILED");
  }
  const activeId = enabled ? "deepseek-reasoner" : "deepseek-chat";
  return {
    deepthink_enabled: enabled,
    previous_deepthink: Boolean(res.previous),
    selected_model: activeId,
    model_provider_id: activeId,
    model_selection_verified: wantDeepThink !== null ? enabled === wantDeepThink : true,
  };
}

function urlCheck(raw, fixture) {
  const u = new URL(raw);
  if (u.username || u.password || u.hash) {
    fail("No credentials or URL fragments allowed in target");
  }
  if (fixture) {
    if ((u.protocol !== "http:" && u.protocol !== "https:") || (u.hostname !== "127.0.0.1" && u.hostname !== "localhost")) {
      fail("Fixture target must be localhost or 127.0.0.1");
    }
  } else {
    if (u.protocol !== "https:") fail("Target must be HTTPS");
    const matched = ALLOWED_HOSTS.some((host) => u.hostname === host || u.hostname.endsWith("." + host));
    if (!matched) fail("Unapproved provider origin: " + u.hostname);
    if (u.pathname.length < 1) fail("Explicit conversation or provider URL required");
  }
  return u.href;
}

// The discovery endpoint is a data source, not authority to contact another CDP.
function checkedDebuggerUrl(raw, port) {
  try {
    const u = new URL(raw);
    if (u.protocol !== "ws:" || !["127.0.0.1", "localhost"].includes(u.hostname) ||
        Number(u.port) !== port || u.username || u.password || u.search || u.hash ||
        !/^\/devtools\/page\/[A-Za-z0-9_-]+$/.test(u.pathname)) {
      throw new Error("Invalid debugger endpoint");
    }
    u.hostname = "127.0.0.1";
    return u.href;
  } catch (_) {
    fail("Debugger endpoint does not match the approved loopback CDP port", "BROWSER_UNAVAILABLE");
  }
}

function matchesTargetUrl(raw, expected) {
  try {
    const a = new URL(raw);
    const b = new URL(expected);
    if (a.origin !== b.origin || a.username || a.password || a.hash) return false;
    const normalized = (path) => path.replace(/\/+$/, "") || "/";
    return (normalized(b.pathname) === "/" || normalized(a.pathname) === normalized(b.pathname)) &&
      (!b.search || a.search === b.search);
  } catch (_) {
    return false;
  }
}

class CDP {
  constructor(url, workerToken = "", targetUrl = "") {
    this.url = url;
    this.workerToken = workerToken;
    this.targetUrl = targetUrl;
    this.ws = null;
    this.seq = 0;
    this.pending = new Map();
  }

  async open() {
    this.ws = this.workerToken ? new WebSocket(this.url, ["orchestra-cdp-v2", "auth." + this.workerToken]) : new WebSocket(this.url);
    const w = this.ws;
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("CDP connect timeout")), 5000);
      w.addEventListener("open", () => {
        clearTimeout(timer);
        if (this.workerToken && w.protocol !== "orchestra-cdp-v2") {
          w.close();
          reject(new Error("Authenticated CDP protocol required"));
          return;
        }
        resolve();
      }, { once: true });
      w.addEventListener("error", (e) => {
        clearTimeout(timer);
        reject(new Error("CDP connection error: " + (e.message || "failed")));
      }, { once: true });
    });

    w.addEventListener("message", (ev) => {
      let msg;
      try {
        msg = JSON.parse(ev.data);
      } catch (err) {
        return;
      }
      if (!this.pending.has(msg.id)) return;
      const p = this.pending.get(msg.id);
      this.pending.delete(msg.id);
      clearTimeout(p.timer);
      if (msg.error) {
        p.reject(new Error(msg.error.message || "CDP command error"));
      } else {
        p.resolve(msg.result);
      }
    });

    w.addEventListener("close", () => {
      for (const p of this.pending.values()) {
        clearTimeout(p.timer);
        p.reject(new Error("CDP connection closed"));
      }
      this.pending.clear();
    });
  }

  send(method, params = {}) {
    if (!this.ws || this.ws.readyState !== 1) fail("CDP socket not ready");
    const id = ++this.seq;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error("CDP command timeout: " + method));
      }, 8000);
      this.pending.set(id, { resolve, reject, timer });
      const message = { id, method, params };
      if (this.workerToken) message.expectedUrl = this.targetUrl;
      this.ws.send(JSON.stringify(message));
    });
  }

  async evalAction(name, args, expression) {
    if (this.workerToken) {
      const res = await this.send("Orchestra.action", { name, args });
      if (res.exceptionDetails) fail("Restricted browser action failed", "SELECTOR_FAILED");
      return res.result?.value;
    }
    return this.eval(expression);
  }

  async eval(expression) {
    const res = await this.send("Runtime.evaluate", {
      expression,
      returnByValue: true,
      awaitPromise: true,
    });
    if (res.exceptionDetails) {
      fail("Browser evaluation exception: " + (res.exceptionDetails.text || "unknown"));
    }
    return res.result?.value;
  }

  close() {
    try {
      this.ws?.close();
    } catch (_) {}
  }
}

async function run(rawArgs) {
  const args = parseArgs(rawArgs);
  if (!args["--approve-send"]) fail("Explicit --approve-send flag required");
  const fixture = Boolean(args["--fixture"]);
  const role = args["--role"] || "B";
  const provider = (args["--provider"] || "chatgpt").toLowerCase();
  const validProviders = ["chatgpt", "claude", "gemini", "glm", "deepseek"];
  if (!validProviders.includes(provider)) {
    fail("Invalid provider: " + provider);
  }

  const manifestPath = args["--manifest"];
  if (!manifestPath || !fs.existsSync(manifestPath)) {
    fail("Manifest file does not exist: " + manifestPath);
  }
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));

  let target = manifest.targets?.[role];
  const pcfg = manifest.providers?.[provider];
  if (!target && pcfg) {
    target = {
      provider,
      url: pcfg.url,
      fallback_urls: pcfg.fallback_urls || [],
      selectors: pcfg.selectors,
      auth_selectors: pcfg.auth_selectors || "",
      auth_url_keywords: pcfg.auth_url_keywords || ["login", "signin", "sign_in", "auth", "passport"],
      model_selection: pcfg.model_selection || {},
      feature_toggles: pcfg.feature_toggles || {},
    };
  } else if (target && pcfg) {
    target = {
      ...target,
      model_selection: target.model_selection || pcfg.model_selection || {},
      feature_toggles: target.feature_toggles || pcfg.feature_toggles || {},
    };
  }
  if (!target) fail("No target configuration found for role " + role + " or provider " + provider, "SELECTOR_FAILED");

  const requestedModel = typeof args["--model"] === "string" && args["--model"].trim() ? args["--model"].trim() : null;
  const modelSelectionCfg = target.model_selection || {};
  const featureTogglesCfg = target.feature_toggles || {};
  const glmSteps = provider === "glm" && requestedModel ? resolveGlmSteps(requestedModel, modelSelectionCfg.available_models) : [];
  const wantDeepThink = provider === "deepseek" ? resolveDeepSeekDeepThink(requestedModel, args) : null;

  const expectedUrl = urlCheck(target.url, fixture);
  const candidateUrls = [expectedUrl];
  const explicitTarget = new URL(expectedUrl);
  // An explicit conversation cannot delegate authority to provider-wide fallback URLs.
  if (explicitTarget.pathname === "/" && !explicitTarget.search) {
    for (const alt of target.fallback_urls || pcfg?.fallback_urls || []) {
      try {
        candidateUrls.push(urlCheck(alt, fixture));
      } catch (_) {}
    }
  }
  const sel = target.selectors || {};
  for (const k of ["input", "send", "assistant"]) {
    if (typeof sel[k] !== "string" || !sel[k] || sel[k].length > 200) {
      fail("Missing bounded CSS selector for '" + k + "'", "SELECTOR_FAILED");
    }
  }
  const allowPlainText = Boolean(args["--allow-plain-text"]);
  const authSelectors = typeof (target.auth_selectors || pcfg?.auth_selectors) === "string"
    ? (target.auth_selectors || pcfg?.auth_selectors).slice(0, 200)
    : "input[type='password'], a[href*='login'], a[href*='sign_in'], button[class*='login']";
  const authUrlKeywords = Array.isArray(target.auth_url_keywords || pcfg?.auth_url_keywords)
    ? (target.auth_url_keywords || pcfg?.auth_url_keywords)
    : ["login", "signin", "sign_in", "auth", "passport"];

  const port = Number(args["--cdp-port"] || 9222);
  const deadline = Number(args["--deadline-seconds"] || 60);
  if (!Number.isInteger(port) || port < 1024 || port > 65535 || [8765, 9121, 9122, 19322].includes(port)) fail("Invalid CDP port: " + port);
  if (!Number.isInteger(deadline) || deadline < 5 || deadline > 300) fail("Invalid deadline seconds");

  const promptFile = args["--prompt-file"];
  if (!promptFile || !fs.existsSync(promptFile)) fail("Prompt file not found: " + promptFile);
  const prompt = fs.readFileSync(promptFile, "utf8");
  const jobId = args["--job"];
  if (!allowPlainText && (!jobId || !prompt.includes(jobId))) {
    fail("Job ID missing or not correlated with prompt text");
  }

  const authPort = Number(process.env.ORCHESTRA_CDP_AUTH_PORT || 9222);
  const workerToken = port === authPort ? (process.env.ORCHESTRA_CDP_WORKER_TOKEN || "") : "";
  if (args["--require-relay"] && !workerToken) {
    fail("Authenticated relay endpoint required", "BROWSER_UNAVAILABLE");
  }
  const authHeaders = {};
  if (workerToken) {
    if (!/^[A-Za-z0-9_-]{32,128}$/.test(workerToken)) fail("Invalid CDP worker credential", "BROWSER_UNAVAILABLE");
    const ctrlVersion = new AbortController();
    const versionTimer = setTimeout(() => ctrlVersion.abort(), 2000);
    try {
      const response = await fetch("http://127.0.0.1:" + port + "/json/version",
                                   { signal: ctrlVersion.signal, redirect: "error" });
      const version = response.ok ? await response.json() : {};
      if (version.mode !== "extension_relay" || version.authentication_required !== true ||
          version.document_binding !== "cdp_unique_context_v1") {
        fail("Authenticated relay endpoint required", "BROWSER_UNAVAILABLE");
      }
    } finally {
      clearTimeout(versionTimer);
    }
    authHeaders["X-Orchestra-Worker-Token"] = workerToken;
  }

  // Query CDP tabs
  const ctrl = new AbortController();
  const fetchTimer = setTimeout(() => ctrl.abort(), 4000);
  let tabs;
  try {
    const resp = await fetch("http://127.0.0.1:" + port + "/json/list", { signal: ctrl.signal, redirect: "error", headers: authHeaders });
    if (!resp.ok) fail("CDP discovery HTTP " + resp.status, "BROWSER_UNAVAILABLE");
    tabs = await resp.json();
  } catch (err) {
    fail("Cannot reach Chrome CDP on 127.0.0.1:" + port + " (" + err.message + ")", "BROWSER_UNAVAILABLE");
  } finally {
    clearTimeout(fetchTimer);
  }

  const matchExactTabs = (tabList) =>
    (Array.isArray(tabList) ? tabList : []).filter(
      (t) =>
        t && t.type === "page" && typeof t.webSocketDebuggerUrl === "string" &&
        candidateUrls.some((u) => matchesTargetUrl(t.url, u))
    );

  let exactTabs = matchExactTabs(tabs);
  const autoOpenTab = Boolean(args["--auto-open-tab"]);
  if (exactTabs.length === 0 && autoOpenTab) {
    const openEndpoint = "http://127.0.0.1:" + port + "/json/new?" + expectedUrl;
    for (const method of ["PUT", "GET"]) {
      try {
        const openCtrl = new AbortController();
        const openTimer = setTimeout(() => openCtrl.abort(), 5000);
        const openResp = await fetch(openEndpoint, { method, signal: openCtrl.signal, redirect: "error", headers: authHeaders });
        clearTimeout(openTimer);
        if (openResp.ok) break;
      } catch (_) {}
    }
    for (let retry = 0; retry < 6; retry++) {
      await sleep(700);
      try {
        const reCtrl = new AbortController();
        const reTimer = setTimeout(() => reCtrl.abort(), 3000);
        const reResp = await fetch("http://127.0.0.1:" + port + "/json/list", { signal: reCtrl.signal, redirect: "error", headers: authHeaders });
        clearTimeout(reTimer);
        if (reResp.ok) {
          const updatedTabs = await reResp.json();
          exactTabs = matchExactTabs(updatedTabs);
          if (exactTabs.length > 0) break;
        }
      } catch (_) {}
    }
  }
  if (exactTabs.length === 0) {
    fail("No open browser tab matching " + expectedUrl, "BROWSER_UNAVAILABLE");
  }

  if (exactTabs.length !== 1) {
    fail("Ambiguous browser target; specify a unique conversation URL", "BROWSER_UNAVAILABLE");
  }
  const cdpClient = new CDP(checkedDebuggerUrl(exactTabs[0].webSocketDebuggerUrl, port), workerToken, exactTabs[0].url);
  const startTime = Date.now();
  let modelMeta = {
    selected_model: null,
    model_provider_id: null,
    model_selection_verified: false,
    model_transition_history: [],
    deepthink_enabled: null,
  };

  try {
    await cdpClient.open();
    await (cdpClient.workerToken ? cdpClient.send("Orchestra.action", { name: "bring_to_front", args: {} }) : cdpClient.send("Page.bringToFront")).catch(() => {});
    await sleep(150);
    let baseline = null;

    // Wait for composer readiness or detect login/auth wall safely without reading credentials
    for (let i = 0; i < 40; i++) {
      baseline = await cdpClient.evalAction("snapshot", {},
        "(() => {" +
          "const url = String(location.href || '');" +
          "const ready = Boolean(document.querySelector(" + JSON.stringify(sel.input) + "));" +
          "const authEl = " + JSON.stringify(authSelectors) + " ? Boolean(document.querySelector(" + JSON.stringify(authSelectors) + ")) : false;" +
          "const urlLower = url.toLowerCase();" +
          "const kws = " + JSON.stringify(authUrlKeywords) + ";" +
          "const authUrl = kws.some((k) => urlLower.includes('/' + k) || urlLower.includes('?' + k) || urlLower.includes('#' + k));" +
          "const msgs = Array.from(document.querySelectorAll(" + JSON.stringify(sel.assistant) + ")).filter((el) => !el.closest('.ds-think-content, [class*=\"think-content\"], .thinking-block') && !el.querySelector('.ds-think-content, [class*=\"think-content\"], .thinking-block'));" +
          "const lastEl = msgs.length ? msgs[msgs.length - 1] : null;" +
          "const lastWrap = lastEl && lastEl.closest ? lastEl.closest('[id^=\"message-\"]') : null;" +
          "const lastMsgId = lastWrap ? (lastWrap.id || '') : '';" +
          "const uMsgs = Array.from(document.querySelectorAll('.chat-user, [class*=\"user-message\"]'));" +
          "const lastUserText = uMsgs.length ? (uMsgs[uMsgs.length - 1].textContent || '').trim() : '';" +
          "return {" +
            "url," +
            "count: msgs.length," +
            "lastMsgId," +
            "userCount: uMsgs.length," +
            "lastUserText," +
            "ready," +
            "authWall: (!ready && (authEl || authUrl))" +
          "};" +
        "})()"
      );
      if (baseline.ready || (baseline.authWall && i >= 4)) break;
      await sleep(200);
    }

    if (baseline && baseline.authWall && !baseline.ready) {
      // Login redirects still fail closed before any composer action.
      fail("Target WebUI requires authentication/login", "AUTHENTICATION_REQUIRED");
    }
    if (baseline && !candidateUrls.some((u) => matchesTargetUrl(baseline.url, u))) {
      fail("Browser target changed after discovery", "BROWSER_UNAVAILABLE");
    }
    if (!baseline || !baseline.ready) {
      fail("WebUI composer input or send button not ready within timeout (" + sel.input + " / " + sel.send + ")", "SELECTOR_FAILED");
    }

    // Apply requested provider model selection / feature toggles before inserting prompt
    if (provider === "glm" && glmSteps.length > 0) {
      modelMeta = {
        ...modelMeta,
        ...(await selectGlmModelSteps(cdpClient, glmSteps, modelSelectionCfg.dropdown)),
      };
    } else if (provider === "deepseek") {
      modelMeta = {
        ...modelMeta,
        ...(await ensureDeepSeekDeepThink(cdpClient, wantDeepThink, featureTogglesCfg.deepthink || modelSelectionCfg.dropdown)),
      };
    }

    // Focus composer and clear any pre-existing draft text
    const focused = await cdpClient.evalAction("prepare_composer", {},
      "(() => {" +
        "const inp = document.querySelector(" + JSON.stringify(sel.input) + ");" +
        "if (!inp) return false;" +
        "inp.focus();" +
        "if ('value' in inp && inp.value) {" +
          "const proto = inp.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;" +
          "const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;" +
          "if (inp._valueTracker) inp._valueTracker.setValue(inp.value);" +
          "if (setter) setter.call(inp, ''); else inp.value = '';" +
          "inp.dispatchEvent(new Event('input', { bubbles: true }));" +
        "} else if (inp.isContentEditable && (inp.textContent || '')) {" +
          "inp.textContent = '';" +
          "inp.dispatchEvent(new Event('input', { bubbles: true }));" +
        "}" +
        "return document.activeElement === inp;" +
      "})()"
    );
    if (!focused) fail("Could not focus WebUI composer input", "SELECTOR_FAILED");

    // Insert text and synchronize controlled React/Svelte state
    if (!cdpClient.workerToken) await cdpClient.send("Input.insertText", { text: prompt });

    const expectedSnippet = allowPlainText ? prompt.trim().slice(0, 16) : jobId;
    const verified = await cdpClient.evalAction("write_prompt", { prompt },
      "(() => {" +
        "const inp = document.querySelector(" + JSON.stringify(sel.input) + ");" +
        "const promptVal = " + JSON.stringify(prompt) + ";" +
        "if (inp && 'value' in inp) {" +
          "const proto = inp.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;" +
          "const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;" +
          "if (inp._valueTracker) inp._valueTracker.setValue('');" +
          "if (setter) setter.call(inp, promptVal); else inp.value = promptVal;" +
          "inp.dispatchEvent(new InputEvent('input', { bubbles: true, data: promptVal, inputType: 'insertText' }));" +
          "inp.dispatchEvent(new Event('change', { bubbles: true }));" +
        "}" +
        "const txt = inp ? (inp.value || inp.innerText || inp.textContent || '') : '';" +
        "return txt.includes(" + JSON.stringify(expectedSnippet) + ");" +
      "})()"
    );
    if (!verified) fail("Typed prompt verification failed inside composer", "SELECTOR_FAILED");

    // Wait briefly for framework state to enable Send button, then click
    let clicked = false;
    for (let cTry = 0; cTry < 15; cTry++) {
      clicked = await cdpClient.evalAction("submit_prompt", { prompt },
        "(() => {" +
          "const btn = document.querySelector(" + JSON.stringify(sel.send) + ");" +
          "if (!btn || btn.disabled || btn.getAttribute('aria-disabled') === 'true') return false;" +
          "btn.dispatchEvent(new MouseEvent('mousedown', { bubbles: true, cancelable: true }));" +
          "btn.dispatchEvent(new MouseEvent('mouseup', { bubbles: true, cancelable: true }));" +
          "btn.click();" +
          "return true;" +
        "})()"
      );
      if (clicked) break;
      await sleep(100);
    }
    if (!clicked) fail("Send button unavailable or disabled", "SELECTOR_FAILED");

    // Await response
    const sendDoneAt = Date.now();
    let reply = null;
    let rawText = null;
    let lastCandidateText = "";
    let stableCount = 0;
    while (Date.now() - startTime < deadline * 1000) {
      await sleep(500);
      const text = await cdpClient.evalAction("poll_reply", { count: baseline.count, userCount: Number(baseline.userCount || 0), lastMsgId: baseline.lastMsgId || "", lastUserText: baseline.lastUserText || "", sentLongEnough: Date.now() - sendDoneAt >= 2000 },
        "(() => {" +
          "const msgs = Array.from(document.querySelectorAll(" + JSON.stringify(sel.assistant) + ")).filter((el) => !el.closest('.ds-think-content, [class*=\"think-content\"], .thinking-block') && !el.querySelector('.ds-think-content, [class*=\"think-content\"], .thinking-block'));" +
          "if (msgs.length > " + Number(baseline.count || 0) + ") {" +
            "return msgs[msgs.length - 1].textContent;" +
          "}" +
          "if (msgs.length > 0) {" +
            "const lastEl = msgs[msgs.length - 1];" +
            "const wrap = lastEl && lastEl.closest ? lastEl.closest('[id^=\"message-\"]') : null;" +
            "const baseId = " + JSON.stringify(baseline.lastMsgId || "") + ";" +
            "if (baseId && wrap && wrap.id && wrap.id !== baseId) {" +
              "return msgs[msgs.length - 1].textContent;" +
            "}" +
            "const uMsgs = Array.from(document.querySelectorAll('.chat-user, [class*=\"user-message\"]'));" +
            "const curUText = uMsgs.length ? (uMsgs[uMsgs.length - 1].textContent || '').trim() : '';" +
            "if ((uMsgs.length > " + Number(baseline.userCount || 0) + " || (curUText && curUText !== " + JSON.stringify(baseline.lastUserText || "") + ")) && " + (Date.now() - sendDoneAt >= 2000) + ") {" +
              "const txt = (lastEl.textContent || '').trim();" +
              "const low = txt.toLowerCase();" +
              "if (low.includes('verification failed, please try again') || low.includes('verify you are human')) {" +
                "return txt;" +
              "}" +
            "}" +
          "}" +
          "return null;" +
        "})()"
      );
      if (typeof text !== "string" || !text.trim()) continue;
      if (text.length > 65536) fail("WebUI response exceeded maximum buffer size");
      const lowText = text.toLowerCase();
      if (lowText.includes("verification failed, please try again") || lowText.includes("verify you are human")) {
        fail("Target WebUI requires human verification: " + text.trim().slice(0, 160), "AUTHENTICATION_REQUIRED");
      }

      const cleaned = text.trim().replace(/^```json\s*/i, "").replace(/\s*```$/, "").trim();
      let candidate = null;
      try {
        candidate = JSON.parse(cleaned);
      } catch (_) {
        candidate = null;
        // Handle WebUI code-block wrappers like "jsonCopy code{...}" while still enforcing strict job_id correlation.
        const firstBrace = cleaned.indexOf("{");
        const lastBrace = cleaned.lastIndexOf("}");
        if (firstBrace !== -1 && lastBrace > firstBrace) {
          try {
            const sliced = cleaned.slice(firstBrace, lastBrace + 1);
            const parsedSlice = JSON.parse(sliced);
            if (parsedSlice && typeof parsedSlice === "object" && !Array.isArray(parsedSlice)) {
              candidate = parsedSlice;
            }
          } catch (_) {
            candidate = null;
          }
        }
      }

      if (candidate && typeof candidate === "object") {
        if (!allowPlainText && candidate.job_id !== jobId) {
          fail("Captured reply job_id mismatch", "SELECTOR_FAILED");
        }
        reply = candidate;
        rawText = cleaned;
        break;
      }

      if (allowPlainText) {
        if (cleaned === lastCandidateText) {
          stableCount += 1;
        } else {
          lastCandidateText = cleaned;
          stableCount = 0;
        }
        if (stableCount >= 1) {
          rawText = cleaned;
          break;
        }
      }
    }

    if (!reply && !(allowPlainText && rawText)) {
      fail("WebUI reply deadline exceeded", "RESPONSE_TIMEOUT");
    }

    let thinkingText = null;
    if (provider === "deepseek" && modelMeta.deepthink_enabled === true) {
      const capturedThink = await cdpClient.evalAction("read_thinking", {},
        "(() => {" +
          "const DEEPSEEK_THINK_CAPTURE = true;" +
          "const ths = Array.from(document.querySelectorAll('.ds-think-content'));" +
          "if (!ths.length) return null;" +
          "return String(ths[ths.length - 1].textContent || '').trim().slice(0, 16384) || null;" +
        "})()"
      );
      if (typeof capturedThink === "string" && capturedThink.trim()) {
        thinkingText = capturedThink.trim();
      }
    }

    return {
      status: "REPLY_CAPTURED",
      webui_status: "COMPLETED",
      job_id: jobId,
      context_id: role,
      provider,
      elapsed_ms: Date.now() - startTime,
      raw_text: rawText || "",
      reply,
      selected_model: modelMeta.selected_model,
      model_provider_id: modelMeta.model_provider_id,
      model_selection_verified: Boolean(modelMeta.model_selection_verified),
      model_transition_history: modelMeta.model_transition_history || [],
      deepthink_enabled: modelMeta.deepthink_enabled,
      thinking_text: thinkingText,
    };
  } catch (err) {
    if (err && typeof err === "object" && !err.modelMeta) {
      err.modelMeta = modelMeta;
    }
    throw err;
  } finally {
    cdpClient.close();
  }
}

run(process.argv.slice(2))
  .then((output) => {
    process.stdout.write(JSON.stringify(output) + "\n");
  })
  .catch((err) => {
    const code = (err && err.webuiCode) ? err.webuiCode : "BROWSER_BRIDGE_FAILED";
    if (err && err.modelMeta) {
      process.stdout.write(JSON.stringify({ error: true, webui_status: code, ...err.modelMeta }) + "\n");
    }
    process.stderr.write("BROWSER_BRIDGE_FAILED [" + code + "]: " + (err.message || "Unknown error").slice(0, 300) + "\n");
    process.exitCode = 2;
  });
