"use strict";

let currentJob = null;
let agentCatalog = { roles: [], providers: [], models: [], team_presets: [] };
let workspaceContextCache = null;
let relayJobsCache = [];
let supervisorJobsCache = [];
let draftRoster = [];
let activeRosterDraft = [];
let lastDiscoveryInfo = null;
let currentWorkingDirInfo = null;
let modelsFilterProvider = "all";
let modelsFilterSearch = "";
let modelsFilterSource = "all";
let modelsExpandOverride = null;

const MODEL_META = {
  "gemini-3.8-flash": { label: "Default Worker", cls: "flash" },
  "gemini-4-hydrogen": { label: "Worker", cls: "hydrogen" },
  "claude-sonnet-5.5": { label: "Hard Tasks Only", cls: "sonnet" },
  "gemini-4-argon": { label: "Review & Merge Only", cls: "argon" },
};

const TAB_TITLES = {
  relay: "Relay, Brainstorm & Verification Board",
  catalog: "Roles, Providers & Models Studio",
  registry: "Shared References Registry",
  mcp: "MCP Integrations (External Stdio Servers)",
  settings: "Settings & Workspace Policy",
};

const FALLBACK_PROVIDERS = [
  { id: "claude", name: "Claude (WebUI)", kind: "webui", default_model: "claude-sonnet-5.5" },
  { id: "chatgpt", name: "ChatGPT (WebUI)", kind: "webui", default_model: "gpt-6.2" },
  { id: "gemini", name: "Gemini (WebUI)", kind: "webui", default_model: "gemini-4-hydrogen" },
  { id: "deepseek", name: "DeepSeek (WebUI)", kind: "webui", default_model: "deepseek-reasoner" },
  { id: "glm", name: "GLM (WebUI)", kind: "webui", default_model: "glm-5.3" },
  { id: "antigravity", name: "Antigravity CLI (Local)", kind: "cli", default_model: "gemini-4-hydrogen-medium" },
  { id: "opencode", name: "OpenCode CLI (Local)", kind: "cli", default_model: "opencode/big-pickle" },
  { id: "hermes", name: "Hermes CLI (Local)", kind: "cli", default_model: "upstage/solar-mini4:free" },
  { id: "dsh", name: "DeepSeek Harness CLI (Local)", kind: "cli", default_model: "deepseek-reasoner" },
];

const FALLBACK_MODELS = [
  { id: "gemini-4-hydrogen", name: "Gemini 4 Hydrogen", provider: "gemini", compatible_providers: ["gemini"], allow_worker: true, source: "manifest" },
  { id: "gemini-4-neon", name: "Gemini 4 Neon", provider: "gemini", compatible_providers: ["gemini"], allow_worker: true, source: "manifest" },
  { id: "gemini-4-carbon", name: "Gemini 4 Carbon", provider: "gemini", compatible_providers: ["gemini"], allow_worker: true, source: "manifest" },
  { id: "gemini-auto", name: "Gemini Auto", provider: "gemini", compatible_providers: ["gemini"], allow_worker: true, source: "manifest" },
  { id: "claude-sonnet-5.5", name: "Claude Sonnet 5.5", provider: "claude", compatible_providers: ["claude"], allow_worker: true, source: "manifest" },
  { id: "claude-opus-5.5", name: "Claude Opus 5.5", provider: "claude", compatible_providers: ["claude"], allow_worker: true, source: "manifest" },
  { id: "claude-fable-5.2", name: "Claude Fable 5.2", provider: "claude", compatible_providers: ["claude"], allow_worker: true, source: "manifest" },
  { id: "claude-haiku-5.5", name: "Claude Haiku 5.5", provider: "claude", compatible_providers: ["claude"], allow_worker: true, source: "manifest" },
  { id: "claude-fable-5.1", name: "Claude Fable 5.1", provider: "claude", compatible_providers: ["claude"], allow_worker: true, source: "manifest" },
  { id: "claude-fable-5", name: "Claude Fable 5", provider: "claude", compatible_providers: ["claude"], allow_worker: true, source: "manifest" },
  { id: "claude-opus-5", name: "Claude Opus 5", provider: "claude", compatible_providers: ["claude"], allow_worker: true, source: "manifest" },
  { id: "claude-sonnet-5", name: "Claude Sonnet 5", provider: "claude", compatible_providers: ["claude"], allow_worker: true, source: "manifest" },
  { id: "claude-opus-4.8", name: "Claude Opus 4.8", provider: "claude", compatible_providers: ["claude"], allow_worker: true, source: "manifest" },
  { id: "claude-opus-4.7", name: "Claude Opus 4.7", provider: "claude", compatible_providers: ["claude"], allow_worker: true, source: "manifest" },
  { id: "claude-opus-4.6", name: "Claude Opus 4.6", provider: "claude", compatible_providers: ["claude"], allow_worker: true, source: "manifest" },
  { id: "claude-sonnet-4.6", name: "Claude Sonnet 4.6", provider: "claude", compatible_providers: ["claude"], allow_worker: true, source: "manifest" },
  { id: "gpt-6.2", name: "GPT-6.2", provider: "chatgpt", compatible_providers: ["chatgpt"], allow_worker: true, source: "manifest" },
  { id: "gpt-6", name: "GPT-6", provider: "chatgpt", compatible_providers: ["chatgpt"], allow_worker: true, source: "manifest" },
  { id: "gpt-5.6-sol", name: "GPT-5.6 Sol", provider: "chatgpt", compatible_providers: ["chatgpt"], allow_worker: true, source: "manifest" },
  { id: "deepseek-reasoner", name: "DeepSeek Reasoner (DeepThink)", provider: "deepseek", compatible_providers: ["deepseek"], allow_worker: true, source: "manifest" },
  { id: "deepseek-chat", name: "DeepSeek Chat", provider: "deepseek", compatible_providers: ["deepseek"], allow_worker: true, source: "manifest" },
  { id: "glm-5.3", name: "GLM-5.3", provider: "glm", compatible_providers: ["glm"], allow_worker: true, source: "manifest" },
  { id: "glm-5.3-flash", name: "GLM-5.3 Flash", provider: "glm", compatible_providers: ["glm"], allow_worker: true, source: "manifest" },
  { id: "glm-5.2", name: "GLM-5.2", provider: "glm", compatible_providers: ["glm"], allow_worker: true, source: "manifest" },
  { id: "gemini-4-hydrogen-medium", name: "Gemini 4 Hydrogen (Medium)", provider: "antigravity", compatible_providers: ["antigravity"], allow_worker: true, source: "cli_config" },
  { id: "gemini-4-neon-medium", name: "Gemini 4 Neon (Medium)", provider: "antigravity", compatible_providers: ["antigravity"], allow_worker: true, source: "cli_config" },
  { id: "gemini-4-carbon-medium", name: "Gemini 4 Carbon (Medium)", provider: "antigravity", compatible_providers: ["antigravity"], allow_worker: true, source: "cli_config" },
  { id: "claude-sonnet-5-5-medium", name: "Claude Sonnet 5.5 (Medium)", provider: "antigravity", compatible_providers: ["antigravity"], allow_worker: true, source: "cli_config" },
  { id: "opencode/big-pickle", name: "OpenCode Big Pickle", provider: "opencode", compatible_providers: ["opencode"], allow_worker: true, source: "cli_config" },
  { id: "opencode/claude-sonnet-5-5", name: "opencode/claude-sonnet-5-5", provider: "opencode", compatible_providers: ["opencode"], allow_worker: true, source: "cli_config" },
  { id: "google/gemini-4-hydrogen", name: "google/gemini-4-hydrogen", provider: "opencode", compatible_providers: ["opencode"], allow_worker: true, source: "cli_config" },
  { id: "upstage/solar-mini4:free", name: "upstage/solar-mini4:free", provider: "hermes", compatible_providers: ["hermes"], allow_worker: true, source: "cli_config" },
];

function escapeHtml(text) {
  return String(text ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function el(tag, className, textContent) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (textContent !== undefined && textContent !== null) element.textContent = String(textContent);
  return element;
}

function modelMetaFor(modelId) {
  if (MODEL_META[modelId]) return MODEL_META[modelId];
  const found = (agentCatalog.models || []).find((m) => m.id === modelId);
  if (found) {
    if (!found.allow_worker || String(modelId).toLowerCase().includes("argon")) {
      return { label: "Review & Merge Only", cls: "argon" };
    }
    return { label: found.tier || "Custom", cls: "hydrogen" };
  }
  return { label: "Custom", cls: "flash" };
}

function updateModelBadge(modelId) {
  const badge = document.getElementById("model-tier-badge");
  if (!badge) return;
  const meta = modelMetaFor(modelId);
  badge.textContent = meta.label;
  badge.className = `badge model-badge ${meta.cls}`;
}

function showToast(message) {
  const toast = document.getElementById("toast");
  if (!toast) return;
  toast.textContent = message;
  toast.classList.remove("hidden");
  setTimeout(() => {
    toast.classList.add("hidden");
  }, 3200);
}

async function api(path, options = {}) {
  const headers = { "Content-Type": "application/json", ...(options.headers || {}) };
  const res = await fetch(path, { ...options, headers });
  if (!res.ok) {
    let errText;
    try {
      const errJson = await res.json();
      errText = errJson.error || JSON.stringify(errJson);
    } catch (_) {
      errText = await res.text();
    }
    throw new Error(errText || `HTTP ${res.status}`);
  }
  return res.json();
}

function switchTab(tabName) {
  document.querySelectorAll(".nav-pill[data-tab]").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.tab === tabName);
  });
  document.querySelectorAll(".tab-panel").forEach((panel) => {
    panel.classList.toggle("hidden", panel.id !== `tab-${tabName}`);
  });
  const crumb = document.getElementById("active-tab-breadcrumb");
  if (crumb) {
    crumb.textContent = TAB_TITLES[tabName] || "Relay & Verification Board";
  }
  if (tabName === "catalog") {
    loadCatalog();
  } else if (tabName === "registry") {
    loadRegistry();
  } else if (tabName === "mcp") {
    loadExternalMcps();
  } else if (tabName === "settings") {
    loadSettings();
  }
}

function renderWorkingDirectory(info) {
  if (!info || !info.working_directory) return;
  currentWorkingDirInfo = info;
  const fullPath = info.working_directory;
  const relPath = info.relative_path || ".";
  const parentProj = info.parent_project || (fullPath.split(/[\\/]/).filter(Boolean).pop() || "Workspace");
  const gitBranch = info.git_branch || "no-git";

  const sidebarEl = document.getElementById("sidebar-workdir-path");
  const topbarEl = document.getElementById("topbar-workdir-path");
  const settingsInput = document.getElementById("settings-workdir-input");

  if (sidebarEl) sidebarEl.textContent = fullPath;
  if (topbarEl) topbarEl.textContent = fullPath;
  if (settingsInput && document.activeElement !== settingsInput) {
    settingsInput.value = fullPath;
  }

  const relayProjEl = document.getElementById("relay-parent-project");
  const relayRelEl = document.getElementById("relay-workdir-rel");
  const relayBranchEl = document.getElementById("relay-git-branch");
  const relayFullEl = document.getElementById("relay-workdir-full");
  if (relayProjEl) relayProjEl.textContent = parentProj;
  if (relayRelEl) relayRelEl.textContent = relPath;
  if (relayBranchEl) relayBranchEl.textContent = gitBranch;
  if (relayFullEl) {
    relayFullEl.textContent = fullPath;
    relayFullEl.title = fullPath;
  }

  document.title = `WebUI Control AI · Orchestra [${relPath === "." ? parentProj : relPath}]`;
}

function buildContextChip(label, value, { title = "", warn = false } = {}) {
  const chip = el("span", `ctx-chip${warn ? " is-fallback" : ""}`);
  if (title) chip.title = title;
  chip.appendChild(document.createTextNode(`${label}: `));
  chip.appendChild(el("code", "", value));
  return chip;
}

function renderActiveJobContextBar(job) {
  const bar = document.getElementById("active-job-context-bar");
  if (!bar) return;
  bar.replaceChildren();
  if (!job) {
    bar.classList.add("hidden");
    return;
  }
  const proj = job.parent_project || currentWorkingDirInfo?.parent_project || "WebUI_Control_AI";
  const relDir = job.relative_workdir || currentWorkingDirInfo?.relative_path || ".";
  const fullDir = job.working_directory || currentWorkingDirInfo?.working_directory || "";
  const branch = job.git_branch || currentWorkingDirInfo?.git_branch || "";

  bar.appendChild(buildContextChip("Project", proj, { title: fullDir }));
  bar.appendChild(buildContextChip("Dir", relDir, { title: fullDir }));
  if (branch) bar.appendChild(buildContextChip("Branch", branch));
  if (fullDir) bar.appendChild(buildContextChip("Path", fullDir, { title: fullDir }));
  if (job.workdir_recorded === false) {
    bar.appendChild(el("span", "ctx-chip is-fallback", "ใช้ Workspace ปัจจุบัน (Fallback)"));
  }
  if (job.parent_job_id) {
    const pBtn = el("button", "btn btn-ghost btn-sm ctx-chip-btn", `Parent Job: ${job.parent_job_id}`);
    pBtn.type = "button";
    pBtn.title = "เปิดดู Job ต้นทาง";
    pBtn.addEventListener("click", () => loadJob(job.parent_job_id));
    bar.appendChild(pBtn);
  }
  bar.classList.remove("hidden");
}

async function loadWorkingDirectory() {
  try {
    const info = await api("/api/workdir");
    renderWorkingDirectory(info);
  } catch (err) {
    const sidebarEl = document.getElementById("sidebar-workdir-path");
    if (sidebarEl) sidebarEl.textContent = `Error: ${err.message}`;
  }
}

function populateSelectOptions(selectEl, items, selectedValue, formatLabel) {
  if (!selectEl || !Array.isArray(items) || items.length === 0) return;
  const current = selectedValue ?? selectEl.value;
  selectEl.replaceChildren();
  let matched = false;
  items.forEach((item) => {
    const opt = document.createElement("option");
    opt.value = item.id;
    opt.textContent = formatLabel ? formatLabel(item) : (item.name || item.id);
    if (item.id === current) {
      opt.selected = true;
      matched = true;
    }
    selectEl.appendChild(opt);
  });
  if (!matched && selectEl.options.length > 0) {
    selectEl.selectedIndex = 0;
  }
}

function getCatalogProviders() {
  return (agentCatalog.providers && agentCatalog.providers.length) ? agentCatalog.providers : FALLBACK_PROVIDERS;
}

function getCatalogModels({ includeArgon = false } = {}) {
  const raw = (agentCatalog.models && agentCatalog.models.length) ? agentCatalog.models : FALLBACK_MODELS;
  if (includeArgon) return raw;
  return raw.filter((m) => m.allow_worker !== false && !String(m.id || "").toLowerCase().includes("argon"));
}

function getProviderById(providerId) {
  const pid = String(providerId || "").trim().toLowerCase();
  return getCatalogProviders().find((p) => String(p.id || "").trim().toLowerCase() === pid) || null;
}

function isModelCompatibleWithProvider(modelObj, providerId) {
  if (!modelObj || !providerId) return false;
  const pid = String(providerId).trim().toLowerCase();
  const primary = String(modelObj.provider || "").trim().toLowerCase();
  if (primary === pid) return true;
  if (Array.isArray(modelObj.compatible_providers)) {
    return modelObj.compatible_providers.some((cp) => String(cp || "").trim().toLowerCase() === pid);
  }
  return false;
}

function getCompatibleModels(providerId, { includeArgon = false } = {}) {
  const pid = String(providerId || "").trim().toLowerCase();
  const models = getCatalogModels({ includeArgon });
  const providerObj = getProviderById(pid);
  const provDefaultId = String(providerObj?.default_model || "").trim();
  const matched = models.filter((m) => isModelCompatibleWithProvider(m, pid) || (provDefaultId && m.id === provDefaultId));
  matched.sort((a, b) => {
    if (a.id === provDefaultId && b.id !== provDefaultId) return -1;
    if (b.id === provDefaultId && a.id !== provDefaultId) return 1;
    return 0;
  });
  return matched;
}

function getRecommendedModelForProvider(providerId, { includeArgon = false } = {}) {
  const compatible = getCompatibleModels(providerId, { includeArgon });
  if (!compatible.length) return null;
  const prov = getProviderById(providerId);
  if (prov && prov.default_model && compatible.some((m) => m.id === prov.default_model)) {
    return prov.default_model;
  }
  return compatible[0].id;
}

function formatModelSourceTag(modelObj) {
  const src = String(modelObj?.source || "catalog").toLowerCase();
  if (src === "live_cdp") return "Live WebUI";
  if (src === "live_cli") return "Live CLI";
  if (src === "cli_config") return "CLI Config";
  if (src === "manifest") return "Manifest";
  if (src === "custom") return "Custom";
  return "Catalog";
}

function getVerifiedDiscoveryModels(providerId, discoveryInfo = lastDiscoveryInfo) {
  if (!discoveryInfo || !Array.isArray(discoveryInfo.discovered_models)) return [];
  const pid = String(providerId || "").trim().toLowerCase();
  return discoveryInfo.discovered_models.filter((m) => {
    const src = String(m?.source || "").toLowerCase();
    if (!["live_cdp", "live_cli", "cli_config", "manifest"].includes(src)) return false;
    return isModelCompatibleWithProvider(m, pid);
  });
}

function evaluateProviderModelCompatibility(providerId, modelId, discoveryInfo = lastDiscoveryInfo) {
  const prov = getProviderById(providerId);
  const provLabel = prov ? `${prov.name}` : (providerId || "Unknown");
  const compatible = getCompatibleModels(providerId);
  const recommendedId = getRecommendedModelForProvider(providerId);
  const recModelObj = compatible.find((m) => m.id === recommendedId) || null;
  const recLabel = recModelObj ? `${recModelObj.name} (${recModelObj.id})` : (recommendedId || "-");

  if (!compatible.length) {
    return {
      status: "no_models",
      compatibleModels: [],
      recommendedModelId: null,
      message: `ยังไม่มีโมเดลที่ผูกกับ ${provLabel} ใน Models Catalog`,
      suggestion: `แนะนำ: เพิ่มโมเดลสำหรับ '${providerId}' ที่ส่วน "3. Models Catalog" ด้านล่าง หรือเลือกเพิ่มใน Compatible Providers ของโมเดลที่มีอยู่`,
    };
  }

  const cleanModelId = String(modelId || "").trim();
  const matchedModel = compatible.find((m) => m.id === cleanModelId);
  if (!cleanModelId) {
    return {
      status: "mismatch",
      compatibleModels: compatible,
      recommendedModelId: recommendedId,
      message: `ยังไม่ได้ระบุโมเดลสำหรับ ${provLabel}`,
      suggestion: `แนะนำให้ใช้โมเดลเริ่มต้น: ${recLabel}`,
    };
  }

  if (!matchedModel) {
    const modObj = getCatalogModels({ includeArgon: true }).find((m) => m.id === cleanModelId);
    const modOwner = modObj?.provider ? ` (ผูกกับค่าย ${modObj.provider})` : "";
    return {
      status: "mismatch",
      compatibleModels: compatible,
      recommendedModelId: recommendedId,
      message: `โมเดล '${cleanModelId}'${modOwner} ไม่รองรับบน ${provLabel}`,
      suggestion: `อาจส่งคำสั่งแล้วใช้งานไม่ได้ แนะนำให้สลับเป็น ${recLabel} (${compatible.length} โมเดลที่รองรับ)`,
    };
  }

  const verifiedList = getVerifiedDiscoveryModels(providerId, discoveryInfo);
  if (verifiedList.length > 0) {
    const verifiedIds = new Set(verifiedList.map((v) => v.id));
    if (!verifiedIds.has(cleanModelId)) {
      const latestRec = verifiedList[0];
      return {
        status: "stale",
        isStale: true,
        compatibleModels: compatible,
        recommendedModelId: latestRec.id,
        verifiedSource: latestRec.source,
        message: `โมเดล '${cleanModelId}' อาจไม่อัปเดต (Unverified / Stale บน ${provLabel})`,
        suggestion: `ตรวจพบโมเดลล่าสุดที่ยืนยันแล้ว: ${latestRec.name || latestRec.id} (${latestRec.id}) [${formatModelSourceTag(latestRec)}]`,
      };
    }
  }

  return {
    status: "ok",
    compatibleModels: compatible,
    recommendedModelId: recommendedId,
    message: `รองรับกับ ${provLabel} (${compatible.length} โมเดลพร้อมใช้)`,
    suggestion: `โมเดลแนะนำ: ${recLabel}`,
  };
}

function renderCompatHint(hintEl, evalRes, onFixClick = null) {
  if (!hintEl) return;
  hintEl.replaceChildren();
  hintEl.className = `compat-hint ${
    evalRes.status === "ok" ? "is-ok" : (evalRes.status === "mismatch" || evalRes.status === "stale" ? "is-warn" : "is-info")
  }`;
  const msgWrap = el("div", "compat-hint-text");
  msgWrap.appendChild(el("strong", "", evalRes.message));
  if (evalRes.suggestion) {
    msgWrap.appendChild(document.createTextNode(` — ${evalRes.suggestion}`));
  }
  hintEl.appendChild(msgWrap);

  if ((evalRes.status === "mismatch" || evalRes.status === "stale") && evalRes.recommendedModelId && typeof onFixClick === "function") {
    const btnText = evalRes.status === "stale"
      ? `สลับเป็นโมเดลล่าสุด (${evalRes.recommendedModelId})`
      : `ใช้โมเดลแนะนำ (${evalRes.recommendedModelId})`;
    const fixBtn = el("button", "btn btn-ghost btn-sm", btnText);
    fixBtn.type = "button";
    fixBtn.addEventListener("click", () => onFixClick(evalRes.recommendedModelId));
    hintEl.appendChild(fixBtn);
  }
}

function syncRoleFormModelOptions(preferredModelId = null, { autoPickOnChange = false } = {}) {
  const provSel = document.getElementById("cat-role-provider");
  const modSel = document.getElementById("cat-role-model");
  const hintEl = document.getElementById("cat-role-compat-hint");
  if (!provSel || !modSel) return;

  const provId = provSel.value;
  const compatible = getCompatibleModels(provId);
  const recId = getRecommendedModelForProvider(provId);
  let targetModel = autoPickOnChange ? (recId || "") : (preferredModelId !== null ? preferredModelId : modSel.value);
  if (!targetModel && recId) targetModel = recId;

  const compatEval = evaluateProviderModelCompatibility(provId, targetModel);
  let optionsList = [...compatible];
  if (compatEval.status === "mismatch" && targetModel) {
    optionsList.unshift({
      id: targetModel,
      name: `${targetModel} [ไม่ตรงกับ Provider นี้]`,
      source: "catalog",
    });
  } else if (!optionsList.length) {
    optionsList = [{ id: "", name: "-- ยังไม่มีโมเดลสำหรับ Provider นี้ --" }];
  }

  populateSelectOptions(modSel, optionsList, targetModel, (m) => {
    if (!m.id) return m.name;
    const base = `${m.name || m.id} (${m.id}) · ${formatModelSourceTag(m)}`;
    if (compatEval.status === "stale" && m.id === targetModel) {
      return `${base} [Unverified]`;
    }
    return base;
  });
  renderCompatHint(hintEl, compatEval, (recModelId) => {
    syncRoleFormModelOptions(recModelId, { autoPickOnChange: false });
    showToast(`เปลี่ยนโมเดลเป็น '${recModelId}' ให้ตรงกับ ${provId} แล้ว`);
  });
}

function syncProviderDefaultModelOptions(providerId = null, preferredModelId = null) {
  const provIdEl = document.getElementById("cat-prov-id");
  const provModelSel = document.getElementById("cat-prov-model");
  const hintEl = document.getElementById("cat-prov-model-hint");
  if (!provModelSel) return;

  const pid = (providerId !== null ? providerId : (provIdEl?.value || "")).trim().toLowerCase();
  const compatible = pid ? getCompatibleModels(pid) : [];
  const allWorker = getCatalogModels();
  const items = compatible.length ? compatible : allWorker;
  const target = preferredModelId || (compatible.length ? compatible[0].id : (provModelSel.value || allWorker[0]?.id));
  populateSelectOptions(provModelSel, items, target, (m) => `${m.name} (${m.id})`);

  if (hintEl) {
    const info = compatible.length
      ? {
          status: "ok",
          message: `พบ ${compatible.length} โมเดลที่รองรับ '${pid}'`,
          suggestion: "สามารถเพิ่มโมเดลใหม่ให้ Provider นี้ได้ที่ส่วนที่ 3 ด้านล่าง",
        }
      : {
          status: "info",
          message: pid ? `Provider '${pid}' ยังไม่มีโมเดลเฉพาะตัวใน Catalog` : "กำลังแสดงโมเดลทั้งหมดเป็นค่าเริ่มต้น",
          suggestion: "หากเพิ่ม Custom Provider ใหม่ อย่าลืมเพิ่มโมเดลหรือกำหนด Compatible Providers ที่ส่วนที่ 3",
        };
    renderCompatHint(hintEl, info);
  }
}

function syncDraftLegacyProviderDropdowns() {
  ["B", "C", "D"].forEach((cid) => {
    const legSel = document.getElementById(`provider-${cid.toLowerCase()}`);
    const hit = draftRoster.find((p) => p.context_id === cid);
    if (legSel && hit && hit.provider) {
      legSel.value = hit.provider;
    }
  });
}

function updateRosterCompatBanner(bannerId, list, containerId, isDraft) {
  const banner = document.getElementById(bannerId);
  if (!banner) return;
  const mismatched = list.filter((it) => evaluateProviderModelCompatibility(it.provider, it.model).status === "mismatch");
  const missing = list.filter((it) => evaluateProviderModelCompatibility(it.provider, it.model).status === "no_models");

  if (!mismatched.length && !missing.length) {
    banner.replaceChildren();
    banner.classList.add("hidden");
    return;
  }

  banner.classList.remove("hidden");
  banner.replaceChildren();
  const txt = el("div", "compat-hint-text");
  if (mismatched.length) {
    const names = mismatched.map((m) => `${m.context_id} (${m.provider} != ${m.model})`).join(", ");
    txt.appendChild(el("strong", "", `พบคู่ Provider-Model ที่ไม่ตรงกัน ${mismatched.length} รายการ: `));
    txt.appendChild(document.createTextNode(`${names} — แนะนำให้ปรับเป็นโมเดลของค่ายนั้นเพื่อป้องกันความผิดพลาด`));
    banner.appendChild(txt);
    const fixAllBtn = el("button", "btn btn-ghost btn-sm", "ปรับทั้งหมดให้ตรง Provider");
    fixAllBtn.type = "button";
    fixAllBtn.addEventListener("click", () => {
      mismatched.forEach((item) => {
        const rec = getRecommendedModelForProvider(item.provider);
        if (rec) item.model = rec;
      });
      renderRosterList(containerId, list, isDraft);
      showToast("ปรับโมเดลใน Roster ให้ตรงกับ Provider เรียบร้อยแล้ว");
    });
    banner.appendChild(fixAllBtn);
  } else {
    const names = missing.map((m) => m.provider).join(", ");
    txt.appendChild(el("strong", "", `Custom Provider (${names}) ยังไม่มีโมเดลใน Catalog: `));
    txt.appendChild(document.createTextNode("ไปที่แท็บ Roles & Models เพื่อเพิ่มโมเดลหรือกำหนด Compatible Providers"));
    banner.appendChild(txt);
  }
}

function populateAllCatalogControls() {
  const providers = getCatalogProviders();
  const models = getCatalogModels({ includeArgon: true });
  const presets = agentCatalog.team_presets || [];

  const modelTierSel = document.getElementById("model-tier");
  populateSelectOptions(modelTierSel, models, modelTierSel?.value || "gemini-3.8-flash", (m) => `${m.name || m.id} [${m.tier || "custom"}]`);
  if (modelTierSel) updateModelBadge(modelTierSel.value);

  ["provider-b", "provider-c", "provider-d"].forEach((id) => {
    const s = document.getElementById(id);
    populateSelectOptions(s, providers, s?.value, (p) => `${p.name || p.id} (${p.kind || "webui"})`);
  });

  const presetSel = document.getElementById("team-preset-select");
  if (presetSel && presets.length) {
    populateSelectOptions(presetSel, presets, presetSel.value || "brainstorm_practical", (p) => `Preset: ${p.name}`);
  }

  // Studio selects with Provider -> Model filtering (preserve user's current selection)
  const catRoleProvEl = document.getElementById("cat-role-provider");
  populateSelectOptions(catRoleProvEl, providers, catRoleProvEl?.value || null, (p) => `${p.name} (${p.id})`);
  syncRoleFormModelOptions(null, { autoPickOnChange: false });
  syncProviderDefaultModelOptions(null, null);
  const catModProvEl = document.getElementById("cat-model-provider");
  populateSelectOptions(catModProvEl, providers, catModProvEl?.value || null, (p) => `${p.name} (${p.id})`);
}

function renderRosterList(containerId, list, isDraft = true) {
  const container = document.getElementById(containerId);
  if (!container) return;
  container.replaceChildren();

  const providers = getCatalogProviders();

  list.forEach((item, idx) => {
    const compat = evaluateProviderModelCompatibility(item.provider, item.model);
    const row = el("div", "roster-row" + (compat.status === "mismatch" ? " is-mismatch" : ""));

    const cidInput = document.createElement("input");
    cidInput.value = item.context_id || `R${idx + 1}`;
    cidInput.placeholder = "ID";
    cidInput.title = "Role ID (เช่น B, C, ARCH, UX)";
    cidInput.addEventListener("input", () => {
      item.context_id = cidInput.value.trim() || `R${idx + 1}`;
    });

    const roleInput = document.createElement("input");
    roleInput.value = item.role || "";
    roleInput.placeholder = "Role Name";
    roleInput.title = "ชื่อบทบาท (เช่น Architect, Reviewer)";
    roleInput.addEventListener("input", () => {
      item.role = roleInput.value;
    });

    const provSel = document.createElement("select");
    provSel.title = "เลือก Provider (WebUI / CLI / Custom)";
    populateSelectOptions(provSel, providers, item.provider || "chatgpt", (p) => `${p.name || p.id}`);

    const modSel = document.createElement("select");
    modSel.title = "เลือก Model ที่รองรับกับ Provider นี้";

    const fillRowModels = () => {
      const ev = evaluateProviderModelCompatibility(item.provider, item.model);
      let modelItems = [...ev.compatibleModels];
      if (ev.status === "mismatch" && item.model) {
        modelItems.unshift({ id: item.model, name: `${item.model} [ไม่ตรงกับ Provider]` });
      } else if (!modelItems.length) {
        modelItems = item.model
          ? [{ id: item.model, name: `${item.model} (กำหนดเอง)` }]
          : [{ id: "", name: "-- เพิ่มโมเดลใน Roles & Models --" }];
      }
      populateSelectOptions(modSel, modelItems, item.model || ev.recommendedModelId || "", (m) => (m.name || m.id));
      row.classList.toggle("is-mismatch", ev.status === "mismatch");
      modSel.title = ev.suggestion || "เลือก Model สำหรับบทบาทนี้";
    };
    fillRowModels();

    provSel.addEventListener("change", () => {
      item.provider = provSel.value;
      const rec = getRecommendedModelForProvider(item.provider);
      if (rec) {
        item.model = rec;
      }
      fillRowModels();
      if (isDraft && ["B", "C", "D"].includes(item.context_id)) {
        const legacy = document.getElementById(`provider-${item.context_id.toLowerCase()}`);
        if (legacy) legacy.value = provSel.value;
      }
      updateRosterCompatBanner(
        isDraft ? "roster-compat-banner" : "active-roster-compat-banner",
        list,
        containerId,
        isDraft
      );
      if (rec) {
        const provObj = getProviderById(item.provider);
        showToast(`คัดเฉพาะโมเดลของ ${provObj?.name || item.provider} (เลือก ${rec} ให้อัตโนมัติ)`);
      } else {
        showToast(`ยังไม่มีโมเดลสำหรับ '${item.provider}' — สามารถเพิ่มได้ที่แท็บ Roles & Models`);
      }
    });

    modSel.addEventListener("change", () => {
      item.model = modSel.value;
      fillRowModels();
      updateRosterCompatBanner(
        isDraft ? "roster-compat-banner" : "active-roster-compat-banner",
        list,
        containerId,
        isDraft
      );
    });

    const taskInput = document.createElement("input");
    taskInput.value = item.task || "";
    taskInput.placeholder = "หน้าที่ของบทบาทนี้...";
    taskInput.title = "คำสั่งเฉพาะของบทบาท (Role Focus)";
    taskInput.addEventListener("input", () => {
      item.task = taskInput.value;
    });

    const rmBtn = el("button", "btn btn-ghost btn-sm", "✕");
    rmBtn.type = "button";
    rmBtn.title = "ลบบทบาทนี้";
    rmBtn.disabled = list.length <= 1;
    rmBtn.addEventListener("click", () => {
      if (list.length <= 1) return;
      list.splice(idx, 1);
      renderRosterList(containerId, list, isDraft);
    });

    row.appendChild(cidInput);
    row.appendChild(roleInput);
    row.appendChild(provSel);
    row.appendChild(modSel);
    row.appendChild(taskInput);
    row.appendChild(rmBtn);
    container.appendChild(row);
  });

  if (isDraft) {
    syncDraftLegacyProviderDropdowns();
  }
  updateRosterCompatBanner(
    isDraft ? "roster-compat-banner" : "active-roster-compat-banner",
    list,
    containerId,
    isDraft
  );
}

function applyTeamPreset(presetId) {
  const presets = agentCatalog.team_presets || [];
  const rolesById = Object.fromEntries((agentCatalog.roles || []).map((r) => [r.id, r]));
  const preset = presets.find((p) => p.id === presetId) || presets[0];

  if (preset && Array.isArray(preset.role_ids) && preset.role_ids.length) {
    draftRoster = preset.role_ids.map((rid) => {
      const r = rolesById[rid];
      const prov = r?.provider || "chatgpt";
      const model = r?.model || getRecommendedModelForProvider(prov) || "gemini-3.8-flash";
      return {
        context_id: rid,
        role: r?.name || rid,
        provider: prov,
        model,
        task: r?.task || `Analyze from the perspective of ${rid}.`,
      };
    });
  } else {
    draftRoster = [
      { context_id: "B", role: "Analyst", provider: "claude", model: "claude-sonnet-5.5", task: "Propose solution with clear evidence and file references." },
      { context_id: "C", role: "Verifier", provider: "chatgpt", model: "gpt-6.2", task: "Verify assumptions, edge cases, and missing test coverage." },
      { context_id: "D", role: "Reviewer", provider: "gemini", model: "gemini-4-hydrogen", task: "Challenge risks, complexity, and practical tradeoffs." },
    ];
  }
  renderRosterList("dynamic-roster-list", draftRoster, true);
}

function renderCatalogSyncMeta(summary = null) {
  const pill = document.getElementById("catalog-sync-meta");
  if (!pill) return;
  const totalModels = (agentCatalog.models || []).length;
  const cdpLive = Boolean(lastDiscoveryInfo?.cdp_available);
  const syncedAt = summary?.synced_at_utc || agentCatalog.models_synced_at_utc || lastDiscoveryInfo?.synced_at_utc || "";
  if (summary && Number.isFinite(summary.added_count)) {
    pill.textContent = cdpLive
      ? `CDP Live + Config (${totalModels} models · +${summary.added_count} new)`
      : `Config Synced (${totalModels} models · +${summary.added_count} new)`;
    pill.className = cdpLive ? "pill-tag green" : "pill-tag";
    pill.title = syncedAt ? `Synced at ${syncedAt}` : "Synced from Config/Manifest";
    return;
  }
  if (lastDiscoveryInfo) {
    pill.textContent = cdpLive
      ? `CDP Live Ready (${totalModels} models)`
      : `Config Verified (${totalModels} models)`;
    pill.className = cdpLive ? "pill-tag green" : "pill-tag";
    pill.title = syncedAt ? `Checked at ${syncedAt}` : "Checked against Config/Manifest";
  }
}

async function discoverModels({ provider = null, rerender = true } = {}) {
  try {
    const q = provider ? `?provider=${encodeURIComponent(provider)}` : "";
    const info = await api(`/api/catalog/models/discover${q}`);
    if (info && info.ok) {
      lastDiscoveryInfo = info;
      if (rerender) {
        renderCatalogSyncMeta();
        syncRoleFormModelOptions(null, { autoPickOnChange: false });
        renderCatalogStudio();
      }
    }
    return info;
  } catch (_) {
    return null;
  }
}

function mergeDiscoveryInfo(incoming, providerId = null) {
  if (!incoming) return lastDiscoveryInfo;
  if (!providerId || !lastDiscoveryInfo) {
    lastDiscoveryInfo = incoming;
    return lastDiscoveryInfo;
  }
  const pid = String(providerId).trim().toLowerCase();
  const prevModels = Array.isArray(lastDiscoveryInfo.discovered_models) ? lastDiscoveryInfo.discovered_models : [];
  const kept = prevModels.filter((m) => String(m?.provider || "").trim().toLowerCase() !== pid);
  const nextModels = [...kept, ...(Array.isArray(incoming.discovered_models) ? incoming.discovered_models : [])];
  lastDiscoveryInfo = {
    ...lastDiscoveryInfo,
    ...incoming,
    provider_status: {
      ...(lastDiscoveryInfo.provider_status || {}),
      ...(incoming.provider_status || {}),
    },
    discovered_models: nextModels,
  };
  return lastDiscoveryInfo;
}

function renderCatalogSyncBanner(res, providerId = null) {
  const banner = document.getElementById("catalog-sync-status-banner");
  if (!banner) return;
  banner.replaceChildren();
  const added = res?.merge_summary?.added_count || 0;
  const updated = res?.merge_summary?.updated_count || 0;
  const pruned = res?.merge_summary?.pruned_count || 0;
  const total = res?.merge_summary?.total_models || (agentCatalog.models || []).length;
  const disc = res?.discovery || {};
  const provStatus = disc.provider_status || {};
  const authNeeded = Object.entries(provStatus)
    .filter(([, st]) => st && (st.status === "auth_required" || st.cdp_status === "auth_required"))
    .map(([pid]) => pid);
  const cdpLive = Object.entries(provStatus)
    .filter(([, st]) => st && (st.status === "live_cdp" || st.cdp_status === "live_cdp"))
    .map(([pid]) => pid);
  const cliLive = Object.entries(provStatus)
    .filter(([, st]) => st && st.source === "live_cli" && st.status === "ok")
    .map(([pid, st]) => `${pid}(${st.model_count || 0})`);
  const notInstalled = Object.entries(provStatus)
    .filter(([, st]) => st && st.status === "not_installed")
    .map(([pid]) => pid);

  let modeCls = "is-ok";
  const prunedPart = pruned > 0 ? `, ลบเก่าออก ${pruned}` : "";
  const headline = `ซิงค์${providerId ? ` '${providerId}'` : "ทั้งหมด"}สำเร็จ (+${added} ใหม่, อัปเดต ${updated}${prunedPart}, รวม ${total} โมเดล)`;
  const notes = [];
  if (cliLive.length) notes.push(`Live CLI: ${cliLive.join(", ")}`);
  if (notInstalled.length) notes.push(`ยังไม่ติดตั้ง: ${notInstalled.join(", ")}`);
  if (authNeeded.length) {
    modeCls = "is-warn";
    notes.push(`พบหน้า Login/Verification บน ${authNeeded.join(", ")} (ข้ามแบบ Read-Only อัตโนมัติ)`);
  } else if (disc.cdp_available) {
    notes.push(
      cdpLive.length
        ? `ดึง Live WebUI จาก CDP Tabs: ${cdpLive.join(", ")}`
        : "เชื่อมต่อ CDP port 9222 แล้ว (ยังไม่มี WebUI tab ที่เปิดตรงกัน)"
    );
  } else {
    if (!cliLive.length) modeCls = "is-info";
    notes.push("WebUI ใช้ข้อมูลจาก Manifest (หากต้องการอ่านแท็บเว็บสด ให้เปิดผ่าน START_CDP_BROWSER.cmd พอร์ต 9222)");
  }
  const detail = notes.join(" · ");

  banner.className = `compat-hint ${modeCls}`;
  const wrap = el("div", "compat-hint-text");
  wrap.appendChild(el("strong", "", headline));
  wrap.appendChild(document.createTextNode(` — ${detail}`));
  banner.appendChild(wrap);
}

async function syncLiveModels(providerId = null) {
  const headerBtn = document.getElementById("sync-models-header-btn");
  const roleBtn = document.getElementById("sync-role-models-btn");
  const prevHeaderTxt = headerBtn ? headerBtn.textContent : "Sync Config Models";
  const prevRoleTxt = roleBtn ? roleBtn.textContent : "Sync Config";
  if (headerBtn) {
    headerBtn.disabled = true;
    headerBtn.textContent = "Syncing...";
  }
  if (roleBtn) {
    roleBtn.disabled = true;
    roleBtn.textContent = "Syncing...";
  }
  try {
    const body = { include_cli_live: false, include_cdp: false };
    if (providerId) body.provider = providerId;
    const res = await api("/api/catalog/models/sync", {
      method: "POST",
      body: JSON.stringify(body),
    });
    if (res.catalog) agentCatalog = res.catalog;
    if (res.discovery) mergeDiscoveryInfo(res.discovery, providerId);
    populateAllCatalogControls();
    renderRosterList("dynamic-roster-list", draftRoster, true);
    renderCatalogStudio();
    renderCatalogSyncMeta(res.merge_summary || null);
    renderCatalogSyncBanner(res, providerId);

    const added = res.merge_summary?.added_count || 0;
    const updated = res.merge_summary?.updated_count || 0;
    const provStatus = res.discovery?.provider_status || {};
    const authNeeded = Object.entries(provStatus)
      .filter(([, st]) => st && (st.status === "auth_required" || st.cdp_status === "auth_required"))
      .map(([pid]) => pid);
    if (authNeeded.length) {
      showToast(`Sync สำเร็จ (+${added}, อัปเดต ${updated}) · หมายเหตุ: ${authNeeded.join(", ")} ติดหน้า Login/Challenge (ข้ามอัตโนมัติ)`);
    } else if (res.discovery && !res.discovery.cdp_available) {
      showToast(`Config/Manifest synced. Live discovery requires an isolated operator workflow.`);
    } else {
      showToast(`ซิงค์โมเดลล่าสุดสำเร็จ (+${added} ใหม่, อัปเดต ${updated} รายการ)!`);
    }
  } catch (err) {
    const banner = document.getElementById("catalog-sync-status-banner");
    if (banner) {
      banner.replaceChildren();
      banner.className = "compat-hint is-warn";
      const wrap = el("div", "compat-hint-text");
      wrap.appendChild(el("strong", "", "ซิงค์โมเดลไม่สำเร็จ: "));
      wrap.appendChild(document.createTextNode(err.message));
      banner.appendChild(wrap);
    }
    showToast(`ซิงค์โมเดลไม่สำเร็จ: ${err.message}`);
  } finally {
    if (headerBtn) {
      headerBtn.disabled = false;
      headerBtn.textContent = prevHeaderTxt;
    }
    if (roleBtn) {
      roleBtn.disabled = false;
      roleBtn.textContent = prevRoleTxt;
    }
  }
}

async function handleQuickCustomModelRole() {
  const inputEl = document.getElementById("cat-role-custom-model-id");
  const provSel = document.getElementById("cat-role-provider");
  const detailsEl = document.getElementById("role-custom-model-details");
  const customId = (inputEl?.value || "").trim();
  const provId = (provSel?.value || "").trim().toLowerCase();
  if (!customId) {
    showToast("กรุณากรอก Model ID ที่ต้องการเพิ่ม");
    return;
  }
  if (!/^[0-9a-zA-Z][0-9a-zA-Z_.:\-/]{0,63}$/.test(customId) || customId.includes("..")) {
    showToast("Model ID ไม่ถูกต้อง (ใช้ตัวอักษร ตัวเลข _ . - : / และห้ามมี ..)");
    return;
  }
  if (!provId) {
    showToast("กรุณาเลือก Default Provider ก่อนเพิ่ม Custom Model");
    return;
  }
  try {
    const res = await api("/api/catalog", {
      method: "POST",
      body: JSON.stringify({
        action: "upsert",
        section: "models",
        entry: {
          id: customId,
          name: customId,
          provider: provId,
          compatible_providers: [provId],
          tier: "custom",
          source: "custom",
          allow_worker: true,
        },
      }),
    });
    if (res.catalog) agentCatalog = res.catalog;
    populateAllCatalogControls();
    syncRoleFormModelOptions(customId, { autoPickOnChange: false });
    renderRosterList("dynamic-roster-list", draftRoster, true);
    renderCatalogStudio();
    if (inputEl) inputEl.value = "";
    if (detailsEl) detailsEl.open = false;
    showToast(`เพิ่มและเลือกโมเดล '${customId}' สำหรับ '${provId}' แล้ว`);
  } catch (err) {
    showToast(`เพิ่ม Custom Model ไม่สำเร็จ: ${err.message}`);
  }
}

async function loadCatalog() {
  try {
    const res = await api("/api/catalog");
    if (res && res.catalog) {
      agentCatalog = res.catalog;
    }
  } catch (err) {
    // Fallback gracefully if backend offline during static inspection
  }
  populateAllCatalogControls();
  if (!draftRoster.length) {
    applyTeamPreset("brainstorm_practical");
  } else {
    renderRosterList("dynamic-roster-list", draftRoster, true);
  }
  renderCatalogStudio();
  renderCatalogSyncMeta();
  discoverModels({ rerender: true });
}

function renderCatalogStudio() {
  const rolesBox = document.getElementById("catalog-roles-list");
  if (rolesBox) {
    rolesBox.replaceChildren();
    (agentCatalog.roles || []).forEach((r) => {
      const compat = evaluateProviderModelCompatibility(r.provider, r.model);
      const needsAttention = compat.status === "mismatch" || compat.status === "stale";
      const card = el("div", "catalog-item-card" + (needsAttention ? " is-mismatch" : ""));
      const info = el("div", "");
      info.appendChild(el("strong", "", `[${r.id}] ${r.name}`));
      info.appendChild(el("div", "help-text", `Provider: ${r.provider} · Model: ${r.model}`));
      if (needsAttention) {
        info.appendChild(el("div", "compat-inline-warn", `${compat.message} · ${compat.suggestion}`));
      }
      info.appendChild(el("div", "help-text", r.task || ""));
      const acts = el("div", "catalog-item-actions");
      if (needsAttention && compat.recommendedModelId) {
        const useLatestBtn = el("button", "btn btn-ghost btn-sm", "ใช้โมเดลล่าสุด");
        useLatestBtn.type = "button";
        useLatestBtn.addEventListener("click", async () => {
          try {
            const res = await api("/api/catalog", {
              method: "POST",
              body: JSON.stringify({
                action: "upsert",
                section: "roles",
                entry: {
                  id: r.id,
                  name: r.name,
                  provider: r.provider,
                  model: compat.recommendedModelId,
                  task: r.task || "",
                },
              }),
            });
            if (res.catalog) agentCatalog = res.catalog;
            populateAllCatalogControls();
            renderCatalogStudio();
            showToast(`อัปเดตบทบาท '${r.id}' เป็นโมเดล '${compat.recommendedModelId}' แล้ว`);
          } catch (err) {
            showToast(`อัปเดตบทบาทไม่สำเร็จ: ${err.message}`);
          }
        });
        acts.appendChild(useLatestBtn);
      }
      const editBtn = el("button", "btn btn-ghost btn-sm", "แก้ไข");
      editBtn.type = "button";
      editBtn.addEventListener("click", () => {
        document.getElementById("cat-role-id").value = r.id;
        document.getElementById("cat-role-name").value = r.name;
        document.getElementById("cat-role-provider").value = r.provider;
        syncRoleFormModelOptions(r.model, { autoPickOnChange: false });
        document.getElementById("cat-role-task").value = r.task || "";
      });
      const delBtn = el("button", "btn btn-ghost btn-sm", "ลบ");
      delBtn.type = "button";
      delBtn.addEventListener("click", () => deleteCatalogEntry("roles", r.id));
      acts.appendChild(editBtn);
      acts.appendChild(delBtn);
      card.appendChild(info);
      card.appendChild(acts);
      rolesBox.appendChild(card);
    });
  }

  const provBox = document.getElementById("catalog-providers-list");
  if (provBox) {
    provBox.replaceChildren();
    (agentCatalog.providers || []).forEach((p) => {
      const compatCount = getCompatibleModels(p.id).length;
      const card = el("div", "catalog-item-card");
      const info = el("div", "");
      info.appendChild(el("strong", "", `${p.name} (${p.id}) [${p.kind}]`));
      info.appendChild(el("div", "help-text", `Default Model: ${p.default_model} (${compatCount} compatible) · ${p.description || ""}`));
      const acts = el("div", "catalog-item-actions");
      const editBtn = el("button", "btn btn-ghost btn-sm", "แก้ไข");
      editBtn.type = "button";
      editBtn.addEventListener("click", () => {
        document.getElementById("cat-prov-id").value = p.id;
        document.getElementById("cat-prov-name").value = p.name;
        document.getElementById("cat-prov-kind").value = p.kind || "webui";
        syncProviderDefaultModelOptions(p.id, p.default_model || "gemini-3.8-flash");
        document.getElementById("cat-prov-desc").value = p.description || "";
      });
      const delBtn = el("button", "btn btn-ghost btn-sm", "ลบ");
      delBtn.type = "button";
      delBtn.addEventListener("click", () => deleteCatalogEntry("providers", p.id));
      acts.appendChild(editBtn);
      acts.appendChild(delBtn);
      card.appendChild(info);
      card.appendChild(acts);
      provBox.appendChild(card);
    });
  }

  renderModelsCatalog();
}

function renderModelsCatalog() {
  const modBox = document.getElementById("catalog-models-list");
  const pillsBox = document.getElementById("catalog-model-provider-pills");
  const countBadge = document.getElementById("catalog-model-count");
  if (!modBox) return;

  const allModels = Array.isArray(agentCatalog.models) ? agentCatalog.models : [];
  const providers = getCatalogProviders();
  const providerMetaById = Object.fromEntries(providers.map((p) => [String(p.id || "").toLowerCase(), p]));

  const countsByProv = {};
  allModels.forEach((m) => {
    const pid = String(m.provider || "custom").trim().toLowerCase();
    countsByProv[pid] = (countsByProv[pid] || 0) + 1;
  });

  if (pillsBox) {
    pillsBox.replaceChildren();
    const orderedPids = [
      ...providers.map((p) => String(p.id || "").toLowerCase()),
      ...Object.keys(countsByProv).filter((pid) => !providerMetaById[pid]),
    ];
    const pillSpecs = [
      { id: "all", label: `ทั้งหมด (${allModels.length})` },
      ...orderedPids
        .filter((pid) => (countsByProv[pid] || 0) > 0)
        .map((pid) => {
          const pName = providerMetaById[pid]?.name || pid;
          return { id: pid, label: `${pName.replace(/\s*\((?:WebUI|Local)\)\s*$/i, "")} (${countsByProv[pid]})` };
        }),
    ];
    pillSpecs.forEach((sp) => {
      const btn = el("button", `provider-filter-pill${modelsFilterProvider === sp.id ? " is-active" : ""}`, sp.label);
      btn.type = "button";
      btn.setAttribute("aria-pressed", modelsFilterProvider === sp.id ? "true" : "false");
      btn.addEventListener("click", () => {
        modelsFilterProvider = sp.id;
        modelsExpandOverride = null;
        renderModelsCatalog();
      });
      pillsBox.appendChild(btn);
    });
  }

  const q = String(modelsFilterSearch || "").trim().toLowerCase();
  const srcFilter = String(modelsFilterSource || "all").trim().toLowerCase();
  const filtered = allModels.filter((m) => {
    const pLow = String(m.provider || "custom").trim().toLowerCase();
    const compatList = Array.isArray(m.compatible_providers) && m.compatible_providers.length
      ? m.compatible_providers.map((c) => String(c || "").trim().toLowerCase())
      : [pLow];
    if (modelsFilterProvider !== "all" && pLow !== modelsFilterProvider && !compatList.includes(modelsFilterProvider)) {
      return false;
    }
    const mSrc = String(m.source || "catalog").trim().toLowerCase();
    if (srcFilter !== "all" && mSrc !== srcFilter) {
      return false;
    }
    if (q) {
      const hay = `${m.id || ""} ${m.name || ""} ${pLow} ${compatList.join(" ")}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  if (countBadge) {
    countBadge.textContent = filtered.length === allModels.length
      ? `${allModels.length} models`
      : `แสดง ${filtered.length} / ${allModels.length} models`;
  }

  modBox.replaceChildren();
  if (!filtered.length) {
    modBox.appendChild(el("div", "empty-hint", "ไม่พบโมเดลที่ตรงกับตัวกรองปัจจุบัน ลองล้างคำค้นหาหรือเลือก \"ทั้งหมด\""));
    return;
  }

  const groupsMap = new Map();
  filtered.forEach((m) => {
    const pLow = String(m.provider || "custom").trim().toLowerCase();
    if (!groupsMap.has(pLow)) groupsMap.set(pLow, []);
    groupsMap.get(pLow).push(m);
  });

  const orderedGroupKeys = [
    ...providers.map((p) => String(p.id || "").toLowerCase()).filter((pid) => groupsMap.has(pid)),
    ...Array.from(groupsMap.keys()).filter((pid) => !providerMetaById[pid]),
  ];

  const isFilteredView = modelsFilterProvider !== "all" || Boolean(q) || srcFilter !== "all";

  orderedGroupKeys.forEach((pid) => {
    const items = groupsMap.get(pid) || [];
    const pMeta = providerMetaById[pid];
    const pTitle = pMeta ? `${pMeta.name} (${pid})` : pid;
    const pKind = pMeta?.kind || "custom";
    const defaultId = String(pMeta?.default_model || "").trim();

    const details = document.createElement("details");
    details.className = "model-provider-group";
    if (modelsExpandOverride === "expand") {
      details.open = true;
    } else if (modelsExpandOverride === "collapse") {
      details.open = false;
    } else {
      details.open = isFilteredView || items.length <= 12;
    }

    const summary = document.createElement("summary");
    summary.className = "model-group-summary";
    const titleSpan = el("span", "model-group-title");
    titleSpan.appendChild(el("strong", "", pTitle));
    titleSpan.appendChild(el("span", "model-meta-pill", pKind.toUpperCase()));
    if (defaultId) {
      titleSpan.appendChild(el("span", "model-meta-pill is-default", `Default: ${defaultId}`));
    }
    summary.appendChild(titleSpan);
    summary.appendChild(el("span", "pill-tag", `${items.length} โมเดล`));
    details.appendChild(summary);

    const grid = el("div", "model-group-grid");
    items.forEach((m) => {
      const card = el("div", "model-compact-card");
      const head = el("div", "model-card-head");

      const titleWrap = el("div", "model-card-title-wrap");
      titleWrap.appendChild(el("span", "model-card-name", m.name || m.id));
      if (String(m.name || "").trim().toLowerCase() !== String(m.id || "").trim().toLowerCase()) {
        titleWrap.appendChild(el("code", "model-card-id-code", m.id));
      }

      const acts = el("div", "catalog-item-actions");
      const editBtn = el("button", "btn btn-ghost btn-sm", "แก้ไข");
      editBtn.type = "button";
      editBtn.addEventListener("click", () => {
        const formDrawer = document.getElementById("catalog-model-form-details");
        if (formDrawer) formDrawer.open = true;
        document.getElementById("cat-model-id").value = m.id;
        document.getElementById("cat-model-name").value = m.name;
        document.getElementById("cat-model-provider").value = m.provider;
        document.getElementById("cat-model-tier").value = m.tier || "custom";
        const compatEl = document.getElementById("cat-model-compat");
        if (compatEl) {
          compatEl.value = Array.isArray(m.compatible_providers) ? m.compatible_providers.join(", ") : m.provider;
        }
        if (formDrawer && typeof formDrawer.scrollIntoView === "function") {
          formDrawer.scrollIntoView({ behavior: "smooth", block: "nearest" });
        }
      });
      const delBtn = el("button", "btn btn-ghost btn-sm", "ลบ");
      delBtn.type = "button";
      delBtn.addEventListener("click", () => deleteCatalogEntry("models", m.id));
      acts.appendChild(editBtn);
      acts.appendChild(delBtn);

      head.appendChild(titleWrap);
      head.appendChild(acts);
      card.appendChild(head);

      const badges = el("div", "model-card-badges");
      const srcLow = String(m.source || "catalog").toLowerCase();
      const srcCls = srcLow === "live_cli" || srcLow === "live_cdp" ? " is-live" : "";
      badges.appendChild(el("span", `model-meta-pill${srcCls}`, formatModelSourceTag(m)));
      if (defaultId && m.id === defaultId) {
        badges.appendChild(el("span", "model-meta-pill is-default", "Default"));
      }
      if (m.allow_worker === false) {
        badges.appendChild(el("span", "model-meta-pill is-review-only", "Review & Merge Only"));
      }
      const extraCompat = Array.isArray(m.compatible_providers)
        ? m.compatible_providers.filter((cp) => String(cp || "").toLowerCase() !== pid)
        : [];
      if (extraCompat.length > 0) {
        badges.appendChild(el("span", "model-meta-pill", `+${extraCompat.join(", ")}`));
      }
      card.appendChild(badges);
      grid.appendChild(card);
    });

    details.appendChild(grid);
    modBox.appendChild(details);
  });
}

async function deleteCatalogEntry(section, id) {
  try {
    const res = await api(`/api/catalog/${encodeURIComponent(section)}/${encodeURIComponent(id)}`, {
      method: "DELETE",
    });
    if (res.catalog) agentCatalog = res.catalog;
    populateAllCatalogControls();
    renderRosterList("dynamic-roster-list", draftRoster, true);
    renderCatalogStudio();
    showToast(`ลบรายการ '${id}' เรียบร้อยแล้ว`);
  } catch (err) {
    showToast(`ลบไม่สำเร็จ: ${err.message}`);
  }
}

async function loadWorkspaceContext(preselectFiles = null) {
  const gitEl = document.getElementById("workspace-git-preview");
  const filesBox = document.getElementById("workspace-files-checklist");
  const pill = document.getElementById("workspace-ctx-pill");
  try {
    const data = await api("/api/workspace/context?tree=1&git=1");
    workspaceContextCache = data;
    if (gitEl) {
      gitEl.textContent = data.git_summary || "Git info unavailable (non-git workspace).";
    }
    if (filesBox) {
      const checkedSet = new Set(
        preselectFiles ||
          Array.from(filesBox.querySelectorAll("input.ws-file-chk:checked")).map((c) => c.value)
      );
      filesBox.replaceChildren();
      const files = data.available_files || [];
      if (!files.length) {
        filesBox.appendChild(el("span", "empty-hint", "ไม่พบไฟล์ที่เข้าถึงได้ในโฟลเดอร์ทำงานปัจจุบัน"));
      } else {
        files.forEach((f) => {
          const lbl = document.createElement("label");
          lbl.className = "file-check-item";
          lbl.title = f;
          const chk = document.createElement("input");
          chk.type = "checkbox";
          chk.className = "ws-file-chk";
          chk.value = f;
          chk.checked = checkedSet.has(f);
          chk.addEventListener("change", updateContextPill);
          lbl.appendChild(chk);
          lbl.appendChild(document.createTextNode(f));
          filesBox.appendChild(lbl);
        });
      }
    }
    if (pill) pill.textContent = `${(data.available_files || []).length} files indexed`;
    updateContextPill();
  } catch (err) {
    if (gitEl) gitEl.textContent = `Workspace context warning: ${err.message}`;
  }
}

function updateContextPill() {
  const pill = document.getElementById("workspace-ctx-pill");
  if (!pill) return;
  const count = document.querySelectorAll("input.ws-file-chk:checked").length;
  const t = document.getElementById("attach-tree-chk")?.checked;
  const g = document.getElementById("attach-git-chk")?.checked;
  const parts = [];
  if (t) parts.push("Tree");
  if (g) parts.push("Git");
  if (count > 0) parts.push(`${count} file(s)`);
  pill.textContent = parts.length ? parts.join(" + ") : "None attached";
}

function refreshSourceJobSelect() {
  const sel = document.getElementById("continue-source-job");
  if (!sel) return;
  const prev = sel.value;
  sel.replaceChildren();
  const placeholder = document.createElement("option");
  placeholder.value = "";
  placeholder.textContent = "-- เลือกงานเดิม (Supervisor CLI หรือ Brainstorm) --";
  sel.appendChild(placeholder);

  supervisorJobsCache.forEach((j) => {
    const opt = document.createElement("option");
    opt.value = j.job_id;
    opt.dataset.sourceType = "supervisor";
    const g = (j.goal || "").replace(/\s+/g, " ").slice(0, 48);
    opt.textContent = `[Supervisor] ${j.job_id} · ${g || j.current_state}`;
    sel.appendChild(opt);
  });

  relayJobsCache.forEach((j) => {
    const opt = document.createElement("option");
    opt.value = j.job_id;
    opt.dataset.sourceType = "relay";
    opt.textContent = `[Brainstorm R${j.round || 1}] ${j.case_id} (${j.job_id.slice(0, 8)})`;
    sel.appendChild(opt);
  });

  if (prev) sel.value = prev;
}

async function prefillContinueFromJob(sourceJobId, sourceType = null) {
  if (!sourceJobId) return;
  switchTab("relay");
  const modeSel = document.getElementById("workflow-mode-select");
  const srcSel = document.getElementById("continue-source-job");
  const loadBtn = document.getElementById("load-source-job-btn");
  if (modeSel) modeSel.value = "continue";
  if (srcSel) {
    srcSel.disabled = false;
    srcSel.value = sourceJobId;
  }
  if (loadBtn) loadBtn.disabled = false;
  syncWorkflowModeUI();

  const resolvedType =
    sourceType ||
    srcSel?.selectedOptions?.[0]?.dataset?.sourceType ||
    (relayJobsCache.some((j) => j.job_id === sourceJobId) ? "relay" : "supervisor");

  try {
    if (resolvedType === "relay") {
      const job = await api(`/api/jobs/${encodeURIComponent(sourceJobId)}`);
      const nextR = Number(job.round || 1) + 1;
      document.getElementById("case-id").value = `${job.case_id}-R${nextR}`.slice(0, 96);
      document.getElementById("scenario").value = `ต่อยอดจาก ${job.case_id} (Round ${job.round || 1}): วิเคราะห์จุดอ่อน ปรับปรุงข้อเสนอ และสรุปแนวทางลงมือทำใน Round ${nextR}`;
      if (Array.isArray(job.participants) && job.participants.length) {
        draftRoster = job.participants.map((p) => ({ ...p }));
        renderRosterList("dynamic-roster-list", draftRoster, true);
      }
      showToast(`ดึงข้อมูลจากงาน Brainstorm '${job.case_id}' เพื่อเปิด Round ${nextR} แล้ว`);
    } else {
      const sup = await api(`/api/supervisor/jobs/${encodeURIComponent(sourceJobId)}`);
      document.getElementById("case-id").value = `${sourceJobId}-CONT`.slice(0, 96);
      const chFiles = sup.latest_evidence?.gate?.changed_files || sup.latest_evidence?.worker_result?.claimed_changed_files || [];
      const goalTxt = sup.goal || sup.contract?.goal || sourceJobId;
      document.getElementById("scenario").value = `พัฒนาต่อยอด / Review งาน Supervisor '${sourceJobId}'\nโจทย์เดิม: ${goalTxt}\nเป้าหมายรอบนี้: ตรวจสอบผลลัพธ์ ปรับปรุงส่วนที่ยังค้าง และวางแผนขั้นถัดไป`;
      const ctxDetails = document.getElementById("workspace-context-details");
      if (ctxDetails) ctxDetails.open = true;
      await loadWorkspaceContext(chFiles);
      showToast(`ดึงบริบทจากงาน Supervisor '${sourceJobId}' เรียบร้อยแล้ว`);
    }
    document.getElementById("create-job-form")?.scrollIntoView({ behavior: "smooth", block: "start" });
  } catch (err) {
    showToast(`โหลดข้อมูลงานเดิมไม่สำเร็จ: ${err.message}`);
  }
}

function syncWorkflowModeUI() {
  const modeSel = document.getElementById("workflow-mode-select");
  const srcSel = document.getElementById("continue-source-job");
  const loadBtn = document.getElementById("load-source-job-btn");
  const submitBtn = document.getElementById("dispatch-submit-btn");
  const isCont = modeSel?.value === "continue";
  if (srcSel) srcSel.disabled = !isCont;
  if (loadBtn) loadBtn.disabled = !isCont;
  if (submitBtn) {
    submitBtn.textContent = isCont
      ? "🔄 Dispatch Continue / Next Round Packets ↗"
      : "Dispatch Brainstorm / Job Packets ↗";
  }
}

async function loadRecentJobs() {
  const container = document.getElementById("recent-jobs");
  try {
    const data = await api("/api/jobs?limit=25");
    const jobs = data.jobs || [];
    relayJobsCache = jobs;
    refreshSourceJobSelect();

    if (jobs.length === 0) {
      container.innerHTML = '<span class="empty-hint">No jobs created yet</span>';
      return;
    }
    container.innerHTML = "";
    jobs.forEach((j) => {
      const item = document.createElement("div");
      item.className = "recent-item";
      const roundNum = Number(j.round);
      const roundBadge = Number.isFinite(roundNum) && roundNum > 1 ? ` · R${roundNum}` : "";
      const partCount = Number.isFinite(Number(j.role_count))
        ? Number(j.role_count)
        : (Number.isFinite(Number(j.participant_count)) ? Number(j.participant_count) : 3);
      const ctxLabel = j.parent_project
        ? `${j.parent_project} / ${j.relative_workdir || "."}`
        : (j.relative_workdir || ".");
      item.innerHTML = `
        <div class="recent-item-title">${escapeHtml(j.case_id)}${escapeHtml(roundBadge)}</div>
        <div class="recent-item-ctx" title="${escapeHtml(j.working_directory || ctxLabel)}">${escapeHtml(ctxLabel)}</div>
        <div class="recent-item-meta">
          <span>${escapeHtml((j.job_id || "").slice(0, 8))}... (${partCount} roles)</span>
          <span>${escapeHtml(j.status)}</span>
        </div>
      `;
      item.addEventListener("click", () => {
        switchTab("relay");
        loadJob(j.job_id);
      });
      container.appendChild(item);
    });
  } catch (err) {
    container.innerHTML = `<span class="empty-hint">Failed to load jobs: ${escapeHtml(err.message)}</span>`;
  }
}

async function loadJob(jobId) {
  try {
    const job = await api(`/api/jobs/${jobId}`);
    currentJob = job;
    renderJob(job);
  } catch (err) {
    showToast(`Error loading job: ${err.message}`);
  }
}

function renderJob(job) {
  const panel = document.getElementById("active-job-panel");
  panel.classList.remove("hidden");

  document.getElementById("active-job-title").textContent = `Case: ${job.case_id}`;
  document.getElementById("active-job-id").textContent = job.job_id;

  const roundEl = document.getElementById("active-job-round");
  if (roundEl) roundEl.textContent = `Round ${job.round || 1}`;
  const parentEl = document.getElementById("active-job-parent");
  if (parentEl) {
    if (job.parent_job_id) {
      parentEl.textContent = `From: ${job.parent_job_id}`;
      parentEl.classList.remove("hidden");
    } else {
      parentEl.classList.add("hidden");
    }
  }

  const activeModelEl = document.getElementById("active-job-model");
  if (activeModelEl) {
    const modelId = job.model || "gemini-3.8-flash";
    const meta = modelMetaFor(modelId);
    activeModelEl.textContent = `${modelId} [${meta.label}]`;
    activeModelEl.className = `badge model-badge ${meta.cls}`;
  }

  renderActiveJobContextBar(job);

  const statusEl = document.getElementById("active-job-status");
  statusEl.textContent = job.status;
  statusEl.className = "status-tag " + (String(job.status || "").toLowerCase().includes("ready") ? "completed" : "pending");

  const goalBanner = document.getElementById("active-job-goal-banner");
  if (goalBanner) {
    goalBanner.classList.remove("hidden");
    goalBanner.replaceChildren();
    goalBanner.appendChild(el("strong", "", "🎯 โจทย์งาน (Goal): "));
    goalBanner.appendChild(document.createTextNode(job.scenario || "(No scenario)"));
    const ctxFiles = job.existing_context?.attached_files || [];
    if (ctxFiles.length) {
      const fRow = el("div", "sup-files-pills");
      ctxFiles.forEach((f) => fRow.appendChild(el("span", "file-pill", `📄 ${f.path}`)));
      goalBanner.appendChild(fRow);
    }
  }

  const slots = job.slots || {};
  const packets = job.packets || {};
  const slotKeys = Object.keys(slots).length ? Object.keys(slots) : Object.keys(packets);
  const roleKeys = slotKeys.length ? slotKeys : ["B", "C", "D"];

  // Prepare live editor roster draft for this job
  activeRosterDraft = roleKeys.map((cid) => {
    const sl = slots[cid] || {};
    const pkt = packets[cid] || {};
    return {
      context_id: cid,
      role: sl.role || pkt.role || cid,
      provider: sl.provider || pkt.provider || "chatgpt",
      model: sl.model || pkt.model || job.model || "gemini-3.8-flash",
      task: sl.task || pkt.task || "",
    };
  });
  renderRosterList("active-roster-editor", activeRosterDraft, false);

  const cardsGrid = document.getElementById("worker-cards-grid") || document.querySelector(".worker-cards-grid");
  if (cardsGrid) {
    cardsGrid.replaceChildren();
    const roleColors = ["role-b", "role-c", "role-d"];
    roleKeys.forEach((cid, idx) => {
      const slot = slots[cid] || {};
      const pkt = packets[cid] || {};
      const card = el("article", "worker-card");
      card.dataset.role = cid;

      const cardTop = el("div", "card-top");
      const ident = el("div", "role-identity");
      const badge = el("span", `role-badge ${roleColors[idx % roleColors.length]}`, cid);
      const identTxt = el("div", "");
      identTxt.appendChild(el("h3", "", slot.role || pkt.role || cid));
      const provStr = String(slot.provider || pkt.provider || "WebUI").toUpperCase();
      const modStr = slot.model || pkt.model || job.model || "gemini-3.8-flash";
      identTxt.appendChild(el("span", "role-sub", `${provStr} · ${modStr}`));
      ident.appendChild(badge);
      ident.appendChild(identTxt);

      const st = slot.status || "pending";
      const stTag = el("span", `status-tag ${st.toLowerCase()}`, st);
      cardTop.appendChild(ident);
      cardTop.appendChild(stTag);
      card.appendChild(cardTop);

      card.appendChild(el("p", "role-desc", slot.task || pkt.task || "Review scenario and provide evidence."));

      const copyBtn = el("button", "btn btn-copy copy-prompt-btn", `📋 1-Click Copy Prompt (${cid})`);
      copyBtn.type = "button";
      copyBtn.addEventListener("click", () => handleCopyPrompt(cid));
      card.appendChild(copyBtn);

      if (slot.result) {
        const resBox = el("div", "submitted-finding-box");
        resBox.appendChild(el("h4", "", "✓ คำตอบที่บันทึกแล้ว (Readable Summary)"));
        resBox.appendChild(el("div", "", slot.result.finding || ""));
        const evList = Array.isArray(slot.result.evidence) ? slot.result.evidence : [];
        if (evList.length) {
          const ul = document.createElement("ul");
          evList.slice(0, 4).forEach((e) => ul.appendChild(el("li", "", e)));
          resBox.appendChild(ul);
        }
        card.appendChild(resBox);
      }

      const pasteZone = el("div", "paste-zone");
      const lbl = el("label", "", "วางคำตอบจาก AI (รองรับทั้งข้อความ Markdown ภาษาคน หรือ JSON):");
      lbl.htmlFor = `reply-text-${cid}`;
      const ta = document.createElement("textarea");
      ta.id = `reply-text-${cid}`;
      ta.rows = 4;
      ta.placeholder = `วางคำตอบภาษาคน / Markdown หรือ JSON สำหรับบทบาท ${cid} ได้เลย...`;
      const subBtn = el("button", "btn btn-submit submit-reply-btn", `บันทึกคำตอบ ${cid} →`);
      subBtn.type = "button";
      subBtn.addEventListener("click", () => handleSubmitReply(cid));
      pasteZone.appendChild(lbl);
      pasteZone.appendChild(ta);
      pasteZone.appendChild(subBtn);
      card.appendChild(pasteZone);

      const noteEl = el("div", "reply-note");
      noteEl.id = `reply-note-${cid}`;
      if (slot.error) {
        const errSpan = el("span", "", `✗ ${slot.error}`);
        errSpan.style.color = "#f85149";
        noteEl.appendChild(errSpan);
      }
      card.appendChild(noteEl);
      cardsGrid.appendChild(card);
    });
  }

  // Human Synthesis & Bundle Export
  const humanSynBox = document.getElementById("human-synthesis-cards");
  const copySynPromptBtn = document.getElementById("copy-synthesis-prompt-btn");
  const copyBundleBtn = document.getElementById("copy-bundle-btn");
  const downloadBundleBtn = document.getElementById("download-bundle-btn");
  const bundlePreview = document.getElementById("bundle-preview");

  const completedRoles = roleKeys.filter((r) => slots[r]?.status === "completed");
  if (humanSynBox) {
    humanSynBox.replaceChildren();
    if (completedRoles.length === 0) {
      humanSynBox.appendChild(el("span", "empty-hint", "ส่งคำตอบจากทีม AI อย่างน้อย 1 บทบาท เพื่อแสดงการเปรียบเทียบผลลัพธ์และข้อจำกัดแบบอ่านง่ายที่นี่"));
    } else {
      completedRoles.forEach((cid) => {
        const sl = slots[cid];
        const synCard = el("div", "synthesis-role-card");
        const head = el("div", "synthesis-role-card-head");
        head.appendChild(el("strong", "", `[${cid}] ${sl.role}`));
        head.appendChild(el("span", "pill-tag green", `${sl.provider} · ${sl.model}`));
        synCard.appendChild(head);
        synCard.appendChild(el("p", "", sl.result?.finding || ""));
        const lims = Array.isArray(sl.result?.limitations) ? sl.result.limitations : [];
        if (lims.length) {
          synCard.appendChild(el("div", "help-text", `⚠ ข้อจำกัด: ${lims.join(" | ")}`));
        }
        humanSynBox.appendChild(synCard);
      });
    }
  }

  if (copySynPromptBtn) {
    copySynPromptBtn.disabled = !job.synthesis_prompt || completedRoles.length === 0;
  }

  const allCompleted = roleKeys.length > 0 && roleKeys.every((r) => slots[r]?.status === "completed");
  if (allCompleted) {
    const verifiedResults = {};
    roleKeys.forEach((r) => {
      verifiedResults[r] = slots[r]?.result;
    });
    const bundleData = {
      case_id: job.case_id,
      job_id: job.job_id,
      round: job.round || 1,
      parent_job_id: job.parent_job_id || null,
      created_utc: job.created_utc,
      status: "READY_FOR_A_REVIEW",
      verified_results: verifiedResults,
    };
    bundlePreview.textContent = JSON.stringify(bundleData, null, 2);
    copyBundleBtn.disabled = false;
    downloadBundleBtn.disabled = false;
  } else {
    bundlePreview.textContent = `Missing replies: ${(job.missing || []).join(", ") || "None"}. Status: ${job.status}`;
    copyBundleBtn.disabled = true;
    downloadBundleBtn.disabled = true;
  }
}

async function handleCreateJob(ev) {
  ev.preventDefault();
  const mode = document.getElementById("workflow-mode-select")?.value || "new";
  const sourceJobId = document.getElementById("continue-source-job")?.value || "";
  const caseId = document.getElementById("case-id").value.trim();
  const ttl = Number(document.getElementById("ttl").value);
  const scenario = document.getElementById("scenario").value.trim();
  const modelSelect = document.getElementById("model-tier");
  const model = modelSelect ? modelSelect.value : "gemini-3.8-flash";
  const responseMode = document.getElementById("response-mode")?.value || "human_markdown";

  const attachTree = Boolean(document.getElementById("attach-tree-chk")?.checked);
  const attachGit = Boolean(document.getElementById("attach-git-chk")?.checked);
  const attachFiles = Array.from(document.querySelectorAll("input.ws-file-chk:checked")).map((c) => c.value);

  const participants = draftRoster.map((p, i) => ({
    context_id: String(p.context_id || `R${i + 1}`).trim(),
    role: String(p.role || `Role ${i + 1}`).trim(),
    provider: String(p.provider || "chatgpt").trim(),
    model: String(p.model || model).trim(),
    task: String(p.task || "").trim(),
  }));

  const providerMap = {
    B: document.getElementById("provider-b")?.value || "claude",
    C: document.getElementById("provider-c")?.value || "chatgpt",
    D: document.getElementById("provider-d")?.value || "gemini",
  };

  try {
    let newJob;
    if (mode === "continue" && sourceJobId) {
      newJob = await api(`/api/jobs/${encodeURIComponent(sourceJobId)}/continue`, {
        method: "POST",
        body: JSON.stringify({
          new_case_id: caseId,
          follow_up_goal: scenario,
          ttl,
          model,
          participants,
          response_mode: responseMode,
          attach_tree: attachTree,
          attach_git: attachGit,
          attach_files: attachFiles,
        }),
      });
    } else {
      newJob = await api("/api/jobs", {
        method: "POST",
        body: JSON.stringify({
          case_id: caseId,
          scenario,
          ttl,
          model,
          provider_map: providerMap,
          participants,
          response_mode: responseMode,
          attach_tree: attachTree,
          attach_git: attachGit,
          attach_files: attachFiles,
        }),
      });
    }
    showToast(`สร้างใบสั่งงาน '${newJob.case_id}' (${(newJob.participants || []).length} Roles) เรียบร้อย!`);
    currentJob = newJob;
    renderJob(newJob);
    loadRecentJobs();
    document.getElementById("active-job-panel")?.scrollIntoView({ behavior: "smooth", block: "start" });
  } catch (err) {
    showToast(`Failed to create job: ${err.message}`);
  }
}

async function handleSaveActiveParticipants() {
  if (!currentJob) {
    showToast("No active job selected");
    return;
  }
  try {
    const updated = await api(`/api/jobs/${encodeURIComponent(currentJob.job_id)}/participants`, {
      method: "POST",
      body: JSON.stringify({ participants: activeRosterDraft }),
    });
    currentJob = updated;
    renderJob(updated);
    showToast("อัปเดตบทบาทและโมเดลในงานนี้เรียบร้อยแล้ว!");
  } catch (err) {
    showToast(`อัปเดต Roster ไม่สำเร็จ: ${err.message}`);
  }
}

async function handleCopyPrompt(role) {
  if (!currentJob || !currentJob.prompts || !currentJob.prompts[role]) {
    showToast("No prompt available to copy");
    return;
  }
  const promptText = currentJob.prompts[role];
  try {
    await navigator.clipboard.writeText(promptText);
    showToast(`คัดลอก Prompt บทบาท ${role} ลง Clipboard แล้ว!`);
  } catch (_) {
    showToast("Clipboard write permission blocked");
  }
}

async function handleSubmitReply(role) {
  if (!currentJob) {
    showToast("No active job");
    return;
  }
  const txtArea = document.getElementById(`reply-text-${role}`);
  const rawText = (txtArea?.value || "").trim();
  if (!rawText) {
    showToast(`กรุณาวางคำตอบสำหรับบทบาท ${role}`);
    return;
  }

  let bodyObj = null;
  const cleaned = rawText.replace(/^```json\s*/i, "").replace(/\s*```$/, "").trim();
  if (cleaned.startsWith("{") && cleaned.endsWith("}")) {
    try {
      const parsed = JSON.parse(cleaned);
      if (parsed && typeof parsed === "object" && parsed.protocol && parsed.packet_sha256) {
        bodyObj = { response: parsed, allow_overwrite: true };
      }
    } catch (_) {
      // Treat as flexible human/Markdown reply below
    }
  }
  if (!bodyObj) {
    bodyObj = {
      context_id: role,
      raw_text: rawText,
      flexible: true,
      allow_overwrite: true,
    };
  }

  try {
    await api(`/api/jobs/${currentJob.job_id}/submit`, {
      method: "POST",
      body: JSON.stringify(bodyObj),
    });
    showToast(`บันทึกคำตอบบทบาท ${role} เรียบร้อย!`);
    txtArea.value = "";
    loadJob(currentJob.job_id);
    loadRecentJobs();
  } catch (err) {
    showToast(`Validation rejected: ${err.message}`);
  }
}

async function loadRegistry() {
  const container = document.getElementById("registry-items");
  try {
    const data = await api("/api/registry");
    const items = data.items || [];
    if (items.length === 0) {
      container.innerHTML = '<span class="empty-hint">No registry references saved yet</span>';
      return;
    }
    container.innerHTML = "";
    items.forEach((item) => {
      const card = document.createElement("div");
      card.className = "registry-card";
      card.innerHTML = `
        <div class="reg-card-top">
          <span class="reg-title">[${escapeHtml(item.kind.toUpperCase())}] ${escapeHtml(item.title)} (${escapeHtml(item.id)})</span>
          <span class="reg-hash">sha256:${escapeHtml((item.sha256 || "").slice(0, 12))}...</span>
        </div>
        <div class="reg-content">${escapeHtml(item.content)}</div>
      `;
      container.appendChild(card);
    });
  } catch (err) {
    container.innerHTML = `<span class="empty-hint">Failed to load registry: ${escapeHtml(err.message)}</span>`;
  }
}

async function handleAddAsset(ev) {
  ev.preventDefault();
  const kind = document.getElementById("asset-kind").value;
  const id = document.getElementById("asset-id").value.trim();
  const title = document.getElementById("asset-title").value.trim();
  const project = document.getElementById("asset-scope").value.trim();
  const content = document.getElementById("asset-content").value.trim();

  try {
    await api("/api/registry", {
      method: "POST",
      body: JSON.stringify({
        kind,
        id,
        title,
        project,
        content,
        roles: ["B", "C", "D"],
        version: "1.0",
      }),
    });
    showToast(`Asset '${id}' saved to registry!`);
    document.getElementById("add-asset-form").reset();
    loadRegistry();
  } catch (err) {
    showToast(`Failed to save asset: ${err.message}`);
  }
}

// --- MCP Integrations Tab ---
function parseArgsString(raw) {
  const trimmed = (raw || "").trim();
  if (!trimmed) return [];
  if (trimmed.startsWith("[")) {
    try {
      const arr = JSON.parse(trimmed);
      if (Array.isArray(arr)) return arr.map(String);
    } catch (_) {}
  }
  return trimmed.split(/\s+/).filter(Boolean);
}

async function loadExternalMcps() {
  const container = document.getElementById("external-mcp-list");
  if (!container) return;
  try {
    const data = await api("/api/mcp/external");
    const servers = data.servers || [];
    if (servers.length === 0) {
      container.innerHTML = '<span class="empty-hint">No external MCP servers registered yet. Click "Load Filesystem Example" or "Load Cross-Context Example" above to prefill a standard MCP server.</span>';
      return;
    }
    container.innerHTML = "";
    servers.forEach((srv) => {
      const card = document.createElement("div");
      card.className = "registry-card";
      const cmdLine = [srv.command, ...(srv.args || [])].join(" ");
      card.innerHTML = `
        <div class="reg-card-top">
          <div>
            <span class="reg-title">${escapeHtml(srv.name)}</span>
            <span class="status-tag ${srv.enabled ? "completed" : "expired"}">${srv.enabled ? "ENABLED" : "DISABLED"}</span>
          </div>
          <div class="mcp-card-actions">
            <button type="button" class="btn btn-ghost btn-sm probe-mcp-btn" data-name="${escapeHtml(srv.name)}">🔍 Probe</button>
            <button type="button" class="btn btn-sm btn-danger-ghost remove-mcp-btn" data-name="${escapeHtml(srv.name)}">✕ Remove</button>
          </div>
        </div>
        <div class="reg-content">${escapeHtml(cmdLine)}${srv.description ? "\n" + escapeHtml(srv.description) : ""}</div>
      `;
      container.appendChild(card);
    });

    container.querySelectorAll(".probe-mcp-btn").forEach((btn) => {
      btn.addEventListener("click", () => probeExternalMcpByName(btn.dataset.name));
    });
    container.querySelectorAll(".remove-mcp-btn").forEach((btn) => {
      btn.addEventListener("click", () => removeExternalMcp(btn.dataset.name));
    });
  } catch (err) {
    container.innerHTML = `<span class="empty-hint">Failed to load external MCPs: ${escapeHtml(err.message)}</span>`;
  }
}

async function handleRegisterMcp(ev) {
  ev.preventDefault();
  const name = document.getElementById("mcp-server-name").value.trim();
  const command = document.getElementById("mcp-server-command").value.trim();
  const argsRaw = document.getElementById("mcp-server-args").value;
  const description = document.getElementById("mcp-server-desc").value.trim();
  const enabled = document.getElementById("mcp-server-enabled").value === "true";

  let args;
  try {
    args = parseArgsString(argsRaw);
  } catch (err) {
    showToast(`Invalid args format: ${err.message}`);
    return;
  }

  try {
    await api("/api/mcp/external", {
      method: "POST",
      body: JSON.stringify({ name, command, args, description, enabled }),
    });
    showToast(`External MCP '${name}' saved to external.json!`);
    loadExternalMcps();
  } catch (err) {
    showToast(`Failed to register MCP: ${err.message}`);
  }
}

async function probeExternalMcpByName(name) {
  const out = document.getElementById("mcp-probe-output");
  if (out) out.textContent = `Probing '${name}'...`;
  try {
    const res = await api("/api/mcp/external/probe", {
      method: "POST",
      body: JSON.stringify({ name, live_handshake: false }),
    });
    if (out) out.textContent = JSON.stringify(res.probe, null, 2);
    showToast(`Probe complete for '${name}' (available=${res.probe?.available})`);
  } catch (err) {
    if (out) out.textContent = `Probe failed: ${err.message}`;
    showToast(`Probe error: ${err.message}`);
  }
}

async function removeExternalMcp(name) {
  try {
    await api("/api/mcp/external/delete", {
      method: "POST",
      body: JSON.stringify({ name }),
    });
    showToast(`Removed external MCP '${name}'`);
    loadExternalMcps();
  } catch (err) {
    showToast(`Failed to remove MCP: ${err.message}`);
  }
}

// --- Settings Tab ---
function syncPolicyRoleLock() {
  const roleSelect = document.getElementById("settings-user-role");
  const badge = document.getElementById("policy-role-lock-badge");
  const isReviewer = roleSelect && roleSelect.value === "reviewer";

  ["settings-default-worker-model", "settings-allow-argon-override", "settings-policy-notes"].forEach((id) => {
    const el = document.getElementById(id);
    if (el) el.disabled = !isReviewer;
  });

  if (badge) {
    badge.textContent = isReviewer ? "UNLOCKED (REVIEWER)" : "LOCKED (REQUIRES REVIEWER ROLE)";
    badge.className = `status-tag ${isReviewer ? "completed" : "blocked"}`;
  }
}

async function loadSettings() {
  try {
    const data = await api("/api/settings");
    renderWorkingDirectory(data);
    const workdirInput = document.getElementById("settings-workdir-input");
    const extJsonEl = document.getElementById("settings-external-mcp-json");
    const defModelEl = document.getElementById("settings-default-worker-model");
    const argonEl = document.getElementById("settings-allow-argon-override");
    const notesEl = document.getElementById("settings-policy-notes");

    if (workdirInput) workdirInput.value = data.working_directory || "";
    if (extJsonEl) extJsonEl.value = JSON.stringify(data.external_mcp_servers || {}, null, 2);
    const policy = data.model_policy_overrides || {};
    if (defModelEl && policy.default_worker_model) defModelEl.value = policy.default_worker_model;
    if (argonEl) argonEl.value = String(Boolean(policy.allow_argon_worker_override));
    if (notesEl) notesEl.value = policy.notes || "";
    syncPolicyRoleLock();
  } catch (err) {
    showToast(`Failed to load settings: ${err.message}`);
  }
}

async function handleSaveSettings(ev) {
  ev.preventDefault();
  const role = document.getElementById("settings-user-role")?.value || "operator";
  const workdir = document.getElementById("settings-workdir-input").value.trim();
  const extRaw = document.getElementById("settings-external-mcp-json").value.trim();
  const banner = document.getElementById("settings-status-banner");

  let externalServers = {};
  if (extRaw) {
    try {
      externalServers = JSON.parse(extRaw);
    } catch (err) {
      showToast(`Invalid External MCP JSON: ${err.message}`);
      return;
    }
  }

  const payload = {
    working_directory: workdir,
    external_mcp_servers: externalServers,
    user_role: role,
  };

  if (role === "reviewer") {
    payload.model_policy_overrides = {
      default_worker_model: document.getElementById("settings-default-worker-model").value,
      allow_argon_worker_override: document.getElementById("settings-allow-argon-override").value === "true",
      notes: document.getElementById("settings-policy-notes").value.trim(),
    };
  }

  try {
    const updated = await api("/api/settings", {
      method: "POST",
      headers: { "X-Orchestra-Role": role },
      body: JSON.stringify(payload),
    });
    renderWorkingDirectory(updated);
    loadWorkspaceContext();
    if (banner) banner.textContent = `✓ Saved settings to SQLite DB at ${updated.updated_at_utc}`;
    showToast("Settings saved to DB!");
  } catch (err) {
    if (banner) banner.textContent = `✗ Rejected: ${err.message}`;
    showToast(`Settings error: ${err.message}`);
  }
}

// --- Supervisor CLI Jobs (Orchestra SQLite) ---
let selectedSupervisorJobId = null;
let lastRenderedState = null;
let lastRenderedUpdated = null;
let supervisorPollingTimer = null;

function formatSupervisorBadge(job) {
  const st = job.current_state || "UNKNOWN";
  if (st === "ACCEPTED") {
    return "ACCEPTED (TECHNICAL GATE)";
  }
  if (st === "HANDOFF_VERIFIED") {
    return "HANDOFF_VERIFIED";
  }
  return st;
}

function supervisorBadgeClass(job) {
  const st = (job.current_state || "").toUpperCase();
  if (st === "ACCEPTED" || st === "HANDOFF_VERIFIED") return "completed";
  if (st === "FAILED" || st === "CANCELLED") return "failed";
  if (st === "RUNNING" || st === "QA_RUNNING") return "active";
  return "pending";
}

function buildStepTracker(job) {
  const st = (job.current_state || "").toUpperCase();
  const hv = Boolean(job.handoff_verified);
  const verdict = String(job.gate_verdict || job.latest_evidence?.gate?.verdict || "").toUpperCase();
  const isFail = st === "FAILED" || st === "CANCELLED" || verdict === "REJECTED";

  const step1Done = Boolean(job.job_id);
  const step2Done = ["ACCEPTED", "HANDOFF_VERIFIED", "QA_RUNNING", "GATE_PENDING"].includes(st) || verdict !== "";
  const step3Done = st === "ACCEPTED" || st === "HANDOFF_VERIFIED" || verdict === "ACCEPTED";
  const step4Done = hv || st === "HANDOFF_VERIFIED";

  const steps = [
    { label: "1. ออกคำสั่งงาน", cls: step1Done ? "done" : "active" },
    { label: "2. Agent ทำงาน", cls: step2Done ? "done" : (isFail ? "failed" : "active") },
    { label: "3. ตรวจ Gate & QA", cls: step3Done ? "done" : (isFail ? "failed" : "") },
    { label: "4. ส่งมอบเสร็จ (Handoff)", cls: step4Done ? "done" : "" },
  ];

  const bar = el("div", "step-tracker");
  steps.forEach((s) => {
    const node = el("div", `step-node ${s.cls}`, `${s.cls === "done" ? "✓ " : s.cls === "failed" ? "✗ " : ""}${s.label}`);
    bar.appendChild(node);
  });
  return bar;
}

async function loadSupervisorJobs(isInitial = false) {
  const container = document.getElementById("supervisor-job-list");
  if (!container) return;

  try {
    const data = await api("/api/supervisor/jobs?limit=50");
    const jobs = data.jobs || [];
    supervisorJobsCache = jobs;
    const countBadge = document.getElementById("supervisor-count-badge");
    if (countBadge) countBadge.textContent = `${jobs.length} job${jobs.length === 1 ? "" : "s"}`;
    refreshSourceJobSelect();

    if (jobs.length === 0) {
      container.replaceChildren();
      container.appendChild(el("span", "empty-hint", "No Supervisor CLI jobs found in orchestra.db"));
      return;
    }

    container.replaceChildren();
    jobs.forEach((j) => {
      const isSelected = j.job_id === selectedSupervisorJobId;
      const row = el("div", "supervisor-job-row" + (isSelected ? " selected" : ""));
      row.dataset.jobId = j.job_id;

      const topRow = el("div", "sup-row-header");
      const idSpan = el("span", "sup-job-id", j.job_id);
      const badgeSpan = el("span", `status-tag ${supervisorBadgeClass(j)}`, formatSupervisorBadge(j));
      topRow.appendChild(idSpan);
      topRow.appendChild(badgeSpan);

      const goalText = (j.goal || "").replace(/\s+/g, " ").trim();
      if (goalText) {
        row.appendChild(topRow);
        row.appendChild(el("div", "help-text", `🎯 ${goalText.slice(0, 76)}${goalText.length > 76 ? "..." : ""}`));
      } else {
        row.appendChild(topRow);
      }

      const metaRow = el("div", "sup-row-meta");
      const modelInfo = j.model_provider_id || j.model_resolved || "default-model";
      const modelSpan = el("span", "sup-meta-item", `Model: ${modelInfo}`);
      const projLabel = j.parent_project || j.project_id || "-";
      const dirLabel = j.relative_workdir || ".";
      const projSpan = el("span", "sup-meta-item", `Project: ${projLabel} · ${dirLabel}`);
      const batchSpan = el("span", "sup-meta-item", `Batch: ${j.batch_id || "-"} (#${j.batch_ordinal})`);
      const gateSpan = el("span", "sup-meta-item", `Gate: ${j.gate_verdict || j.current_state}`);
      metaRow.appendChild(modelSpan);
      metaRow.appendChild(projSpan);
      metaRow.appendChild(batchSpan);
      metaRow.appendChild(gateSpan);

      row.appendChild(metaRow);

      row.addEventListener("click", () => {
        selectSupervisorJob(j.job_id);
      });

      container.appendChild(row);
    });

    if (jobs.length > 0) {
      if (!selectedSupervisorJobId) {
        selectSupervisorJob(jobs[0].job_id);
      } else {
        const selJob = jobs.find((j) => j.job_id === selectedSupervisorJobId);
        if (selJob) {
          const isNonTerminal = !["ACCEPTED", "HANDOFF_VERIFIED", "FAILED", "CLOSED", "CANCELLED"].includes(selJob.current_state);
          if (isNonTerminal || selJob.current_state !== lastRenderedState || selJob.updated_at !== lastRenderedUpdated) {
            loadSupervisorJobDetail(selectedSupervisorJobId);
          }
        }
      }
    }
  } catch (err) {
    if (!container.children.length || container.querySelector(".empty-hint")) {
      container.replaceChildren();
      container.appendChild(el("span", "empty-hint", `Failed to load Supervisor jobs: ${err.message}`));
    }
  }
}

async function selectSupervisorJob(jobId) {
  selectedSupervisorJobId = jobId;
  document.querySelectorAll(".supervisor-job-row").forEach((row) => {
    row.classList.toggle("selected", row.dataset.jobId === jobId);
  });
  await loadSupervisorJobDetail(jobId);
}

async function loadSupervisorJobDetail(jobId) {
  const panel = document.getElementById("supervisor-detail-panel");
  if (!panel) return;

  try {
    const job = await api(`/api/supervisor/jobs/${jobId}`);
    lastRenderedState = job.current_state;
    lastRenderedUpdated = job.updated_at;
    renderSupervisorDetail(job);
  } catch (err) {
    panel.replaceChildren();
    panel.appendChild(el("span", "empty-hint", `Error loading job detail: ${err.message}`));
  }
}

function renderSupervisorDetail(job) {
  const panel = document.getElementById("supervisor-detail-panel");
  if (!panel) return;
  panel.replaceChildren();

  const latestGate = job.latest_evidence?.gate || {};
  const wr = job.latest_evidence?.worker_result || {};
  const chFiles = latestGate.changed_files || wr.claimed_changed_files || [];
  const hInfo = job.handoff || {};
  const goalStr = job.goal || job.contract?.goal || "(ไม่มีข้อความโจทย์งานใน Contract)";

  // HUMAN-FIRST EXECUTIVE SUMMARY CARD (Always Visible at Top)
  const humanCard = el("div", "supervisor-card sup-human-card");

  const hHeader = el("div", "sup-human-header");
  const titleWrap = el("div", "");
  titleWrap.appendChild(el("h3", "sup-card-title", `📌 ${job.job_id}`));
  titleWrap.appendChild(el("span", "help-text", `Model: ${job.model_provider_id || job.model_resolved || "-"} · Gate: ${job.gate_verdict || latestGate.verdict || "PENDING"} · Handoff: ${job.handoff_verified ? "Verified" : "Pending"}`));

  const actWrap = el("div", "bundle-actions");
  actWrap.appendChild(el("span", `status-tag ${supervisorBadgeClass(job)}`, formatSupervisorBadge(job)));
  const contBtn = el("button", "btn btn-primary btn-sm", "🔄 พัฒนาต่อ / เปิดวง Brainstorm จากงานนี้");
  contBtn.type = "button";
  contBtn.title = "ดึงโจทย์งาน, ไฟล์ที่แก้ล่าสุด และ Handoff จากงานนี้ไปเปิดวง Brainstorm หรือทำต่อใน Section 01";
  contBtn.addEventListener("click", () => prefillContinueFromJob(job.job_id, "supervisor"));
  actWrap.appendChild(contBtn);

  hHeader.appendChild(titleWrap);
  hHeader.appendChild(actWrap);
  humanCard.appendChild(hHeader);

  // Parent Project & Working Directory Context Strip
  const supCtxBar = el("div", "job-context-bar");
  const supProj = job.parent_project || job.project_id || currentWorkingDirInfo?.parent_project || "-";
  const supRel = job.relative_workdir || ".";
  const supFull = job.working_directory || "";
  supCtxBar.appendChild(buildContextChip("Project", supProj, { title: supFull }));
  supCtxBar.appendChild(buildContextChip("Dir", supRel, { title: supFull }));
  if (supFull) supCtxBar.appendChild(buildContextChip("Path", supFull, { title: supFull }));
  if (job.parent_job_id) {
    const pSupBtn = el("button", "btn btn-ghost btn-sm ctx-chip-btn", `Parent Job: ${job.parent_job_id}`);
    pSupBtn.type = "button";
    pSupBtn.addEventListener("click", () => selectSupervisorJob(job.parent_job_id));
    supCtxBar.appendChild(pSupBtn);
  }
  humanCard.appendChild(supCtxBar);

  // Visual 4-Step Tracker
  humanCard.appendChild(buildStepTracker(job));

  // Plain-Language Goal Banner
  const goalBox = el("div", "sup-goal-banner");
  goalBox.appendChild(el("strong", "", "🎯 โจทย์งาน (Goal): "));
  goalBox.appendChild(document.createTextNode(goalStr));
  humanCard.appendChild(goalBox);

  // Changed Files Pills + Handoff Outcome Preview
  const outSummary = el("div", "sup-handoff-box");
  outSummary.appendChild(el("div", "sup-label", `📁 ไฟล์ที่เกี่ยวข้อง / แก้ไข (${chFiles.length} ไฟล์)`));
  if (chFiles.length) {
    const fPills = el("div", "sup-files-pills");
    chFiles.forEach((f) => fPills.appendChild(el("span", "file-pill", f)));
    outSummary.appendChild(fPills);
  } else {
    outSummary.appendChild(el("div", "help-text", "ยังไม่มีรายงานไฟล์ที่ถูกแก้ไขในรอบนี้"));
  }

  const previewText = hInfo.handoff_md_preview || (wr.stdout ? wr.stdout.trim() : "");
  if (previewText) {
    outSummary.appendChild(el("div", "sup-label", "📝 สรุปผลลัพธ์ / Handoff ล่าสุด (Human Summary)"));
    outSummary.appendChild(el("pre", "sup-handoff-preview", previewText));
  }
  humanCard.appendChild(outSummary);
  panel.appendChild(humanCard);

  // COLLAPSIBLE TECHNICAL INSPECTOR (Dev / Auditor Details)
  const techDrawer = document.createElement("details");
  techDrawer.className = "tech-drawer";
  const techSummary = document.createElement("summary");
  techSummary.textContent = "🔧 Technical Inspector: Metadata, Model Policy, Gates, QA Checks & Stdout Logs (คลิกเพื่อดูรายละเอียดเชิงเทคนิค)";
  techDrawer.appendChild(techSummary);

  // 1. Metadata card
  const metaCard = el("div", "supervisor-card");
  metaCard.appendChild(el("h3", "sup-card-title", `Job Detail: ${job.job_id}`));

  const grid = el("div", "sup-grid-2");
  function addField(label, val) {
    const item = el("div", "sup-field");
    item.appendChild(el("div", "sup-label", label));
    item.appendChild(el("div", "sup-value", val ?? "-"));
    grid.appendChild(item);
  }

  addField("Job ID", job.job_id);
  addField("Batch ID", `${job.batch_id} (ordinal ${job.batch_ordinal})`);
  addField("Parent Project", job.parent_project || job.project_id || "-");
  addField("Working Directory", job.working_directory || job.relative_workdir || "-");
  addField("Project ID", job.project_id);
  addField("Current State (FSM)", job.current_state);
  addField("Status Badge", job.status_badge);
  addField("Human Review Status", job.human_review_status);
  addField("Approval State", `${job.approval_state} (by ${job.approved_by || "-"})`);
  addField("Approval Provenance", job.approval_provenance);
  addField("Active Attempt ID", job.active_attempt_id);
  addField("Rework / Retry Count", `Rework: ${job.rework_count} | Infra: ${job.infra_retry_count}`);
  metaCard.appendChild(grid);
  techDrawer.appendChild(metaCard);

  // 2. Model verification card
  const modelCard = el("div", "supervisor-card");
  modelCard.appendChild(el("h3", "sup-card-title", "Model Verification & Policy Enforcement"));
  const modelGrid = el("div", "sup-grid-2");
  function addModelField(label, val) {
    const item = el("div", "sup-field");
    item.appendChild(el("div", "sup-label", label));
    item.appendChild(el("div", "sup-value", val ?? "-"));
    modelGrid.appendChild(item);
  }
  addModelField("Model Requested", job.model_requested);
  addModelField("Model Resolved", job.model_resolved);
  addModelField("Provider Model ID", job.model_provider_id);
  addModelField("Model Selection Verified", job.model_selection_verified ? "YES (Verified)" : "NO / Unverified");
  modelCard.appendChild(modelGrid);
  techDrawer.appendChild(modelCard);

  // 3. Gate verdict & reasons
  const gateCard = el("div", "supervisor-card");
  gateCard.appendChild(el("h3", "sup-card-title", `Gate Verdict: ${job.gate_verdict || latestGate.verdict || "UNKNOWN"}`));
  const gateMeta = el("div", "sup-grid-2");
  const fItem = el("div", "sup-field");
  fItem.appendChild(el("div", "sup-label", "Changed Files"));
  fItem.appendChild(el("div", "sup-value", chFiles.length ? chFiles.join(", ") : "None"));
  gateMeta.appendChild(fItem);

  const mItem = el("div", "sup-field");
  mItem.appendChild(el("div", "sup-label", "Evidence Manifest SHA-256"));
  mItem.appendChild(el("div", "sup-value", latestGate.evidence_manifest_sha256 || "-"));
  gateMeta.appendChild(mItem);
  gateCard.appendChild(gateMeta);

  if (latestGate.gates && typeof latestGate.gates === "object") {
    const gatesList = el("div", "sup-gates-list");
    Object.entries(latestGate.gates).forEach(([gKey, gVal]) => {
      const gRow = el("div", "sup-gate-item");
      gRow.appendChild(el("strong", "", `${gKey}: `));
      gRow.appendChild(el("span", gVal.ok ? "sup-tag-ok" : "sup-tag-fail", gVal.ok ? "PASS" : "FAIL"));
      gRow.appendChild(el("span", "sup-gate-reason", ` (${gVal.reason || "ok"})`));
      gatesList.appendChild(gRow);
    });
    gateCard.appendChild(gatesList);
  }
  techDrawer.appendChild(gateCard);

  // 4. Independent QA checks
  const qaCard = el("div", "supervisor-card");
  qaCard.appendChild(el("h3", "sup-card-title", "Independent QA Checks (Post-Execution)"));
  const qaReport = job.latest_evidence?.qa_report || {};
  const checks = qaReport.checks || [];
  if (checks.length > 0) {
    const chContainer = el("div", "sup-qa-checks");
    checks.forEach((chk) => {
      const cRow = el("div", "sup-check-item");
      const cHeader = el("div", "sup-check-header");
      cHeader.appendChild(el("span", "sup-check-id", `Check ID: ${chk.check_id || "-"}`));
      cHeader.appendChild(el("span", `status-tag ${chk.status === "PASSED" ? "completed" : "failed"}`, chk.status || "UNKNOWN"));
      cRow.appendChild(cHeader);

      const cmdEl = el("code", "sup-check-cmd", chk.command || "-");
      cRow.appendChild(cmdEl);

      const cMeta = el("div", "sup-check-meta");
      cMeta.appendChild(el("span", "", `Exit code: ${chk.exit_code}`));
      if (qaReport.report_sha256) {
        cMeta.appendChild(el("span", "", `Report SHA-256: ${qaReport.report_sha256.slice(0, 16)}...`));
      }
      cRow.appendChild(cMeta);
      chContainer.appendChild(cRow);
    });
    qaCard.appendChild(chContainer);
  } else if (job.contract?.acceptance_checks) {
    const cList = el("div", "sup-qa-checks");
    job.contract.acceptance_checks.forEach((cmd, idx) => {
      const cRow = el("div", "sup-check-item");
      cRow.appendChild(el("div", "sup-check-id", `Contract Acceptance Check #${idx + 1}`));
      cRow.appendChild(el("code", "sup-check-cmd", cmd));
      cList.appendChild(cRow);
    });
    qaCard.appendChild(cList);
  } else {
    qaCard.appendChild(el("span", "empty-hint", "No QA checks recorded"));
  }
  techDrawer.appendChild(qaCard);

  // 5. Worker Stdout & Stderr
  const outCard = el("div", "supervisor-card");
  outCard.appendChild(el("h3", "sup-card-title", "Worker Process Output (Stdout / Stderr)"));

  outCard.appendChild(el("div", "sup-label", "Stdout:"));
  const stdoutPre = el("pre", "code-preview", wr.stdout ? wr.stdout.trim() : "(empty stdout)");
  outCard.appendChild(stdoutPre);

  outCard.appendChild(el("div", "sup-label", "Stderr:"));
  const stderrPre = el("pre", "code-preview", wr.stderr ? wr.stderr.trim() : "(empty stderr)");
  outCard.appendChild(stderrPre);
  techDrawer.appendChild(outCard);

  // 6. Handoff status
  const handoffCard = el("div", "supervisor-card");
  handoffCard.appendChild(el("h3", "sup-card-title", "Handoff Receipt & Verification"));
  const hGrid = el("div", "sup-grid-2");
  function addHandoffField(label, val) {
    const item = el("div", "sup-field");
    item.appendChild(el("div", "sup-label", label));
    item.appendChild(el("div", "sup-value", val ?? "-"));
    hGrid.appendChild(item);
  }
  addHandoffField("Handoff Artifact Exists", hInfo.exists ? "YES" : "NO");
  addHandoffField("Handoff Verified", job.handoff_verified ? "YES (Verified against DB)" : "NO");
  addHandoffField("Receipt SHA-256", hInfo.handoff_json?.receipt_sha256 || hInfo.handoff_json?.contract_sha256 || "-");
  addHandoffField("Next Job ID", hInfo.handoff_json?.next_job_id || "-");
  handoffCard.appendChild(hGrid);

  if (hInfo.handoff_md_preview) {
    handoffCard.appendChild(el("div", "sup-label", "Handoff Markdown Preview:"));
    const hPre = el("pre", "code-preview", hInfo.handoff_md_preview);
    handoffCard.appendChild(hPre);
  }
  techDrawer.appendChild(handoffCard);

  panel.appendChild(techDrawer);
}

document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll(".nav-pill[data-tab]").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  const sidebarWorkdirBox = document.getElementById("sidebar-workdir-box");
  if (sidebarWorkdirBox) {
    sidebarWorkdirBox.addEventListener("click", () => switchTab("settings"));
  }

  const modelSelect = document.getElementById("model-tier");
  if (modelSelect) {
    updateModelBadge(modelSelect.value);
    modelSelect.addEventListener("change", () => updateModelBadge(modelSelect.value));
  }
  ["B", "C", "D"].forEach((cid) => {
    const legSel = document.getElementById(`provider-${cid.toLowerCase()}`);
    if (legSel) {
      legSel.addEventListener("change", () => {
        const hit = draftRoster.find((p) => p.context_id === cid);
        if (hit) {
          hit.provider = legSel.value;
          const rec = getRecommendedModelForProvider(hit.provider);
          if (rec) hit.model = rec;
          renderRosterList("dynamic-roster-list", draftRoster, true);
        }
      });
    }
  });
  document.getElementById("create-job-form").addEventListener("submit", handleCreateJob);
  document.getElementById("refresh-job-btn").addEventListener("click", () => {
    if (currentJob) loadJob(currentJob.job_id);
  });

  const supRefreshBtn = document.getElementById("supervisor-refresh-btn");
  if (supRefreshBtn) {
    supRefreshBtn.addEventListener("click", () => {
      loadSupervisorJobs(false);
      if (selectedSupervisorJobId) loadSupervisorJobDetail(selectedSupervisorJobId);
    });
  }

  document.querySelectorAll(".copy-prompt-btn").forEach((btn) => {
    btn.addEventListener("click", () => handleCopyPrompt(btn.dataset.role));
  });

  document.querySelectorAll(".submit-reply-btn").forEach((btn) => {
    btn.addEventListener("click", () => handleSubmitReply(btn.dataset.role));
  });

  document.getElementById("copy-bundle-btn").addEventListener("click", async () => {
    const text = document.getElementById("bundle-preview").textContent;
    try {
      await navigator.clipboard.writeText(text);
      showToast("Verified bundle copied to clipboard!");
    } catch (_) {
      showToast("Clipboard write permission blocked");
    }
  });

  document.getElementById("download-bundle-btn").addEventListener("click", () => {
    const text = document.getElementById("bundle-preview").textContent;
    const blob = new Blob([text], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `bundle_${currentJob?.job_id || "synthesis"}.json`;
    a.click();
    URL.revokeObjectURL(url);
  });

  document.getElementById("refresh-registry-btn").addEventListener("click", loadRegistry);
  document.getElementById("add-asset-form").addEventListener("submit", handleAddAsset);

  // MCP Integrations bindings (standard presets)
  const fsPresetBtn = document.getElementById("load-filesystem-preset-btn");
  if (fsPresetBtn) {
    fsPresetBtn.addEventListener("click", () => {
      document.getElementById("mcp-server-name").value = "filesystem";
      document.getElementById("mcp-server-command").value = "npx";
      document.getElementById("mcp-server-args").value = "--no-install @modelcontextprotocol/server-filesystem@2025.3.28 .";
      document.getElementById("mcp-server-desc").value = "Official MCP Filesystem Server (pinned @2025.3.28, workspace-scoped)";
      document.getElementById("mcp-server-enabled").value = "false";
      showToast("Loaded Official Filesystem MCP example! Click 'Save MCP Server' to register.");
    });
  }
  const ccPresetBtn = document.getElementById("load-crosscontext-preset-btn");
  if (ccPresetBtn) {
    ccPresetBtn.addEventListener("click", () => {
      document.getElementById("mcp-server-name").value = "cross-context";
      document.getElementById("mcp-server-command").value = "py";
      document.getElementById("mcp-server-args").value = "-3.14 -m extensions.cross_context.cross_context_mcp";
      document.getElementById("mcp-server-desc").value = "Built-in Cross-Context Task Exchange MCP Server (stdio)";
      document.getElementById("mcp-server-enabled").value = "false";
      showToast("Loaded Cross-Context MCP example! Click 'Save MCP Server' to register.");
    });
  }
  const refreshMcpBtn = document.getElementById("refresh-mcp-btn");
  if (refreshMcpBtn) refreshMcpBtn.addEventListener("click", loadExternalMcps);
  const regMcpForm = document.getElementById("register-mcp-form");
  if (regMcpForm) regMcpForm.addEventListener("submit", handleRegisterMcp);
  const probeFormBtn = document.getElementById("probe-mcp-form-btn");
  if (probeFormBtn) {
    probeFormBtn.addEventListener("click", async () => {
      const name = document.getElementById("mcp-server-name").value.trim() || "custom";
      const command = document.getElementById("mcp-server-command").value.trim();
      const args = parseArgsString(document.getElementById("mcp-server-args").value);
      const out = document.getElementById("mcp-probe-output");
      if (out) out.textContent = `Probing '${name}' (${command})...`;
      try {
        const res = await api("/api/mcp/external/probe", {
          method: "POST",
          body: JSON.stringify({ name, command, args, live_handshake: false }),
        });
        if (out) out.textContent = JSON.stringify(res.probe, null, 2);
      } catch (err) {
        if (out) out.textContent = `Probe failed: ${err.message}`;
      }
    });
  }

  // Settings bindings
  const roleSelect = document.getElementById("settings-user-role");
  if (roleSelect) roleSelect.addEventListener("change", syncPolicyRoleLock);
  const reloadSettingsBtn = document.getElementById("reload-settings-btn");
  if (reloadSettingsBtn) reloadSettingsBtn.addEventListener("click", loadSettings);
  const settingsForm = document.getElementById("settings-form");
  if (settingsForm) settingsForm.addEventListener("submit", handleSaveSettings);

  // Brainstorm, Dynamic Roster, Continuation & Studio bindings
  const wfModeSel = document.getElementById("workflow-mode-select");
  if (wfModeSel) wfModeSel.addEventListener("change", syncWorkflowModeUI);

  const loadSrcBtn = document.getElementById("load-source-job-btn");
  if (loadSrcBtn) {
    loadSrcBtn.addEventListener("click", () => {
      const sid = document.getElementById("continue-source-job")?.value;
      if (sid) prefillContinueFromJob(sid);
    });
  }

  const refreshWsCtxBtn = document.getElementById("refresh-workspace-ctx-btn");
  if (refreshWsCtxBtn) refreshWsCtxBtn.addEventListener("click", () => loadWorkspaceContext());
  const treeChk = document.getElementById("attach-tree-chk");
  if (treeChk) treeChk.addEventListener("change", updateContextPill);
  const gitChk = document.getElementById("attach-git-chk");
  if (gitChk) gitChk.addEventListener("change", updateContextPill);

  const applyPresetBtn = document.getElementById("apply-preset-btn");
  if (applyPresetBtn) {
    applyPresetBtn.addEventListener("click", () => {
      const pid = document.getElementById("team-preset-select")?.value;
      applyTeamPreset(pid);
      showToast(`ใช้ชุดทีม '${pid}' แล้ว`);
    });
  }

  const addPartBtn = document.getElementById("add-participant-btn");
  if (addPartBtn) {
    addPartBtn.addEventListener("click", () => {
      const n = draftRoster.length + 1;
      draftRoster.push({
        context_id: `R${n}`,
        role: `Perspective ${n}`,
        provider: "deepseek",
        model: "deepseek-r1",
        task: "Offer an independent perspective, identify hidden tradeoffs, and suggest improvements.",
      });
      renderRosterList("dynamic-roster-list", draftRoster, true);
    });
  }

  const addActivePartBtn = document.getElementById("add-active-participant-btn");
  if (addActivePartBtn) {
    addActivePartBtn.addEventListener("click", () => {
      const n = activeRosterDraft.length + 1;
      activeRosterDraft.push({
        context_id: `R${n}`,
        role: `Extra Role ${n}`,
        provider: "deepseek",
        model: "deepseek-r1",
        task: "Analyze additional edge cases and synthesis gaps.",
      });
      renderRosterList("active-roster-editor", activeRosterDraft, false);
    });
  }

  const saveActivePartBtn = document.getElementById("save-active-participants-btn");
  if (saveActivePartBtn) saveActivePartBtn.addEventListener("click", handleSaveActiveParticipants);

  const copySynPromptBtn = document.getElementById("copy-synthesis-prompt-btn");
  if (copySynPromptBtn) {
    copySynPromptBtn.addEventListener("click", async () => {
      if (!currentJob || !currentJob.synthesis_prompt) return;
      try {
        await navigator.clipboard.writeText(currentJob.synthesis_prompt);
        showToast("คัดลอก Synthesis Prompt สำหรับสรุปผลเรียบร้อยแล้ว!");
      } catch (_) {
        showToast("Clipboard write permission blocked");
      }
    });
  }

  const contNextBtn = document.getElementById("continue-next-round-btn");
  if (contNextBtn) {
    contNextBtn.addEventListener("click", () => {
      if (currentJob?.job_id) prefillContinueFromJob(currentJob.job_id, "relay");
    });
  }

  // Catalog Studio bindings
  const catRoleProvSel = document.getElementById("cat-role-provider");
  if (catRoleProvSel) {
    catRoleProvSel.addEventListener("change", () => syncRoleFormModelOptions(null, { autoPickOnChange: true }));
  }
  const catRoleModSel = document.getElementById("cat-role-model");
  if (catRoleModSel) {
    catRoleModSel.addEventListener("change", () => syncRoleFormModelOptions(catRoleModSel.value, { autoPickOnChange: false }));
  }
  const catProvIdInput = document.getElementById("cat-prov-id");
  if (catProvIdInput) {
    catProvIdInput.addEventListener("input", () => syncProviderDefaultModelOptions(catProvIdInput.value, null));
  }

  const refCatBtn = document.getElementById("refresh-catalog-btn");
  if (refCatBtn) refCatBtn.addEventListener("click", loadCatalog);

  const syncHdrBtn = document.getElementById("sync-models-header-btn");
  if (syncHdrBtn) syncHdrBtn.addEventListener("click", () => syncLiveModels(null));

  const syncRoleBtn = document.getElementById("sync-role-models-btn");
  if (syncRoleBtn) {
    syncRoleBtn.addEventListener("click", () => {
      const pid = document.getElementById("cat-role-provider")?.value || null;
      syncLiveModels(pid);
    });
  }

  const addCustomRoleModelBtn = document.getElementById("cat-role-add-custom-model-btn");
  if (addCustomRoleModelBtn) addCustomRoleModelBtn.addEventListener("click", handleQuickCustomModelRole);

  const changeWorkdirBtn = document.getElementById("relay-change-workdir-btn");
  if (changeWorkdirBtn) {
    changeWorkdirBtn.addEventListener("click", () => {
      switchTab("settings");
      const wdInput = document.getElementById("settings-workdir-input");
      if (wdInput) wdInput.focus();
    });
  }

  const catRoleForm = document.getElementById("catalog-role-form");
  if (catRoleForm) {
    catRoleForm.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const roleProv = document.getElementById("cat-role-provider").value;
      const roleModel = document.getElementById("cat-role-model").value;
      const compat = evaluateProviderModelCompatibility(roleProv, roleModel);
      if (compat.status === "no_models") {
        showToast(`กรุณาเพิ่มโมเดลสำหรับ '${roleProv}' ใน Models Catalog ก่อนบันทึก Role`);
        return;
      }
      if (compat.status === "mismatch") {
        showToast(`โมเดล '${roleModel}' ไม่รองรับกับ '${roleProv}' — แนะนำ '${compat.recommendedModelId}'`);
        return;
      }
      try {
        const res = await api("/api/catalog", {
          method: "POST",
          body: JSON.stringify({
            action: "upsert",
            section: "roles",
            entry: {
              id: document.getElementById("cat-role-id").value.trim(),
              name: document.getElementById("cat-role-name").value.trim(),
              provider: roleProv,
              model: roleModel,
              task: document.getElementById("cat-role-task").value.trim(),
            },
          }),
        });
        if (res.catalog) agentCatalog = res.catalog;
        populateAllCatalogControls();
        renderCatalogStudio();
        showToast("บันทึก Role ใหม่ลง Catalog เรียบร้อย!");
      } catch (err) {
        showToast(`บันทึก Role ไม่สำเร็จ: ${err.message}`);
      }
    });
  }

  const catProvForm = document.getElementById("catalog-provider-form");
  if (catProvForm) {
    catProvForm.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      try {
        const res = await api("/api/catalog", {
          method: "POST",
          body: JSON.stringify({
            action: "upsert",
            section: "providers",
            entry: {
              id: document.getElementById("cat-prov-id").value.trim().toLowerCase(),
              name: document.getElementById("cat-prov-name").value.trim(),
              kind: document.getElementById("cat-prov-kind").value,
              default_model: document.getElementById("cat-prov-model").value,
              description: document.getElementById("cat-prov-desc").value.trim(),
            },
          }),
        });
        if (res.catalog) agentCatalog = res.catalog;
        populateAllCatalogControls();
        renderCatalogStudio();
        showToast("บันทึก Provider ใหม่ลง Catalog เรียบร้อย!");
      } catch (err) {
        showToast(`บันทึก Provider ไม่สำเร็จ: ${err.message}`);
      }
    });
  }

  const catModForm = document.getElementById("catalog-model-form");
  if (catModForm) {
    catModForm.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const primaryProv = document.getElementById("cat-model-provider").value;
      const compatRaw = (document.getElementById("cat-model-compat")?.value || "").trim();
      const extraCompat = compatRaw
        ? compatRaw.split(",").map((s) => s.trim().toLowerCase()).filter(Boolean)
        : [];
      const compatibleProviders = [primaryProv, ...extraCompat.filter((p) => p !== primaryProv)];
      try {
        const res = await api("/api/catalog", {
          method: "POST",
          body: JSON.stringify({
            action: "upsert",
            section: "models",
            entry: {
              id: document.getElementById("cat-model-id").value.trim(),
              name: document.getElementById("cat-model-name").value.trim(),
              provider: primaryProv,
              compatible_providers: compatibleProviders,
              tier: document.getElementById("cat-model-tier").value,
              allow_worker: true,
            },
          }),
        });
        if (res.catalog) agentCatalog = res.catalog;
        populateAllCatalogControls();
        renderRosterList("dynamic-roster-list", draftRoster, true);
        renderCatalogStudio();
        const formDrawer = document.getElementById("catalog-model-form-details");
        if (formDrawer) formDrawer.open = false;
        showToast("บันทึก Model ใหม่ลง Catalog เรียบร้อย!");
      } catch (err) {
        showToast(`บันทึก Model ไม่สำเร็จ: ${err.message}`);
      }
    });
  }

  const modSearchInput = document.getElementById("catalog-model-search");
  if (modSearchInput) {
    modSearchInput.addEventListener("input", () => {
      modelsFilterSearch = modSearchInput.value;
      modelsExpandOverride = null;
      renderModelsCatalog();
    });
  }
  const modSourceSel = document.getElementById("catalog-model-source-filter");
  if (modSourceSel) {
    modSourceSel.addEventListener("change", () => {
      modelsFilterSource = modSourceSel.value || "all";
      modelsExpandOverride = null;
      renderModelsCatalog();
    });
  }
  const modExpandBtn = document.getElementById("catalog-models-expand-all-btn");
  if (modExpandBtn) {
    modExpandBtn.addEventListener("click", () => {
      modelsExpandOverride = "expand";
      renderModelsCatalog();
    });
  }
  const modCollapseBtn = document.getElementById("catalog-models-collapse-all-btn");
  if (modCollapseBtn) {
    modCollapseBtn.addEventListener("click", () => {
      modelsExpandOverride = "collapse";
      renderModelsCatalog();
    });
  }

  loadWorkingDirectory();
  loadCatalog();
  loadWorkspaceContext();
  loadRecentJobs();
  loadRegistry();
  loadSupervisorJobs(true);
  initOperatorControlBar();
  loadOperatorStatus();
  syncWorkflowModeUI();

  supervisorPollingTimer = setInterval(() => {
    loadSupervisorJobs(false);
    loadOperatorStatus();
  }, 3000);
});

// ---------------------------------------------------------------------------
// Phase 3: Operator Control Bar (1-Click DRAFT Approve, Scoped Session Grants, Emergency Stop)
// ---------------------------------------------------------------------------
function _freshNonce() {
  if (window.crypto && typeof window.crypto.randomUUID === "function") {
    return "op_" + window.crypto.randomUUID().replace(/-/g, "");
  }
  return "op_" + Date.now().toString(16) + "_" + Math.random().toString(16).slice(2, 18);
}

function _setBtnState(btn, state, labelText) {
  if (!btn) return;
  if (state) {
    btn.setAttribute("data-state", state);
  } else {
    btn.removeAttribute("data-state");
  }
  btn.disabled = state === "loading";
  if (labelText !== undefined) btn.textContent = labelText;
}

function initOperatorControlBar() {
  const refreshBtn = document.getElementById("op-refresh-btn");
  const stopBtn = document.getElementById("op-emergency-stop-btn");
  const resumeBtn = document.getElementById("op-resume-btn");
  const sgForm = document.getElementById("op-session-grant-form");

  if (refreshBtn) {
    refreshBtn.addEventListener("click", async () => {
      _setBtnState(refreshBtn, "loading", "Refreshing...");
      try {
        await loadOperatorStatus();
        _setBtnState(refreshBtn, "success", "Refreshed");
        setTimeout(() => _setBtnState(refreshBtn, "", "Refresh"), 900);
      } catch (_) {
        _setBtnState(refreshBtn, "error", "Retry");
      }
    });
  }

  if (stopBtn) {
    stopBtn.addEventListener("click", async () => {
      _setBtnState(stopBtn, "loading", "Stopping...");
      try {
        const res = await api("/api/operator/emergency-stop", {
          method: "POST",
          body: JSON.stringify({ reason: "dashboard_operator_emergency_stop" }),
        });
        if (res.fully_quiesced) {
          showToast(`Emergency Stop active (Epoch #${res.epoch}): revoked ${res.revoked_session_grants} grants, quiesced.`);
        } else {
          showToast(`Emergency Stop active (Epoch #${res.epoch}): reconciliation required for active workers!`);
        }
        _setBtnState(stopBtn, "", "Emergency Stop");
        await loadOperatorStatus();
        await loadSupervisorJobs(false);
      } catch (err) {
        _setBtnState(stopBtn, "error", "Stop Failed");
        showToast(`Emergency Stop failed: ${err.message}`);
      }
    });
  }

  if (resumeBtn) {
    resumeBtn.addEventListener("click", async () => {
      _setBtnState(resumeBtn, "loading", "Resuming...");
      try {
        const res = await api("/api/operator/resume", {
          method: "POST",
          body: JSON.stringify({}),
        });
        showToast(`Policy resumed at Epoch #${res.epoch} (previous grants remain revoked).`);
        _setBtnState(resumeBtn, "", "Resume Policy");
        await loadOperatorStatus();
      } catch (err) {
        _setBtnState(resumeBtn, "error", "Resume Failed");
        showToast(`Resume failed: ${err.message}`);
      }
    });
  }

  if (sgForm) {
    sgForm.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const submitBtn = document.getElementById("op-sg-issue-btn");
      const duration = parseInt(document.getElementById("op-sg-duration")?.value || "900", 10);
      const workers = Array.from(sgForm.querySelectorAll('input[name="op-sg-worker"]:checked')).map((i) => i.value);
      const actions = Array.from(sgForm.querySelectorAll('input[name="op-sg-action"]:checked')).map((i) => i.value);
      if (!workers.length || !actions.length) {
        showToast("กรุณาเลือกอย่างน้อย 1 Worker และ 1 Action");
        return;
      }
      _setBtnState(submitBtn, "loading", "Issuing...");
      try {
        const workspace = currentWorkingDirInfo?.working_directory || "";
        const res = await api("/api/operator/session-grants", {
          method: "POST",
          body: JSON.stringify({ workspace, workers, actions, duration_seconds: duration }),
        });
        _setBtnState(submitBtn, "success", "Grant Issued");
        showToast(`Issued Scoped Session Grant ${res.grant_id} (${Math.round(duration / 60)}m).`);
        setTimeout(() => _setBtnState(submitBtn, "", "Issue Scoped Session Grant"), 1200);
        await loadOperatorStatus();
      } catch (err) {
        _setBtnState(submitBtn, "error", "Issue Failed");
        showToast(`Session grant failed: ${err.message}`);
      }
    });
  }
}

async function loadOperatorStatus() {
  try {
    const data = await api("/api/operator/status");
    renderOperatorStatus(data);
  } catch (_) {
    // Non-fatal if operator endpoint unavailable
  }
}

function renderOperatorStatus(data) {
  const bar = document.getElementById("operator-control-bar");
  const statusPill = document.getElementById("op-status-pill");
  const epochPill = document.getElementById("op-epoch-pill");
  const draftPill = document.getElementById("op-draft-count-pill");
  const sessionPill = document.getElementById("op-session-count-pill");
  const resumeBtn = document.getElementById("op-resume-btn");
  const reconBanner = document.getElementById("op-reconcile-banner");
  const draftList = document.getElementById("op-draft-list");
  const sessionList = document.getElementById("op-session-list");
  if (!bar || !statusPill) return;

  const stopped = Boolean(data.stopped);
  const drafts = Array.isArray(data.draft_jobs) ? data.draft_jobs : [];
  const grants = Array.isArray(data.active_session_grants) ? data.active_session_grants : [];
  const reconJobs = Array.isArray(data.reconciliation_required_jobs) ? data.reconciliation_required_jobs : [];
  const leasedJobs = Array.isArray(data.active_leased_jobs) ? data.active_leased_jobs : [];

  bar.classList.toggle("is-stopped", stopped);
  if (stopped) {
    statusPill.textContent = data.fully_quiesced ? "STOPPED (QUIESCED)" : "STOPPED · RECONCILE REQUIRED";
    statusPill.className = "pill-tag";
  } else {
    statusPill.textContent = "POLICY ACTIVE";
    statusPill.className = "pill-tag green";
  }
  if (epochPill) epochPill.textContent = `Epoch #${data.epoch ?? 0}`;
  if (draftPill) draftPill.textContent = `${drafts.length} DRAFT`;
  if (sessionPill) sessionPill.textContent = `${grants.length} Session Grants`;
  if (resumeBtn) resumeBtn.hidden = !stopped;

  if (reconBanner) {
    if (reconJobs.length > 0 || (stopped && leasedJobs.length > 0)) {
      const parts = [];
      if (reconJobs.length > 0) {
        parts.push(`PAUSED_NEEDS_RECONCILIATION: ${reconJobs.map((j) => j.job_id).join(", ")} (ห้าม Requeue จนกว่าจะยืนยัน Process Cleanup)`);
      }
      if (stopped && leasedJobs.length > 0) {
        parts.push(`Active Leased Jobs pending cleanup: ${leasedJobs.map((j) => j.job_id).join(", ")}`);
      }
      reconBanner.textContent = parts.join(" | ");
      reconBanner.hidden = false;
    } else {
      reconBanner.hidden = true;
      reconBanner.textContent = "";
    }
  }

  if (draftList) {
    draftList.textContent = "";
    if (!drafts.length) {
      draftList.appendChild(el("span", "empty-hint", "ไม่มี DRAFT job ที่รออนุมัติ"));
    } else {
      for (const job of drafts) {
        const card = el("div", "op-card");
        const head = el("div", "op-card-head");
        head.appendChild(el("strong", "", `${job.job_id} (${job.worker} · ${job.model})`));
        const approveBtn = el("button", "op-btn op-btn-ok", "Approve DRAFT");
        approveBtn.type = "button";
        approveBtn.disabled = stopped;
        approveBtn.addEventListener("click", async () => {
          _setBtnState(approveBtn, "loading", "Approving...");
          try {
            const res = await api("/api/operator/approve-draft", {
              method: "POST",
              body: JSON.stringify({
                job_id: job.job_id,
                snapshot_hash: job.snapshot_hash,
                approval_nonce: _freshNonce(),
              }),
            });
            _setBtnState(approveBtn, "success", `Queued (${res.state})`);
            showToast(`Approved ${job.job_id} -> ${res.state}`);
            await loadOperatorStatus();
            await loadSupervisorJobs(false);
          } catch (err) {
            _setBtnState(approveBtn, "error", "Denied");
            showToast(`Approval denied: ${err.message}`);
            await loadOperatorStatus();
          }
        });
        head.appendChild(approveBtn);
        card.appendChild(head);
        card.appendChild(el("div", "op-card-meta", `Workspace: ${job.workspace || "-"}`));
        card.appendChild(el("div", "op-card-task", `Task: ${job.task || "(no summary)"}`));
        const perms = job.requested_permissions || {};
        card.appendChild(
          el(
            "div",
            "op-card-meta",
            `Perms: cmds=[${(perms.allowed_commands || []).join(",")}] · net=${perms.network_policy || "default"} · snap=${String(job.snapshot_hash || "").slice(0, 12)}`
          )
        );
        draftList.appendChild(card);
      }
    }
  }

  if (sessionList) {
    sessionList.textContent = "";
    if (!grants.length) {
      sessionList.appendChild(el("span", "empty-hint", "ไม่มี Scoped Session Grant ที่กำลังใช้งาน"));
    } else {
      for (const g of grants) {
        const card = el("div", "op-card");
        const head = el("div", "op-card-head");
        const mins = Math.ceil((g.remaining_seconds || 0) / 60);
        head.appendChild(el("strong", "", `${g.grant_id} (${mins}m left)`));
        const revBtn = el("button", "op-btn op-btn-danger", "Revoke Now");
        revBtn.type = "button";
        revBtn.addEventListener("click", async () => {
          _setBtnState(revBtn, "loading", "Revoking...");
          try {
            await api("/api/operator/session-grants/revoke", {
              method: "POST",
              body: JSON.stringify({ grant_id: g.grant_id, reason: "dashboard_operator_revoke" }),
            });
            showToast(`Revoked session grant ${g.grant_id}`);
            await loadOperatorStatus();
          } catch (err) {
            _setBtnState(revBtn, "error", "Failed");
            showToast(`Revoke failed: ${err.message}`);
          }
        });
        head.appendChild(revBtn);
        card.appendChild(head);
        card.appendChild(el("div", "op-card-meta", `Workspace: ${g.workspace_display}`));
        card.appendChild(el("div", "op-card-meta", `Workers: ${(g.workers || []).join(", ")} | Actions: ${(g.actions || []).join(", ")}`));
        sessionList.appendChild(card);
      }
    }
  }
}
