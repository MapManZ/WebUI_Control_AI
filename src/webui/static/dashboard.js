"use strict";

let currentJob = null;
let agentCatalog = { roles: [], providers: [], models: [], team_presets: [] };
let workspaceContextCache = null;
let relayJobsCache = [];
let supervisorJobsCache = [];
let draftRoster = [];
let activeRosterDraft = [];

const MODEL_META = {
  "gemini-3.8-flash": { label: "Default Worker", cls: "flash" },
  "gemini-4-hydrogen": { label: "Worker", cls: "hydrogen" },
  "claude-sonnet-5.5": { label: "Hard Tasks Only", cls: "sonnet" },
  "gemini-4-argon": { label: "Review & Merge Only", cls: "argon" },
};

const TAB_TITLES = {
  relay: "Relay, Brainstorm & Verification Board",
  catalog: "Roles, Providers & Models Studio",
  mcp: "MCP Integrations (Lnwjud & External)",
  settings: "Settings & Workspace Policy",
};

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
  } else if (tabName === "mcp") {
    loadExternalMcps();
  } else if (tabName === "settings") {
    loadSettings();
  }
}

function renderWorkingDirectory(info) {
  if (!info || !info.working_directory) return;
  const fullPath = info.working_directory;
  const relPath = info.relative_path || ".";
  const sidebarEl = document.getElementById("sidebar-workdir-path");
  const topbarEl = document.getElementById("topbar-workdir-path");
  const settingsInput = document.getElementById("settings-workdir-input");

  if (sidebarEl) sidebarEl.textContent = fullPath;
  if (topbarEl) topbarEl.textContent = fullPath;
  if (settingsInput && document.activeElement !== settingsInput) {
    settingsInput.value = fullPath;
  }
  document.title = `WebUI Control AI · Orchestra [${relPath === "." ? fullPath : relPath}]`;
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

function populateAllCatalogControls() {
  const providers = agentCatalog.providers || [];
  const models = agentCatalog.models || [];
  const workerModels = models.filter((m) => m.allow_worker !== false && !String(m.id || "").toLowerCase().includes("argon"));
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

  // Studio selects
  populateSelectOptions(document.getElementById("cat-role-provider"), providers, null, (p) => `${p.name} (${p.id})`);
  populateSelectOptions(document.getElementById("cat-role-model"), workerModels.length ? workerModels : models, null, (m) => `${m.name} (${m.id})`);
  populateSelectOptions(document.getElementById("cat-prov-model"), workerModels.length ? workerModels : models, null, (m) => `${m.name} (${m.id})`);
  populateSelectOptions(document.getElementById("cat-model-provider"), providers, null, (p) => `${p.name} (${p.id})`);
}

function renderRosterList(containerId, list, isDraft = true) {
  const container = document.getElementById(containerId);
  if (!container) return;
  container.replaceChildren();

  const providers = agentCatalog.providers || [
    { id: "claude", name: "Claude", kind: "webui" },
    { id: "chatgpt", name: "ChatGPT", kind: "webui" },
    { id: "gemini", name: "Gemini", kind: "webui" },
    { id: "deepseek", name: "DeepSeek", kind: "webui" },
    { id: "glm", name: "GLM", kind: "webui" },
  ];
  const models = (agentCatalog.models || [
    { id: "gemini-3.8-flash", name: "Gemini 3.8 Flash", allow_worker: true },
    { id: "gemini-4-hydrogen", name: "Gemini 4 Hydrogen", allow_worker: true },
    { id: "claude-sonnet-5.5", name: "Claude Sonnet 5.5", allow_worker: true },
    { id: "gpt-5.4-thinking", name: "GPT-5.4 Thinking", allow_worker: true },
    { id: "deepseek-r1", name: "DeepSeek R1", allow_worker: true },
  ]).filter((m) => m.allow_worker !== false && !String(m.id || "").toLowerCase().includes("argon"));

  list.forEach((item, idx) => {
    const row = el("div", "roster-row");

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
    provSel.addEventListener("change", () => {
      item.provider = provSel.value;
      if (isDraft && ["B", "C", "D"].includes(item.context_id)) {
        const legacy = document.getElementById(`provider-${item.context_id.toLowerCase()}`);
        if (legacy) legacy.value = provSel.value;
      }
    });

    const modSel = document.createElement("select");
    modSel.title = "เลือก Model เฉพาะสำหรับบทบาทนี้";
    const modelItems = models.some((m) => m.id === item.model)
      ? models
      : [...models, { id: item.model, name: item.model }];
    populateSelectOptions(modSel, modelItems, item.model || "gemini-3.8-flash", (m) => `${m.name || m.id}`);
    modSel.addEventListener("change", () => {
      item.model = modSel.value;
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
}

function applyTeamPreset(presetId) {
  const presets = agentCatalog.team_presets || [];
  const rolesById = Object.fromEntries((agentCatalog.roles || []).map((r) => [r.id, r]));
  const preset = presets.find((p) => p.id === presetId) || presets[0];

  if (preset && Array.isArray(preset.role_ids) && preset.role_ids.length) {
    draftRoster = preset.role_ids.map((rid) => {
      const r = rolesById[rid];
      return {
        context_id: rid,
        role: r?.name || rid,
        provider: r?.provider || "chatgpt",
        model: r?.model || "gemini-3.8-flash",
        task: r?.task || `Analyze from the perspective of ${rid}.`,
      };
    });
  } else {
    draftRoster = [
      { context_id: "B", role: "Analyst", provider: "claude", model: "claude-sonnet-5.5", task: "Propose solution with clear evidence and file references." },
      { context_id: "C", role: "Verifier", provider: "chatgpt", model: "gpt-5.4-thinking", task: "Verify assumptions, edge cases, and missing test coverage." },
      { context_id: "D", role: "Reviewer", provider: "gemini", model: "gemini-4-hydrogen", task: "Challenge risks, complexity, and practical tradeoffs." },
    ];
  }
  renderRosterList("dynamic-roster-list", draftRoster, true);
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
}

function renderCatalogStudio() {
  const rolesBox = document.getElementById("catalog-roles-list");
  if (rolesBox) {
    rolesBox.replaceChildren();
    (agentCatalog.roles || []).forEach((r) => {
      const card = el("div", "catalog-item-card");
      const info = el("div", "");
      info.appendChild(el("strong", "", `[${r.id}] ${r.name}`));
      info.appendChild(el("div", "help-text", `Provider: ${r.provider} · Model: ${r.model}`));
      info.appendChild(el("div", "help-text", r.task || ""));
      const acts = el("div", "catalog-item-actions");
      const editBtn = el("button", "btn btn-ghost btn-sm", "แก้ไข");
      editBtn.type = "button";
      editBtn.addEventListener("click", () => {
        document.getElementById("cat-role-id").value = r.id;
        document.getElementById("cat-role-name").value = r.name;
        document.getElementById("cat-role-provider").value = r.provider;
        document.getElementById("cat-role-model").value = r.model;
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
      const card = el("div", "catalog-item-card");
      const info = el("div", "");
      info.appendChild(el("strong", "", `${p.name} (${p.id}) [${p.kind}]`));
      info.appendChild(el("div", "help-text", `Default Model: ${p.default_model} · ${p.description || ""}`));
      const acts = el("div", "catalog-item-actions");
      const editBtn = el("button", "btn btn-ghost btn-sm", "แก้ไข");
      editBtn.type = "button";
      editBtn.addEventListener("click", () => {
        document.getElementById("cat-prov-id").value = p.id;
        document.getElementById("cat-prov-name").value = p.name;
        document.getElementById("cat-prov-kind").value = p.kind || "webui";
        document.getElementById("cat-prov-model").value = p.default_model || "gemini-3.8-flash";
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

  const modBox = document.getElementById("catalog-models-list");
  if (modBox) {
    modBox.replaceChildren();
    (agentCatalog.models || []).forEach((m) => {
      const card = el("div", "catalog-item-card");
      const info = el("div", "");
      info.appendChild(el("strong", "", `${m.name} (${m.id})`));
      const policyNote = m.allow_worker === false ? "🔒 Review & Merge Only" : `✓ Worker Allowed (${m.tier || "custom"})`;
      info.appendChild(el("div", "help-text", `Provider: ${m.provider} · ${policyNote}`));
      const acts = el("div", "catalog-item-actions");
      const editBtn = el("button", "btn btn-ghost btn-sm", "แก้ไข");
      editBtn.type = "button";
      editBtn.addEventListener("click", () => {
        document.getElementById("cat-model-id").value = m.id;
        document.getElementById("cat-model-name").value = m.name;
        document.getElementById("cat-model-provider").value = m.provider;
        document.getElementById("cat-model-tier").value = m.tier || "custom";
      });
      const delBtn = el("button", "btn btn-ghost btn-sm", "ลบ");
      delBtn.type = "button";
      delBtn.addEventListener("click", () => deleteCatalogEntry("models", m.id));
      acts.appendChild(editBtn);
      acts.appendChild(delBtn);
      card.appendChild(info);
      card.appendChild(acts);
      modBox.appendChild(card);
    });
  }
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
      const partCount = Number.isFinite(Number(j.participant_count)) ? Number(j.participant_count) : 3;
      item.innerHTML = `
        <div class="recent-item-title">${escapeHtml(j.case_id)}${escapeHtml(roundBadge)}</div>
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
      container.innerHTML = '<span class="empty-hint">No external MCP servers registered yet. Click "Load Lnwjud Preset" above to add Lnwjud.</span>';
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
      const batchSpan = el("span", "sup-meta-item", `Batch: ${j.batch_id || "-"} (#${j.batch_ordinal})`);
      const gateSpan = el("span", "sup-meta-item", `Gate: ${j.gate_verdict || j.current_state}`);
      metaRow.appendChild(modelSpan);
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

  // MCP Integrations bindings
  const lnwjudBtn = document.getElementById("load-lnwjud-preset-btn");
  if (lnwjudBtn) {
    lnwjudBtn.addEventListener("click", () => {
      document.getElementById("mcp-server-name").value = "lnwjud";
      document.getElementById("mcp-server-command").value = "npx";
      document.getElementById("mcp-server-args").value = "--no-install @engasnm111/lnwjud@1.0.0";
      document.getElementById("mcp-server-desc").value = "Lnwjud External MCP Server (@engasnm111/lnwjud@1.0.0)";
      document.getElementById("mcp-server-enabled").value = "false";
      showToast("Loaded Lnwjud preset! Click 'Save MCP Server' to register.");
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
  const refCatBtn = document.getElementById("refresh-catalog-btn");
  if (refCatBtn) refCatBtn.addEventListener("click", loadCatalog);

  const catRoleForm = document.getElementById("catalog-role-form");
  if (catRoleForm) {
    catRoleForm.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      try {
        const res = await api("/api/catalog", {
          method: "POST",
          body: JSON.stringify({
            action: "upsert",
            section: "roles",
            entry: {
              id: document.getElementById("cat-role-id").value.trim(),
              name: document.getElementById("cat-role-name").value.trim(),
              provider: document.getElementById("cat-role-provider").value,
              model: document.getElementById("cat-role-model").value,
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
      try {
        const res = await api("/api/catalog", {
          method: "POST",
          body: JSON.stringify({
            action: "upsert",
            section: "models",
            entry: {
              id: document.getElementById("cat-model-id").value.trim(),
              name: document.getElementById("cat-model-name").value.trim(),
              provider: document.getElementById("cat-model-provider").value,
              tier: document.getElementById("cat-model-tier").value,
              allow_worker: true,
            },
          }),
        });
        if (res.catalog) agentCatalog = res.catalog;
        populateAllCatalogControls();
        renderCatalogStudio();
        showToast("บันทึก Model ใหม่ลง Catalog เรียบร้อย!");
      } catch (err) {
        showToast(`บันทึก Model ไม่สำเร็จ: ${err.message}`);
      }
    });
  }

  loadWorkingDirectory();
  loadCatalog();
  loadWorkspaceContext();
  loadRecentJobs();
  loadRegistry();
  loadSupervisorJobs(true);
  syncWorkflowModeUI();

  supervisorPollingTimer = setInterval(() => {
    loadSupervisorJobs(false);
  }, 3000);
});
