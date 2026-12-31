"use strict";

function validateAndNormalizeA2AIpcConfig(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error("malformed_a2a_ipc_config");
  }
  let parsed;
  try {
    parsed = new URL(String(raw.base_url || "").trim());
  } catch (_) {
    throw new Error("malformed_a2a_ipc_url");
  }
  if (parsed.protocol !== "http:" || parsed.username || parsed.password || parsed.hostname !== "127.0.0.1") {
    throw new Error("malformed_a2a_ipc_url");
  }
  const ipcPort = Number(parsed.port);
  if (!Number.isInteger(ipcPort) || ipcPort < 1 || ipcPort > 65535 ||
      (parsed.pathname !== "" && parsed.pathname !== "/") || parsed.search || parsed.hash) {
    throw new Error("malformed_a2a_ipc_url");
  }
  const endpoint = String(raw.endpoint || "").trim();
  const principal = String(raw.principal || "").trim();
  const sessionId = String(raw.session_id || "").trim();
  const sessionBinding = String(raw.session_binding || "").trim();
  const transportId = String(raw.transport_id || "authenticated_cdp_relay").trim();
  if (!endpoint || endpoint.length > 128 ||
      !principal || principal.length > 256 ||
      !sessionId || sessionId.length > 128 ||
      sessionBinding.length < 16 || sessionBinding.length > 256 ||
      !/^[A-Za-z0-9_.-]{1,64}$/.test(transportId)) {
    throw new Error("malformed_a2a_ipc_config");
  }
  return {
    base_url: `http://127.0.0.1:${ipcPort}`,
    endpoint,
    principal,
    session_id: sessionId,
    session_binding: sessionBinding,
    transport_id: transportId,
  };
}

async function provisionA2AIpcConfig(raw, storageLocal) {
  const storage = storageLocal || (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local);
  if (!storage || typeof storage.set !== "function") {
    throw new Error("chrome_storage_unavailable");
  }
  if (typeof storage.setAccessLevel !== "function") {
    throw new Error("trusted_storage_access_level_unavailable");
  }
  const normalized = validateAndNormalizeA2AIpcConfig(raw);
  await storage.setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" });
  await storage.set({ a2aIpcConfig: normalized });
  return {
    provisioned: true,
    base_url: normalized.base_url,
    endpoint: normalized.endpoint,
    transport_id: normalized.transport_id,
  };
}

async function clearA2AIpcConfig(storageLocal) {
  const storage = storageLocal || (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local);
  if (!storage || typeof storage.remove !== "function") {
    throw new Error("chrome_storage_unavailable");
  }
  await storage.remove("a2aIpcConfig");
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = { validateAndNormalizeA2AIpcConfig, provisionA2AIpcConfig, clearA2AIpcConfig };
}

if (typeof document !== "undefined" && typeof document.getElementById === "function") {
  const port = document.getElementById("port");
  const token = document.getElementById("token");
  const status = document.getElementById("status");
  const a2aBaseUrl = document.getElementById("a2a-base-url");
  const a2aEndpoint = document.getElementById("a2a-endpoint");
  const a2aPrincipal = document.getElementById("a2a-principal");
  const a2aSessionId = document.getElementById("a2a-session-id");
  const a2aSessionBinding = document.getElementById("a2a-session-binding");
  const a2aTransportId = document.getElementById("a2a-transport-id");
  const a2aStatus = document.getElementById("a2a-status");

  async function showConfig() {
    const config = await chrome.storage.local.get(["bridgeToken", "relayPort", "a2aIpcConfig"]);
    if (port) port.value = config.relayPort || 9222;
    if (status) status.textContent = config.bridgeToken ? "Credential configured." : "Not configured.";
    const ipc = config.a2aIpcConfig;
    if (ipc && typeof ipc === "object") {
      if (a2aBaseUrl) a2aBaseUrl.value = ipc.base_url || "";
      if (a2aEndpoint) a2aEndpoint.value = ipc.endpoint || "";
      if (a2aPrincipal) a2aPrincipal.value = ipc.principal || "";
      if (a2aSessionId) a2aSessionId.value = ipc.session_id || "";
      if (a2aTransportId) a2aTransportId.value = ipc.transport_id || "authenticated_cdp_relay";
      if (a2aStatus) a2aStatus.textContent = "A2A IPC session provisioned.";
    } else if (a2aStatus) {
      a2aStatus.textContent = "A2A IPC not configured.";
    }
  }

  const configForm = document.getElementById("config");
  if (configForm) {
    configForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      const number = Number(port.value);
      if (!Number.isInteger(number) || number < 1024 || number > 65535 ||
          [8765, 9121, 9122, 19322].includes(number) ||
          !/^[A-Za-z0-9_-]{32,128}$/.test(token.value)) {
        status.textContent = "Invalid port or bridge token.";
        return;
      }
      try {
        await chrome.storage.local.set({ bridgeToken: token.value, relayPort: number });
        token.value = "";
        status.textContent = "Saved. The extension will reconnect.";
      } catch (_) {
        status.textContent = "Could not save credential.";
      }
    });
  }

  const clearBtn = document.getElementById("clear");
  if (clearBtn) {
    clearBtn.addEventListener("click", async () => {
      await chrome.storage.local.remove("bridgeToken");
      token.value = "";
      status.textContent = "Credential removed.";
    });
  }

  const a2aForm = document.getElementById("a2a-ipc-config");
  if (a2aForm) {
    a2aForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      try {
        await provisionA2AIpcConfig({
          base_url: a2aBaseUrl.value,
          endpoint: a2aEndpoint.value,
          principal: a2aPrincipal.value,
          session_id: a2aSessionId.value,
          session_binding: a2aSessionBinding.value,
          transport_id: a2aTransportId.value,
        });
        a2aSessionBinding.value = "";
        a2aStatus.textContent = "A2A IPC session provisioned.";
      } catch (err) {
        a2aStatus.textContent = "Invalid A2A IPC configuration: " + ((err && err.message) || "rejected");
      }
    });
  }

  const a2aClearBtn = document.getElementById("a2a-clear");
  if (a2aClearBtn) {
    a2aClearBtn.addEventListener("click", async () => {
      await clearA2AIpcConfig();
      if (a2aSessionBinding) a2aSessionBinding.value = "";
      if (a2aStatus) a2aStatus.textContent = "A2A IPC session removed.";
    });
  }

  showConfig().catch(() => {
    if (status) status.textContent = "Could not read configuration.";
  });
}
