"use strict";
const port = document.getElementById("port");
const token = document.getElementById("token");
const status = document.getElementById("status");
async function showConfig() {
  const config = await chrome.storage.local.get(["bridgeToken", "relayPort"]);
  port.value = config.relayPort || 9222;
  status.textContent = config.bridgeToken ? "Credential configured." : "Not configured.";
}
document.getElementById("config").addEventListener("submit", async (event) => {
  event.preventDefault();
  const number = Number(port.value);
  if (!Number.isInteger(number) || number < 1024 || number > 65535 ||
      [8765, 9121, 9122, 19322].includes(number) ||
      !/^[A-Za-z0-9_-]{32,128}$/.test(token.value)) {
    status.textContent = "Invalid port or bridge token.";
    return;
  }
  try {
    await chrome.storage.local.set({bridgeToken: token.value, relayPort: number});
    token.value = "";
    status.textContent = "Saved. The extension will reconnect.";
  } catch (_) {
    status.textContent = "Could not save credential.";
  }
});
document.getElementById("clear").addEventListener("click", async () => {
  await chrome.storage.local.remove("bridgeToken");
  token.value = "";
  status.textContent = "Credential removed.";
});
showConfig().catch(() => { status.textContent = "Could not read configuration."; });
