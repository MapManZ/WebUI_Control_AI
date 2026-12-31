/* Production MV3 Content Script — WebUI A2A Wakeup Hint Receiver.
 *
 * Loaded into allowlisted WebUI documents via manifest.json `content_scripts`.
 * Security boundary:
 * - Holds ZERO signing keys, ZERO TaskStore session bindings, and ZERO owner credentials.
 * - Validates closed-schema wakeup hint fields and receiver identity.
 * - Forwards received hints to the extension service worker (`background.js`) via
 *   `chrome.runtime.sendMessage({ type: "orchestra:a2a_wakeup_ack", hint })`, which
 *   authenticates to the process-isolated `A2AControlPlaneServer` over loopback IPC.
 * - Returns an explicit acknowledgement contract (`accepted`, `wakeup_id`,
 *   `receiver_agent_id`, `control_plane_status`) ONLY after control-plane verification.
 */
(function (root) {
  "use strict";

  const REQUIRED_HINT_KEYS = [
    "schema_version",
    "kind",
    "wakeup_id",
    "wakeup_nonce",
    "task_id",
    "message_id",
    "correlation_id",
    "target_agent_id",
    "exact_sha",
    "created_at",
    "expires_at",
    "sig",
  ];

  function isValidWakeupHintShape(hint) {
    if (!hint || typeof hint !== "object" || Array.isArray(hint)) return false;
    const keys = Object.keys(hint);
    if (keys.length !== REQUIRED_HINT_KEYS.length) return false;
    for (const k of REQUIRED_HINT_KEYS) {
      if (!Object.prototype.hasOwnProperty.call(hint, k)) return false;
    }
    if (hint.schema_version !== "1.0" || hint.kind !== "a2a_wakeup_hint") return false;
    if (typeof hint.wakeup_id !== "string" || !hint.wakeup_id.trim()) return false;
    if (typeof hint.target_agent_id !== "string" || !hint.target_agent_id.trim()) return false;
    if (typeof hint.sig !== "string" || !hint.sig.trim()) return false;
    return true;
  }

  function installOrchestraWakeupReceiver(targetWindow, options) {
    const opts = options || {};
    const expectedAgentId = typeof opts.receiverAgentId === "string" ? opts.receiverAgentId.trim() : "";
    const sendToExtension =
      typeof opts.sendToExtension === "function"
        ? opts.sendToExtension
        : (msg) =>
            new Promise((resolve, reject) => {
              if (typeof chrome === "undefined" || !chrome.runtime || typeof chrome.runtime.sendMessage !== "function") {
                reject(new Error("chrome.runtime.sendMessage unavailable"));
                return;
              }
              chrome.runtime.sendMessage(msg, (resp) => {
                if (chrome.runtime.lastError) {
                  reject(new Error(chrome.runtime.lastError.message || "Extension messaging error"));
                  return;
                }
                resolve(resp);
              });
            });

    const seenWakeupIds = new Set();

    async function receiveWakeupHint(hint) {
      if (!isValidWakeupHintShape(hint)) {
        return { accepted: false, error: "invalid_wakeup_hint" };
      }
      if (expectedAgentId && hint.target_agent_id !== expectedAgentId) {
        return { accepted: false, error: "wakeup_target_mismatch" };
      }
      if (seenWakeupIds.has(hint.wakeup_id)) {
        return { accepted: false, error: "duplicate_wakeup_id" };
      }
      const ack = await sendToExtension({
        type: "orchestra:a2a_wakeup_ack",
        hint,
      });
      if (
        !ack ||
        ack.ok !== true ||
        !ack.result ||
        (ack.result.status !== "REVALIDATED_AND_ACKED" && ack.result.status !== "DUPLICATE_IGNORED") ||
        String(ack.result.wakeup_id || "") !== hint.wakeup_id
      ) {
        return {
          accepted: false,
          error: (ack && ack.error) || "control_plane_ack_rejected",
        };
      }
      seenWakeupIds.add(hint.wakeup_id);
      if (seenWakeupIds.size > 512) {
        const first = seenWakeupIds.values().next().value;
        if (first !== undefined) seenWakeupIds.delete(first);
      }
      return {
        accepted: true,
        wakeup_id: hint.wakeup_id,
        receiver_agent_id: expectedAgentId || hint.target_agent_id,
        control_plane_status: ack.result.status,
        message_id: ack.result.message ? ack.result.message.message_id : hint.message_id,
      };
    }

    if (targetWindow && typeof targetWindow === "object") {
      targetWindow.__orchestraA2AWakeupReceive = receiveWakeupHint;
    }

    // MV3 Isolated World message listener: receives `orchestra:deliver_wakeup_hint`
    // directly from the extension service worker via `chrome.tabs.sendMessage(..., { frameId: 0 })`.
    // Rejects any message carrying `sender.tab` so untrusted page/tab senders cannot spoof delivery.
    const runtimeOnMessage =
      (opts && opts.onMessage) ||
      (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.onMessage);
    if (runtimeOnMessage && typeof runtimeOnMessage.addListener === "function") {
      runtimeOnMessage.addListener((msg, sender, sendResponse) => {
        if (!msg || msg.type !== "orchestra:deliver_wakeup_hint") return false;
        if (sender && sender.tab) {
          sendResponse({ delivered: false, error: "untrusted_sender" });
          return false;
        }
        const hint = msg.wakeup_hint;
        const expectedUrl = typeof msg.expected_url === "string" ? msg.expected_url : "";
        const actualUrl =
          typeof location !== "undefined" && typeof location.href === "string"
            ? location.href
            : "";
        if (expectedUrl && actualUrl && actualUrl !== expectedUrl) {
          sendResponse({ delivered: false, error: "url_mismatch" });
          return false;
        }
        receiveWakeupHint(hint)
          .then((res) => {
            const ack = Boolean(
              res &&
                res.accepted === true &&
                hint &&
                String(res.wakeup_id || "") === hint.wakeup_id &&
                String(res.receiver_agent_id || "") === hint.target_agent_id
            );
            sendResponse({
              delivered: ack,
              wakeup_id: ack ? String(res.wakeup_id) : "",
              receiver_agent_id: ack ? String(res.receiver_agent_id) : "",
              control_plane_status: ack ? String(res.control_plane_status || "") : "",
              url: actualUrl || expectedUrl,
              error: ack ? "" : String((res && res.error) || "receiver_rejected"),
            });
          })
          .catch((err) => {
            sendResponse({
              delivered: false,
              error: (err && err.message) || "receiver_error",
            });
          });
        return true;
      });
    }
    return { receiveWakeupHint };
  }

  if (typeof module !== "undefined" && module.exports) {
    module.exports = { isValidWakeupHintShape, installOrchestraWakeupReceiver };
  }
  if (root && typeof root === "object") {
    root.OrchestraWakeupReceiver = { isValidWakeupHintShape, installOrchestraWakeupReceiver };
    if (typeof chrome !== "undefined" && chrome.runtime && typeof chrome.runtime.sendMessage === "function") {
      installOrchestraWakeupReceiver(root, {});
    }
  }
})(typeof window !== "undefined" ? window : globalThis);
