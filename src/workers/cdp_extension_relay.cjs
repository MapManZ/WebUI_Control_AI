"use strict";
/**
 * Local CDP Extension Relay Server for WebUI Control AI.
 *
 * Exposes standard CDP HTTP (/json/version, /json/list, /json/new) and WebSocket
 * (/devtools/page/<tabId>) endpoints backed by an already-running Chromium browser
 * via our unpacked MV3 extension connected on /__extension_bridge.
 */
const http = require("node:http");
const crypto = require("node:crypto");

const WS_MAGIC = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

const MAX_WS_MESSAGE_BYTES = 16 * 1024 * 1024;
const MAX_PENDING_EXTENSION_REQUESTS = 32;
const AUTH_PROTOCOL = "orchestra-cdp-v2";
const TOKEN_RE = /^[A-Za-z0-9_-]{32,128}$/;

function normalizeLoopbackHost(rawHost) {
  const host = String(rawHost || "127.0.0.1").trim();
  if (host !== "127.0.0.1" && host !== "localhost") {
    throw new Error("Refusing non-loopback --host (must be 127.0.0.1 or localhost): " + host);
  }
  return "127.0.0.1";
}

function isLoopbackHostHeader(hostHeader) {
  if (typeof hostHeader !== "string" || !hostHeader.trim()) return false;
  const host = hostHeader.trim();
  let hostVal;
  if (host.startsWith("[")) {
    const bracketIdx = host.indexOf("]");
    hostVal = bracketIdx !== -1 ? host.slice(1, bracketIdx) : host;
  } else {
    hostVal = host.split(":")[0];
  }
  const lowered = hostVal.toLowerCase();
  return lowered === "127.0.0.1" || lowered === "localhost" || lowered === "::1";
}

function hasWsToken(req, expected) {
  const raw = req.headers["sec-websocket-protocol"];
  if (typeof raw !== "string") return false;
  const protocols = raw.split(",").map((s) => s.trim());
  return protocols.length === 2 && protocols[0] === AUTH_PROTOCOL &&
    constantTimeTokenMatch(protocols[1], "auth." + expected);
}

function constantTimeTokenMatch(provided, expected) {
  if (typeof provided !== "string" || typeof expected !== "string" || !expected) return false;
  const a = Buffer.from(provided, "utf8");
  const b = Buffer.from(expected, "utf8");
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function parseArgs(argv) {
  let port = 9222;
  let host = "127.0.0.1";
  let extensionId = process.env.ORCHESTRA_CDP_EXTENSION_ID || "";
  const bridgeToken = process.env.ORCHESTRA_CDP_BRIDGE_TOKEN || "";
  const workerToken = process.env.ORCHESTRA_CDP_WORKER_TOKEN || "";
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--port" && i + 1 < argv.length) {
      port = Number(argv[++i]);
    } else if (argv[i] === "--host" && i + 1 < argv.length) {
      host = String(argv[++i]);
    } else if (argv[i] === "--extension-id" && i + 1 < argv.length) {
      extensionId = String(argv[++i]).trim();
    } else {
      throw new Error("Unknown relay option (credentials must be supplied in the environment)");
    }
  }
  if (!Number.isInteger(port) || port < 1024 || port > 65535 || [8765, 9121, 9122, 19322].includes(port)) {
    throw new Error("Invalid --port: " + port);
  }
  return { port, host: normalizeLoopbackHost(host), extensionId, bridgeToken, workerToken };
}

function encodeWsFrame(opcode, payloadBuf) {
  const payload = Buffer.isBuffer(payloadBuf) ? payloadBuf : Buffer.from(String(payloadBuf || ""), "utf8");
  const len = payload.length;
  let header;
  if (len < 126) {
    header = Buffer.alloc(2);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = len;
  } else if (len < 65536) {
    header = Buffer.alloc(4);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([header, payload]);
}

function attachWsDecoder(socket, onTextMessage, onClose) {
  let buffer = Buffer.alloc(0);
  let closed = false;
  let fragChunks = [];
  let fragBytes = 0;

  const cleanup = () => {
    if (closed) return;
    closed = true;
    onClose();
  };

  const sendFrame = (opcode, data) => {
    if (closed || socket.destroyed) return;
    try {
      socket.write(encodeWsFrame(opcode, data));
    } catch (_) {
      cleanup();
    }
  };

  socket.on("data", (chunk) => {
    buffer = Buffer.concat([buffer, chunk]);
    if (buffer.length > MAX_WS_MESSAGE_BYTES + 1024) {
      socket.destroy();
      cleanup();
      return;
    }
    while (buffer.length >= 2) {
      const b0 = buffer[0];
      const b1 = buffer[1];
      const fin = Boolean(b0 & 0x80);
      const opcode = b0 & 0x0f;
      const masked = Boolean(b1 & 0x80);
      let length = b1 & 0x7f;
      let offset = 2;

      if (length === 126) {
        if (buffer.length < 4) return;
        length = buffer.readUInt16BE(2);
        offset = 4;
      } else if (length === 127) {
        if (buffer.length < 10) return;
        const bigLen = buffer.readBigUInt64BE(2);
        if (bigLen > BigInt(16 * 1024 * 1024)) {
          socket.destroy();
          return;
        }
        length = Number(bigLen);
        offset = 10;
      }

      const maskPos = offset;
      if (masked) offset += 4;
      if (buffer.length < offset + length) return;

      const payload = Buffer.from(buffer.subarray(offset, offset + length));
      if (masked) {
        const maskKey = buffer.subarray(maskPos, maskPos + 4);
        for (let i = 0; i < payload.length; i++) {
          payload[i] ^= maskKey[i & 3];
        }
      }
      buffer = buffer.subarray(offset + length);

      if (opcode === 0x8) {
        sendFrame(0x8, Buffer.alloc(0));
        socket.end();
        cleanup();
        return;
      }
      if (opcode === 0x9) {
        sendFrame(0xA, payload);
        continue;
      }
      if (opcode === 0xA) {
        continue;
      }
      if (opcode === 0x1 || opcode === 0x0) {
        fragBytes += payload.length;
        if (fragBytes > MAX_WS_MESSAGE_BYTES) {
          socket.destroy();
          cleanup();
          return;
        }
        fragChunks.push(payload);
        if (fin) {
          const fullText = Buffer.concat(fragChunks).toString("utf8");
          fragChunks = [];
          fragBytes = 0;
          onTextMessage(fullText);
        }
      }
    }
  });

  socket.on("close", cleanup);
  socket.on("error", cleanup);
  socket.on("end", cleanup);

  return {
    sendText: (text) => sendFrame(0x1, Buffer.from(String(text), "utf8")),
    close: () => {
      try {
        sendFrame(0x8, Buffer.alloc(0));
        socket.end();
      } catch (_) {}
      cleanup();
    },
  };
}

function createRelayServer({
  host = "127.0.0.1",
  port = 9222,
  extensionId = process.env.ORCHESTRA_CDP_EXTENSION_ID || "",
  bridgeToken = process.env.ORCHESTRA_CDP_BRIDGE_TOKEN || "",
  workerToken = process.env.ORCHESTRA_CDP_WORKER_TOKEN || "",
} = {}) {
  host = normalizeLoopbackHost(host);
  extensionId = String(extensionId || "").trim();
  bridgeToken = String(bridgeToken || "");
  workerToken = String(workerToken || "");
  if (!/^[a-p]{32}$/.test(extensionId) || !TOKEN_RE.test(bridgeToken) ||
      !TOKEN_RE.test(workerToken) || constantTimeTokenMatch(bridgeToken, workerToken)) {
    throw new Error("CDP relay requires extension ID and distinct valid bridge/worker credentials");
  }
  let extConn = null;
  let extReqSeq = 0;
  let bridgeGeneration = 0;
  const extPending = new Map();
  // One owner per tab; retain ownership until any in-flight action settles.
  const pageOwners = new Map();
  const MAX_PAGE_OWNERS = 128;
  // Server-tracked launched tab document bindings (cleared on bridge reconnect).
  const launchedBindings = new Map();
  const MAX_LAUNCHED_BINDINGS = 256;
  const MAX_HTTP_BODY_BYTES = 64 * 1024;

  function readJsonBody(req) {
    return new Promise((resolve, reject) => {
      const ct = String(req.headers["content-type"] || "").toLowerCase();
      if (!ct.startsWith("application/json")) {
        reject(Object.assign(new Error("Content-Type must be application/json"), { statusCode: 415 }));
        return;
      }
      const chunks = [];
      let total = 0;
      req.on("data", (chunk) => {
        total += chunk.length;
        if (total > MAX_HTTP_BODY_BYTES) {
          req.destroy();
          reject(Object.assign(new Error("Request body exceeds limit"), { statusCode: 413 }));
          return;
        }
        chunks.push(chunk);
      });
      req.on("end", () => {
        try {
          const text = Buffer.concat(chunks).toString("utf8");
          const parsed = JSON.parse(text || "{}");
          if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
            reject(Object.assign(new Error("JSON body must be an object"), { statusCode: 400 }));
            return;
          }
          resolve(parsed);
        } catch (_) {
          reject(Object.assign(new Error("Invalid JSON body"), { statusCode: 400 }));
        }
      });
      req.on("error", () => reject(Object.assign(new Error("Request read error"), { statusCode: 400 })));
    });
  }

  function sendToExtension(action, payload, timeoutMs = 15000) {
    if (!extConn) {
      return Promise.reject(new Error("Browser extension bridge is not connected to relay"));
    }
    if (extPending.size >= MAX_PENDING_EXTENSION_REQUESTS) {
      return Promise.reject(new Error("Extension bridge request budget exceeded"));
    }
    const reqId = "ext-" + (++extReqSeq);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        extPending.delete(reqId);
        reject(new Error("Extension bridge request timed out: " + action));
      }, timeoutMs);
      extPending.set(reqId, { resolve, reject, timer });
      extConn.sendText(JSON.stringify({ reqId, action, payload: payload || {} }));
    });
  }

  function rejectAllExtPending(reason) {
    for (const entry of extPending.values()) {
      clearTimeout(entry.timer);
      entry.reject(new Error(reason));
    }
    extPending.clear();
  }

  function writeJson(res, statusCode, obj, extraHeaders = {}) {
    const body = Buffer.from(JSON.stringify(obj), "utf8");
    res.writeHead(statusCode, {
      "Content-Type": "application/json; charset=utf-8",
      "Content-Length": String(body.length),
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
      ...extraHeaders,
    });
    res.end(body);
  }

  const server = http.createServer(async (req, res) => {
    if (!isLoopbackHostHeader(req.headers.host)) {
      writeJson(res, 403, { error: "Forbidden: Invalid Host header" });
      return;
    }
    const reqOrigin = req.headers.origin;
    if (typeof reqOrigin === "string" && reqOrigin.trim()) {
      writeJson(res, 403, { error: "Forbidden: Cross-origin requests rejected" });
      return;
    }
    const fetchSite = req.headers["sec-fetch-site"];
    if (typeof fetchSite === "string" && fetchSite.trim().toLowerCase() !== "none") {
      writeJson(res, 403, { error: "Forbidden: Untrusted Sec-Fetch-Site" });
      return;
    }

    const rawUrl = req.url || "/";
    const qIdx = rawUrl.indexOf("?");
    const pathname = qIdx >= 0 ? rawUrl.slice(0, qIdx) : rawUrl;
    const rawQuery = qIdx >= 0 ? rawUrl.slice(qIdx + 1) : "";
    const boundPort = server.address() ? server.address().port : port;

    if (pathname === "/json/version") {
      writeJson(res, 200, {
        Browser: "WebUI-Control-AI/Extension-Relay-1.0",
        "Protocol-Version": "1.3",
        mode: "extension_relay",
        extension_connected: Boolean(extConn),
        authentication_required: true,
        document_binding: "cdp_unique_context_v1",
        restore_verification_supported: true,
        tab_close_supported: true,
        wakeup_hint_supported: true,
      });
      return;
    }

    if (!constantTimeTokenMatch(req.headers["x-orchestra-worker-token"], workerToken)) {
      writeJson(res, 403, { error: "Forbidden: worker authentication required" });
      return;
    }
    if (pathname === "/json/list" || pathname === "/json") {
      if (!extConn) {
        writeJson(res, 200, []);
        return;
      }
      try {
        const tabs = await sendToExtension("list_tabs", {});
        const mapped = (Array.isArray(tabs) ? tabs : []).map((t) => {
          const tid = String(t.id);
          const item = {
            id: tid,
            type: "page",
            title: String(t.title || ""),
            url: String(t.url || ""),
            webSocketDebuggerUrl: `ws://${host}:${boundPort}/devtools/page/${encodeURIComponent(tid)}`,
          };
          const tracked = launchedBindings.get(tid);
          if (tracked && tracked.bridgeGeneration === bridgeGeneration) {
            item.document_binding_id = tracked.bindingId;
          }
          return item;
        });
        writeJson(res, 200, mapped);
      } catch (err) {
        writeJson(res, 502, { error: (err && err.message) || "Failed to list tabs from extension" });
      }
      return;
    }

    if (pathname === "/json/new") {
      if (req.method !== "PUT") {
        writeJson(res, 405, { error: "Method Not Allowed: /json/new requires PUT" }, { Allow: "PUT" });
        return;
      }
      if (!extConn) {
        writeJson(res, 503, { error: "Browser extension bridge is not connected" });
        return;
      }
      let targetUrl = "about:blank";
      if (rawQuery) {
        try {
          targetUrl = decodeURIComponent(rawQuery);
        } catch (_) {
          targetUrl = rawQuery;
        }
      }
      try {
        const u = new URL(targetUrl);
        if (u.protocol !== "https:" && u.protocol !== "http:") {
          writeJson(res, 400, { error: "Only HTTP/HTTPS URLs are supported" });
          return;
        }
      } catch (_) {
        writeJson(res, 400, { error: "Invalid target URL for /json/new" });
        return;
      }
      try {
        const bindingId = crypto.randomBytes(24).toString("hex");
        const created = await sendToExtension("open_tab", { url: targetUrl, active: false, bindingId });
        const tabIdStr = String(created.id);
        const tabUrl = String(created.url || targetUrl);
        const respObj = {
          id: tabIdStr,
          type: "page",
          title: String(created.title || ""),
          url: tabUrl,
          webSocketDebuggerUrl: `ws://${host}:${boundPort}/devtools/page/${encodeURIComponent(tabIdStr)}`,
        };
        if (typeof created.document_binding_id === "string" && /^[a-f0-9]{48}$/.test(created.document_binding_id)) {
          if (launchedBindings.size >= MAX_LAUNCHED_BINDINGS) {
            const oldestKey = launchedBindings.keys().next().value;
            if (oldestKey !== undefined) launchedBindings.delete(oldestKey);
          }
          launchedBindings.set(tabIdStr, {
            bindingId: created.document_binding_id,
            url: tabUrl,
            bridgeGeneration,
          });
          respObj.document_binding_id = created.document_binding_id;
        }
        writeJson(res, 200, respObj);
      } catch (err) {
        writeJson(res, 502, { error: (err && err.message) || "Failed to open tab via extension" });
      }
      return;
    }

    if (pathname === "/orchestra/verify-restore") {
      if (req.method !== "POST") {
        writeJson(res, 405, { error: "Method Not Allowed: /orchestra/verify-restore requires POST" }, { Allow: "POST" });
        return;
      }
      if (!extConn) {
        writeJson(res, 503, { verified: false, error: "Browser extension bridge is not connected" });
        return;
      }
      let body;
      try {
        body = await readJsonBody(req);
      } catch (err) {
        writeJson(res, err.statusCode || 400, { verified: false, error: err.message || "Invalid request body" });
        return;
      }
      const tabIdStr = String(body.tab_id || "").trim();
      const expectedUrl = String(body.expected_url || "").trim();
      const expectedBinding = String(body.expected_document_binding || "").trim();
      const challengeNonce = String(body.restore_challenge_nonce || "").trim();
      const expectedHandoffSha = String(body.expected_handoff_sha256 || "").trim();
      const expectedTaskSnap = String(body.expected_task_snapshot_hash || "").trim();
      const expectedEvHash = body.expected_evidence_hash === null || body.expected_evidence_hash === undefined
        ? null
        : String(body.expected_evidence_hash).trim();

      if (!/^[1-9][0-9]{0,15}$/.test(tabIdStr) || !Number.isSafeInteger(Number(tabIdStr))) {
        writeJson(res, 400, { verified: false, error: "Invalid tab_id" });
        return;
      }
      if (!/^[a-f0-9]{48}$/.test(expectedBinding)) {
        writeJson(res, 400, { verified: false, error: "Invalid expected_document_binding" });
        return;
      }
      const tracked = launchedBindings.get(tabIdStr);
      if (!tracked || tracked.bridgeGeneration !== bridgeGeneration ||
          !constantTimeTokenMatch(tracked.bindingId, expectedBinding)) {
        writeJson(res, 403, { verified: false, error: "Target document_binding_id is unknown or invalidated by bridge reconnect" });
        return;
      }
      if (pageOwners.has(tabIdStr)) {
        writeJson(res, 409, { verified: false, error: "Target tab currently has an active exclusive page owner" });
        return;
      }
      const verifyOwner = { verifying: true };
      pageOwners.set(tabIdStr, verifyOwner);
      let verifyUncertain = false;
      try {
        const verified = await sendToExtension("verify_restore", {
          tabId: Number(tabIdStr),
          expectedUrl,
          bindingId: expectedBinding,
          restore_challenge_nonce: challengeNonce,
          expected_handoff_sha256: expectedHandoffSha,
          expected_task_snapshot_hash: expectedTaskSnap,
          expected_evidence_hash: expectedEvHash,
        });
        writeJson(res, 200, verified);
      } catch (err) {
        if (/timed out|disconnected|not connected/i.test(String(err && err.message))) {
          verifyUncertain = true;
        }
        writeJson(res, 502, { verified: false, error: (err && err.message) || "Extension restore verification failed" });
      } finally {
        if (!verifyUncertain && pageOwners.get(tabIdStr) === verifyOwner) {
          pageOwners.delete(tabIdStr);
        }
      }
      return;
    }

    if (pathname === "/orchestra/close-tab") {
      if (req.method !== "POST") {
        writeJson(res, 405, { error: "Method Not Allowed: /orchestra/close-tab requires POST" }, { Allow: "POST" });
        return;
      }
      if (!extConn) {
        writeJson(res, 503, { closed: false, error: "Browser extension bridge is not connected" });
        return;
      }
      let body;
      try {
        body = await readJsonBody(req);
      } catch (err) {
        writeJson(res, err.statusCode || 400, { closed: false, error: err.message || "Invalid request body" });
        return;
      }
      const tabIdStr = String(body.tab_id || "").trim();
      const expectedUrl = String(body.expected_url || "").trim();
      const expectedBinding = String(body.expected_document_binding || "").trim();

      if (!/^[1-9][0-9]{0,15}$/.test(tabIdStr) || !Number.isSafeInteger(Number(tabIdStr))) {
        writeJson(res, 400, { closed: false, error: "Invalid tab_id" });
        return;
      }
      if (!/^[a-f0-9]{48}$/.test(expectedBinding)) {
        writeJson(res, 400, { closed: false, error: "Invalid expected_document_binding" });
        return;
      }
      const tracked = launchedBindings.get(tabIdStr);
      if (!tracked || tracked.bridgeGeneration !== bridgeGeneration ||
          !constantTimeTokenMatch(tracked.bindingId, expectedBinding)) {
        writeJson(res, 403, { closed: false, error: "Refusing to close untracked tab or mismatched document_binding_id" });
        return;
      }
      if (pageOwners.has(tabIdStr)) {
        writeJson(res, 409, { closed: false, error: "Target tab currently has an active exclusive page owner" });
        return;
      }
      const closeOwner = { closing: true };
      pageOwners.set(tabIdStr, closeOwner);
      let closeUncertain = false;
      try {
        const closedRes = await sendToExtension("close_tab", {
          tabId: Number(tabIdStr),
          expectedUrl: expectedUrl || tracked.url,
          bindingId: expectedBinding,
        });
        launchedBindings.delete(tabIdStr);
        writeJson(res, 200, { closed: Boolean(closedRes && closedRes.closed !== false), tab_id: tabIdStr });
      } catch (err) {
        if (/timed out|disconnected|not connected/i.test(String(err && err.message))) {
          closeUncertain = true;
        }
        writeJson(res, 502, { closed: false, error: (err && err.message) || "Extension close_tab failed" });
      } finally {
        if (!closeUncertain && pageOwners.get(tabIdStr) === closeOwner) {
          pageOwners.delete(tabIdStr);
        }
      }
      return;
    }

    if (pathname === "/orchestra/wakeup-hint") {
      if (req.method !== "POST") {
        writeJson(res, 405, { delivered: false, error: "Method Not Allowed: /orchestra/wakeup-hint requires POST" }, { Allow: "POST" });
        return;
      }
      if (!extConn) {
        writeJson(res, 503, { delivered: false, error: "Browser extension bridge is not connected" });
        return;
      }
      let body;
      try {
        body = await readJsonBody(req);
      } catch (err) {
        writeJson(res, err.statusCode || 400, { delivered: false, error: err.message || "Invalid request body" });
        return;
      }
      const tabIdStr = String(body.tab_id || "").trim();
      const expectedUrl = String(body.expected_url || "").trim();
      const expectedBinding = String(body.expected_document_binding || "").trim();
      const wakeupHint = body.wakeup_hint;

      if (!/^[1-9][0-9]{0,15}$/.test(tabIdStr) || !Number.isSafeInteger(Number(tabIdStr))) {
        writeJson(res, 400, { delivered: false, error: "Invalid tab_id" });
        return;
      }
      if (!/^[a-f0-9]{48}$/.test(expectedBinding)) {
        writeJson(res, 400, { delivered: false, error: "Invalid expected_document_binding" });
        return;
      }
      if (!wakeupHint || typeof wakeupHint !== "object" || Array.isArray(wakeupHint) || typeof wakeupHint.wakeup_id !== "string" || !wakeupHint.wakeup_id.trim()) {
        writeJson(res, 400, { delivered: false, error: "Invalid wakeup_hint object" });
        return;
      }
      const tracked = launchedBindings.get(tabIdStr);
      if (!tracked || tracked.bridgeGeneration !== bridgeGeneration ||
          !constantTimeTokenMatch(tracked.bindingId, expectedBinding)) {
        writeJson(res, 403, { delivered: false, error: "Target document_binding_id is unknown or invalidated by bridge reconnect" });
        return;
      }
      if (expectedUrl !== tracked.url) {
        writeJson(res, 403, { delivered: false, error: "Target expected_url does not match bound tab URL" });
        return;
      }
      if (pageOwners.has(tabIdStr)) {
        writeJson(res, 409, { delivered: false, error: "Target tab currently has an active exclusive page owner" });
        return;
      }
      const wakeupOwner = { wakeup: true };
      pageOwners.set(tabIdStr, wakeupOwner);
      let deliveryUncertain = false;
      try {
        const deliveredRes = await sendToExtension("deliver_wakeup_hint", {
          tabId: Number(tabIdStr),
          expectedUrl,
          bindingId: expectedBinding,
          wakeup_hint: wakeupHint,
        });
        const ok = Boolean(deliveredRes && deliveredRes.delivered === true);
        if (!ok) {
          writeJson(res, 502, { delivered: false, error: "Extension did not confirm wakeup_hint delivery" });
          return;
        }
        writeJson(res, 200, {
          delivered: true,
          tab_id: tabIdStr,
          document_binding_id: expectedBinding,
          wakeup_id: wakeupHint.wakeup_id,
          receiver_agent_id: String(deliveredRes.receiver_agent_id || ""),
          control_plane_status: String(deliveredRes.control_plane_status || ""),
        });
      } catch (err) {
        if (/timed out|disconnected|not connected/i.test(String(err && err.message))) {
          deliveryUncertain = true;
        }
        writeJson(res, 502, { delivered: false, error: (err && err.message) || "Extension deliver_wakeup_hint failed" });
      } finally {
        if (!deliveryUncertain && pageOwners.get(tabIdStr) === wakeupOwner) {
          pageOwners.delete(tabIdStr);
        }
      }
      return;
    }

    writeJson(res, 404, { error: "Not found" });
  });

  server.on("upgrade", (req, socket) => {
    if (!isLoopbackHostHeader(req.headers.host)) {
      socket.write("HTTP/1.1 403 Forbidden\r\n\r\n");
      socket.destroy();
      return;
    }
    const fetchSite = req.headers["sec-fetch-site"];
    if (typeof fetchSite === "string" && fetchSite.trim().toLowerCase() !== "none") {
      socket.write("HTTP/1.1 403 Forbidden\r\n\r\n");
      socket.destroy();
      return;
    }

    const rawReqUrl = req.url || "/";
    const qIdx = rawReqUrl.indexOf("?");
    const pathname = qIdx >= 0 ? rawReqUrl.slice(0, qIdx) : rawReqUrl;
    const isBridge = pathname === "/__extension_bridge";
    const pageMatch = pathname.match(/^\/devtools\/page\/([^/]+)$/);
    if (!isBridge && !pageMatch) {
      socket.write("HTTP/1.1 404 Not Found\r\n\r\n");
      socket.destroy();
      return;
    }

    let tabId = null;
    if (pageMatch) {
      try {
        tabId = decodeURIComponent(pageMatch[1]);
        if (!/^[1-9][0-9]{0,15}$/.test(tabId) || !Number.isSafeInteger(Number(tabId))) {
          throw new Error("Invalid tab identifier");
        }
      } catch (_) {
        socket.write("HTTP/1.1 400 Bad Request\r\n\r\n");
        socket.destroy();
        return;
      }
    }

    if (qIdx >= 0) {
      socket.write("HTTP/1.1 400 Bad Request\r\n\r\n");
      socket.destroy();
      return;
    }
    const reqOrigin = req.headers.origin;
    if (pageMatch) {
      if ((typeof reqOrigin === "string" && reqOrigin.trim()) || !hasWsToken(req, workerToken)) {
        socket.write("HTTP/1.1 403 Forbidden\r\n\r\n");
        socket.destroy();
        return;
      }
    } else if (isBridge) {
      if (reqOrigin !== `chrome-extension://${extensionId}` || !hasWsToken(req, bridgeToken)) {
        socket.write("HTTP/1.1 403 Forbidden\r\n\r\n");
        socket.destroy();
        return;
      }
    }

    const wsKey = req.headers["sec-websocket-key"];
    if (!wsKey || typeof wsKey !== "string") {
      socket.write("HTTP/1.1 400 Bad Request\r\n\r\n");
      socket.destroy();
      return;
    }

    const acceptKey = crypto.createHash("sha1").update(wsKey + WS_MAGIC).digest("base64");
    socket.write(
      "HTTP/1.1 101 Switching Protocols\r\n" +
        "Upgrade: websocket\r\n" +
        "Connection: Upgrade\r\n" +
        `Sec-WebSocket-Accept: ${acceptKey}\r\n` +
        `Sec-WebSocket-Protocol: ${AUTH_PROTOCOL}\r\n\r\n`
    );

    if (isBridge) {
      if (extConn) {
        const prev = extConn;
        extConn = null;
        rejectAllExtPending("Extension bridge disconnected: replaced by newer connection");
        prev.close();
      }
      let myConn = null;
      myConn = attachWsDecoder(
        socket,
        (text) => {
          let msg;
          try {
            msg = JSON.parse(text);
          } catch (_) {
            return;
          }
          if (extConn !== myConn || !msg || typeof msg.reqId !== "string" || typeof msg.ok !== "boolean") return;
          const waiter = extPending.get(msg.reqId);
          if (!waiter) return;
          extPending.delete(msg.reqId);
          clearTimeout(waiter.timer);
          if (msg.ok) {
            waiter.resolve(msg.data);
          } else {
            waiter.reject(new Error(msg.error || "Extension action failed"));
          }
        },
        () => {
          if (extConn === myConn) {
            extConn = null;
            rejectAllExtPending("Extension bridge disconnected");
          }
        }
      );
      extConn = myConn;
      bridgeGeneration += 1;
      launchedBindings.clear();
      return;
    }

    if (pageMatch) {
      let clientConn = null;
      let boundTarget = null;
      let closed = false;
      let busy = false;
      let uncertain = false;
      const owner = {};
      const bindingId = crypto.randomBytes(24).toString("hex");
      let ownerGeneration = null;
      const releaseOwner = () => {
        if (closed && !busy && !uncertain && pageOwners.get(tabId) === owner) {
          pageOwners.delete(tabId);
        }
      };
      clientConn = attachWsDecoder(
        socket,
        async (text) => {
          let msg;
          try {
            msg = JSON.parse(text);
          } catch (_) {
            return;
          }
          if (!msg || msg.id === undefined || closed) return;
          let entered = false;
          try {
            if (busy || uncertain || (pageOwners.has(tabId) && pageOwners.get(tabId) !== owner)) {
              throw new Error("Browser tab already has an active owner or unresolved action");
            }
            if (typeof msg.expectedUrl !== "string" || msg.expectedUrl.length > 4096 ||
                (boundTarget !== null && boundTarget !== msg.expectedUrl)) {
              throw new Error("Missing or changed browser target binding");
            }
            const target = new URL(msg.expectedUrl);
            if (!["http:", "https:"].includes(target.protocol) || target.username || target.password || target.hash) {
              throw new Error("Invalid browser target binding");
            }
            if (msg.method !== "Orchestra.action") throw new Error("Raw CDP methods are not exposed by this relay");
            if (!msg.params || typeof msg.params !== "object" || Array.isArray(msg.params) ||
                Object.keys(msg.params).length !== 2 || typeof msg.params.name !== "string" ||
                !Object.hasOwn(msg.params, "args")) throw new Error("Invalid restricted browser action");
            if (!pageOwners.has(tabId) && pageOwners.size >= MAX_PAGE_OWNERS) {
              throw new Error("Browser tab ownership budget exceeded");
            }
            if (ownerGeneration !== null && ownerGeneration !== bridgeGeneration) {
              throw new Error("Browser document binding invalidated by extension reconnect");
            }
            if (!extConn) throw new Error("Browser extension bridge is not connected");
            boundTarget = msg.expectedUrl;
            ownerGeneration = bridgeGeneration;
            pageOwners.set(tabId, owner);
            busy = entered = true;
            const out = await sendToExtension("cdp_command", {
              tabId,
              expectedUrl: boundTarget,
              bindingId,
              method: msg.method,
              params: msg.params || {},
            });
            clientConn.sendText(
              JSON.stringify({
                id: msg.id,
                result: (out && out.result !== undefined) ? out.result : (out || {}),
              })
            );
          } catch (err) {
            // A timed out/disconnected bridge cannot attest that a browser
            // mutation finished. Quarantine this tab until operator restart.
            if (entered && /timed out|disconnected|not connected/i.test(String(err && err.message))) {
              uncertain = true;
            }
            clientConn.sendText(
              JSON.stringify({
                id: msg.id,
                error: { message: (err && err.message) || "CDP relay error" },
              })
            );
          } finally {
            if (entered) {
              busy = false;
              releaseOwner();
            }
          }
        },
        () => { closed = true; releaseOwner(); }
      );
      return;
    }

    socket.end();
  });

  return server;
}

if (require.main === module) {
  const { host, port, extensionId, bridgeToken, workerToken } = parseArgs(process.argv.slice(2));
  const srv = createRelayServer({ host, port, extensionId, bridgeToken, workerToken });
  srv.listen(port, host, () => {
    const actualPort = srv.address().port;
    process.stdout.write(
      JSON.stringify({
        ok: true,
        mode: "extension_relay",
        host,
        port: actualPort,
        bridge_ws: `ws://${host}:${actualPort}/__extension_bridge`,
      }) + "\n"
    );
  });
}

module.exports = { createRelayServer };
