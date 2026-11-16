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

function parseArgs(argv) {
  let port = 9222;
  let host = "127.0.0.1";
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--port" && i + 1 < argv.length) {
      port = Number(argv[++i]);
    } else if (argv[i] === "--host" && i + 1 < argv.length) {
      host = String(argv[++i]);
    }
  }
  if (!Number.isInteger(port) || port < 1024 || port > 65535) {
    throw new Error("Invalid --port: " + port);
  }
  return { port, host };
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
        fragChunks.push(payload);
        if (fin) {
          const fullText = Buffer.concat(fragChunks).toString("utf8");
          fragChunks = [];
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

function createRelayServer({ host = "127.0.0.1", port = 9222 } = {}) {
  let extConn = null;
  let extReqSeq = 0;
  const extPending = new Map();

  function sendToExtension(action, payload, timeoutMs = 15000) {
    if (!extConn) {
      return Promise.reject(new Error("Browser extension bridge is not connected to relay"));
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

  function writeJson(res, statusCode, obj) {
    const body = Buffer.from(JSON.stringify(obj), "utf8");
    res.writeHead(statusCode, {
      "Content-Type": "application/json; charset=utf-8",
      "Content-Length": String(body.length),
      "Cache-Control": "no-store",
    });
    res.end(body);
  }

  const server = http.createServer(async (req, res) => {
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
        webSocketDebuggerUrl: `ws://${host}:${boundPort}/__extension_bridge`,
      });
      return;
    }

    if (pathname === "/json/list" || pathname === "/json") {
      if (!extConn) {
        writeJson(res, 200, []);
        return;
      }
      try {
        const tabs = await sendToExtension("list_tabs", {});
        const mapped = (Array.isArray(tabs) ? tabs : []).map((t) => ({
          id: String(t.id),
          type: "page",
          title: String(t.title || ""),
          url: String(t.url || ""),
          webSocketDebuggerUrl: `ws://${host}:${boundPort}/devtools/page/${encodeURIComponent(String(t.id))}`,
        }));
        writeJson(res, 200, mapped);
      } catch (err) {
        writeJson(res, 502, { error: (err && err.message) || "Failed to list tabs from extension" });
      }
      return;
    }

    if (pathname === "/json/new") {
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
        const created = await sendToExtension("open_tab", { url: targetUrl, active: false });
        writeJson(res, 200, {
          id: String(created.id),
          type: "page",
          title: String(created.title || ""),
          url: String(created.url || targetUrl),
          webSocketDebuggerUrl: `ws://${host}:${boundPort}/devtools/page/${encodeURIComponent(String(created.id))}`,
        });
      } catch (err) {
        writeJson(res, 502, { error: (err && err.message) || "Failed to open tab via extension" });
      }
      return;
    }

    writeJson(res, 404, { error: "Not found" });
  });

  server.on("upgrade", (req, socket) => {
    const reqOrigin = req.headers.origin;
    if (reqOrigin) {
      const allowedPrefix = `http://${host}:`;
      const isExtOrigin = reqOrigin.startsWith("chrome-extension://") || reqOrigin.startsWith("extension://");
      if (!reqOrigin.startsWith(allowedPrefix) && !isExtOrigin && reqOrigin !== "null") {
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

    const pathname = (req.url || "/").split("?")[0];
    const acceptKey = crypto.createHash("sha1").update(wsKey + WS_MAGIC).digest("base64");
    socket.write(
      "HTTP/1.1 101 Switching Protocols\r\n" +
        "Upgrade: websocket\r\n" +
        "Connection: Upgrade\r\n" +
        `Sec-WebSocket-Accept: ${acceptKey}\r\n\r\n`
    );

    if (pathname === "/__extension_bridge") {
      if (extConn) {
        const prev = extConn;
        extConn = null;
        rejectAllExtPending("Replaced by newer extension connection");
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
          if (!msg || !msg.reqId) return;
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
      return;
    }

    const pageMatch = pathname.match(/^\/devtools\/page\/([^/]+)$/);
    if (pageMatch) {
      const tabId = decodeURIComponent(pageMatch[1]);
      let clientConn = null;
      clientConn = attachWsDecoder(
        socket,
        async (text) => {
          let msg;
          try {
            msg = JSON.parse(text);
          } catch (_) {
            return;
          }
          if (!msg || msg.id === undefined) return;
          try {
            const out = await sendToExtension("cdp_command", {
              tabId,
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
            clientConn.sendText(
              JSON.stringify({
                id: msg.id,
                error: { message: (err && err.message) || "CDP relay error" },
              })
            );
          }
        },
        () => {}
      );
      return;
    }

    socket.end();
  });

  return server;
}

if (require.main === module) {
  const { host, port } = parseArgs(process.argv.slice(2));
  const srv = createRelayServer({ host, port });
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
