"""Runtime, CLI reliability, WebUI CDP classification, and P3 idempotency tests."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional
from unittest.mock import MagicMock, patch

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from src.cli import doctor as doctor_mod
from src.cli import installer as installer_mod
from src.mcp.orchestra_mcp import OrchestraMCPServer
from src.workers import cli_harness_worker as chw
from src.workers.base import (
    STATUS_AWAITING_WEBUI_PACKET,
    STATUS_COMPLETED,
    STATUS_FAILED,
    STATUS_TIMEOUT,
)
from src.workers.cli_harness_worker import (
    CLIHarnessWorker,
    _is_pid_alive,
    _parse_opencode_ndjson,
    kill_process_tree,
)
from src.workers.webui_cdp_worker import (
    WEBUI_STATUS_AUTH_REQUIRED,
    WEBUI_STATUS_BROWSER_UNAVAILABLE,
    WEBUI_STATUS_COMPLETED,
    WEBUI_STATUS_RESPONSE_TIMEOUT,
    WEBUI_STATUS_SELECTOR_FAILED,
    WebUICDPWorker,
    _classify_cdp_error,
    probe_webui_targets,
)


def _unused_local_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _recv_exact(conn: socket.socket, n: int) -> Optional[bytes]:
    buf = bytearray()
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def _ws_read_frame(conn: socket.socket) -> Optional[tuple[int, bytes]]:
    hdr = _recv_exact(conn, 2)
    if not hdr:
        return None
    b1, b2 = hdr[0], hdr[1]
    opcode = b1 & 0x0F
    masked = bool(b2 & 0x80)
    length = b2 & 0x7F
    if length == 126:
        ext = _recv_exact(conn, 2)
        if not ext:
            return None
        length = struct.unpack("!H", ext)[0]
    elif length == 127:
        ext = _recv_exact(conn, 8)
        if not ext:
            return None
        length = struct.unpack("!Q", ext)[0]
    mask = _recv_exact(conn, 4) if masked else b""
    if masked and mask is None:
        return None
    payload = _recv_exact(conn, length) if length else b""
    if payload is None:
        return None
    if masked:
        payload = bytes(payload[i] ^ mask[i % 4] for i in range(len(payload)))
    return opcode, payload


def _ws_send_text(conn: socket.socket, text: str) -> None:
    data = text.encode("utf-8")
    header = bytearray([0x81])
    n = len(data)
    if n < 126:
        header.append(n)
    elif n < 65536:
        header.append(126)
        header.extend(struct.pack("!H", n))
    else:
        header.append(127)
        header.extend(struct.pack("!Q", n))
    conn.sendall(bytes(header) + data)


def _ws_send_client_text(conn: socket.socket, text: str) -> None:
    """Send an RFC-6455 masked text frame from a WebSocket client to server."""
    data = text.encode("utf-8")
    mask = os.urandom(4)
    header = bytearray([0x81])
    n = len(data)
    if n < 126:
        header.append(0x80 | n)
    elif n < 65536:
        header.append(0x80 | 126)
        header.extend(struct.pack("!H", n))
    else:
        header.append(0x80 | 127)
        header.extend(struct.pack("!Q", n))
    header.extend(mask)
    masked_data = bytes(data[i] ^ mask[i % 4] for i in range(n))
    conn.sendall(bytes(header) + masked_data)


class _MockCDPServer:
    """Minimal localhost HTTP + RFC-6455 WebSocket server for testing browser_cdp_worker.cjs."""

    def __init__(self, target_url: str, mode: str = "success", *, require_json_new: bool = False) -> None:
        self.target_url = target_url
        self.debugger_url_override: Optional[str] = None
        self.mode = mode
        self.require_json_new = require_json_new
        self.tabs_open = not require_json_new
        self.inserted_texts: List[str] = []
        self.glm_active_model: str = "glm-5.3"
        self.glm_history: List[str] = []
        self.deepthink_enabled: bool = False
        self.seen_eval_exprs: List[str] = []
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.bind(("127.0.0.1", 0))
        self.port = int(self._sock.getsockname()[1])
        self._sock.listen(16)
        self._sock.settimeout(0.2)
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> "_MockCDPServer":
        self._thread.start()
        return self

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2)

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_conn, args=(conn,), daemon=True).start()

    def _handle_conn(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(5.0)
            req = b""
            while b"\r\n\r\n" not in req:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                req += chunk
                if len(req) > 16384:
                    return
            head_text = req.decode("utf-8", errors="replace")
            lines = head_text.split("\r\n")
            path = lines[0].split(" ")[1] if len(lines[0].split(" ")) > 1 else "/"
            headers: Dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()

            if path.startswith("/json/list"):
                tab_list = (
                    [
                        {
                            "id": "page-1",
                            "type": "page",
                            "title": "Mock Provider",
                            "url": self.target_url,
                            "webSocketDebuggerUrl": self.debugger_url_override or f"ws://127.0.0.1:{self.port}/devtools/page/1",
                        }
                    ]
                    if self.tabs_open
                    else []
                )
                body = json.dumps(tab_list).encode("utf-8")
                resp = (
                    f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                    f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
                ).encode("ascii") + body
                conn.sendall(resp)
                return

            if path.startswith("/json/new"):
                self.tabs_open = True
                body = json.dumps({
                    "id": "page-1",
                    "type": "page",
                    "title": "Mock Provider",
                    "url": self.target_url,
                    "webSocketDebuggerUrl": self.debugger_url_override or f"ws://127.0.0.1:{self.port}/devtools/page/1",
                }).encode("utf-8")
                resp = (
                    f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                    f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
                ).encode("ascii") + body
                conn.sendall(resp)
                return

            if path.startswith("/devtools/page/1") and headers.get("upgrade", "").lower() == "websocket":
                ws_key = headers.get("sec-websocket-key", "")
                accept = base64.b64encode(
                    hashlib.sha1((ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
                ).decode("ascii")
                handshake = (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                ).encode("ascii")
                conn.sendall(handshake)
                conn.settimeout(10.0)
                while not self._stop.is_set():
                    frame = _ws_read_frame(conn)
                    if frame is None:
                        break
                    opcode, payload = frame
                    if opcode == 0x8:
                        break
                    if opcode == 0x9:
                        # Pong
                        conn.sendall(bytes([0x8A, len(payload)]) + payload)
                        continue
                    if opcode != 0x1:
                        continue
                    msg = json.loads(payload.decode("utf-8"))
                    msg_id = msg.get("id")
                    method = msg.get("method", "")
                    params = msg.get("params") or {}
                    result_obj: Dict[str, Any] = {}
                    if method == "Runtime.evaluate":
                        expr = str(params.get("expression", ""))
                        self.seen_eval_exprs.append(expr)
                        if "GLM_SELECT_STEP" in expr:
                            m_id = re.search(r'const targetId = "([^"]+)"', expr)
                            m_lbl = re.search(r'const targetLabel = "([^"]+)"', expr)
                            t_id = m_id.group(1) if m_id else "glm-5.2"
                            t_lbl = m_lbl.group(1) if m_lbl else t_id
                            prev = self.glm_active_model
                            self.glm_active_model = t_id
                            self.glm_history.append(t_id)
                            result_obj = {
                                "result": {
                                    "value": {
                                        "found": True,
                                        "methodUsed": "react_onSelectedModelsChange",
                                        "before": {"fiberSelected": prev, "btnText": prev, "btnId": ""},
                                        "targetId": t_id,
                                        "targetLabel": t_lbl,
                                    }
                                }
                            }
                        elif "GLM_VERIFY_STEP" in expr:
                            m_id = re.search(r'const targetId = "([^"]+)"', expr)
                            m_lbl = re.search(r'const targetLabel = "([^"]+)"', expr)
                            t_id = m_id.group(1) if m_id else self.glm_active_model
                            t_lbl = m_lbl.group(1) if m_lbl else t_id
                            result_obj = {
                                "result": {
                                    "value": {
                                        "found": True,
                                        "verified": self.glm_active_model == t_id,
                                        "fiberSelected": self.glm_active_model,
                                        "btnText": t_lbl,
                                        "btnId": f"model-selector-input-{t_id}-button",
                                    }
                                }
                            }
                        elif "DEEPSEEK_DEEPTHINK_INSPECT" in expr:
                            prev = self.deepthink_enabled
                            clicked = False
                            if "const want = true;" in expr:
                                if not prev:
                                    self.deepthink_enabled = True
                                    clicked = True
                            elif "const want = false;" in expr:
                                if prev:
                                    self.deepthink_enabled = False
                                    clicked = True
                            result_obj = {
                                "result": {
                                    "value": {
                                        "found": True,
                                        "previous": prev,
                                        "clicked": clicked,
                                        "immediateAfter": self.deepthink_enabled,
                                    }
                                }
                            }
                        elif "DEEPSEEK_DEEPTHINK_VERIFY" in expr:
                            result_obj = {"result": {"value": {"found": True, "enabled": self.deepthink_enabled}}}
                        elif "DEEPSEEK_THINK_CAPTURE" in expr:
                            result_obj = {
                                "result": {
                                    "value": "Chain of thought reasoning..." if self.deepthink_enabled else None
                                }
                            }
                        elif "authWall" in expr:
                            result_obj = {
                                "result": {
                                    "value": {
                                        "url": (f"{self.target_url}login" if self.mode == "auth_wall" else self.target_url),
                                        "count": 0,
                                        "ready": self.mode in ("success", "response_timeout", "human_verification"),
                                        "authWall": self.mode == "auth_wall",
                                    }
                                }
                            }
                        elif "inp.focus()" in expr:
                            result_obj = {"result": {"value": True}}
                        elif "txt.includes" in expr:
                            result_obj = {"result": {"value": bool(self.inserted_texts)}}
                        elif "btn.click()" in expr:
                            result_obj = {"result": {"value": True}}
                        elif "msgs[msgs.length - 1].textContent" in expr:
                            if self.mode == "human_verification":
                                val = "No response, Please try again later.\nVerification failed, please try again"
                            elif self.mode == "success":
                                val = "READY"
                            else:
                                val = None
                            result_obj = {"result": {"value": val}}
                        else:
                            result_obj = {"result": {"value": None}}
                    elif method == "Input.insertText":
                        self.inserted_texts.append(str(params.get("text", "")))
                        result_obj = {}
                    _ws_send_text(conn, json.dumps({"id": msg_id, "result": result_obj}))
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass


class TestP0PythonRuntimeSelection(unittest.TestCase):
    def test_parse_python_version_string(self) -> None:
        self.assertEqual(doctor_mod.parse_python_version_string("Python 3.14.3"), (3, 14, 3))
        self.assertEqual(doctor_mod.parse_python_version_string("Python 3.13.15"), (3, 13, 15))
        self.assertIsNone(doctor_mod.parse_python_version_string("invalid"))
        self.assertIsNone(doctor_mod.parse_python_version_string(None))

    def test_resolve_and_ensure_python314(self) -> None:
        exe = doctor_mod.resolve_python314_executable()
        self.assertIsNotNone(exe)
        assert exe is not None
        self.assertTrue(Path(exe).is_file())
        probed = doctor_mod._probe_python_executable(exe)
        self.assertIsNotNone(probed)
        assert probed is not None
        resolved_path, ver = probed
        self.assertTrue(Path(resolved_path).is_file())
        self.assertGreaterEqual(ver[:2], (3, 14))

    def test_check_runtime_rejects_python_below_314(self) -> None:
        with patch.object(doctor_mod.shutil, "which", return_value=r"C:\fake\python313.exe"), \
             patch.object(doctor_mod, "_run_cmd", return_value=(True, "Python 3.13.15")):
            res = doctor_mod.check_runtime("python")
        self.assertFalse(res["ok"])
        self.assertEqual(res["parsed_version"], "3.13.15")
        self.assertIn("3.14", res["error"])

    def test_build_mcp_configs_pins_python314(self) -> None:
        expected_py = doctor_mod.resolve_python314_executable()
        self.assertIsNotNone(expected_py)
        mcp_script = str(REPO_ROOT / "src" / "mcp" / "orchestra_mcp.py")
        with tempfile.TemporaryDirectory() as td:
            configs = installer_mod._build_mcp_configs(Path(td), mcp_script)
        hermes_srv = configs["hermes_mcp.json"]["mcp_servers"]["orchestra"]
        self.assertEqual(hermes_srv["command"], expected_py)
        self.assertEqual(hermes_srv["env"]["ORCHESTRA_PYTHON"], expected_py)
        oc_srv = configs["opencode_mcp.json"]["mcp"]["orchestra"]
        self.assertEqual(oc_srv["command"], [expected_py, mcp_script])
        self.assertEqual(oc_srv["environment"]["ORCHESTRA_PYTHON"], expected_py)
        agy_srv = configs["antigravity_mcp.json"]["mcpServers"]["orchestra"]
        self.assertEqual(agy_srv["command"], expected_py)
        self.assertEqual(agy_srv["env"]["ORCHESTRA_PYTHON"], expected_py)


def _signed_fixture_args(server, arguments):
    return dict(arguments, action_grant=server._action_policy().issue("orchestra_run_job", arguments))


class TestP1CLIReliabilityAndTimeouts(unittest.TestCase):
    def setUp(self):
        provider = patch.object(chw, "_read_hermes_configured_model", return_value="upstage/solar-mini4:free")
        provider.start()
        self.addCleanup(provider.stop)

    def _spawn_sleep_command(self, code: str) -> list[str]:
        return [sys.executable, "-c", code]

    def test_startup_and_response_timeouts_kill_real_child_and_log_phase(self) -> None:
        worker = CLIHarnessWorker(harness_name="hermes")
        probe_ok = {"available": True, "executable": sys.executable, "version": "test-1.0", "is_cmd_wrapper": False}

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sb1 = root / "sb1"
            log1 = root / "ev1"
            sb2 = root / "sb2"
            log2 = root / "ev2"

            # Intercept Popen only for the harness command itself so tasklist/taskkill execute normally
            orig_popen = chw.subprocess.Popen

            def _run_py_code(code: str):
                def _factory(cmd, **kw):
                    if cmd and cmd[0] == sys.executable:
                        return orig_popen([sys.executable, "-c", code], **kw)
                    return orig_popen(cmd, **kw)
                return _factory

            with patch.object(chw, "probe_harness", return_value=probe_ok), \
                 patch.object(chw.subprocess, "Popen", side_effect=_run_py_code("import time; time.sleep(20)")):
                res_startup = worker.start(
                    {
                        "job_id": "job-startup-to",
                        "goal": "Reply READY",
                        "allowed_write_paths": [],
                        "timeout_seconds": 10,
                        "startup_timeout_seconds": 0.3,
                        "response_timeout_seconds": 10,
                        "wait_for_startup_output": True,
                    },
                    str(sb1),
                    "att-1",
                    execution_log_dir=str(log1),
                )
            self.assertEqual(res_startup.status, STATUS_TIMEOUT)
            self.assertEqual(res_startup.metadata.get("timeout_phase"), "STARTUP_TIMEOUT")
            self.assertTrue(res_startup.metadata.get("child_process_cleaned_up"))
            self.assertFalse(list(sb1.glob("execution_log*")))
            log_file1 = Path(res_startup.metadata["execution_log_path"])
            self.assertTrue(log_file1.is_file())
            pid1 = json.loads((log_file1.parent / "active_pid.json").read_text(encoding="utf-8"))["pid"]
            self.assertFalse(_is_pid_alive(pid1))

            with patch.object(chw, "probe_harness", return_value=probe_ok), \
                 patch.object(
                     chw.subprocess,
                     "Popen",
                     side_effect=_run_py_code("import sys, time; print('BOOT', flush=True); time.sleep(20)"),
                 ):
                res_resp = worker.start(
                    {
                        "job_id": "job-resp-to",
                        "goal": "Reply READY",
                        "allowed_write_paths": [],
                        "timeout_seconds": 2,
                        "startup_timeout_seconds": 1.0,
                        "response_timeout_seconds": 2,
                        "wait_for_startup_output": True,
                    },
                    str(sb2),
                    "att-1",
                    execution_log_dir=str(log2),
                )
            self.assertEqual(res_resp.status, STATUS_TIMEOUT)
            self.assertEqual(res_resp.metadata.get("timeout_phase"), "RESPONSE_TIMEOUT")
            self.assertTrue(res_resp.metadata.get("child_process_cleaned_up"))
            log_file2 = Path(res_resp.metadata["execution_log_path"])
            pid2 = json.loads((log_file2.parent / "active_pid.json").read_text(encoding="utf-8"))["pid"]
            self.assertFalse(_is_pid_alive(pid2))

    def test_kill_process_tree_protects_tunnel_and_serena(self) -> None:
        fake_res = MagicMock(stdout='"serena.exe","999999","Console","1","10,000 K"\n')
        with patch.object(chw.subprocess, "run", return_value=fake_res) as mock_run:
            cleaned = kill_process_tree(999999)
        self.assertFalse(cleaned)
        # Only tasklist check should run; taskkill must never be called for protected processes
        for call_args in mock_run.call_args_list:
            argv = call_args[0][0]
            self.assertNotEqual(argv[0].lower(), "taskkill")

    def test_parse_opencode_ndjson_text_and_quota_error(self) -> None:
        ok_ndjson = "\n".join([
            json.dumps({"type": "step_start", "sessionID": "ses_abc", "part": {"type": "step-start"}}),
            json.dumps({"type": "text", "sessionID": "ses_abc", "part": {"type": "text", "text": "READY"}}),
            json.dumps({"type": "step_finish", "sessionID": "ses_abc", "part": {"type": "step-finish"}}),
        ])
        text, sid, err = _parse_opencode_ndjson(ok_ndjson)
        self.assertEqual(text, "READY")
        self.assertEqual(sid, "ses_abc")
        self.assertIsNone(err)
        soft_failed, denied, reason, mismatch, _ = chw._detect_agy_soft_denial_and_failures(
            "opencode", ok_ndjson, "", [], set()
        )
        self.assertFalse(soft_failed, msg=reason)
        self.assertEqual(denied, [])
        self.assertFalse(mismatch)

        err_ndjson = json.dumps({
            "type": "error",
            "sessionID": "ses_err",
            "error": {"type": "provider.quota", "message": "Insufficient balance"},
        })
        text2, sid2, err2 = _parse_opencode_ndjson(err_ndjson)
        self.assertEqual(text2, "")
        self.assertEqual(sid2, "ses_err")
        self.assertIn("Insufficient balance", err2 or "")

    def test_empty_stdout_exit_zero_fails_closed(self) -> None:
        worker = CLIHarnessWorker(harness_name="hermes")
        probe_ok = {"available": True, "executable": sys.executable, "version": "test-1.0", "is_cmd_wrapper": False}
        mock_proc = MagicMock(pid=54321, returncode=0)
        mock_proc.communicate.return_value = ("   \n\t ", "")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            with patch.object(chw, "probe_harness", return_value=probe_ok), \
                 patch.object(chw.subprocess, "Popen", return_value=mock_proc):
                res = worker.start(
                    {"job_id": "job-empty-out", "goal": "Reply READY", "allowed_write_paths": []},
                    str(root / "sb"),
                    "att-1",
                    execution_log_dir=str(root / "ev"),
                )
        self.assertEqual(res.status, STATUS_FAILED)
        self.assertIn("empty stdout", res.stderr.lower())

    def test_read_only_mcp_job_passes_qa_gate_without_writing_files(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            with patch.dict(os.environ, {"ORCHESTRA_MCP_ALLOW_ACTIVE_EXECUTION": "1", "ORCHESTRA_ACTION_SIGNING_KEY": "k"*43}):
                server = OrchestraMCPServer(hub_store_dir=root / "hub")
            sb_dir = REPO_ROOT / ".runtime" / "sandboxes" / f"test_ro_{int(time.time() * 1000)}"
            probe_ok = {"available": True, "executable": sys.executable, "version": "test-1.0", "is_cmd_wrapper": False}
            from src.sandbox.owned_worker import OwnedWorker
            def synthetic_worker(cmd, **kw):
                return OwnedWorker([sys.executable, "-c", "print('READY')"], **kw)

            try:
                with patch.object(chw, "probe_harness", return_value=probe_ok), \
                     patch.object(chw, "_read_hermes_configured_model", return_value="upstage/solar-mini4:free"), patch.object(chw, "OwnedWorker", side_effect=synthetic_worker):
                    out = server._call_tool(
                        "orchestra_run_job",
_signed_fixture_args(server,                         {
                            "worker_type": "hermes",
                            "job_id": "ro-hermes-ready-test",
                            "goal": "Reply with the single word READY",
                            "read_only": True,
                            "expected_content_token": "READY",
                            "sandbox_dir": str(sb_dir),
                            "timeout_seconds": 30,
                        }),
                    )
            finally:
                shutil.rmtree(sb_dir, ignore_errors=True)

        self.assertTrue(out["accepted"], msg=out)
        self.assertEqual(out["final_state"], "ACCEPTED")
        self.assertEqual(out["gate_verdict"], "ACCEPTED")
        self.assertEqual(out["status"], STATUS_COMPLETED)
        self.assertEqual(out["response_text"], "READY")
        self.assertTrue(out["execution_log"])


class TestP2WebUICDPAndFallback(unittest.TestCase):
    def test_classify_cdp_error_statuses(self) -> None:
        self.assertEqual(
            _classify_cdp_error("BROWSER_BRIDGE_FAILED [AUTHENTICATION_REQUIRED]: login needed", 2),
            WEBUI_STATUS_AUTH_REQUIRED,
        )
        self.assertEqual(
            _classify_cdp_error("BROWSER_BRIDGE_FAILED [SELECTOR_FAILED]: composer missing", 2),
            WEBUI_STATUS_SELECTOR_FAILED,
        )
        self.assertEqual(
            _classify_cdp_error("BROWSER_BRIDGE_FAILED [RESPONSE_TIMEOUT]: deadline exceeded", 2),
            WEBUI_STATUS_RESPONSE_TIMEOUT,
        )
        self.assertEqual(
            _classify_cdp_error("BROWSER_BRIDGE_FAILED [BROWSER_UNAVAILABLE]: cannot reach 9222", 2),
            WEBUI_STATUS_BROWSER_UNAVAILABLE,
        )

    def test_cdp_worker_localhost_double_and_fallback_statuses(self) -> None:
        # 1) Unavailable CDP port -> BROWSER_UNAVAILABLE + dashboard_copy_paste fallback
        closed_port = _unused_local_port()
        probe = probe_webui_targets(REPO_ROOT / "config" / "browser_targets.json", cdp_port=closed_port)
        self.assertFalse(probe["cdp_available"])
        self.assertEqual(probe["webui_status"], WEBUI_STATUS_BROWSER_UNAVAILABLE)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            worker = WebUICDPWorker(cdp_port=closed_port, approve_send=True)
            res_unavail = worker.start(
                {"job_id": "webui-unavail-1", "goal": "Reply with the single word READY", "read_only": True, "provider": "glm"},
                str(root / "sb_unavail"),
                "att-1",
                execution_log_dir=str(root / "ev_unavail"),
            )
            self.assertEqual(res_unavail.status, STATUS_AWAITING_WEBUI_PACKET)
            self.assertEqual(res_unavail.metadata["webui_status"], WEBUI_STATUS_BROWSER_UNAVAILABLE)
            self.assertEqual(res_unavail.metadata["fallback"], "dashboard_copy_paste")

            # 2) Mock localhost CDP HTTP + WebSocket test double for COMPLETED / AUTHENTICATION_REQUIRED / SELECTOR_FAILED
            for idx, (mode, expected_status, expected_webui) in enumerate(
                [
                    ("success", STATUS_COMPLETED, WEBUI_STATUS_COMPLETED),
                    ("auth_wall", STATUS_AWAITING_WEBUI_PACKET, WEBUI_STATUS_AUTH_REQUIRED),
                    ("selector_failed", STATUS_AWAITING_WEBUI_PACKET, WEBUI_STATUS_SELECTOR_FAILED),
                ],
                start=1,
            ):
                srv = _MockCDPServer(target_url="", mode=mode)
                target_url = f"http://127.0.0.1:{srv.port}/chat"
                srv.target_url = target_url
                srv.start()
                try:
                    manifest_file = root / f"manifest_{idx}.json"
                    manifest_file.write_text(
                        json.dumps({
                            "providers": {
                                "glm": {
                                    "url": target_url,
                                    "fallback_urls": [],
                                    "selectors": {
                                        "input": "textarea",
                                        "send": "button[type='submit']",
                                        "assistant": ".assistant-msg",
                                    },
                                    "auth_selectors": "input[type='password']",
                                    "auth_url_keywords": ["login"],
                                }
                            }
                        }),
                        encoding="utf-8",
                    )
                    w = WebUICDPWorker(cdp_port=srv.port, manifest_path=manifest_file, approve_send=True)
                    res = w.start(
                        {
                            "job_id": f"webui-{mode}-{idx}",
                            "goal": "Reply with the single word READY",
                            "read_only": True,
                            "provider": "glm",
                            "timeout_seconds": 15,
                        },
                        str(root / f"sb_{idx}"),
                        f"att-{idx}",
                        fixture=True,
                        execution_log_dir=str(root / f"ev_{idx}"),
                    )
                    self.assertEqual(res.status, expected_status, msg=(mode, res.stderr, res.metadata))
                    self.assertEqual(res.metadata.get("webui_status"), expected_webui, msg=(mode, res.stderr, res.metadata))
                    if mode == "success":
                        self.assertEqual(res.stdout, "READY")
                        self.assertEqual(res.metadata.get("response_text"), "READY")
                        self.assertTrue(srv.inserted_texts)
                    else:
                        self.assertEqual(res.metadata.get("fallback"), "dashboard_copy_paste")
                finally:
                    srv.close()

    def test_cdp_auto_open_tab_when_missing(self) -> None:
        srv = _MockCDPServer(target_url="", mode="success", require_json_new=True)
        target_url = f"http://127.0.0.1:{srv.port}/chat"
        srv.target_url = target_url
        srv.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                manifest_file = root / "manifest_auto.json"
                manifest_file.write_text(
                    json.dumps({
                        "providers": {
                            "deepseek": {
                                "url": target_url,
                                "fallback_urls": [],
                                "selectors": {
                                    "input": "textarea",
                                    "send": "button[type='submit']",
                                    "assistant": ".assistant-msg",
                                },
                                "auth_selectors": "input[type='password']",
                                "auth_url_keywords": ["login"],
                            }
                        }
                    }),
                    encoding="utf-8",
                )
                pre_probe = probe_webui_targets(manifest_file, cdp_port=srv.port)
                self.assertTrue(pre_probe["cdp_available"])
                self.assertEqual(pre_probe["total_page_tabs"], 0)
                w = WebUICDPWorker(cdp_port=srv.port, manifest_path=manifest_file, approve_send=True)
                res = w.start(
                    {
                        "job_id": "webui-auto-open-1",
                        "goal": "Reply with the single word READY",
                        "read_only": True,
                        "provider": "deepseek",
                        "timeout_seconds": 15,
                    },
                    str(root / "sb"),
                    "att-auto",
                    fixture=True,
                    auto_open_tab=True,
                    execution_log_dir=str(root / "ev"),
                )
        finally:
            srv.close()
        self.assertEqual(res.status, STATUS_COMPLETED, msg=(res.stderr, res.metadata))
        self.assertEqual(res.stdout, "READY")
        self.assertTrue(srv.tabs_open)
        self.assertTrue(srv.inserted_texts)

    def test_glm_three_models_switch_and_transition_chain(self) -> None:
        srv = _MockCDPServer(target_url="", mode="success")
        target_url = f"http://127.0.0.1:{srv.port}/chat"
        srv.target_url = target_url
        srv.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                manifest_file = root / "manifest_glm.json"
                manifest_file.write_text(
                    json.dumps({
                        "providers": {
                            "glm": {
                                "url": target_url,
                                "fallback_urls": [],
                                "selectors": {
                                    "input": "textarea",
                                    "send": "button[type='submit']",
                                    "assistant": ".assistant-msg",
                                },
                                "model_selection": {
                                    "dropdown": "button.modelSelectorButton",
                                    "default_model": "glm-5.2",
                                    "available_models": {
                                        "glm-5.3-flash": "x-preview-l",
                                        "5.3-flash": "x-preview-l",
                                        "x-preview-l": "x-preview-l",
                                        "glm-5.3": "glm-5.3",
                                        "5.3": "glm-5.3",
                                        "glm-5.2": "glm-5.2",
                                        "5.2": "glm-5.2",
                                    },
                                },
                            }
                        }
                    }),
                    encoding="utf-8",
                )
                w = WebUICDPWorker(cdp_port=srv.port, manifest_path=manifest_file, approve_send=True)
                res_chain = w.start(
                    {
                        "job_id": "glm-chain-1",
                        "goal": "Reply READY",
                        "read_only": True,
                        "provider": "glm",
                        "webui_model": "5.3->5.2",
                        "timeout_seconds": 15,
                    },
                    str(root / "sb_chain"),
                    "att-chain",
                    fixture=True,
                    execution_log_dir=str(root / "ev_chain"),
                )
                res_flash = w.start(
                    {
                        "job_id": "glm-flash-1",
                        "goal": "Reply READY",
                        "read_only": True,
                        "provider": "glm",
                        "webui_model": "glm-5.3-flash",
                        "timeout_seconds": 15,
                    },
                    str(root / "sb_flash"),
                    "att-flash",
                    fixture=True,
                    execution_log_dir=str(root / "ev_flash"),
                )
                sb_mcp = REPO_ROOT / ".runtime" / "sandboxes" / f"test_glm_mcp_{int(time.time() * 1000)}"
                with patch.dict(os.environ, {"ORCHESTRA_MCP_ALLOW_ACTIVE_EXECUTION": "1", "ORCHESTRA_ACTION_SIGNING_KEY": "k"*43}):
                    server_glm = OrchestraMCPServer(hub_store_dir=root / "hub_glm")
                from src.mcp import orchestra_mcp as mcp_mod

                orig_cdp_cls_glm = mcp_mod.WebUICDPWorker

                class _FixtureGlmWorker(orig_cdp_cls_glm):
                    def __init__(self_w, **kw):
                        assert kw.pop("relay_only") is True
                        # This trusted test double exercises legacy native transport only.
                        super().__init__(manifest_path=manifest_file, relay_only=False, **kw)

                    def start(self_w, job_contract, sandbox_dir, attempt_id, **kw):
                        kw["fixture"] = True
                        return super().start(job_contract, sandbox_dir, attempt_id, **kw)

                try:
                    with patch.object(mcp_mod, "WebUICDPWorker", _FixtureGlmWorker):
                        out_mcp = server_glm._call_tool(
                            "orchestra_run_job",
_signed_fixture_args(server_glm,                             {
                                "worker_type": "webui_cdp",
                                "provider": "glm",
                                "job_id": "glm-mcp-chain-1",
                                "goal": "Reply READY",
                                "read_only": True,
                                "expected_content_token": "READY",
                                "approve_send": True,
                                "cdp_port": srv.port,
                                "model": "5.3->5.2",
                                "sandbox_dir": str(sb_mcp),
                                "timeout_seconds": 15,
                            }),
                        )
                finally:
                    shutil.rmtree(sb_mcp, ignore_errors=True)
        finally:
            srv.close()

        self.assertEqual(res_chain.status, STATUS_COMPLETED, msg=(res_chain.stderr, res_chain.metadata))
        self.assertEqual(res_chain.metadata.get("model_requested"), "5.3->5.2")
        self.assertEqual(res_chain.metadata.get("model_resolved"), "GLM-5.2")
        self.assertEqual(res_chain.metadata.get("model_provider_id"), "glm-5.2")
        self.assertTrue(res_chain.metadata.get("model_selection_verified"))
        self.assertEqual(
            [s["target_id"] for s in (res_chain.metadata.get("model_transition_history") or [])],
            ["glm-5.3", "glm-5.2"],
        )
        self.assertEqual(res_flash.status, STATUS_COMPLETED, msg=(res_flash.stderr, res_flash.metadata))
        self.assertEqual(res_flash.metadata.get("model_resolved"), "GLM-5.3-Flash")
        self.assertEqual(res_flash.metadata.get("model_provider_id"), "x-preview-l")
        self.assertTrue(res_flash.metadata.get("model_selection_verified"))
        self.assertTrue(out_mcp["accepted"], msg=out_mcp)
        self.assertEqual(out_mcp["model_resolved"], "GLM-5.2")
        self.assertEqual(out_mcp["model_provider_id"], "glm-5.2")
        self.assertTrue(out_mcp["model_selection_verified"])
        self.assertEqual(srv.glm_history, ["glm-5.3", "glm-5.2", "x-preview-l", "glm-5.3", "glm-5.2"])

    def test_deepseek_deepthink_toggle_and_mcp_dispatch(self) -> None:
        srv = _MockCDPServer(target_url="", mode="success")
        target_url = f"http://127.0.0.1:{srv.port}/chat"
        srv.target_url = target_url
        srv.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                with patch.dict(os.environ, {"ORCHESTRA_MCP_ALLOW_ACTIVE_EXECUTION": "1", "ORCHESTRA_ACTION_SIGNING_KEY": "k"*43}):
                    server = OrchestraMCPServer(hub_store_dir=root / "hub")
                manifest_file = root / "manifest_ds.json"
                manifest_file.write_text(
                    json.dumps({
                        "providers": {
                            "deepseek": {
                                "url": target_url,
                                "fallback_urls": [],
                                "selectors": {
                                    "input": "textarea",
                                    "send": "button[type='submit']",
                                    "assistant": "div.ds-markdown",
                                },
                                "feature_toggles": {"deepthink": "div.ds-toggle-button"},
                            }
                        }
                    }),
                    encoding="utf-8",
                )
                sb_on = REPO_ROOT / ".runtime" / "sandboxes" / f"test_ds_on_{int(time.time() * 1000)}"
                sb_off = REPO_ROOT / ".runtime" / "sandboxes" / f"test_ds_off_{int(time.time() * 1000)}"

                # Test MCP orchestra_run_job directly with mock CDP Worker fixture
                from src.mcp import orchestra_mcp as mcp_mod

                orig_cdp_cls = mcp_mod.WebUICDPWorker

                class _FixtureWebUIWorker(orig_cdp_cls):
                    def __init__(self_w, **kw):
                        assert kw.pop("relay_only") is True
                        # This trusted test double exercises legacy native transport only.
                        super().__init__(manifest_path=manifest_file, relay_only=False, **kw)

                    def start(self_w, job_contract, sandbox_dir, attempt_id, **kw):
                        kw["fixture"] = True
                        return super().start(job_contract, sandbox_dir, attempt_id, **kw)

                try:
                    with patch.object(mcp_mod, "WebUICDPWorker", _FixtureWebUIWorker):
                        out_on = server._call_tool(
                            "orchestra_run_job",
_signed_fixture_args(server,                             {
                                "worker_type": "webui_cdp",
                                "provider": "deepseek",
                                "job_id": "ds-deepthink-on-test",
                                "goal": "Reply READY",
                                "read_only": True,
                                "expected_content_token": "READY",
                                "approve_send": True,
                                "cdp_port": srv.port,
                                "deepthink": True,
                                "sandbox_dir": str(sb_on),
                                "timeout_seconds": 15,
                            }),
                        )
                        out_off = server._call_tool(
                            "orchestra_run_job",
_signed_fixture_args(server,                             {
                                "worker_type": "webui_cdp",
                                "provider": "deepseek",
                                "job_id": "ds-deepthink-off-test",
                                "goal": "Reply READY",
                                "read_only": True,
                                "expected_content_token": "READY",
                                "approve_send": True,
                                "cdp_port": srv.port,
                                "deepthink": False,
                                "sandbox_dir": str(sb_off),
                                "timeout_seconds": 15,
                            }),
                        )
                finally:
                    shutil.rmtree(sb_on, ignore_errors=True)
                    shutil.rmtree(sb_off, ignore_errors=True)
        finally:
            srv.close()

        self.assertTrue(out_on["accepted"], msg=out_on)
        self.assertTrue(out_on["deepthink_enabled"])
        self.assertEqual(out_on["model_provider_id"], "deepseek-reasoner")
        self.assertTrue(out_on["model_selection_verified"])
        self.assertEqual(out_on["thinking_text"], "Chain of thought reasoning...")

        self.assertTrue(out_off["accepted"], msg=out_off)
        self.assertFalse(out_off["deepthink_enabled"])
        self.assertEqual(out_off["model_provider_id"], "deepseek-chat")
        self.assertTrue(any(".ds-think-content" in expr and "msgs[msgs.length - 1].textContent" in expr for expr in srv.seen_eval_exprs))

    def test_glm_verification_gate_preserves_model_transition_telemetry(self) -> None:
        srv = _MockCDPServer(target_url="", mode="human_verification")
        target_url = f"http://127.0.0.1:{srv.port}/chat"
        srv.target_url = target_url
        srv.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                manifest_file = root / "manifest_glm_verify.json"
                manifest_file.write_text(
                    json.dumps({
                        "providers": {
                            "glm": {
                                "url": target_url,
                                "fallback_urls": [],
                                "selectors": {
                                    "input": "textarea",
                                    "send": "button[type='submit']",
                                    "assistant": ".assistant-msg",
                                },
                                "model_selection": {
                                    "dropdown": "button.modelSelectorButton",
                                    "default_model": "glm-5.2",
                                },
                            }
                        }
                    }),
                    encoding="utf-8",
                )
                w = WebUICDPWorker(cdp_port=srv.port, manifest_path=manifest_file, approve_send=True)
                res = w.start(
                    {
                        "job_id": "glm-verify-telemetry-1",
                        "goal": "Reply READY",
                        "read_only": True,
                        "provider": "glm",
                        "webui_model": "5.3->5.2",
                        "timeout_seconds": 15,
                    },
                    str(root / "sb"),
                    "att-verify",
                    fixture=True,
                    execution_log_dir=str(root / "ev"),
                )
        finally:
            srv.close()

        self.assertEqual(res.status, STATUS_AWAITING_WEBUI_PACKET)
        self.assertEqual(res.metadata.get("webui_status"), WEBUI_STATUS_AUTH_REQUIRED)
        self.assertEqual(res.metadata.get("model_requested"), "5.3->5.2")
        self.assertEqual(res.metadata.get("model_resolved"), "GLM-5.2")
        self.assertEqual(res.metadata.get("model_provider_id"), "glm-5.2")
        self.assertTrue(res.metadata.get("model_selection_verified"))
        self.assertEqual(
            [s["target_id"] for s in (res.metadata.get("model_transition_history") or [])],
            ["glm-5.3", "glm-5.2"],
        )

    def test_extension_relay_bridge_end_to_end(self) -> None:
        import urllib.request

        node_bin = shutil.which("node")
        self.assertIsNotNone(node_bin)
        assert node_bin is not None
        relay_port = _unused_local_port()
        relay_script = REPO_ROOT / "src" / "workers" / "cdp_extension_relay.cjs"
        relay_env = {"ORCHESTRA_CDP_EXTENSION_ID": "a"*32, "ORCHESTRA_CDP_BRIDGE_TOKEN": "b"*43,
                     "ORCHESTRA_CDP_WORKER_TOKEN": "w"*43, "ORCHESTRA_CDP_AUTH_PORT": str(relay_port)}
        env_patch = patch.dict(os.environ, relay_env)
        env_patch.start()
        self.addCleanup(env_patch.stop)
        relay_proc = subprocess.Popen(
            [node_bin, str(relay_script), "--port", str(relay_port)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
            text=True,
        )
        ext_sock: Optional[socket.socket] = None
        stop_evt = threading.Event()
        inserted: List[str] = []
        state = {"tab_opened": False}
        target_url = f"http://127.0.0.1:{relay_port}/mock-provider"

        try:
            # Wait for relay HTTP server to listen
            version_url = f"http://127.0.0.1:{relay_port}/json/version"
            for _ in range(30):
                try:
                    with urllib.request.urlopen(version_url, timeout=1.0) as r:
                        v_data = json.loads(r.read().decode("utf-8"))
                        if v_data.get("mode") == "extension_relay":
                            break
                except Exception:
                    time.sleep(0.15)
            else:
                self.fail("Extension relay HTTP server did not start in time")

            # Connect simulated extension WebSocket client to /__extension_bridge
            ext_sock = socket.create_connection(("127.0.0.1", relay_port), timeout=5.0)
            ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
            handshake_req = (
                "GET /__extension_bridge HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{relay_port}\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Key: {ws_key}\r\n"
                f"Origin: chrome-extension://{relay_env['ORCHESTRA_CDP_EXTENSION_ID']}\r\n"
                f"Sec-WebSocket-Protocol: orchestra-cdp-v2, auth.{relay_env['ORCHESTRA_CDP_BRIDGE_TOKEN']}\r\n"
                "Sec-WebSocket-Version: 13\r\n\r\n"
            ).encode("ascii")
            ext_sock.sendall(handshake_req)
            hs_buf = bytearray()
            while not hs_buf.endswith(b"\r\n\r\n"):
                ch = ext_sock.recv(1)
                if not ch:
                    break
                hs_buf.extend(ch)
            self.assertIn(b"101 Switching Protocols", bytes(hs_buf))

            def _ext_loop() -> None:
                assert ext_sock is not None
                ext_sock.settimeout(0.5)
                while not stop_evt.is_set():
                    try:
                        frame = _ws_read_frame(ext_sock)
                    except socket.timeout:
                        continue
                    except Exception:
                        break
                    if frame is None:
                        break
                    opcode, payload = frame
                    if opcode == 0x8:
                        break
                    if opcode == 0x9:
                        # Pong (masked from client)
                        mask = os.urandom(4)
                        masked = bytes(payload[i] ^ mask[i % 4] for i in range(len(payload)))
                        ext_sock.sendall(bytes([0x8A, 0x80 | len(payload)]) + mask + masked)
                        continue
                    if opcode != 0x1:
                        continue
                    msg = json.loads(payload.decode("utf-8"))
                    req_id = msg.get("reqId")
                    action = msg.get("action")
                    pl = msg.get("payload") or {}
                    try:
                        if action == "list_tabs":
                            data: Any = (
                                [{"id": "77", "type": "page", "title": "Mock GLM", "url": target_url}]
                                if state["tab_opened"]
                                else []
                            )
                        elif action == "open_tab":
                            state["tab_opened"] = True
                            data = {"id": "77", "type": "page", "title": "Mock GLM", "url": target_url}
                        elif action == "cdp_command":
                            method = pl.get("method", "")
                            params = pl.get("params") or {}
                            if method != "Orchestra.action":
                                raise RuntimeError("Raw CDP not accepted")
                            name, args = params.get("name"), params.get("args", {})
                            if name == "snapshot":
                                res_obj = {"result": {"value": {"url": target_url, "count": 0, "ready": True, "authWall": False}}}
                            elif name == "prepare_composer":
                                res_obj = {"result": {"value": True}}
                            elif name == "write_prompt":
                                inserted.append(args["prompt"])
                                res_obj = {"result": {"value": True}}
                            elif name == "submit_prompt":
                                res_obj = {"result": {"value": bool(inserted) and inserted[-1] == args["prompt"]}}
                            elif name == "poll_reply":
                                res_obj = {"result": {"value": "READY"}}
                            elif name == "bring_to_front":
                                res_obj = {}
                            else:
                                raise RuntimeError("Unknown synthetic browser action")
                            data = {"result": res_obj}
                        else:
                            raise RuntimeError(f"Unsupported action {action}")
                        _ws_send_client_text(ext_sock, json.dumps({"reqId": req_id, "ok": True, "data": data}))
                    except Exception as exc:
                        _ws_send_client_text(ext_sock, json.dumps({"reqId": req_id, "ok": False, "error": str(exc)}))

            t_ext = threading.Thread(target=_ext_loop, daemon=True)
            t_ext.start()

            probe = probe_webui_targets(REPO_ROOT / "config" / "browser_targets.example.json", cdp_port=relay_port)
            self.assertTrue(probe["cdp_available"])
            self.assertEqual(probe["cdp_mode"], "extension_relay")
            self.assertTrue(probe["extension_connected"])

            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                manifest_file = root / "manifest_relay.json"
                manifest_file.write_text(
                    json.dumps({
                        "providers": {
                            "glm": {
                                "url": target_url,
                                "fallback_urls": [],
                                "selectors": {
                                    "input": "textarea",
                                    "send": "button[type='submit']",
                                    "assistant": ".assistant-msg",
                                },
                                "auth_selectors": "input[type='password']",
                                "auth_url_keywords": ["login"],
                            }
                        }
                    }),
                    encoding="utf-8",
                )
                w = WebUICDPWorker(cdp_port=relay_port, manifest_path=manifest_file, approve_send=True, relay_only=True)
                res = w.start(
                    {
                        "job_id": "webui-relay-1",
                        "goal": "Reply with the single word READY",
                        "read_only": True,
                        "provider": "glm",
                        "timeout_seconds": 15,
                    },
                    str(root / "sb"),
                    "att-relay",
                    fixture=True,
                    auto_open_tab=True,
                    execution_log_dir=str(root / "ev"),
                )
            self.assertEqual(res.status, STATUS_COMPLETED, msg=(res.stderr, res.metadata))
            self.assertEqual(res.stdout, "READY")
            self.assertTrue(state["tab_opened"])
            self.assertTrue(inserted)
        finally:
            stop_evt.set()
            if ext_sock is not None:
                try:
                    ext_sock.close()
                except OSError:
                    pass
            relay_proc.terminate()
            try:
                relay_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                relay_proc.kill()


class TestP3IdempotencyAndJobStatus(unittest.TestCase):
    def test_idempotent_replay_and_job_status_tool(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            server = OrchestraMCPServer(hub_store_dir=root / "hub")
            sb_dir = REPO_ROOT / ".runtime" / "sandboxes" / f"test_p3_{int(time.time() * 1000)}"
            try:
                first = server._call_tool(
                    "orchestra_run_job",
                    {
                        "worker_type": "mock",
                        "job_id": "p3-idemp-replay-1",
                        "goal": "Verify idempotent replay",
                        "sandbox_dir": str(sb_dir),
                        "mock_behavior": "pass",
                    },
                )
                second = server._call_tool(
                    "orchestra_run_job",
                    {
                        "worker_type": "mock",
                        "job_id": "p3-idemp-replay-1",
                        "goal": "Verify idempotent replay",
                        "sandbox_dir": str(sb_dir),
                        "mock_behavior": "pass",
                    },
                )
                status = server._call_tool("orchestra_job_status", {"job_id": "p3-idemp-replay-1"})
            finally:
                shutil.rmtree(sb_dir, ignore_errors=True)

        self.assertTrue(first["accepted"])
        self.assertTrue(second.get("idempotent_replay"))
        self.assertEqual(second["attempt_id"], first["attempt_id"])
        self.assertEqual(second["final_state"], "ACCEPTED")
        self.assertEqual(status["job_id"], "p3-idemp-replay-1")
        self.assertTrue(status.get("ok"))
        self.assertIn("execution_log", status)
        self.assertIn("active_pid_info", status)

    def test_idempotent_attach_while_running_reports_live_pid(self) -> None:
        from src.orchestra.supervisor import Supervisor

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            server = OrchestraMCPServer(hub_store_dir=root / "hub")
            sup_rt = server._resolve_sup_runtime()
            job_id = "p3-idemp-attach-1"
            sleeper = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(15)"])
            try:
                sup = Supervisor(REPO_ROOT, runtime_root=sup_rt)
                try:
                    contract = {
                        "schema_version": "1.0.0",
                        "plan_id": "MCP-RUN",
                        "phase_id": "MCP",
                        "job_id": job_id,
                        "batch_id": f"mcp-{job_id}",
                        "batch_ordinal": 1,
                        "project_id": "mcp-workspace",
                        "workspace_root_ref": ".",
                        "goal": "Long running job",
                        "allowed_read_paths": ["**"],
                        "allowed_write_paths": ["solution.txt"],
                        "acceptance_checks": ['python -c "import sys; sys.exit(0)"'],
                        "timeout_seconds": 60,
                    }
                    sup.submit_contract(contract, canonical_root=str(REPO_ROOT))
                    sup.approve_contract(job_id, "mcp:test")
                    lease = sup.fsm.acquire_lease(job_id, owner="test", ttl_seconds=60.0)
                    att_id = sup.fsm.create_attempt(
                        job_id,
                        worker_type="mock",
                        lease_token=lease.token,
                        lease_generation=lease.generation,
                    )
                    sup.fsm.transition(
                        job_id,
                        "PREFLIGHT_PASSED",
                        lease_token=lease.token,
                        lease_generation=lease.generation,
                        attempt_id=att_id,
                    )
                    sup.fsm.transition(
                        job_id,
                        "RUNNING",
                        lease_token=lease.token,
                        lease_generation=lease.generation,
                        attempt_id=att_id,
                    )
                    ev_dir = sup_rt / "evidence" / job_id
                    ev_dir.mkdir(parents=True, exist_ok=True)
                    (ev_dir / "active_pid.json").write_text(
                        json.dumps({"job_id": job_id, "attempt_id": att_id, "pid": sleeper.pid, "status": "RUNNING"}),
                        encoding="utf-8",
                    )
                finally:
                    sup.close()

                attached = server._call_tool(
                    "orchestra_run_job",
                    {
                        "worker_type": "mock",
                        "job_id": job_id,
                        "goal": "Long running job",
                    },
                )
                polled = server._call_tool("orchestra_job_status", {"job_id": job_id})
            finally:
                sleeper.terminate()
                sleeper.wait(timeout=5)

        self.assertTrue(attached.get("idempotent_attached"))
        self.assertEqual(attached["status"], "RUNNING")
        self.assertEqual(attached["final_state"], "RUNNING")
        self.assertTrue(attached["active_pid_info"]["alive"])
        self.assertTrue(polled["active_pid_info"]["alive"])


if __name__ == "__main__":
    unittest.main()
