"""Dynamic External MCP Proxy & Registry (supports standard stdio MCP servers).

Stores server configurations in `.runtime/mcp_configs/external.json` and exposes
both programmatic probing/bridging and a JSON-RPC 2.0 stdio MCP proxy server.
Zero external pip dependencies (Python 3.14 standard library only).
"""
from __future__ import annotations

import base64
import ctypes
from ctypes import wintypes
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from src.qa.runner import SAFE_ENV_KEYS, redact
from src.sandbox.workdir_guard import validate_workdir
from src.workers.cli_harness_worker import kill_process_tree

DEFAULT_EXTERNAL_MCP_PATH = REPO_ROOT / ".runtime" / "mcp_configs" / "external.json"
SERVER_NAME_RE = re.compile(r"^[0-9a-zA-Z_-]{2,64}$")
FORBIDDEN_MARKERS = ("9121", "rea project", "summoningremake")
REDACTED_SECRET = "***REDACTED***"
MAX_STDIN_LINE_BYTES = 256 * 1024


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


def encrypt_secret_dpapi(plain: str) -> str:
    """Encrypt a secret string using Windows DPAPI (CryptProtectData), returning a 'dpapi:' prefixed base64 string."""
    if not plain:
        return ""
    if plain.startswith("dpapi:"):
        return plain
    if sys.platform != "win32":
        return "dpapi:" + base64.b64encode(plain.encode("utf-8")).decode("ascii")
    raw = plain.encode("utf-8")
    in_blob = _DATA_BLOB(len(raw), ctypes.cast(ctypes.create_string_buffer(raw, len(raw)), ctypes.POINTER(ctypes.c_char)))
    out_blob = _DATA_BLOB()
    if not ctypes.windll.crypt32.CryptProtectData(ctypes.byref(in_blob), "secret", None, None, None, 0, ctypes.byref(out_blob)):
        raise ctypes.WinError()
    try:
        buf = ctypes.string_at(out_blob.pbData, out_blob.cbData)
        return "dpapi:" + base64.b64encode(buf).decode("ascii")
    finally:
        ctypes.windll.kernel32.LocalFree(out_blob.pbData)


def decrypt_secret_dpapi(cipher: str) -> str:
    """Decrypt a 'dpapi:' prefixed base64 string using Windows DPAPI (CryptUnprotectData)."""
    if not cipher:
        return ""
    if not cipher.startswith("dpapi:"):
        return cipher
    raw = base64.b64decode(cipher[len("dpapi:"):])
    if sys.platform != "win32":
        return raw.decode("utf-8")
    in_blob = _DATA_BLOB(len(raw), ctypes.cast(ctypes.create_string_buffer(raw, len(raw)), ctypes.POINTER(ctypes.c_char)))
    out_blob = _DATA_BLOB()
    if not ctypes.windll.crypt32.CryptUnprotectData(ctypes.byref(in_blob), None, None, None, None, 0, ctypes.byref(out_blob)):
        raise ctypes.WinError()
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData).decode("utf-8")
    finally:
        ctypes.windll.kernel32.LocalFree(out_blob.pbData)


def redact_env(env: Dict[str, str]) -> Dict[str, str]:
    """Redact non-empty secret values to '***REDACTED***'."""
    out: Dict[str, str] = {}
    for k, v in env.items():
        out[k] = REDACTED_SECRET if v else ""
    return out


_SECRET_ENV_KEY_TOKENS = ("KEY", "SECRET", "TOKEN", "PASS", "AUTH", "CREDENTIAL")


def _extract_secret_env_values(env: Optional[Dict[str, str]]) -> List[str]:
    """Return non-trivial values from env keys whose names indicate credentials/secrets."""
    if not env:
        return []
    secrets: List[str] = []
    for k, v in env.items():
        if not isinstance(v, str) or len(v) < 6 or v == REDACTED_SECRET:
            continue
        upper_key = str(k).upper()
        if any(tok in upper_key for tok in _SECRET_ENV_KEY_TOKENS):
            secrets.append(v)
    return secrets


def _redact_proxy_text(text: str, extra_secrets: Optional[Iterable[str]] = None) -> str:
    """Scrub secret patterns and explicit secret strings from proxy text."""
    out = redact(str(text or ""))
    if extra_secrets:
        candidates = sorted(
            {sec for sec in extra_secrets if isinstance(sec, str) and len(sec) >= 6 and sec != REDACTED_SECRET},
            key=len,
            reverse=True,
        )
        for sec in candidates:
            out = out.replace(sec, REDACTED_SECRET)
    return out


def _redact_proxy_obj(val: Any, extra_secrets: Optional[Iterable[str]] = None) -> Any:
    """Recursively apply _redact_proxy_text to strings inside dicts and lists."""
    if isinstance(val, str):
        return _redact_proxy_text(val, extra_secrets)
    if isinstance(val, list):
        return [_redact_proxy_obj(item, extra_secrets) for item in val]
    if isinstance(val, dict):
        return {k: _redact_proxy_obj(v, extra_secrets) for k, v in val.items()}
    return val


def decrypt_env(env: Dict[str, str]) -> Dict[str, str]:
    """Decrypt encrypted env values in-memory."""
    out: Dict[str, str] = {}
    for k, v in env.items():
        out[k] = decrypt_secret_dpapi(v) if v else ""
    return out


def encrypt_env(env: Dict[str, str], existing_env: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """Encrypt env dictionary, preserving existing encrypted secrets when '***REDACTED***' is passed."""
    out: Dict[str, str] = {}
    existing = existing_env or {}
    for k, v in env.items():
        if v == REDACTED_SECRET:
            out[k] = existing.get(k, "")
        elif v and not v.startswith("dpapi:"):
            out[k] = encrypt_secret_dpapi(v)
        else:
            out[k] = v or ""
    return out

BUILTIN_PRESETS: Dict[str, Dict[str, Any]] = {
    "filesystem": {
        "name": "filesystem",
        "command": "npx",
        "args": ["--no-install", "@modelcontextprotocol/server-filesystem@2025.3.28", "."],
        "env": {},
        "enabled": False,
        "description": "Official MCP Filesystem Server (pinned @2025.3.28, workspace-scoped)",
        "working_directory": "",
    },
    "cross-context": {
        "name": "cross-context",
        "command": "py",
        "args": ["-3.14", "-m", "extensions.cross_context.cross_context_mcp"],
        "env": {},
        "enabled": False,
        "description": "Built-in Cross-Context Task Exchange MCP Server (stdio)",
        "working_directory": "",
    },
}


def _check_safety(text: str, field_name: str) -> None:
    lowered = text.lower()
    for marker in FORBIDDEN_MARKERS:
        if marker in lowered:
            raise ValueError(f"Safety block: '{field_name}' cannot reference protected resource ({marker})")


def validate_server_entry(
    name: str,
    raw: Dict[str, Any],
    *,
    workspace_root: Path = REPO_ROOT,
) -> Dict[str, Any]:
    """Normalize and strictly validate a single external MCP server configuration."""
    clean_name = str(name or "").strip()
    if not SERVER_NAME_RE.fullmatch(clean_name):
        raise ValueError(f"Invalid external MCP server name '{clean_name}' (use 2-64 chars: a-z, A-Z, 0-9, _, -)")
    if not isinstance(raw, dict):
        raise ValueError(f"Server '{clean_name}' configuration must be a JSON object")

    command = str(raw.get("command", "")).strip()
    if not command or "\x00" in command:
        raise ValueError(f"Server '{clean_name}' requires a valid non-empty 'command'")
    _check_safety(command, f"{clean_name}.command")

    raw_args = raw.get("args", [])
    if not isinstance(raw_args, list):
        raise ValueError(f"Server '{clean_name}' 'args' must be a list of strings")
    args: List[str] = []
    for item in raw_args:
        s = str(item)
        if "\x00" in s:
            raise ValueError(f"Server '{clean_name}' args contain NUL byte")
        _check_safety(s, f"{clean_name}.args")
        args.append(s)

    raw_env = raw.get("env", {})
    if raw_env is None:
        raw_env = {}
    if not isinstance(raw_env, dict):
        raise ValueError(f"Server '{clean_name}' 'env' must be an object")
    env: Dict[str, str] = {}
    for k, v in raw_env.items():
        ks = str(k).strip()
        vs = str(v)
        if not ks or "\x00" in ks or "\x00" in vs:
            raise ValueError(f"Server '{clean_name}' env contains invalid key/value")
        _check_safety(vs, f"{clean_name}.env.{ks}")
        env[ks] = vs

    workdir = str(raw.get("working_directory", "") or "").strip()
    if workdir:
        _check_safety(workdir, f"{clean_name}.working_directory")
        workdir = validate_workdir(workdir, workspace_root)["working_directory"]

    return {
        "name": clean_name,
        "command": command,
        "args": args,
        "env": env,
        "enabled": bool(raw.get("enabled", True)),
        "description": str(raw.get("description", "") or "").strip()[:300],
        "working_directory": workdir,
    }


class ExternalMCPRegistry:
    """Thread-safe atomic registry storing external MCP servers in `.runtime/mcp_configs/external.json`."""

    def __init__(self, config_path: Optional[Path] = None, workspace_root: Path = REPO_ROOT):
        self.file_path = Path(config_path) if config_path else DEFAULT_EXTERNAL_MCP_PATH
        self.workspace_root = Path(os.path.realpath(os.path.abspath(str(workspace_root))))
        self.file_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()

    def _read_raw(self) -> Dict[str, Any]:
        if not self.file_path.is_file():
            return {"mcpServers": {}}
        try:
            data = json.loads(self.file_path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("mcpServers"), dict):
                return data
            if isinstance(data, dict):
                return {"mcpServers": data}
        except Exception:
            pass
        return {"mcpServers": {}}

    def _write_raw(self, data: Dict[str, Any]) -> None:
        self.file_path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=self.file_path.parent,
            prefix=".ext_mcp_",
            suffix=".tmp",
            delete=False,
        ) as tmp:
            json.dump(data, tmp, ensure_ascii=False, indent=2)
            tmp.write("\n")
            tmp_path = Path(tmp.name)
        os.replace(tmp_path, self.file_path)

    def read_map(self, redact_secrets: bool = True) -> Dict[str, Dict[str, Any]]:
        with self._lock:
            raw = self._read_raw().get("mcpServers", {})
            out: Dict[str, Dict[str, Any]] = {}
            for name, cfg in raw.items():
                if isinstance(cfg, dict):
                    raw_env = dict(cfg.get("env", {}))
                    processed_env = redact_env(raw_env) if redact_secrets else decrypt_env(raw_env)
                    out[name] = {
                        "name": name,
                        "command": cfg.get("command", ""),
                        "args": list(cfg.get("args", [])),
                        "env": processed_env,
                        "enabled": bool(cfg.get("enabled", True)),
                        "description": cfg.get("description", ""),
                        "working_directory": cfg.get("working_directory", ""),
                    }
            return out

    def list_servers(self, redact_secrets: bool = True) -> List[Dict[str, Any]]:
        return list(self.read_map(redact_secrets=redact_secrets).values())

    def get_server(self, name: str, redact_secrets: bool = False) -> Optional[Dict[str, Any]]:
        return self.read_map(redact_secrets=redact_secrets).get(name)

    def register_server(self, data: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            name = str(data.get("name", "")).strip()
            entry = validate_server_entry(name, data, workspace_root=self.workspace_root)
            doc = self._read_raw()
            servers = doc.setdefault("mcpServers", {})
            existing = servers.get(name, {})
            existing_env = existing.get("env", {}) if isinstance(existing, dict) else {}
            encrypted_env = encrypt_env(entry["env"], existing_env=existing_env)
            stored = {k: v for k, v in entry.items() if k != "name"}
            stored["env"] = encrypted_env
            servers[name] = stored
            self._write_raw(doc)
            ret = dict(entry)
            ret["env"] = redact_env(encrypted_env)
            return ret

    def remove_server(self, name: str) -> bool:
        clean_name = str(name or "").strip()
        with self._lock:
            doc = self._read_raw()
            servers = doc.get("mcpServers", {})
            if clean_name not in servers:
                return False
            del servers[clean_name]
            self._write_raw(doc)
            return True

    def validate_map(self, servers_map: Any) -> Dict[str, Dict[str, Any]]:
        if not isinstance(servers_map, dict):
            raise ValueError("external_mcp_servers must be an object mapping server names to configs")
        validated: Dict[str, Dict[str, Any]] = {}
        for name, cfg in servers_map.items():
            entry = validate_server_entry(name, cfg, workspace_root=self.workspace_root)
            validated[entry["name"]] = {k: v for k, v in entry.items() if k != "name"}
        return validated

    def replace_map(self, servers_map: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
        with self._lock:
            validated = self.validate_map(servers_map)
            doc = self._read_raw()
            existing_servers = doc.get("mcpServers", {})
            encrypted_map: Dict[str, Any] = {}
            for name, cfg in validated.items():
                existing = existing_servers.get(name, {})
                existing_env = existing.get("env", {}) if isinstance(existing, dict) else {}
                enc_env = encrypt_env(cfg.get("env", {}), existing_env=existing_env)
                item = dict(cfg)
                item["env"] = enc_env
                encrypted_map[name] = item
            self._write_raw({"mcpServers": encrypted_map})
            return self.read_map(redact_secrets=True)


def _resolve_command(command: str) -> Optional[str]:
    if os.path.isabs(command) and Path(command).is_file():
        return command
    resolved = shutil.which(command)
    if resolved:
        return resolved
    if os.name == "nt" and "." not in Path(command).name:
        for ext in (".cmd", ".exe", ".bat"):
            candidate = shutil.which(command + ext)
            if candidate:
                return candidate
    return None


def _stdio_rpc_exchange(
    command: str,
    args: List[str],
    requests: List[Dict[str, Any]],
    *,
    env: Optional[Dict[str, str]] = None,
    cwd: Optional[str] = None,
    timeout: float = 5.0,
) -> List[Dict[str, Any]]:
    """Send JSON-RPC 2.0 requests line-by-line to a stdio MCP server and collect responses."""
    resolved_cmd = _resolve_command(command) or command
    # A registered subprocess gets only base runtime variables and its explicit env.
    # This is credential minimization, not OS-level sandboxing.
    allowed = {key.casefold() for key in SAFE_ENV_KEYS}
    proc_env = {key: value for key, value in os.environ.items()
                if key.casefold() in allowed}
    if env:
        proc_env.update({str(k): str(v) for k, v in env.items()})
    proc_env.setdefault("PYTHONUTF8", "1")

    stdin_payload = "".join(json.dumps(req, ensure_ascii=False) + "\n" for req in requests)
    proc = subprocess.Popen(
        [resolved_cmd, *args],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        cwd=cwd or str(REPO_ROOT),
        env=proc_env,
    )
    try:
        stdout, stderr = proc.communicate(input=stdin_payload, timeout=timeout)
    except subprocess.TimeoutExpired:
        kill_process_tree(proc.pid)
        try:
            proc.communicate(timeout=2)
        except Exception:
            pass
        raise TimeoutError(f"External MCP server timed out after {timeout}s")
    finally:
        if proc.poll() is None:
            kill_process_tree(proc.pid)

    responses: List[Dict[str, Any]] = []
    for line in (stdout or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            parsed = json.loads(line)
            if isinstance(parsed, dict) and "jsonrpc" in parsed:
                responses.append(parsed)
        except ValueError:
            continue

    if not responses and proc.returncode not in (0, None):
        err_detail = (stderr or "").strip() or f"Process exited with code {proc.returncode}"
        err_detail = _redact_proxy_text(err_detail, _extract_secret_env_values(env))
        raise RuntimeError(err_detail)
    return responses


def probe_external_mcp(
    server_config: Dict[str, Any],
    *,
    live_handshake: bool = False,
    timeout: float = 5.0,
    cwd: Optional[str] = None,
) -> Dict[str, Any]:
    """Probe an external MCP server for executable readiness and optional JSON-RPC tools/list handshake."""
    name = str(server_config.get("name", "external")).strip() or "external"
    command = str(server_config.get("command", "")).strip()
    args = [str(a) for a in server_config.get("args", [])]
    env = decrypt_env(dict(server_config.get("env", {})))
    extra_secrets = _extract_secret_env_values(env)
    enabled = bool(server_config.get("enabled", True))
    effective_cwd = str(server_config.get("working_directory") or cwd or REPO_ROOT)

    try:
        _check_safety(command, "command")
        for a in args:
            _check_safety(a, "args")
    except ValueError as exc:
        return {
            "name": name,
            "command": command,
            "args": args,
            "enabled": enabled,
            "available": False,
            "executable_path": "",
            "handshake_attempted": False,
            "handshake_ok": None,
            "tools": [],
            "server_info": None,
            "error": _redact_proxy_text(str(exc), extra_secrets),
        }

    resolved_exe = _resolve_command(command) if command else None
    result: Dict[str, Any] = {
        "name": name,
        "command": command,
        "args": args,
        "enabled": enabled,
        "available": bool(resolved_exe),
        "executable_path": resolved_exe or "",
        "handshake_attempted": bool(live_handshake and resolved_exe),
        "handshake_ok": None,
        "tools": [],
        "server_info": None,
        "error": None if resolved_exe else f"Executable not found on PATH: {command}",
    }

    if not resolved_exe or not live_handshake:
        return result

    requests = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "webui-control-ai-proxy", "version": "1.0.0"},
            },
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
    ]
    try:
        responses = _stdio_rpc_exchange(
            resolved_exe,
            args,
            requests,
            env=env,
            cwd=effective_cwd,
            timeout=timeout,
        )
        init_resp = next((r for r in responses if r.get("id") == 1), None)
        tools_resp = next((r for r in responses if r.get("id") == 2), None)
        if init_resp and "result" in init_resp:
            result["server_info"] = init_resp["result"].get("serverInfo")
        if tools_resp and "result" in tools_resp:
            result["tools"] = tools_resp["result"].get("tools", [])
        result["handshake_ok"] = bool(init_resp and "result" in init_resp)
        if not result["handshake_ok"]:
            result["error"] = "No valid JSON-RPC initialize response received"
    except Exception as exc:
        result["handshake_ok"] = False
        result["error"] = _redact_proxy_text(str(exc), _extract_secret_env_values(env))

    return result


def call_external_mcp_tool(
    server_config: Dict[str, Any],
    tool_name: str,
    arguments: Optional[Dict[str, Any]] = None,
    *,
    timeout: float = 15.0,
    cwd: Optional[str] = None,
) -> Dict[str, Any]:
    """Forward a single `tools/call` invocation to an external stdio MCP server."""
    command = str(server_config.get("command", "")).strip()
    args = [str(a) for a in server_config.get("args", [])]
    env = decrypt_env(dict(server_config.get("env", {})))
    effective_cwd = str(server_config.get("working_directory") or cwd or REPO_ROOT)

    requests = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "webui-control-ai-proxy", "version": "1.0.0"},
            },
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments or {}},
        },
    ]
    responses = _stdio_rpc_exchange(
        command,
        args,
        requests,
        env=env,
        cwd=effective_cwd,
        timeout=timeout,
    )
    call_resp = next((r for r in responses if r.get("id") == 2), None)
    if call_resp is None:
        raise RuntimeError(f"External MCP server did not return a tools/call response for '{tool_name}'")
    if "error" in call_resp:
        redacted_err = _redact_proxy_obj(call_resp["error"], _extract_secret_env_values(env))
        raise RuntimeError(f"External MCP error: {redacted_err}")
    return _redact_proxy_obj(call_resp.get("result", {}), _extract_secret_env_values(env))


BUILTIN_PROXY_TOOLS = [
    {
        "name": "proxy_list_servers",
        "description": "List all registered external MCP servers (including standard presets like filesystem and cross-context) from external.json.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "proxy_probe_server",
        "description": "Probe an external MCP server by name (or standard preset like 'filesystem' or 'cross-context').",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "Registered server name or preset"},
                "live_handshake": {"type": "boolean", "description": "Perform stdio JSON-RPC initialize + tools/list"},
            },
            "required": ["name"],
        },
    },
]


class ExternalMCPProxy:
    """JSON-RPC 2.0 stdio MCP proxy dynamically bridging registered external MCP servers."""

    def __init__(
        self,
        config_path: Optional[Path] = None,
        workspace_root: Path = REPO_ROOT,
        default_cwd: Optional[str] = None,
    ):
        self.registry = ExternalMCPRegistry(config_path=config_path, workspace_root=workspace_root)
        self.workspace_root = Path(os.path.realpath(os.path.abspath(str(workspace_root))))
        self.default_cwd = default_cwd or str(self.workspace_root)

    def list_all_tools(self, *, discover_external: bool = False, timeout: float = 3.0) -> List[Dict[str, Any]]:
        tools = list(BUILTIN_PROXY_TOOLS)
        if not discover_external:
            return tools
        # Discovery launches the configured process; use internal unredacted values.
        # User-facing registry listings still redact environment values.
        for srv in self.registry.list_servers(redact_secrets=False):
            if not srv.get("enabled", True):
                continue
            probe = probe_external_mcp(srv, live_handshake=True, timeout=timeout, cwd=self.default_cwd)
            for ext_tool in probe.get("tools", []):
                tname = ext_tool.get("name")
                if not tname:
                    continue
                raw_desc = _redact_proxy_text(str(ext_tool.get("description", "") or ""))[:500]
                forwarded = {
                    "name": f"{srv['name']}__{tname}",
                    "description": f"[{srv['name']}] {raw_desc}".strip()[:520],
                    "inputSchema": ext_tool.get("inputSchema", {"type": "object", "properties": {}}),
                }
                # Preserve advisory MCP semantics, especially mutation/destructive hints.
                for field in ("annotations", "outputSchema"):
                    if isinstance(ext_tool.get(field), dict):
                        forwarded[field] = ext_tool[field]
                tools.append(forwarded)
        return tools

    def handle_message(self, message: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if not isinstance(message, dict):
            return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}

        msg_id = message.get("id")
        method = message.get("method")
        raw_params = message.get("params")
        if raw_params is not None and not isinstance(raw_params, dict):
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32602, "message": "Invalid params: expected object"},
            }
        params = raw_params or {}

        if msg_id is None:
            return None

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "orchestra-proxy-mcp", "version": "1.0.0"},
                },
            }

        if method == "tools/list":
            discover = bool(params.get("discover_external", False))
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {"tools": self.list_all_tools(discover_external=discover)},
            }

        if method == "tools/call":
            tool_name = str(params.get("name", ""))
            args = params.get("arguments", {}) or {}
            try:
                if tool_name == "proxy_list_servers":
                    payload = {"servers": self.registry.list_servers(), "presets": BUILTIN_PRESETS}
                    return {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "result": {
                            "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False, indent=2)}],
                            "isError": False,
                        },
                    }
                if tool_name == "proxy_probe_server":
                    sname = str(args.get("name", "")).strip()
                    srv = self.registry.get_server(sname) or BUILTIN_PRESETS.get(sname)
                    if not srv:
                        raise ValueError(f"External MCP server '{sname}' not found")
                    probe = probe_external_mcp(
                        srv,
                        live_handshake=bool(args.get("live_handshake", False)),
                        cwd=self.default_cwd,
                    )
                    return {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "result": {
                            "content": [{"type": "text", "text": json.dumps(probe, ensure_ascii=False, indent=2)}],
                            "isError": False,
                        },
                    }
                if "__" in tool_name:
                    server_name, remote_tool = tool_name.split("__", 1)
                    srv = self.registry.get_server(server_name)
                    if not srv:
                        raise ValueError(f"External MCP server '{server_name}' is not registered")
                    if not srv.get("enabled", True):
                        raise ValueError(f"External MCP server '{server_name}' is disabled")
                    forwarded = call_external_mcp_tool(srv, remote_tool, args, cwd=self.default_cwd)
                    return {"jsonrpc": "2.0", "id": msg_id, "result": forwarded}
                raise ValueError(f"Unknown proxy tool: {tool_name}")
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [{"type": "text", "text": f"Proxy tool failed: {_redact_proxy_text(str(exc))}"}],
                        "isError": True,
                    },
                }

        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {"code": -32601, "message": f"Method '{method}' not found"},
        }

    def run_stdio(self) -> None:
        buf = getattr(sys.stdin, "buffer", None)
        while True:
            if buf is not None:
                raw_line = buf.readline(MAX_STDIN_LINE_BYTES + 1)
                if not raw_line:
                    break
                if len(raw_line) > MAX_STDIN_LINE_BYTES:
                    while raw_line and not raw_line.endswith(b"\n"):
                        raw_line = buf.readline(MAX_STDIN_LINE_BYTES + 1)
                    err_resp = {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32600, "message": "Request exceeds maximum line size"},
                    }
                    sys.stdout.write(json.dumps(err_resp, ensure_ascii=False) + "\n")
                    sys.stdout.flush()
                    continue
                line = raw_line.decode("utf-8", errors="replace").strip()
            else:
                line = sys.stdin.readline()
                if not line:
                    break
                if len(line.encode("utf-8", errors="replace")) > MAX_STDIN_LINE_BYTES:
                    err_resp = {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32600, "message": "Request exceeds maximum line size"},
                    }
                    sys.stdout.write(json.dumps(err_resp, ensure_ascii=False) + "\n")
                    sys.stdout.flush()
                    continue
                line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
                resp = self.handle_message(msg)
                if resp is not None:
                    sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
                    sys.stdout.flush()
            except Exception as exc:
                err_resp = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32603, "message": f"Internal proxy error: {_redact_proxy_text(str(exc))}"},
                }
                sys.stdout.write(json.dumps(err_resp, ensure_ascii=False) + "\n")
                sys.stdout.flush()


def main() -> int:
    proxy = ExternalMCPProxy()
    proxy.run_stdio()
    return 0


if __name__ == "__main__":
    sys.exit(main())
