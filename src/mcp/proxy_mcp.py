"""Dynamic External MCP Proxy & Registry (supports standard stdio MCP servers).

Stores server configurations in `.runtime/mcp_configs/external.json` and exposes
both programmatic probing/bridging and a JSON-RPC 2.0 stdio MCP proxy server.
Zero external pip dependencies (Python 3.14 standard library only).
"""
from __future__ import annotations

import base64
from contextlib import nullcontext, contextmanager
import ctypes
import hashlib
import secrets
import hmac
from ctypes import wintypes
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from src.orchestra.action_policy import ActionPolicy
from src.qa.runner import SAFE_ENV_KEYS, redact
from src.sandbox.win_job_object import JobObject
from src.sandbox.workdir_guard import validate_workdir

DEFAULT_EXTERNAL_MCP_PATH = REPO_ROOT / ".runtime" / "mcp_configs" / "external.json"
SERVER_NAME_RE = re.compile(r"^[0-9a-zA-Z_-]{2,64}$")
FORBIDDEN_MARKERS = ("9121", "rea project", "summoningremake")
REDACTED_SECRET = "***REDACTED***"
MAX_STDIN_LINE_BYTES = 256 * 1024
MAX_EXTERNAL_INPUT_BYTES = 2 * 1024 * 1024
MAX_EXTERNAL_OUTPUT_BYTES = 2 * 1024 * 1024
MAX_EXTERNAL_CONCURRENT = 8
_EXTERNAL_SLOTS = threading.BoundedSemaphore(MAX_EXTERNAL_CONCURRENT)

# A trusted Python bootstrap waits for one release byte before starting the
# registered executable. It inherits the owned Windows Job Object; the target
# never starts before the bootstrap is assigned. No shell or caller source.
_WINDOWS_JOB_BOOTSTRAP = (
    "import os, subprocess, sys;"
    "gate=os.read(0,1);"
    "sys.exit(subprocess.Popen(sys.argv[1:],shell=False).wait() if gate==b'G' else 125)"
)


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
        cleaned = {}
        for k, v in val.items():
            safe_key = _redact_proxy_text(k, extra_secrets)
            if safe_key in cleaned:
                raise ValueError("External response has conflicting redacted keys")
            cleaned[safe_key] = _redact_proxy_obj(v, extra_secrets)
        return cleaned
    return val


def _sanitize_external_catalog(tools: Any, extra_secrets: List[str]) -> List[Dict[str, Any]]:
    """Reject corrupted/secret-bearing tool schemas rather than advertise altered contracts."""
    if not isinstance(tools, list) or not all(isinstance(tool, dict) for tool in tools):
        raise ValueError("Invalid external tool catalog")
    catalog = []
    seen = set()
    for tool in tools:
        name = tool.get("name")
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", name):
            continue
        if name in seen:
            raise ValueError("Duplicate external tool name")
        seen.add(name)
        # Do not rewrite the identifier or schema: a changed contract must not be exposed.
        contract = {k: v for k, v in tool.items() if k != "description"}
        if _redact_proxy_obj(contract, extra_secrets) != contract:
            continue
        if not isinstance(tool.get("inputSchema"), dict):
            continue
        if tool["inputSchema"].get("type") != "object":
            continue
        entry = dict(tool)
        entry["description"] = _redact_proxy_text(str(tool.get("description") or ""), extra_secrets)[:500]
        catalog.append(entry)
    return catalog


def _canonical_digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False,
        separators=(",", ":"), allow_nan=False).encode("utf-8")).hexdigest()


def _server_binding(server: Dict[str, Any], cwd: str) -> str:
    """Bind operator approval to the effective launch configuration."""
    command = server["command"]
    return _canonical_digest({
        "name": server["name"], "command": command,
        "resolved_command": _resolve_command(command),
        "args": server.get("args", []), "env": server.get("env", {}),
        "cwd": str(Path(server.get("working_directory") or cwd).resolve()),
        "enabled": server.get("enabled", False),
        "registration_revision": server.get("_registration_revision"),
    })


class ExternalToolPolicy:
    """Local operator-owned manifest; registry and MCP API cannot grant approval."""

    def __init__(self, registry: "ExternalMCPRegistry", cwd: str):
        self.registry = registry
        self.cwd = cwd
        self.path = registry.file_path.with_name(registry.file_path.name + ".approvals.json")

    def _read(self) -> dict:
        if not self.path.exists():
            return {}
        if self.path.stat().st_size > 2 * 1024 * 1024:
            raise ValueError("External tool approval file exceeds budget")
        value = json.loads(self.path.read_text(encoding="utf-8"))
        if not isinstance(value, dict):
            raise ValueError("Invalid external tool approval file")
        return value

    def approve(self, name: str, tools: list) -> None:
        """Explicit trusted operator action, never exposed through MCP or dashboard."""
        server = self.registry.get_server(name)
        if not server or not server.get("enabled"):
            raise ValueError("Approval requires an enabled registered server")
        if not isinstance(tools, list) or not tools or len(tools) > 128:
            raise ValueError("Expected 1-128 explicitly reviewed tools")
        checked = _sanitize_external_catalog(tools, _extract_secret_env_values(server.get("env")))
        if len(checked) != len(tools):
            raise ValueError("Invalid or secret-bearing reviewed tool contract")
        for tool in checked:
            if set(tool) - {"name", "description", "inputSchema", "outputSchema", "annotations"}:
                raise ValueError("Unsupported reviewed tool metadata")
        approvals = self._read()
        approvals[name] = {"binding": _server_binding(server, self.cwd), "tools": checked}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temp = None
        try:
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=self.path.parent,
                                            prefix=".approval_", delete=False) as handle:
                temp = Path(handle.name)
                json.dump(approvals, handle, ensure_ascii=False, allow_nan=False, indent=2)
            if temp.stat().st_size > 2 * 1024 * 1024:
                raise ValueError("External tool approval file exceeds budget")
            os.replace(temp, self.path)
        finally:
            if temp is not None:
                temp.unlink(missing_ok=True)

    def approved_tools(self, server: dict) -> list:
        """Fail closed on missing/malformed/stale policy; never auto-approve discovery."""
        try:
            entry = self._read().get(server["name"])
            if not server.get("enabled") or not isinstance(entry, dict):
                return []
            if not hmac.compare_digest(entry["binding"], _server_binding(server, self.cwd)):
                return []
            tools = entry["tools"]
            checked = _sanitize_external_catalog(tools, _extract_secret_env_values(server.get("env")))
            if checked != tools or len(checked) > 128:
                return []
            return checked
        except (OSError, ValueError, TypeError, KeyError):
            return []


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

    if type(raw.get("enabled", True)) is not bool:
        raise ValueError("enabled must be boolean")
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
                    if not redact_secrets:
                        out[name]["_registration_revision"] = cfg.get("_registration_revision")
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
            # Every explicit registry write invalidates old grants, even if values are restored.
            stored["_registration_revision"] = secrets.token_hex(16)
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
                item["_registration_revision"] = secrets.token_hex(16)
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
    deferred: Optional[tuple[dict, Callable[[list], None]]] = None,
    dispatch_scope: Optional[Callable] = None,
    check_running: Optional[Callable[[], None]] = None,
) -> List[Dict[str, Any]]:
    """Bounded stdio exchange; optionally authorize a deferred request in the same process."""
    resolved_cmd = _resolve_command(command) or command
    # A registered subprocess gets only base runtime variables and its explicit env.
    # This is credential minimization, not OS-level sandboxing.
    allowed = {key.casefold() for key in SAFE_ENV_KEYS}
    proc_env = {key: value for key, value in os.environ.items()
                if key.casefold() in allowed}
    if env:
        proc_env.update({str(k): str(v) for k, v in env.items()})
    proc_env.setdefault("PYTHONUTF8", "1")
    proc_env.setdefault("PYTHONUNBUFFERED", "1")

    stdin_payload = "".join(json.dumps(req, ensure_ascii=False) + "\n" for req in requests).encode("utf-8")
    deferred_payload = (json.dumps(deferred[0], ensure_ascii=False) + "\n").encode("utf-8") if deferred else b""
    if len(stdin_payload) + len(deferred_payload) > MAX_EXTERNAL_INPUT_BYTES:
        raise ValueError("External MCP input budget exceeded")
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or not 0 < timeout <= 3600:
        raise ValueError("External MCP timeout must be finite and within (0, 3600] seconds")
    if not _EXTERNAL_SLOTS.acquire(blocking=False):
        raise RuntimeError("External MCP concurrency budget exceeded")
    job = JobObject()
    proc = None
    threads = []
    exceeded = threading.Event()
    io_failed = threading.Event()
    release_writer = threading.Event()
    authorized = threading.Event()
    sent = threading.Event()
    writer_errors = []
    scope = dispatch_scope or nullcontext
    lock = threading.Lock()
    chunks = {"stdout": bytearray(), "stderr": bytearray()}

    def read_pipe(pipe, name):
        try:
            with pipe:
                while not exceeded.is_set():
                    block = pipe.read1(8192)
                    if not block:
                        return
                    with lock:
                        if sum(len(buf) for buf in chunks.values()) + len(block) > MAX_EXTERNAL_OUTPUT_BYTES:
                            exceeded.set()
                            return
                        chunks[name].extend(block)
        except (OSError, ValueError):
            io_failed.set()

    def write_pipe(pipe):
        try:
            with pipe:
                pipe.write(stdin_payload)
                pipe.flush()
                if deferred:
                    release_writer.wait()
                    if authorized.is_set():
                        # The writer owns the authorization lock during the
                        # actual pipe transmission. The main loop bounds I/O.
                        with scope():
                            pipe.write(deferred_payload)
                            pipe.flush()
                            sent.set()
        except PermissionError as exc:
            writer_errors.append(exc)
            io_failed.set()
        except BrokenPipeError:
            pass
        except (OSError, ValueError):
            io_failed.set()

    assigned = False
    try:
        with scope():
            if dispatch_scope is not None and os.name == "nt" and not job.available:
                raise PermissionError("Owned process job unavailable")
            guarded_windows = dispatch_scope is not None and os.name == "nt"
            launch = [resolved_cmd, *args]
            if guarded_windows:
                launch = [sys.executable, "-I", "-S", "-c", _WINDOWS_JOB_BOOTSTRAP, *launch]
            proc = subprocess.Popen(
                launch, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, cwd=cwd or str(REPO_ROOT), env=proc_env,
                **({"start_new_session": True} if os.name != "nt" else {}),
            )
            assigned = job.assign_pid(proc.pid) if job.available else False
            if guarded_windows:
                if not assigned:
                    raise PermissionError("Owned process job assignment failed")
                proc.stdin.write(b"G")
                proc.stdin.flush()
        threads = [
            threading.Thread(target=read_pipe, args=(proc.stdout, "stdout"), daemon=True),
            threading.Thread(target=read_pipe, args=(proc.stderr, "stderr"), daemon=True),
            threading.Thread(target=write_pipe, args=(proc.stdin,), daemon=True),
        ]
        for thread in threads:
            thread.start()
        deadline = time.monotonic() + timeout
        gate_responses = []
        parsed_until = 0
        next_policy_check = 0.0
        while proc.poll() is None or any(thread.is_alive() for thread in threads):
            if check_running is not None and time.monotonic() >= next_policy_check:
                check_running()
                next_policy_check = time.monotonic() + 0.1
            if exceeded.is_set():
                raise RuntimeError("External MCP output budget exceeded")
            if io_failed.is_set():
                if writer_errors:
                    raise writer_errors[0]
                raise RuntimeError("External MCP pipe failed")
            if time.monotonic() >= deadline:
                raise TimeoutError(f"External MCP server timed out after {timeout}s")
            if deferred and not authorized.is_set():
                # Consume complete lines exactly once; never send tools/call until
                # the approved catalog was observed from this very subprocess.
                with lock:
                    end = chunks["stdout"].rfind(b"\n", parsed_until) + 1
                    batch = bytes(chunks["stdout"][parsed_until:end]) if end > parsed_until else b""
                if batch:
                    parsed_until = end
                    for line in batch.splitlines():
                        try:
                            item = json.loads(line)
                        except (ValueError, UnicodeError):
                            continue
                        if isinstance(item, dict) and item.get("jsonrpc") == "2.0":
                            gate_responses.append(item)
                    if any(item.get("id") == deferred[0]["id"] for item in gate_responses):
                        raise RuntimeError("Unexpected response before authorized request")
                    if all(any(type(item.get("id")) is int and item["id"] == ident
                               for item in gate_responses) for ident in (1, 2)):
                        deferred[1](gate_responses)
                        authorized.set()
                        release_writer.set()
                if not authorized.is_set() and proc.poll() is not None:
                    raise PermissionError("External tool contract unavailable")
            exceeded.wait(0.02)
        if exceeded.is_set():
            raise RuntimeError("External MCP output budget exceeded")
        if io_failed.is_set():
            if writer_errors:
                raise writer_errors[0]
            raise RuntimeError("External MCP pipe failed")
        if deferred and not sent.is_set():
            raise PermissionError("External invocation not transmitted")
        if check_running is not None:
            check_running()
    finally:
        release_writer.set()
        try:
            if proc is not None:
                if assigned:
                    # Terminate by owned job handle, including descendants
                    # even if the original process already exited.
                    if not job.wait_empty(0):
                        job.terminate()
                    if not job.wait_empty(2):
                        raise RuntimeError("External process job cleanup unverified")
                elif proc.poll() is None:
                    # Never target an unrelated PID on this Windows path.
                    if os.name == "nt":
                        proc.kill()
                    else:
                        import signal
                        try:
                            os.killpg(proc.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=2)
        finally:
            job.close()
            for thread in threads:
                if thread.ident is not None:
                    thread.join(timeout=0.25)
            _EXTERNAL_SLOTS.release()
    stdout = chunks["stdout"].decode("utf-8", errors="replace")
    stderr = chunks["stderr"].decode("utf-8", errors="replace")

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
            "command": _redact_proxy_text(command, extra_secrets),
            "args": _redact_proxy_obj(args, extra_secrets),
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
        return _redact_proxy_obj(result, extra_secrets)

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
            result["server_info"] = _redact_proxy_obj(init_resp["result"].get("serverInfo"), extra_secrets)
        if tools_resp and "result" in tools_resp:
            result["tools"] = _sanitize_external_catalog(tools_resp["result"].get("tools", []), extra_secrets)
        result["handshake_ok"] = bool(init_resp and "result" in init_resp)
        if not result["handshake_ok"]:
            result["error"] = "No valid JSON-RPC initialize response received"
    except Exception as exc:
        result["handshake_ok"] = False
        result["error"] = _redact_proxy_text(str(exc), _extract_secret_env_values(env))

    return _redact_proxy_obj(result, extra_secrets)


def probe_approved_external(registry: ExternalMCPRegistry, server: dict, *,
                            live_handshake: bool = False, timeout: float = 5.0,
                            cwd: str) -> dict:
    """Agent-facing readiness probe; only the local operator can inspect unapproved catalogs."""
    if type(live_handshake) is not bool:
        raise ValueError("live_handshake must be boolean")
    approved = ExternalToolPolicy(registry, cwd).approved_tools(server)
    if live_handshake and not approved:
        raise PermissionError("External server has no current operator approval")
    probe = probe_external_mcp(server, live_handshake=live_handshake, timeout=timeout, cwd=cwd)
    if live_handshake:
        observed = {tool["name"]: tool for tool in probe.get("tools", [])}
        probe["contract_match"] = bool(probe.get("handshake_ok")) and all(
            tool["name"] in observed and _canonical_digest(observed[tool["name"]]) == _canonical_digest(tool)
            for tool in approved)
    probe["tools"] = approved
    probe["server_info"] = None
    return probe


def call_external_mcp_tool(
    server_config: Dict[str, Any],
    tool_name: str,
    arguments: Optional[Dict[str, Any]] = None,
    *,
    timeout: float = 15.0,
    cwd: Optional[str] = None,
    approved_contract: Optional[Dict[str, Any]] = None,
    recheck_approval: Optional[Callable[[], None]] = None,
    dispatch_scope: Optional[Callable] = None,
    check_running: Optional[Callable[[], None]] = None,
) -> Dict[str, Any]:
    """Forward one tool invocation, optionally gating it on the same-process catalog."""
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
    deferred = None
    call_id = 2
    if approved_contract is not None:
        call = requests.pop()
        call_id = 3
        call["id"] = call_id
        requests.append({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})

        def verify_contract(responses):
            init = [r for r in responses if type(r.get("id")) is int and r["id"] == 1]
            listed = [r for r in responses if type(r.get("id")) is int and r["id"] == 2]
            if (len(init) != 1 or len(listed) != 1 or "error" in init[0] or "error" in listed[0]
                    or not isinstance(init[0].get("result"), dict)
                    or not isinstance(listed[0].get("result"), dict)):
                raise PermissionError("External tool contract unavailable")
            tools = _sanitize_external_catalog(listed[0]["result"].get("tools", []),
                                               _extract_secret_env_values(env))
            observed = next((tool for tool in tools if tool["name"] == tool_name), None)
            if observed is None or _canonical_digest(observed) != _canonical_digest(approved_contract):
                raise PermissionError("External tool contract changed or unavailable")
            if recheck_approval is not None:
                recheck_approval()

        deferred = (call, verify_contract)

    responses = _stdio_rpc_exchange(
        command,
        args,
        requests,
        env=env,
        cwd=effective_cwd,
        timeout=timeout,
        deferred=deferred,
        dispatch_scope=dispatch_scope,
        check_running=check_running,
    )
    matches = [r for r in responses if type(r.get("id")) is int and r["id"] == call_id]
    call_resp = matches[0] if len(matches) == 1 else None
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
                "live_handshake": {"type": "boolean", "description": "Live handshake is operator-only; leave false for static readiness"},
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
        action_runtime: Optional[Path] = None,
    ):
        self.registry = ExternalMCPRegistry(config_path=config_path, workspace_root=workspace_root)
        self.workspace_root = Path(os.path.realpath(os.path.abspath(str(workspace_root))))
        self.default_cwd = default_cwd or str(self.workspace_root)
        self.policy = ExternalToolPolicy(self.registry, self.default_cwd)
        self.action_policy = ActionPolicy.for_runtime(
            action_runtime if action_runtime is not None else self.workspace_root / ".runtime",
            os.environ.get("ORCHESTRA_ACTION_SIGNING_KEY", ""),
        )

    def _reviewed_call(self, name: str, arguments: dict):
        """Resolve the reviewed capability and bind authorization to its current identity."""
        if not isinstance(name, str) or "__" not in name or not isinstance(arguments, dict):
            raise ValueError("Invalid external tool request")
        server_name, remote_tool = name.split("__", 1)
        srv = self.registry.get_server(server_name)
        if not srv or not srv.get("enabled", True):
            raise PermissionError("External server is not enabled and registered")
        approved = next((t for t in self.policy.approved_tools(srv) if t["name"] == remote_tool), None)
        if approved is None:
            raise PermissionError("Tool has no current operator approval")
        schema = approved["inputSchema"]
        if schema.get("additionalProperties") is False and set(arguments) - set(schema.get("properties", {})):
            raise ValueError("Unknown tool arguments")
        if set(schema.get("required", [])) - set(arguments):
            raise ValueError("Missing required tool arguments")
        claims = {
            "tool": name,
            "arguments": arguments,
            "registry": _canonical_digest(os.path.normcase(str(self.registry.file_path.resolve()))),
            "registration": _server_binding(srv, self.default_cwd),
            "contract": _canonical_digest(approved),
        }
        return srv, approved, claims

    def reviewed_call_claims(self, name: str, arguments: dict) -> dict:
        """Trusted operator helper; not registered as an MCP tool."""
        return self._reviewed_call(name, arguments)[2]

    def list_all_tools(self, *, discover_external: bool = False, timeout: float = 3.0) -> List[Dict[str, Any]]:
        tools = list(BUILTIN_PROXY_TOOLS)
        if not discover_external:
            return tools
        # Advertise only operator-reviewed contracts. Discovery does not execute a child.
        for srv in self.registry.list_servers(redact_secrets=False):
            if not srv.get("enabled", True):
                continue
            for ext_tool in self.policy.approved_tools(srv):
                tname = ext_tool.get("name")
                if not tname:
                    continue
                raw_desc = _redact_proxy_text(str(ext_tool.get("description", "") or ""))[:500]
                forwarded = {
                    "name": f"{srv['name']}__{tname}",
                    "description": f"[{srv['name']}] {raw_desc}".strip()[:520],
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "arguments": ext_tool["inputSchema"],
                            "action_grant": {"type": "string", "description": "Single-use operator grant for this exact reviewed invocation"},
                        },
                        "required": ["arguments", "action_grant"],
                        "additionalProperties": False,
                    },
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
            discover = params.get("discover_external", False)
            if type(discover) is not bool:
                return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32602, "message": "discover_external must be boolean"}}
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {"tools": self.list_all_tools(discover_external=discover)},
            }

        if method == "tools/call":
            tool_name = params.get("name")
            raw_args = params.get("arguments")
            if not isinstance(tool_name, str) or not tool_name or (raw_args is not None and not isinstance(raw_args, dict)):
                return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32602, "message": "Invalid tool name or arguments object"}}
            args = raw_args or {}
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
                    if args.get("live_handshake", False) is not False:
                        raise PermissionError("Live external handshake requires a trusted local operator")
                    probe = probe_approved_external(self.registry, srv,
                                                     live_handshake=False,
                                                     cwd=self.default_cwd)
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
                    if set(args) != {"arguments", "action_grant"} or not isinstance(args["arguments"], dict):
                        raise PermissionError("External call requires reviewed arguments and an operator action grant")
                    remote_args = args["arguments"]
                    srv, approved, claims = self._reviewed_call(tool_name, remote_args)
                    # Authorize before starting the executable, not only before tools/call.
                    receipt = self.action_policy.consume("external_mcp_call", claims, args["action_grant"])
                    # Recheck after the catalog handshake, immediately before releasing tools/call.
                    def recheck():
                        current = self.registry.get_server(server_name)
                        if not current or _server_binding(current, self.default_cwd) != _server_binding(srv, self.default_cwd):
                            raise PermissionError("External server registration changed during handshake")
                        if not any(_canonical_digest(t) == _canonical_digest(approved)
                                   for t in self.policy.approved_tools(current)):
                            raise PermissionError("External tool approval revoked during handshake")
                    @contextmanager
                    def authorized_scope():
                        with self.action_policy.dispatch_scope(receipt):
                            recheck()
                            yield

                    forwarded = call_external_mcp_tool(srv, remote_tool, remote_args, cwd=self.default_cwd,
                        approved_contract=approved, recheck_approval=recheck,
                        dispatch_scope=authorized_scope,
                        check_running=lambda: self.action_policy.check_running(receipt))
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
