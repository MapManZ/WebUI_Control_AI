"""CLI harness worker adapter supporting local CLIs (Antigravity, OpenCode, Hermes, DSH, Codex)."""
from __future__ import annotations

import codecs
import copy
import json
import os
import re
import shutil
import subprocess
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from src.cli.doctor import ensure_healthy_tempdir
from src.qa.runner import redact
from src.orchestra.action_policy import control_plane_free_env
from src.sandbox.owned_worker import OwnedWorker, CleanupUnverified
from src.sandbox.manifest_hasher import build_manifest, changed_paths, diff_manifests
from src.sandbox.path_guard import PathPolicy, PathViolation, resolve_in_root, validate_relative_path
from src.sandbox.workdir_guard import validate_sandbox_dir
from src.workers.base import (
    WorkerAdapter,
    WorkerResult,
    STATUS_COMPLETED,
    STATUS_FAILED,
    STATUS_TIMEOUT,
    STATUS_CANCELLED,
    STATUS_BLOCKED_TOOL_UNAVAILABLE,
)

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
_REAL_POPEN = subprocess.Popen
CONFIG_PATH = REPO_ROOT / "config" / "harnesses.json"

CLIS = ("antigravity", "opencode", "hermes", "dsh")

ARGON_BLOCK_MESSAGE = (
    "Policy block: Gemini 4 Argon is reserved for Review and Merge only; "
    "use Gemini 3.8 Flash, Gemini 4 Hydrogen, or Claude Sonnet 5.5 for worker tasks"
)

DEFAULT_SUPPORTED_MODELS: Dict[str, Dict[str, Any]] = {
    "gemini-3.8-flash": {
        "display_name": "Gemini 3.8 Flash",
        "tier": "default_worker",
        "role": "worker",
        "allow_worker_execution": True,
        "default": True,
        "description": "Default Worker model for general coding & fast execution",
    },
    "gemini-4-hydrogen": {
        "display_name": "Gemini 4 Hydrogen",
        "tier": "high_capability_worker",
        "role": "worker",
        "allow_worker_execution": True,
        "default": False,
        "description": "High-capability Worker model for reasoning, implementation & multi-step tasks",
    },
    "claude-sonnet-5.5": {
        "display_name": "Claude Sonnet 5.5",
        "tier": "hard_task_worker",
        "role": "worker",
        "allow_worker_execution": True,
        "default": False,
        "description": "Hard-task Worker model reserved for complex architecture/security tasks",
    },
    "gemini-4-argon": {
        "display_name": "Gemini 4 Argon",
        "tier": "coordinator_reviewer_merge",
        "role": "reviewer_merge_only",
        "allow_worker_execution": False,
        "default": False,
        "description": "Coordinator/Reviewer/Merge-Only model; never used as a regular coding worker",
    },
}

DEFAULT_MODEL_POLICY: Dict[str, Any] = {
    "default_worker_model": "gemini-3.8-flash",
    "allowed_worker_models": [
        "gemini-3.8-flash",
        "gemini-4-hydrogen",
        "claude-sonnet-5.5",
    ],
    "reviewer_merge_only_models": ["gemini-4-argon"],
    "rules": {
        "gemini-4-argon": {
            "role": "reviewer_merge_only",
            "allow_worker_execution": False,
            "allowed_roles": ["reviewer", "merge"],
            "block_message": ARGON_BLOCK_MESSAGE,
        }
    },
}

MODEL_ALIASES: Dict[str, str] = {
    "gemini 3.8 flash": "gemini-3.8-flash",
    "gemini-3.8-flash": "gemini-3.8-flash",
    "gemini-3.8-flash-medium": "gemini-3.8-flash",
    "gemini-3.8-flash-high": "gemini-3.8-flash",
    "gemini 4 hydrogen": "gemini-4-hydrogen",
    "gemini-4-hydrogen": "gemini-4-hydrogen",
    "gemini-4-hydrogen-medium": "gemini-4-hydrogen",
    "gemini-4-hydrogen-high": "gemini-4-hydrogen",
    "claude sonnet 5.5": "claude-sonnet-5.5",
    "claude-sonnet-5.5": "claude-sonnet-5.5",
    "gemini 4 argon": "gemini-4-argon",
    "gemini-4-argon": "gemini-4-argon",
    "gemini-4-argon (review-only)": "gemini-4-argon",
    "gemini-4-argon-medium": "gemini-4-argon",
    "gemini-4-argon-high": "gemini-4-argon",
    "gemini-4-argon-low": "gemini-4-argon",
}

DEFAULT_HARNESSES: Dict[str, Dict[str, Any]] = {
    "antigravity": {
        "name": "Google Antigravity CLI",
        "executable": r"%LOCALAPPDATA%\agy\bin\agy.exe",
        "wrapper": r"bin\agy-cli.cmd",
        "version_args": ["--version"],
        "supported_models": [
            "gemini-3.8-flash",
            "gemini-3.8-flash-medium",
            "gemini-3.8-flash-high",
            "gemini-4-hydrogen",
            "gemini-4-hydrogen-medium",
            "gemini-4-hydrogen-high",
            "gemini-4-argon",
            "gemini-4-argon-medium",
            "gemini-4-argon-high",
        ],
        "model_id_map": {
            "gemini-3.8-flash": "gemini-3.8-flash-medium",
            "gemini-3.8-flash-medium": "gemini-3.8-flash-medium",
            "gemini-3.8-flash-high": "gemini-3.8-flash-high",
            "gemini-4-hydrogen": "gemini-4-hydrogen-medium",
            "gemini-4-hydrogen-medium": "gemini-4-hydrogen-medium",
            "gemini-4-hydrogen-high": "gemini-4-hydrogen-high",
            "gemini-4-argon": "gemini-4-argon-medium",
            "gemini-4-argon-medium": "gemini-4-argon-medium",
            "gemini-4-argon-high": "gemini-4-argon-high",
        },
        "print_args": [
            "--model",
            "{model_id}",
            "--sandbox",
            "--settings",
            "{settings_json}",
            "--print-timeout",
            "{timeout_seconds}s",
            "--print={prompt}",
        ],
        "protocols": ["mcp", "cli"],
        "optional": False,
    },
    "opencode": {
        "name": "OpenCode Desktop CLI",
        "executable": r"%LOCALAPPDATA%\Programs\ai.opencode.desktop\resources\opencode-cli.exe",
        "wrapper": r"bin\opencode-cli.cmd",
        "version_args": ["--version"],
        "default_model": "opencode/big-pickle",
        "model_id_map": {
            "gemini-3.8-flash": "opencode/big-pickle",
            "gemini-3.8-flash-medium": "opencode/big-pickle",
            "gemini-3.8-flash-high": "opencode/big-pickle",
            "gemini-4-hydrogen": "opencode/big-pickle",
            "gemini-4-hydrogen-medium": "opencode/big-pickle",
            "gemini-4-hydrogen-high": "opencode/big-pickle",
            "claude-sonnet-5.5": "opencode/big-pickle",
            "gemini-4-argon": "opencode/big-pickle",
            "gemini-4-argon-medium": "opencode/big-pickle",
            "gemini-4-argon-high": "opencode/big-pickle",
        },
        "run_args_template": ["run", "--standalone", "--format", "json", "--model", "{model_id}", "{prompt}"],
        "protocols": ["cli", "acp", "mcp"],
        "optional": False,
    },
    "hermes": {
        "name": "Hermes Agent CLI",
        "executable": r"%LOCALAPPDATA%\hermes\bin\hermes.exe",
        "wrapper": r"bin\hermes-cli.cmd",
        "version_args": ["--version"],
        "run_args_template": ["-z", "{prompt}", "--in", "{sandbox}", "--no-restore-cwd", "--safe-mode"],
        "profiles": ["default", "fast", "research", "reviewer"],
        "protocols": ["cli", "acp", "mcp"],
        "optional": False,
    },
    "dsh": {
        "name": "DeepSeek Harness CLI",
        "executable": r"%LOCALAPPDATA%\Programs\DeepSeek Harness\DeepSeek Harness.exe",
        "wrapper": r"bin\dsh-cli.cmd",
        "version_args": ["--version"],
        "run_args_template": ["--profile", "headless", "--json", "{prompt}"],
        "protocols": ["cli", "acp", "mcp"],
        "electron_node": True,
        "optional": False,
    },
    "codex": {
        "name": "Codex Agent CLI (Extensible)",
        "executable": "codex",
        "wrapper": r"bin\codex-cli.cmd",
        "version_args": ["--version"],
        "run_args_template": ["exec", "--prompt", "{prompt}"],
        "protocols": ["cli"],
        "optional": True,
    },
}


_CONFIG_FILE_CACHE: Dict[str, Tuple[int, int, Dict[str, Any]]] = {}
_CONFIG_FILE_CACHE_LOCK = threading.Lock()


def _load_raw_config_json(target: Path) -> Optional[Dict[str, Any]]:
    """Load and cache a JSON config dict keyed by path and validated by (mtime_ns, size)."""
    cache_key = str(target)
    if not target.is_file():
        with _CONFIG_FILE_CACHE_LOCK:
            _CONFIG_FILE_CACHE.pop(cache_key, None)
        return None
    try:
        st = target.stat()
        mtime_ns = st.st_mtime_ns
        size = st.st_size
        with _CONFIG_FILE_CACHE_LOCK:
            cached = _CONFIG_FILE_CACHE.get(cache_key)
            if cached is not None and cached[0] == mtime_ns and cached[1] == size:
                return copy.deepcopy(cached[2])
        data = json.loads(target.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            with _CONFIG_FILE_CACHE_LOCK:
                _CONFIG_FILE_CACHE[cache_key] = (mtime_ns, size, data)
            return copy.deepcopy(data)
    except Exception:
        return None
    return None


def load_harness_config(path: Optional[Path] = None) -> Dict[str, Dict[str, Any]]:
    target = path or CONFIG_PATH
    configs = {k: dict(v) for k, v in DEFAULT_HARNESSES.items()}
    data = _load_raw_config_json(target)
    if isinstance(data, dict) and "harnesses" in data:
        for k, v in data["harnesses"].items():
            if isinstance(v, dict):
                configs[k] = {**configs.get(k, {}), **v}
    return configs


def load_supported_models(path: Optional[Path] = None) -> Dict[str, Dict[str, Any]]:
    target = path or CONFIG_PATH
    models = {k: dict(v) for k, v in DEFAULT_SUPPORTED_MODELS.items()}
    data = _load_raw_config_json(target)
    if isinstance(data, dict) and isinstance(data.get("supported_models"), dict):
        for k, v in data["supported_models"].items():
            if isinstance(v, dict):
                models[k] = {**models.get(k, {}), **v}
    return models


def load_model_policy(path: Optional[Path] = None) -> Dict[str, Any]:
    target = path or CONFIG_PATH
    policy = json.loads(json.dumps(DEFAULT_MODEL_POLICY))
    data = _load_raw_config_json(target)
    if isinstance(data, dict) and isinstance(data.get("model_policy"), dict):
        raw_policy = data["model_policy"]
        for key in ("default_worker_model", "allowed_worker_models", "reviewer_merge_only_models"):
            if key in raw_policy:
                policy[key] = raw_policy[key]
        if isinstance(raw_policy.get("rules"), dict):
            merged_rules = dict(policy.get("rules", {}))
            for k, v in raw_policy["rules"].items():
                if isinstance(v, dict):
                    merged_rules[k] = {**merged_rules.get(k, {}), **v}
            policy["rules"] = merged_rules
    return policy


def normalize_model_name(model: Optional[str], default_model: str = "gemini-3.8-flash") -> str:
    if not model or not str(model).strip():
        return default_model
    raw = str(model).strip()
    lowered = raw.lower()
    if lowered in MODEL_ALIASES:
        return MODEL_ALIASES[lowered]
    return raw


def validate_model_policy(
    model: Optional[str],
    role: str = "worker",
    config_path: Optional[Path] = None,
) -> tuple[bool, str, Optional[str]]:
    """Validate whether a model is permitted for the given execution role."""
    policy = load_model_policy(config_path)
    models = load_supported_models(config_path)
    default_model = str(policy.get("default_worker_model", "gemini-3.8-flash"))
    resolved_model = normalize_model_name(model, default_model=default_model)
    norm_role = (role or "worker").strip().lower()

    rules = policy.get("rules", {})
    reviewer_only = set(policy.get("reviewer_merge_only_models", []))
    allowed_worker_models = set(policy.get("allowed_worker_models", []))
    known_models = set(models.keys()) | allowed_worker_models | reviewer_only | set(rules.keys())

    if resolved_model not in known_models:
        return (
            False,
            resolved_model,
            f"Policy block: unsupported or unknown model '{resolved_model}'",
        )

    model_meta = models.get(resolved_model, {})

    if resolved_model in reviewer_only or model_meta.get("allow_worker_execution") is False or resolved_model in rules:
        rule = rules.get(resolved_model, {})
        allowed_roles = {str(r).strip().lower() for r in rule.get("allowed_roles", ["reviewer", "merge"])}
        allow_worker = rule.get("allow_worker_execution", model_meta.get("allow_worker_execution", False))
        if not allow_worker and norm_role not in allowed_roles:
            msg = str(rule.get("block_message") or ARGON_BLOCK_MESSAGE)
            return False, resolved_model, msg

    if norm_role == "worker" and allowed_worker_models and resolved_model not in allowed_worker_models:
        return (
            False,
            resolved_model,
            f"Policy block: model '{resolved_model}' is not permitted for worker execution",
        )

    return True, resolved_model, None


_PROTECTED_PROCESS_NAMES = {"tunnel-client.exe", "serena.exe"}


def _is_pid_alive(pid: int) -> bool:
    """Best-effort check whether an OS PID is currently alive (never throws)."""
    if not isinstance(pid, int) or pid <= 0:
        return False
    if os.name == "nt":
        try:
            res = subprocess.run(
                ["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"],
                capture_output=True,
                text=True,
                shell=False,
                timeout=5,
            )
            out = (res.stdout or "").strip()
            if not out or "No tasks are running" in out:
                return False
            return f'"{pid}"' in out or f",{pid}," in out
        except Exception:
            return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _is_protected_process(pid: int) -> bool:
    """Return True if *pid* belongs to current process or protected MCP infrastructure."""
    if not isinstance(pid, int) or pid <= 0 or pid == os.getpid():
        return True
    if os.name != "nt":
        return False
    try:
        res = subprocess.run(
            ["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"],
            capture_output=True,
            text=True,
            shell=False,
            timeout=5,
        )
        out = (res.stdout or "").strip().lower()
        return any(name in out for name in _PROTECTED_PROCESS_NAMES)
    except Exception:
        return False


def kill_process_tree(pid: int) -> bool:
    """Terminate a child process tree unless protected; return True when verified dead."""
    if not isinstance(pid, int) or pid <= 0:
        return True
    if _is_protected_process(pid):
        return False
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/PID", str(pid), "/T", "/F"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
                timeout=5,
            )
        except Exception:
            pass
    else:
        try:
            import signal

            os.kill(pid, signal.SIGKILL)
        except Exception:
            pass
    return not _is_pid_alive(pid)


_CMD_METACHARS = ("&", "|", ">", "<", "%", "^", "!", "(", ")", "`", "\r", "\n", '"')
_SAFE_PROFILE_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")


def _is_cmd_wrapper(path: str | os.PathLike) -> bool:
    return str(path).strip().lower().endswith((".cmd", ".bat"))


def _resolve_direct_executable(harness_name: str, cfg: Optional[Dict[str, Any]] = None) -> Optional[str]:
    """Locate the direct binary (.exe) for a harness without going through a .cmd/.bat wrapper."""
    if cfg is None:
        cfg = load_harness_config().get(harness_name) or {}
    candidates: List[str] = []

    raw_exe = os.path.expandvars(str(cfg.get("executable", "")).strip())
    if raw_exe:
        candidates.append(raw_exe)

    if harness_name == "dsh":
        dsh_home = os.environ.get("DSH_HOME", "").strip()
        if dsh_home:
            candidates.append(os.path.join(dsh_home, "DeepSeek Harness.exe"))
        for root_env in ("LOCALAPPDATA", "PROGRAMFILES", "PROGRAMFILES(X86)"):
            base = os.environ.get(root_env, "").strip()
            if base:
                candidates.append(os.path.join(base, "Programs", "DeepSeek Harness", "DeepSeek Harness.exe"))
                candidates.append(os.path.join(base, "DeepSeek Harness", "DeepSeek Harness.exe"))
        candidates.append(r"O:\DSHarness\DeepSeek Harness\DeepSeek Harness.exe")
        which_names = ["dsh.exe", "DeepSeek Harness.exe", "dsh"]
    elif harness_name == "opencode":
        if os.environ.get("OPENCODE_CLI_PATH", "").strip():
            candidates.append(os.environ["OPENCODE_CLI_PATH"].strip())
        for root_env in ("LOCALAPPDATA", "PROGRAMFILES", "PROGRAMFILES(X86)"):
            base = os.environ.get(root_env, "").strip()
            if base:
                candidates.append(os.path.join(base, "Programs", "ai.opencode.desktop", "resources", "opencode-cli.exe"))
                candidates.append(os.path.join(base, "OpenCode", "opencode-cli.exe"))
        which_names = ["opencode-cli.exe", "opencode.exe", "opencode-cli", "opencode"]
    elif harness_name == "hermes":
        if os.environ.get("HERMES_CLI_PATH", "").strip():
            candidates.append(os.environ["HERMES_CLI_PATH"].strip())
        for root_env in ("LOCALAPPDATA", "PROGRAMFILES", "PROGRAMFILES(X86)"):
            base = os.environ.get(root_env, "").strip()
            if base:
                candidates.append(os.path.join(base, "hermes", "bin", "hermes.exe"))
        which_names = ["hermes.exe", "hermes"]
    elif harness_name == "antigravity":
        if os.environ.get("AGY_CLI_PATH", "").strip():
            candidates.append(os.environ["AGY_CLI_PATH"].strip())
        for root_env in ("LOCALAPPDATA", "PROGRAMFILES", "PROGRAMFILES(X86)"):
            base = os.environ.get(root_env, "").strip()
            if base:
                candidates.append(os.path.join(base, "agy", "bin", "agy.exe"))
        which_names = ["agy.exe", "agy"]
    else:
        which_names = [f"{raw_exe}.exe", raw_exe] if raw_exe else [f"{harness_name}.exe", harness_name]

    for cand in candidates:
        expanded = os.path.expandvars(cand)
        if os.path.isabs(expanded) and os.path.isfile(expanded) and not _is_cmd_wrapper(expanded):
            return expanded

    for name in which_names:
        if not name:
            continue
        found = shutil.which(name)
        if found and not _is_cmd_wrapper(found):
            return found
    return None


def _validate_safe_arg(value: str, *, label: str = "arg", uses_cmd_wrapper: bool = False) -> str:
    """Validate a subprocess argv value, blocking NUL bytes and BatBadBut cmd.exe metacharacters."""
    if not isinstance(value, str):
        raise ValueError(f"{label} must be a string")
    if "\x00" in value:
        raise ValueError(f"NUL byte rejected in {label}")
    if uses_cmd_wrapper:
        for ch in _CMD_METACHARS:
            if ch in value:
                raise ValueError(
                    f"Unsafe cmd.exe metacharacter {ch!r} rejected in {label} when using .cmd/.bat wrapper"
                )
    return value


def _validate_safe_goal(goal: str, uses_cmd_wrapper: bool = False) -> str:
    """Validate goal text before passing to a subprocess, blocking BatBadBut cmd.exe metacharacters."""
    return _validate_safe_arg(goal, label="goal", uses_cmd_wrapper=uses_cmd_wrapper)


def _validate_safe_argv(argv: List[str], uses_cmd_wrapper: bool = False) -> None:
    """Validate every argv element before Popen, preventing cmd.exe injection via sandbox_dir or args."""
    for idx, item in enumerate(argv):
        _validate_safe_arg(str(item), label=f"argv[{idx}]", uses_cmd_wrapper=uses_cmd_wrapper)


def probe_harness(harness_name: str, config: Optional[Dict[str, Any]] = None, *, live: bool = True) -> Dict[str, Any]:
    all_configs = load_harness_config()
    cfg = config or all_configs.get(harness_name)
    if not cfg:
        return {
            "name": harness_name,
            **({"probe_mode": "static", "ready": None} if not live else {}),
            "available": False,
            "version": "",
            "executable": "",
            "error": f"Unknown harness: {harness_name}",
            "optional": True,
        }

    raw_exe = os.path.expandvars(str(cfg.get("executable", harness_name)))
    wrapper_rel = cfg.get("wrapper")
    wrapper_path = (REPO_ROOT / wrapper_rel) if wrapper_rel else None
    optional = bool(cfg.get("optional", False))

    resolved_exe = _resolve_direct_executable(harness_name, cfg)
    if not resolved_exe and wrapper_path and wrapper_path.is_file():
        resolved_exe = str(wrapper_path)

    if not resolved_exe:
        return {
            "name": harness_name,
            **({"probe_mode": "static", "ready": None} if not live else {}),
            "available": False,
            "version": "",
            "executable": raw_exe,
            "error": f"Binary not found: {raw_exe}",
            "optional": optional,
        }

    is_wrapper = _is_cmd_wrapper(resolved_exe)
    if not live:
        # Presence only: never execute a caller-selected installed binary from discovery.
        return {"name": harness_name, "available": True, "version": "",
                "executable": resolved_exe, "is_cmd_wrapper": is_wrapper,
                "optional": optional, "error": None, "probe_mode": "static", "ready": None}

    # Special handling for DSH
    if harness_name == "dsh":
        # Prefer direct Electron binary with ELECTRON_RUN_AS_NODE=1 over .cmd wrapper
        if not is_wrapper:
            cmd = [
                resolved_exe,
                "-e",
                "const path=require('path'),url=require('url');"
                "process.argv=['node','dsh','--profile','headless','--help']; process.pkg={}; "
                "const binPath=path.join(path.dirname(process.execPath),'resources','app.asar','dsh','node_modules','@deepseek-ai','dsh','lib','bin.js');"
                "import(url.pathToFileURL(binPath).href).then(m => m.runCli())",
            ]
            env = dict(control_plane_free_env(), ELECTRON_RUN_AS_NODE="1")
        else:
            cmd = [resolved_exe, "--profile", "headless", "--help"]
            env = control_plane_free_env()
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=10, shell=False)
            if res.returncode == 0:
                first_line = (res.stdout or res.stderr).strip().splitlines()[0] if (res.stdout or res.stderr) else "dsh headless ready"
                return {
                    "name": harness_name,
                    "available": True,
                    "version": first_line,
                    "executable": resolved_exe,
                    "is_cmd_wrapper": is_wrapper,
                    "error": None,
                    "optional": optional,
                }
            return {
                "name": harness_name,
                "available": False,
                "version": "",
                "executable": resolved_exe,
                "is_cmd_wrapper": is_wrapper,
                "error": f"Exit code {res.returncode}: {res.stderr[:200]}",
                "optional": optional,
            }
        except Exception as e:
            return {
                "name": harness_name,
                "available": False,
                "version": "",
                "executable": resolved_exe,
                "is_cmd_wrapper": is_wrapper,
                "error": str(e),
                "optional": optional,
            }

    # Standard harness version probe
    version_args = cfg.get("version_args", ["--version"])
    try:
        res = subprocess.run(
            [resolved_exe, *version_args],
            env=control_plane_free_env(),
            capture_output=True,
            text=True,
            timeout=10,
            shell=False,
        )
        if res.returncode == 0:
            version_str = (res.stdout or res.stderr).strip().splitlines()[0] if (res.stdout or res.stderr) else "detected"
            return {
                "name": harness_name,
                "available": True,
                "version": version_str,
                "executable": resolved_exe,
                "is_cmd_wrapper": is_wrapper,
                "error": None,
                "optional": optional,
            }
        return {
            "name": harness_name,
            "available": False,
            "version": "",
            "executable": resolved_exe,
            "is_cmd_wrapper": is_wrapper,
            "error": f"Probe exit code {res.returncode}: {res.stderr[:200]}",
            "optional": optional,
        }
    except Exception as e:
        return {
            "name": harness_name,
            "available": False,
            "version": "",
            "executable": resolved_exe,
            "is_cmd_wrapper": is_wrapper,
            "error": str(e),
            "optional": optional,
        }


_AGY_DENIAL_PATTERNS: Tuple[str, ...] = (
    "auto-denied",
    'required the "write_file" permission',
    'required the "edit_file" permission',
    "jetski: no output produced",
    "permission denied",
    "tool execution denied",
)
_REQUIRED_PERMISSION_RE = re.compile(r'required the\s+"[^"]+"\s+permission', re.IGNORECASE)
_CANONICAL_DISPLAY_ALIASES: Dict[str, str] = {
    "gemini 3.8 flash": "gemini-3.8-flash",
    "gemini 4 hydrogen": "gemini-4-hydrogen",
    "claude sonnet 5.5": "claude-sonnet-5.5",
    "gemini 4 argon": "gemini-4-argon",
    "gemini-4-argon (review-only)": "gemini-4-argon",
}


def _read_hermes_configured_model() -> str:
    """Safely inspect non-secret configured model from ~/.hermes/config.yaml."""
    cfg_path = Path.home() / ".hermes" / "config.yaml"
    if cfg_path.is_file():
        try:
            text = cfg_path.read_text(encoding="utf-8", errors="replace")
            in_model_block = False
            for raw_line in text.splitlines():
                line = raw_line.split("#", 1)[0].rstrip()
                if not line.strip():
                    continue
                lower = line.lower()
                if any(tok in lower for tok in ("key", "token", "secret", "password", "auth")):
                    continue
                m_top = re.match(r"^(?:default_model|model)\s*:\s*(['\"]?)([A-Za-z0-9._:/-]+)\1\s*$", line)
                if m_top:
                    return m_top.group(2)
                if re.match(r"^model\s*:\s*$", line):
                    in_model_block = True
                    continue
                if in_model_block:
                    if not line.startswith((" ", "\t")):
                        in_model_block = False
                    else:
                        m_sub = re.match(r"^\s+(?:default|name|id|model)\s*:\s*(['\"]?)([A-Za-z0-9._:/-]+)\1\s*$", line)
                        if m_sub:
                            return m_sub.group(2)
        except Exception:
            pass
    return "hermes-default"


def _parse_opencode_ndjson(stdout_text: str) -> Tuple[str, Optional[str], Optional[str]]:
    """Extract clean text, sessionID, and error message from OpenCode NDJSON stdout."""
    text_parts: List[str] = []
    session_id: Optional[str] = None
    error_msg: Optional[str] = None
    for raw_line in (stdout_text or "").splitlines():
        line = raw_line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except Exception:
            continue
        if not isinstance(obj, dict):
            continue
        if not session_id and isinstance(obj.get("sessionID"), str):
            session_id = obj["sessionID"]
        ev_type = str(obj.get("type") or "").strip().lower()
        if ev_type == "text" and isinstance(obj.get("part"), dict):
            txt = obj["part"].get("text")
            if isinstance(txt, str) and txt:
                text_parts.append(txt)
        elif ev_type == "error" and isinstance(obj.get("error"), dict):
            err_obj = obj["error"]
            etype = str(err_obj.get("type") or "").strip()
            emsg = str(err_obj.get("message") or "").strip()
            combined = f"{etype}: {emsg}".strip(": ")
            if combined:
                error_msg = combined
    return "".join(text_parts).strip(), session_id, error_msg


def _resolve_execution_log_dir(sandbox: Path, job_id: str, kwargs: Dict[str, Any]) -> Path:
    """Resolve evidence/execution log directory outside sandbox so PathPolicy is never polluted."""
    explicit = kwargs.get("execution_log_dir")
    if explicit:
        return Path(str(explicit)).resolve()
    rt_root = REPO_ROOT / ".runtime"
    try:
        sb_res = sandbox.resolve()
        rt_res = rt_root.resolve()
        if sb_res == rt_res or sb_res.is_relative_to(rt_res):
            return rt_res / "evidence" / job_id
    except Exception:
        pass
    return sandbox.parent / f".evidence_{job_id}"


def _write_active_pid(log_dir: Path, payload: Dict[str, Any]) -> Optional[Path]:
    try:
        log_dir.mkdir(parents=True, exist_ok=True)
        pid_file = log_dir / "active_pid.json"
        pid_file.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        return pid_file
    except Exception:
        return None


def _append_execution_log(log_dir: Path, entry: Dict[str, Any]) -> Optional[str]:
    try:
        log_dir.mkdir(parents=True, exist_ok=True)
        log_file = log_dir / "execution_log.jsonl"
        with open(log_file, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        return str(log_file)
    except Exception:
        return None


def _resolve_provider_model_id(
    harness_name: str,
    harness_cfg: Optional[Dict[str, Any]],
    requested_model: Optional[str],
    resolved_model: str,
) -> str:
    """Resolve the concrete provider model ID for a harness without silent fallback."""
    model_id_map = (harness_cfg or {}).get("model_id_map") or {}
    req_raw = str(requested_model).strip().lower() if isinstance(requested_model, str) and requested_model.strip() else ""
    req_canon = _CANONICAL_DISPLAY_ALIASES.get(req_raw, req_raw)
    if req_canon:
        if req_canon in model_id_map:
            return str(model_id_map[req_canon])
        # Never silently downgrade an explicit concrete variant (e.g., -high or -low) to default -medium
        if req_canon != resolved_model.lower():
            return req_canon
    if resolved_model in model_id_map:
        return str(model_id_map[resolved_model])
    if harness_name == "opencode":
        return str((harness_cfg or {}).get("default_model") or "opencode/big-pickle")
    if harness_name == "hermes":
        return _read_hermes_configured_model()
    if harness_name == "antigravity":
        if resolved_model == "gemini-4-hydrogen":
            return "gemini-4-hydrogen-medium"
        if resolved_model == "gemini-3.8-flash":
            return "gemini-3.8-flash-medium"
    return resolved_model


def _validate_agy_allowed_write_paths(
    raw_awp: Any,
    sandbox: Path,
    forbidden_write_roots: Optional[List[str]] = None,
) -> Tuple[bool, List[str], Optional[str], Optional[str]]:
    """Fail-closed validation of allowed_write_paths into exact write_file(<rel>) rules for AGY."""
    if raw_awp is None:
        return True, [], None, None
    if not isinstance(raw_awp, (list, tuple)):
        return False, [], repr(raw_awp), "allowed_write_paths must be a list"
    rules: List[str] = []
    for raw_path in raw_awp:
        if not isinstance(raw_path, str):
            return False, [], repr(raw_path), "allowed_write_paths entry must be a string"
        if raw_path != raw_path.strip():
            return False, [], raw_path, "leading or trailing whitespace is not allowed in path entry"
        if not raw_path:
            return False, [], raw_path, "empty path entry"
        if raw_path.endswith(("/", "\\")):
            return False, [], raw_path, "trailing slash / directory permission grant is not supported"
        raw_parts = raw_path.replace("\\", "/").split("/")
        if any(seg in ("", ".", "..") for seg in raw_parts):
            return False, [], raw_path, "dot, empty, or parent-traversal path segments are not allowed"
        if any(ch in raw_path for ch in "*?[](){}"):
            return False, [], raw_path, "glob or bracket/paren characters are not allowed in AGY file grants"
        if ":" in raw_path:
            return False, [], raw_path, "colon / drive / alternate data stream is not allowed"
        try:
            safe_rel = validate_relative_path(raw_path, allow_glob=False)
            resolved_target = resolve_in_root(sandbox, safe_rel, must_exist=False)
        except PathViolation as exc:
            return False, [], raw_path, f"{exc.code}: {exc.detail}"
        if resolved_target.exists() and resolved_target.is_dir():
            return False, [], raw_path, "directory path cannot be granted as an exact file rule"
        rules.append(f"write_file({safe_rel})")
    if rules:
        try:
            policy = PathPolicy(
                list(raw_awp),
                list(forbidden_write_roots or []),
                sandbox_root=sandbox,
                workspace_root=REPO_ROOT,
            )
            for raw_path in raw_awp:
                viols = policy.check_path(raw_path, sandbox)
                if viols:
                    v0 = viols[0]
                    return False, [], raw_path, f"{v0['code']}: {v0['detail']}"
        except PathViolation as exc:
            return False, [], repr(raw_awp), f"{exc.code}: {exc.detail}"
    return True, rules, None, None


def _inspect_json_payload(
    parsed: Dict[str, Any],
    *,
    harness_name: str,
    changed: List[str],
    expected_model_ids: set[str],
    denied_actions: List[str],
    reasons: List[str],
) -> Tuple[bool, bool, bool]:
    """Inspect a parsed JSON output dict for denials, errors, non-success status, empty response, or model mismatch."""
    failed = False
    model_mismatch = False
    json_confirmed_model = False

    for key in ("denied_actions", "permission_denials"):
        val = parsed.get(key)
        if isinstance(val, list) and val:
            for item in val:
                denied_actions.append(item if isinstance(item, str) else json.dumps(item, ensure_ascii=False))
            failed = True
            reasons.append(f"{key} reported in JSON output")
        elif val and not isinstance(val, list):
            denied_actions.append(str(val))
            failed = True
            reasons.append(f"{key} reported in JSON output")
    if parsed.get("errors"):
        failed = True
        reasons.append("errors reported in JSON output")
    if parsed.get("error"):
        failed = True
        reasons.append("error reported in JSON output")
    if parsed.get("is_error") is True:
        failed = True
        reasons.append("is_error=true reported in JSON output")
    if "status" in parsed:
        st_val = str(parsed.get("status", "")).strip().upper()
        if st_val not in {"SUCCESS", "OK", "COMPLETED"}:
            failed = True
            reasons.append(f"non-success status={st_val or '<empty>'} reported in JSON output")
    reported_model = parsed.get("model") or parsed.get("effective_model") or parsed.get("model_id")
    if isinstance(reported_model, str) and reported_model.strip():
        if reported_model.strip().lower() in expected_model_ids:
            json_confirmed_model = True
        else:
            failed = True
            model_mismatch = True
            reasons.append(f"effective model mismatch: reported {reported_model!r}")
    if harness_name == "antigravity" and not changed:
        text_keys = ("response", "result", "output", "content", "text", "message")
        has_nonempty_text = any(
            parsed.get(k) not in (None, "", [], {}) and bool(str(parsed.get(k)).strip())
            for k in text_keys
        )
        if not has_nonempty_text:
            failed = True
            reasons.append("antigravity JSON output lacks non-empty response text with no workspace changes")

    return failed, model_mismatch, json_confirmed_model


def _inspect_parsed_json(
    parsed: Any,
    *,
    harness_name: str,
    changed: List[str],
    expected_model_ids: set[str],
    denied_actions: List[str],
    reasons: List[str],
) -> Tuple[bool, bool, bool]:
    """Inspect a parsed JSON dict or list of dicts via _inspect_json_payload."""
    failed = False
    model_mismatch = False
    json_confirmed_model = False
    if isinstance(parsed, dict):
        return _inspect_json_payload(
            parsed,
            harness_name=harness_name,
            changed=changed,
            expected_model_ids=expected_model_ids,
            denied_actions=denied_actions,
            reasons=reasons,
        )
    if isinstance(parsed, list):
        if not parsed and harness_name == "antigravity" and not changed:
            failed = True
            reasons.append("empty JSON array output from CLI")
        for item in parsed:
            if isinstance(item, dict):
                f_j, mm_j, jcm_j = _inspect_json_payload(
                    item,
                    harness_name=harness_name,
                    changed=changed,
                    expected_model_ids=expected_model_ids,
                    denied_actions=denied_actions,
                    reasons=reasons,
                )
                failed = failed or f_j
                model_mismatch = model_mismatch or mm_j
                json_confirmed_model = json_confirmed_model or jcm_j
    return failed, model_mismatch, json_confirmed_model


def _detect_agy_soft_denial_and_failures(
    harness_name: str,
    stdout_text: str,
    stderr_text: str,
    changed: List[str],
    expected_model_ids: set[str],
) -> Tuple[bool, List[str], Optional[str], bool, bool]:
    """Detect structured or unstructured soft denials, errors, empty output, or model mismatches."""
    denied_actions: List[str] = []
    reasons: List[str] = []
    failed = False
    model_mismatch = False
    json_confirmed_model = False

    stripped_out = stdout_text.strip()
    if stripped_out.startswith("{") or stripped_out.startswith("["):
        parsed: Any = None
        try:
            parsed = json.loads(stripped_out)
        except Exception:
            lines = [ln.strip() for ln in stripped_out.splitlines() if ln.strip()]
            nd_items: List[Any] = []
            nd_ok = len(lines) > 1
            if nd_ok:
                for ln in lines:
                    try:
                        nd_items.append(json.loads(ln))
                    except Exception:
                        nd_ok = False
                        break
            if nd_ok and nd_items:
                parsed = nd_items
            else:
                failed = True
                reasons.append("malformed JSON output from CLI")
                parsed = None
        if parsed is not None:
            f_j, mm_j, jcm_j = _inspect_parsed_json(
                parsed,
                harness_name=harness_name,
                changed=changed,
                expected_model_ids=expected_model_ids,
                denied_actions=denied_actions,
                reasons=reasons,
            )
            failed = failed or f_j
            model_mismatch = model_mismatch or mm_j
            json_confirmed_model = json_confirmed_model or jcm_j
    elif stripped_out:
        # Also inspect any JSON object/array lines embedded after a text preamble (e.g. NDJSON / trailing JSON)
        for line in stripped_out.splitlines():
            ls = line.strip()
            if ls.startswith("{") or ls.startswith("["):
                try:
                    line_obj = json.loads(ls)
                except Exception:
                    failed = True
                    reasons.append("malformed JSON line in CLI output")
                    continue
                f_j, mm_j, jcm_j = _inspect_parsed_json(
                    line_obj,
                    harness_name=harness_name,
                    changed=changed,
                    expected_model_ids=expected_model_ids,
                    denied_actions=denied_actions,
                    reasons=reasons,
                )
                failed = failed or f_j
                model_mismatch = model_mismatch or mm_j
                json_confirmed_model = json_confirmed_model or jcm_j

    combined_text = f"{stdout_text}\n{stderr_text}"
    combined_lower = combined_text.lower()
    for pat in _AGY_DENIAL_PATTERNS:
        if pat in combined_lower:
            failed = True
            if pat not in denied_actions:
                denied_actions.append(pat)
            reasons.append(f"denial signal detected: {pat}")
    for m in _REQUIRED_PERMISSION_RE.finditer(combined_text):
        matched = m.group(0).lower()
        failed = True
        if matched not in denied_actions:
            denied_actions.append(matched)
        reasons.append(f"denial signal detected: {matched}")

    if harness_name == "antigravity" and not stripped_out and not changed:
        failed = True
        reasons.append("antigravity produced empty stdout with no workspace changes")

    return failed, denied_actions, ("; ".join(reasons) if reasons else None), model_mismatch, json_confirmed_model


class CLIHarnessWorker(WorkerAdapter):
    """WorkerAdapter implementation for local CLI agent harnesses."""

    def __init__(self, harness_name: str = "opencode", config_path: Optional[Path] = None):
        self.harness_name = harness_name
        self.config_path = config_path or CONFIG_PATH
        self.harnesses = load_harness_config(self.config_path)
        self.supported_models = load_supported_models(self.config_path)
        self.model_policy = load_model_policy(self.config_path)
        self._active_procs: Dict[str, subprocess.Popen] = {}
        self._cancelled_attempts: set[str] = set()

    def capabilities(self) -> Dict[str, Any]:
        return {
            "worker_type": "cli_harness",
            "harness_name": self.harness_name,
            "supported_harnesses": list(self.harnesses.keys()),
            "supported_models": list(self.supported_models.keys()),
            "model_policy": self.model_policy,
            "probe": probe_harness(self.harness_name, self.harnesses.get(self.harness_name)),
        }

    def cancel(self, attempt_id: str) -> bool:
        # Supervisor owns cancellation policy. A request or dead root PID
        # alone does not prove descendant termination.
        proc = self._active_procs.get(attempt_id)
        if proc is not None:
            self._cancelled_attempts.add(attempt_id)
        return False

    def _snapshot_dir(self, directory: Path) -> dict[str, str]:
        if not directory.exists():
            return {}
        return build_manifest(directory, exclude_dirs=(), exclude_suffixes=())

    def start(self, job_contract: Any, sandbox_dir: str, attempt_id: str, **kwargs: Any) -> WorkerResult:
        start_time = time.time()

        if hasattr(job_contract, "to_dict"):
            c_dict = job_contract.to_dict()
        elif isinstance(job_contract, dict):
            c_dict = job_contract
        else:
            c_dict = vars(job_contract) if hasattr(job_contract, "__dict__") else {}

        job_id = str(c_dict.get("job_id", kwargs.get("job_id", "cli-job-001")))

        # Healthy tempdir MUST be initialized before validate_sandbox_dir / tempfile probes (AC-17)
        temp_info = ensure_healthy_tempdir(REPO_ROOT)
        if not temp_info.get("ok"):
            duration_ms = int((time.time() - start_time) * 1000)
            return WorkerResult(
                job_id=job_id,
                attempt_id=attempt_id,
                worker_type=f"cli_{self.harness_name}",
                status=STATUS_FAILED,
                exit_code=1,
                duration_ms=duration_ms,
                stdout="",
                stderr=f"Healthy temp directory unavailable: {temp_info.get('error') or 'unknown error'}",
                metadata={
                    "model_requested": None,
                    "model_resolved": None,
                    "model_provider_id": None,
                    "model_selection_verified": False,
                    "cli_version": None,
                    "temp_fallback_used": bool(temp_info.get("fallback_used")),
                    "effective_temp": temp_info.get("effective_temp"),
                },
            )

        sandbox = validate_sandbox_dir(
            sandbox_dir,
            workspace_root=REPO_ROOT,
            require_sandbox_subroot=True,
            create=True,
        )

        for h_val in (
            kwargs.get("harness_name") if "harness_name" in kwargs else None,
            c_dict.get("harness_name") if "harness_name" in c_dict else None,
        ):
            if h_val is not None and (not isinstance(h_val, str) or h_val.strip() != self.harness_name):
                duration_ms = int((time.time() - start_time) * 1000)
                return WorkerResult(
                    job_id=job_id,
                    attempt_id=attempt_id,
                    worker_type=f"cli_{self.harness_name}",
                    status=STATUS_FAILED,
                    exit_code=1,
                    duration_ms=duration_ms,
                    stdout="",
                    stderr=(
                        f"Harness mismatch: worker is configured for {self.harness_name!r}, "
                        f"cannot execute requested harness {h_val!r}"
                    ),
                    metadata={
                        "model_requested": None,
                        "model_resolved": None,
                        "model_provider_id": None,
                        "model_selection_verified": False,
                        "cli_version": None,
                        "harness_mismatch": True,
                    },
                )

        harness_name = self.harness_name
        harness_cfg = self.harnesses.get(harness_name)

        raw_timeout_val = c_dict.get("timeout_seconds")
        if raw_timeout_val is None:
            raw_timeout_val = kwargs.get("timeout_seconds")
        raw_timeout = int(raw_timeout_val if raw_timeout_val is not None else 180)
        timeout_seconds = max(1, min(3600, raw_timeout))

        # Never trust caller-supplied role="reviewer" unless internal trusted adapter flag is set
        if kwargs.get("_trusted_reviewer_adapter") is True:
            requested_role = str(kwargs.get("role") or c_dict.get("role") or "reviewer").strip().lower() or "reviewer"
        else:
            requested_role = "worker"

        contract_model_present = "model" in c_dict and c_dict["model"] is not None
        contract_model_raw = c_dict.get("model")
        kw_model_present = "model" in kwargs and kwargs["model"] is not None
        kw_model_raw = kwargs.get("model")

        def _make_meta(
            *,
            model_requested: Optional[str],
            model_resolved: str,
            model_provider_id: str,
            model_selection_verified: bool,
            cli_version: str = "",
            denied_actions: Optional[List[str]] = None,
            extra: Optional[Dict[str, Any]] = None,
        ) -> Dict[str, Any]:
            meta: Dict[str, Any] = {
                "model": model_resolved,
                "model_requested": model_requested,
                "model_resolved": model_resolved,
                "model_provider_id": model_provider_id,
                "model_selection_verified": bool(model_selection_verified),
                "cli_version": cli_version,
                "denied_actions": list(denied_actions or []),
                "role": requested_role,
            }
            if extra:
                meta.update(extra)
            return meta

        if contract_model_present and (not isinstance(contract_model_raw, str) or not contract_model_raw.strip()):
            duration_ms = int((time.time() - start_time) * 1000)
            return WorkerResult(
                job_id=job_id,
                attempt_id=attempt_id,
                worker_type=f"cli_{harness_name}",
                status=STATUS_BLOCKED_TOOL_UNAVAILABLE,
                exit_code=1,
                duration_ms=duration_ms,
                stdout="",
                stderr="Policy block: contract 'model' must be a non-empty string",
                metadata=_make_meta(
                    model_requested="",
                    model_resolved="",
                    model_provider_id="",
                    model_selection_verified=False,
                    extra={"policy_blocked": True},
                ),
            )

        if kw_model_present and (not isinstance(kw_model_raw, str) or not kw_model_raw.strip()):
            duration_ms = int((time.time() - start_time) * 1000)
            return WorkerResult(
                job_id=job_id,
                attempt_id=attempt_id,
                worker_type=f"cli_{harness_name}",
                status=STATUS_BLOCKED_TOOL_UNAVAILABLE,
                exit_code=1,
                duration_ms=duration_ms,
                stdout="",
                stderr="Policy block: runtime 'model' must be a non-empty string",
                metadata=_make_meta(
                    model_requested="",
                    model_resolved="",
                    model_provider_id="",
                    model_selection_verified=False,
                    extra={"policy_blocked": True},
                ),
            )

        # Contract-Sealed Model Immutability (AC-03): reject runtime override conflicting with contract["model"]
        if contract_model_present and kw_model_present:
            _, c_res, _ = validate_model_policy(contract_model_raw, role=requested_role, config_path=self.config_path)
            _, k_res, _ = validate_model_policy(kw_model_raw, role=requested_role, config_path=self.config_path)
            c_prov = _resolve_provider_model_id(harness_name, harness_cfg, contract_model_raw, c_res)
            k_prov = _resolve_provider_model_id(harness_name, harness_cfg, kw_model_raw, k_res)
            if (
                c_res != k_res
                or c_prov != k_prov
                or contract_model_raw.strip().lower() != kw_model_raw.strip().lower()
            ):
                duration_ms = int((time.time() - start_time) * 1000)
                return WorkerResult(
                    job_id=job_id,
                    attempt_id=attempt_id,
                    worker_type=f"cli_{harness_name}",
                    status=STATUS_FAILED,
                    exit_code=1,
                    duration_ms=duration_ms,
                    stdout="",
                    stderr=(
                        f"Policy block: runtime model override {kw_model_raw!r} conflicts with "
                        f"contract-sealed model {contract_model_raw!r}"
                    ),
                    metadata=_make_meta(
                        model_requested=contract_model_raw.strip(),
                        model_resolved=c_res,
                        model_provider_id=c_prov,
                        model_selection_verified=False,
                        extra={"policy_blocked": True, "model_override_rejected": True},
                    ),
                )

        requested_model = contract_model_raw if contract_model_present else (kw_model_raw if kw_model_present else None)
        model_requested = requested_model.strip() if isinstance(requested_model, str) and requested_model.strip() else None

        allowed, resolved_model, policy_error = validate_model_policy(
            requested_model,
            role=requested_role,
            config_path=self.config_path,
        )
        model_provider_id = _resolve_provider_model_id(harness_name, harness_cfg, model_requested, resolved_model)

        if not allowed:
            duration_ms = int((time.time() - start_time) * 1000)
            return WorkerResult(
                job_id=job_id,
                attempt_id=attempt_id,
                worker_type=f"cli_{harness_name}",
                status=STATUS_BLOCKED_TOOL_UNAVAILABLE,
                exit_code=1,
                duration_ms=duration_ms,
                stdout="",
                stderr=policy_error or ARGON_BLOCK_MESSAGE,
                metadata=_make_meta(
                    model_requested=model_requested,
                    model_resolved=resolved_model,
                    model_provider_id=model_provider_id,
                    model_selection_verified=False,
                    extra={
                        "policy_blocked": True,
                        "policy_error": policy_error or ARGON_BLOCK_MESSAGE,
                    },
                ),
            )

        harness_supported = (harness_cfg or {}).get("supported_models")
        if isinstance(harness_supported, list) and harness_supported:
            supported_lower = {str(m).strip().lower() for m in harness_supported}
            req_canon = (
                _CANONICAL_DISPLAY_ALIASES.get(model_requested.lower(), model_requested.lower())
                if model_requested
                else resolved_model.lower()
            )
            model_id_map = (harness_cfg or {}).get("model_id_map") or {}
            map_keys_lower = {str(k).strip().lower() for k in model_id_map.keys()} if isinstance(model_id_map, dict) else set()
            if (
                (harness_name != 'hermes' and req_canon not in supported_lower)
                or model_provider_id.lower() not in supported_lower
                or (map_keys_lower and req_canon not in map_keys_lower)
            ):
                duration_ms = int((time.time() - start_time) * 1000)
                err_msg = (
                    f"Policy block: model '{model_requested or resolved_model}' is not supported by "
                    f"harness '{harness_name}'"
                )
                return WorkerResult(
                    job_id=job_id,
                    attempt_id=attempt_id,
                    worker_type=f"cli_{harness_name}",
                    status=STATUS_BLOCKED_TOOL_UNAVAILABLE,
                    exit_code=1,
                    duration_ms=duration_ms,
                    stdout="",
                    stderr=err_msg,
                    metadata=_make_meta(
                        model_requested=model_requested,
                        model_resolved=resolved_model,
                        model_provider_id=model_provider_id,
                        model_selection_verified=False,
                        extra={"policy_blocked": True, "policy_error": err_msg},
                    ),
                )

        if "goal" in c_dict:
            raw_goal = c_dict.get("goal")
        elif "prompt" in kwargs:
            raw_goal = kwargs.get("prompt")
        else:
            raw_goal = "Execute task"
        if not isinstance(raw_goal, str) or not raw_goal.strip():
            duration_ms = int((time.time() - start_time) * 1000)
            return WorkerResult(
                job_id=job_id,
                attempt_id=attempt_id,
                worker_type=f"cli_{harness_name}",
                status=STATUS_FAILED,
                exit_code=1,
                duration_ms=duration_ms,
                stdout="",
                stderr="Policy block: malformed or empty goal",
                metadata=_make_meta(
                    model_requested=model_requested,
                    model_resolved=resolved_model,
                    model_provider_id=model_provider_id,
                    model_selection_verified=False,
                    extra={"policy_blocked": True},
                ),
            )
        goal = raw_goal

        dispatch_guard = kwargs.get("dispatch_guard")
        dispatch_scope = kwargs.get("dispatch_scope")
        running_guard = kwargs.get("running_guard")
        if dispatch_guard is not None:
            dispatch_guard()
        # The live version probe would launch an unowned executable. For
        # grant-gated jobs, use presence only; readiness comes from the run.
        probe = (probe_harness(harness_name, harness_cfg, live=False)
                 if dispatch_scope is not None else probe_harness(harness_name, harness_cfg))
        cli_version = str(probe.get("version") or "")
        if not probe.get("available"):
            duration_ms = int((time.time() - start_time) * 1000)
            return WorkerResult(
                job_id=job_id,
                attempt_id=attempt_id,
                worker_type=f"cli_{harness_name}",
                status=STATUS_BLOCKED_TOOL_UNAVAILABLE,
                exit_code=127,
                duration_ms=duration_ms,
                stdout="",
                stderr=f"Tool unavailable: {probe.get('error', 'Binary not found')}",
                metadata=_make_meta(
                    model_requested=model_requested,
                    model_resolved=resolved_model,
                    model_provider_id=model_provider_id,
                    model_selection_verified=False,
                    cli_version=cli_version,
                    extra={"probe": probe},
                ),
            )

        resolved_exe = str(probe["executable"])
        uses_cmd_wrapper = bool(probe.get("is_cmd_wrapper")) or _is_cmd_wrapper(resolved_exe)
        if harness_name == "dsh":
            direct_dsh = _resolve_direct_executable("dsh", harness_cfg)
            if direct_dsh:
                resolved_exe = direct_dsh
                uses_cmd_wrapper = False

        try:
            goal = _validate_safe_goal(goal, uses_cmd_wrapper=uses_cmd_wrapper)
            _validate_safe_arg(str(sandbox), label="sandbox_dir", uses_cmd_wrapper=uses_cmd_wrapper)
        except ValueError as exc:
            duration_ms = int((time.time() - start_time) * 1000)
            return WorkerResult(
                job_id=job_id,
                attempt_id=attempt_id,
                worker_type=f"cli_{harness_name}",
                status=STATUS_FAILED,
                exit_code=1,
                duration_ms=duration_ms,
                stdout="",
                stderr=f"Policy block: {exc}",
                metadata=_make_meta(
                    model_requested=model_requested,
                    model_resolved=resolved_model,
                    model_provider_id=model_provider_id,
                    model_selection_verified=False,
                    cli_version=cli_version,
                    extra={"policy_blocked": True},
                ),
            )

        # Fail-Closed AGY Permission Grants (AC-04) before building env/spawning agy.exe
        agy_allow_rules: List[str] = []
        if harness_name == "antigravity":
            ok_awp, agy_allow_rules, bad_path, awp_err = _validate_agy_allowed_write_paths(
                c_dict.get("allowed_write_paths"),
                sandbox,
                forbidden_write_roots=list(c_dict.get("forbidden_write_roots") or []),
            )
            if not ok_awp:
                duration_ms = int((time.time() - start_time) * 1000)
                return WorkerResult(
                    job_id=job_id,
                    attempt_id=attempt_id,
                    worker_type=f"cli_{harness_name}",
                    status=STATUS_FAILED,
                    exit_code=1,
                    duration_ms=duration_ms,
                    stdout="",
                    stderr=f"Permission grant rejected for allowed_write_paths entry {bad_path!r}: {awp_err}",
                    metadata=_make_meta(
                        model_requested=model_requested,
                        model_resolved=resolved_model,
                        model_provider_id=model_provider_id,
                        model_selection_verified=False,
                        cli_version=cli_version,
                        extra={
                            "permission_grant_rejected": True,
                            "rejected_path": bad_path,
                        },
                    ),
                )

        # Safe env with healthy temp dir fallback to .runtime/tmp (AC-17)
        env = control_plane_free_env()
        if temp_info.get("effective_temp"):
            eff_temp = str(temp_info["effective_temp"])
            env["TMPDIR"] = eff_temp
            env["TEMP"] = eff_temp
            env["TMP"] = eff_temp
        env["ORCHESTRA_MODEL"] = resolved_model
        env["ORCHESTRA_ENFORCED_MODEL"] = resolved_model
        env["ORCHESTRA_ROLE"] = requested_role

        # Build command invocation (preferring direct .exe with shell=False over .cmd wrappers)
        if harness_name == "dsh":
            if not uses_cmd_wrapper:
                script = (
                    "const path=require('path'),url=require('url');"
                    f"process.argv=['node','dsh','--profile','headless','--json',JSON.parse({json.dumps(goal)})]; "
                    "process.pkg={}; "
                    "const binPath=path.join(path.dirname(process.execPath),'resources','app.asar','dsh','node_modules','@deepseek-ai','dsh','lib','bin.js');"
                    "import(url.pathToFileURL(binPath).href).then(m => m.runCli())"
                )
                cmd = [resolved_exe, "-e", script]
                env["ELECTRON_RUN_AS_NODE"] = "1"
            else:
                cmd = [resolved_exe, "--profile", "headless", "--json", goal]
        elif harness_name == "hermes":
            profile = str(kwargs.get("profile") or c_dict.get("harness_profile", "default")).strip()
            if not _SAFE_PROFILE_RE.match(profile):
                profile = "default"
            cmd = [resolved_exe, "-z", goal, "--in", str(sandbox), "--no-restore-cwd", "--safe-mode", "--profile", profile]
        elif harness_name == "opencode":
            opencode_model = model_provider_id or str((harness_cfg or {}).get("default_model") or "opencode/big-pickle")
            cmd = [resolved_exe, "run", "--standalone", "--format", "json", "--model", opencode_model, goal]
        elif harness_name == "antigravity":
            agy_settings = json.dumps({"permissions": {"allow": agy_allow_rules}})
            print_args_tpl = (harness_cfg or {}).get("print_args") or [
                "--model",
                "{model_id}",
                "--sandbox",
                "--settings",
                "{settings_json}",
                "--print-timeout",
                "{timeout_seconds}s",
                "--print={prompt}",
            ]
            replacements = {
                "{model_id}": model_provider_id,
                "{settings_json}": agy_settings,
                "{timeout_seconds}": str(timeout_seconds),
                "{prompt}": goal,
                "{sandbox}": str(sandbox),
            }
            tpl_re = re.compile(r"\{(?:model_id|settings_json|timeout_seconds|prompt|sandbox)\}")
            expanded_agy_args: List[str] = [
                tpl_re.sub(lambda m: replacements[m.group(0)], str(arg_tpl))
                for arg_tpl in print_args_tpl
            ]
            cmd = [resolved_exe, *expanded_agy_args]
        else:
            template = (harness_cfg or {}).get("run_args_template", ["--prompt", "{prompt}"])
            expanded = []
            for arg in template:
                expanded.append(arg.format(prompt=goal, sandbox=str(sandbox), model=resolved_model))
            cmd = [resolved_exe, *expanded]

        model_flag = (harness_cfg or {}).get("model_flag")
        if model_flag and isinstance(model_flag, str) and harness_name != "antigravity":
            cmd.extend([model_flag, resolved_model])

        try:
            _validate_safe_argv(cmd, uses_cmd_wrapper=uses_cmd_wrapper)
            if harness_name == "antigravity":
                if "--dangerously-skip-permissions" in cmd or "eval" in cmd[1:]:
                    raise ValueError("forbidden antigravity CLI flag")
                if not any(isinstance(a, str) and a.startswith("--print=") and len(a) > len("--print=") and a[len("--print="):].strip() for a in cmd[1:]):
                    raise ValueError("antigravity requires non-empty --print=<goal> argument")
        except ValueError as exc:
            duration_ms = int((time.time() - start_time) * 1000)
            return WorkerResult(
                job_id=job_id,
                attempt_id=attempt_id,
                worker_type=f"cli_{harness_name}",
                status=STATUS_FAILED,
                exit_code=1,
                duration_ms=duration_ms,
                stdout="",
                stderr=f"Policy block: {exc}",
                metadata=_make_meta(
                    model_requested=model_requested,
                    model_resolved=resolved_model,
                    model_provider_id=model_provider_id,
                    model_selection_verified=False,
                    cli_version=cli_version,
                    extra={"policy_blocked": True},
                ),
            )

        safe_cmd = [
            "--print=[REDACTED_PROMPT]" if str(x).startswith("--print=") else redact(str(x))
            for x in cmd
        ]
        pre_manifest = build_manifest(sandbox, exclude_dirs=(), exclude_suffixes=())

        log_dir = _resolve_execution_log_dir(sandbox, job_id, kwargs)
        start_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

        raw_startup_to = c_dict.get("startup_timeout_seconds")
        if raw_startup_to is None:
            raw_startup_to = kwargs.get("startup_timeout_seconds")
        startup_timeout_seconds = float(
            raw_startup_to if raw_startup_to is not None else min(15.0, float(timeout_seconds))
        )
        raw_resp_to = c_dict.get("response_timeout_seconds")
        if raw_resp_to is None:
            raw_resp_to = kwargs.get("response_timeout_seconds")
        response_timeout_seconds = int(
            max(1, min(3600, int(float(raw_resp_to if raw_resp_to is not None else timeout_seconds))))
        )
        wait_for_startup_output = bool(
            c_dict.get("wait_for_startup_output") or kwargs.get("wait_for_startup_output") or False
        )

        def _record_log(
            *,
            status_val: str,
            exit_val: Optional[int],
            dur_ms: int,
            pid_val: Optional[int],
            timeout_phase_val: Optional[str] = None,
            cleaned_up_val: Optional[bool] = None,
            verified_val: bool = False,
            out_text: str = "",
            err_text: str = "",
            resp_text: str = "",
        ) -> Optional[str]:
            entry = {
                "job_id": job_id,
                "attempt_id": attempt_id,
                "harness_name": harness_name,
                "worker_type": f"cli_{harness_name}",
                "model_requested": model_requested,
                "model_resolved": resolved_model,
                "model_provider_id": model_provider_id,
                "model_selection_verified": bool(verified_val),
                "command": safe_cmd,
                "pid": pid_val,
                "start_time_utc": start_utc,
                "end_time_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                "duration_ms": dur_ms,
                "exit_code": exit_val,
                "status": status_val,
                "timeout_phase": timeout_phase_val,
                "child_process_cleaned_up": cleaned_up_val,
                "startup_timeout_seconds": startup_timeout_seconds,
                "response_timeout_seconds": response_timeout_seconds,
                "response_text": redact(resp_text)[:2000],
                "stdout_preview": redact(out_text)[:2000],
                "stderr_preview": redact(err_text)[:1000],
            }
            return _append_execution_log(log_dir, entry)

        if startup_timeout_seconds <= 0:
            duration_ms = int((time.time() - start_time) * 1000)
            log_path = _record_log(
                status_val=STATUS_TIMEOUT,
                exit_val=124,
                dur_ms=duration_ms,
                pid_val=None,
                timeout_phase_val="STARTUP_TIMEOUT",
                cleaned_up_val=True,
                err_text="Process startup timeout budget <= 0.",
            )
            return WorkerResult(
                job_id=job_id,
                attempt_id=attempt_id,
                worker_type=f"cli_{harness_name}",
                status=STATUS_TIMEOUT,
                exit_code=124,
                duration_ms=duration_ms,
                stdout="",
                stderr="CLI process startup timed out (STARTUP_TIMEOUT).",
                metadata=_make_meta(
                    model_requested=model_requested,
                    model_resolved=resolved_model,
                    model_provider_id=model_provider_id,
                    model_selection_verified=False,
                    cli_version=cli_version,
                    extra={
                        "command": safe_cmd,
                        "probe": probe,
                        "timeout_phase": "STARTUP_TIMEOUT",
                        "child_process_cleaned_up": True,
                        "execution_log_path": log_path,
                    },
                ),
            )

        if dispatch_guard is not None:
            dispatch_guard()
        spawn_t0 = time.monotonic()
        owned = None
        try:
            if dispatch_scope is not None:
                if running_guard is None:
                    raise PermissionError("Missing running authorization guard")
                owned = OwnedWorker(cmd, cwd=str(sandbox), env=env, scope=dispatch_scope)
                proc = owned.proc
            else:
                proc = subprocess.Popen(
                    cmd, cwd=str(sandbox), stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    text=True, encoding="utf-8", errors="replace", env=env, shell=False,
                )
            self._active_procs[attempt_id] = proc
            _write_active_pid(
                log_dir,
                {
                    "job_id": job_id,
                    "attempt_id": attempt_id,
                    "harness_name": harness_name,
                    "pid": getattr(proc, "pid", None),
                    "started_at": start_utc,
                    "status": "RUNNING",
                },
            )
        except (PermissionError, CleanupUnverified):
            if owned is not None:
                owned.close()
            self._active_procs.pop(attempt_id, None)
            raise
        except Exception as e:
            if owned is not None:
                owned.close()
            self._active_procs.pop(attempt_id, None)
            duration_ms = int((time.time() - start_time) * 1000)
            phase = "STARTUP_TIMEOUT" if "timeout" in str(e).lower() else None
            status_err = STATUS_TIMEOUT if phase == "STARTUP_TIMEOUT" else STATUS_FAILED
            log_path = _record_log(
                status_val=status_err,
                exit_val=124 if status_err == STATUS_TIMEOUT else 1,
                dur_ms=duration_ms,
                pid_val=None,
                timeout_phase_val=phase,
                cleaned_up_val=True,
                err_text=f"Failed to start CLI process: {e}",
            )
            return WorkerResult(
                job_id=job_id,
                attempt_id=attempt_id,
                worker_type=f"cli_{harness_name}",
                status=status_err,
                exit_code=124 if status_err == STATUS_TIMEOUT else 1,
                duration_ms=duration_ms,
                stdout="",
                stderr=f"Failed to start CLI process: {e}",
                metadata=_make_meta(
                    model_requested=model_requested,
                    model_resolved=resolved_model,
                    model_provider_id=model_provider_id,
                    model_selection_verified=False,
                    cli_version=cli_version,
                    extra={
                        "command": safe_cmd,
                        "probe": probe,
                        **({"timeout_phase": phase} if phase else {}),
                        "child_process_cleaned_up": True,
                        "execution_log_path": log_path,
                    },
                ),
            )

        timeout_phase: Optional[str] = None
        stdout = ""
        stderr = ""
        exit_code = 1
        try:
            if isinstance(proc, _REAL_POPEN) and wait_for_startup_output:
                out_chunks: List[str] = []
                err_chunks: List[str] = []
                first_activity = threading.Event()

                def _drain(pipe: Any, sink: List[str]) -> None:
                    try:
                        if pipe is None:
                            return
                        raw_buf = getattr(pipe, "buffer", None)
                        if raw_buf is not None and hasattr(raw_buf, "read1"):
                            decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
                            while True:
                                raw_chunk = raw_buf.read1(4096)
                                if not raw_chunk:
                                    tail = decoder.decode(b"", final=True)
                                    if tail:
                                        sink.append(tail)
                                        first_activity.set()
                                    break
                                decoded = decoder.decode(raw_chunk, final=False)
                                if decoded:
                                    sink.append(decoded)
                                    first_activity.set()
                        else:
                            for line in iter(pipe.readline, ""):
                                sink.append(line)
                                if line:
                                    first_activity.set()
                    except Exception:
                        pass

                t_out = threading.Thread(target=_drain, args=(proc.stdout, out_chunks), daemon=True)
                t_err = threading.Thread(target=_drain, args=(proc.stderr, err_chunks), daemon=True)
                t_out.start()
                t_err.start()

                deadline_total = spawn_t0 + float(response_timeout_seconds)
                startup_deadline = min(deadline_total, spawn_t0 + max(0.05, startup_timeout_seconds))
                while time.monotonic() < startup_deadline:
                    if owned is not None:
                        running_guard()
                    if first_activity.is_set() or proc.poll() is not None:
                        break
                    first_activity.wait(timeout=min(0.1, max(0.0, startup_deadline - time.monotonic())))

                if not first_activity.is_set() and proc.poll() is None:
                    timeout_phase = "STARTUP_TIMEOUT"
                    raise subprocess.TimeoutExpired(cmd, startup_timeout_seconds)

                remaining = max(0.1, deadline_total - time.monotonic())
                try:
                    exit_code = (owned.wait(timeout=remaining, running_guard=running_guard)
                                 if owned is not None else proc.wait(timeout=remaining))
                except subprocess.TimeoutExpired:
                    timeout_phase = "RESPONSE_TIMEOUT"
                    raise
                t_out.join(timeout=2)
                t_err.join(timeout=2)
                stdout = "".join(out_chunks)
                stderr = "".join(err_chunks)
            else:
                if (time.monotonic() - spawn_t0) > startup_timeout_seconds:
                    timeout_phase = "STARTUP_TIMEOUT"
                    raise subprocess.TimeoutExpired(cmd, startup_timeout_seconds)
                timeout_phase = "RESPONSE_TIMEOUT"
                if owned is not None:
                    stdout, stderr = owned.communicate(timeout=response_timeout_seconds, running_guard=running_guard)
                else:
                    stdout, stderr = proc.communicate(timeout=response_timeout_seconds)
                exit_code = proc.returncode
                timeout_phase = None
        except subprocess.TimeoutExpired:
            effective_phase = timeout_phase or "RESPONSE_TIMEOUT"
            if owned is not None:
                owned.close()
                cleaned_up = owned.cleanup_verified
            else:
                cleaned_up = kill_process_tree(getattr(proc, "pid", 0))
            if isinstance(proc, _REAL_POPEN):
                try:
                    tail_out, tail_err = proc.communicate(timeout=2)
                    if tail_out and not stdout:
                        stdout = tail_out
                    if tail_err and not stderr:
                        stderr = tail_err
                except Exception:
                    pass
            else:
                try:
                    stdout, stderr = proc.communicate(timeout=3)
                except Exception:
                    stdout, stderr = "", "Process killed after timeout."
            duration_ms = int((time.time() - start_time) * 1000)
            _write_active_pid(
                log_dir,
                {
                    "job_id": job_id,
                    "attempt_id": attempt_id,
                    "harness_name": harness_name,
                    "pid": getattr(proc, "pid", None),
                    "started_at": start_utc,
                    "ended_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                    "status": STATUS_TIMEOUT,
                    "timeout_phase": effective_phase,
                    "child_process_cleaned_up": cleaned_up,
                },
            )
            log_path = _record_log(
                status_val=STATUS_TIMEOUT,
                exit_val=124,
                dur_ms=duration_ms,
                pid_val=getattr(proc, "pid", None),
                timeout_phase_val=effective_phase,
                cleaned_up_val=cleaned_up,
                out_text=stdout or "",
                err_text=stderr or f"CLI harness timed out ({effective_phase}).",
            )
            return WorkerResult(
                job_id=job_id,
                attempt_id=attempt_id,
                worker_type=f"cli_{harness_name}",
                status=STATUS_TIMEOUT,
                exit_code=124,
                duration_ms=duration_ms,
                stdout=stdout or "",
                stderr=stderr or f"CLI harness timed out ({effective_phase}).",
                metadata=_make_meta(
                    model_requested=model_requested,
                    model_resolved=resolved_model,
                    model_provider_id=model_provider_id,
                    model_selection_verified=False,
                    cli_version=cli_version,
                    extra={
                        "command": safe_cmd,
                        "probe": probe,
                        "timeout_phase": effective_phase,
                        "child_process_cleaned_up": cleaned_up,
                        "execution_log_path": log_path,
                    },
                ),
            )
        finally:
            self._active_procs.pop(attempt_id, None)
            if owned is not None:
                owned.close()

        duration_ms = int((time.time() - start_time) * 1000)

        if attempt_id in self._cancelled_attempts:
            self._cancelled_attempts.discard(attempt_id)
            cancel_verified = owned is not None and owned.cleanup_verified
            _write_active_pid(
                log_dir,
                {
                    "job_id": job_id,
                    "attempt_id": attempt_id,
                    "harness_name": harness_name,
                    "pid": getattr(proc, "pid", None),
                    "started_at": start_utc,
                    "ended_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                    "status": STATUS_CANCELLED if cancel_verified else STATUS_FAILED,
                    "child_process_cleaned_up": cancel_verified,
                },
            )
            log_path = _record_log(
                status_val=STATUS_CANCELLED if cancel_verified else STATUS_FAILED,
                exit_val=130,
                dur_ms=duration_ms,
                pid_val=getattr(proc, "pid", None),
                cleaned_up_val=cancel_verified,
                out_text=stdout or "",
                err_text=stderr or "Cancellation requested; verify process cleanup.",
            )
            return WorkerResult(
                job_id=job_id,
                attempt_id=attempt_id,
                worker_type=f"cli_{harness_name}",
                status=STATUS_CANCELLED if cancel_verified else STATUS_FAILED,
                exit_code=130,
                duration_ms=duration_ms,
                stdout=stdout or "",
                stderr=stderr or "Cancelled by operator.",
                metadata=_make_meta(
                    model_requested=model_requested,
                    model_resolved=resolved_model,
                    model_provider_id=model_provider_id,
                    model_selection_verified=False,
                    cli_version=cli_version,
                    extra={
                        "command": safe_cmd,
                        "probe": probe,
                        "child_process_cleaned_up": cancel_verified,
                        "execution_log_path": log_path,
                    },
                ),
            )

        post_manifest = build_manifest(sandbox, exclude_dirs=(), exclude_suffixes=())
        changed = changed_paths(diff_manifests(pre_manifest, post_manifest))

        awp = c_dict.get("allowed_write_paths")
        if awp is not None and changed:
            try:
                policy = PathPolicy(
                    list(awp),
                    list(c_dict.get("forbidden_write_roots") or []),
                    sandbox_root=sandbox,
                    workspace_root=REPO_ROOT,
                )
                pol = policy.check_changed(changed, sandbox)
            except PathViolation as exc:
                return WorkerResult(
                    job_id=job_id,
                    attempt_id=attempt_id,
                    worker_type=f"cli_{harness_name}",
                    status=STATUS_FAILED,
                    changed_files=changed,
                    stdout=stdout or "",
                    stderr=((stderr or "") + f"\nScope violation: {exc.code}: {exc.detail}").strip(),
                    exit_code=1,
                    duration_ms=duration_ms,
                    metadata=_make_meta(
                        model_requested=model_requested,
                        model_resolved=resolved_model,
                        model_provider_id=model_provider_id,
                        model_selection_verified=False,
                        cli_version=cli_version,
                        extra={
                            "command": safe_cmd,
                            "probe": probe,
                            "scope_violation": True,
                            "policy_violations": [{"path": "", "code": exc.code, "detail": exc.detail}],
                        },
                    ),
                )
            if not pol.ok:
                viol_summary = ", ".join(sorted({f"{v['path']}[{v['code']}]" for v in pol.violations})[:10])
                return WorkerResult(
                    job_id=job_id,
                    attempt_id=attempt_id,
                    worker_type=f"cli_{harness_name}",
                    status=STATUS_FAILED,
                    changed_files=changed,
                    stdout=stdout or "",
                    stderr=((stderr or "") + f"\nScope violation: {viol_summary}").strip(),
                    exit_code=1,
                    duration_ms=duration_ms,
                    metadata=_make_meta(
                        model_requested=model_requested,
                        model_resolved=resolved_model,
                        model_provider_id=model_provider_id,
                        model_selection_verified=False,
                        cli_version=cli_version,
                        extra={
                            "command": safe_cmd,
                            "probe": probe,
                            "scope_violation": True,
                            "policy_violations": pol.violations,
                        },
                    ),
                )

        stdout_text = stdout or ""
        stderr_text = stderr or ""
        expected_ids = {(model_provider_id or resolved_model).lower()} - {""}
        soft_failed, denied_actions, failure_reason, model_mismatch, json_confirmed_model = (
            _detect_agy_soft_denial_and_failures(
                harness_name, stdout_text, stderr_text, changed, expected_ids
            )
        )
        if harness_name != "antigravity" and not denied_actions and not model_mismatch:
            # Keep non-antigravity behavior unchanged when exit_code == 0 unless JSON explicitly failed
            if soft_failed and not stdout_text.strip().startswith("{"):
                soft_failed = False
                failure_reason = None

        response_text = stdout_text.strip()
        opencode_session_id: Optional[str] = None
        if harness_name == "opencode":
            nd_text, nd_sid, nd_err = _parse_opencode_ndjson(stdout_text)
            opencode_session_id = nd_sid
            if nd_err:
                soft_failed = True
                failure_reason = failure_reason or nd_err
            elif nd_text:
                response_text = nd_text
                if exit_code == 0 and not soft_failed and not model_mismatch:
                    json_confirmed_model = True
        elif harness_name == "hermes":
            if exit_code == 0 and not soft_failed and not model_mismatch and response_text:
                json_confirmed_model = True
        elif harness_name == "antigravity" and response_text.startswith("{"):
            try:
                agy_obj = json.loads(response_text)
                if isinstance(agy_obj, dict) and isinstance(agy_obj.get("response"), str):
                    response_text = agy_obj["response"].strip()
            except Exception:
                pass

        # Never report PASS from executable presence or exit_code == 0 alone if no output or workspace changes exist
        if exit_code == 0 and not stdout_text.strip() and not changed:
            soft_failed = True
            failure_reason = failure_reason or f"{harness_name} produced empty stdout with no workspace changes"

        status = STATUS_COMPLETED if (exit_code == 0 and not soft_failed) else STATUS_FAILED
        model_selection_verified = bool(
            status == STATUS_COMPLETED
            and not model_mismatch
            and json_confirmed_model
        )
        final_stderr = stderr_text
        if soft_failed and failure_reason and not stderr_text.strip():
            final_stderr = failure_reason

        cleaned_up_now = (owned.cleanup_verified if owned is not None else
                          (not _is_pid_alive(getattr(proc, "pid", 0)) if isinstance(proc, _REAL_POPEN) else True))
        _write_active_pid(
            log_dir,
            {
                "job_id": job_id,
                "attempt_id": attempt_id,
                "harness_name": harness_name,
                "pid": getattr(proc, "pid", None),
                "started_at": start_utc,
                "ended_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                "status": status,
                "child_process_cleaned_up": cleaned_up_now,
            },
        )
        log_path = _record_log(
            status_val=status,
            exit_val=exit_code,
            dur_ms=duration_ms,
            pid_val=getattr(proc, "pid", None),
            timeout_phase_val=None,
            cleaned_up_val=cleaned_up_now,
            verified_val=model_selection_verified,
            out_text=stdout_text,
            err_text=final_stderr,
            resp_text=response_text,
        )

        return WorkerResult(
            job_id=job_id,
            attempt_id=attempt_id,
            worker_type=f"cli_{harness_name}",
            status=status,
            changed_files=changed,
            stdout=stdout_text,
            stderr=final_stderr,
            exit_code=exit_code,
            duration_ms=duration_ms,
            metadata=_make_meta(
                model_requested=model_requested,
                model_resolved=resolved_model,
                model_provider_id=model_provider_id,
                model_selection_verified=model_selection_verified,
                cli_version=cli_version,
                denied_actions=denied_actions,
                extra={
                    "command": safe_cmd,
                    "probe": probe,
                    "response_text": response_text,
                    "child_process_cleaned_up": cleaned_up_now,
                    "execution_log_path": log_path,
                    **({"session_id": opencode_session_id} if opencode_session_id else {}),
                    **({"failure_reason": failure_reason} if failure_reason else {}),
                },
            ),
        )
