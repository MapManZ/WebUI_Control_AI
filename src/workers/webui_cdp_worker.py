"""WebUI CDP worker adapter wrapping browser_cdp_worker.cjs with automatic packet fallback."""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import shutil
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional

from src.qa.runner import SAFE_ENV_KEYS
from src.sandbox.owned_worker import CleanupUnverified, run_owned_worker
from src.workers.base import (
    WorkerAdapter,
    WorkerResult,
    STATUS_COMPLETED,
    STATUS_FAILED,
    STATUS_TIMEOUT,
    STATUS_CANCELLED,
    STATUS_AWAITING_WEBUI_PACKET,
)
from src.workers.cli_harness_worker import (
    _append_execution_log,
    _resolve_execution_log_dir,
)
from src.workers.webui_packet_worker import (
    PROVIDERS,
    DEFAULT_ROLES,
    DEFAULT_TASKS,
    make_packet,
    prompt_for,
    verify_and_import_response,
)

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
CDP_SCRIPT_PATH = REPO_ROOT / "src" / "workers" / "browser_cdp_worker.cjs"
MODEL_DISCOVERY_SCRIPT_PATH = REPO_ROOT / "src" / "workers" / "cdp_model_discovery.cjs"
RELAY_SCRIPT_PATH = REPO_ROOT / "src" / "workers" / "cdp_extension_relay.cjs"
EXTENSION_DIR = REPO_ROOT / "src" / "webui" / "cdp_extension"
DEFAULT_MANIFEST = REPO_ROOT / "config" / "browser_targets.example.json"
DEFAULT_HARNESSES_CONFIG = REPO_ROOT / "config" / "harnesses.json"
DEFAULT_CDP_PROFILE_DIR = REPO_ROOT / ".runtime" / "cdp_browser_profile"

WEBUI_STATUS_COMPLETED = "COMPLETED"
WEBUI_STATUS_BROWSER_UNAVAILABLE = "BROWSER_UNAVAILABLE"
WEBUI_STATUS_AUTH_REQUIRED = "AUTHENTICATION_REQUIRED"
WEBUI_STATUS_SELECTOR_FAILED = "SELECTOR_FAILED"
WEBUI_STATUS_RESPONSE_TIMEOUT = "RESPONSE_TIMEOUT"

_BRIDGE_CODE_RE = re.compile(r"BROWSER_BRIDGE_FAILED\s*\[([A-Z_]+)\]")
_CDP_TOKEN_RE = re.compile(r"[A-Za-z0-9_-]{32,128}")
_RESERVED_CDP_PORTS = {8765, 9121, 9122, 19322}


def _classify_cdp_error(stderr_text: str, exit_code: Optional[int] = None) -> str:
    """Map browser_cdp_worker.cjs stderr markers to normalized WebUI status categories."""
    m = _BRIDGE_CODE_RE.search(stderr_text or "")
    if m:
        code = m.group(1)
        if code in (
            WEBUI_STATUS_BROWSER_UNAVAILABLE,
            WEBUI_STATUS_AUTH_REQUIRED,
            WEBUI_STATUS_SELECTOR_FAILED,
            WEBUI_STATUS_RESPONSE_TIMEOUT,
        ):
            return code
    low = (stderr_text or "").lower()
    if any(k in low for k in ("authentication_required", "authwall", "requires authentication", "login", "sign in")):
        return WEBUI_STATUS_AUTH_REQUIRED
    if any(k in low for k in ("response_timeout", "deadline exceeded", "timed out", "timeout")):
        return WEBUI_STATUS_RESPONSE_TIMEOUT
    if any(k in low for k in ("selector_failed", "selector", "composer", "send button", "job_id mismatch")):
        return WEBUI_STATUS_SELECTOR_FAILED
    if any(k in low for k in ("browser_unavailable", "cannot reach", "cdp", "no open browser tab", "127.0.0.1")):
        return WEBUI_STATUS_BROWSER_UNAVAILABLE
    return WEBUI_STATUS_BROWSER_UNAVAILABLE if exit_code is None else WEBUI_STATUS_SELECTOR_FAILED


def _load_manifest_providers(manifest_path: str | Path) -> Dict[str, Any]:
    m_path = Path(manifest_path)
    if not m_path.is_file():
        m_path = DEFAULT_MANIFEST
    if not m_path.is_file():
        return {}
    try:
        m_data = json.loads(m_path.read_text(encoding="utf-8"))
        return m_data.get("providers", {}) or m_data.get("targets", {}) or {}
    except Exception:
        return {}


def _cdp_worker_token(port: int) -> str:
    try:
        auth_port = int(os.environ.get("ORCHESTRA_CDP_AUTH_PORT", "9222"))
    except ValueError:
        return ""
    token = os.environ.get("ORCHESTRA_CDP_WORKER_TOKEN", "")
    return token if port == auth_port and port not in _RESERVED_CDP_PORTS and _CDP_TOKEN_RE.fullmatch(token) else ""


class _NoCDPRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _fetch_cdp_json(url: str, *, method: str = "GET", timeout: float = 3.0) -> Any:
    target = urllib.parse.urlsplit(url)
    if target.scheme != "http" or target.hostname != "127.0.0.1" or target.port in _RESERVED_CDP_PORTS:
        raise ValueError("Invalid local CDP endpoint")
    headers = {}
    token = _cdp_worker_token(target.port)
    if token and target.path != "/json/version":
        headers["X-Orchestra-Worker-Token"] = token
    req = urllib.request.Request(url, method=method, headers=headers)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoCDPRedirect())
    with opener.open(req, timeout=timeout) as resp:
        data = resp.read(2 * 1024 * 1024 + 1)
        if len(data) > 2 * 1024 * 1024:
            raise ValueError("CDP discovery response exceeds budget")
        return json.loads(data.decode("utf-8"))


def _cdp_process_env(port: int, *, relay: bool = False) -> Dict[str, str]:
    allow = {key.casefold() for key in SAFE_ENV_KEYS}
    env = {key: value for key, value in os.environ.items() if key.casefold() in allow}
    token = _cdp_worker_token(port)
    if token:
        env["ORCHESTRA_CDP_WORKER_TOKEN"] = token
        env["ORCHESTRA_CDP_AUTH_PORT"] = str(port)
    if relay:
        for key in ("ORCHESTRA_CDP_BRIDGE_TOKEN", "ORCHESTRA_CDP_EXTENSION_ID"):
            env[key] = os.environ.get(key, "")
    return env


def find_chromium_executable() -> Optional[str]:
    """Locate an installed Chromium-based browser (Brave, Chrome, or Edge)."""
    explicit = os.environ.get("ORCHESTRA_BROWSER_EXE", "").strip()
    if explicit and Path(explicit).is_file():
        return str(Path(explicit))

    local_app = os.environ.get("LOCALAPPDATA", "")
    candidates = [
        r"C:\Program Files (x86)\BraveSoftware\Brave-Browser\Application\brave.exe",
        r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe",
        str(Path(local_app) / "BraveSoftware" / "Brave-Browser" / "Application" / "brave.exe") if local_app else "",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        str(Path(local_app) / "Google" / "Chrome" / "Application" / "chrome.exe") if local_app else "",
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    ]
    for c in candidates:
        if c and Path(c).is_file():
            return c
    for cmd_name in ("brave.exe", "brave", "chrome.exe", "chrome", "google-chrome", "msedge.exe", "msedge"):
        found = shutil.which(cmd_name)
        if found:
            return found
    return None


def open_cdp_tab(cdp_port: int, target_url: str) -> Optional[Dict[str, Any]]:
    """Open a new tab in a running CDP browser or extension relay without restarting it."""
    safe_url = urllib.parse.quote(str(target_url).strip(), safe=":/?&=#-%")
    endpoint = f"http://127.0.0.1:{cdp_port}/json/new?{safe_url}"
    for method in ("PUT", "GET"):
        try:
            data = _fetch_cdp_json(endpoint, method=method, timeout=5.0)
            if isinstance(data, dict) and (data.get("id") or data.get("webSocketDebuggerUrl")):
                return data
        except urllib.error.HTTPError as exc:
            if exc.code in (404, 405):
                continue
            return None
        except Exception:
            return None
    return None


def _spawn_detached(cmd: List[str], *, env: Optional[Dict[str, str]] = None) -> subprocess.Popen:
    kwargs: Dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "close_fds": True,
        "shell": False,
        "env": env,
    }
    if os.name == "nt":
        creation_flags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) | getattr(subprocess, "DETACHED_PROCESS", 0)
        kwargs["creationflags"] = creation_flags
    else:
        kwargs["start_new_session"] = True
    return subprocess.Popen(cmd, **kwargs)


def ensure_cdp_browser(
    cdp_port: int = 9222,
    *,
    mode: str = "side-by-side",
    provider: Optional[str] = None,
    manifest_path: str | Path = DEFAULT_MANIFEST,
    user_data_dir: Optional[str | Path] = None,
    auto_open_tab: bool = True,
    wait_seconds: float = 10.0,
) -> Dict[str, Any]:
    """Ensure a CDP endpoint is reachable on *cdp_port* WITHOUT closing the user's running browser."""
    if type(cdp_port) is not int or not 1024 <= cdp_port <= 65535 or cdp_port in _RESERVED_CDP_PORTS:
        return {"ok": False, "existing_browser_untouched": True, "error": "Invalid or protected CDP port"}
    eff_manifest = manifest_path or (
        REPO_ROOT / "config" / "browser_targets.json"
        if (REPO_ROOT / "config" / "browser_targets.json").is_file()
        else DEFAULT_MANIFEST
    )
    manifest_providers = _load_manifest_providers(eff_manifest)
    req_prov = str(provider or "").strip().lower()
    requested_names = (
        list(manifest_providers.keys())
        if req_prov == "all"
        else ([req_prov] if req_prov and req_prov in manifest_providers else [])
    )
    desired_urls = [
        str(manifest_providers[n].get("url", "")).strip()
        for n in requested_names
        if isinstance(manifest_providers.get(n), dict) and manifest_providers[n].get("url")
    ]

    probe = probe_webui_targets(eff_manifest, cdp_port)
    if probe.get("cdp_available"):
        opened_tabs: List[Dict[str, Any]] = []
        if auto_open_tab and requested_names:
            matched_names = {m.get("provider") for m in probe.get("matched_providers") or []}
            for pname in requested_names:
                if pname not in matched_names:
                    purl = str((manifest_providers.get(pname) or {}).get("url") or "").strip()
                    if purl:
                        created = open_cdp_tab(cdp_port, purl)
                        if created:
                            opened_tabs.append({"provider": pname, "url": purl, "tab": created})
            if opened_tabs:
                time.sleep(0.8)
                probe = probe_webui_targets(eff_manifest, cdp_port)
        return {
            "ok": True,
            "already_running": True,
            "mode": probe.get("cdp_mode") or "native_cdp",
            "launched_pid": None,
            "opened_tabs": opened_tabs,
            "existing_browser_untouched": True,
            "extension_dir": str(EXTENSION_DIR),
            "probe": probe,
        }

    norm_mode = str(mode or "side-by-side").strip().lower()
    if probe.get("cdp_mode") == "extension_relay" and not probe.get("cdp_available"):
        return {"ok": False, "mode": "extension_relay", "already_running": True,
                "existing_browser_untouched": True, "error": "Relay authentication failed; configure operator credentials", "probe": probe}
    if norm_mode == "probe":
        return {
            "ok": False,
            "already_running": False,
            "mode": "probe",
            "launched_pid": None,
            "existing_browser_untouched": True,
            "extension_dir": str(EXTENSION_DIR),
            "probe": probe,
            "error": probe.get("error"),
        }

    if norm_mode == "extension-relay":
        relay_env = _cdp_process_env(cdp_port, relay=True)
        if (not _cdp_worker_token(cdp_port) or
                not _CDP_TOKEN_RE.fullmatch(relay_env.get("ORCHESTRA_CDP_BRIDGE_TOKEN", "")) or
                relay_env["ORCHESTRA_CDP_BRIDGE_TOKEN"] == _cdp_worker_token(cdp_port) or
                not re.fullmatch(r"[a-p]{32}", relay_env.get("ORCHESTRA_CDP_EXTENSION_ID", ""))):
            return {"ok": False, "mode": "extension-relay", "existing_browser_untouched": True,
                    "error": "Configure distinct relay credentials and the installed extension ID first", "probe": probe}
        node_bin = shutil.which("node")
        if not node_bin or not RELAY_SCRIPT_PATH.is_file():
            return {
                "ok": False,
                "already_running": False,
                "mode": "extension-relay",
                "existing_browser_untouched": True,
                "error": "Node.js or cdp_extension_relay.cjs unavailable",
                "extension_dir": str(EXTENSION_DIR),
                "probe": probe,
            }
        proc = _spawn_detached([node_bin, str(RELAY_SCRIPT_PATH), "--port", str(cdp_port)], env=relay_env)
        deadline = time.monotonic() + max(1.0, wait_seconds)
        while time.monotonic() < deadline:
            probe = probe_webui_targets(eff_manifest, cdp_port)
            if probe.get("cdp_available"):
                break
            time.sleep(0.25)
        return {
            "ok": bool(probe.get("cdp_available")),
            "already_running": False,
            "mode": "extension_relay",
            "launched_pid": proc.pid,
            "existing_browser_untouched": True,
            "extension_dir": str(EXTENSION_DIR),
            "instructions": (
                f"Load unpacked extension folder '{EXTENSION_DIR}' in chrome://extensions or brave://extensions "
                f"(Developer mode -> Load unpacked) to attach existing browser tabs without closing your browser."
            ),
            "probe": probe,
        }

    if _cdp_worker_token(cdp_port):
        return {"ok": False, "mode": "side-by-side", "existing_browser_untouched": True,
                "error": "Configured authenticated relay port cannot launch native CDP", "probe": probe}
    browser_exe = find_chromium_executable()
    if not browser_exe:
        return {
            "ok": False,
            "already_running": False,
            "mode": "side-by-side",
            "existing_browser_untouched": True,
            "error": "No Chromium-based browser executable (Brave, Chrome, or Edge) found.",
            "probe": probe,
        }

    profile_dir = Path(user_data_dir or DEFAULT_CDP_PROFILE_DIR).resolve()
    profile_dir.mkdir(parents=True, exist_ok=True)
    launch_urls = desired_urls if (auto_open_tab and desired_urls) else ["about:blank"]
    cmd = [
        browser_exe,
        f"--remote-debugging-port={cdp_port}",
        f"--remote-allow-origins=http://127.0.0.1:{cdp_port}",
        f"--user-data-dir={profile_dir}",
        "--no-first-run",
        "--no-default-browser-check",
        *launch_urls,
    ]
    # Native Chromium never receives relay credentials.
    proc = _spawn_detached(cmd, env=_cdp_process_env(-1))
    deadline = time.monotonic() + max(2.0, wait_seconds)
    while time.monotonic() < deadline:
        probe = probe_webui_targets(eff_manifest, cdp_port)
        if probe.get("cdp_available"):
            break
        time.sleep(0.3)

    if probe.get("cdp_available") and auto_open_tab and requested_names:
        matched_names = {m.get("provider") for m in probe.get("matched_providers") or []}
        missing = [n for n in requested_names if n not in matched_names]
        if missing:
            time.sleep(0.7)
            probe = probe_webui_targets(eff_manifest, cdp_port)

    return {
        "ok": bool(probe.get("cdp_available")),
        "already_running": False,
        "mode": "side-by-side",
        "browser_exe": browser_exe,
        "user_data_dir": str(profile_dir),
        "launched_pid": proc.pid,
        "existing_browser_untouched": True,
        "extension_dir": str(EXTENSION_DIR),
        "probe": probe,
        "error": None if probe.get("cdp_available") else (probe.get("error") or f"CDP port {cdp_port} did not become ready"),
    }


def probe_webui_targets(manifest_path: str | Path, cdp_port: int = 9222) -> Dict[str, Any]:
    """Probe whether the local browser CDP port is open and identify matching WebUI tabs."""
    version_info: Dict[str, Any] = {}
    try:
        v_data = _fetch_cdp_json(f"http://127.0.0.1:{cdp_port}/json/version", timeout=1.5)
        if isinstance(v_data, dict):
            version_info = v_data
    except Exception:
        pass
    cdp_mode = "extension_relay" if version_info.get("mode") == "extension_relay" else "native_cdp"
    extension_connected = version_info.get("extension_connected")
    endpoint = f"http://127.0.0.1:{cdp_port}/json/list"
    try:
        if cdp_mode == "extension_relay" and (version_info.get("authentication_required") is not True
                or version_info.get("document_binding") != "cdp_unique_context_v1"
                or not _cdp_worker_token(cdp_port)):
            raise PermissionError("Authenticated relay configuration required")
        if _cdp_worker_token(cdp_port) and cdp_mode != "extension_relay":
            raise PermissionError("Configured relay endpoint did not identify as an authenticated relay")
        tabs = _fetch_cdp_json(endpoint, timeout=3.0)
    except Exception:
        return {
            "cdp_available": False,
            "cdp_mode": cdp_mode,
            "webui_status": WEBUI_STATUS_BROWSER_UNAVAILABLE,
            "port": cdp_port,
            "error": "CDP unavailable or authentication failed",
            "open_tabs": [],
            "matched_providers": [],
        }

    manifest_providers = _load_manifest_providers(manifest_path)

    page_tabs = [t for t in (tabs if isinstance(tabs, list) else []) if t.get("type") == "page"]
    matched_providers = []

    for name, pcfg in manifest_providers.items():
        if not isinstance(pcfg, dict):
            continue
        expected_url = str(pcfg.get("url", "") or "")
        fallback_urls = pcfg.get("fallback_urls") or []
        candidate_urls = [u for u in [expected_url, *fallback_urls] if isinstance(u, str) and u.strip()]
        for t in page_tabs:
            tab_url = str(t.get("url", "") or "")
            matched_url = next(
                (u for u in candidate_urls if tab_url == u or tab_url.startswith(u.rstrip("/"))),
                None,
            )
            if matched_url:
                matched_providers.append({
                    "provider": name,
                    "target_url": matched_url,
                    "tab_title": t.get("title", ""),
                    "tab_url": tab_url,
                    "webSocketDebuggerUrl": t.get("webSocketDebuggerUrl"),
                })

    if cdp_mode == "extension_relay" and extension_connected is False:
        wstatus = "EXTENSION_NOT_CONNECTED"
    elif matched_providers:
        wstatus = "READY"
    else:
        wstatus = "TARGET_TAB_NOT_FOUND"

    return {
        "cdp_available": True,
        "webui_status": wstatus,
        "cdp_mode": cdp_mode,
        "browser": version_info.get("Browser"),
        "extension_connected": extension_connected,
        "port": cdp_port,
        "total_page_tabs": len(page_tabs),
        "matched_providers": matched_providers,
        "error": None,
    }


def _safe_catalog_model_id(raw_id: Any) -> Optional[str]:
    cand = str(raw_id or "").strip()
    if not cand or len(cand) > 64 or ".." in cand:
        return None
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.\-/:]{0,63}", cand):
        return None
    return cand


_UI_NOISE_LABELS = frozenset({
    "select a model",
    "choose a model",
    "model selector",
    "new chat",
    "upgrade",
    "upgrade plan",
    "sign in",
    "log in",
    "login",
    "share",
    "settings",
    "help",
    "menu",
    "close",
    "cancel",
    "save",
    "default",
    "effort",
    "more models",
    "thinking level",
    "low",
    "medium",
    "high",
    "chat",
    "cowork",
    "task",
    "everyday help",
    "deeper analysis",
    "code & complex work",
    "adapts to your needs",
    "learn more",
})

_MODEL_FAMILY_TOKENS = (
    "claude",
    "sonnet",
    "opus",
    "haiku",
    "fable",
    "gpt",
    "o1",
    "o3",
    "o4",
    "gemini",
    "hydrogen",
    "neon",
    "carbon",
    "argon",
    "flash",
    "pro",
    "deepseek",
    "reasoner",
    "deepthink",
    "glm",
    "qwen",
    "llama",
    "mistral",
    "sonar",
    "thinking",
    "sol",
    "auto",
)

_TRAILING_BADGE_RE = re.compile(
    r"(?:\s+(?:pro,\s*max,\s*or\s*ultra|leaving\s+on\s+[a-z]+\s+\d+|available\s+until\s+[a-z]+\s+\d+|upgrade|low|medium|high|pro|max|ultra|fast and efficient|balanced depth|extra thorough|for complex work.*|most efficient.*|fastest for.*|for your toughest.*))+$",
    re.IGNORECASE,
)


def _normalize_live_model_candidate(raw_label: Any, prov_id: str) -> Optional[tuple[str, str]]:
    """Normalize live WebUI label (e.g. 'Sonnet 5.5 Medium', 'GPT-6.2', '4 Neon') into (id, display_name)."""
    # Prefer the first meaningful line or split multi-line menu text
    raw_lines = [re.sub(r"\s+", " ", ln).strip() for ln in str(raw_label or "").splitlines() if ln.strip()]
    display = raw_lines[0] if raw_lines else ""
    if not display:
        return None
    # Strip trailing UI effort/tier badges & deprecation notices cleanly
    display = _TRAILING_BADGE_RE.sub("", display).strip(" ·-|\u203a>")
    if len(display) < 2 or len(display) > 64:
        return None
    low = display.lower()
    if low in _UI_NOISE_LABELS or any(bad in low for bad in ("select a model", "choose a model", "sign in", "log in", "upgrade plan", "learn more")):
        return None

    prov_low = str(prov_id or "").strip().lower()
    if prov_low == "claude" and re.match(r"^(sonnet|opus|haiku|fable)\b", low):
        display = f"Claude {display}"
        low = display.lower()
    elif prov_low == "gemini":
        if low in ("hydrogen", "4 hydrogen"):
            return "gemini-4-hydrogen", "Gemini 4 Hydrogen"
        if low in ("neon", "4 neon"):
            return "gemini-4-neon", "Gemini 4 Neon"
        if low in ("carbon", "4 carbon"):
            return "gemini-4-carbon", "Gemini 4 Carbon"
        if low == "auto":
            return "gemini-auto", "Gemini Auto"
        if not low.startswith("gemini") and any(tok in low for tok in ("hydrogen", "neon", "carbon", "flash", "pro")):
            display = f"Gemini {display}"
            low = display.lower()

    direct = _safe_catalog_model_id(display)
    if direct:
        return direct, display

    has_digit = any(ch.isdigit() for ch in display)
    has_family = any(tok in low for tok in _MODEL_FAMILY_TOKENS)
    if not (has_digit or has_family):
        return None

    slug = re.sub(r"[^a-z0-9_.\-/:]+", "-", low)
    slug = re.sub(r"-{2,}", "-", slug).strip("-._/:")
    clean_slug = _safe_catalog_model_id(slug)
    if not clean_slug:
        return None
    return clean_slug, display


_CLI_SECRET_LINE_RE = re.compile(r"(?:key|token|secret|password|cookie|auth)", re.IGNORECASE)
_HERMES_CFG_DIR = Path(os.environ["HERMES_HOME"]) if os.environ.get("HERMES_HOME") else (Path.home() / ".hermes")
_MAX_CLI_PROFILE_BYTES = 512 * 1024


def _resolve_cli_executable(harness_id: str, hcfg: Dict[str, Any]) -> Optional[Path]:
    """Resolve local CLI executable path without invoking a shell."""
    env_vars = {
        "antigravity": "AGY_CLI_PATH",
        "opencode": "OPENCODE_CLI_PATH",
        "hermes": "HERMES_CLI_PATH",
        "dsh": "DSH_HOME",
    }
    env_key = env_vars.get(harness_id, "")
    if env_key and os.environ.get(env_key):
        raw_env = os.path.expandvars(os.environ[env_key].strip().strip('"'))
        p_env = Path(raw_env)
        if p_env.is_dir() and harness_id == "dsh":
            p_env = p_env / "DeepSeek Harness.exe"
        if p_env.is_file():
            return p_env

    raw_exe = str(hcfg.get("executable") or "").strip()
    if raw_exe:
        expanded = Path(os.path.expandvars(raw_exe))
        if expanded.is_file():
            return expanded

    if harness_id == "dsh":
        for cand in (
            Path(os.path.expandvars(r"%LOCALAPPDATA%\Programs\DeepSeek Harness\DeepSeek Harness.exe")),
            Path(r"C:\Program Files\DeepSeek Harness\DeepSeek Harness.exe"),
        ):
            if cand.is_file():
                return cand

    which_names = {"antigravity": "agy", "opencode": "opencode-cli"}
    found = shutil.which(which_names.get(harness_id, harness_id))
    if found:
        p_found = Path(found)
        if p_found.is_file():
            return p_found
    return None


def _discover_live_cli_models(
    harnesses: Dict[str, Any],
    *,
    target_prov: Optional[str] = None,
    timeout: float = 5.0,
) -> Dict[str, Dict[str, Any]]:
    """Probe installed local CLI binaries read-only (`shell=False`) for real model IDs."""
    out: Dict[str, Dict[str, Any]] = {}
    sub_timeout = max(2.0, min(8.0, float(timeout)))

    for hname, hcfg in harnesses.items():
        if not isinstance(hcfg, dict):
            continue
        h_id = str(hname).strip().lower()
        if target_prov and h_id != target_prov:
            continue

        exe_path = _resolve_cli_executable(h_id, hcfg)
        if exe_path is None:
            out[h_id] = {
                "installed": False,
                "status": "not_installed",
                "models": [],
            }
            continue

        models_found: List[Dict[str, str]] = []
        seen_ids: set[str] = set()

        def _push(raw_id: str, display_name: str = "") -> None:
            cid = _safe_catalog_model_id(raw_id)
            if not cid or cid.lower() in seen_ids:
                return
            seen_ids.add(cid.lower())
            models_found.append({"id": cid, "name": (display_name or cid)[:120]})

        try:
            if h_id == "antigravity":
                proc = subprocess.run(
                    [str(exe_path), "models"],
                    capture_output=True,
                    text=True,
                    timeout=sub_timeout,
                    encoding="utf-8",
                    errors="replace",
                    shell=False,
                )
                for ln in (proc.stdout + "\n" + proc.stderr).splitlines():
                    s = ln.strip()
                    if not s or s.lower().startswith(("fetching ", "usage", "warning", "error")):
                        continue
                    parts = s.split("\t", 1) if "\t" in s else s.split(None, 1)
                    mid = parts[0].strip()
                    disp = parts[1].strip() if len(parts) > 1 else mid
                    if _safe_catalog_model_id(mid) and not disp.startswith("("):
                        _push(mid, disp)

            elif h_id == "opencode":
                proc = subprocess.run(
                    [str(exe_path), "models"],
                    capture_output=True,
                    text=True,
                    timeout=sub_timeout,
                    encoding="utf-8",
                    errors="replace",
                    shell=False,
                )
                for ln in proc.stdout.splitlines():
                    mid = ln.strip()
                    if mid.startswith(("opencode/", "google/")):
                        _push(mid, mid)

            elif h_id == "hermes":
                proc_cfg = subprocess.run(
                    [str(exe_path), "config", "get", "model"],
                    capture_output=True,
                    text=True,
                    timeout=sub_timeout,
                    encoding="utf-8",
                    errors="replace",
                    shell=False,
                )
                for ln in proc_cfg.stdout.splitlines():
                    m_def = re.match(r"^\s*default\s*:\s*['\"]?([^'\"\s#]+)['\"]?", ln)
                    if m_def:
                        _push(m_def.group(1), m_def.group(1))

                proc_path = subprocess.run(
                    [str(exe_path), "config", "path"],
                    capture_output=True,
                    text=True,
                    timeout=sub_timeout,
                    encoding="utf-8",
                    errors="replace",
                    shell=False,
                )
                cfg_dirs: List[Path] = []
                for ln in proc_path.stdout.splitlines():
                    cand = Path(ln.strip())
                    try:
                        if cand.is_file() and not cand.is_symlink() and not cand.parent.is_symlink():
                            cfg_dirs.append(cand.parent)
                    except OSError:
                        continue
                if _HERMES_CFG_DIR.is_dir() and not _HERMES_CFG_DIR.is_symlink() and _HERMES_CFG_DIR not in cfg_dirs:
                    cfg_dirs.append(_HERMES_CFG_DIR)
                for h_root in cfg_dirs:
                    prof_dir = h_root / "profiles"
                    if not prof_dir.is_dir() or prof_dir.is_symlink():
                        continue
                    for prof in sorted(prof_dir.iterdir()):
                        if not prof.is_dir() or prof.is_symlink() or prof.name.startswith("."):
                            continue
                        pcfg_file = prof / "config.yaml"
                        try:
                            if not pcfg_file.is_file() or pcfg_file.is_symlink():
                                continue
                            if pcfg_file.stat().st_size > _MAX_CLI_PROFILE_BYTES:
                                continue
                            for line in pcfg_file.read_text(encoding="utf-8", errors="replace").splitlines():
                                st_line = line.strip()
                                if not st_line or st_line.startswith("#") or _CLI_SECRET_LINE_RE.search(st_line):
                                    continue
                                m_pdef = re.match(r"^default\s*:\s*['\"]?([^'\"\s#]+)['\"]?\s*$", st_line)
                                if m_pdef:
                                    _push(m_pdef.group(1), m_pdef.group(1))
                        except Exception:
                            continue

            out[h_id] = {
                "installed": True,
                "status": "ok" if models_found else "empty",
                "executable": str(exe_path),
                "models": models_found,
            }
        except Exception as exc:
            out[h_id] = {
                "installed": True,
                "status": "probe_error",
                "error": f"{type(exc).__name__}",
                "models": models_found,
            }

    return out


def discover_provider_models(
    *,
    include_cli_live: bool = False,
    include_cdp: bool = False,
    cdp_port: int = 9222,
    provider: Optional[str] = None,
    manifest_path: Optional[Path] = None,
    harnesses_path: Optional[Path] = None,
    timeout: float = 6.0,
) -> Dict[str, Any]:
    """Discover up-to-date models across live CLIs, harness configs, WebUI manifests, and optional CDP tabs."""
    if isinstance(cdp_port, bool) or not isinstance(cdp_port, int) or not 1024 <= cdp_port <= 65535 or cdp_port == 9121:
        raise ValueError(f"Disallowed cdp_port: {cdp_port}")

    target_prov = str(provider or "").strip().lower() or None
    synced_at_utc = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    discovered_map: Dict[str, Dict[str, Any]] = {}
    provider_status: Dict[str, Dict[str, Any]] = {}

    def _add_model(
        raw_id: Any,
        *,
        prov_id: str,
        source: str,
        name: Optional[str] = None,
        tier: str = "worker",
        description: str = "",
    ) -> None:
        clean_id = _safe_catalog_model_id(raw_id)
        if not clean_id or not prov_id:
            return
        if target_prov and prov_id.lower() != target_prov:
            return
        key = clean_id.lower()
        prov_low = prov_id.strip().lower()
        is_argon = "argon" in key
        if key not in discovered_map:
            discovered_map[key] = {
                "id": clean_id,
                "name": (name or clean_id)[:120],
                "provider": prov_low,
                "compatible_providers": [prov_low],
                "tier": "reviewer_merge_only" if is_argon else tier,
                "allow_worker": False if is_argon else True,
                "source": source,
                "verified_at_utc": synced_at_utc,
                "description": description[:300],
            }
        else:
            existing = discovered_map[key]
            compat = existing["compatible_providers"]
            if prov_low not in compat:
                compat.append(prov_low)
            priority = {"live_cdp": 6, "live_cli": 5, "cli_config": 4, "manifest": 3, "custom": 2, "catalog": 1}
            if priority.get(source, 0) > priority.get(existing.get("source", ""), 0):
                existing["source"] = source

    # Layer A1: CLI harnesses (live CLI query if requested, else harnesses.json default_model + supported_models ONLY)
    eff_harnesses = Path(harnesses_path) if harnesses_path else DEFAULT_HARNESSES_CONFIG
    if eff_harnesses.is_file():
        try:
            h_doc = json.loads(eff_harnesses.read_text(encoding="utf-8"))
            harnesses = h_doc.get("harnesses", {}) if isinstance(h_doc, dict) else {}
            supported_meta = h_doc.get("supported_models", {}) if isinstance(h_doc, dict) else {}
            live_cli_results = (
                _discover_live_cli_models(harnesses, target_prov=target_prov, timeout=timeout)
                if include_cli_live
                else {}
            )
            for hname, hcfg in harnesses.items():
                if not isinstance(hcfg, dict):
                    continue
                h_id = str(hname).strip().lower()
                if target_prov and h_id != target_prov:
                    continue

                live_res = live_cli_results.get(h_id)
                if live_res is not None:
                    if not live_res.get("installed", True) or live_res.get("status") == "not_installed":
                        provider_status[h_id] = {
                            "source": "live_cli",
                            "status": "not_installed",
                            "installed": False,
                            "model_count": 0,
                        }
                        continue
                    live_items = live_res.get("models") or []
                    if live_items:
                        for lm in live_items:
                            _add_model(
                                lm["id"],
                                prov_id=h_id,
                                source="live_cli",
                                name=lm.get("name") or lm["id"],
                                tier="worker",
                                description=f"Verified live from {h_id} CLI",
                            )
                        provider_status[h_id] = {
                            "source": "live_cli",
                            "status": "ok",
                            "installed": True,
                            "model_count": len(live_items),
                        }
                        continue

                # Config fallback (reads real default_model + supported_models ONLY; ignores policy alias keys)
                seen_for_harness: set[str] = set()

                def _add_harness_model(raw_mid: Any, *, name: Optional[str] = None, tier: str = "worker", description: str = "") -> None:
                    cid = _safe_catalog_model_id(raw_mid)
                    if not cid:
                        return
                    seen_for_harness.add(cid.lower())
                    _add_model(cid, prov_id=h_id, source="cli_config", name=name, tier=tier, description=description)

                if hcfg.get("default_model"):
                    _add_harness_model(hcfg["default_model"], tier="default_worker")
                raw_ui_models = hcfg.get("catalog_models") or hcfg.get("supported_models") or []
                for sm in raw_ui_models:
                    m_info = supported_meta.get(sm, {}) if isinstance(supported_meta, dict) else {}
                    _add_harness_model(
                        sm,
                        name=m_info.get("display_name") or sm,
                        tier=m_info.get("tier") or "worker",
                        description=m_info.get("description") or f"Supported by {h_id} CLI",
                    )

                exe_exists = _resolve_cli_executable(h_id, hcfg) is not None
                if not seen_for_harness and not exe_exists:
                    provider_status[h_id] = {
                        "source": "cli_config",
                        "status": "not_installed",
                        "installed": False,
                        "model_count": 0,
                    }
                else:
                    provider_status[h_id] = {
                        "source": "cli_config",
                        "status": "ok" if seen_for_harness else "empty",
                        "installed": exe_exists,
                        "model_count": len(seen_for_harness),
                    }
        except Exception:
            pass

    # Layer A2: WebUI manifests (built-in browser_targets.example.json + optional user browser_targets.json)
    manifest_paths: List[Path] = (
        [Path(manifest_path)]
        if manifest_path
        else [
            p
            for p in (DEFAULT_MANIFEST, REPO_ROOT / "config" / "browser_targets.json")
            if p.is_file()
        ]
    )
    eff_manifest = manifest_paths[-1] if manifest_paths else DEFAULT_MANIFEST
    for mf_path in manifest_paths:
        manifest_providers = _load_manifest_providers(mf_path)
        for pname, pcfg in manifest_providers.items():
            if not isinstance(pcfg, dict):
                continue
            pid = str(pname).strip().lower()
            if target_prov and pid != target_prov:
                continue
            ms = pcfg.get("model_selection") or {}
            found_for_p: List[str] = []
            if ms.get("default_model"):
                found_for_p.append(str(ms["default_model"]))
            avail = ms.get("available_models")
            if isinstance(avail, dict):
                if pid == "glm" and "glm-5.3-flash" in avail:
                    for key_m, val_m in avail.items():
                        chosen = key_m if str(val_m) == "x-preview-l" and str(key_m).startswith("glm-") else str(val_m or key_m)
                        if chosen and chosen != "x-preview-l" and chosen not in found_for_p:
                            found_for_p.append(chosen)
                else:
                    for canonical_val in avail.values():
                        if canonical_val and str(canonical_val) not in found_for_p:
                            found_for_p.append(str(canonical_val))
            elif isinstance(avail, list):
                for item in avail:
                    if item and str(item) not in found_for_p:
                        found_for_p.append(str(item))
            for mid in found_for_p:
                _add_model(mid, prov_id=pid, source="manifest", tier="brainstorm_webui")
            provider_status[pid] = {
                "source": "manifest",
                "status": "ok" if found_for_p else "manifest_empty",
                "model_count": len(found_for_p),
            }

    # Layer B: Optional read-only Live CDP tab inspection
    cdp_available = False
    if include_cdp:
        node_bin = shutil.which("node")
        if node_bin and MODEL_DISCOVERY_SCRIPT_PATH.is_file():
            cmd = [
                node_bin,
                str(MODEL_DISCOVERY_SCRIPT_PATH),
                "--port",
                str(cdp_port),
                "--manifest",
                str(eff_manifest),
                "--timeout",
                str(int(max(1.0, min(15.0, float(timeout))) * 1000)),
            ]
            if target_prov:
                cmd.extend(["--provider", target_prov])
            try:
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=max(2.0, min(20.0, float(timeout) + 2.0)),
                    shell=False,
                )
                cdp_doc = json.loads((proc.stdout or "").strip() or "{}")
                cdp_available = bool(cdp_doc.get("cdp_available"))
                for pname, pinfo in (cdp_doc.get("providers") or {}).items():
                    if not isinstance(pinfo, dict):
                        continue
                    pid = str(pname).strip().lower()
                    st = str(pinfo.get("status") or "unknown")
                    live_models = pinfo.get("models") or []
                    added_live = 0
                    if st == "ok" and live_models:
                        for lm in live_models:
                            norm = _normalize_live_model_candidate(lm, pid)
                            if not norm:
                                continue
                            norm_id, norm_name = norm
                            _add_model(
                                norm_id,
                                prov_id=pid,
                                source="live_cdp",
                                name=norm_name,
                                tier="brainstorm_webui",
                                description=f"Observed live in open {pid} WebUI tab",
                            )
                            added_live += 1
                    if added_live > 0:
                        provider_status[pid] = {
                            "source": "live_cdp",
                            "status": "live_cdp",
                            "active_model": pinfo.get("active_model"),
                            "model_count": added_live,
                        }
                    else:
                        prev_st = provider_status.get(pid, {})
                        provider_status[pid] = {
                            **prev_st,
                            "cdp_status": st,
                        }
            except Exception as exc:
                provider_status["_cdp"] = {"status": "error", "error": str(exc)}
        else:
            provider_status["_cdp"] = {"status": "node_unavailable"}

    return {
        "ok": True,
        "synced_at_utc": synced_at_utc,
        "include_cli_live": include_cli_live,
        "include_cdp": include_cdp,
        "cdp_available": cdp_available,
        "provider_status": provider_status,
        "discovered_models": list(discovered_map.values()),
    }


class WebUICDPWorker(WorkerAdapter):
    """CDP-powered browser worker with graceful fallback to copy-paste packet workflow."""

    def __init__(
        self,
        cdp_port: int = 9222,
        manifest_path: Optional[Path] = None,
        approve_send: bool = False,
        auto_launch_browser: bool = False,
        auto_open_tab: bool = True,
        provider: Optional[str] = None,
        webui_model: Optional[str] = None,
        deepthink: Optional[bool] = None,
        relay_only: bool = False,
    ):
        self.relay_only = relay_only is True
        self.cdp_port = cdp_port
        self.manifest_path = manifest_path or (
            REPO_ROOT / "config" / "browser_targets.json"
            if (REPO_ROOT / "config" / "browser_targets.json").is_file()
            else DEFAULT_MANIFEST
        )
        self.approve_send = approve_send
        self.auto_launch_browser = auto_launch_browser
        self.auto_open_tab = auto_open_tab
        self.default_provider = provider
        self.default_webui_model = webui_model
        self.default_deepthink = deepthink

    def _probe_targets(self) -> Dict[str, Any]:
        if self.relay_only and not _cdp_worker_token(self.cdp_port):
            return {"cdp_available": False, "cdp_mode": "extension_relay",
                    "error": "Authenticated relay required"}
        return probe_webui_targets(self.manifest_path, self.cdp_port)

    def capabilities(self) -> Dict[str, Any]:
        probe = self._probe_targets()
        return {
            "worker_type": "webui_cdp",
            "cdp_port": self.cdp_port,
            "manifest_path": str(self.manifest_path),
            "approve_send": self.approve_send,
            "relay_only": self.relay_only,
            "auto_launch_browser": self.auto_launch_browser and not self.relay_only,
            "auto_open_tab": self.auto_open_tab,
            "probe": probe,
            "supported_providers": list(PROVIDERS),
            "fallback_mode": "dashboard_copy_paste",
        }

    def cancel(self, attempt_id: str) -> bool:
        # subprocess.run has no owned-process cancellation handle here.
        return False

    def start(
        self,
        job_contract: Any,
        sandbox_dir: str,
        attempt_id: str,
        **kwargs: Any,
    ) -> WorkerResult:
        start_time = time.time()
        sandbox = Path(sandbox_dir).resolve()
        sandbox.mkdir(parents=True, exist_ok=True)

        if hasattr(job_contract, "to_dict"):
            c_dict = job_contract.to_dict()
        elif isinstance(job_contract, dict):
            c_dict = job_contract
        else:
            c_dict = vars(job_contract) if hasattr(job_contract, "__dict__") else {}

        job_id = str(c_dict.get("job_id", kwargs.get("job_id", "webui-job-001")))
        case_id = str(c_dict.get("plan_id", kwargs.get("case_id", "WEBUI-CASE-001")))
        scenario = str(c_dict.get("goal", kwargs.get("scenario", "Conduct independent analysis.")))
        context_id = kwargs.get("context_id", "B")
        role = kwargs.get("role", DEFAULT_ROLES.get(context_id, "Analyst"))
        provider = str(c_dict.get("provider") or kwargs.get("provider") or self.default_provider or "chatgpt").lower()
        # Job text/metadata can narrow, but never grant, the operator's send permission.
        approve = self.approve_send is True and c_dict.get("approve_send", kwargs.get("approve_send", True)) is True
        requested_port = c_dict.get("cdp_port", kwargs.get("cdp_port", self.cdp_port))
        # A dispatched job cannot retarget a worker to a different local service.
        approve = approve and type(requested_port) is int and requested_port == self.cdp_port
        cdp_port = self.cdp_port
        deadline_sec = int(c_dict.get("timeout_seconds", kwargs.get("deadline_seconds", 60)))
        # Fixture mode is a local test harness option, not a contract capability.
        fixture = kwargs.get("fixture", False) is True
        read_only = c_dict.get("read_only", kwargs.get("read_only", False)) is True
        allow_plain_text = c_dict.get("allow_plain_text", kwargs.get("allow_plain_text", read_only)) is True
        auto_launch = self.auto_launch_browser is True and c_dict.get("auto_launch_browser", kwargs.get("auto_launch_browser", True)) is True
        auto_open_tab = self.auto_open_tab is True and c_dict.get("auto_open_tab", kwargs.get("auto_open_tab", True)) is True
        explicit_auto_open = ("auto_open_tab" in c_dict) or ("auto_open_tab" in kwargs)
        raw_prompt_arg = c_dict.get("raw_prompt", kwargs.get("raw_prompt"))
        raw_webui_model = (
            c_dict.get("webui_model")
            or c_dict.get("model")
            or kwargs.get("webui_model")
            or kwargs.get("model")
            or self.default_webui_model
        )
        webui_model = (
            str(raw_webui_model).strip()
            if raw_webui_model is not None and str(raw_webui_model).strip()
            else None
        )
        if "deepthink" in c_dict and c_dict.get("deepthink") is not None:
            deepthink: Optional[bool] = bool(c_dict.get("deepthink"))
        elif "deepthink" in kwargs and kwargs.get("deepthink") is not None:
            deepthink = bool(kwargs.get("deepthink"))
        else:
            deepthink = self.default_deepthink

        packet = make_packet(
            job_id=job_id,
            case_id=case_id,
            context_id=context_id,
            role=role,
            provider=provider,
            scenario=scenario,
            task=c_dict.get("task", DEFAULT_TASKS.get(context_id, "Review scenario")),
            ttl_seconds=max(deadline_sec, 60),
        )
        prompt_text = (
            str(raw_prompt_arg)
            if raw_prompt_arg is not None
            else (scenario if read_only else prompt_for(packet))
        )

        # Write prompt and packet to sandbox
        prompt_file = sandbox / f"prompt_{job_id}_{context_id}.txt"
        packet_file = sandbox / f"packet_{job_id}_{context_id}.json"
        prompt_file.write_text(prompt_text, encoding="utf-8")
        packet_file.write_text(json.dumps(packet, ensure_ascii=False, indent=2), encoding="utf-8")

        log_dir = _resolve_execution_log_dir(sandbox, job_id, kwargs)

        # Check if Node and CDP are available (optionally launching side-by-side CDP browser without closing existing browser)
        node_bin = shutil.which("node")
        dispatch_guard = kwargs.get("dispatch_guard")
        if dispatch_guard is not None:
            dispatch_guard()
        probe = self._probe_targets()
        if (not self.relay_only and approve and auto_launch and not probe.get("cdp_available")
                and not fixture and probe.get("cdp_mode") != "extension_relay" and not _cdp_worker_token(cdp_port)):
            if dispatch_guard is not None:
                dispatch_guard()
            ensure_cdp_browser(
                cdp_port=cdp_port,
                mode="side-by-side",
                provider=provider,
                manifest_path=self.manifest_path,
                auto_open_tab=auto_open_tab,
            )
            probe = probe_webui_targets(self.manifest_path, cdp_port)

        can_attempt_cdp = (
            approve
            and node_bin
            and CDP_SCRIPT_PATH.is_file()
            and self.manifest_path.is_file()
            and (probe.get("cdp_available") or (fixture and not self.relay_only))
            and (not self.relay_only or
                 (probe.get("cdp_mode") == "extension_relay" and bool(_cdp_worker_token(cdp_port))))
        )

        if not can_attempt_cdp:
            # Automatic fallback to manual packet workflow
            duration_ms = int((time.time() - start_time) * 1000)
            reason = "CDP not approved" if not approve else (
                "Node.js not installed" if not node_bin else (
                    f"CDP port {cdp_port} unavailable" if not probe.get("cdp_available") else "Target tab not found"
                )
            )
            webui_status = (
                WEBUI_STATUS_BROWSER_UNAVAILABLE
                if not probe.get("cdp_available")
                else ("CDP_NOT_APPROVED" if not approve else WEBUI_STATUS_BROWSER_UNAVAILABLE)
            )
            log_path = _append_execution_log(
                log_dir,
                {
                    "timestamp": dt.datetime.now(dt.timezone.utc).isoformat(),
                    "job_id": job_id,
                    "attempt_id": attempt_id,
                    "worker_type": "webui_cdp",
                    "provider": provider,
                    "cdp_port": cdp_port,
                    "model_requested": webui_model,
                    "deepthink_requested": deepthink,
                    "model_selection_verified": False,
                    "status": STATUS_AWAITING_WEBUI_PACKET,
                    "webui_status": webui_status,
                    "exit_code": 0,
                    "duration_ms": duration_ms,
                    "reason": reason,
                    "fallback": "dashboard_copy_paste",
                },
            )
            return WorkerResult(
                job_id=job_id,
                attempt_id=attempt_id,
                worker_type="webui_cdp",
                status=STATUS_AWAITING_WEBUI_PACKET,
                changed_files=[packet_file.name, prompt_file.name],
                stdout=prompt_text,
                exit_code=0,
                duration_ms=duration_ms,
                metadata={
                    "provider": provider,
                    "model_requested": webui_model,
                    "model_selection_verified": False,
                    "deepthink_requested": deepthink,
                    "webui_status": webui_status,
                    "fallback": "dashboard_copy_paste",
                    "reason": reason,
                    "probe": probe,
                    "packet": packet,
                    "execution_log_path": log_path,
                },
            )

        # Execute Node CDP script
        cdp_deadline = max(5, min(300, deadline_sec))
        cmd = [
            node_bin,
            str(CDP_SCRIPT_PATH),
            "--approve-send",
            "--role", context_id,
            "--provider", provider,
            "--manifest", str(self.manifest_path),
            "--cdp-port", str(cdp_port),
            "--deadline-seconds", str(cdp_deadline),
            "--prompt-file", str(prompt_file),
            "--job", job_id,
        ]
        if webui_model:
            cmd.extend(["--model", webui_model])
        if deepthink is True:
            cmd.append("--deepthink")
        elif deepthink is False:
            cmd.append("--no-deepthink")
        if allow_plain_text:
            cmd.append("--allow-plain-text")
        if auto_open_tab and (not fixture or explicit_auto_open):
            cmd.append("--auto-open-tab")
        if fixture:
            cmd.append("--fixture")
        if self.relay_only:
            cmd.append("--require-relay")

        if dispatch_guard is not None:
            dispatch_guard()
        try:
            dispatch_scope = kwargs.get("dispatch_scope")
            if dispatch_scope is not None:
                running_guard = kwargs.get("running_guard")
                if running_guard is None:
                    raise PermissionError("Missing running authorization guard")
                res = run_owned_worker(cmd, cwd=str(REPO_ROOT), env=_cdp_process_env(cdp_port),
                    timeout=cdp_deadline + 10, dispatch_scope=dispatch_scope, running_guard=running_guard)
            else:
                res = subprocess.run(
                    cmd, capture_output=True, text=True, stdin=subprocess.DEVNULL,
                    env=_cdp_process_env(cdp_port), timeout=cdp_deadline + 10,
                )
            duration_ms = int((time.time() - start_time) * 1000)

            if res.returncode == 0:
                raw_out = res.stdout.strip()
                parsed_out = json.loads(raw_out) if raw_out else {}
                captured_reply = parsed_out.get("reply")
                raw_text = str(parsed_out.get("raw_text") or "").strip()
                selected_model = parsed_out.get("selected_model")
                model_provider_id = parsed_out.get("model_provider_id")
                model_selection_verified = bool(parsed_out.get("model_selection_verified", False))
                model_transition_history = parsed_out.get("model_transition_history") or []
                deepthink_enabled = parsed_out.get("deepthink_enabled")
                thinking_text = parsed_out.get("thinking_text")
                model_resolved = selected_model or model_provider_id or webui_model

                if isinstance(captured_reply, dict) and captured_reply:
                    validation = verify_and_import_response(packet, captured_reply)
                    if validation.get("valid"):
                        response_text = raw_text or str(captured_reply.get("finding", "")).strip()
                        log_path = _append_execution_log(
                            log_dir,
                            {
                                "timestamp": dt.datetime.now(dt.timezone.utc).isoformat(),
                                "job_id": job_id,
                                "attempt_id": attempt_id,
                                "worker_type": "webui_cdp",
                                "provider": provider,
                                "cdp_port": cdp_port,
                                "model_requested": webui_model,
                                "model_resolved": model_resolved,
                                "model_provider_id": model_provider_id,
                                "model_selection_verified": model_selection_verified,
                                "model_transition_history": model_transition_history,
                                "deepthink_enabled": deepthink_enabled,
                                "thinking_preview": thinking_text[:500] if thinking_text else None,
                                "status": STATUS_COMPLETED,
                                "webui_status": WEBUI_STATUS_COMPLETED,
                                "exit_code": 0,
                                "duration_ms": duration_ms,
                                "response_preview": response_text[:200],
                            },
                        )
                        meta_pkt: Dict[str, Any] = {
                            "provider": provider,
                            "webui_status": WEBUI_STATUS_COMPLETED,
                            "response_text": response_text,
                            "model_requested": webui_model,
                            "model_resolved": model_resolved,
                            "model_provider_id": model_provider_id,
                            "model_selection_verified": model_selection_verified,
                            "model_transition_history": model_transition_history,
                            "deepthink_enabled": deepthink_enabled,
                            "cdp_result": parsed_out,
                            "validation": validation,
                            "execution_log_path": log_path,
                        }
                        if thinking_text:
                            meta_pkt["thinking_text"] = thinking_text
                        return WorkerResult(
                            job_id=job_id,
                            attempt_id=attempt_id,
                            worker_type="webui_cdp",
                            status=STATUS_COMPLETED,
                            changed_files=[packet_file.name, prompt_file.name],
                            stdout=json.dumps(captured_reply, ensure_ascii=False),
                            exit_code=0,
                            duration_ms=duration_ms,
                            metadata=meta_pkt,
                        )

                if allow_plain_text and raw_text:
                    log_path = _append_execution_log(
                        log_dir,
                        {
                            "timestamp": dt.datetime.now(dt.timezone.utc).isoformat(),
                            "job_id": job_id,
                            "attempt_id": attempt_id,
                            "worker_type": "webui_cdp",
                            "provider": provider,
                            "cdp_port": cdp_port,
                            "model_requested": webui_model,
                            "model_resolved": model_resolved,
                            "model_provider_id": model_provider_id,
                            "model_selection_verified": model_selection_verified,
                            "model_transition_history": model_transition_history,
                            "deepthink_enabled": deepthink_enabled,
                            "thinking_preview": thinking_text[:500] if thinking_text else None,
                            "status": STATUS_COMPLETED,
                            "webui_status": WEBUI_STATUS_COMPLETED,
                            "exit_code": 0,
                            "duration_ms": duration_ms,
                            "response_preview": raw_text[:200],
                        },
                    )
                    meta_plain: Dict[str, Any] = {
                        "provider": provider,
                        "webui_status": WEBUI_STATUS_COMPLETED,
                        "response_text": raw_text,
                        "model_requested": webui_model,
                        "model_resolved": model_resolved,
                        "model_provider_id": model_provider_id,
                        "model_selection_verified": model_selection_verified,
                        "model_transition_history": model_transition_history,
                        "deepthink_enabled": deepthink_enabled,
                        "cdp_result": parsed_out,
                        "execution_log_path": log_path,
                    }
                    if thinking_text:
                        meta_plain["thinking_text"] = thinking_text
                    return WorkerResult(
                        job_id=job_id,
                        attempt_id=attempt_id,
                        worker_type="webui_cdp",
                        status=STATUS_COMPLETED,
                        changed_files=[packet_file.name, prompt_file.name],
                        stdout=raw_text,
                        exit_code=0,
                        duration_ms=duration_ms,
                        metadata=meta_plain,
                    )

            stderr_text = res.stderr or "CDP bridge returned non-zero code."
            webui_status = _classify_cdp_error(stderr_text, res.returncode)
            err_out: Dict[str, Any] = {}
            raw_err_out = (res.stdout or "").strip()
            if raw_err_out:
                try:
                    parsed_err = json.loads(raw_err_out)
                    if isinstance(parsed_err, dict):
                        err_out = parsed_err
                except Exception:
                    err_out = {}
            err_selected_model = err_out.get("selected_model")
            err_provider_id = err_out.get("model_provider_id")
            err_selection_verified = bool(err_out.get("model_selection_verified", False))
            err_transition_history = err_out.get("model_transition_history") or []
            err_deepthink_enabled = err_out.get("deepthink_enabled")
            err_model_resolved = err_selected_model or err_provider_id or None

            log_path = _append_execution_log(
                log_dir,
                {
                    "timestamp": dt.datetime.now(dt.timezone.utc).isoformat(),
                    "job_id": job_id,
                    "attempt_id": attempt_id,
                    "worker_type": "webui_cdp",
                    "provider": provider,
                    "cdp_port": cdp_port,
                    "model_requested": webui_model,
                    "model_resolved": err_model_resolved,
                    "model_provider_id": err_provider_id,
                    "model_selection_verified": err_selection_verified,
                    "model_transition_history": err_transition_history,
                    "deepthink_requested": deepthink,
                    "deepthink_enabled": err_deepthink_enabled,
                    "status": STATUS_AWAITING_WEBUI_PACKET,
                    "webui_status": webui_status,
                    "exit_code": res.returncode,
                    "duration_ms": duration_ms,
                    "stderr_preview": stderr_text[:300],
                    "fallback": "dashboard_copy_paste",
                },
            )
            # In case of CDP failure (e.g., auth wall, selector changed, timeout)
            # automatically fallback to copy-paste packet workflow without failing the entire orchestra pipeline!
            return WorkerResult(
                job_id=job_id,
                attempt_id=attempt_id,
                worker_type="webui_cdp",
                status=STATUS_AWAITING_WEBUI_PACKET,
                changed_files=[packet_file.name, prompt_file.name],
                stdout=prompt_text,
                stderr=stderr_text,
                exit_code=res.returncode,
                duration_ms=duration_ms,
                metadata={
                    "provider": provider,
                    "model_requested": webui_model,
                    "model_resolved": err_model_resolved,
                    "model_provider_id": err_provider_id,
                    "model_selection_verified": err_selection_verified,
                    "model_transition_history": err_transition_history,
                    "deepthink_requested": deepthink,
                    "deepthink_enabled": err_deepthink_enabled,
                    "webui_status": webui_status,
                    "fallback": "dashboard_copy_paste",
                    "reason": f"CDP bridge status={webui_status}; operator manual relay active.",
                    "cdp_stderr": stderr_text[:300],
                    "packet": packet,
                    "execution_log_path": log_path,
                },
            )
        except (PermissionError, CleanupUnverified):
            # A revoked job must not become a manual packet fallback.
            raise
        except subprocess.TimeoutExpired as e:
            duration_ms = int((time.time() - start_time) * 1000)
            log_path = _append_execution_log(
                log_dir,
                {
                    "timestamp": dt.datetime.now(dt.timezone.utc).isoformat(),
                    "job_id": job_id,
                    "attempt_id": attempt_id,
                    "worker_type": "webui_cdp",
                    "provider": provider,
                    "cdp_port": cdp_port,
                    "model_requested": webui_model,
                    "deepthink_requested": deepthink,
                    "model_selection_verified": False,
                    "status": STATUS_AWAITING_WEBUI_PACKET,
                    "webui_status": WEBUI_STATUS_RESPONSE_TIMEOUT,
                    "exit_code": 124,
                    "duration_ms": duration_ms,
                    "reason": f"CDP bridge timed out: {e}",
                    "fallback": "dashboard_copy_paste",
                },
            )
            return WorkerResult(
                job_id=job_id,
                attempt_id=attempt_id,
                worker_type="webui_cdp",
                status=STATUS_AWAITING_WEBUI_PACKET,
                changed_files=[packet_file.name, prompt_file.name],
                stdout=prompt_text,
                stderr=f"CDP response timeout: {e}",
                exit_code=124,
                duration_ms=duration_ms,
                metadata={
                    "provider": provider,
                    "model_requested": webui_model,
                    "model_selection_verified": False,
                    "deepthink_requested": deepthink,
                    "webui_status": WEBUI_STATUS_RESPONSE_TIMEOUT,
                    "fallback": "dashboard_copy_paste",
                    "reason": f"CDP response timeout: {e}",
                    "packet": packet,
                    "execution_log_path": log_path,
                },
            )
        except Exception as e:
            duration_ms = int((time.time() - start_time) * 1000)
            webui_status = _classify_cdp_error(str(e), None)
            log_path = _append_execution_log(
                log_dir,
                {
                    "timestamp": dt.datetime.now(dt.timezone.utc).isoformat(),
                    "job_id": job_id,
                    "attempt_id": attempt_id,
                    "worker_type": "webui_cdp",
                    "provider": provider,
                    "cdp_port": cdp_port,
                    "model_requested": webui_model,
                    "deepthink_requested": deepthink,
                    "model_selection_verified": False,
                    "status": STATUS_AWAITING_WEBUI_PACKET,
                    "webui_status": webui_status,
                    "exit_code": 1,
                    "duration_ms": duration_ms,
                    "reason": f"CDP exception: {e}",
                    "fallback": "dashboard_copy_paste",
                },
            )
            return WorkerResult(
                job_id=job_id,
                attempt_id=attempt_id,
                worker_type="webui_cdp",
                status=STATUS_AWAITING_WEBUI_PACKET,
                changed_files=[packet_file.name, prompt_file.name],
                stdout=prompt_text,
                stderr=f"CDP execution error: {e}",
                exit_code=1,
                duration_ms=duration_ms,
                metadata={
                    "provider": provider,
                    "model_requested": webui_model,
                    "model_selection_verified": False,
                    "deepthink_requested": deepthink,
                    "webui_status": webui_status,
                    "fallback": "dashboard_copy_paste",
                    "reason": f"CDP exception: {e}",
                    "packet": packet,
                    "execution_log_path": log_path,
                },
            )
