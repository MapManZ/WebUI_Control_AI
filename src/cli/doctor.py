"""Preflight environment, runtime, CLI harness, and target diagnostics."""

from __future__ import annotations

import concurrent.futures
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

MIN_PYTHON_VERSION = (3, 14)
_PYTHON_VERSION_RE = re.compile(r"Python\s+(\d+)\.(\d+)(?:\.(\d+))?", re.IGNORECASE)


_FILE_ATTRIBUTE_REPARSE_POINT = 0x400


def _is_reparse_or_link(path: Path, *, stop_at: Optional[Path] = None) -> bool:
    """Return True if path or any existing ancestor component is a symlink or NTFS junction."""
    stop_str = str(stop_at) if stop_at is not None else None
    cur = path
    while True:
        if cur != cur.parent:
            try:
                st = os.lstat(cur)
                if stat.S_ISLNK(st.st_mode):
                    return True
                if getattr(st, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT:
                    return True
            except OSError:
                pass
            try:
                if os.path.isjunction(cur):
                    return True
            except Exception:
                pass
        if stop_str is not None and str(cur) == stop_str:
            break
        if cur == cur.parent:
            break
        cur = cur.parent
    return False


def _probe_temp_dir(path_str: Optional[str]) -> Tuple[bool, Optional[str]]:
    """Verify that a candidate temp directory exists and supports creating/removing temp dirs and files."""
    if not path_str or not str(path_str).strip():
        return False, "Temp path is empty or unset"
    candidate = Path(str(path_str).strip())
    try:
        if _is_reparse_or_link(candidate):
            return False, f"Temp directory is a symlink/junction: {candidate}"
        if not candidate.exists() or not candidate.is_dir():
            return False, f"Temp directory does not exist: {candidate}"
        with tempfile.TemporaryDirectory(dir=str(candidate), prefix="agy_tmp_probe_") as td:
            probe_file = Path(td) / "probe.txt"
            probe_file.write_text("ok", encoding="utf-8")
            if probe_file.read_text(encoding="utf-8") != "ok":
                return False, f"Temp probe readback failed in {candidate}"
        return True, None
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"


def ensure_healthy_tempdir(
    repo_root: Optional[Path | str] = None,
    *,
    apply_env: bool = True,
) -> Dict[str, Any]:
    """Probe system TMPDIR/TEMP/TMP writeability and fall back to <repo>/.runtime/tmp when unusable."""
    root_raw = Path(__file__).parent.parent.parent if repo_root is None else Path(repo_root)
    runtime_raw = root_raw / ".runtime"
    fallback_raw = runtime_raw / "tmp"
    root_path = root_raw.resolve()
    fallback_dir = fallback_raw.resolve() if not _is_reparse_or_link(fallback_raw, stop_at=root_raw) else fallback_raw
    fallback_create_error: Optional[str] = None
    try:
        if _is_reparse_or_link(fallback_raw):
            fallback_create_error = f"Fallback temp directory is a symlink/junction: {fallback_raw}"
        else:
            fallback_raw.mkdir(parents=True, exist_ok=True)
            if _is_reparse_or_link(fallback_raw):
                fallback_create_error = f"Fallback temp directory resolved through symlink/junction: {fallback_raw}"
            else:
                resolved_fb = fallback_raw.resolve()
                expected_fb = root_path / ".runtime" / "tmp"
                if resolved_fb != expected_fb:
                    fallback_create_error = (
                        f"Fallback temp directory resolved unexpectedly: {resolved_fb} != {expected_fb}"
                    )
                else:
                    fallback_dir = resolved_fb
    except Exception as exc:
        fallback_create_error = f"{type(exc).__name__}: {exc}"

    env_tmpdir = os.environ.get("TMPDIR")
    env_temp = os.environ.get("TEMP")
    env_tmp = os.environ.get("TMP")
    candidates: List[Tuple[str, str]] = []
    seen_cands: set[str] = set()
    for label, val in (("TMPDIR", env_tmpdir), ("TEMP", env_temp), ("TMP", env_tmp)):
        if val is not None and val not in seen_cands:
            candidates.append((label, val))
            seen_cands.add(val)
        elif val is not None:
            candidates.append((label, val))
    if not candidates:
        candidates.append(("tempfile", tempfile.gettempdir()))

    sys_ok = True
    sys_errors: List[str] = []
    for label, cand in candidates:
        ok_c, err_c = _probe_temp_dir(cand)
        if not ok_c:
            sys_ok = False
            sys_errors.append(f"{label}={cand!r}: {err_c}")

    if fallback_create_error:
        fb_ok, fb_err = False, fallback_create_error
    else:
        fb_ok, fb_err = _probe_temp_dir(str(fallback_dir))

    sys_temp_val = env_tmpdir or env_temp or env_tmp or tempfile.gettempdir()
    sys_err_msg = "; ".join(sys_errors) if sys_errors else None

    if sys_ok:
        return {
            "ok": True,
            "system_temp": sys_temp_val,
            "system_temp_ok": True,
            "system_temp_error": None,
            "fallback_dir": str(fallback_dir),
            "fallback_ok": fb_ok,
            "fallback_used": False,
            "effective_temp": sys_temp_val,
            "error": None,
        }

    if fb_ok:
        effective = str(fallback_dir)
        if apply_env:
            os.environ["TMPDIR"] = effective
            os.environ["TEMP"] = effective
            os.environ["TMP"] = effective
            tempfile.tempdir = effective
        return {
            "ok": True,
            "system_temp": sys_temp_val,
            "system_temp_ok": False,
            "system_temp_error": sys_err_msg,
            "fallback_dir": effective,
            "fallback_ok": True,
            "fallback_used": True,
            "effective_temp": effective,
            "error": None,
        }

    return {
        "ok": False,
        "system_temp": sys_temp_val,
        "system_temp_ok": False,
        "system_temp_error": sys_err_msg,
        "fallback_dir": str(fallback_dir),
        "fallback_ok": False,
        "fallback_used": False,
        "effective_temp": sys_temp_val,
        "error": f"System temp failed ({sys_err_msg}); repo fallback failed ({fb_err})",
    }


def _run_cmd(cmd: List[str] | str, timeout: int = 10) -> Tuple[bool, str]:
    """Execute command safely and capture output without shell=True."""
    try:
        if isinstance(cmd, str):
            argv = shlex.split(cmd, posix=False)
        else:
            argv = list(cmd)
        if argv and argv[0].lower().endswith((".cmd", ".bat")):
            argv = ["cmd.exe", "/d", "/s", "/c", *argv]
        res = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            shell=False,
            timeout=timeout,
        )
        out = (res.stdout or res.stderr or "").strip()
        return res.returncode == 0, out
    except Exception as e:
        return False, str(e)


def parse_python_version_string(version_text: Optional[str]) -> Optional[Tuple[int, int, int]]:
    """Parse major/minor/micro from ``python --version`` output."""
    if not version_text:
        return None
    m = _PYTHON_VERSION_RE.search(version_text)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))


def _probe_python_executable(candidate: str) -> Optional[Tuple[str, Tuple[int, int, int]]]:
    """Verify that *candidate* resolves to a runnable Python interpreter >= 3.14."""
    try:
        resolved = shutil.which(candidate) if not Path(candidate).is_file() else str(Path(candidate).resolve())
        if not resolved or not Path(resolved).is_file():
            return None
        ok, out = _run_cmd([resolved, "--version"], timeout=5)
        if not ok:
            return None
        ver = parse_python_version_string(out)
        if ver and ver >= MIN_PYTHON_VERSION:
            return resolved, ver
    except Exception:
        return None
    return None


def resolve_python314_executable() -> Optional[str]:
    """Explicitly locate a Python >= 3.14 interpreter without altering system PATH."""
    candidates: List[str] = []
    env_override = (os.environ.get("ORCHESTRA_PYTHON") or "").strip()
    if env_override:
        candidates.append(env_override)
    elif sys.version_info >= MIN_PYTHON_VERSION and sys.executable:
        exe_path = Path(sys.executable)
        if exe_path.is_file():
            return str(exe_path.resolve())
    if sys.version_info >= MIN_PYTHON_VERSION and sys.executable:
        candidates.append(sys.executable)
    candidates.extend([
        r"C:\Python314\python.exe",
        r"C:\Python315\python.exe",
    ])
    for cand in candidates:
        probed = _probe_python_executable(cand)
        if probed:
            return probed[0]

    # Query Python Launcher for Windows (`py -3.14`)
    py_launcher = shutil.which("py")
    if py_launcher:
        ok, out = _run_cmd([py_launcher, "-3.14", "-c", "import sys; print(sys.executable)"], timeout=5)
        if ok and out:
            probed = _probe_python_executable(out.splitlines()[0].strip())
            if probed:
                return probed[0]

    which_python = shutil.which("python")
    if which_python:
        probed = _probe_python_executable(which_python)
        if probed:
            return probed[0]
    return None


def ensure_python314_on_process_path() -> Optional[str]:
    """Prepend verified Python >= 3.14 dir to process PATH so child ``python`` calls avoid < 3.14."""
    py314 = resolve_python314_executable()
    if not py314:
        return None
    py_dir = str(Path(py314).resolve().parent)
    scripts_dir = str(Path(py314).resolve().parent / "Scripts")
    current_path = os.environ.get("PATH", "")
    parts = [p for p in current_path.split(os.pathsep) if p]
    norm_head = os.path.normcase(parts[0]) if parts else ""
    if norm_head != os.path.normcase(py_dir):
        prefix = [py_dir]
        if Path(scripts_dir).is_dir():
            prefix.append(scripts_dir)
        filtered = [p for p in parts if os.path.normcase(p) not in {os.path.normcase(x) for x in prefix}]
        os.environ["PATH"] = os.pathsep.join(prefix + filtered)
    os.environ["ORCHESTRA_PYTHON"] = py314
    return py314


def check_runtime(cmd_name: str, version_flag: str = "--version") -> Dict[str, Any]:
    """Check availability of a system CLI runtime."""
    which_path = shutil.which(cmd_name)
    if cmd_name == "python":
        py314 = resolve_python314_executable()
        if not which_path and py314:
            which_path = py314
    if not which_path:
        return {
            "ok": False,
            "command": cmd_name,
            "path": None,
            "version": None,
            "error": "Executable not found in PATH",
        }

    probe_target = which_path if cmd_name == "python" else cmd_name
    ok, out = _run_cmd([probe_target, version_flag])
    first_line = out.splitlines()[0] if out else ""
    result: Dict[str, Any] = {
        "ok": ok,
        "command": cmd_name,
        "path": which_path,
        "version": first_line if ok else None,
        "error": None if ok else out,
    }
    if cmd_name == "python" and ok:
        parsed_ver = parse_python_version_string(first_line)
        result["executable"] = which_path
        result["parsed_version"] = ".".join(str(x) for x in parsed_ver) if parsed_ver else None
        if parsed_ver and parsed_ver < MIN_PYTHON_VERSION:
            result["ok"] = False
            result["error"] = (
                f"Python >= 3.14 required; PATH resolved '{which_path}' ({first_line})"
            )
    return result


def run_doctor(repo_root: Optional[Path | str] = None) -> Dict[str, Any]:
    """Execute comprehensive preflight diagnostics across runtimes, harnesses, and boundaries."""
    if repo_root is None:
        root_path = Path(__file__).resolve().parent.parent.parent
    else:
        root_path = Path(repo_root).resolve()

    # 0. Ensure Python >= 3.14 on process PATH and verify Temp Directory Health
    py314_resolved = ensure_python314_on_process_path()
    temp_directory = ensure_healthy_tempdir(root_path, apply_env=True)

    # 1. Probing Runtimes & CLI Harnesses concurrently
    runtime_names = ["python", "node", "bun", "git", "moli", "uv"]

    # 2. Probing CLI Harnesses config
    harnesses_config_path = root_path / "config" / "harnesses.json"
    cli_harnesses: Dict[str, Any] = {}
    harness_configs = {}
    if harnesses_config_path.exists():
        try:
            with open(harnesses_config_path, "r", encoding="utf-8") as f:
                harness_configs = json.load(f).get("harnesses", {})
        except Exception as e:
            harness_configs = {}

    # Define harness definitions with portable fallbacks
    dsh_candidates = [
        os.path.join(os.environ.get("DSH_HOME", ""), "DeepSeek Harness.exe") if os.environ.get("DSH_HOME") else "",
        r"%LOCALAPPDATA%\Programs\DeepSeek Harness\DeepSeek Harness.exe",
        r"%PROGRAMFILES%\DeepSeek Harness\DeepSeek Harness.exe",
        r"O:\DSHarness\DeepSeek Harness\DeepSeek Harness.exe",
    ]
    dsh_default_exe = next(
        (os.path.expandvars(p) for p in dsh_candidates if p and Path(os.path.expandvars(p)).exists()),
        r"%LOCALAPPDATA%\Programs\DeepSeek Harness\DeepSeek Harness.exe",
    )

    harness_specs = {
        "antigravity": {
            "exe": r"%LOCALAPPDATA%\agy\bin\agy.exe",
            "wrapper": str(root_path / "bin" / "agy-cli.cmd"),
            "version_args": ["--version"],
            "optional": False,
        },
        "opencode": {
            "exe": r"%LOCALAPPDATA%\Programs\ai.opencode.desktop\resources\opencode-cli.exe",
            "wrapper": str(root_path / "bin" / "opencode-cli.cmd"),
            "version_args": ["--version"],
            "optional": False,
        },
        "hermes": {
            "exe": r"%LOCALAPPDATA%\hermes\bin\hermes.exe",
            "wrapper": str(root_path / "bin" / "hermes-cli.cmd"),
            "version_args": ["--version"],
            "optional": False,
        },
        "dsh": {
            "exe": dsh_default_exe,
            "wrapper": str(root_path / "bin" / "dsh-cli.cmd"),
            "version_args": ["--version"],
            "optional": False,
        },
        "codex": {
            "exe": "codex",
            "wrapper": str(root_path / "bin" / "codex-cli.cmd"),
            "version_args": ["--version"],
            "optional": True,
        },
    }

    # Merge config if present
    for key, spec in harness_configs.items():
        if key in harness_specs:
            if "executable" in spec:
                expanded_cfg_exe = os.path.expandvars(str(spec["executable"]))
                if Path(expanded_cfg_exe).exists() or shutil.which(expanded_cfg_exe) or key != "dsh":
                    harness_specs[key]["exe"] = expanded_cfg_exe
            if "wrapper" in spec:
                harness_specs[key]["wrapper"] = str(root_path / spec["wrapper"])
            if "optional" in spec:
                harness_specs[key]["optional"] = spec["optional"]

    def _probe_cli_harness(name: str, spec: Dict[str, Any]) -> Dict[str, Any]:
        expanded_exe = os.path.expandvars(str(spec["exe"]))
        exe_path = Path(expanded_exe)
        wrapper_path = Path(spec["wrapper"])
        optional = spec.get("optional", False)

        wrapper_exists = wrapper_path.exists()
        exe_exists = exe_path.exists() or bool(shutil.which(expanded_exe)) or wrapper_exists

        version_str = None
        probe_ok = False
        error_msg = None

        if wrapper_exists:
            # Test wrapper first
            cmd = ["cmd.exe", "/d", "/s", "/c", str(wrapper_path), "--version"]
            ok, out = _run_cmd(cmd, timeout=10)
            if ok and out:
                probe_ok = True
                version_str = out.splitlines()[0]
            else:
                error_msg = out or "Wrapper execution failed"
        elif exe_exists:
            cmd = [str(exe_path), "--version"]
            ok, out = _run_cmd(cmd, timeout=10)
            if ok and out:
                probe_ok = True
                version_str = out.splitlines()[0]
            else:
                error_msg = out or "Executable execution failed"
        else:
            if not optional:
                error_msg = f"Neither executable nor wrapper found for {name}"

        return {
            "ok": probe_ok if not optional else (probe_ok or not exe_exists),
            "available": probe_ok,
            "executable": str(exe_path),
            "executable_exists": exe_exists,
            "wrapper": str(wrapper_path),
            "wrapper_exists": wrapper_exists,
            "version": version_str,
            "optional": optional,
            "error": error_msg if not optional else None,
        }

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as executor:
        runtime_futures = {name: executor.submit(check_runtime, name) for name in runtime_names}
        harness_futures = {
            name: executor.submit(_probe_cli_harness, name, spec)
            for name, spec in harness_specs.items()
        }
        runtimes = {name: runtime_futures[name].result() for name in runtime_names}
        cli_harnesses = {name: harness_futures[name].result() for name in harness_specs}

    # Verify active Python process is at least 3.14 (detect mismatch if launched via 3.13)
    py_ver = sys.version_info
    runtimes["python"]["active_process_version"] = f"{py_ver.major}.{py_ver.minor}.{py_ver.micro}"
    runtimes["python"]["resolved_python314"] = py314_resolved
    if py_ver < MIN_PYTHON_VERSION:
        runtimes["python"]["ok"] = False
        hint = f" (expected {py314_resolved})" if py314_resolved else ""
        runtimes["python"]["error"] = (
            f"Python >= 3.14 required; active process is {py_ver.major}.{py_ver.minor}.{py_ver.micro}{hint}"
        )

    # 3. Checking WebUI targets config
    browser_cfg_path = root_path / "config" / "browser_targets.example.json"
    webui_targets: Dict[str, Any] = {}
    expected_providers = ["chatgpt", "claude", "gemini", "glm", "deepseek"]

    if browser_cfg_path.exists():
        try:
            with open(browser_cfg_path, "r", encoding="utf-8") as f:
                b_cfg = json.load(f).get("providers", {})
            for p in expected_providers:
                if p in b_cfg:
                    item = b_cfg[p]
                    has_url = bool(item.get("url"))
                    has_selectors = bool(item.get("selectors", {}).get("input"))
                    webui_targets[p] = {
                        "ok": has_url and has_selectors,
                        "url": item.get("url"),
                        "delivery_modes": item.get("delivery_modes", []),
                    }
                else:
                    webui_targets[p] = {
                        "ok": False,
                        "url": None,
                        "error": f"Provider '{p}' missing from config",
                    }
        except Exception as e:
            for p in expected_providers:
                webui_targets[p] = {"ok": False, "error": str(e)}
    else:
        for p in expected_providers:
            webui_targets[p] = {
                "ok": False,
                "error": f"Config not found at {browser_cfg_path}",
            }

    # 4. Checking Protected REA Project Root
    rea_root_path = Path(r"O:\AI_Workspace\REA Project\OpenCodeREA\SummoningRemake")
    rea_exists = rea_root_path.exists()
    protected_rea_root = {
        "path": str(rea_root_path),
        "exists": rea_exists,
        "status": "PROTECTED_READ_ONLY" if rea_exists else "MISSING",
        "serena_mcp_port": 9121,
    }

    # Overall OK calculation
    runtimes_ok = all(r["ok"] for r in runtimes.values())
    harnesses_ok = all(
        h["ok"] for k, h in cli_harnesses.items() if not h.get("optional", False)
    )
    webuis_ok = all(w["ok"] for w in webui_targets.values())
    boundary_ok = rea_exists
    temp_ok = bool(temp_directory.get("ok"))

    overall_ok = runtimes_ok and harnesses_ok and webuis_ok and boundary_ok and temp_ok

    return {
        "ok": overall_ok,
        "runtimes": runtimes,
        "cli_harnesses": cli_harnesses,
        "webui_targets": webui_targets,
        "protected_rea_root": protected_rea_root,
        "temp_directory": temp_directory,
    }


def print_doctor_report(report: Dict[str, Any]) -> None:
    """Print clean ASCII diagnostic report to console."""
    print("=" * 70)
    print(" WEBUI CONTROL AI - PREFLIGHT DOCTOR REPORT")
    print("=" * 70)

    print("\n[1] System Runtimes:")
    for name, r in report["runtimes"].items():
        status = "[PASS]" if r["ok"] else "[FAIL]"
        ver = f"({r['version']})" if r.get("version") else ""
        err = f" - Error: {r['error']}" if r.get("error") else ""
        print(f"  {status} {name:<10}: {ver}{err}")

    print("\n[2] CLI Coding Harnesses:")
    for name, h in report["cli_harnesses"].items():
        if h.get("optional"):
            status = "[OPTIONAL]" if not h["available"] else "[PASS]"
        else:
            status = "[PASS]" if h["ok"] else "[FAIL]"
        ver = f"({h['version']})" if h.get("version") else "(not available)"
        print(f"  {status} {name:<12}: {ver}")

    print("\n[3] WebUI Provider Targets (5 Configured):")
    for name, w in report["webui_targets"].items():
        status = "[PASS]" if w["ok"] else "[FAIL]"
        url = w.get("url") or w.get("error", "")
        print(f"  {status} {name:<10}: {url}")

    print("\n[4] Protected Boundary Integrity:")
    rea = report["protected_rea_root"]
    rea_status = "[PASS]" if rea["exists"] else "[FAIL]"
    print(f"  {rea_status} REA Root: {rea['path']} [{rea['status']}]")
    print(f"  [INFO] Serena MCP Port: {rea['serena_mcp_port']} (Preserved)")

    temp_info = report.get("temp_directory")
    if isinstance(temp_info, dict):
        print("\n[5] Temp Directory Health:")
        if not temp_info.get("ok"):
            print(f"  [FAIL] Temp unavailable: {temp_info.get('error')}")
        elif temp_info.get("fallback_used"):
            print(
                f"  [WARN] System TEMP/TMP unusable ({temp_info.get('system_temp_error')}); "
                f"using scoped fallback: {temp_info.get('effective_temp')}"
            )
        else:
            print(f"  [PASS] Temp Directory: {temp_info.get('effective_temp')}")

    print("\n" + "=" * 70)
    if report["ok"]:
        print(" OVERALL STATUS: ALL PREFLIGHT CHECKS PASSED [OK]")
    else:
        print(" OVERALL STATUS: ONE OR MORE CHECKS FAILED [ACTION REQUIRED]")
    print("=" * 70)


def main() -> int:
    """CLI entrypoint for doctor."""
    report = run_doctor()
    print_doctor_report(report)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
