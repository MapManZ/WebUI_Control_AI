"""Persistent SQLite settings store and PathGuard-enforced working directory manager."""
from __future__ import annotations

import copy
import json
import os
import re
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from src.sandbox.path_guard import PathViolation
from src.sandbox.workdir_guard import (
    PROTECTED_ABS_ROOTS,
    PROTECTED_REL_SUBPATHS,
    validate_workdir,
)

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
_CATALOG_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-:]{0,63}$")
ALLOWED_WORKER_MODELS = (
    "gemini-3.8-flash",
    "gemini-4-hydrogen",
    "claude-sonnet-5.5",
)
DEFAULT_POLICY_OVERRIDES: Dict[str, Any] = {
    "default_worker_model": "gemini-3.8-flash",
    "allow_argon_worker_override": False,
    "notes": "",
}

DEFAULT_AGENT_CATALOG: Dict[str, Any] = {
    "roles": [
        {
            "id": "B",
            "name": "Analyst (วิเคราะห์หลักและหาหลักฐาน)",
            "provider": "claude",
            "model": "claude-sonnet-5.5",
            "task": "Analyze the assigned scenario, identify core architecture/code impacts, and state supported findings with concrete evidence.",
            "category": "classic",
        },
        {
            "id": "C",
            "name": "Verifier (ตรวจสอบความถูกต้องและช่องโหว่)",
            "provider": "chatgpt",
            "model": "gemini-4-hydrogen",
            "task": "Verify logic, calculations, evidence gaps, assumptions, and consistency against existing project files.",
            "category": "classic",
        },
        {
            "id": "D",
            "name": "Challenger / Reviewer (หาจุดอ่อนและข้อโต้แย้ง)",
            "provider": "gemini",
            "model": "gemini-4-hydrogen",
            "task": "Challenge contradictions, edge cases, failure modes, and practical usability limitations.",
            "category": "classic",
        },
        {
            "id": "ARCH",
            "name": "System Architect (ออกแบบโครงสร้างต่อยอดงานเดิม)",
            "provider": "claude",
            "model": "claude-sonnet-5.5",
            "task": "Propose a clean, modular architecture that integrates smoothly with existing codebase files without breaking backward compatibility.",
            "category": "brainstorm",
        },
        {
            "id": "UX",
            "name": "UX & Practicality Critic (เน้นใช้งานง่ายสำหรับคน)",
            "provider": "chatgpt",
            "model": "gemini-3.8-flash",
            "task": "Evaluate workflow from a human user's perspective, eliminate unnecessary complexity, and propose practical UI/UX improvements.",
            "category": "brainstorm",
        },
        {
            "id": "IMPL",
            "name": "Implementation Planner (วางแผนแก้โค้ดทีละไฟล์)",
            "provider": "antigravity",
            "model": "gemini-4-hydrogen",
            "task": "Break down the solution into exact file changes, functions, and verification tests.",
            "category": "brainstorm",
        },
    ],
    "providers": [
        {"id": "claude", "name": "Claude (WebUI)", "kind": "webui", "default_model": "claude-sonnet-5.5", "description": "Anthropic Claude WebUI (claude.ai)"},
        {"id": "chatgpt", "name": "ChatGPT (WebUI)", "kind": "webui", "default_model": "gpt-5.4-thinking", "description": "OpenAI ChatGPT WebUI (chatgpt.com)"},
        {"id": "gemini", "name": "Gemini (WebUI)", "kind": "webui", "default_model": "gemini-4-hydrogen", "description": "Google Gemini WebUI (gemini.google.com)"},
        {"id": "deepseek", "name": "DeepSeek (WebUI)", "kind": "webui", "default_model": "deepseek-r1", "description": "DeepSeek WebUI (chat.deepseek.com)"},
        {"id": "glm", "name": "GLM (WebUI)", "kind": "webui", "default_model": "glm-5", "description": "Zhipu GLM WebUI (chat.z.ai)"},
        {"id": "antigravity", "name": "Antigravity CLI (Local)", "kind": "cli", "default_model": "gemini-4-hydrogen", "description": "Local Antigravity developer CLI (agy-cli.cmd)"},
        {"id": "opencode", "name": "OpenCode CLI (Local)", "kind": "cli", "default_model": "gemini-4-hydrogen", "description": "Local OpenCode autonomous CLI"},
        {"id": "hermes", "name": "Hermes CLI (Local)", "kind": "cli", "default_model": "gemini-3.8-flash", "description": "Local Hermes Agent CLI"},
        {"id": "dsh", "name": "DeepSeek Harness CLI (Local)", "kind": "cli", "default_model": "deepseek-r1", "description": "Local DeepSeek Harness headless CLI"},
    ],
    "models": [
        {"id": "gemini-3.8-flash", "name": "Gemini 3.8 Flash", "provider": "gemini", "tier": "default_worker", "allow_worker": True, "description": "Default fast Worker model"},
        {"id": "gemini-4-hydrogen", "name": "Gemini 4 Hydrogen", "provider": "gemini", "tier": "high_capability_worker", "allow_worker": True, "description": "High-reasoning Worker model"},
        {"id": "claude-sonnet-5.5", "name": "Claude Sonnet 5.5", "provider": "claude", "tier": "hard_task_worker", "allow_worker": True, "description": "Complex architecture & security tasks"},
        {"id": "gpt-5.4-thinking", "name": "GPT-5.4 Thinking", "provider": "chatgpt", "tier": "brainstorm_webui", "allow_worker": True, "description": "OpenAI reasoning & verification WebUI model"},
        {"id": "deepseek-r1", "name": "DeepSeek R1", "provider": "deepseek", "tier": "brainstorm_webui", "allow_worker": True, "description": "Deep thinking WebUI/DSH model"},
        {"id": "glm-5", "name": "GLM-5", "provider": "glm", "tier": "brainstorm_webui", "allow_worker": True, "description": "Alternative perspective WebUI model"},
        {"id": "gemini-4-argon", "name": "Gemini 4 Argon [Review & Merge Only]", "provider": "antigravity", "tier": "reviewer_merge_only", "allow_worker": False, "description": "Reserved strictly for Review & Merge, never coding workers"},
    ],
    "team_presets": [
        {
            "id": "brainstorm_practical",
            "name": "ทีม Brainstorm 3 มุมมอง (Architect + UX + Challenger)",
            "description": "ออกแบบระบบ ต่อยอดงานเดิม วิพากษ์การใช้งานจริง และหาจุดอ่อน",
            "role_ids": ["ARCH", "UX", "D"],
        },
        {
            "id": "iterative_dev",
            "name": "ทีมพัฒนาต่อยอดงานเดิม (Architect + Implementer + Verifier)",
            "description": "วางโครงสร้าง แผนแก้ไฟล์ทีละจุด และตรวจรับ QA",
            "role_ids": ["ARCH", "IMPL", "C"],
        },
        {
            "id": "classic_bcd",
            "name": "ทีมตรวจสอบมาตรฐาน (B: Analyst + C: Verifier + D: Reviewer)",
            "description": "โครงสร้าง B/C/D แบบดั้งเดิม",
            "role_ids": ["B", "C", "D"],
        },
    ],
}


def _utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class DashboardSettingsStore:
    """Thread-safe SQLite WAL store for Dashboard working directory, MCP mirror, and policy overrides."""

    def __init__(
        self,
        db_path: Optional[Path] = None,
        workspace_root: Path | str = REPO_ROOT,
    ):
        self.workspace_root = Path(os.path.realpath(os.path.abspath(str(workspace_root))))
        self.db_path = Path(db_path) if db_path else (REPO_ROOT / ".runtime" / "state" / "dashboard_settings.db")
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._closed = False
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        if self._closed:
            raise sqlite3.ProgrammingError("DashboardSettingsStore is closed")
        conn = sqlite3.connect(
            str(self.db_path),
            timeout=30,
            isolation_level=None,
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA busy_timeout=30000")
        return conn

    def _init_schema(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS dashboard_settings (
                        key TEXT PRIMARY KEY,
                        value_json TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS settings_audit (
                        seq INTEGER PRIMARY KEY AUTOINCREMENT,
                        key TEXT NOT NULL,
                        role TEXT NOT NULL,
                        value_json TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    );
                    """
                )
            finally:
                conn.close()

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            try:
                conn = sqlite3.connect(str(self.db_path), timeout=5)
                try:
                    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                except sqlite3.DatabaseError:
                    pass
                finally:
                    conn.close()
            except sqlite3.DatabaseError:
                pass
            finally:
                self._closed = True

    def _get_raw(self, key: str) -> Optional[tuple[Any, str]]:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT value_json, updated_at FROM dashboard_settings WHERE key=?",
                    (key,),
                ).fetchone()
                if not row:
                    return None
                return json.loads(row["value_json"]), row["updated_at"]
            finally:
                conn.close()

    def _set_raw(self, key: str, value: Any, role: str = "operator") -> str:
        ts = _utc_iso()
        payload_str = json.dumps(value, ensure_ascii=False, sort_keys=True)
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    conn.execute(
                        """
                        INSERT INTO dashboard_settings(key, value_json, updated_at)
                        VALUES (?, ?, ?)
                        ON CONFLICT(key) DO UPDATE SET
                            value_json=excluded.value_json,
                            updated_at=excluded.updated_at
                        """,
                        (key, payload_str, ts),
                    )
                    conn.execute(
                        "INSERT INTO settings_audit(key, role, value_json, updated_at) VALUES (?, ?, ?, ?)",
                        (key, role, payload_str, ts),
                    )
                    conn.execute("COMMIT")
                except BaseException:
                    conn.execute("ROLLBACK")
                    raise
            finally:
                conn.close()
        return ts

    def get_workdir(self) -> Dict[str, str]:
        rec = self._get_raw("working_directory")
        if rec is not None:
            saved = rec[0]
            if isinstance(saved, str):
                try:
                    return validate_workdir(saved, self.workspace_root)
                except PathViolation:
                    pass
        return validate_workdir(".", self.workspace_root)

    def set_workdir(self, candidate: str, *, role: str = "operator") -> Dict[str, str]:
        info = validate_workdir(candidate, self.workspace_root)
        self._set_raw("working_directory", info["working_directory"], role=role)
        return info

    def get_model_policy_overrides(self) -> Dict[str, Any]:
        rec = self._get_raw("model_policy_overrides")
        base = dict(DEFAULT_POLICY_OVERRIDES)
        if rec is not None and isinstance(rec[0], dict):
            base.update(rec[0])
        return base

    def set_model_policy_overrides(self, overrides: Dict[str, Any], *, role: str) -> Dict[str, Any]:
        norm_role = (role or "operator").strip().lower()
        if norm_role != "reviewer":
            raise PermissionError("Forbidden: model_policy_overrides can only be modified with 'reviewer' role")
        if not isinstance(overrides, dict):
            raise ValueError("model_policy_overrides must be a JSON object")

        current = self.get_model_policy_overrides()
        default_model = str(overrides.get("default_worker_model", current["default_worker_model"])).strip()
        if default_model not in ALLOWED_WORKER_MODELS:
            raise ValueError(f"default_worker_model must be one of {ALLOWED_WORKER_MODELS}")

        allow_argon = bool(overrides.get("allow_argon_worker_override", current["allow_argon_worker_override"]))
        notes = str(overrides.get("notes", current.get("notes", "")))[:500]
        cleaned = {
            "default_worker_model": default_model,
            "allow_argon_worker_override": allow_argon,
            "notes": notes,
        }
        self._set_raw("model_policy_overrides", cleaned, role=norm_role)
        return cleaned

    def _validate_catalog_section(self, section: str, items: Any) -> List[Dict[str, Any]]:
        if not isinstance(items, list):
            raise ValueError(f"Catalog section '{section}' must be a list")
        if len(items) > 100:
            raise ValueError(f"Catalog section '{section}' exceeds maximum limit (100 entries)")

        cleaned: List[Dict[str, Any]] = []
        seen_ids: set[str] = set()
        for raw_item in items:
            if not isinstance(raw_item, dict):
                raise ValueError(f"Each entry in '{section}' must be a JSON object")
            item_id = str(raw_item.get("id", "")).strip()
            if not _CATALOG_ID_RE.fullmatch(item_id):
                raise ValueError(f"Invalid {section} id {item_id!r} (must match ^[A-Za-z0-9][A-Za-z0-9_.\\-:]{{0,63}}$)")
            norm_key = item_id.lower()
            if norm_key in seen_ids:
                raise ValueError(f"Duplicate {section} id: {item_id!r}")
            seen_ids.add(norm_key)

            name = str(raw_item.get("name", item_id)).strip()[:120] or item_id
            if section == "roles":
                cleaned.append({
                    "id": item_id,
                    "name": name,
                    "provider": str(raw_item.get("provider", "chatgpt")).strip().lower()[:64] or "chatgpt",
                    "model": str(raw_item.get("model", "gemini-3.8-flash")).strip()[:96] or "gemini-3.8-flash",
                    "task": str(raw_item.get("task", "Analyze the task and provide evidence-backed findings.")).strip()[:2000],
                    "category": str(raw_item.get("category", "custom")).strip()[:32] or "custom",
                })
            elif section == "providers":
                kind = str(raw_item.get("kind", "webui")).strip().lower()
                if kind not in ("webui", "cli", "custom"):
                    kind = "custom"
                cleaned.append({
                    "id": item_id.lower(),
                    "name": name,
                    "kind": kind,
                    "default_model": str(raw_item.get("default_model", "gemini-3.8-flash")).strip()[:96] or "gemini-3.8-flash",
                    "description": str(raw_item.get("description", "")).strip()[:300],
                })
            elif section == "models":
                is_argon = "argon" in item_id.lower()
                allow_worker = False if is_argon else bool(raw_item.get("allow_worker", True))
                tier = "reviewer_merge_only" if is_argon else (str(raw_item.get("tier", "custom")).strip()[:48] or "custom")
                cleaned.append({
                    "id": item_id,
                    "name": name,
                    "provider": str(raw_item.get("provider", "custom")).strip().lower()[:64] or "custom",
                    "tier": tier,
                    "allow_worker": allow_worker,
                    "description": str(raw_item.get("description", "")).strip()[:300],
                })
            elif section == "team_presets":
                role_ids = [str(r).strip() for r in (raw_item.get("role_ids") or []) if str(r).strip()]
                if not role_ids:
                    raise ValueError(f"Team preset '{item_id}' must contain at least one role_id")
                cleaned.append({
                    "id": item_id,
                    "name": name,
                    "description": str(raw_item.get("description", "")).strip()[:300],
                    "role_ids": role_ids[:12],
                })
        return cleaned

    def get_agent_catalog(self) -> Dict[str, Any]:
        """Return persistent editable roles, providers, models, and team presets."""
        base = copy.deepcopy(DEFAULT_AGENT_CATALOG)
        rec = self._get_raw("agent_catalog")
        if rec is None or not isinstance(rec[0], dict):
            return base
        saved = rec[0]
        for section in ("roles", "providers", "models", "team_presets"):
            if isinstance(saved.get(section), list) and saved[section]:
                base[section] = saved[section]
        return base

    def update_agent_catalog(self, catalog_update: Dict[str, Any], *, role: str = "operator") -> Dict[str, Any]:
        """Replace one or more sections of the persistent agent catalog."""
        if not isinstance(catalog_update, dict):
            raise ValueError("agent_catalog must be a JSON object")
        current = self.get_agent_catalog()
        for section in ("roles", "providers", "models", "team_presets"):
            if section in catalog_update and catalog_update[section] is not None:
                current[section] = self._validate_catalog_section(section, catalog_update[section])
        self._set_raw("agent_catalog", current, role=(role or "operator").strip().lower())
        return current

    def upsert_catalog_entry(self, section: str, entry: Dict[str, Any], *, role: str = "operator") -> Dict[str, Any]:
        """Add or update a single role, provider, model, or team_preset."""
        if section not in ("roles", "providers", "models", "team_presets"):
            raise ValueError("section must be one of roles|providers|models|team_presets")
        if not isinstance(entry, dict):
            raise ValueError("entry must be a JSON object")
        validated_one = self._validate_catalog_section(section, [entry])[0]
        current = self.get_agent_catalog()
        items = list(current.get(section, []))
        target_key = validated_one["id"].lower()
        replaced = False
        for idx, existing in enumerate(items):
            if str(existing.get("id", "")).strip().lower() == target_key:
                items[idx] = validated_one
                replaced = True
                break
        if not replaced:
            items.append(validated_one)
        current[section] = items
        self._set_raw("agent_catalog", current, role=(role or "operator").strip().lower())
        return current

    def remove_catalog_entry(self, section: str, item_id: str, *, role: str = "operator") -> Dict[str, Any]:
        """Remove a single entry from roles, providers, models, or team_presets."""
        if section not in ("roles", "providers", "models", "team_presets"):
            raise ValueError("section must be one of roles|providers|models|team_presets")
        target = str(item_id or "").strip().lower()
        if not target:
            raise ValueError("item_id is required")
        current = self.get_agent_catalog()
        items = list(current.get(section, []))
        filtered = [it for it in items if str(it.get("id", "")).strip().lower() != target]
        if len(filtered) == len(items):
            raise KeyError(f"{section} entry '{item_id}' not found")
        if not filtered:
            raise ValueError(f"Cannot remove the last remaining entry from '{section}'")
        current[section] = filtered
        self._set_raw("agent_catalog", current, role=(role or "operator").strip().lower())
        return current

    def get_all_settings(self, external_registry: Any = None) -> Dict[str, Any]:
        workdir = self.get_workdir()
        policy = self.get_model_policy_overrides()
        catalog = self.get_agent_catalog()
        ext_servers: Dict[str, Any] = {}
        if external_registry is not None:
            ext_servers = external_registry.read_map(redact_secrets=True)
        else:
            rec = self._get_raw("external_mcp_servers")
            if rec is not None and isinstance(rec[0], dict):
                from src.mcp.proxy_mcp import redact_env
                ext_servers = {}
                for sname, scfg in rec[0].items():
                    scopy = dict(scfg)
                    if "env" in scopy and isinstance(scopy["env"], dict):
                        scopy["env"] = redact_env(scopy["env"])
                    ext_servers[sname] = scopy

        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT MAX(updated_at) AS ts FROM dashboard_settings").fetchone()
                updated_at = row["ts"] if row and row["ts"] else _utc_iso()
            finally:
                conn.close()

        return {
            "ok": True,
            "working_directory": workdir["working_directory"],
            "workspace_root": workdir["workspace_root"],
            "relative_path": workdir["relative_path"],
            "external_mcp_servers": ext_servers,
            "model_policy_overrides": policy,
            "agent_catalog": catalog,
            "updated_at_utc": updated_at,
        }

    def update_settings(
        self,
        payload: Dict[str, Any],
        *,
        role: str = "operator",
        external_registry: Any = None,
    ) -> Dict[str, Any]:
        if not isinstance(payload, dict):
            raise ValueError("Settings payload must be a JSON object")
        norm_role = (role or "operator").strip().lower()

        # Pre-validate all sections before mutating state
        validated_workdir: Optional[Dict[str, str]] = None
        if "working_directory" in payload and payload["working_directory"] is not None:
            validated_workdir = validate_workdir(str(payload["working_directory"]), self.workspace_root)

        if "model_policy_overrides" in payload and payload["model_policy_overrides"] is not None:
            if norm_role != "reviewer":
                raise PermissionError("Forbidden: model_policy_overrides requires 'reviewer' role")
            ov = payload["model_policy_overrides"]
            if not isinstance(ov, dict):
                raise ValueError("model_policy_overrides must be a JSON object")
            if "default_worker_model" in ov and str(ov["default_worker_model"]).strip() not in ALLOWED_WORKER_MODELS:
                raise ValueError(f"default_worker_model must be one of {ALLOWED_WORKER_MODELS}")

        if "agent_catalog" in payload and payload["agent_catalog"] is not None:
            if not isinstance(payload["agent_catalog"], dict):
                raise ValueError("agent_catalog must be a JSON object")
            for sec in ("roles", "providers", "models", "team_presets"):
                if sec in payload["agent_catalog"] and payload["agent_catalog"][sec] is not None:
                    self._validate_catalog_section(sec, payload["agent_catalog"][sec])

        ext_payload = payload.get("external_mcp_servers")
        if ext_payload is not None and external_registry is not None:
            external_registry.validate_map(ext_payload)

        # Apply validated updates
        if validated_workdir is not None:
            self._set_raw("working_directory", validated_workdir["working_directory"], role=norm_role)

        if ext_payload is not None:
            if external_registry is not None:
                external_registry.replace_map(ext_payload)
                saved_map = external_registry._read_raw().get("mcpServers", {})
            else:
                if not isinstance(ext_payload, dict):
                    raise ValueError("external_mcp_servers must be an object")
                from src.mcp.proxy_mcp import encrypt_env
                rec = self._get_raw("external_mcp_servers")
                existing_map = rec[0] if rec and isinstance(rec[0], dict) else {}
                saved_map = {}
                for sname, scfg in ext_payload.items():
                    if isinstance(scfg, dict):
                        scopy = dict(scfg)
                        existing_env = existing_map.get(sname, {}).get("env", {}) if isinstance(existing_map.get(sname), dict) else {}
                        scopy["env"] = encrypt_env(dict(scopy.get("env", {})), existing_env=existing_env)
                        saved_map[sname] = scopy
                    else:
                        saved_map[sname] = scfg
            self._set_raw("external_mcp_servers", saved_map, role=norm_role)

        if "model_policy_overrides" in payload and payload["model_policy_overrides"] is not None:
            self.set_model_policy_overrides(payload["model_policy_overrides"], role=norm_role)

        if "agent_catalog" in payload and payload["agent_catalog"] is not None:
            self.update_agent_catalog(payload["agent_catalog"], role=norm_role)

        return self.get_all_settings(external_registry=external_registry)
