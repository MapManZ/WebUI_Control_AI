"""Local-only WebUI Relay and Orchestra Dashboard Server.

Binds strictly to 127.0.0.1. Zero external pip dependencies (Pure Python 3.14 stdlib).
Integrates all 5 WebUI providers (ChatGPT, Claude, Gemini, GLM, DeepSeek)
and 4 Local CLIs (Antigravity, OpenCode, Hermes, DeepSeek Harness).
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import sys
import tempfile
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qs, urlsplit

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from src.mcp.proxy_mcp import (
    BUILTIN_PRESETS,
    ExternalMCPRegistry,
    probe_external_mcp,
    redact_env,
    encrypt_env,
)
from src.qa.runner import redact
from src.sandbox.path_guard import PathViolation
from src.webui.settings_store import DashboardSettingsStore
from src.workers.webui_packet_worker import (
    DEFAULT_ROLES,
    DEFAULT_TASKS,
    PROTOCOL,
    PROVIDERS,
    compute_digest,
    iso_utc,
    make_bundle,
    parse_iso_utc,
    prompt_for,
    utc_now,
    verify_and_import_response,
)

STATIC_DIR = Path(__file__).resolve().parent / "static"
JOB_ID_RE = re.compile(r"^[0-9a-zA-Z_-]{8,64}$")
SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}$")
MAX_REQUEST_BYTES = 256 * 1024

CLIS = ("antigravity", "opencode", "hermes", "dsh")
ASSET_KINDS = ("skill", "tool", "hook", "knowledge")
HEALTH_MODELS = [
    "gemini-3.8-flash",
    "gemini-4-hydrogen",
    "claude-sonnet-5.5",
    "gemini-4-argon (review-only)",
]


def _redact_data(obj: Any) -> Any:
    """Recursively redact secrets in strings, dicts, and lists."""
    if isinstance(obj, str):
        return redact(obj)
    elif isinstance(obj, dict):
        return {k: _redact_data(v) for k, v in obj.items()}
    elif isinstance(obj, list):
        return [_redact_data(v) for v in obj]
    return obj


def _relativize_path(path_str: Any, runtime_root: Path) -> Any:
    """Convert absolute host paths to workspace or runtime relative posix paths."""
    if not isinstance(path_str, str) or not path_str.strip():
        return path_str
    try:
        p = Path(path_str).resolve()
        if p.is_relative_to(REPO_ROOT):
            return p.relative_to(REPO_ROOT).as_posix()
        if p.is_relative_to(runtime_root):
            return f".runtime/{p.relative_to(runtime_root).as_posix()}"
        return p.name
    except Exception:
        return path_str


def load_or_create_reviewer_token(key_path: Optional[Path] = None) -> str:
    """Load or generate the reviewer token for X-Orchestra-Reviewer-Token validation."""
    env_token = os.environ.get("ORCHESTRA_REVIEWER_TOKEN")
    if env_token:
        return env_token.strip()
    kp = Path(key_path) if key_path else (REPO_ROOT / ".runtime" / "keys" / "reviewer.key")
    if kp.is_file():
        content = kp.read_text(encoding="utf-8").strip()
        if content:
            return content
    kp.parent.mkdir(parents=True, exist_ok=True)
    token = secrets.token_urlsafe(32)
    kp.write_text(token, encoding="utf-8")
    return token


class SupervisorQueryService:
    """Read-only query service for Orchestra SQLite database and evidence artifacts."""

    def __init__(self, runtime_root: Path):
        self.runtime_root = Path(runtime_root).resolve()
        self.db_path = self.runtime_root / "state" / "orchestra.db"
        self.evidence_root = self.runtime_root / "evidence"
        self.handoffs_root = self.runtime_root / "handoffs"

    def _connect(self) -> sqlite3.Connection:
        if not self.db_path.is_file():
            raise FileNotFoundError("Supervisor database not found")
        conn = sqlite3.connect(f"file:{self.db_path.as_posix()}?mode=ro", uri=True, timeout=5.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _enrich_job(self, c_row: sqlite3.Row, conn: sqlite3.Connection) -> Dict[str, Any]:
        c_dict = dict(c_row)
        job_id = str(c_dict.get("job_id", ""))
        contract_raw = c_dict.get("contract_json", "{}")
        try:
            contract = json.loads(contract_raw) if contract_raw else {}
        except Exception:
            contract = {}

        current_state = str(c_dict.get("current_state", "UNKNOWN"))
        approval_state = str(c_dict.get("approval_state", "PENDING"))
        approved_by = c_dict.get("approved_by")
        appr_by_str = str(approved_by or "").strip()
        appr_prov_contract = contract.get("approval_provenance") if isinstance(contract, dict) else None

        if (
            appr_by_str.startswith("mcp:")
            or appr_by_str == "mcp-orchestrator"
            or appr_prov_contract == "programmatic_mcp"
        ):
            approval_provenance = "programmatic_mcp"
        else:
            approval_provenance = "human_or_cli"

        if current_state == "ACCEPTED":
            status_badge = "TECHNICAL_GATE_ACCEPTED"
        elif current_state == "HANDOFF_VERIFIED":
            status_badge = "HANDOFF_VERIFIED"
        else:
            status_badge = current_state

        role_d_review_required = bool(contract.get("role_d_review_required", False))
        if current_state == "DRAFT" and (
            approval_state == "DRAFT"
            or not approved_by
            or appr_prov_contract == "pending_human_approval"
        ):
            human_review_status = "PENDING_OPERATOR_APPROVAL"
        elif role_d_review_required:
            human_review_status = "ROLE_D_REQUIRED"
        elif current_state in ("ACCEPTED", "HANDOFF_VERIFIED"):
            human_review_status = "PENDING_OPERATOR_REVIEW"
        else:
            human_review_status = "NONE"

        handoff_verified = (current_state == "HANDOFF_VERIFIED")

        # Query latest attempt
        att_row = conn.execute(
            "SELECT * FROM job_attempts WHERE job_id=? ORDER BY attempt_num DESC LIMIT 1",
            (job_id,),
        ).fetchone()

        worker_type = None
        harness_name = None
        model_requested = contract.get("model")
        model_resolved = contract.get("model")
        model_provider_id = contract.get("model")
        model_selection_verified = False
        gate_verdict = None

        if att_row is not None:
            att_dict = dict(att_row)
            worker_type = att_dict.get("worker_type") or contract.get("worker_type") or contract.get("worker")
            num = att_dict.get("attempt_num", 1)
            evidence_dir = self.evidence_root / job_id / f"attempt-{num}"

            # Check worker_result.json
            wr_file = evidence_dir / "worker_result.json"
            if wr_file.is_file():
                try:
                    wr_data = json.loads(wr_file.read_text(encoding="utf-8"))
                    meta = wr_data.get("metadata", {})
                    model_requested = meta.get("model_requested") or model_requested
                    model_resolved = meta.get("model_resolved") or model_resolved
                    model_provider_id = meta.get("model_provider_id") or meta.get("model_resolved") or model_provider_id
                    model_selection_verified = bool(meta.get("model_selection_verified", False))
                except Exception:
                    pass

            # Check gate.json
            gate_file = evidence_dir / "gate.json"
            if gate_file.is_file():
                try:
                    g_data = json.loads(gate_file.read_text(encoding="utf-8"))
                    gate_verdict = g_data.get("verdict")
                except Exception:
                    pass

        if not worker_type:
            worker_type = contract.get("worker_type") or contract.get("worker") or "cli_harness"
        harness_name = contract.get("harness_name") or contract.get("worker") or worker_type

        # Check qa_verifications for gate_verdict if still None
        if gate_verdict is None:
            qa_row = conn.execute(
                "SELECT gate_verdict FROM qa_verifications WHERE job_id=? ORDER BY rowid DESC LIMIT 1",
                (job_id,),
            ).fetchone()
            if qa_row is not None:
                gate_verdict = qa_row["gate_verdict"]

        # Timestamp logic
        updated_at = str(c_dict.get("updated_at") or c_dict.get("approved_at") or "")
        created_at = contract.get("created_at") or c_dict.get("created_at")
        if not created_at:
            audit_first = conn.execute(
                "SELECT created_at FROM audit_events WHERE job_id=? ORDER BY event_seq ASC LIMIT 1",
                (job_id,),
            ).fetchone()
            if audit_first is not None:
                created_at = audit_first["created_at"]
            else:
                created_at = c_dict.get("approved_at") or updated_at

        return {
            "job_id": job_id,
            "source_type": "supervisor_cli",
            "batch_id": str(c_dict.get("batch_id", "")),
            "batch_ordinal": int(c_dict.get("batch_ordinal", 1)),
            "project_id": str(c_dict.get("project_id", "")),
            "worker_type": worker_type,
            "harness_name": harness_name,
            "model_requested": model_requested,
            "model_resolved": model_resolved,
            "model_provider_id": model_provider_id,
            "model_selection_verified": model_selection_verified,
            "approval_state": approval_state,
            "approved_by": approved_by,
            "approval_provenance": approval_provenance,
            "current_state": current_state,
            "status_badge": status_badge,
            "human_review_status": human_review_status,
            "active_attempt_id": c_dict.get("active_attempt_id"),
            "rework_count": int(c_dict.get("rework_count", 0)),
            "infra_retry_count": int(c_dict.get("infra_retry_count", 0)),
            "gate_verdict": gate_verdict,
            "handoff_verified": handoff_verified,
            "created_at": created_at,
            "updated_at": updated_at,
        }

    def list_jobs(self, limit: int = 50) -> List[Dict[str, Any]]:
        if not self.db_path.is_file():
            return []
        conn = self._connect()
        try:
            try:
                rows = conn.execute(
                    "SELECT c.*, s.current_state, s.rework_count, s.infra_retry_count, s.active_attempt_id, s.updated_at "
                    "FROM job_contracts c JOIN job_states s ON c.job_id = s.job_id "
                    "ORDER BY c.created_at DESC, c.rowid DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            except sqlite3.OperationalError:
                rows = conn.execute(
                    "SELECT c.*, s.current_state, s.rework_count, s.infra_retry_count, s.active_attempt_id, s.updated_at "
                    "FROM job_contracts c JOIN job_states s ON c.job_id = s.job_id "
                    "ORDER BY s.updated_at DESC, c.rowid DESC LIMIT ?",
                    (limit,),
                ).fetchall()

            return [self._enrich_job(r, conn) for r in rows]
        finally:
            conn.close()

    def get_job(self, job_id: str) -> Dict[str, Any]:
        if not SAFE_ID_RE.fullmatch(job_id):
            raise ValueError("Invalid job_id")
        if not self.db_path.is_file():
            raise FileNotFoundError("Supervisor database not found")
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT c.*, s.current_state, s.rework_count, s.infra_retry_count, s.active_attempt_id, s.updated_at "
                "FROM job_contracts c JOIN job_states s ON c.job_id = s.job_id WHERE c.job_id = ?",
                (job_id,),
            ).fetchone()
            if row is None:
                raise FileNotFoundError(f"Supervisor job '{job_id}' not found")

            enriched = self._enrich_job(row, conn)
            contract_raw = row["contract_json"]
            try:
                contract = json.loads(contract_raw) if contract_raw else {}
            except Exception:
                contract = {}

            # Redacted goal & contract
            goal = _redact_data(contract.get("goal", ""))
            redacted_contract = _redact_data(contract)

            # Query all attempts
            att_rows = conn.execute(
                "SELECT * FROM job_attempts WHERE job_id=? ORDER BY attempt_num ASC",
                (job_id,),
            ).fetchall()

            attempts = []
            latest_ev = {"worker_result": None, "qa_report": None, "gate": None, "diff": None}

            for ar in att_rows:
                ad = dict(ar)
                if "sandbox_path" in ad and ad["sandbox_path"]:
                    ad["sandbox_path"] = _relativize_path(ad["sandbox_path"], self.runtime_root)
                if "diff_patch_path" in ad and ad["diff_patch_path"]:
                    ad["diff_patch_path"] = _relativize_path(ad["diff_patch_path"], self.runtime_root)
                ad = _redact_data(ad)

                num = ad["attempt_num"]
                ev_dir = self.evidence_root / job_id / f"attempt-{num}"

                wr = None
                qa = None
                gate = None
                diff = None

                wr_file = ev_dir / "worker_result.json"
                if wr_file.is_file():
                    try:
                        wr = _redact_data(json.loads(wr_file.read_text(encoding="utf-8")))
                    except Exception:
                        pass

                qa_file = ev_dir / "qa_report.json"
                if qa_file.is_file():
                    try:
                        qa_raw = json.loads(qa_file.read_text(encoding="utf-8"))
                        if isinstance(qa_raw, dict) and "sandbox_dir" in qa_raw and qa_raw["sandbox_dir"]:
                            qa_raw["sandbox_dir"] = _relativize_path(qa_raw["sandbox_dir"], self.runtime_root)
                        qa = _redact_data(qa_raw)
                    except Exception:
                        pass

                gate_file = ev_dir / "gate.json"
                if gate_file.is_file():
                    try:
                        gate = _redact_data(json.loads(gate_file.read_text(encoding="utf-8")))
                    except Exception:
                        pass

                diff_file = ev_dir / "diff.json"
                if diff_file.is_file():
                    try:
                        diff = _redact_data(json.loads(diff_file.read_text(encoding="utf-8")))
                    except Exception:
                        pass

                ad["worker_result"] = wr
                ad["qa_report"] = qa
                ad["gate"] = gate
                ad["diff"] = diff
                attempts.append(ad)

                latest_ev = {
                    "worker_result": wr,
                    "qa_report": qa,
                    "gate": gate,
                    "diff": diff,
                }

            # Handoff detection
            handoff_dir = self.handoffs_root / job_id
            handoff_info = {"exists": False, "handoff_json": None, "handoff_md_preview": None}
            if handoff_dir.is_dir():
                handoff_json = None
                handoff_md_preview = None

                # Search for json
                json_files = sorted(handoff_dir.glob("*.json"))
                if json_files:
                    try:
                        handoff_json = _redact_data(json.loads(json_files[0].read_text(encoding="utf-8")))
                    except Exception:
                        pass

                # Search for md (deterministic: FULL_SUMMARY_HANDOFF_*.md preferred)
                summary_mds = sorted(handoff_dir.glob("FULL_SUMMARY_HANDOFF_*.md"))
                md_files = summary_mds if summary_mds else sorted(handoff_dir.glob("*.md"))
                if md_files:
                    try:
                        md_text = md_files[0].read_text(encoding="utf-8")
                        handoff_md_preview = redact(md_text[:4000])
                        if handoff_json is None:
                            try:
                                from src.handoff.verifier import parse_handoff
                                receipt, _ = parse_handoff(md_text)
                                if receipt:
                                    handoff_json = _redact_data(receipt)
                            except Exception:
                                pass
                    except Exception:
                        pass

                if handoff_json is not None or handoff_md_preview is not None:
                    handoff_info = {
                        "exists": True,
                        "handoff_json": handoff_json,
                        "handoff_md_preview": handoff_md_preview,
                    }

            # Query audit events
            audit_rows = conn.execute(
                "SELECT * FROM audit_events WHERE job_id=? ORDER BY event_seq ASC",
                (job_id,),
            ).fetchall()
            audit_events = []
            for a_r in audit_rows:
                a_dict = dict(a_r)
                if "payload_json" in a_dict and isinstance(a_dict["payload_json"], str):
                    try:
                        a_dict["payload"] = _redact_data(json.loads(a_dict["payload_json"]))
                    except Exception:
                        a_dict["payload"] = _redact_data(a_dict["payload_json"])
                audit_events.append(_redact_data(a_dict))

            detail = dict(enriched)
            detail["goal"] = goal
            detail["contract"] = redacted_contract
            detail["attempts"] = attempts
            detail["latest_evidence"] = latest_ev
            detail["handoff"] = handoff_info
            detail["audit_events"] = audit_events
            return _redact_data(detail)
        finally:
            conn.close()


class RegistryStore:
    """Atomic local asset registry for skills, tools, hooks, and knowledge references."""

    def __init__(self, root: Path):
        self.file_path = root / "registry.json"
        self.file_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()

    def _read_all(self) -> List[Dict[str, Any]]:
        if not self.file_path.is_file():
            return []
        try:
            items = json.loads(self.file_path.read_text(encoding="utf-8"))
            return items if isinstance(items, list) else []
        except Exception:
            return []

    def _write_all(self, items: List[Dict[str, Any]]) -> None:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=self.file_path.parent,
            prefix=".reg_",
            suffix=".tmp",
            delete=False,
        ) as tmp:
            json.dump(items, tmp, ensure_ascii=False, indent=2)
            tmp_path = Path(tmp.name)
        os.replace(tmp_path, self.file_path)

    def list_assets(
        self,
        kind: Optional[str] = None,
        project: Optional[str] = None,
        role: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        with self._lock:
            items = self._read_all()
            results = []
            for item in items:
                if kind and item.get("kind") != kind:
                    continue
                if project and item.get("project") not in (project, "shared"):
                    continue
                if role and role not in item.get("roles", []):
                    continue
                results.append(item)
            return results

    def add_asset(self, asset_data: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            items = self._read_all()
            ident = str(asset_data.get("id", "")).strip()
            kind = str(asset_data.get("kind", "knowledge")).strip()
            title = str(asset_data.get("title", "")).strip()
            content = str(asset_data.get("content", "")).strip()
            source = str(asset_data.get("source", "user-reviewed")).strip()
            project = str(asset_data.get("project", "shared")).strip()
            roles = list(asset_data.get("roles", ["B", "C", "D"]))
            version = str(asset_data.get("version", "1.0")).strip()

            if not ident or not title or not content:
                raise ValueError("Asset requires id, title, and content")
            if kind not in ASSET_KINDS:
                raise ValueError(f"Invalid asset kind '{kind}'. Must be one of {ASSET_KINDS}")

            entry = {
                "id": ident,
                "kind": kind,
                "title": title,
                "content": content,
                "source": source,
                "project": project,
                "roles": roles,
                "version": version,
                "updated_at_utc": iso_utc(utc_now()),
            }
            # Compute canonical SHA-256 digest
            canonical = json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            entry["sha256"] = hashlib.sha256(canonical).hexdigest()

            # Replace existing or append
            updated = False
            for idx, existing in enumerate(items):
                if existing.get("id") == ident and existing.get("project") == project and existing.get("kind") == kind:
                    items[idx] = entry
                    updated = True
                    break
            if not updated:
                items.append(entry)

            self._write_all(items)
            return entry


class HubStore:
    """Thread-safe persistent storage for WebUI relay jobs, settings, and external MCP configs."""

    def __init__(
        self,
        storage_dir: Path,
        *,
        workspace_root: Optional[Path] = None,
        external_mcp_path: Optional[Path] = None,
        settings_db_path: Optional[Path] = None,
    ):
        self.dir = Path(storage_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.registry = RegistryStore(self.dir)

        default_hub = (REPO_ROOT / ".runtime" / "webui_hub").resolve()
        is_default_hub = self.dir.resolve() == default_hub
        resolved_workspace = workspace_root or REPO_ROOT

        if settings_db_path is None:
            settings_db_path = (
                REPO_ROOT / ".runtime" / "state" / "dashboard_settings.db"
                if is_default_hub
                else self.dir / "dashboard_settings.db"
            )
        if external_mcp_path is None:
            external_mcp_path = (
                REPO_ROOT / ".runtime" / "mcp_configs" / "external.json"
                if is_default_hub
                else self.dir / "external_mcp.json"
            )

        self.settings = DashboardSettingsStore(db_path=settings_db_path, workspace_root=resolved_workspace)
        self.external_mcp = ExternalMCPRegistry(config_path=external_mcp_path, workspace_root=resolved_workspace)

    def close(self) -> None:
        self.settings.close()

    def _job_file(self, job_id: str) -> Path:
        if not JOB_ID_RE.fullmatch(job_id):
            raise ValueError(f"Invalid job identifier: {job_id}")
        return self.dir / f"job_{job_id}.json"

    def _write_state(self, job_id: str, state: Dict[str, Any]) -> None:
        target = self._job_file(job_id)
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=self.dir,
            prefix=".job_",
            suffix=".tmp",
            delete=False,
        ) as tmp:
            json.dump(state, tmp, ensure_ascii=False, indent=2)
            tmp_path = Path(tmp.name)
        os.replace(tmp_path, target)

    def _read_state(self, job_id: str) -> Dict[str, Any]:
        target = self._job_file(job_id)
        if not target.is_file():
            raise FileNotFoundError(f"Job {job_id} not found")
        with target.open("r", encoding="utf-8") as f:
            return json.load(f)

    def create_job(
        self,
        case_id: str,
        scenario: str,
        ttl_seconds: int = 300,
        job_id: Optional[str] = None,
        provider_map: Optional[Dict[str, str]] = None,
        model: Optional[str] = None,
    ) -> Dict[str, Any]:
        with self._lock:
            bundle = make_bundle(
                case_id=case_id,
                scenario=scenario,
                ttl_seconds=ttl_seconds,
                job_id=job_id,
                provider_map=provider_map,
            )
            state = {
                "bundle": bundle,
                "replies": {},
                "model": model or "gemini-3.8-flash",
                "created_utc": iso_utc(utc_now()),
            }
            self._write_state(bundle["job_id"], state)
            return self.view_job(bundle["job_id"])

    def view_job(self, job_id: str) -> Dict[str, Any]:
        with self._lock:
            state = self._read_state(job_id)
            bundle = state["bundle"]
            packets = bundle.get("packets", {})
            replies = state.get("replies", {})
            now = utc_now()

            slots = {}
            accepted: Dict[str, Any] = {}
            issues: List[str] = []

            for role, packet in packets.items():
                record = replies.get(role)
                if record:
                    rec_time = parse_iso_utc(record["received_utc"])
                    validation = verify_and_import_response(packet, record["response"], received_at=rec_time)
                    if validation.get("valid"):
                        accepted[role] = validation["data"]
                        slots[role] = {
                            "role": packet.get("role", role),
                            "provider": packet.get("provider", "chatgpt"),
                            "status": validation["data"].get("status", "completed"),
                            "result": validation["data"],
                            "received_utc": record["received_utc"],
                        }
                    else:
                        issues.extend(validation.get("issues", []))
                        slots[role] = {
                            "role": packet.get("role", role),
                            "provider": packet.get("provider", "chatgpt"),
                            "status": "invalid",
                            "error": validation.get("issues"),
                        }
                else:
                    deadline = parse_iso_utc(packet["deadline_at_utc"])
                    expired = now > deadline
                    slots[role] = {
                        "role": packet.get("role", role),
                        "provider": packet.get("provider", "chatgpt"),
                        "status": "expired" if expired else "pending",
                        "result": None,
                        "received_utc": None,
                    }

            # Overall status calculation
            any_expired = any(s["status"] == "expired" for s in slots.values())
            all_completed = len(accepted) == len(packets) and all(r.get("status") == "completed" for r in accepted.values())
            any_blocked = any(r.get("status") == "blocked" for r in accepted.values())

            if issues:
                overall_status = "INVALID_FAIL_CLOSED"
            elif all_completed:
                overall_status = "READY_FOR_A_REVIEW"
            elif any_blocked:
                overall_status = "BLOCKED_FAIL_CLOSED"
            elif any_expired:
                overall_status = "EXPIRED_FAIL_CLOSED"
            else:
                overall_status = "AWAITING_WEBUI_PACKET"

            missing = [r for r, s in slots.items() if s["status"] in ("pending", "expired")]

            prompts = {role: prompt_for(packet) for role, packet in packets.items()}

            return {
                "job_id": bundle["job_id"],
                "case_id": bundle["case_id"],
                "model": state.get("model", "gemini-3.8-flash"),
                "created_utc": state["created_utc"],
                "status": overall_status,
                "source_type": "webui_relay",
                "slots": slots,
                "prompts": prompts,
                "packets": packets,
                "issues": issues,
                "missing": missing,
                "decision_authority": "HUMAN_OPERATOR_REVIEW",
            }

    def list_jobs(self, limit: int = 30) -> List[Dict[str, Any]]:
        with self._lock:
            jobs = []
            files = sorted(self.dir.glob("job_*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
            for f in files[:limit]:
                try:
                    state = json.loads(f.read_text(encoding="utf-8"))
                    bundle = state.get("bundle", {})
                    jid = bundle.get("job_id")
                    if jid:
                        v = self.view_job(jid)
                        jobs.append({
                            "job_id": v["job_id"],
                            "case_id": v["case_id"],
                            "created_utc": v["created_utc"],
                            "status": v["status"],
                            "missing": v["missing"],
                            "source_type": "webui_relay",
                        })
                except Exception:
                    continue
            return jobs

    def submit_reply(
        self,
        job_id: str,
        response: Dict[str, Any],
        allow_overwrite: bool = False,
    ) -> Dict[str, Any]:
        with self._lock:
            state = self._read_state(job_id)
            if not isinstance(response, dict):
                raise ValueError("Response must be a JSON object")

            role = response.get("context_id")
            bundle = state.get("bundle", {})
            packets = bundle.get("packets", {})

            if role not in packets:
                raise ValueError(f"Unknown context_id/role '{role}'. Job contains roles: {list(packets.keys())}")

            replies = state.setdefault("replies", {})
            if role in replies:
                prior = replies[role]
                prior_resp = prior.get("response", {})
                if prior_resp.get("status") == "completed":
                    if not allow_overwrite:
                        raise ValueError(f"Conflict: Role '{role}' already has a completed reply for job '{job_id}'")
                    state.setdefault("reply_history", []).append(prior)

            packet = packets[role]
            now = utc_now()
            validation = verify_and_import_response(packet, response, received_at=now)
            if not validation.get("valid"):
                raise ValueError(f"Response validation failed: {', '.join(validation.get('issues', []))}")

            replies[role] = {
                "response": response,
                "received_utc": iso_utc(now),
            }
            self._write_state(job_id, state)
            return self.view_job(job_id)


class DashboardHandler(BaseHTTPRequestHandler):
    """Strict HTTP request handler bound only to localhost with CSRF & Host validation."""

    store: HubStore
    server_csrf_token: str = ""
    reviewer_token: str = ""
    supervisor_query: Optional[SupervisorQueryService] = None

    def log_message(self, format: str, *args: Any) -> None:
        pass  # Suppress default noisy stdio logging during test runs

    def _send_json(self, status: int, data: Any) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _send_file(self, file_path: Path, content_type: str) -> None:
        if not file_path.is_file():
            self.send_error(404, "File not found")
            return
        data = file_path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _validate_host(self) -> bool:
        host_header = self.headers.get("Host")
        if not host_header:
            return True  # Tolerate missing Host header for raw/HTTP 1.0 test clients
        host = host_header.strip()
        if host.startswith("["):
            bracket_idx = host.find("]")
            if bracket_idx != -1:
                host_val = host[1:bracket_idx]
            else:
                host_val = host
        else:
            host_val = host.split(":")[0]
        return host_val.lower() in ("127.0.0.1", "localhost", "::1")

    def _validate_csrf_and_security(self, is_post: bool = False) -> Optional[tuple[int, dict]]:
        if not self._validate_host():
            return 403, {"error": "Forbidden: Invalid Host header"}

        origin = self.headers.get("Origin")
        if origin:
            try:
                parsed_origin = urlsplit(origin)
                origin_host = parsed_origin.hostname or ""
                origin_port = parsed_origin.port
                if origin_port is None:
                    if parsed_origin.scheme == "http":
                        origin_port = 80
                    elif parsed_origin.scheme == "https":
                        origin_port = 443
            except Exception:
                origin_host = ""
                origin_port = None
            if origin_host.lower() not in ("127.0.0.1", "localhost", "::1"):
                return 403, {"error": "Forbidden: Invalid Origin header"}
            if origin_port is not None:
                server_port = getattr(self.server, "server_port", None)
                host_port = None
                host_header = self.headers.get("Host", "")
                if ":" in host_header and not host_header.endswith("]"):
                    try:
                        host_port = int(host_header.rsplit(":", 1)[1])
                    except ValueError:
                        pass
                expected_port = server_port or host_port
                if expected_port is not None and origin_port != expected_port:
                    return 403, {"error": f"Forbidden: Cross-port origin rejected ({origin_port} != {expected_port})"}

        fetch_site = self.headers.get("Sec-Fetch-Site")
        if fetch_site and fetch_site.lower() not in ("same-origin", "none"):
            return 403, {"error": "Forbidden: Untrusted Sec-Fetch-Site"}

        if is_post:
            content_type = self.headers.get("Content-Type")
            if content_type is not None:
                if not content_type.strip().lower().startswith("application/json"):
                    return 415, {"error": "Unsupported Media Type: Content-Type must be application/json"}

            length_header = self.headers.get("Content-Length")
            if length_header:
                try:
                    length = int(length_header)
                except ValueError:
                    return 400, {"error": "Invalid Content-Length header"}
                if length < 0:
                    return 400, {"error": "Negative Content-Length header is not allowed"}
                if length > 0 and content_type is None:
                    return 415, {"error": "Unsupported Media Type: Content-Type must be application/json"}

        # Strict CSRF enforcement on state-changing endpoints
        csrf_header = self.headers.get("X-Orchestra-CSRF", "").strip()
        server_csrf = getattr(self, "server_csrf_token", "")
        if not csrf_header or not server_csrf or not hmac.compare_digest(csrf_header, server_csrf):
            return 403, {"error": "Forbidden: Missing or invalid X-Orchestra-CSRF token"}

        return None

    def _is_valid_reviewer(self) -> bool:
        token_header = self.headers.get("X-Orchestra-Reviewer-Token", "").strip()
        expected_token = getattr(self, "reviewer_token", "") or os.environ.get("ORCHESTRA_REVIEWER_TOKEN", "")
        if not expected_token:
            kp = REPO_ROOT / ".runtime" / "keys" / "reviewer.key"
            if kp.is_file():
                expected_token = kp.read_text(encoding="utf-8").strip()
        if token_header and expected_token and hmac.compare_digest(token_header, expected_token):
            return True
        return False

    def _read_json_body(self) -> Dict[str, Any]:
        length_header = self.headers.get("Content-Length")
        if not length_header:
            return {}
        try:
            length = int(length_header)
        except ValueError:
            raise ValueError("Invalid Content-Length header")
        if length < 0:
            raise ValueError("Negative Content-Length header is not allowed")
        if length > MAX_REQUEST_BYTES:
            raise ValueError(f"Payload exceeds maximum allowed size ({MAX_REQUEST_BYTES} bytes)")
        body = self.rfile.read(length).decode("utf-8")
        return json.loads(body) if body.strip() else {}

    def do_GET(self) -> None:
        if not self._validate_host():
            self._send_json(403, {"error": "Forbidden: Invalid Host header"})
            return

        parsed = urlsplit(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)

        # Health
        if path == "/api/health":
            workdir_info = self.store.settings.get_workdir()
            self._send_json(200, {
                "ok": True,
                "csrf_token": getattr(self, "server_csrf_token", ""),
                "providers": list(PROVIDERS),
                "clis": list(CLIS),
                "models": list(HEALTH_MODELS),
                "working_directory": workdir_info["working_directory"],
                "timestamp_utc": iso_utc(utc_now()),
            })
            return

        # Active Working Directory
        if path == "/api/workdir":
            self._send_json(200, {"ok": True, **self.store.settings.get_workdir()})
            return

        # Dashboard Settings
        if path == "/api/settings":
            self._send_json(200, self.store.settings.get_all_settings(external_registry=self.store.external_mcp))
            return

        # External MCP Registry
        if path == "/api/mcp/external":
            self._send_json(200, {
                "ok": True,
                "servers": self.store.external_mcp.list_servers(redact_secrets=True),
                "presets": BUILTIN_PRESETS,
                "config_path": str(self.store.external_mcp.file_path),
            })
            return

        # List jobs
        if path == "/api/jobs":
            raw_limit = query.get("limit", ["30"])[0]
            try:
                limit = int(raw_limit)
            except (ValueError, TypeError):
                self._send_json(400, {"error": "Invalid 'limit' query parameter (must be an integer)"})
                return
            limit = max(1, min(200, limit))
            jobs = self.store.list_jobs(limit=limit)
            resp: Dict[str, Any] = {"jobs": jobs}
            inc_sup = query.get("include_supervisor", [None])[0]
            if inc_sup is not None and inc_sup.lower() in ("1", "true"):
                sup_svc = getattr(self, "supervisor_query", None)
                resp["supervisor_jobs"] = sup_svc.list_jobs(limit=limit) if sup_svc else []
            self._send_json(200, resp)
            return

        # Get job
        if path.startswith("/api/jobs/"):
            job_id = path.removeprefix("/api/jobs/").strip("/")
            try:
                view = self.store.view_job(job_id)
                self._send_json(200, view)
            except FileNotFoundError:
                self._send_json(404, {"error": f"Job '{job_id}' not found"})
            except ValueError as e:
                self._send_json(400, {"error": str(e)})
            return

        # Supervisor CLI jobs from orchestra.db
        if path == "/api/supervisor/jobs":
            raw_limit = query.get("limit", ["50"])[0]
            try:
                limit = int(raw_limit)
            except (ValueError, TypeError):
                self._send_json(400, {"error": "Invalid 'limit' query parameter (must be an integer)"})
                return
            if limit < 1 or limit > 200:
                self._send_json(400, {"error": "Parameter 'limit' must be between 1 and 200"})
                return
            sup_svc = getattr(self, "supervisor_query", None)
            jobs = sup_svc.list_jobs(limit=limit) if sup_svc else []
            self._send_json(200, {"jobs": jobs, "source": "orchestra.db"})
            return

        if path.startswith("/api/supervisor/jobs/"):
            job_id = path.removeprefix("/api/supervisor/jobs/").strip("/")
            sup_svc = getattr(self, "supervisor_query", None)
            if not sup_svc:
                self._send_json(404, {"error": "Supervisor query service unavailable"})
                return
            try:
                view = sup_svc.get_job(job_id)
                self._send_json(200, view)
            except FileNotFoundError as exc:
                self._send_json(404, {"error": str(exc)})
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
            return

        # Registry
        if path == "/api/registry":
            kind = query.get("kind", [None])[0]
            project = query.get("project", [None])[0]
            role = query.get("role", [None])[0]
            items = self.store.registry.list_assets(kind=kind, project=project, role=role)
            self._send_json(200, {"items": items})
            return

        # Static file delivery with CSRF token substitution
        if path in ("/", "/index.html", "/dashboard.html"):
            html_file = STATIC_DIR / "dashboard.html"
            if not html_file.is_file():
                self.send_error(404, "File not found")
                return
            raw_html = html_file.read_text(encoding="utf-8")
            rendered = raw_html.replace("{{CSRF_TOKEN}}", getattr(self, "server_csrf_token", ""))
            data = rendered.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        if path == "/dashboard.css":
            self._send_file(STATIC_DIR / "dashboard.css", "text/css; charset=utf-8")
            return
        if path == "/dashboard.js":
            self._send_file(STATIC_DIR / "dashboard.js", "application/javascript; charset=utf-8")
            return

        self.send_error(404, "Endpoint not found")

    def do_POST(self) -> None:
        sec_err = self._validate_csrf_and_security(is_post=True)
        if sec_err:
            self._send_json(sec_err[0], sec_err[1])
            return

        parsed = urlsplit(self.path)
        path = parsed.path

        # Create job
        if path == "/api/jobs":
            try:
                body = self._read_json_body()
                case_id = str(body.get("case_id", "DISPATCH-001"))
                scenario = str(body.get("scenario", "")).strip()
                raw_ttl = body.get("ttl", body.get("timeout_seconds", 300))
                try:
                    ttl = int(raw_ttl)
                except (ValueError, TypeError):
                    self._send_json(400, {"error": "Invalid ttl/timeout_seconds (must be an integer)"})
                    return
                ttl = max(1, min(3600, ttl))
                job_id = body.get("job_id")
                provider_map = body.get("provider_map")
                model = body.get("model")
                job_view = self.store.create_job(
                    case_id=case_id,
                    scenario=scenario,
                    ttl_seconds=ttl,
                    job_id=job_id,
                    provider_map=provider_map,
                    model=model,
                )
                self._send_json(201, job_view)
            except Exception as e:
                self._send_json(400, {"error": str(e)})
            return

        # Submit response to job
        match_submit = re.fullmatch(r"/api/jobs/([0-9a-zA-Z_-]+)/(submit|reply)", path)
        if match_submit:
            job_id = match_submit.group(1)
            try:
                body = self._read_json_body()
                resp_payload = body.get("response", body)
                allow_overwrite = bool(body.get("allow_overwrite", False))
                view = self.store.submit_reply(job_id, resp_payload, allow_overwrite=allow_overwrite)
                self._send_json(200, {
                    "ok": True,
                    "job_id": job_id,
                    "status": view["status"],
                    "accepted_role": resp_payload.get("context_id"),
                })
            except FileNotFoundError:
                self._send_json(404, {"error": f"Job '{job_id}' not found"})
            except ValueError as e:
                err_msg = str(e)
                status = 409 if err_msg.startswith("Conflict:") else 400
                self._send_json(status, {"error": err_msg})
            return

        # Registry add
        if path == "/api/registry":
            try:
                body = self._read_json_body()
                entry = self.store.registry.add_asset(body)
                self._send_json(201, {"ok": True, "asset": entry})
            except Exception as e:
                self._send_json(400, {"error": str(e)})
            return

        # Update Working Directory (strict PathGuard validation)
        if path == "/api/workdir":
            try:
                body = self._read_json_body()
                candidate = body.get("working_directory", body.get("workdir", body.get("path", "")))
                candidate_role = str(
                    self.headers.get("X-Orchestra-Role")
                    or body.get("user_role")
                    or body.get("role")
                    or "operator"
                ).strip().lower()
                if candidate_role == "reviewer":
                    if not self._is_valid_reviewer():
                        self._send_json(403, {"error": "Forbidden: 'reviewer' operations require a valid X-Orchestra-Reviewer-Token header"})
                        return
                    role = "reviewer"
                else:
                    role = "operator"
                info = self.store.settings.set_workdir(candidate, role=role)
                self._send_json(200, {"ok": True, **info})
            except PathViolation as e:
                self._send_json(403, {"error": str(e), "code": e.code})
            except Exception as e:
                self._send_json(400, {"error": str(e)})
            return

        # Update Dashboard Settings or Model Policy Overrides
        if path in ("/api/settings", "/api/settings/model-policy"):
            try:
                body = self._read_json_body()
                requested_role = str(
                    self.headers.get("X-Orchestra-Role")
                    or body.get("user_role")
                    or body.get("role")
                    or "operator"
                ).strip().lower()

                wants_reviewer = (
                    requested_role == "reviewer"
                    or str(body.get("role") or "").strip().lower() == "reviewer"
                    or str(body.get("user_role") or "").strip().lower() == "reviewer"
                    or "model_policy_overrides" in body
                    or path == "/api/settings/model-policy"
                )
                if wants_reviewer:
                    if not self._is_valid_reviewer():
                        self._send_json(403, {"error": "Forbidden: 'reviewer' operations require a valid X-Orchestra-Reviewer-Token header"})
                        return
                    role = "reviewer"
                else:
                    role = "operator"

                if path == "/api/settings/model-policy":
                    updated_pol = self.store.settings.set_model_policy_overrides(body, role=role)
                    self._send_json(200, {"ok": True, "model_policy_overrides": updated_pol})
                    return

                updated = self.store.settings.update_settings(
                    body,
                    role=role,
                    external_registry=self.store.external_mcp,
                )
                self._send_json(200, updated)
            except PermissionError as e:
                self._send_json(403, {"error": str(e)})
            except PathViolation as e:
                self._send_json(403, {"error": str(e), "code": e.code})
            except Exception as e:
                self._send_json(400, {"error": str(e)})
            return

        # Register External MCP Server (stores in .runtime/mcp_configs/external.json + DB mirror)
        if path == "/api/mcp/external":
            try:
                body = self._read_json_body()
                entry = self.store.external_mcp.register_server(body)
                self.store.settings._set_raw(
                    "external_mcp_servers",
                    self.store.external_mcp._read_raw().get("mcpServers", {}),
                    role="operator",
                )
                self._send_json(201, {
                    "ok": True,
                    "server": entry,
                    "servers": self.store.external_mcp.list_servers(redact_secrets=True),
                })
            except PathViolation as e:
                self._send_json(403, {"error": str(e), "code": e.code})
            except Exception as e:
                self._send_json(400, {"error": str(e)})
            return

        # Probe External MCP Server (e.g. Lnwjud) - locked down to prevent arbitrary command execution
        if path == "/api/mcp/external/probe":
            try:
                body = self._read_json_body()
                name = str(body.get("name", "")).strip()
                srv = None
                if name:
                    srv = self.store.external_mcp.get_server(name, redact_secrets=False) or BUILTIN_PRESETS.get(name)
                if srv is None:
                    if body.get("command"):
                        self._send_json(403, {"error": "Forbidden: Probing arbitrary unregistered commands is blocked"})
                        return
                    self._send_json(404, {"error": f"External MCP server '{name}' not found"})
                    return
                workdir = self.store.settings.get_workdir()["working_directory"]
                timeout_val = max(1.0, min(3600.0, float(body.get("timeout", 5.0))))
                probe = probe_external_mcp(
                    srv,
                    live_handshake=bool(body.get("live_handshake", False)),
                    timeout=timeout_val,
                    cwd=workdir,
                )
                self._send_json(200, {"ok": True, "probe": probe})
            except Exception as e:
                self._send_json(400, {"error": str(e)})
            return

        # Delete External MCP Server via POST fallback
        if path == "/api/mcp/external/delete":
            try:
                body = self._read_json_body()
                name = str(body.get("name", "")).strip()
                removed = self.store.external_mcp.remove_server(name)
                if not removed:
                    self._send_json(404, {"error": f"External MCP server '{name}' not found"})
                    return
                self.store.settings._set_raw(
                    "external_mcp_servers",
                    self.store.external_mcp._read_raw().get("mcpServers", {}),
                    role="operator",
                )
                self._send_json(200, {"ok": True, "removed": name, "servers": self.store.external_mcp.list_servers(redact_secrets=True)})
            except Exception as e:
                self._send_json(400, {"error": str(e)})
            return

        self.send_error(404, "Endpoint not found")

    def do_DELETE(self) -> None:
        sec_err = self._validate_csrf_and_security(is_post=False)
        if sec_err:
            self._send_json(sec_err[0], sec_err[1])
            return

        parsed = urlsplit(self.path)
        path = parsed.path
        if path.startswith("/api/mcp/external/"):
            name = path.removeprefix("/api/mcp/external/").strip("/")
            removed = self.store.external_mcp.remove_server(name)
            if not removed:
                self._send_json(404, {"error": f"External MCP server '{name}' not found"})
                return
            self.store.settings._set_raw(
                "external_mcp_servers",
                self.store.external_mcp._read_raw().get("mcpServers", {}),
                role="operator",
            )
            self._send_json(200, {"ok": True, "removed": name, "servers": self.store.external_mcp.list_servers(redact_secrets=True)})
            return
        self.send_error(404, "Endpoint not found")


class DashboardServer:
    """Thread-safe encapsulation of the local dashboard HTTP server."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 8765,
        storage_dir: Optional[Path] = None,
        *,
        workspace_root: Optional[Path] = None,
        external_mcp_path: Optional[Path] = None,
        settings_db_path: Optional[Path] = None,
        supervisor_runtime_root: Optional[Path] = None,
    ):
        if host not in ("127.0.0.1", "localhost"):
            raise ValueError("Dashboard server must bind strictly to 127.0.0.1")
        self.host = "127.0.0.1"
        self.requested_port = port
        self.workspace_root = Path(workspace_root).resolve() if workspace_root else REPO_ROOT
        self.storage_dir = Path(storage_dir) if storage_dir else (REPO_ROOT / ".runtime" / "webui_hub")
        self.store = HubStore(
            self.storage_dir,
            workspace_root=self.workspace_root,
            external_mcp_path=external_mcp_path,
            settings_db_path=settings_db_path,
        )

        if supervisor_runtime_root is not None:
            self.supervisor_runtime_root = Path(supervisor_runtime_root).resolve()
        elif storage_dir is not None and (
            (Path(storage_dir).resolve().parent / "state" / "orchestra.db").exists()
            or Path(storage_dir).name == "webui_hub"
        ):
            self.supervisor_runtime_root = Path(storage_dir).resolve().parent
        elif storage_dir is not None and (Path(storage_dir).resolve() / "state" / "orchestra.db").exists():
            self.supervisor_runtime_root = Path(storage_dir).resolve()
        else:
            self.supervisor_runtime_root = self.workspace_root / ".runtime"

        self.supervisor_query = SupervisorQueryService(self.supervisor_runtime_root)

        self.csrf_token = secrets.token_urlsafe(32)
        key_file = (self.storage_dir.parent / "keys" / "reviewer.key") if self.storage_dir else None
        self.reviewer_token = load_or_create_reviewer_token(key_file)

        csrf_tok = self.csrf_token
        rev_tok = self.reviewer_token
        sup_query = self.supervisor_query

        class CustomHandler(DashboardHandler):
            store = self.store
            server_csrf_token = csrf_tok
            reviewer_token = rev_tok
            supervisor_query = sup_query

        self.httpd = ThreadingHTTPServer((self.host, self.requested_port), CustomHandler)
        self.port = self.httpd.server_port
        self._thread: Optional[threading.Thread] = None

    def start_background(self) -> None:
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self._thread.start()

    def shutdown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        if self._thread:
            self._thread.join(timeout=2)
        self.store.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="WebUI Control AI Local Dashboard")
    parser.add_argument("--port", type=int, default=8765, help="Port to listen on (default 8765)")
    parser.add_argument("--dir", type=Path, default=None, help="Directory for storing job states")
    args = parser.parse_args()

    server = DashboardServer(port=args.port, storage_dir=args.dir)
    print(f"WebUI Orchestra Dashboard running at http://127.0.0.1:{server.port}/")
    try:
        server.httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down dashboard...")
        server.shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(main())
