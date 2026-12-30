"""Universal MCP Server for WebUI Control AI.

Enables ANY agent (OpenCode, Antigravity, Hermes, DSH, Claude, ChatGPT)
to act as Orchestrator or Worker over standard JSON-RPC 2.0 stdio MCP.
"""
from __future__ import annotations

import base64
import concurrent.futures
import hashlib
import json
import os
import re
import shutil
import sqlite3
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import uuid

from src.handoff.verifier import parse_handoff
from src.orchestra.supervisor import Supervisor
from src.orchestra.action_policy import ActionPolicy
from src.orchestra.operator_approval import OperatorApprovalService
from src.orchestra.collaboration_contract import SharedCollaborationStore, SharedContractAdapter
from src.orchestra.context_continuity import (
    ContextCapacityMonitor,
    ContextContinuityManager,
    RelayContextLauncher,
    RelayRestoreVerifier,
    RelayTabCloser,
)
from src.mcp.proxy_mcp import ExternalMCPProxy
from src.qa.runner import redact
from src.sandbox.path_guard import PathPolicy, PathViolation, is_reparse_point, validate_relative_path
from src.sandbox.workdir_guard import get_protected_roots, validate_sandbox_dir
from src.workers.base import (
    STATUS_AWAITING_WEBUI_PACKET,
    STATUS_BLOCKED_TOOL_UNAVAILABLE,
    STATUS_CANCELLED,
    STATUS_COMPLETED,
    STATUS_FAILED,
    STATUS_TIMEOUT,
    WorkerResult,
)
from src.workers.cli_harness_worker import (
    ARGON_BLOCK_MESSAGE,
    CLIS,
    CLIHarnessWorker,
    _is_pid_alive,
    probe_harness,
    validate_model_policy,
)
from src.workers.mock_worker import MockWorker
from src.workers.webui_cdp_worker import (
    WebUICDPWorker,
)
from src.workers.webui_packet_worker import (
    DEFAULT_ROLES,
    DEFAULT_TASKS,
    PROTOCOL,
    PROVIDERS,
    WebUIPacketWorker,
    make_packet,
    prompt_for,
    verify_and_import_response,
)
from src.mcp.proxy_mcp import BUILTIN_PRESETS, probe_approved_external
from src.webui.dashboard_server import HubStore

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
DEFAULT_HUB_STORE = REPO_ROOT / ".runtime" / "webui_hub"
_SAFE_JOB_ID_RE = re.compile(r"^[0-9a-zA-Z_-]{1,64}$")
_SAFE_CONTENT_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.\-:]{1,128}$")
_SAFE_CLI_HARNESSES = ("antigravity", "opencode", "hermes", "dsh", "codex")
MAX_STDIN_LINE_BYTES = 256 * 1024


def _validate_job_id(raw_job_id: Any) -> str:
    """Validate an MCP job_id against strict path-safe identifier rules."""
    job_id = str(raw_job_id) if raw_job_id is not None else ""
    if not _SAFE_JOB_ID_RE.fullmatch(job_id) or ".." in job_id:
        raise ValueError(f"Invalid job_id (must match ^[0-9a-zA-Z_-]{{1,64}}$): {job_id!r}")
    return job_id

MCP_TOOLS = [
    {
        "name": "orchestra_doctor",
        "description": "Inspect supported CLI executable presence and WebUI configuration without launching processes or contacting browser endpoints.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "detailed": {"type": "boolean", "description": "Include full path and error details"}
            },
        },
    },
    {
        "name": "orchestra_list_jobs",
        "description": "List active and recent Supervisor SQLite and WebUI Hub jobs.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "description": "Maximum jobs to return (default 20)"}
            },
        },
    },
    {
        "name": "orchestra_get_supervisor_job",
        "description": "Inspect a Supervisor SQLite job along with its attempts, worker_result, qa_report, gate verdict, and handoff status.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "job_id": {"type": "string", "description": "Supervisor job identifier"},
            },
            "required": ["job_id"],
        },
    },
    {
        "name": "orchestra_job_status",
        "description": "Inspect live or completed Supervisor job status, active worker PID liveness, structured execution log entries, and gate verdict for idempotent polling/recovery.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "job_id": {"type": "string", "description": "Supervisor job identifier"},
            },
            "required": ["job_id"],
        },
    },
    {
        "name": "orchestra_create_webui_packet",
        "description": "Generate a cryptographically verified work packet for any of the 5 WebUI providers (ChatGPT, Claude, Gemini, GLM, DeepSeek).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "case_id": {"type": "string", "description": "Case or job identifier"},
                "provider": {
                    "type": "string",
                    "enum": list(PROVIDERS),
                    "description": "Target WebUI provider (chatgpt, claude, gemini, glm, deepseek)",
                },
                "context_id": {"type": "string", "description": "Role context ID (B, C, D)"},
                "role": {"type": "string", "description": "Descriptive role label (e.g. Analyst, Verifier)"},
                "scenario": {"type": "string", "description": "Input scenario or task brief"},
                "task": {"type": "string", "description": "Detailed task instructions"},
                "ttl_seconds": {"type": "integer", "description": "Validity window in seconds (default 300)"},
                "job_id": {"type": "string", "description": "Optional explicit job ID"},
            },
            "required": ["case_id", "provider", "scenario"],
        },
    },
    {
        "name": "orchestra_submit_webui_response",
        "description": "Validate and record a worker JSON response against its original work packet.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "job_id": {"type": "string", "description": "Job ID"},
                "response": {
                    "type": "object",
                    "description": "Worker JSON reply containing protocol, job_id, context_id, packet_sha256, status, finding, evidence, limitations",
                },
            },
            "required": ["job_id", "response"],
        },
    },
    {
        "name": "orchestra_probe_cli",
        "description": "Inspect a supported local CLI harness for executable presence only; no version execution.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "harness_name": {
                    "type": "string",
                    "enum": ["antigravity", "opencode", "hermes", "dsh", "codex"],
                    "description": "Name of the CLI harness to probe",
                }
            },
            "required": ["harness_name"],
        },
    },
    {
        "name": "orchestra_run_job",
        "description": "Submit a job to a local worker. Active CLI/CDP execution requires a trusted operator launch policy; otherwise request a DRAFT for operator review.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "job_id": {"type": "string", "description": "Job identifier"},
                "worker_type": {
                    "type": "string",
                    "description": "Worker type (mock, cli_harness, antigravity, opencode, hermes, dsh, codex, webui_cdp, webui_packet)",
                },
                "harness_name": {
                    "type": "string",
                    "description": "Harness name when worker_type is cli_harness (antigravity, opencode, hermes, dsh, codex)",
                },
                "model": {"type": "string", "description": "Worker model ID (defaults to gemini-4-hydrogen-medium for antigravity; for webui_cdp supports glm-5.3-flash, glm-5.3, glm-5.2, 5.3->5.2, deepseek-reasoner, deepseek-chat)"},
                "webui_model": {"type": "string", "description": "Explicit WebUI model selector or transition string (e.g. glm-5.2, glm-5.3, glm-5.3-flash, 5.3->5.2, deepseek-reasoner) when worker_type is webui_cdp"},
                "deepthink": {"type": "boolean", "description": "Enable or disable DeepSeek DeepThink reasoning mode when worker_type is webui_cdp"},
                "goal": {"type": "string", "description": "Goal or prompt for the worker"},
                "sandbox_dir": {"type": "string", "description": "Sandboxed directory path"},
                "allowed_write_paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Allowed relative write paths inside the sandbox",
                },
                "forbidden_write_roots": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Forbidden relative write roots inside the sandbox",
                },
                "allowed_read_paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Allowed relative read paths inside the sandbox",
                },
                "expected_content_token": {
                    "type": "string",
                    "description": "Optional deterministic token verified in produced output files during QA",
                },
                "batch_id": {"type": "string", "description": "Batch identifier for G7 batch gating"},
                "batch_ordinal": {"type": "integer", "description": "1-based ordinal within batch_id"},
                "project_id": {"type": "string", "description": "Project identifier"},
                "dependencies": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Predecessor job IDs that must reach HANDOFF_VERIFIED",
                },
                "action_grant": {"type": "string", "description": "Single-use operator-signed grant for the exact active dispatch arguments"},
                "require_human_approval": {
                    "type": "boolean",
                    "description": "When true, submit as DRAFT and wait for operator approval instead of programmatic approval",
                },
                "read_only": {
                    "type": "boolean",
                    "description": "Read-only prompt mode: verifies non-empty worker stdout/response_text instead of requiring output files",
                },
                "provider": {
                    "type": "string",
                    "description": "Target WebUI provider (chatgpt, claude, gemini, glm, deepseek) when worker_type is webui_cdp",
                },
                "approve_send": {
                    "type": "boolean",
                    "description": "Request sending via CDP, subject to trusted operator and worker authorization; does not itself grant permission.",
                },
                "cdp_port": {
                    "type": "integer",
                    "description": "Browser CDP port (default 9222) when worker_type is webui_cdp",
                },
                "auto_launch_browser": {
                    "type": "boolean",
                    "description": "Launch a non-destructive side-by-side CDP browser profile if cdp_port is closed (never closes existing browser)",
                },
                "auto_open_tab": {
                    "type": "boolean",
                    "description": "Automatically open the target provider tab over CDP if missing (default true)",
                },
                "allow_retry": {
                    "type": "boolean",
                    "description": "Allow retry when an existing job is in REWORK_REQUIRED state instead of returning cached status",
                },
                "mock_behavior": {"type": "string", "description": "Mock behavior mode (pass, fail, timeout, etc.) if worker_type is mock"},
                "timeout_seconds": {"type": "integer", "description": "Execution timeout in seconds"},
            },
            "required": ["worker_type", "goal"],
        },
    },
    {
        "name": "orchestra_get_workdir",
        "description": "Get the active working directory and allowed workspace root boundary (PathGuard enforced).",
        "inputSchema": {
            "type": "object",
            "properties": {},
        },
    },
    {
        "name": "orchestra_set_workdir",
        "description": "Set the active working directory inside the allowed workspace root (enforces strict PathGuard validation).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "working_directory": {
                    "type": "string",
                    "description": "Target working directory path (relative or absolute inside workspace root)",
                },
                "role": {
                    "type": "string",
                    "description": "Caller role (e.g. orchestrator, operator, reviewer)",
                },
            },
            "required": ["working_directory"],
        },
    },
    {
        "name": "orchestra_list_external_mcps",
        "description": "List registered external MCP servers and standard presets (filesystem, cross-context) from .runtime/mcp_configs/external.json.",
        "inputSchema": {
            "type": "object",
            "properties": {},
        },
    },
    {
        "name": "orchestra_probe_external_mcp",
        "description": "Probe an external MCP server (e.g. 'filesystem' or 'cross-context') for executable readiness and optional JSON-RPC handshake.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "Registered server name or preset (e.g. 'filesystem' or 'cross-context')"},
                "live_handshake": {"type": "boolean", "description": "Live handshake is operator-only; leave false for static readiness"},
            },
            "required": ["name"],
        },
    },
    {
        "name": "orchestra_collab_create_task",
        "description": "Create a Shared Cross-Context Collaboration Contract (v1.0) in the Shared Task State with immutable snapshot_hash.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "source": {"type": "object", "description": "{context_id, provider}"},
                "target": {"type": "object", "description": "{context_id, provider}"},
                "workspace": {"type": "string", "description": "Canonical workspace path (defaults to active working directory)"},
                "objective": {"type": "string"},
                "acceptance_criteria": {"type": "array", "items": {"type": "string"}},
                "worker": {"type": "string"},
                "allowed_actions": {"type": "array", "items": {"type": "string"}},
                "payload": {"type": "object"},
                "task_id": {"type": "string"},
                "correlation_id": {"type": "string"},
                "parent_task_id": {"type": "string"},
            },
            "required": ["source", "target", "objective", "acceptance_criteria", "worker", "allowed_actions"],
        },
    },
    {
        "name": "orchestra_collab_delegate_task",
        "description": "Delegate a Shared Task Contract to Context B via OperatorApprovalService (Scoped Session Grant + Per-Action Nonce) -> ActionPolicy -> ExternalMCPProxy transport.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "task_id": {"type": "string"},
                "session_grant_id": {"type": "string"},
                "action_nonce": {"type": "string"},
                "proxy_tool_name": {"type": "string"},
                "proxy_arguments": {"type": "object"},
                "workspace": {"type": "string"},
                "worker": {"type": "string"},
                "acting_context_id": {"type": "string"},
            },
            "required": ["task_id", "session_grant_id", "action_nonce", "proxy_tool_name", "proxy_arguments"],
        },
    },
    {
        "name": "orchestra_collab_get_task",
        "description": "Read a Shared Task Contract (v1.0) and optional immutable evidence/review history from Shared Task State.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "task_id": {"type": "string"},
                "include_history": {"type": "boolean"},
            },
            "required": ["task_id"],
        },
    },
    {
        "name": "orchestra_collab_submit_evidence",
        "description": "Submit structured evidence (artifacts, logs, test_results) from Context B with canonical SHA-256 evidence_hash linked to task_id and attempt.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "task_id": {"type": "string"},
                "submitted_by": {"type": "string"},
                "artifacts": {"type": "array"},
                "logs": {"type": "array"},
                "test_results": {"type": "array"},
            },
            "required": ["task_id", "submitted_by"],
        },
    },
    {
        "name": "orchestra_collab_review_task",
        "description": "Review submitted evidence (pinned by expected_evidence_hash) from Context A or operator and record ACCEPT or REWORK.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "task_id": {"type": "string"},
                "reviewed_by": {"type": "string"},
                "decision": {"type": "string", "enum": ["ACCEPT", "REWORK"]},
                "expected_evidence_hash": {"type": "string"},
                "rework_instructions": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["task_id", "reviewed_by", "decision", "expected_evidence_hash"],
        },
    },
    {
        "name": "orchestra_context_check_capacity",
        "description": "Assess provider context capacity (honest estimation with is_estimated flag) and evaluate migration threshold.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "context_id": {"type": "string"},
                "provider": {"type": "string"},
                "message_turns": {"type": "integer"},
                "total_chars": {"type": "integer"},
                "attachment_bytes": {"type": "integer"},
                "provider_warning": {"type": "boolean"},
                "reported_ratio": {"type": "number"},
                "warn_threshold": {"type": "number"},
                "migrate_threshold": {"type": "number"},
            },
            "required": ["context_id", "provider"],
        },
    },
    {
        "name": "orchestra_context_create_handoff",
        "description": "Create a verifiable Context Continuity Handoff Package (v1.0) anchored to live Shared Task State and Evidence.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "task_id": {"type": "string"},
                "project_id": {"type": "string"},
                "source_context_id": {"type": "string"},
                "completed_work": {"type": "array", "items": {"type": "string"}},
                "pending_work": {"type": "array", "items": {"type": "string"}},
                "blockers": {"type": "array", "items": {"type": "string"}},
                "project_instructions": {"type": "array", "items": {"type": "string"}},
                "decisions": {"type": "array", "items": {"type": "string"}},
                "constraints": {"type": "array", "items": {"type": "string"}},
                "important_findings": {"type": "array", "items": {"type": "string"}},
                "conversation_summary": {"type": "string"},
                "files": {"type": "array", "items": {"type": "string"}},
                "references": {"type": "array"},
                "next_action": {"type": "string"},
                "verification_required": {"type": "boolean"},
                "source_session_grant_id": {"type": "string"},
            },
            "required": ["task_id", "project_id", "source_context_id", "next_action"],
        },
    },
    {
        "name": "orchestra_context_launch_target",
        "description": "Launch and attest a real target WebUI context via the Authenticated Extension Relay (fail-closed; issues launch_attestation_hmac and restore_challenge_nonce).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "handoff_id": {"type": "string"},
                "target_context_id": {"type": "string"},
                "target_provider": {"type": "string"},
                "relay_port": {"type": "integer"},
            },
            "required": ["handoff_id", "target_context_id", "target_provider"],
        },
    },
    {
        "name": "orchestra_context_record_restore",
        "description": "Independently probe the Authenticated Extension Relay via RelayRestoreVerifier to verify target tab restore (zero caller self-attestation; enforces single-use expiring challenge nonce and document_binding match).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "handoff_id": {"type": "string"},
                "target_context_id": {"type": "string"},
                "target_provider": {"type": "string"},
                "relay_port": {"type": "integer"},
            },
            "required": ["handoff_id", "target_context_id", "target_provider"],
        },
    },
    {
        "name": "orchestra_context_confirm_handoff",
        "description": "Validate server-attested launch+restore HMACs and real OperatorApprovalService SQLite Session Grant, then atomically transfer authority and retire source context.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "handoff_id": {"type": "string"},
                "target_context_id": {"type": "string"},
                "target_provider": {"type": "string"},
                "expected_handoff_sha256": {"type": "string"},
                "verified_task_snapshot_hash": {"type": "string"},
                "verified_evidence_hash": {"type": ["string", "null"]},
                "target_session_grant_id": {"type": "string"},
                "restore_ack_hmac": {"type": "string"},
                "close_retired_tab": {"type": "boolean"},
                "relay_port": {"type": "integer"},
            },
            "required": [
                "handoff_id",
                "target_context_id",
                "target_provider",
                "expected_handoff_sha256",
                "verified_task_snapshot_hash",
                "target_session_grant_id",
                "restore_ack_hmac",
            ],
        },
    },
    {
        "name": "orchestra_context_abort_handoff",
        "description": "Safely abort a PENDING handoff and retain Source Context as ACTIVE.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "handoff_id": {"type": "string"},
                "reason": {"type": "string"},
            },
            "required": ["handoff_id"],
        },
    },
    {
        "name": "orchestra_context_get_lineage",
        "description": "Inspect full Context Registry lineage and handoff chain for a collaboration task.",
        "inputSchema": {
            "type": "object",
            "properties": {"task_id": {"type": "string"}},
            "required": ["task_id"],
        },
    },
]


def _read_json_file(path: Path) -> Optional[Any]:
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def _redact_obj(val: Any) -> Any:
    if isinstance(val, str):
        return redact(val)
    if isinstance(val, list):
        return [_redact_obj(x) for x in val]
    if isinstance(val, dict):
        return {k: _redact_obj(v) for k, v in val.items()}
    return val


def _build_cli_acceptance_check(
    allowed_write_paths: List[str],
    expected_content_token: Optional[str] = None,
    *,
    read_only: bool = False,
) -> str:
    """Build a deterministic non-trivial Python acceptance check for CLI/WebUI workers."""
    if read_only:
        payload = {"token": expected_content_token}
        cfg_b64 = base64.b64encode(json.dumps(payload, ensure_ascii=True).encode("utf-8")).decode("ascii")
        return (
            'python -c "import base64,json,os,pathlib;'
            f"cfg=json.loads(base64.b64decode('{cfg_b64}').decode());"
            "ev=os.environ.get('ORCHESTRA_EVIDENCE_DIR','');"
            "assert ev, 'ORCHESTRA_EVIDENCE_DIR missing';"
            "wr=json.loads((pathlib.Path(ev)/'worker_result.json').read_text(encoding='utf-8'));"
            "assert wr.get('status')=='COMPLETED', 'worker not COMPLETED';"
            "assert int(wr.get('exit_code') or 0)==0, 'nonzero exit';"
            "meta=wr.get('metadata') or {};"
            "txt=(str(meta.get('response_text') or '') or str(wr.get('stdout') or '')).strip();"
            "assert txt, 'empty worker response';"
            "tok=cfg.get('token');"
            "assert (not tok) or (tok in txt), 'expected token missing'\""
        )
    validated: List[str] = []
    for raw_p in allowed_write_paths:
        validated.append(validate_relative_path(str(raw_p), allow_glob=True))
    payload = {"paths": validated, "token": expected_content_token}
    cfg_b64 = base64.b64encode(json.dumps(payload, ensure_ascii=True).encode("utf-8")).decode("ascii")
    return (
        'python -c "import base64,json,pathlib;'
        f"cfg=json.loads(base64.b64decode('{cfg_b64}').decode());"
        "ps=[f for p in cfg['paths'] for f in (pathlib.Path('.').glob(p) if ('*' in p or '?' in p) else [pathlib.Path(p)]) if f.is_file()];"
        "assert ps and any(p.read_text(encoding='utf-8').strip() for p in ps), 'missing or empty output file';"
        "tok=cfg.get('token');"
        "assert (not tok) or any(tok in p.read_text(encoding='utf-8') for p in ps), 'expected token missing'\""
    )


def _load_runtime_execution_trace(
    sup_runtime: Path,
    job_id: str,
    wr_meta: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Load structured execution_log.jsonl entries and active_pid.json liveness safely."""
    candidate_dirs: List[Path] = []
    if isinstance(wr_meta, dict) and wr_meta.get("execution_log_path"):
        try:
            candidate_dirs.append(Path(str(wr_meta["execution_log_path"])).resolve().parent)
        except Exception:
            pass
    candidate_dirs.extend([
        sup_runtime / "evidence" / job_id,
        sup_runtime / "sandboxes" / job_id / f".evidence_{job_id}",
        REPO_ROOT / ".runtime" / "evidence" / job_id,
    ])

    seen_dirs = set()
    ordered_dirs: List[Path] = []
    for d in candidate_dirs:
        key = str(d)
        if key not in seen_dirs:
            seen_dirs.add(key)
            ordered_dirs.append(d)

    log_entries: List[Dict[str, Any]] = []
    found_log_path: Optional[str] = None
    for d in ordered_dirs:
        log_file = d / "execution_log.jsonl"
        if log_file.is_file():
            found_log_path = _relativize_runtime_path(str(log_file), sup_runtime)
            try:
                lines = log_file.read_text(encoding="utf-8", errors="replace").splitlines()
                for line in lines[-50:]:
                    raw = line.strip()
                    if not raw:
                        continue
                    try:
                        log_entries.append(_redact_obj(json.loads(raw)))
                    except Exception:
                        log_entries.append({"raw": redact(raw)})
            except Exception:
                pass
            break

    active_pid_info: Optional[Dict[str, Any]] = None
    for d in ordered_dirs:
        pid_file = d / "active_pid.json"
        if pid_file.is_file():
            data = _read_json_file(pid_file)
            if isinstance(data, dict):
                pid_val = data.get("pid")
                alive = _is_pid_alive(int(pid_val)) if isinstance(pid_val, int) or (isinstance(pid_val, str) and pid_val.isdigit()) else False
                active_pid_info = {
                    **_redact_obj(data),
                    "alive": alive,
                }
            break

    return {
        "execution_log": log_entries,
        "execution_log_path": found_log_path,
        "active_pid_info": active_pid_info,
    }


def _relativize_runtime_path(raw_path: Optional[str], sup_runtime: Path) -> Optional[str]:
    """Convert raw host filesystem paths inside runtime/repo roots into redacted relative strings."""
    if not raw_path or not isinstance(raw_path, str):
        return None
    try:
        candidate = Path(raw_path).resolve()
    except Exception:
        return redact(raw_path)
    for prefix, base in ((".runtime", sup_runtime.resolve()), ("repo", REPO_ROOT.resolve())):
        try:
            rel = candidate.relative_to(base)
            return redact(f"{prefix}/{rel.as_posix()}" if rel.parts else prefix)
        except ValueError:
            continue
    return redact(candidate.name or raw_path)


def _resolve_handoff_bundle(handoff_dir: Path) -> Dict[str, Any]:
    """Resolve handoff JSON and markdown preview deterministically across legacy and Phase-1 naming."""
    if not handoff_dir.is_dir():
        return {"exists": False, "handoff_json": None, "handoff_md_preview": None}

    handoff_json = _read_json_file(handoff_dir / "HANDOFF.json")
    if handoff_json is None:
        for jp in sorted(handoff_dir.glob("*.json")):
            handoff_json = _read_json_file(jp)
            if handoff_json is not None:
                break

    md_candidates: List[Path] = []
    md_candidates.extend(sorted(handoff_dir.glob("FULL_SUMMARY_HANDOFF_*.md")))
    md_candidates.extend(sorted(handoff_dir.glob("NEXT_CONTEXT_*.md")))
    if (handoff_dir / "NEXT_CONTEXT.md").is_file():
        md_candidates.append(handoff_dir / "NEXT_CONTEXT.md")
    md_candidates.extend(sorted(handoff_dir.glob("*.md")))

    handoff_md_file: Optional[Path] = None
    for mp in md_candidates:
        if mp.is_file():
            handoff_md_file = mp
            break

    handoff_md_preview: Optional[str] = None
    if handoff_md_file is not None:
        raw_md = handoff_md_file.read_text(encoding="utf-8")
        handoff_md_preview = redact(raw_md[:2000])
        if handoff_json is None:
            receipt, _ = parse_handoff(raw_md)
            if receipt is not None:
                handoff_json = receipt
            elif "```json" in raw_md:
                for block in re.findall(r"```json\s*(\{.*?\})\s*```", raw_md, re.DOTALL):
                    try:
                        parsed = json.loads(block)
                        if isinstance(parsed, dict) and (
                            "job_id" in parsed or "status" in parsed or "artifact_id" in parsed
                        ):
                            handoff_json = parsed
                            break
                    except Exception:
                        continue

    return {
        "exists": bool(handoff_json is not None or handoff_md_file is not None),
        "handoff_json": _redact_obj(handoff_json),
        "handoff_md_preview": handoff_md_preview,
    }


def _query_supervisor_job_fallback(sup_runtime: Path, job_id: str) -> Dict[str, Any]:
    """Read-only SQLite + evidence query fallback when SupervisorQueryService is unavailable."""
    db_path = sup_runtime / "state" / "orchestra.db"
    if not db_path.is_file():
        raise FileNotFoundError("Supervisor database not available")
    conn = sqlite3.connect(f"file:{db_path.as_posix()}?mode=ro", uri=True, timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        crow = conn.execute("SELECT * FROM job_contracts WHERE job_id=?", (job_id,)).fetchone()
        srow = conn.execute("SELECT * FROM job_states WHERE job_id=?", (job_id,)).fetchone()
        if crow is None or srow is None:
            raise FileNotFoundError(f"Unknown supervisor job: {job_id}")
        contract = json.loads(crow["contract_json"])
        att_rows = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM job_attempts WHERE job_id=? ORDER BY attempt_num ASC",
                (job_id,),
            ).fetchall()
        ]
        audit_events = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM audit_events WHERE job_id=? ORDER BY event_seq ASC",
                (job_id,),
            ).fetchall()
        ]
    finally:
        conn.close()

    attempts: List[Dict[str, Any]] = []
    latest_evidence: Dict[str, Any] = {"worker_result": None, "qa_report": None, "gate": None, "diff": None}
    for att in att_rows:
        att_num = att["attempt_num"]
        if att.get("sandbox_path"):
            att["sandbox_path"] = _relativize_runtime_path(att["sandbox_path"], sup_runtime)
        if att.get("diff_patch_path"):
            att["diff_patch_path"] = _relativize_runtime_path(att["diff_patch_path"], sup_runtime)
        ev_dir = sup_runtime / "evidence" / job_id / f"attempt-{att_num}"
        wr = _read_json_file(ev_dir / "worker_result.json")
        qa = _read_json_file(ev_dir / "qa_report.json")
        if isinstance(qa, dict) and qa.get("sandbox_dir"):
            qa["sandbox_dir"] = _relativize_runtime_path(qa["sandbox_dir"], sup_runtime)
        gt = _read_json_file(ev_dir / "gate.json")
        df = _read_json_file(ev_dir / "diff.json")
        ev_bundle = {
            "worker_result": _redact_obj(wr),
            "qa_report": _redact_obj(qa),
            "gate": _redact_obj(gt),
            "diff": _redact_obj(df),
        }
        attempts.append({**_redact_obj(att), **ev_bundle})
        latest_evidence = ev_bundle

    handoff_bundle = _resolve_handoff_bundle(sup_runtime / "handoffs" / job_id)

    wr_meta = ((latest_evidence.get("worker_result") or {}).get("metadata") or {})
    gate_verdict = (latest_evidence.get("gate") or {}).get("verdict")
    cur_state = srow["current_state"]
    approved_by = crow["approved_by"]
    approval_state = crow["approval_state"]
    app_prov = contract.get("approval_provenance") or (
        "programmatic_mcp"
        if (str(approved_by or "").startswith("mcp:") or approved_by == "mcp-orchestrator")
        else "human_or_cli"
    )
    status_badge = (
        "TECHNICAL_GATE_ACCEPTED"
        if cur_state == "ACCEPTED"
        else ("HANDOFF_VERIFIED" if cur_state == "HANDOFF_VERIFIED" else cur_state)
    )
    return {
        "job_id": job_id,
        "source_type": "supervisor_cli",
        "batch_id": crow["batch_id"],
        "batch_ordinal": crow["batch_ordinal"],
        "project_id": crow["project_id"],
        "worker_type": contract.get("worker_type"),
        "harness_name": contract.get("harness_name"),
        "model_requested": wr_meta.get("model_requested") or contract.get("webui_model") or contract.get("model"),
        "model_resolved": wr_meta.get("model_resolved"),
        "model_provider_id": wr_meta.get("model_provider_id"),
        "model_selection_verified": bool(wr_meta.get("model_selection_verified", False)),
        "approval_state": approval_state,
        "approved_by": approved_by,
        "approval_provenance": app_prov,
        "current_state": cur_state,
        "status_badge": status_badge,
        "active_attempt_id": srow["active_attempt_id"],
        "rework_count": srow["rework_count"],
        "infra_retry_count": srow["infra_retry_count"],
        "gate_verdict": gate_verdict,
        "handoff_verified": cur_state == "HANDOFF_VERIFIED",
        "created_at": crow["approved_at"] or srow["updated_at"],
        "updated_at": srow["updated_at"],
        "goal": redact(str(contract.get("goal", ""))),
        "contract": _redact_obj(contract),
        "attempts": attempts,
        "latest_evidence": latest_evidence,
        "handoff": handoff_bundle,
        "audit_events": _redact_obj(audit_events),
    }


class OrchestraMCPServer:
    """Stdio JSON-RPC 2.0 MCP server implementation."""

    def __init__(
        self,
        hub_store_dir: Optional[Path] = None,
        *,
        workspace_root: Optional[Path] = None,
        external_mcp_path: Optional[Path] = None,
        settings_db_path: Optional[Path] = None,
    ):
        # This is an operator launch policy, never a caller-provided tool argument.
        self._allow_active_execution = os.environ.get("ORCHESTRA_MCP_ALLOW_ACTIVE_EXECUTION") == "1"
        self._action_key = os.environ.get("ORCHESTRA_ACTION_SIGNING_KEY", "")
        self._hub_store_dir_arg = hub_store_dir
        self.hub_store = HubStore(
            hub_store_dir or DEFAULT_HUB_STORE,
            workspace_root=workspace_root,
            external_mcp_path=external_mcp_path,
            settings_db_path=settings_db_path,
        )

    def _resolve_sup_runtime(self) -> Path:
        if self._hub_store_dir_arg is None:
            return REPO_ROOT / ".runtime"
        hub_dir = self.hub_store.dir.resolve()
        if hub_dir == DEFAULT_HUB_STORE.resolve():
            return REPO_ROOT / ".runtime"
        if hub_dir.name == "webui_hub":
            return hub_dir.parent
        return hub_dir / "mcp_supervisor"

    def _action_policy(self) -> ActionPolicy:
        return ActionPolicy.for_runtime(self._resolve_sup_runtime(), self._action_key)

    def _collab_store(self) -> SharedCollaborationStore:
        return SharedCollaborationStore(self._resolve_sup_runtime())

    def _collab_adapter(self) -> SharedContractAdapter:
        sup_runtime = self._resolve_sup_runtime()
        approval = OperatorApprovalService(
            sup_runtime,
            repo_root=self.hub_store.workspace_root,
            signing_key=self._action_key,
        )
        proxy = ExternalMCPProxy(
            config_path=self.hub_store.external_mcp.file_path,
            workspace_root=self.hub_store.workspace_root,
            default_cwd=str(self.hub_store.workspace_root),
            action_runtime=sup_runtime,
        )
        return SharedContractAdapter(
            runtime_root=sup_runtime,
            repo_root=self.hub_store.workspace_root,
            approval_service=approval,
            proxy=proxy,
            store=self._collab_store(),
        )

    def handle_message(self, message: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if not isinstance(message, dict):
            return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}

        msg_id = message.get("id")
        method = message.get("method")
        if "params" in message and message["params"] is not None and not isinstance(message["params"], dict):
            return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32602, "message": "Invalid params: must be an object"}}
        params = message.get("params") or {}

        # Notifications (no id)
        if msg_id is None:
            if method in ("notifications/initialized", "initialized"):
                return None
            return None

        # Standard RPC calls
        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {
                        "name": "orchestra-mcp",
                        "version": "1.0.0",
                    },
                },
            }

        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {"tools": MCP_TOOLS},
            }

        if method == "tools/call":
            tool_name = params.get("name")
            if not isinstance(tool_name, str) or not tool_name:
                return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32602, "message": "Invalid params: tool name required"}}
            raw_args = params.get("arguments")
            if raw_args is None:
                args = {}
            elif isinstance(raw_args, dict):
                args = raw_args
            else:
                return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32602, "message": "Invalid params: arguments must be an object"}}
            try:
                result_content = self._call_tool(tool_name, args)
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(result_content, ensure_ascii=False, indent=2)}],
                        "isError": False,
                    },
                }
            except Exception as e:
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [{"type": "text", "text": f"Tool execution failed: {redact(str(e))}"}],
                        "isError": True,
                    },
                }

        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {"code": -32601, "message": f"Method '{method}' not found"},
        }

    def _call_tool(self, name: str, args: Dict[str, Any]) -> Any:
        if name == "orchestra_doctor":
            harnesses = ("antigravity", "opencode", "hermes", "dsh", "codex")
            with concurrent.futures.ThreadPoolExecutor(max_workers=5) as executor:
                futures = {h: executor.submit(probe_harness, h, live=False) for h in harnesses}
                cli_probes = {h: futures[h].result() for h in harnesses}
            webui_probe = {"probe_mode": "static", "cdp_available": None,
                           "ready": None, "error": "Live browser discovery is operator-only"}
            return {
                "status": "ok",
                "clis": cli_probes,
                "webuis": {
                    "supported_providers": list(PROVIDERS),
                    "cdp_probe": webui_probe,
                },
            }

        if name == "orchestra_list_jobs":
            try:
                limit = int(args.get("limit", 20))
            except (TypeError, ValueError) as exc:
                raise ValueError("limit must be an integer") from exc
            limit = max(1, min(200, limit))
            hub_jobs = self.hub_store.list_jobs(limit=limit)
            db_jobs: List[Dict[str, Any]] = []
            sup_runtime = self._resolve_sup_runtime()
            db_path = sup_runtime / "state" / "orchestra.db"
            if db_path.is_file():
                conn = sqlite3.connect(f"file:{db_path.as_posix()}?mode=ro", uri=True, timeout=5.0)
                conn.row_factory = sqlite3.Row
                try:
                    rows = conn.execute(
                        """
                        SELECT c.job_id, c.batch_id, c.batch_ordinal, c.project_id,
                               s.current_state, c.approval_state, c.approved_by,
                               s.active_attempt_id, s.rework_count, s.infra_retry_count,
                               s.updated_at
                        FROM job_contracts c
                        JOIN job_states s ON c.job_id = s.job_id
                        ORDER BY s.updated_at DESC, c.rowid DESC
                        LIMIT ?
                        """,
                        (limit,),
                    ).fetchall()
                    db_jobs = [
                        _redact_obj(
                            {
                                "job_id": r["job_id"],
                                "batch_id": r["batch_id"],
                                "batch_ordinal": r["batch_ordinal"],
                                "project_id": r["project_id"],
                                "current_state": r["current_state"],
                                "status": r["current_state"],
                                "approval_state": r["approval_state"],
                                "approved_by": r["approved_by"],
                                "active_attempt_id": r["active_attempt_id"],
                                "rework_count": r["rework_count"],
                                "infra_retry_count": r["infra_retry_count"],
                                "updated_at": r["updated_at"],
                                "source_type": "supervisor_cli",
                            }
                        )
                        for r in rows
                    ]
                finally:
                    conn.close()
            return {
                "hub_jobs": hub_jobs,
                "db_jobs": db_jobs,
            }

        if name in ("orchestra_get_supervisor_job", "orchestra_job_status"):
            job_id = _validate_job_id(args.get("job_id"))
            sup_runtime = self._resolve_sup_runtime()
            try:
                from src.webui.dashboard_server import SupervisorQueryService
            except ImportError:
                SupervisorQueryService = None  # type: ignore[assignment]
            if SupervisorQueryService is not None:
                info = SupervisorQueryService(sup_runtime).get_job(job_id)
            else:
                info = _query_supervisor_job_fallback(sup_runtime, job_id)
            if isinstance(info, dict):
                wr = ((info.get("latest_evidence") or {}).get("worker_result") or {})
                wr_meta = wr.get("metadata") if isinstance(wr, dict) else None
                trace = _load_runtime_execution_trace(sup_runtime, job_id, wr_meta)
                info = {
                    **info,
                    "execution_log": trace["execution_log"],
                    "execution_log_path": trace["execution_log_path"],
                    "active_pid_info": trace["active_pid_info"],
                }
                if name == "orchestra_job_status":
                    info.setdefault("ok", True)
            return info

        if name == "orchestra_create_webui_packet":
            raw_job_id = args.get("job_id")
            if raw_job_id is not None:
                job_id = _validate_job_id(raw_job_id)
            else:
                job_id = uuid.uuid4().hex
            case_id = args["case_id"]
            provider = args["provider"].lower()
            context_id = args.get("context_id", "B")
            role = args.get("role", DEFAULT_ROLES.get(context_id, "Analyst"))
            scenario = args["scenario"]
            task = args.get("task", DEFAULT_TASKS.get(context_id, "Analyze scenario"))
            ttl = int(args.get("ttl_seconds", 300))

            packet = make_packet(
                job_id=job_id,
                case_id=case_id,
                context_id=context_id,
                role=role,
                provider=provider,
                scenario=scenario,
                task=task,
                ttl_seconds=ttl,
            )
            prompt_text = prompt_for(packet)

            # Record in HubStore bundle
            try:
                self.hub_store.create_job(
                    case_id=case_id,
                    scenario=scenario,
                    ttl_seconds=ttl,
                    job_id=job_id,
                    provider_map={context_id: provider},
                )
            except Exception:
                pass

            return {
                "job_id": job_id,
                "context_id": context_id,
                "provider": provider,
                "packet": packet,
                "prompt": prompt_text,
                "packet_sha256": packet["packet_sha256"],
            }

        if name == "orchestra_submit_webui_response":
            job_id = _validate_job_id(args.get("job_id"))
            resp = args["response"]
            result = self.hub_store.submit_reply(job_id, resp)
            return {
                "ok": True,
                "job_id": job_id,
                "status": result["status"],
                "accepted_role": resp.get("context_id"),
            }

        if name == "orchestra_probe_cli":
            harness = args["harness_name"]
            if not isinstance(harness, str) or harness not in _SAFE_CLI_HARNESSES:
                raise ValueError("Unknown CLI harness")
            return probe_harness(harness, live=False)

        if name == "orchestra_run_job":
            for key in ("require_human_approval", "approve_send", "auto_launch_browser", "auto_open_tab", "read_only", "allow_retry", "deepthink"):
                if key in args and type(args[key]) is not bool:
                    raise ValueError(f"{key} must be a boolean")
            if not isinstance(args.get("worker_type"), str) or not isinstance(args.get("goal"), str):
                raise ValueError("worker_type and goal must be strings")
            wtype = args["worker_type"].strip().lower()
            goal = args["goal"]
            active = wtype in (*_SAFE_CLI_HARNESSES, "cli_harness", "webui_cdp")
            args = dict(args)
            grant = args.pop("action_grant", None)
            dispatch_guard = dispatch_scope = running_guard = running_scope = None
            if active and args.get("require_human_approval") is not True:
                if not self._allow_active_execution:
                    raise PermissionError("Active MCP execution disabled by operator launch policy; submit a draft for operator review")
                action_policy = self._action_policy()
                receipt = action_policy.consume("orchestra_run_job", args, grant)
                def dispatch_guard():
                    action_policy.check_current(receipt)
                def dispatch_scope():
                    return action_policy.dispatch_scope(receipt)
                def running_guard():
                    action_policy.check_running(receipt)
                def running_scope():
                    return action_policy.running_scope(receipt)
            raw_job_id = args.get("job_id")
            if raw_job_id is None:
                job_id = f"job-{uuid.uuid4().hex[:8]}"
            else:
                job_id = _validate_job_id(raw_job_id)

            raw_sandbox = args.get("sandbox_dir")
            if raw_sandbox is None or not str(raw_sandbox).strip():
                candidate_sandbox = str(REPO_ROOT / ".runtime" / "sandboxes" / job_id)
            else:
                candidate_sandbox = str(raw_sandbox)
            sandbox_path = validate_sandbox_dir(
                candidate_sandbox,
                workspace_root=REPO_ROOT,
                require_sandbox_subroot=True,
                create=True,
            )
            if sandbox_path.resolve() == Path(tempfile.gettempdir()).resolve():
                raise ValueError("sandbox_dir cannot be the system temp root itself")

            raw_timeout = int(args["timeout_seconds"] if args.get("timeout_seconds") is not None else 120)
            timeout = max(1, min(3600, raw_timeout))

            read_only = bool(args.get("read_only", False))
            if read_only:
                if args.get("allowed_write_paths") is not None:
                    allowed_write_paths = list(args.get("allowed_write_paths") or [])
                elif wtype in ("webui_cdp", "webui_packet"):
                    allowed_write_paths = ["packet_*.json", "prompt_*.txt"]
                else:
                    allowed_write_paths = []
            else:
                if args.get("allowed_write_paths") is not None:
                    allowed_write_paths = list(args.get("allowed_write_paths") or [])
                elif wtype in ("webui_cdp", "webui_packet"):
                    allowed_write_paths = ["packet_*.json", "prompt_*.txt", "solution.txt", "result.txt", "output.txt"]
                else:
                    allowed_write_paths = ["solution.txt", "result.txt", "output.txt"]

            forbidden_write_roots = list(args.get("forbidden_write_roots") or [])
            expected_token_raw = args.get("expected_content_token")
            expected_content_token: Optional[str] = None
            if expected_token_raw is not None:
                if not isinstance(expected_token_raw, str) or not _SAFE_CONTENT_TOKEN_RE.fullmatch(expected_token_raw):
                    raise ValueError("Invalid expected_content_token (must match ^[A-Za-z0-9_.\\-:]{1,128}$)")
                expected_content_token = expected_token_raw

            PathPolicy(
                allowed_write_paths,
                forbidden_write_roots,
                protected_roots=get_protected_roots(),
                sandbox_root=sandbox_path,
                workspace_root=REPO_ROOT,
            )

            is_cli_harness = wtype == "cli_harness" or wtype in _SAFE_CLI_HARNESSES
            if wtype == "cli_harness":
                harness_name = str(args.get("harness_name") or "antigravity").strip().lower()
                if harness_name not in _SAFE_CLI_HARNESSES:
                    raise ValueError(f"Unknown harness_name: {harness_name}")
            elif wtype in _SAFE_CLI_HARNESSES:
                harness_name = wtype
            else:
                harness_name = None

            webui_provider: Optional[str] = None
            approve_send = bool(args.get("approve_send", False))
            raw_cdp_port = args.get("cdp_port")
            if raw_cdp_port is None:
                cdp_port = 9222
            elif isinstance(raw_cdp_port, bool) or not isinstance(raw_cdp_port, int):
                raise ValueError("Invalid cdp_port: must be an integer between 1024 and 65535")
            else:
                cdp_port = raw_cdp_port
            if not 1024 <= cdp_port <= 65535 or cdp_port in (8765, 9121, 9122, 19322):
                raise ValueError(f"Disallowed cdp_port: {cdp_port}")
            auto_launch_browser = bool(args.get("auto_launch_browser", False))
            auto_open_tab = bool(args.get("auto_open_tab", True))
            if wtype in ("webui_cdp", "webui_packet"):
                raw_prov = args.get("provider")
                if raw_prov is not None:
                    cand_prov = str(raw_prov).strip().lower()
                    if cand_prov not in PROVIDERS:
                        raise ValueError(f"Unknown WebUI provider: {cand_prov}")
                    webui_provider = cand_prov

            raw_model = args.get("model")
            raw_webui_model = args.get("webui_model")
            raw_deepthink = args.get("deepthink")
            effective_model: Optional[str] = None
            webui_model: Optional[str] = None
            deepthink_flag: Optional[bool] = None

            if wtype in ("webui_cdp", "webui_packet"):
                chosen_wm = raw_webui_model if raw_webui_model is not None else raw_model
                if chosen_wm is not None:
                    if not isinstance(chosen_wm, str) or not chosen_wm.strip():
                        return {"ok": False, "error": "Invalid webui_model/model: must be a non-empty string"}
                    webui_model = chosen_wm.strip()
                if raw_deepthink is not None:
                    if not isinstance(raw_deepthink, bool):
                        return {"ok": False, "error": "Invalid deepthink: must be a boolean"}
                    deepthink_flag = raw_deepthink
            elif is_cli_harness:
                if raw_model is not None and (not isinstance(raw_model, str) or not raw_model.strip()):
                    return {"ok": False, "error": "Invalid model: must be a non-empty string"}
                effective_model = (
                    raw_model.strip()
                    if isinstance(raw_model, str)
                    else ("gemini-4-hydrogen-medium" if harness_name == "antigravity" else None)
                )
            elif raw_model is not None:
                if not isinstance(raw_model, str) or not raw_model.strip():
                    return {"ok": False, "error": "Invalid model: must be a non-empty string"}
                effective_model = raw_model.strip()

            if effective_model is not None:
                ok_m, _resolved_m, err_m = validate_model_policy(effective_model, role="worker")
                if not ok_m:
                    return {"ok": False, "error": err_m or ARGON_BLOCK_MESSAGE}

            # Do not allow untrusted MCP callers to override QA allowlist or inject arbitrary shell checks.
            allowed_commands = ["python"]
            if read_only and (is_cli_harness or wtype in ("webui_cdp", "webui_packet")):
                acceptance_checks = [_build_cli_acceptance_check(allowed_write_paths, expected_content_token, read_only=True)]
            elif is_cli_harness:
                acceptance_checks = [_build_cli_acceptance_check(allowed_write_paths, expected_content_token, read_only=False)]
            else:
                acceptance_checks = ['python -c "import sys; sys.exit(0)"']

            require_human_approval = args.get("require_human_approval") is True
            contract: Dict[str, Any] = {
                "schema_version": "1.0.0",
                "plan_id": "MCP-RUN",
                "phase_id": "MCP",
                "job_id": job_id,
                "batch_id": str(args.get("batch_id") or f"mcp-{job_id}"),
                "batch_ordinal": int(args.get("batch_ordinal", 1)),
                "project_id": str(args.get("project_id") or "mcp-workspace"),
                "workspace_root_ref": ".",
                "goal": goal,
                "allowed_read_paths": list(args.get("allowed_read_paths") or ["**"]),
                "allowed_write_paths": allowed_write_paths,
                "forbidden_write_roots": forbidden_write_roots,
                "allowed_commands": allowed_commands,
                "dependencies": list(args.get("dependencies") or []),
                "acceptance_checks": acceptance_checks,
                "timeout_seconds": timeout,
                "mock_behavior": args.get("mock_behavior", "pass"),
                "worker_type": wtype,
                "mcp_sandbox_binding": hashlib.sha256(os.path.normcase(str(sandbox_path.resolve())).encode("utf-8")).hexdigest(),
                "approval_provenance": "pending_human_approval" if require_human_approval else "programmatic_mcp",
            }
            if read_only:
                contract["read_only"] = True
            if is_cli_harness:
                contract["worker_type"] = "cli_harness"
                contract["harness_name"] = harness_name
            if wtype in ("webui_cdp", "webui_packet"):
                contract["worker_type"] = wtype
                if webui_provider:
                    contract["provider"] = webui_provider
                if webui_model is not None:
                    contract["webui_model"] = webui_model
                if deepthink_flag is not None:
                    contract["deepthink"] = deepthink_flag
                if "approve_send" in args:
                    contract["approve_send"] = approve_send
                if "cdp_port" in args:
                    contract["cdp_port"] = cdp_port
                if "auto_launch_browser" in args:
                    contract["auto_launch_browser"] = auto_launch_browser
                if "auto_open_tab" in args:
                    contract["auto_open_tab"] = auto_open_tab
            if effective_model is not None:
                contract["model"] = effective_model

            if wtype == "mock":
                worker = MockWorker(mode=args.get("mock_behavior"))
            elif is_cli_harness:
                assert harness_name is not None
                worker = CLIHarnessWorker(harness_name=harness_name)
            elif wtype == "webui_cdp":
                worker = WebUICDPWorker(
                    cdp_port=cdp_port,
                    approve_send=approve_send,
                    auto_launch_browser=auto_launch_browser,
                    auto_open_tab=auto_open_tab,
                    relay_only=True,
                )
            elif wtype == "webui_packet":
                worker = WebUIPacketWorker()
            else:
                raise ValueError(f"Unknown worker_type: {wtype}")

            sup_runtime = self._resolve_sup_runtime()

            sup = Supervisor(REPO_ROOT, runtime_root=sup_runtime)
            try:
                existing_state = sup.db.get_state_row(job_id)
                existing_contract = sup.db.get_contract_row(job_id)
                resuming_rework = False
                if existing_state is not None and existing_contract is not None:
                    cur_state = str(existing_state["current_state"])
                    attempt_id_existing = existing_state["active_attempt_id"]
                    contract_meta = json.loads(existing_contract["contract_json"])
                    att_existing = sup.db.get_attempt(attempt_id_existing) if attempt_id_existing else None
                    wr_prev: Dict[str, Any] = {}
                    gt_prev: Dict[str, Any] = {}
                    if att_existing:
                        ev_prev = sup.runtime_root / "evidence" / job_id / f"attempt-{att_existing['attempt_num']}"
                        wr_prev = _read_json_file(ev_prev / "worker_result.json") or {}
                        gt_prev = _read_json_file(ev_prev / "gate.json") or {}
                    wr_prev_meta = wr_prev.get("metadata") if isinstance(wr_prev.get("metadata"), dict) else {}
                    trace_prev = _load_runtime_execution_trace(sup.runtime_root, job_id, wr_prev_meta)

                    if cur_state == "REWORK_REQUIRED" and args.get("allow_retry") is True:
                        from src.contracts.validator import compute_contract_sha256
                        if compute_contract_sha256(contract_meta) != compute_contract_sha256(contract):
                            raise PermissionError("Retry contract differs from approved contract; submit a new job")
                        if require_human_approval or (active and not self._allow_active_execution):
                            raise PermissionError("Retry requires operator execution authority")
                        resuming_rework = True
                    elif cur_state in ("LEASED", "PREFLIGHT_PASSED", "RUNNING", "QA_RUNNING", "REVIEWING"):
                        return {
                            "ok": True,
                            "idempotent_attached": True,
                            "job_id": job_id,
                            "attempt_id": attempt_id_existing,
                            "worker_type": contract_meta.get("worker_type") or wtype,
                            "status": "RUNNING",
                            "final_state": cur_state,
                            "accepted": False,
                            "active_pid_info": trace_prev["active_pid_info"],
                            "execution_log": trace_prev["execution_log"],
                            "execution_log_path": trace_prev["execution_log_path"],
                            "governed_by": "Supervisor",
                        }
                    elif cur_state in ("ACCEPTED", "HANDOFF_VERIFIED", "CLOSED"):
                        last_prev_log = (
                            trace_prev["execution_log"][-1]
                            if trace_prev["execution_log"] and isinstance(trace_prev["execution_log"][-1], dict)
                            else {}
                        )
                        prev_thinking = wr_prev_meta.get("thinking_text") or last_prev_log.get("thinking_preview")
                        return {
                            "ok": True,
                            "idempotent_replay": True,
                            "job_id": job_id,
                            "attempt_id": attempt_id_existing,
                            "worker_type": contract_meta.get("worker_type") or wtype,
                            "status": STATUS_COMPLETED,
                            "exit_code": int(wr_prev.get("exit_code") or 0),
                            "changed_files": list(wr_prev.get("claimed_changed_files") or []),
                            "stdout": redact(str(wr_prev.get("stdout", ""))),
                            "stderr": redact(str(wr_prev.get("stderr", ""))),
                            "final_state": cur_state,
                            "gate_verdict": gt_prev.get("verdict") or "ACCEPTED",
                            "accepted": True,
                            "model_requested": wr_prev_meta.get("model_requested") or last_prev_log.get("model_requested") or contract_meta.get("webui_model") or contract_meta.get("model"),
                            "model_resolved": wr_prev_meta.get("model_resolved") or last_prev_log.get("model_resolved"),
                            "model_provider_id": wr_prev_meta.get("model_provider_id") or last_prev_log.get("model_provider_id"),
                            "model_selection_verified": bool(wr_prev_meta.get("model_selection_verified", last_prev_log.get("model_selection_verified", False))),
                            "model_transition_history": wr_prev_meta.get("model_transition_history") if "model_transition_history" in wr_prev_meta else last_prev_log.get("model_transition_history"),
                            "deepthink_enabled": wr_prev_meta.get("deepthink_enabled") if "deepthink_enabled" in wr_prev_meta else last_prev_log.get("deepthink_enabled"),
                            "thinking_text": redact(str(prev_thinking)) if prev_thinking is not None else None,
                            "response_text": redact(str(wr_prev_meta["response_text"])) if wr_prev_meta.get("response_text") is not None else None,
                            "timeout_phase": wr_prev_meta.get("timeout_phase"),
                            "child_process_cleaned_up": wr_prev_meta.get("child_process_cleaned_up"),
                            "webui_status": wr_prev_meta.get("webui_status"),
                            "execution_log_path": trace_prev["execution_log_path"] or wr_prev_meta.get("execution_log_path"),
                            "execution_log": trace_prev["execution_log"],
                            "active_pid_info": trace_prev["active_pid_info"],
                            "governed_by": "Supervisor",
                            "approval_provenance": contract_meta.get("approval_provenance", "programmatic_mcp"),
                            "approved_by": existing_contract["approved_by"],
                            "human_review_status": "PENDING_OPERATOR_REVIEW" if cur_state == "ACCEPTED" else cur_state,
                            "technical_gate_only": True,
                        }
                    else:
                        raw_wstatus_prev = wr_prev.get("status")
                        raw_exit_prev = wr_prev.get("exit_code")
                        return {
                            "ok": False if cur_state in ("FAILED", "PREFLIGHT_FAILED", "BLOCKED", "CANCELLED") else True,
                            "idempotent_replay": True,
                            "job_id": job_id,
                            "attempt_id": attempt_id_existing,
                            "worker_type": contract_meta.get("worker_type") or wtype,
                            "status": str(raw_wstatus_prev or cur_state),
                            "exit_code": int(raw_exit_prev) if raw_exit_prev is not None else (0 if cur_state == "DRAFT" else 1),
                            "changed_files": list(wr_prev.get("claimed_changed_files") or []),
                            "stdout": redact(str(wr_prev.get("stdout", ""))),
                            "stderr": redact(str(wr_prev.get("stderr", ""))),
                            "final_state": cur_state,
                            "gate_verdict": gt_prev.get("verdict"),
                            "accepted": False,
                            "model_requested": wr_prev_meta.get("model_requested") or contract_meta.get("webui_model") or contract_meta.get("model"),
                            "model_resolved": wr_prev_meta.get("model_resolved"),
                            "model_provider_id": wr_prev_meta.get("model_provider_id"),
                            "model_selection_verified": bool(wr_prev_meta.get("model_selection_verified", False)),
                            "model_transition_history": wr_prev_meta.get("model_transition_history"),
                            "deepthink_enabled": wr_prev_meta.get("deepthink_enabled"),
                            "thinking_text": redact(str(wr_prev_meta["thinking_text"])) if wr_prev_meta.get("thinking_text") is not None else None,
                            "response_text": redact(str(wr_prev_meta["response_text"])) if wr_prev_meta.get("response_text") is not None else None,
                            "timeout_phase": wr_prev_meta.get("timeout_phase"),
                            "child_process_cleaned_up": wr_prev_meta.get("child_process_cleaned_up"),
                            "webui_status": wr_prev_meta.get("webui_status"),
                            "execution_log_path": trace_prev["execution_log_path"] or wr_prev_meta.get("execution_log_path"),
                            "execution_log": trace_prev["execution_log"],
                            "active_pid_info": trace_prev["active_pid_info"],
                            "governed_by": "Supervisor",
                        }

                if not resuming_rework:
                    errs = sup.validate_contract(contract)
                    if errs:
                        raise ValueError("; ".join(errs))
                    sup.submit_contract(
                        contract,
                        canonical_root=str(REPO_ROOT),
                        protected_paths=get_protected_roots(),
                    )
                    if require_human_approval:
                        return {
                            "ok": True,
                            "job_id": job_id,
                            "worker_type": wtype,
                            "final_state": "DRAFT",
                            "accepted": False,
                            "approval_state": "DRAFT",
                            "approval_provenance": "pending_human_approval",
                            "human_review_status": "PENDING_OPERATOR_APPROVAL",
                            "governed_by": "Supervisor",
                        }
                    sup.approve_contract(job_id, "mcp:programmatic_auto")
                    sup.check_batch_gate(job_id)

                has_staged = any(sandbox_path.iterdir())
                outcome = sup.run_job_attempt(
                    job_id,
                    worker,
                    source_root=str(sandbox_path) if has_staged else None,
                    dispatch_guard=dispatch_guard,
                    dispatch_scope=dispatch_scope,
                    running_guard=running_guard,
                    running_scope=running_scope,
                )

                wr_data: Dict[str, Any] = {}
                att_row = sup.db.get_attempt(outcome.attempt_id) if outcome.attempt_id else None
                if att_row:
                    ev_file = sup.runtime_root / "evidence" / job_id / f"attempt-{att_row['attempt_num']}" / "worker_result.json"
                    if ev_file.is_file():
                        try:
                            wr_data = json.loads(ev_file.read_text(encoding="utf-8"))
                        except Exception:
                            wr_data = {}

                    if outcome.accepted and att_row["sandbox_path"]:
                        att_sb = Path(att_row["sandbox_path"])
                        real_att_sb = Path(os.path.realpath(att_sb))
                        real_sb_dst = Path(os.path.realpath(sandbox_path))
                        if str(real_att_sb) != str(real_sb_dst):
                            if att_sb.is_symlink() or is_reparse_point(att_sb) or sandbox_path.is_symlink() or is_reparse_point(sandbox_path):
                                raise ValueError("Symlink/junction detected on sandbox root during writeback")
                            wb_policy = PathPolicy(
                                allowed_write_paths,
                                forbidden_write_roots,
                                protected_roots=get_protected_roots(),
                                sandbox_root=sandbox_path,
                                workspace_root=REPO_ROOT,
                            )
                            for rel in outcome.changed_files:
                                if wb_policy.check_path(rel, sandbox_path):
                                    raise ValueError(f"Writeback blocked by PathPolicy for {rel!r}")
                                src_f = att_sb / rel
                                dst_f = sandbox_path / rel
                                if src_f.is_symlink() or is_reparse_point(src_f):
                                    raise ValueError(f"Refusing symlink/reparse writeback source: {rel!r}")
                                if dst_f.exists() and (dst_f.is_symlink() or is_reparse_point(dst_f)):
                                    raise ValueError(f"Refusing symlink/reparse writeback destination: {rel!r}")
                                cur_dir = sandbox_path
                                for part in Path(rel).parent.parts:
                                    if part in ("", "."):
                                        continue
                                    cur_dir = cur_dir / part
                                    if os.path.lexists(cur_dir) and (cur_dir.is_symlink() or is_reparse_point(cur_dir)):
                                        raise ValueError(f"Symlink/reparse ancestor blocked during writeback: {cur_dir}")
                                if not Path(os.path.realpath(src_f)).is_relative_to(real_att_sb):
                                    raise ValueError(f"Writeback source escapes attempt sandbox: {rel!r}")
                                if not Path(os.path.realpath(dst_f)).is_relative_to(real_sb_dst):
                                    raise ValueError(f"Writeback destination escapes sandbox_dir: {rel!r}")
                                if src_f.is_file():
                                    dst_f.parent.mkdir(parents=True, exist_ok=True)
                                    shutil.copy2(src_f, dst_f)

                raw_wstatus = wr_data.get("status")
                raw_exit = wr_data.get("exit_code")
                if outcome.accepted:
                    final_status = STATUS_COMPLETED
                    final_exit = 0
                elif raw_wstatus in (
                    STATUS_TIMEOUT,
                    STATUS_CANCELLED,
                    STATUS_BLOCKED_TOOL_UNAVAILABLE,
                    STATUS_AWAITING_WEBUI_PACKET,
                ):
                    final_status = str(raw_wstatus)
                    final_exit = int(raw_exit) if raw_exit is not None else 1
                else:
                    final_status = STATUS_FAILED
                    final_exit = int(raw_exit) if raw_exit not in (None, 0) else 1

                raw_stdout = str(wr_data.get("stdout", ""))
                raw_stderr = str(wr_data.get("stderr", "") or ("; ".join(outcome.reasons) if not outcome.accepted else ""))
                human_review_status = (
                    "PENDING_OPERATOR_REVIEW"
                    if outcome.accepted
                    else ("PENDING_OPERATOR_APPROVAL" if outcome.final_state == "DRAFT" else "REJECTED_BY_TECHNICAL_GATE")
                )
                wr_meta = wr_data.get("metadata") if isinstance(wr_data.get("metadata"), dict) else {}
                trace = _load_runtime_execution_trace(sup.runtime_root, job_id, wr_meta)
                last_log = (
                    trace["execution_log"][-1]
                    if trace["execution_log"] and isinstance(trace["execution_log"][-1], dict)
                    else {}
                )
                duration_ms_val = last_log.get("duration_ms")
                thinking_val = wr_meta.get("thinking_text") or last_log.get("thinking_preview")

                return {
                    "job_id": job_id,
                    "attempt_id": outcome.attempt_id,
                    "worker_type": wtype,
                    "harness_name": harness_name,
                    "status": final_status,
                    "exit_code": final_exit,
                    "changed_files": outcome.changed_files,
                    "stdout": redact(raw_stdout),
                    "stderr": redact(raw_stderr),
                    "final_state": outcome.final_state,
                    "gate_verdict": outcome.gate_verdict,
                    "accepted": outcome.accepted,
                    "reasons": _redact_obj(outcome.reasons),
                    "failure_class": redact(outcome.failure_class) if outcome.failure_class else outcome.failure_class,
                    "model_requested": wr_meta.get("model_requested") or last_log.get("model_requested") or contract.get("webui_model") or contract.get("model"),
                    "model_resolved": wr_meta.get("model_resolved") or last_log.get("model_resolved"),
                    "model_provider_id": wr_meta.get("model_provider_id") or last_log.get("model_provider_id"),
                    "model_selection_verified": bool(wr_meta.get("model_selection_verified", last_log.get("model_selection_verified", False))),
                    "model_transition_history": wr_meta.get("model_transition_history") if "model_transition_history" in wr_meta else last_log.get("model_transition_history"),
                    "deepthink_enabled": wr_meta.get("deepthink_enabled") if "deepthink_enabled" in wr_meta else last_log.get("deepthink_enabled"),
                    "thinking_text": redact(str(thinking_val)) if thinking_val is not None else None,
                    "response_text": redact(str(wr_meta["response_text"])) if wr_meta.get("response_text") is not None else None,
                    "timeout_phase": wr_meta.get("timeout_phase"),
                    "child_process_cleaned_up": wr_meta.get("child_process_cleaned_up"),
                    "webui_status": wr_meta.get("webui_status"),
                    "duration_ms": duration_ms_val,
                    "execution_log_path": trace["execution_log_path"] or wr_meta.get("execution_log_path"),
                    "execution_log": trace["execution_log"],
                    "active_pid_info": trace["active_pid_info"],
                    "governed_by": "Supervisor",
                    "approval_provenance": "programmatic_mcp",
                    "approved_by": "mcp:programmatic_auto",
                    "human_review_status": human_review_status,
                    "technical_gate_only": True,
                }
            finally:
                sup.close()

        if name == "orchestra_get_workdir":
            return {"ok": True, **self.hub_store.settings.get_workdir()}

        if name == "orchestra_set_workdir":
            candidate = str(args.get("working_directory", "")).strip()
            raw_role = str(args.get("role", "orchestrator")).strip().lower()
            if not raw_role or raw_role in ("reviewer", "merge", "admin"):
                role = "orchestrator"
            else:
                role = raw_role[:32]
            info = self.hub_store.settings.set_workdir(candidate, role=role)
            return {"ok": True, **info}

        if name == "orchestra_list_external_mcps":
            return {
                "ok": True,
                "servers": self.hub_store.external_mcp.list_servers(),
                "presets": BUILTIN_PRESETS,
                "config_path": _relativize_runtime_path(
                    str(self.hub_store.external_mcp.file_path),
                    self._resolve_sup_runtime(),
                ),
            }

        if name == "orchestra_probe_external_mcp":
            sname = str(args.get("name", "")).strip()
            srv = self.hub_store.external_mcp.get_server(sname) or BUILTIN_PRESETS.get(sname)
            if not srv:
                raise ValueError(f"External MCP server '{sname}' not found")
            workdir = self.hub_store.settings.get_workdir()["working_directory"]
            if args.get("live_handshake", False) is not False:
                raise PermissionError("Live external handshake requires a trusted local operator")
            return probe_approved_external(
                self.hub_store.external_mcp, srv,
                live_handshake=False,
                cwd=workdir,
            )

        if name == "orchestra_collab_create_task":
            workspace = args.get("workspace")
            if not workspace or not str(workspace).strip():
                workspace = self.hub_store.settings.get_workdir()["working_directory"]
            contract = self._collab_store().create_task(
                source=args.get("source"),
                target=args.get("target"),
                workspace=workspace,
                objective=args.get("objective", ""),
                acceptance_criteria=args.get("acceptance_criteria"),
                worker=args.get("worker", ""),
                allowed_actions=args.get("allowed_actions"),
                payload=args.get("payload"),
                task_id=args.get("task_id"),
                correlation_id=args.get("correlation_id"),
                parent_task_id=args.get("parent_task_id"),
            )
            return {"ok": True, "contract": contract}

        if name == "orchestra_collab_delegate_task":
            if not self._allow_active_execution:
                raise PermissionError(
                    "Active MCP delegation disabled by operator launch policy"
                )
            proxy_args = args.get("proxy_arguments")
            if not isinstance(proxy_args, dict):
                raise ValueError("proxy_arguments must be an object")
            return self._collab_adapter().delegate_via_proxy(
                task_id=str(args.get("task_id") or "").strip(),
                session_grant_id=str(args.get("session_grant_id") or "").strip(),
                action_nonce=str(args.get("action_nonce") or "").strip(),
                proxy_tool_name=str(args.get("proxy_tool_name") or "").strip(),
                proxy_arguments=proxy_args,
                workspace=args.get("workspace"),
                worker=args.get("worker"),
                acting_context_id=args.get("acting_context_id"),
                actor="operator",
            )

        if name == "orchestra_collab_get_task":
            include_history = bool(args.get("include_history", False))
            if "include_history" in args and type(args["include_history"]) is not bool:
                raise ValueError("include_history must be a boolean")
            data = self._collab_store().get_task(
                str(args.get("task_id") or "").strip(),
                include_history=include_history,
            )
            return {"ok": True, **(data if include_history else {"contract": data})}

        if name == "orchestra_collab_submit_evidence":
            updated = self._collab_store().submit_evidence(
                str(args.get("task_id") or "").strip(),
                submitted_by=str(args.get("submitted_by") or "").strip(),
                artifacts=args.get("artifacts"),
                logs=args.get("logs"),
                test_results=args.get("test_results"),
            )
            return {"ok": True, "contract": updated}

        if name == "orchestra_collab_review_task":
            updated = self._collab_store().review_task(
                str(args.get("task_id") or "").strip(),
                reviewed_by=str(args.get("reviewed_by") or "").strip(),
                decision=str(args.get("decision") or "").strip(),
                expected_evidence_hash=str(args.get("expected_evidence_hash") or "").strip(),
                rework_instructions=args.get("rework_instructions"),
            )
            return {"ok": True, "contract": updated}

        if name == "orchestra_context_check_capacity":
            monitor = ContextCapacityMonitor(
                warn_threshold=float(args.get("warn_threshold", 0.75)),
                migrate_threshold=float(args.get("migrate_threshold", 0.85)),
            )
            return {
                "ok": True,
                **monitor.evaluate(
                    context_id=str(args.get("context_id") or "").strip(),
                    provider=str(args.get("provider") or "").strip(),
                    message_turns=int(args.get("message_turns", 0)),
                    total_chars=int(args.get("total_chars", 0)),
                    attachment_bytes=int(args.get("attachment_bytes", 0)),
                    provider_warning=bool(args.get("provider_warning", False)),
                    reported_ratio=args.get("reported_ratio"),
                ),
            }

        if name == "orchestra_context_create_handoff":
            mgr = ContextContinuityManager(self._resolve_sup_runtime(), signing_key=self._action_key)
            pkg = mgr.create_handoff_package(
                task_id=str(args.get("task_id") or "").strip(),
                project_id=str(args.get("project_id") or "").strip(),
                source_context_id=str(args.get("source_context_id") or "").strip(),
                completed_work=args.get("completed_work"),
                pending_work=args.get("pending_work"),
                blockers=args.get("blockers"),
                project_instructions=args.get("project_instructions"),
                decisions=args.get("decisions"),
                constraints=args.get("constraints"),
                important_findings=args.get("important_findings"),
                conversation_summary=str(args.get("conversation_summary") or ""),
                files=args.get("files"),
                references=args.get("references"),
                next_action=str(args.get("next_action") or ""),
                verification_required=bool(args.get("verification_required", True)),
                source_session_grant_id=args.get("source_session_grant_id"),
            )
            return {"ok": True, "handoff": pkg}

        if name == "orchestra_context_launch_target":
            if not self._allow_active_execution:
                raise PermissionError(
                    "Active context launch disabled by operator launch policy"
                )
            relay_port = args.get("relay_port")
            if relay_port is not None and type(relay_port) is not int:
                raise ValueError("relay_port must be an integer")
            launcher = RelayContextLauncher(port=relay_port)
            mgr = ContextContinuityManager(self._resolve_sup_runtime(), signing_key=self._action_key)
            return mgr.launch_target_context(
                handoff_id=str(args.get("handoff_id") or "").strip(),
                target_context_id=str(args.get("target_context_id") or "").strip(),
                target_provider=str(args.get("target_provider") or "").strip(),
                launcher_fn=launcher,
            )

        if name == "orchestra_context_record_restore":
            if not self._allow_active_execution:
                raise PermissionError(
                    "Active relay restore verification disabled by operator launch policy"
                )
            relay_port = args.get("relay_port")
            if relay_port is not None and type(relay_port) is not int:
                raise ValueError("relay_port must be an integer")
            verifier = RelayRestoreVerifier(port=relay_port)
            mgr = ContextContinuityManager(self._resolve_sup_runtime(), signing_key=self._action_key)
            return mgr.verify_and_record_restore(
                handoff_id=str(args.get("handoff_id") or "").strip(),
                target_context_id=str(args.get("target_context_id") or "").strip(),
                target_provider=str(args.get("target_provider") or "").strip(),
                restore_verifier_fn=verifier,
            )

        if name == "orchestra_context_confirm_handoff":
            close_retired = args.get("close_retired_tab", False)
            if type(close_retired) is not bool:
                raise ValueError("close_retired_tab must be a boolean")
            closer = None
            if close_retired:
                if not self._allow_active_execution:
                    raise PermissionError("Active relay tab close disabled by operator launch policy")
                relay_port = args.get("relay_port")
                if relay_port is not None and type(relay_port) is not int:
                    raise ValueError("relay_port must be an integer")
                closer = RelayTabCloser(port=relay_port)
            mgr = ContextContinuityManager(self._resolve_sup_runtime(), signing_key=self._action_key)
            return mgr.confirm_handoff_restore(
                handoff_id=str(args.get("handoff_id") or "").strip(),
                target_context_id=str(args.get("target_context_id") or "").strip(),
                target_provider=str(args.get("target_provider") or "").strip(),
                expected_handoff_sha256=str(args.get("expected_handoff_sha256") or "").strip(),
                verified_task_snapshot_hash=str(args.get("verified_task_snapshot_hash") or "").strip(),
                verified_evidence_hash=args.get("verified_evidence_hash"),
                target_session_grant_id=str(args.get("target_session_grant_id") or "").strip(),
                restore_ack_hmac=str(args.get("restore_ack_hmac") or "").strip(),
                close_retired_tab=close_retired,
                tab_closer_fn=closer,
            )

        if name == "orchestra_context_abort_handoff":
            mgr = ContextContinuityManager(self._resolve_sup_runtime(), signing_key=self._action_key)
            return mgr.abort_handoff(
                handoff_id=str(args.get("handoff_id") or "").strip(),
                reason=str(args.get("reason") or "restore_failed").strip(),
            )

        if name == "orchestra_context_get_lineage":
            mgr = ContextContinuityManager(self._resolve_sup_runtime(), signing_key=self._action_key)
            return {"ok": True, **mgr.get_lineage(str(args.get("task_id") or "").strip())}

        raise ValueError(f"Unknown tool: {name}")

    def run_stdio(self) -> None:
        """Run the MCP server over standard input and output."""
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
            except Exception as e:
                err_resp = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32603, "message": f"Internal server error: {redact(str(e))}"},
                }
                sys.stdout.write(json.dumps(err_resp, ensure_ascii=False) + "\n")
                sys.stdout.flush()


def main() -> int:
    server = OrchestraMCPServer()
    server.run_stdio()
    return 0


if __name__ == "__main__":
    sys.exit(main())
