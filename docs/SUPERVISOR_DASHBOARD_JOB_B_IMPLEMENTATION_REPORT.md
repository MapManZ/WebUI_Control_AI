# WebUI Control AI — Supervisor-Backed Dashboard & MCP Hardening (Job B) Implementation Report

**Document ID:** `DOC-JOB-B-SUPERVISOR-DASHBOARD-20261114`  
**Date:** 2026-11-14  
**Status:** COMPLETE / HANDOFF_VERIFIED  
**Repository:** `O:\AI_Workspace\AntiGravity\WebUI_Control_AI`  
**Protected Tree:** `O:\AI_Workspace\REA Project\OpenCodeREA\SummoningRemake` (Verified Untouched: 42,971 files, 0 bytes changed)  
**Author:** Independent QA & Live Execution Engineer (`job-a-qa`)

---

## 1. Executive Summary

This report documents the design, implementation, adversarial verification, live end-to-end execution, and machine-verified handoff for **Job B (Supervisor-Backed Dashboard & MCP Integrity)** in batch `BATCH-AGY-REMEDIATION-V2-20261114`.

All work strictly adhered to safety boundaries:
1. G7 two-job batch gate was enforced: Job B (ordinal 2) required prior machine verification (`HANDOFF_VERIFIED`) of Job A (`JOB-A-AGY-HYDROGEN-PASS-20261114`, ordinal 1).
2. Zero modifications to `O:\AI_Workspace\REA Project` (verified untouched before and after execution via `manifest_hasher.fingerprint_roots`).
3. Truthful provenance: No mocked or artificial job states; real AGY inference (`gemini-4-hydrogen-medium`) executed through Orchestra Supervisor; live `DashboardServer` tracked real FSM states across restarts; headless Edge DOM dumped and validated on disk.
4. Final cryptographic handoff generated, verified against SQLite DB, and transitioned to `HANDOFF_VERIFIED`.

---

## 2. Architecture & Root-Cause Remediation (Job B)

### 2.1 Unified Supervisor Query Service & Read API (AC-10)
- **Target:** `src/webui/dashboard_server.py` (`SupervisorQueryService`)
- **Fix:** Implemented read-only service querying the SQLite authority (`.runtime/state/orchestra.db`) and attempt evidence directories (`.runtime/evidence/<job_id>/attempt-<num>/`).
- **Endpoints:**
  - `GET /api/supervisor/jobs`: Lists all CLI jobs with state, batch metadata, model selection, provenance, and timestamps.
  - `GET /api/supervisor/jobs/<job_id>`: Returns full enriched job detail including latest attempt evidence (`worker_result`, `qa_report`, `gate`, `diff`), handoff receipts, and audit event logs.
- **Security & Redaction:** Sensitive tokens (HMAC keys, raw API secrets, internal tokens) are strictly excluded. Relative sandboxed file references are enforced.
- **Relay Separation (AC-14):** Preserves existing WebUI relay endpoints (`GET /api/jobs`, `POST /api/jobs`) and HubStore JSON format completely distinct from Supervisor CLI jobs (`source_type="supervisor_cli"` vs `webui_relay`).

### 2.2 Dashboard Bridge & CSRF Hardening (AC-13)
- **Target:** `src/webui/dashboard_bridge.py`
- **Fix:** Resolved CSRF header omission on POST requests by implementing automatic token fetching (`GET /api/csrf`), session-based token caching, and automated retry on `403 Forbidden` after server restart or token rotation.
- **Explicit Invalid CSRF:** Rejecting tampered/invalid tokens fail-closed with `403 Forbidden` without automatic mask or override.
- **CLI Commands:** Added `supervisor-jobs` (lists supervisor CLI jobs) and `supervisor-view --job <id>` (renders detailed JSON inspection).

### 2.3 MCP Integrity & Approval Provenance (AC-07, AC-09, AC-12)
- **Target:** `src/mcp/orchestra_mcp.py`
- **Fix:**
  - **Path Resolution:** Fixed runtime root resolution via `_resolve_sup_runtime()` (`src/mcp/orchestra_mcp.py:497-505`), resolving default to `REPO_ROOT / ".runtime"`, `webui_hub` to `hub_dir.parent`, and custom hubs to `hub_dir / "mcp_supervisor"`, preventing split-brain database reads.
  - **New Tool:** Added `orchestra_get_supervisor_job` to query supervisor CLI state directly through MCP.
  - **No-Op QA Remediation (AC-07):** Replaced legacy `python -c "import sys; sys.exit(0)"` with a deterministic, non-trivial Python verification checking that files in `allowed_write_paths` exist, are regular non-empty files, and match expected tokens.
  - **Approval Provenance Separation (AC-12):** Differentiates programmatic approval (`approved_by="mcp:programmatic_auto"`, `approval_provenance="programmatic_mcp"`, `human_review_status="PENDING_OPERATOR_REVIEW"`) from operator approval. If `require_human_approval=True`, jobs stop at `DRAFT`.
  - **Model Policy Sealing:** Validates and seals model policy (`gemini-4-hydrogen-medium`), rejecting Argon or unsupported tiers for coding workers.
  - **G7 Batch Gate Support:** Passes `batch_id`, `batch_ordinal`, and `dependencies` through to `Supervisor` to enforce DAG and batch limits.

### 2.4 Truthful Dashboard UI (AC-10, AC-11)
- **Targets:** `src/webui/static/dashboard.html`, `dashboard.js`, `dashboard.css`
- **Fix:** Distinct UI panels for Supervisor CLI Jobs vs WebUI Relay Jobs; clear color-coded badges distinguishing technical acceptance (`TECHNICAL_GATE_ACCEPTED`) from operator review (`PENDING_OPERATOR_REVIEW`); full evidence inspector displaying redacted stdout, QA check exit codes, gate verdicts, and handoff verification.

---

## 3. Live E2E Execution: `JOB-B-SUPERVISOR-DASHBOARD-20261114`

### 3.1 Job Contract Specification
- **Job ID:** `JOB-B-SUPERVISOR-DASHBOARD-20261114`
- **Batch ID:** `BATCH-AGY-REMEDIATION-V2-20261114` | **Batch Ordinal:** 2
- **Prerequisite Dependency:** `JOB-A-AGY-HYDROGEN-PASS-20261114` (Verified `HANDOFF_VERIFIED`)
- **Project ID:** `WEBUI-CONTROL-AI`
- **Worker:** `CLIHarnessWorker("antigravity")`
- **Model:** `gemini-4-hydrogen-medium`
- **Runtime Nonce:** `JOB_B_NONCE_28CAE5AC502A`
- **Allowed Write Paths:** `["job_b_proof.txt"]`
- **Allowed Commands:** `["python"]`
- **Contract SHA-256:** `0e1ef8bf2121198e1d8bb3abe3b6275989065adafccf55836d28ac1dde98f627`

### 3.2 Live Lifecycle & Dashboard Tracking
1. **QUEUED Verification:**  
   `GET http://127.0.0.1:8765/api/supervisor/jobs/JOB-B-SUPERVISOR-DASHBOARD-20261114`  
   - HTTP Status: `200 OK`  
   - `current_state`: `"QUEUED"`  
   - `status_badge`: `"QUEUED"`
2. **Real AGY CLI Execution:**  
   - Underlying CLI: `agy.exe 1.5.9`  
   - Worker Status: `COMPLETED` | Exit Code: `0`  
   - Real Output File: `job_b_proof.txt` created with exact content `AGY-HYDROGEN-JOB-B-VERIFIED:JOB_B_NONCE_28CAE5AC502A`.  
   - Worker Stdout:
     ```json
     {"status": "SUCCESS", "model": "gemini-4-hydrogen-medium", "response": "AGY-HYDROGEN-JOB-B-VERIFIED:JOB_B_NONCE_28CAE5AC502A"}
     ```
   - `model_selection_verified`: `True`
3. **Independent QA Report (`2440dd3840724935af1281f336982cd2`):**  
   - Check ID: `1eeecbf8c7a47930`  
   - Command: `python -c "from pathlib import Path; p=Path('job_b_proof.txt'); assert p.is_file(); txt=p.read_text(encoding='utf-8').strip(); assert txt=='AGY-HYDROGEN-JOB-B-VERIFIED:JOB_B_NONCE_28CAE5AC502A', txt"`  
   - Status: `PASSED` | Exit Code: `0` | Duration: 56ms | `all_exit_zero: true`  
   - Report SHA-256: `ab74ff6ae6481727de264db00344c3716216fb8f0ceb4ab150232891883ea639`
4. **Gate Evaluation:**  
   - Verdict: `ACCEPTED` (G0..G4 all `ok: true`)  
   - Evidence Manifest SHA-256: `b0412214998680ad8f5907dc93c4b99f0af29ff2673b6bbe4978cbff339b507e`
5. **ACCEPTED Dashboard State:**  
   `GET http://127.0.0.1:8765/api/supervisor/jobs/JOB-B-SUPERVISOR-DASHBOARD-20261114`  
   - `current_state`: `"ACCEPTED"`  
   - `status_badge`: `"TECHNICAL_GATE_ACCEPTED"`  
   - `human_review_status`: `"PENDING_OPERATOR_REVIEW"`  
   - `model_selection_verified`: `True`

### 3.3 Dashboard Bridge & CSRF Validation
- `dashboard_bridge supervisor-jobs`: Returned 5 jobs including both Job A and Job B.
- `dashboard_bridge supervisor-view --job JOB-B-SUPERVISOR-DASHBOARD-20261114`: Returned exit code `0` with verified state.
- **CSRF Rejection:** Request with `csrf_token="bad-token"` failed fail-closed with `403 Forbidden`.
- **CSRF Auto-Fetch:** Subsequent valid POST request succeeded with auto-acquired CSRF token.

### 3.4 Server Restart Persistence
- Server instance #1 was stopped (`srv1.shutdown()`).
- Server instance #2 was started on `127.0.0.1:8765` against the same `.runtime` directory.
- `GET /api/supervisor/jobs` confirmed complete persistence:
  `['JOB-B-SUPERVISOR-DASHBOARD-20261114', 'JOB-A-AGY-HYDROGEN-PASS-20261114', 'JOB-A-AGY-HYDROGEN-20261114', 'AGYHYDRORETEST1411', 'AGYHYDROSMOKE1411']`.

### 3.5 Headless Edge DOM Verification (AC-11)
- Headless Microsoft Edge was executed against `http://127.0.0.1:8765/dashboard.html`:
  ```powershell
  msedge.exe --headless --disable-gpu --virtual-time-budget=6000 --dump-dom http://127.0.0.1:8765/dashboard.html
  ```
- Exit Code: `0`
- DOM Output Length: **56,666 characters** (fully hydrated with `--virtual-time-budget=6000`, transient CSRF token redacted)
- Saved Artifact: `.runtime/evidence/JOB-B-SUPERVISOR-DASHBOARD-20261114/dashboard_dom_dump.html`

---

## 4. Machine-Verified Handoff

Job B finalized handoff to the post-remediation review state:
- **Predecessor Job ID:** `JOB-B-SUPERVISOR-DASHBOARD-20261114`
- **Next Job ID:** `POST-REMEDIATION-OPERATOR-REVIEW`
- **Context Density:** `Moderate`
- **Handoff Artifacts:**
  - Handoff File: `.runtime/handoffs/JOB-B-SUPERVISOR-DASHBOARD-20261114/FULL_SUMMARY_HANDOFF_JOB-B-SUPERVISOR-DASHBOARD-20261114_TO_POST-REMEDIATION-OPERATOR-REVIEW.md`
  - Next Context File: `.runtime/handoffs/JOB-B-SUPERVISOR-DASHBOARD-20261114/NEXT_CONTEXT_POST-REMEDIATION-OPERATOR-REVIEW.md`
- **Cryptographic Receipts:**
  - **Receipt SHA-256:** `2762067803015298ec1270f52f7448730aafb83b6a02a141046a0a68999adda3`
  - **Handoff File SHA-256:** `0cd010af59ed019ce3b7ac67dfa85715aee1014091e910981c0f7d5ff1cf26a9`
- **Verification Execution:**
  ```powershell
  py -3.14 -B -m src.cli.main verify `
    --handoff .runtime/handoffs/JOB-B-SUPERVISOR-DASHBOARD-20261114/FULL_SUMMARY_HANDOFF_JOB-B-SUPERVISOR-DASHBOARD-20261114_TO_POST-REMEDIATION-OPERATOR-REVIEW.md `
    --next-context .runtime/handoffs/JOB-B-SUPERVISOR-DASHBOARD-20261114/NEXT_CONTEXT_POST-REMEDIATION-OPERATOR-REVIEW.md `
    --against-db --require-signature
  ```
  Result: `{"ok": true, "errors": [], "signed": true, "next_context_ok": true}` (exit `0`).
- **Post-Handoff API Status:** `GET /api/supervisor/jobs/JOB-B-SUPERVISOR-DASHBOARD-20261114` returned `current_state="HANDOFF_VERIFIED"`, `handoff.exists=True`.

---

## 5. Full Regression Matrix Verification

All test suites were independently rerun under Python 3.14.3 with scoped temporary directories:

| Suite | Command | Total Tests | Duration | Exit Code | Result |
|---|---|---|---|---|---|
| **AGY Adapter Suite** | `py -3.14 -B -m unittest tests.test_agy_hydrogen_adapter -v` | 18 | 8.042s | 0 | **PASS** |
| **Job B Dashboard & MCP Suite** | `py -3.14 -B -m unittest tests.test_supervisor_dashboard_job_b -v` | 8 | 14.898s | 0 | **PASS** |
| **Security Fixes Suite** | `py -3.14 -B -m unittest tests.test_security_core_fixes tests.test_security_webui_fixes -v` | 29 | 21.416s | 0 | **PASS** |
| **Fault Injection Suite** | `py -3.14 -B -m unittest tests.e2e.test_fault_injection_15 -v` | 15 | 27.115s | 0 | **PASS** |
| **Full Discovery Suite** | `py -3.14 -B -m unittest discover -s tests -p "test_*.py" -v` | 237 | 201.325s | 0 | **PASS** |
| **Preflight Doctor** | `py -3.14 -B -m src.cli.main doctor` | 5 checks | 3.5s | 0 | **PASS** |
| **Orchestra Pilot** | `py -3.14 -B -m src.cli.main pilot` | 8/8 agreement | 13.8s | 0 | **GO** |

**Total Repository Unit & Integration Tests:** **237/237 PASS (100%)**.

---

## 6. REA Protected Boundary Final Audit

- **Root:** `O:\AI_Workspace\REA Project\OpenCodeREA\SummoningRemake`
- **File Count:** 42,971 files
- **Pre-Run Content Digest:** `0d571a69b85e46404406d57ee5d00a6ef7de225826bf09b2dc8b903868f58639`
- **Post-Run Content Digest:** `0d571a69b85e46404406d57ee5d00a6ef7de225826bf09b2dc8b903868f58639`
- **Verification:** `verify_protected_untouched` returned `(True, [])` — **0 bytes modified**.
- **Pilot Go/No-Go:** `GO`, `protected_tree_untouched: true`, `g7_two_job_gate_enforced: true`.

---

## 7. Known Limitations & Operating Notes

1. **Localhost Binding:** `DashboardServer` is strictly bound to `127.0.0.1` and requires valid `Host` and `Origin` headers to prevent DNS rebinding or CSRF attacks.
2. **Programmatic vs Operator Signoff:** Technical gate acceptance (`TECHNICAL_GATE_ACCEPTED`) confirms automated QA criteria only. Human review remains explicitly `PENDING_OPERATOR_REVIEW` until an operator audits the deliverable.
3. **Headless Browser Execution:** Edge DOM dumping requires the system `msedge.exe` binary. In headless environments lacking a Chromium binary, the JSON API endpoints provide complete state inspection.
