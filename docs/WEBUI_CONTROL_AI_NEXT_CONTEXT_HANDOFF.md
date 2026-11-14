# WebUI Control AI — Next Context Operator Handoff & Architecture Guide

**Document ID:** `HANDOFF-NEXT-CONTEXT-20261114`  
**Date:** 2026-11-14  
**Batch ID:** `BATCH-AGY-REMEDIATION-V2-20261114`  
**Status:** **REMEDIATION COMPLETE / READY FOR OPERATOR REVIEW**  
**Repository Root:** `O:\AI_Workspace\AntiGravity\WebUI_Control_AI`  
**Protected Root:** `O:\AI_Workspace\REA Project\OpenCodeREA\SummoningRemake` (42,971 files, 0 bytes changed)  
**Author:** Independent QA & Live Execution Engineer (`job-a-qa`)

---

## 1. Context Overview & Mission Accomplishment

The two-job remediation batch (`BATCH-AGY-REMEDIATION-V2-20261114`) has concluded with complete technical acceptance and cryptographic handoff:

- **Job A (`JOB-A-AGY-HYDROGEN-PASS-20261114`):** Fixed AGY CLI argv and model mapping for `gemini-4-hydrogen-medium`, enforced contract-sealed model immutability, implemented fail-closed headless permissions (`write_file`/`edit_file` allow rules), added soft-denial detection, integrated healthy temp dir fallback (`.runtime/tmp`), executed live inference via real `agy.exe`, passed independent QA with unique nonce, and achieved `HANDOFF_VERIFIED`.
- **Job B (`JOB-B-SUPERVISOR-DASHBOARD-20261114`):** Built read-only `SupervisorQueryService` for truthful SQLite FSM job tracking, added `/api/supervisor/jobs` endpoints, updated static WebUI (`dashboard.html`, `dashboard.js`, `dashboard.css`) with color-coded badges (`TECHNICAL_GATE_ACCEPTED` vs `PENDING_OPERATOR_REVIEW`), hardened `dashboard_bridge.py` with automatic CSRF token acquisition and session retry, hardened MCP (`orchestra_mcp.py`) with non-trivial deterministic QA generation (eliminating `sys.exit(0)`), separated programmatic vs human approval provenance, executed live E2E inference with real `agy.exe`, confirmed restart persistence across distinct server instances, dumped DOM via headless Edge (56,666 chars, hydrated with `--virtual-time-budget=6000`), and achieved `HANDOFF_VERIFIED`.
- **Full Test Suite:** 237/237 tests PASS (100% pass rate).

---

## 2. Quick-Start Operational Commands

Always ensure PowerShell sessions define the repository-scoped temp directory:
```powershell
$env:TEMP = "O:\AI_Workspace\AntiGravity\WebUI_Control_AI\.runtime\tmp"
$env:TMP = "O:\AI_Workspace\AntiGravity\WebUI_Control_AI\.runtime\tmp"
```

### 2.1 Preflight Diagnostics & Job Status
```powershell
# Run the 5-point preflight doctor
py -3.14 -B -m src.cli.main doctor

# Inspect current SQLite database jobs & audit log
py -3.14 -B -m src.cli.main status
```

### 2.2 Launching the Local Dashboard
```powershell
# Option A: Start using root command script
.\START_DASHBOARD.cmd

# Option B: Start via CLI directly
py -3.14 -B -m src.cli.main dashboard --port 8765
```
Open your browser to: **`http://127.0.0.1:8765/dashboard.html`**

### 2.3 Dashboard Bridge CLI Commands
```powershell
# List Supervisor CLI jobs
py -3.14 -B src/webui/dashboard_bridge.py supervisor-jobs

# Inspect detailed evidence for a specific job
py -3.14 -B src/webui/dashboard_bridge.py supervisor-view --job JOB-B-SUPERVISOR-DASHBOARD-20261114

# List WebUI Relay jobs
py -3.14 -B src/webui/dashboard_bridge.py list
```

### 2.4 Running Regression Test Suites
```powershell
# 1. Targeted AGY adapter tests (18 tests)
py -3.14 -B -m unittest tests.test_agy_hydrogen_adapter -v

# 2. Targeted Job B Dashboard & MCP tests (8 tests)
py -3.14 -B -m unittest tests.test_supervisor_dashboard_job_b -v

# 3. Security core & WebUI tests (29 tests)
py -3.14 -B -m unittest tests.test_security_core_fixes tests.test_security_webui_fixes -v

# 4. Fault injection & G7 gate tests (15 tests)
py -3.14 -B -m unittest tests.e2e.test_fault_injection_15 -v

# 5. Full repository discovery suite (237 tests)
py -3.14 -B -m unittest discover -s tests -p "test_*.py" -v
```

---

## 3. Architecture & Security Invariants

### 3.1 Non-Negotiable Boundaries
1. **Protected Project Tree:** `O:\AI_Workspace\REA Project` is strictly read-only and out of scope. Any operation touching this directory violates safety policy.
2. **Sandbox Isolation:** Workers must execute exclusively within isolated attempt worktrees (`.runtime/sandboxes/<job_id>/attempt-<num>/`).
3. **Fail-Closed Path Policy:** Write permissions are granted solely for files explicitly listed in `allowed_write_paths`. Wildcard globs, traversals, NTFS ADS (`:`), and symlink/reparse points are rejected.
4. **Model Tier Sealing (AC-03):** Models defined in approved contracts are immutable. Runtime overrides are blocked fail-closed.
5. **Role Separation (AC-02):** The Argon review model (`gemini-4-argon`) is restricted strictly to role `reviewer` / `merge` and is blocked for coding worker tasks.
6. **Network & CSRF Security (AC-13):** `DashboardServer` binds strictly to `127.0.0.1` and enforces `Host`, `Origin`, and `X-Orchestra-CSRF` headers on all state-mutating requests.

### 3.2 State Machine & Provenance
The Supervisor FSM transitions through strict stages:
`DRAFT` -> `PLAN_APPROVED` -> `QUEUED` -> `LEASED` -> `RUNNING` -> `QA_RUNNING` -> `REVIEWING` -> `ACCEPTED` -> `HANDOFF_VERIFIED` -> `CLOSED`.

- `TECHNICAL_GATE_ACCEPTED`: Automated verification passed (exit 0, valid files, scope verified).
- `PENDING_OPERATOR_REVIEW`: Human signoff is decoupled and required for production deployment.

---

## 4. Key Deliverables & Documentation Index

All remediation documentation is preserved in `docs/`:

1. [AGY_HYDROGEN_JOB_A_IMPLEMENTATION_REPORT.md](file:///O:/AI_Workspace/AntiGravity/WebUI_Control_AI/docs/AGY_HYDROGEN_JOB_A_IMPLEMENTATION_REPORT.md) — Job A technical report, root-cause fixes, and evidence.
2. [SUPERVISOR_DASHBOARD_JOB_B_IMPLEMENTATION_REPORT.md](file:///O:/AI_Workspace/AntiGravity/WebUI_Control_AI/docs/SUPERVISOR_DASHBOARD_JOB_B_IMPLEMENTATION_REPORT.md) — Job B technical report, API design, bridge/CSRF, and live E2E proof.
3. [WEBUI_CONTROL_AI_REMEDIATION_FINAL_AUDIT.md](file:///O:/AI_Workspace/AntiGravity/WebUI_Control_AI/docs/WEBUI_CONTROL_AI_REMEDIATION_FINAL_AUDIT.md) — AC-01..AC-20 full compliance matrix with evidence SHA-256s.
4. [WEBUI_CONTROL_AI_NEXT_CONTEXT_HANDOFF.md](file:///O:/AI_Workspace/AntiGravity/WebUI_Control_AI/docs/WEBUI_CONTROL_AI_NEXT_CONTEXT_HANDOFF.md) — Operator handoff, architecture, and runbook.

---

## 5. Next Steps for Operator

1. Audit the uncommitted working tree via `git diff`.
2. Inspect the live Dashboard at `http://127.0.0.1:8765/dashboard.html`.
3. Authorize final Git commit and push when satisfied.
