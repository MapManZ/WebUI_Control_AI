# WebUI Control AI — AGY Hydrogen + Dashboard Remediation Implementation Plan

**Version:** 1.0 | **Date:** 2026-11-14 | **Status:** APPROVED FOR IMPLEMENTATION WITHIN WEBUI_CONTROL_AI ONLY  
**Owner:** Antigravity development agent  
**Repository:** `O:\AI_Workspace\Antigravity\WebUI_Control_AI`  
**Protected / out of scope:** `O:\AI_Workspace\REA Project` (including `OpenCodeREA\SummoningRemake`)  
**Baseline observed:** `main`, commit `6c6e8ab`; existing local uncommitted changes MUST be preserved.  
**Purpose:** Close the real AGY Hydrogen job workflow with truthful independent acceptance and the same-job live Dashboard. This plan updates the earlier remediation specification with findings from **actual live CLI and Supervisor tests**.

> **Binding:** Treat this as a two-job remediation batch, **Job A then Job B**. No Job B before Job A has full regression, independent technical acceptance and a verified handoff. Never forge a human approval, a worker run, a QA result, a model confirmation or a handoff. Preserve initial failed evidence and retest evidence separately. No third job.

## 0. Verified source of truth / current state

Actual workspace inspection as of 2026-11-14:

| Item | Verified condition | Interpretation |
|---|---|---|
| Git | `main` at `6c6e8ab`; `src/workers/cli_harness_worker.py` modified, `tests/test_agy_hydrogen_adapter.py` untracked | Changes exist on disk but are **not committed** |
| AGY | CLI `1.5.9`; Hydrogen medium/high IDs discovered through `agy models` | Availability of IDs and real call independently verified; do not assume every tier works |
| Direct AGY call | `gemini-4-hydrogen-medium` returned `AGY-HYDROGEN-OK; 6*7=42`, exit `0` | Direct CLI works, but alone is not Orchestra acceptance |
| Failed Supervisor smoke | `AGYHYDROSMOKE1411` → `FAILED` / gate `REJECTED` | Headless permission denial; failed evidence must remain |
| Successful Supervisor retest | `AGYHYDRORETEST1411` → `ACCEPTED`; real file `result.txt`; independent QA command `PASSED` | One real **sandbox smoke job** works through Supervisor |
| Job A handoff | No `*AGY*` handoff found in `.runtime/handoffs`; accepted retest FSM still `ACCEPTED` | **Job A is not HANDOFF_VERIFIED or CLOSED** |
| Focused tests | AGY adapter 8/8, security 29/29, fault-injection 15/15 were verified separately | **52/52** in the three targeted suites; full-suite latest run **not confirmed** |
| Dashboard | `HubStore` persists separate B/C/D WebUI relay JSON; Supervisor uses SQLite | CLI job IDs are not listed by existing `/api/jobs` |
| MCP | `orchestra_run_job` auto-approves as `mcp-orchestrator` and installs `python -c "import sys; sys.exit(0)"` as acceptance check | Approval provenance / meaningful QA both need redesign |
| Temp directory | `G:\Temp` previously produced `WinError 1392` during unittest | Infrastructure issue; scoped fallback to repo `.runtime` worked |
| REA protection | Protected SHA PASS, Workflow Agreement 8/8 PASS in prior verification | Must recheck before/after both Jobs |

**Important distinctions:** the accepted `AGYHYDRORETEST1411` job is a proof of the **adapter execution path**, not proof that all Job A engineering tasks, handoff, Dashboard, or production readiness are accepted. Smoke test jobs were created under different batch IDs; these do **not** replace the new formal two-job remediation batch and must not be repurposed to fake G7 compliance.

### Authoritative evidence locations

- `.runtime/state/orchestra.db` — supervisor FSM, job contracts and audit.
- `.runtime/evidence/AGYHYDROSMOKE1411/attempt-1/` — failure, independent QA and gate.
- `.runtime/evidence/AGYHYDRORETEST1411/attempt-1/` — actual successful worker, QA and gate.
- `src/workers/cli_harness_worker.py` — modified AGY adapter.
- `tests/test_agy_hydrogen_adapter.py` — eight targeted regression tests.
- `src/webui/dashboard_server.py`, `src/webui/dashboard_bridge.py` — current relay-only Dashboard.
- `src/mcp/orchestra_mcp.py` — MCP supervisor dispatch and approval path.

## 1. Non-negotiable safety and change control

1. All code and artifact changes must remain inside `O:\AI_Workspace\Antigravity\WebUI_Control_AI`. Never write to REA Project, any protected Original DOS/R87/R183 asset, or Serena port 9121.
2. Before changes: record `git status --short --branch`, baseline commit, modified/untracked files and preserve user work. Do not reset/clean/stash unrelated changes.
3. Use exact-target editing, minimal diffs and sandbox-isolated executions. Worker write permissions must be derived from the immutable **approved** contract. Forbidden roots take precedence.
4. `Technical ACCEPTED` does not mean human signoff. Keep `machine authorization`, `human authorization`, `technical acceptance` and `handoff verified` separate.
5. Real AGY/CLI inference runs must never be replaced with mocks for live E2E evidence. Mock/unit tests are additional, not substitutes.
6. Record all failed QA and retest results separately. No rewriting historical evidence to fabricate green results.
7. Preserve localhost-only server binding, Host/Origin/CSRF controls, reviewer token, protected-path validation and 15 existing security fixes.
8. New shell commands from untrusted request bodies are forbidden. No `--dangerously-skip-permissions`, blanket `command(*)`, `write_file(*)`, or global AGY settings changes.
9. No commits or Git push before all gates are reviewed; do not auto-publish the user's repository.
10. Stop on new workspace identity/path mismatch or on any REA protected hash change.

## 2. Job A — Finish AGY Hydrogen Adapter & Verified Handoff (P0)

**Goal:** Stable real AGY Hydrogen execution through Orchestra under the approved model, scope and independently verified QA, followed by a machine-verified handoff. Do not begin Job B until `HANDOFF_VERIFIED`.

### A1. Model and command enforcement (P0)

**Targets:** `src/workers/cli_harness_worker.py`; `config/harnesses.json`; `src/cli/main.py`; relevant schema/tests.

- Replace legacy `agy eval` completely; current partial code already uses `--model`, `--sandbox`, `--settings`, `--print-timeout` and single `--print=<goal>` argv item. Recheck actual `agy --help` and `agy models` before changing.
- Ensure policy alias `gemini-4-hydrogen` maps explicitly to a **real** provider ID (verified medium `gemini-4-hydrogen-medium`). Only enable other concrete tiers with explicit policy entries and live availability checks. Do not silently default to Flash if Hydrogen is unavailable.
- The approved contract is source of truth for requested/effective model; hash/approval checks must prevent model overrides via CLI/MCP runtime kwargs or mutable settings.
- `src/cli/main.py` currently lacks a dedicated `run-job --model`. Either implement safe contract creation/selection with explicit validated model and sealed approval, or document a supported model-in-contract workflow. **Never add an unsealed execution-time model override.**
- Save fields such as `model_requested`, `model_resolved`, `model_provider_id`, `model_selection_verified` and effective CLI version to evidence; distinguish model requested from model actually verified. Redact commands/prompts in public logs.

### A2. Scoped permissions and fail-closed worker status (P0)

**Targets:** `cli_harness_worker.py`; `tests/test_agy_hydrogen_adapter.py`; Sandbox PathGuard.

- A live experiment confirmed AGY headless `--settings` with `{"permissions":{"allow":["write_file(result.txt)"]}}` can create `result.txt` inside sandbox. Current code derives literal `write_file(path)` rules from `allowed_write_paths`. Inspect path normalization carefully for Windows separators, absolute/UNC, NTFS ADS, symlink/junction and changing ancestors.
- Handle contracts containing globs / directory scopes safely: **fail closed and explain unsupported grant shapes**. Do not silently grant a larger scope or allow tool execution outside the worktree.
- No automatic `command` permission for general execution. If terminal is required for a future coding task, design a **separate explicit, reviewed per-command grant**, executable allowlist and time-limited sandbox; it is NOT authorized by this plan.
- The present code checks only `exit_code == 0` plus empty stdout and substring `auto-denied`/`permission`. Improve by parsing structured AGY output (e.g. `--output-format json` if supported) and rejecting `denied_actions`, `status != SUCCESS`, missing/invalid response, errors and policy violations, **even when stderr is empty or stdout is nonempty**.
- Ensure process deadline, cancellation/child process cleanup, missing model, denied permission, no output, malformed output, and nonzero exit never become `COMPLETED` or `ACCEPTED`.

### A3. Independent QA and test coverage (P0)

**Targets:** `tests/test_agy_hydrogen_adapter.py`, existing security/fault tests, `src/qa/runner.py`.

- Preserve existing 8 AGY regression tests. Add cases for structured CLI denial despite exit 0; nonempty response + denied action; missing model/unavailable CLI; exact scoped permission grant; injection/path traversal; timeout and kill tree; requested-vs-effective model; malformed `--print` argument; unauthorized model mutation.
- Validate QA checks against **real output artifacts**. A simple `python -c "import sys; sys.exit(0)"` is an invalid independent acceptance check for actual work.
- Run full unit suite, security suite, fault-injection suite. Record precise totals, command, exit code, environment and timestamps. Preserve failed attempts and create separate retest evidence.
- For the real Supervisor smoke Job, inspect `worker_result.json`, `qa_report.json`, `gate.json`, diff and Contract SHA. Assert nonce/content, file scope, unchanged REA protected hashes. Do not claim human approval.

### A4. Formal Job A closure (P0 blocker for Job B)

- Create **formal Job A contract and acceptance evidence** in the remediation batch, explicitly recording which code fixes and tests were delivered. Do not retroactively relabel the historical smoke job as the whole engineering Job A.
- Require complete independent QA and a final accepted state. Generate HMAC-sealed full handoff and verify it against the correct DB/contract/evidence.
- Reach `HANDOFF_VERIFIED` (or documented equivalent machine-verified handoff gate) *before* Job B begins. If handoff tooling requires next-job metadata, use exact verified next-job ID, never a placeholder.
- **Deliverable A:** code diff + model/CLI evidence + focused/full test logs + accepted gate + verified Handoff + pending items list.

## 3. Job B — Supervisor-backed Dashboard + MCP Integrity (P0/P1)

**Dependency:** only start after all Job A exit criteria above PASS.

### B1. Unified Job state read model (P0)

**Targets:** `src/webui/dashboard_server.py`, `src/state/db.py`, `src/orchestra/supervisor.py`, UI JavaScript/HTML.

- Design a **read-only Supervisor Query Service** that reads actual SQLite FSM/state/audit/evidence. **Supervisor is the authority for CLI job state**. No duplicated mutable CLI status in `HubStore`.
- Keep `HubStore` and WebUI B/C/D relay semantics intact. Use `job_type = supervisor_cli` vs `webui_relay`; never forge relay packets for a CLI job.
- Add or extend safe read APIs (e.g. `GET /api/supervisor/jobs`, `GET /api/supervisor/jobs/{job_id}` and status/history), leaving legacy `/api/jobs` backward compatible.
- Include `job_id`, `job_type`, `state`, `worker`, `model_requested`, `model_effective`, `attempt`, `start/finish time`, `duration`, `qa verdict`, `exit code`, `result summary`, `errors` and evidence links/identifiers. Exclude secrets, HMAC keys and unrestricted paths.
- Dashboard must display transitions including `DRAFT`, `QUEUED`, `RUNNING`, `QA_RUNNING`, `REVIEWING`, `ACCEPTED`, `FAILED`, `BLOCKED`, `PAUSED` and `HANDOFF_VERIFIED` as supported by actual FSM. No optimistic terminal statuses.
- Implement bounded polling or an event stream, with safe reconnect, refresh/restart persistence and no duplicate Job IDs. Test real Browser DOM, not just `/api/health`.

### B2. Result and QA viewer (P0)

- Show actual worker stdout/stderr **redacted**, effective model, run duration, attempts, failure class, QA report checks, gate decision, evidence paths limited to approved relative references, and handoff verification state.
- A green `ACCEPTED` badge must mean independent technical gate only; human signoff is separate, not inferred.
- Clarify existing relay `READY_FOR_A_REVIEW` vs Supervisor `ACCEPTED` in API and UI.
- Add read-only job-filtering/history and clear error states when DB is unavailable or job is not found.

### B3. Dashboard Bridge and lifecycle (P1)

**Targets:** `src/webui/dashboard_bridge.py`, `src/webui/dashboard_server.py`, `START_DASHBOARD.cmd` and launch tests.

- Current `dashboard_bridge.request` does not send `X-Orchestra-CSRF` on POST though server requires it. Add secure token acquisition, same-session binding/retry on restart and correct 403/415 reporting. Do not remove Origin/Host/reviewer checks.
- Verify Dashboard can start at `127.0.0.1:8765`, show the same live Job ID as the Supervisor DB, display RUNNING→terminal, handle reload, and shut down without orphan processes.
- No self-signed success statuses; API health passing is NOT proof of workflow integration.

### B4. MCP approval and no-op QA remediation (P0)

**Targets:** `src/mcp/orchestra_mcp.py`, contract approval and QA dispatch tests.

- Current `orchestra_run_job` `sup.approve_contract(job_id, "mcp-orchestrator")` is **programmatic**, not human signoff. Require auditable policy and explicit per-job execution authorization, with separate system vs human approval claims; prevent untrusted caller spoofing.
- The current MCP default `acceptance_checks = ['python -c "import sys; sys.exit(0)"']` cannot independently verify work. Replace with strict, allowlisted, meaningful job-specific checks or reject work without an appropriate QA contract.
- Confirm MCP supports passing an approved concrete model through the sealed contract; no hidden fallback, no runtime modification to an already approved contract.
- Enforce G7 two-job semantics, refusal of missing predecessor handoff, scope preservation and report retries safely.
- Preserve original security tests and add tests for forged approval claims, malicious acceptance checks, model swaps and untrusted paths.

### B5. E2E acceptance (P0)

A real one-job verification flow must be:

`Human-authorized contract → Supervisor queued → AGY Hydrogen actual model invocation → sandbox output → independent QA → Supervisor ACCEPTED → same job ID visible in Dashboard → return true result / evidence → verified handoff`.

Record **both** JSON API evidence and actual Browser screenshot or DOM capture; validate state during RUNNING and after final acceptance; reload and confirm persistence; test negative cases. Do not claim E2E PASS without a live session.

## 4. Additional infrastructure issue — Windows TEMP/TMP (P1)

**Observed:** Windows `G:\Temp` produced `OSError [WinError 1392]` for `tempfile.TemporaryDirectory()` during Python tests. Setting `TEMP` and `TMP` to `WebUI_Control_AI\.runtime` yielded successful focused tests.

**Fix:** Add a documented, **repository-scoped temporary directory** for test/worker launchers (e.g. `.runtime/tmp` after path validation), without changing system-wide environment variables. Detect unusable temp roots in Doctor and report an actionable diagnostic; do not silently accept filesystem corruption. Keep temp files within the same protected sandbox boundary; clean only owned temp artifacts. Add regression covering broken external temp root and a viable repo-local fallback.

## 5. Work breakdown and milestones

| Phase | Mandatory outputs | Gate |
|---|---|---|
| A0 Preflight | Git baseline, AGY version/models, REA read-only hashes, scope | Workspace verified |
| A1 Adapter + policy | Stable argv/model and strict permissions; structured status checking | Focused tests PASS |
| A2 Real AGY + QA | Real Hydrogen + Supervisor, artifacts, meaningful QA | Independent Gate ACCEPTED |
| A3 Full validation | Full regression + 29 security + 15 faults + protected integrity | No unresolved regressions |
| A4 Handoff | Full machine-verified Job A handoff | **HANDOFF_VERIFIED** |
| B0 Entry | Verify A4 gate before any Job B mutation | G7 PASS |
| B1 Dashboard | Supervisor query service + truthful state and results | API/DOM PASS |
| B2 MCP + CSRF | Auth boundary, meaningful QA, bridge, lifecycle | Security PASS |
| B3 Live integration | Real new AGY job; same ID displayed and returned | End-to-End PASS |
| B4 Final audit | Full suite, integrity, ZIP/QA as applicable, evidence, final Handoff | All gates PASS |

**Important:** A0–A4 are internal phases of **Job A**, B0–B4 are internal phases of **Job B**. These are *not* extra jobs.

## 6. Acceptance matrix (mandatory)

| ID | Verification | Pass condition |
|---|---|---|
| AC-01 | AGY CLI compatibility | Correct `--print=<prompt>`, `--print-timeout Ns`, `--sandbox` and model |
| AC-02 | Model policy | Actual model ID logged; Argon coding blocked; no silent fallback |
| AC-03 | Contract integrity | Goal/model/write-scope/QA immutable after approval |
| AC-04 | Headless permissions | Exact-file grant works, path traversal/glob escalation blocked |
| AC-05 | Soft-denial detection | `denied_actions` / failed status blocks even if process exit 0 |
| AC-06 | Worker failures | Timeout/crash/empty/invalid response fail closed |
| AC-07 | Independent QA | Real file content nonce + scope + gate, not `sys.exit(0)` |
| AC-08 | Job A Handoff | Verified/sealed, correct job/attempt/evidence |
| AC-09 | Two-Job Gate | B blocked before A `HANDOFF_VERIFIED`; no third job |
| AC-10 | Dashboard state | Same Supervisor Job ID, real FSM values, correct history |
| AC-11 | Browser E2E | RUNNING→terminal, output visible, refresh/restart stable |
| AC-12 | MCP authorization | No forged human approval or untrusted QA command |
| AC-13 | CSRF | Authorized POST works, missing/invalid token rejected |
| AC-14 | WebUI relay regression | B/C/D packets unchanged and distinct from CLI jobs |
| AC-15 | Security & faults | Existing 29 security + 15 injection tests all PASS |
| AC-16 | Full regression | Entire test suite independently rerun; exact count/log |
| AC-17 | Temp fallback | Broken `G:\Temp` produces diagnostic; scoped fallback works |
| AC-18 | REA guard | Protected SHA PASS + Workflow Agreement 8/8 before/after |
| AC-19 | Repository audit | Only approved WebUI files changed; `git diff --check` PASS |
| AC-20 | Final handoff | Job B audit / report / next-context instructions verified |

## 7. Required test commands and evidence

Execute in the **WebUI_Control_AI repository**, not in REA; use a validated scoped `TEMP/TMP` only for the test processes.

```powershell
py -3.14 -B -m unittest tests.test_agy_hydrogen_adapter -v
py -3.14 -B -m unittest tests.test_security_core_fixes tests.test_security_webui_fixes -v
py -3.14 -B -m unittest tests.e2e.test_fault_injection_15 -v
py -3.14 -B -m unittest discover -s tests -p "test_*.py" -v
py -3.14 -B -m src.cli.main doctor
py -3.14 -B -m src.cli.main status
git status --short --branch
git diff --check
```

Evidence requirements: exact command, timestamp/timezone, commit ID, OS+CLI versions, process exit code, suite totals, any exceptions, Supervisor job_id/batch_id/attempt_id, gate verdict, QA file SHA-256, real stdout/stderr (redacted), screenshot/DOM of Dashboard, protected hash comparison, and both signed handoffs. Preserve original failure `AGYHYDROSMOKE1411`; do not overwrite with successful `AGYHYDRORETEST1411`.

## 8. Deliverables and reporting format

Antigravity must produce in `docs/`:

1. `AGY_HYDROGEN_JOB_A_IMPLEMENTATION_REPORT.md` — issue-by-issue fixes, code paths, exact QA and known limitations.
2. Job A machine-verifiable full Handoff and independent gate evidence; record `HANDOFF_VERIFIED` only when true.
3. `SUPERVISOR_DASHBOARD_JOB_B_IMPLEMENTATION_REPORT.md` — API contract, UI proof, MCP/CSRF security fixes and regression results.
4. `WEBUI_CONTROL_AI_REMEDIATION_FINAL_AUDIT.md` — AC-01…AC-20 table with `PASS`, `FAIL` or `NOT_VERIFIED` and evidence paths.
5. `WEBUI_CONTROL_AI_NEXT_CONTEXT_HANDOFF.md` — next-context startup, architecture, pending scope, risks, available CLI and immutable constraints.

Require both machine-readable JSON evidence and human-readable reports. Do not commit or push until explicit authorization.

## 9. Stop conditions and definition of done

**Stop and report** on unexpected root, permission escalation request, any REA modification, corrupt workspace, unverified model, inability to independently test, invented approval, no-op acceptance, false green status, or missing Job A Handoff before Job B.

**DONE** only when: (1) all Job A technical fixes and real Supervisor proof pass independent QA; (2) Job A reaches actual verified Handoff; (3) Dashboard reads Supervisor truth and visibly tracks the same live AGY Hydrogen job through QA; (4) MCP authorization and CSRF/QA issues are fixed; (5) full/security/fault tests and protected integrity pass; (6) Job B final audit and Handoff are verified.

**Current decision:** **CONTINUE JOB A / JOB B NOT YET AUTHORIZED BY G7 GATE**. This document is a plan to finish authorized WebUI Control AI remediation, NOT evidence of completion and NOT authorization to develop REA R412/R413.
