# WebUI Control AI — AGY Hydrogen Job A Implementation Report

**Document ID:** `DOC-JOB-A-AGY-HYDROGEN-20261114`  
**Date:** 2026-11-14  
**Status:** COMPLETE / HANDOFF_VERIFIED  
**Repository:** `O:\AI_Workspace\AntiGravity\WebUI_Control_AI`  
**Protected Tree:** `O:\AI_Workspace\REA Project\OpenCodeREA\SummoningRemake` (Verified Untouched: 42,971 files, 0 bytes changed)  
**Author:** Independent QA & Live Execution Engineer (`job-a-qa`)

---

## 1. Executive Summary

This report documents the implementation, adversarial regression verification, real CLI execution, independent QA acceptance, and machine-verified handoff for **Job A (AGY Hydrogen Adapter & Verified Handoff)** within `WebUI_Control_AI`.

All work was performed under strict non-negotiable safety rules:
1. Zero modifications to `O:\AI_Workspace\REA Project` (verified before and after execution via `manifest_hasher.fingerprint_roots`).
2. No fabrication, mocking, or artificial manipulation of database state, QA verdicts, or handoffs.
3. Historical failed smoke evidence (`AGYHYDROSMOKE1411`) and adapter retest evidence (`AGYHYDRORETEST1411`) were preserved untouched.
4. Attempt 1 of `JOB-A-AGY-HYDROGEN-20261114` (which reproduced G4 gate rejection of a broken QA check string despite CLI exit 0) was preserved untouched as immutable proof of gate enforcement.
5. The clean production run `JOB-A-AGY-HYDROGEN-PASS-20261114` achieved `status: COMPLETED`, `all_exit_zero: true`, gate verdict `ACCEPTED`, `model_selection_verified: true`, and finalized machine verification at `HANDOFF_VERIFIED`.

---

## 2. Preflight Environment & Baseline Integrity

### 2.1 System Runtimes & Preflight Doctor
Preflight checks were executed via `py -3.14 -B -m src.cli.main doctor`:
- **Python:** 3.14.3
- **Node.js:** v24.21.0
- **Bun:** 1.4.2
- **Git:** 2.55.0.windows.5
- **Moli:** 1.1.19
- **uv:** 0.12.18
- **Antigravity CLI:** 1.5.9 (`%LOCALAPPDATA%\agy\bin\agy.exe`)
- **OpenCode CLI:** v2.2.7
- **Hermes Agent:** v0.21.5+4585.g1fb1f68
- **DSH:** 0.1.0-rc.22
- **Configured WebUI Targets:** 5 (ChatGPT, Claude, Gemini, GLM, DeepSeek)
- **Scoped Temp Directory:** `O:\AI_Workspace\AntiGravity\WebUI_Control_AI\.runtime\tmp`
- **Doctor Exit Code:** `0` (`ALL PREFLIGHT CHECKS PASSED [OK]`)

### 2.2 REA Protected Tree Baseline Verification
Using `src.sandbox.manifest_hasher.fingerprint_roots` on protected root `O:\AI_Workspace\REA Project\OpenCodeREA\SummoningRemake`:
- **Pre-execution stat mode:** 42,971 files | Digest: `2e65058da4b932ce2fec5e43eb157164790d67270db369a496c18a4a44ed413b`
- **Pre-execution content mode:** 42,971 files | Digest: `0d571a69b85e46404406d57ee5d00a6ef7de225826bf09b2dc8b903868f58639`
- **Post-execution stat mode:** 42,971 files | Digest: `2e65058da4b932ce2fec5e43eb157164790d67270db369a496c18a4a44ed413b`
- **Post-execution content mode:** 42,971 files | Digest: `0d571a69b85e46404406d57ee5d00a6ef7de225826bf09b2dc8b903868f58639`
- **Integrity Verification:** `verify_protected_untouched` returned `(True, [])`. Exactly 0 bytes changed.

### 2.3 Repository Change Boundary
- `git status --short --branch`: Clean, on `main` tracking `origin/main`.
- Uncommitted modifications restricted exclusively to authorized Job A remediation files:
  - `config/harnesses.json`
  - `src/cli/doctor.py`
  - `src/cli/main.py`
  - `src/orchestra/supervisor.py`
  - `src/workers/cli_harness_worker.py`
  - `tests/test_agy_hydrogen_adapter.py`
  - `docs/AGY_HYDROGEN_DASHBOARD_REMEDIATION_IMPLEMENTATION_PLAN_2026-11-14.md`
- `git diff --check`: Exit `0` (clean, no conflict markers or trailing whitespace defects).

---

## 3. Root-Cause Remediation & Code Architecture

### 3.1 Model Policy & Concrete Tier Enforcement (AC-01, AC-02, AC-03)
- **File:** `src/workers/cli_harness_worker.py` (`validate_model_policy`, `_resolve_provider_model_id`)
- **Fix:** Policy enforces valid concrete models from `config/harnesses.json`. Policy alias `gemini-4-hydrogen` maps strictly to concrete provider ID `gemini-4-hydrogen-medium`. Silent fallback between distinct concrete tiers (e.g. `gemini-4-hydrogen-high` -> `gemini-4-hydrogen-medium`) is blocked fail-closed.
- **Contract-Sealed Immutability (AC-03):** When a contract seals `model`, any runtime `--model` or `kwargs["model"]` is strictly compared for canonical and concrete equivalence (`c_res == k_res and c_prov == k_prov`). Any conflict or attempt to override an unsealed contract is rejected at the supervisor/worker gate with `ContractRejected`.
- **Argon Role Boundary:** Argon is strictly forbidden for role `worker`. Calls requesting Argon without internal `_trusted_reviewer_adapter` flag are rejected fail-closed. Supervisor `validate_contract` enforces `role="worker"` on all incoming contracts.

### 3.2 Fail-Closed Headless Permission Grants (AC-04)
- **File:** `src/workers/cli_harness_worker.py` (`_validate_agy_allowed_write_paths`)
- **Fix:** Generates exact AGY headless permissions: `{"permissions": {"allow": ["write_file(<path>)", "edit_file(<path>)"]}}`.
- **Path Sanitization:** Reject non-list types, empty strings, wildcards/globs (`*`, `?`), regex characters (`[`, `]`), trailing separators, `..` traversals, absolute/drive/UNC paths, NTFS Alternate Data Streams (`:`), and Windows trailing dots/spaces.
- **Symlink & Forbidden Root Defense:** Verifies candidate paths against sandbox boundaries, reparse points, and `forbidden_write_roots` before spawning `agy.exe`. Post-run `PathPolicy` verifies actual changed files even when `allowed_write_paths=[]`.

### 3.3 Soft-Denial & Model Mismatch Detection (AC-05, AC-06)
- **File:** `src/workers/cli_harness_worker.py` (`_detect_agy_soft_denial_and_failures`, `_inspect_parsed_json`, `_inspect_json_payload`)
- **Fix:** Inspects both plain-text output and structured/NDJSON output for permission denials, error flags (`is_error: true`, `error: ...`), non-success statuses (`status != SUCCESS`), empty outputs with zero workspace changes, and effective model mismatches.
- **Model Verification:** When structured JSON reports active model matching expected concrete provider ID, `model_selection_verified` is set to `True`. If a downgraded model is reported in JSON, the worker fails closed immediately.

### 3.4 Windows Temp Fallback (AC-17)
- **File:** `src/cli/doctor.py` (`ensure_healthy_tempdir`), `src/workers/cli_harness_worker.py`
- **Fix:** Tests temp directory health (`tempfile.TemporaryDirectory`). When system `TEMP`/`TMP` (such as `G:\Temp`) is invalid or corrupt (`WinError 1392`), it falls back gracefully to repository-scoped `.runtime/tmp`, passing the sanitized temp directory to child processes via environment variables without altering system-wide settings.

---

## 4. Independent Full Regression Verification

All 4 test suites were executed independently under Python 3.14.3 with `$env:TEMP` and `$env:TMP` set to `.runtime\tmp`:

| Suite | Command | Total Tests | Duration | Exit Code | Result |
|---|---|---|---|---|---|
| **AGY Adapter Suite** | `py -3.14 -B -m unittest tests.test_agy_hydrogen_adapter -v` | 18 | 8.210s | 0 | **PASS** |
| **Security Fixes Suite** | `py -3.14 -B -m unittest tests.test_security_core_fixes tests.test_security_webui_fixes -v` | 29 | 20.980s | 0 | **PASS** |
| **Fault Injection Suite** | `py -3.14 -B -m unittest tests.e2e.test_fault_injection_15 -v` | 15 | 26.880s | 0 | **PASS** |
| **Full Discovery Suite** | `py -3.14 -B -m unittest discover -s tests -p "test_*.py" -v` | 229 | 186.019s | 0 | **PASS** |

**Regression Summary:** 229/229 tests PASSED across the repository with zero failures, zero errors, and zero regressions during Job A signoff. (Following Job B implementation, the suite expanded to 237/237 PASS with zero regressions.)

---

## 5. Live Job A Execution & Evidence Audit

### 5.1 Historical Evidence Preserved
- **`AGYHYDROSMOKE1411`** (`.runtime/evidence/AGYHYDROSMOKE1411/attempt-1`): Historical proof of initial headless permission denial (`FAILED`, gate `REJECTED`). Preserved untouched.
- **`AGYHYDRORETEST1411`** (`.runtime/evidence/AGYHYDRORETEST1411/attempt-1`): Historical proof of adapter retest (`ACCEPTED`). Preserved untouched.

### 5.2 Attempt 1 Execution (`JOB-A-AGY-HYDROGEN-20261114`) — Preserved Gate Failure Proof
- **Batch ID:** `BATCH-AGY-REMEDIATION-20261114` | **Batch Ordinal:** 1
- **Contract SHA-256:** `94fbc069337606e4dec9c23669292d78c0ea6bf0bfac6dce1d605e948f0e2895`
- **Worker:** `CLIHarnessWorker("antigravity")`
- **Model:** `gemini-4-hydrogen-medium`
- **Real CLI Execution:** `agy.exe` exited 0, creating `job_a_proof.txt` with exact nonce `AGY-HYDROGEN-JOB-A-VERIFIED:JOB_A_NONCE_CED7071F5B22`.
- **QA Failure:** The acceptance check command string contained an escaping error (`Path(\'job_a_proof.txt\')`), raising `SyntaxError: unexpected character after line continuation character` and exiting 1.
- **Gate Verdict:** `REJECTED` (G4 check failed).
- **Final State:** `FAILED`.
- **Audit Value:** Preserved untouched in `.runtime/evidence/JOB-A-AGY-HYDROGEN-20261114/attempt-1/` as live proof that Orchestra Gate G4 strictly fails closed and rejects broken acceptance checks even when the underlying CLI exits 0 with expected files created.

### 5.3 Clean Production Job A Execution (`JOB-A-AGY-HYDROGEN-PASS-20261114`)
- **Batch ID:** `BATCH-AGY-REMEDIATION-V2-20261114` | **Batch Ordinal:** 1
- **Project ID:** `WEBUI-CONTROL-AI`
- **Contract SHA-256:** `aa64ec076e0e601a5ff6b7121f9d3aec4feae5e8768aacc94e0093336d958581`
- **Runtime Nonce:** `JOB_A_NONCE_C1F4FB4EAFD8`
- **Model Requested:** `gemini-4-hydrogen-medium`
- **Model Resolved:** `gemini-4-hydrogen`
- **Model Provider ID:** `gemini-4-hydrogen-medium`
- **Model Selection Verified:** `True`
- **CLI Version:** `1.5.9`
- **Worker Status:** `COMPLETED` | **Exit Code:** 0 | **Duration:** ~44s
- **Claimed / Changed Files:** `["job_a_proof.txt"]`
- **Worker Stdout:**
  ```json
  {"status": "SUCCESS", "model": "gemini-4-hydrogen-medium", "response": "AGY-HYDROGEN-JOB-A-VERIFIED:JOB_A_NONCE_C1F4FB4EAFD8"}
  ```
- **Independent QA Report (`ca0b609abf8d476cb6b77f82a7463741`):**
  - **Check ID:** `b8b2ff36070938ac`
  - **Command:** `python -c "from pathlib import Path; p=Path('job_a_proof.txt'); assert p.is_file(); assert p.stat().st_size > 0; txt=p.read_text(encoding='utf-8').strip(); assert txt=='AGY-HYDROGEN-JOB-A-VERIFIED:JOB_A_NONCE_C1F4FB4EAFD8', txt"`
  - **Status:** `PASSED` | **Exit Code:** 0 | **Duration:** 53ms
  - **`all_exit_zero`:** `true`
  - **Report SHA-256:** `ae8f4517c531c6e4de168085ede5ce9ce0272f68fcd454855255dad4f795eed5`
- **Acceptance Gate Verdict:** `ACCEPTED`
  - G0 (Contract & Lease): `ok`
  - G1 (Preflight & Environment): `ok`
  - G2 (Worker Execution): `ok`
  - G3 (Scope & Sandbox Policy): `ok`
  - G4 (Deterministic QA Checks): `ok`
  - G5 (Role D Review): `not required by contract`
  - **Evidence Manifest SHA-256:** `41c0be79c76952fb079ed365acffb5398e64ee76c24ce1b3f2aad272eafa7a6c`

---

## 6. Machine-Verified Handoff

Job A handoff was generated and finalized via `src.cli.main handoff` and independently verified via `src.cli.main verify`:

- **Predecessor Job ID:** `JOB-A-AGY-HYDROGEN-PASS-20261114`
- **Successor Job ID:** `JOB-B-SUPERVISOR-DASHBOARD-20261114`
- **Context Density:** `Moderate`
- **Generated Handoff Documents:**
  - Handoff File: `.runtime/handoffs/JOB-A-AGY-HYDROGEN-PASS-20261114/FULL_SUMMARY_HANDOFF_JOB-A-AGY-HYDROGEN-PASS-20261114_TO_JOB-B-SUPERVISOR-DASHBOARD-20261114.md`
  - Next Context File: `.runtime/handoffs/JOB-A-AGY-HYDROGEN-PASS-20261114/NEXT_CONTEXT_JOB-B-SUPERVISOR-DASHBOARD-20261114.md`
- **Cryptographic Receipts:**
  - **Receipt SHA-256:** `894ccb5f206d4c857a3afdebb07ecdca84ddfebef019ca5dcd544886a11529ce`
  - **Handoff File SHA-256:** `020f6e04d28790be6b4ca699d976332d3b94bfed685352aadeda0b75f034c511`
- **Verification Execution:**
  ```powershell
  py -3.14 -B -m src.cli.main verify `
    --handoff .runtime/handoffs/JOB-A-AGY-HYDROGEN-PASS-20261114/FULL_SUMMARY_HANDOFF_JOB-A-AGY-HYDROGEN-PASS-20261114_TO_JOB-B-SUPERVISOR-DASHBOARD-20261114.md `
    --next-context .runtime/handoffs/JOB-A-AGY-HYDROGEN-PASS-20261114/NEXT_CONTEXT_JOB-B-SUPERVISOR-DASHBOARD-20261114.md `
    --against-db --require-signature
  ```
- **Verification Output:**
  ```json
  {
    "ok": true,
    "errors": [],
    "receipt_sha256": "894ccb5f206d4c857a3afdebb07ecdca84ddfebef019ca5dcd544886a11529ce",
    "handoff_file_sha256": "020f6e04d28790be6b4ca699d976332d3b94bfed685352aadeda0b75f034c511",
    "signed": true,
    "next_context_ok": true,
    "next_context_errors": []
  }
  ```
- **State Machine Transition:** `JOB-A-AGY-HYDROGEN-PASS-20261114` transitioned to `HANDOFF_VERIFIED` in `orchestra.db`.

---

## 7. Known Limitations & Scope Notes

1. **Headless AGY Permission Constraints:** Under `--sandbox` mode, `agy.exe` headless permissions require exact file-level allow rules (`write_file(p)`). Wildcard/glob expansion (e.g. `src/*`) or general directory grants are not permitted by policy.
2. **Model Selection Verification Mechanism:** `model_selection_verified` is verified when `agy.exe` emits structured single-line JSON or NDJSON containing the active model. Pure plain-text responses without model metadata cannot independently verify active model identity and default to `model_selection_verified: false`.
3. **Windows Host Temp Directory:** Infrastructure issue `WinError 1392` on external drives (`G:\Temp`) requires using the repository-scoped `.runtime/tmp` fallback.

---

## 8. Conclusion & Gate Readiness for Job B

Job A has met every acceptance criterion:
- **AC-01..AC-06:** Model policy, argv formatting, fail-closed permissions, soft-denial detection, and worker error handling verified.
- **AC-07:** Deterministic independent QA verified on real output artifacts with unique nonce.
- **AC-08, AC-09:** Cryptographic machine-verified handoff complete; G7 gate unblocked for Job B (`BATCH-AGY-REMEDIATION-V2-20261114`, ordinal 2).
- **AC-15, AC-16:** 229/229 regression, 29 security, and 15 fault-injection tests all pass.
- **AC-17, AC-18:** Scoped temp fallback active; REA protected root 42,971 files verified untouched (0 bytes changed).

**Final Gate Determination:** **JOB A HANDOFF_VERIFIED — READY FOR JOB B**.
