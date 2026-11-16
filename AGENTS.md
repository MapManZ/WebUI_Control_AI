# Workspace Rules: WebUI Control AI Multi-Agent Orchestra

This document specifies the operational rules, execution environment constraints, security policies, and delegation patterns for all autonomous agents, subagents, and workers in `WebUI_Control_AI`.

---

## 1. Model Delegation & Quota Discipline

- **Coordinator Responsibilities**: The main/coordinator agent handles high-level planning, task decomposition, architectural decisions, conflict resolution, security guardrails, and final verification reviews.
- **Worker Delegation**: Delegate routine operations to specialized subagents or fast Swarm workers (`fast-worker`, `research` with `flash` / `flash_lite`):
  - Repository searches, grep, file inventory, and path validation.
  - Focused, single-module mechanical edits and syntax fixes.
  - Test suite execution, type checking, linting, and command verification.
- **Quota Conservation**: Never burn coordinator context or quota on mechanical loops, large raw log inspections, or polling tasks. Always pass bounded instructions and collect structured reports.

---

## 2. Python >= 3.14 Runtime

- **Host Environment**: The host default `python` executable in PATH may resolve to Python 3.13.15 or an unsupported version. The project strictly requires **Python >= 3.14**.
- **Command Invocation**:
  - Always invoke Python via `py -3.14` (e.g., `py -3.14 -m pytest ...`, `py -3.14 -m src.cli.main ...`).
  - Alternatively use repository scripts:
    - `bin/orchestra.cmd`
    - `START_CDP_BROWSER.cmd`
- **PATH Hygiene**:
  - Do not modify global system PATH.
  - Process-level PATH adjustments are managed by `ensure_python314_on_process_path()` in `src/cli/doctor.py`, which safely prepends the verified Python 3.14 directory for child processes.

---

## 3. Protected Infrastructure & Non-Destructive Browser Handling

- **Protected Processes**:
  - **NEVER** terminate `tunnel-client.exe`, `serena.exe`, Two-Terminal MCP tunnel processes, or the user's active personal browser windows.
  - Process cleanup via `kill_process_tree()` in `src/workers/cli_harness_worker.py` enforces `_PROTECTED_PROCESS_NAMES = {"tunnel-client.exe", "serena.exe"}`.
- **Protected Directories & Remote Boundaries**:
  - **NEVER** modify, access, or touch `O:\AI_Workspace\REA Project`.
  - **NEVER** run `git commit` or `git push` unless explicitly ordered by the user.
- **Non-Destructive CDP Browser Automation**:
  - Never kill or hijack the user's running Chrome or Brave browser.
  - Always start an isolated, side-by-side browser session with its own profile in `.runtime/cdp_browser_profile` via:
    ```cmd
    START_CDP_BROWSER.cmd
    ```
    or
    ```cmd
    py -3.14 -m src.cli.main webui-browser --mode side-by-side --cdp-port 9222
    ```
  - For extension-based setups, use the extension relay fallback (`src/webui/cdp_extension/` and `src/workers/cdp_extension_relay.cjs`).

---

## 4. Security, Anti-Bot & Contract Policy

- **Strict Anti-Bot & Verification Policy**:
  - **NEVER** attempt to solve, drag ("Slide to complete"), click through, wait out, or bypass any CAPTCHA, Cloudflare Turnstile, Arkose Labs challenge, or bot detection gate.
  - On detecting verification prompts (such as `"Verification failed, please try again"` or visual challenges):
    - Stop immediately and fail cleanly with `AUTHENTICATION_REQUIRED` or trigger an `AWAITING_WEBUI_PACKET` fallback.
    - Allow the human user to complete verification in their visible browser window, or switch to official API endpoints.
- **Contract Schema Separation for WebUI**:
  - `Supervisor.validate_contract()` in `src/orchestra/supervisor.py` enforces CLI-only model policy against `contract["model"]`.
  - For `webui_cdp` and `webui_packet` contracts, always store WebUI model names and reasoning flags in:
    - `contract["webui_model"]` (e.g., `"glm-5.3"`, `"5.3->5.2"`, `"deepseek-reasoner"`)
    - `contract["deepthink"]` (boolean flag for DeepSeek reasoning mode)
  - Do not place WebUI-specific identifiers into `contract["model"]` where they would trigger contract validation failures.
- **Execution Observability & Timeouts**:
  - Maintain separation between process startup timeout and model response streaming timeout.
  - Persist structured execution evidence across all jobs:
    - `execution_log.jsonl`
    - `active_pid.json`
    - `worker_result.json`
- **Prompt & Health Verification**:
  - Use `read_only=True` combined with `expected_content_token` for read-only health checks, ping probes, and prompt verifications without side-effects.
