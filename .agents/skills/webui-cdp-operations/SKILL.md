---
name: webui-cdp-operations
description: >-
  Use this skill to operate, configure, and troubleshoot non-destructive WebUI CDP automation across Brave or Chrome on debugging port 9222 without terminating the user's running browser. Covers launching isolated side-by-side browser sessions, controlling GLM 3-model switching (GLM-5.3-Flash, GLM-5.3, GLM-5.2) with step transitions ("5.3->5.2"), toggling DeepSeek DeepThink reasoning mode, and handling anti-bot verification or CAPTCHA gates safely.
---

# WebUI CDP Operations Runbook

This runbook guides agents and operators through non-destructive browser automation via the Chrome DevTools Protocol (CDP) in `WebUI_Control_AI`. It details browser orchestration, model selection for GLM, reasoning toggles for DeepSeek, and strict security procedures for anti-bot challenges.

---

## 1. Side-by-Side Isolated CDP Browser Setup

Launching Chrome or Brave with `--remote-debugging-port=9222` against an existing default profile will either fail or attach silently to an already running instance without opening the debug socket. To protect the user's running browser and preserve state, always use an isolated side-by-side profile.

### Starting the Isolated Browser

Run via convenience batch script:
```cmd
START_CDP_BROWSER.cmd
```

Or invoke the Python CLI entry point directly with `py -3.14`:
```cmd
py -3.14 -m src.cli.main webui-browser --mode side-by-side --cdp-port 9222 --provider glm
```

**Key Parameters**:
- `--mode side-by-side`: Launches browser with dedicated profile path `.runtime/cdp_browser_profile`.
- `--cdp-port 9222`: Binds DevTools listening socket to `127.0.0.1:9222`.
- `--provider <name>`: Opens default target URL for `glm`, `deepseek`, `chatgpt`, `claude`, `gemini`, or `all`.

### Extension Relay Fallback

If native remote debugging port binding is restricted by enterprise policies or environment sandboxing:
1. Locate the packaged browser extension at `src/webui/cdp_extension/`.
2. Load unpacked extension in Brave/Chrome (`chrome://extensions/` with Developer Mode enabled).
3. Start the local WebSocket relay bridge:
   ```cmd
   node src/workers/cdp_extension_relay.cjs
   ```
   Or run:
   ```cmd
   py -3.14 -m src.cli.main webui-browser --mode extension-relay --cdp-port 9222
   ```

---

## 2. GLM (`https://chat.z.ai/`) 3-Model Switching

The GLM WebUI (`https://chat.z.ai/` and `https://chatglm.cn/`) hosts three primary production models. `src/workers/browser_cdp_worker.cjs` provides deterministic model selection and step transitions.

### Supported Model Identifiers & Aliases

| Canonical ID | Display Label | Accepted Aliases / Inputs |
| :--- | :--- | :--- |
| `x-preview-l` | `GLM-5.3-Flash` | `glm-5.3-flash`, `5.3-flash`, `flash`, `x-preview-l` |
| `glm-5.3` | `GLM-5.3` | `glm-5.3`, `5.3` |
| `glm-5.2` | `GLM-5.2` | `glm-5.2`, `5.2` |

### Step Transition Syntax

Specify sequential transitions using `->` or `,` delimiters (e.g., `webui_model="5.3->5.2"`):
```python
contract["webui_model"] = "5.3->5.2"
```
The worker parses each step in order, verifies the intermediate state, and settles on the final target model.

### React Fiber Selection Mechanism

1. **Selector Button**: Discovered via `button.modelSelectorButton, button[aria-label='Select a model'], div.model-selector`.
2. **Fiber Inspection**: Traverses DOM node React internals (`__reactFiber$` or `__reactInternalInstance$`) up to 40 parent nodes to locate `memoizedProps`.
3. **Property Invocation**:
   - If `onSelectedModelsChange` is found on props, updates `props.core.current.selectedModels = [targetId]` and invokes:
     ```javascript
     onSelectedModelsChange([targetId], { source: 'user' });
     ```
   - If `onValueChange` is found, invokes `onValueChange(targetId)`.
4. **DOM Fallback**: If Fiber props are not exposed, clicks the button and queries dropdown items `[role="menuitem"], [role="option"], [data-slot="dropdown-menu-item"]` by `data-value` or text match.
5. **In-Place Message Replacement**: In GLM, replies can render in-place inside `[id^="message-"]` or update existing turn wrappers. `browser_cdp_worker.cjs` compares `baseline.lastMsgId` against current element wrappers to ensure fresh responses are accurately detected.

---

## 3. DeepSeek (`https://chat.deepseek.com/`) DeepThink Mode

DeepSeek WebUI provides reasoning generation via the **DeepThink** toggle button.

### Enabling / Disabling DeepThink

- **Via Contract**: Set `contract["deepthink"] = True` (or `False`).
- **Via Model Name**: Set `webui_model="deepseek-reasoner"` (enables DeepThink) or `webui_model="deepseek-chat"` (disables DeepThink).
- **Via MCP**: Pass `deepthink: true` or `deepthink: false` to `orchestra_run_job`.
- **Via CLI**: Pass `--deepthink` or `--no-deepthink` to `run-job`.

### DOM Toggle & State Verification

1. **Target Element**: Identified by `div.ds-toggle-button` or clickable elements with text/`aria-label` matching `"deepthink"`.
2. **Active State Verification**: Checks for class `.ds-toggle-button--selected` or attribute `aria-pressed="true"`.
3. **Click Interaction**: Dispatches click event only if current state does not match desired state, sleeping 220ms before verifying updated state.

### Thought Content Filtering & Isolation

- **Thinking Block Filter**: Thought streams render in `.ds-think-content`, `[class*="think-content"]`, or `.thinking-block`.
- **Assistant Message Target**: Main response text is extracted from `div.ds-markdown.ds-assistant-message-main-content` (or configured assistant selector), explicitly filtering out `.ds-think-content`.
- **Thinking Text Capture**: When `deepthink` is enabled, the worker extracts the raw reasoning block (up to 16,384 chars) and logs it in `worker_result.json` as `thinking_text` alongside the final answer.

---

## 4. MCP & CLI Usage Examples

### Example A: Running GLM with Step Transition via MCP `orchestra_run_job`

```json
{
  "job_id": "GLM-TEST-001",
  "worker_type": "webui_cdp",
  "provider": "glm",
  "webui_model": "5.3->5.2",
  "approve_send": true,
  "cdp_port": 9222,
  "goal": "Explain the architectural difference between GLM-5.3 and GLM-5.2.",
  "read_only": true,
  "expected_content_token": "GLM"
}
```

### Example B: Running DeepSeek with DeepThink via MCP `orchestra_run_job`

```json
{
  "job_id": "DS-TEST-001",
  "worker_type": "webui_cdp",
  "provider": "deepseek",
  "deepthink": true,
  "approve_send": true,
  "cdp_port": 9222,
  "goal": "Derive the mathematical proof for attention mechanism complexity.",
  "read_only": true,
  "expected_content_token": "attention"
}
```

### Example C: Running via CLI (`py -3.14 -m src.cli.main run-job`)

```cmd
py -3.14 -m src.cli.main run-job --job GLM-JOB-001 --worker webui-cdp:glm --webui-model "5.3->5.2" --approve-send
```

```cmd
py -3.14 -m src.cli.main run-job --job DS-JOB-001 --worker webui-cdp:deepseek --deepthink --approve-send
```

---

## 5. CAPTCHA / Verification Handling & Validation

### Anti-Bot Challenge Safety Protocol

- **Zero-Bypass Policy**: Agents must **NEVER** simulate mouse gestures, drag sliders ("Slide to complete"), click Cloudflare Turnstile checkboxes, or automate CAPTCHA resolution.
- **Detection & Fail-Fast**:
  - `browser_cdp_worker.cjs` checks for text indicators: `"verification failed, please try again"`, `"verify you are human"`, or auth redirect walls.
  - On detection, execution halts immediately with error code `AUTHENTICATION_REQUIRED`.
- **Human Handoff**:
  - The worker leaves the side-by-side browser window open for the human operator to complete verification manually.
  - Once verified by the human, rerun the command or job contract.

### Validation Commands

Before concluding any change to the WebUI CDP infrastructure, execute the following verifications:

1. **Syntax Check on Worker Script**:
   ```cmd
   node --check src/workers/browser_cdp_worker.cjs
   ```
2. **Full Reliability & WebUI Test Suite**:
   ```cmd
   py -3.14 -m pytest tests/test_runtime_and_cli_reliability.py tests/test_webui_and_mcp.py -q
   ```
