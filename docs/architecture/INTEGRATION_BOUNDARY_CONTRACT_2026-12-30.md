# Integration Boundary Contract — 2026-12-30

**Status:** Source-backed inventory; not a new runtime API specification.  
**Repository:** `MapManZ/WebUI_Control_AI`  
**Baseline:** `main` at `1c482c175474bd06453cd8c14bd6300f52bbdb65`  
**Reviewed implementation refs:**
- Tab lifecycle / relay: `dev/agy-desktop` at `d400684ce36985c15a5de1cf5ed2fe30edf6ab8d`
- Pair enrollment / Gateway: `feat/cross-context-pair-enrollment` at `c1a7a1c9c408cd7086a8edabd29c67b9d1103fcd`

This document records observed module boundaries and test seams to allow parallel work. It does not claim these PRs are merged or authorize changes to shared interfaces. Re-check source at the exact target SHA before implementation.

## 1. System boundary overview

```text
Browser WebUI tab
    |
    | Chrome extension / CDP
    v
Authenticated local CDP Extension Relay
    |
    | loopback HTTP + WebSocket, worker/bridge authentication
    v
Orchestra Context Continuity
    |
    | verified launch / restore / handoff state
    v
Existing Orchestra execution authority
(Supervisor / JobFSM / QA / ActionPolicy)


Trusted local Orchestra MCP client
    |
    | ExternalMCPProxy + operator-approved tool catalog
    v
Cross Context Gateway (stdio) ----+
    |                              |
    | shared TaskStore SQLite      | optional OAuth-protected Streamable HTTP MCP
    +------------------------------+
                                   |
                         authorized external WebUI client
```

The relay/context-continuity path and the Cross Context task-exchange path are distinct interfaces. Do not assume a relay document binding is interchangeable with a Cross Context enrollment/session binding. Do not treat a task exchange result as a verified context restore, Supervisor approval, QA acceptance, or execution grant.

## 2. Browser extension and CDP relay

### Source of truth

- `src/workers/cdp_extension_relay.cjs` — local relay HTTP/WebSocket server.
- `src/webui/cdp_extension/background.js` — Manifest V3 extension bridge, tab/document lifecycle.
- `src/orchestra/context_continuity.py` — relay client adapters and handoff/restore state machine.

Reviewed refs: `dev/agy-desktop` at PR #3 head `d400684ce36985c15a5de1cf5ed2fe30edf6ab8d`.

### Observed contract

- Relay uses WebSocket subprotocol `orchestra-cdp-v2` with separate worker and extension-bridge token checks.
- Relay rejects browser-origin HTTP requests; extension bridge WebSocket requires the exact `chrome-extension://<extensionId>` origin and bridge token.
- Worker requests are authenticated with the worker token. Reserved ports and loopback host constraints are enforced in relay setup.
- Extension only permits HTTPS WebUI hosts in its allowlist; current entries include ChatGPT, Claude, Gemini, Z.ai/ChatGLM, and DeepSeek.
- Opening a tab creates a random binding challenge/id; the extension pins the main document identity using frame/loader/unique identity and returns a relay-issued `document_binding_id`.
- Tab close and restore verification require a matching tracked binding and exclusive per-tab page ownership. Uncertain bridge outcomes are quarantined rather than treated as successful release.
- Bridge reconnect invalidates server-tracked launched bindings.

### Data / trust classification

- `document_binding_id` is a relay/extension lifecycle proof. It is not a provider-signed chat identity claim.
- Tab URL, title, DOM content, page output, and model-generated content remain untrusted input.
- The extension's host allowlist is a navigation boundary, not proof of account identity or intended conversation identity.

### Test seams

- `tests/test_relay_restore_integration.py`
- `tests/test_browser_document_binding.py`
- `tests/test_relay_ownership.py`
- `tests/test_restricted_browser_actions.py`
- `tests/test_security_boundary_followup.py`

Required regression dimensions: both close/verify ownership race orderings, stale or mismatched binding, bridge disconnect/reconnect, wrong origin/token, non-allowlisted navigation, duplicate/in-flight operations, and no close before confirmed handoff.

## 3. Orchestra Context Continuity

### Source of truth

- `src/orchestra/context_continuity.py`
- Supporting authorization: `src/orchestra/action_policy.py` and operator approval/session-grant modules.

Reviewed ref: `dev/agy-desktop` at PR #3 head `d400684ce36985c15a5de1cf5ed2fe30edf6ab8d`.

### Observed lifecycle

The module documents and implements the following high-level sequence:

1. Create handoff package in pending state.
2. Launch target context through a verified provider/relay launcher; require a real relay-issued document binding and attestation.
3. Record restore acknowledgement only through a direct `RelayRestoreVerifier` probe with matching tab, URL, binding, handoff/task/evidence hashes, and unexpired single-use challenge.
4. Confirm restore and transfer authority while checking session-grant state under the documented SQLite lock order.
5. Abort failed handoffs and expose task lineage.

### Contract constraints

- Do not fabricate `launched=True`, fallback document bindings, or caller-self-attested restore success.
- Scope narrowing must be explicit; target session grants are freshly issued and must not simply reuse the source grant.
- Restore verification and handoff confirmation are not equivalent to Cross Context task completion.
- The provider capacity estimator labels heuristic values as estimated; do not treat them as provider-native telemetry.

### Test seams

- `tests/test_context_continuity.py`
- `tests/test_relay_restore_integration.py`

The exact test module set should be refreshed from the PR head before adding CI jobs. Existing integration coverage is referenced in PR #3's test evidence and must be treated as AGY-reported unless independently run by CI/Gatekeeper.

## 4. Cross Context Gateway

### Source of truth

- `extensions/cross_context/cross_context_mcp.py` — stdio MCP tool catalog and local principal binding.
- `extensions/cross_context/cross_context_http.py` — optional OAuth-protected Streamable HTTP MCP server.
- `extensions/cross_context/task_store.py` — enrollment/session/task ledger.
- `extensions/cross_context/enroll_pair.py` — operator enrollment/revocation CLI.
- `extensions/cross_context/THREAT_MODEL_PAIR_ENROLLMENT.md` — proof boundary and threat model.

Reviewed ref: `feat/cross-context-pair-enrollment` at PR #7 head `c1a7a1c9c408cd7086a8edabd29c67b9d1103fcd`.

### Transport identity

**stdio**
- Actor scope and local principal come from trusted operator-provided process configuration, not model-controlled identity arguments.
- Session binding may be supplied per call or pinned via a restricted binding file.
- The local process is trusted operator configuration; it is not a provider identity attestation.

**HTTP**
- Server defaults to `127.0.0.1:9122`; direct public interface binding is rejected. Remote use requires a separately approved authenticated HTTPS gateway.
- JWT verifier checks configured issuer, audience, JWKS, signature algorithm (RS256/ES256), required issuer/subject/audience/expiry claims, and client identity (`client_id` or `azp`).
- Authenticated `client_id|subject` must map to a configured logical context scope.
- Read calls require `cross_context.read`; mutations require both `cross_context.read` and `cross_context.write`, because mutation responses can contain task data.
- Allowed recipient scopes are separately configured. Tool arguments are strict closed objects; principal identity is not a tool argument.

### Shared task/enrollment contract

- Both transports use the same `TaskStore` ledger.
- Default task exchange requires an active, bilaterally confirmed pair enrollment and endpoint-specific session binding.
- Enrollment uses two single-use challenges, bounded TTL, explicit confirmation by both endpoints, and revocation.
- Task operations are scoped to authenticated principal, endpoint, active enrollment, session id, session binding, and task/session relationship.
- Tool catalog currently includes: `submit_task`, `list_pending`, `claim_task`, `publish_result`, `fail_task`, `read_task`, `cancel_task`, `confirm_enrollment`, and `enrollment_status`.
- Claim/publish/fail/cancel operations use expected-version arguments for state-transition fencing; submit uses an idempotency key.
- Results and messages are untrusted text. They do not invoke shell commands, write workspace files, or advance Supervisor/JobFSM state automatically.

### Revocation and concurrency

- `TaskStore._serialized_read()` and `_write()` use SQLite `BEGIN IMMEDIATE` to serialize enrollment-dependent reads and writes with revocation.
- PR #7's source review acceptance is tied to exact SHA `c1a7a1c9c408cd7086a8edabd29c67b9d1103fcd`; it does not certify AGY-reported tests, CI, provider acceptance, or performance under contention.
- Benchmark lock wait, read latency, revocation latency, and WAL behavior separately. Do not weaken the revocation ordering to improve throughput without a new security review.

### Test seams

- `extensions/cross_context/test_task_store.py`
- `extensions/cross_context/test_pair_enrollment.py`
- `extensions/cross_context/test_cross_context_mcp.py`
- `extensions/cross_context/test_cross_context_http.py`
- `extensions/cross_context/test_signed_http.py`
- `tests/test_autonomous_collaboration_e2e.py`
- `tests/test_context_continuity.py`
- `extensions/cross_context/test_orchestra_proxy_bridge.py`

Separate stdlib-only core from optional HTTP dependency tests. Live provider tests remain a separate gate.

## 5. External MCP Proxy and ActionPolicy

### Source of truth

- `src/mcp/proxy_mcp.py`
- `src/orchestra/action_policy.py`

Reviewed refs: `main` at `1c482c175474bd06453cd8c14bd6300f52bbdb65`.

### Observed contract

- External MCP servers are operator-registered. Their discovered tool schemas are sanitized and explicitly approved; approval is bound to server configuration and reviewed tool contracts.
- Proxy validates the requested tool name and arguments against the approved catalog. It re-discovers and checks the current tool contract before forwarding a call; revoked/changed approval fails closed.
- External tools are namespaced as `<server>__<tool>`.
- `ActionPolicy` issues short-lived, HMAC-authenticated, argument-digest-bound, one-use operator grants. A grant is audience/runtime-bound and epoch-fenced; consumption is serialized in SQLite.
- Proxy's reviewed-call helper is an operator/trusted path, not an ordinary model-exposed approval tool.
- The proxy removes control-plane grants/keys from child process environment and redacts known secrets from external output/catalog data.

### Trust and authority

- Tool descriptions, schemas, task text, and external tool results are untrusted data.
- External MCP approval authorizes a specific tool contract; it does not itself establish user intent for every call.
- Cross Context enrollment is separate from ActionPolicy approval. Neither substitutes for the other.
- Keep Supervisor/JobFSM/QA execution gates intact; do not add an implicit path from exchange result to active execution.

### Test seams

- `tests/test_external_tool_policy.py`
- `tests/test_operator_approval_security.py`
- `extensions/cross_context/test_orchestra_proxy_bridge.py`
- `tests/test_autonomous_collaboration_e2e.py`

## 6. Interface matrix

| Boundary | AuthN / identity | AuthZ / binding | Payload trust | Failure behavior | Test seam |
|---|---|---|---|---|---|
| Extension ↔ Relay bridge | Extension bridge token + exact extension origin | Worker token for worker API; tracked tab/document binding | Browser data is untrusted | Reject unauthorized requests; invalidate bindings on reconnect; quarantine uncertain ownership | Relay integration / ownership / binding tests |
| Relay ↔ Context Continuity | Worker token over loopback; relay-issued binding | Handoff/task/evidence hashes + single-use restore challenge | Restore evidence is validated; page content remains untrusted | Fail closed on missing or mismatched proof | Context continuity and relay integration tests |
| Orchestra Proxy ↔ External MCP | Local process/configuration; server process handshake | Operator-approved server/tool schema + ActionPolicy grant for dispatch | External descriptions/results untrusted | Reject schema drift, missing grant, replay, stale epoch, or unavailable ledger | External tool policy / proxy bridge tests |
| Gateway stdio ↔ TaskStore | Trusted local actor configuration | Bilateral enrollment + session binding + scope/task checks | Task message/result untrusted | Fail closed on invalid/revoked/expired/mismatched session | TaskStore / stdio tests |
| Gateway HTTP ↔ TaskStore | Verified OAuth JWT principal | Principal-to-scope allowlist + read/write scopes + bilateral enrollment/session binding | Task message/result untrusted | Reject invalid JWT, scope, recipient, or session | HTTP / signed HTTP tests |
| Gateway result ↔ Supervisor/JobFSM | No automatic identity or authority handoff | Existing operator approval / QA / execution gates remain required | Result is untrusted text | No automatic command, file write, or job execution | Orchestra E2E / operator security tests |

## 7. Non-contracts and explicit TBDs

The following are not established by the inspected sources and must not be invented:

- A cryptographic provider-signed claim identifying a specific ChatGPT, Claude, or Gemini conversation.
- A direct protocol that maps Cross Context `session_id` to a relay `document_binding_id`.
- Automatic conversion of task exchange completion into a Context Continuity restore acknowledgement.
- Live-provider OAuth entitlement, remote connector compatibility, or original-conversation reuse.
- A stable public dashboard API for enrollment lifecycle; operator provisioning path remains CLI/configuration-led in the current extension documentation.
- A single cross-component transaction spanning Relay, Context Continuity, TaskStore, ActionPolicy, and Supervisor ledgers.

If any of these capabilities are required, define a separate versioned design and threat model before implementation.

## 8. Parallel implementation rules

1. AGY may continue PR #3 and PR #7 independently against their existing module boundaries.
2. Changes to tool names, argument schemas, authentication requirements, relay routes, binding formats, or state-transition semantics require a GitHub contract update before implementation.
3. WebUI can prepare CI and integration checks against the source-backed seams above without modifying AGY branches.
4. Fixtures and loopback tests may unblock development but must not be represented as real provider acceptance.
5. Reconcile cross-workstream behavior on an agreed integration base after independent PRs are review-ready.
6. Gatekeeper acceptance remains exact-SHA and does not authorize merge or production activation.
