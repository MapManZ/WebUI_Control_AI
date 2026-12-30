# Parallel Development Roadmap — 2026-12-30

**Repository:** `MapManZ/WebUI_Control_AI`  
**Baseline:** `main` at `1c482c175474bd06453cd8c14bd6300f52bbdb65` (observed 2026-12-30)  
**Purpose:** Reduce serial dependencies between WebUI and AGY while preserving branch ownership, security boundaries, and Project Owner authority.

## 1. Operating model

Development proceeds in parallel workstreams with explicit inputs, outputs, and acceptance gates. A workstream may use a published interface contract, fixture, or stub while another workstream is incomplete. Integration is performed at defined checkpoints; it is not a prerequisite for independent implementation.

Rules:

1. Every implementation change stays on its owner's branch and PR.
2. Before changing a shared interface, publish the proposed contract and compatibility impact in GitHub.
3. Use mocks/fixtures only to unblock local development; never report them as live-provider evidence.
4. A blocked dependency must be recorded as a specific interface, artifact, permission, or decision—not as a generic wait.
5. Gatekeeper reviews exact PR head SHAs. Previous acceptance does not automatically cover later commits.
6. Project Owner retains scope, priority, merge, release, deployment, and production-activation authority.
7. No context may claim continuous/background work or test execution it did not perform.

## 2. Parallel workstreams

| ID | Workstream | Owner | Can start when | Deliverable |
|---|---|---|---|---|
| A | Tab lifecycle hardening | AGY | Immediately; existing PR #3 | Updated PR #3, exact-SHA evidence, unresolved-risk list |
| B | Pair enrollment and revocation | AGY | Immediately; existing PR #7 / Issue #5 | Updated PR #7 description and evidence, follow-up fixes if required |
| C | CI and regression automation | WebUI proposes; AGY implements repository runtime specifics | Immediately; independent of A/B code completion | CI design, platform matrix, reproducible commands, workflow PR |
| D | Integration contract and boundary map | WebUI | Immediately; use current source/docs and published PR interfaces | Contract document covering Relay, Gateway, MCP/Proxy, Orchestra and test seams |
| E | Provider acceptance readiness | Shared; Project Owner supplies authorized access/entitlements | Preparation starts immediately; live tests only when prerequisites exist | Provider-by-provider acceptance matrix and evidence checklist |
| F | Performance and contention characterization | AGY implementation / WebUI review | Can begin using existing TaskStore implementation and synthetic workloads | Reproducible benchmark plan/results, especially SQLite serialized-read contention |

## 3. Workstream boundaries and acceptance criteria

### A — Tab lifecycle

- Keep changes scoped to the existing AGY-owned `dev/agy-desktop` branch / PR #3 unless a separate PR is justified.
- Preserve authenticated relay operations, document binding checks, page ownership reservation, and fail-closed behavior on uncertain bridge state.
- Acceptance: exact-SHA source review; regression evidence for both TOCTOU orderings, stale/mismatched bindings, duplicate operations, and successful retirement only after confirmed handoff.
- Do not block C, D, or E preparation.

### B — Pair enrollment

- Keep changes scoped to AGY-owned `feat/cross-context-pair-enrollment` / PR #7 and Issue #5.
- Update PR summary to the current head SHA, current diff statistics, and current test evidence before final owner decision.
- Preserve bilateral single-use enrollment, authenticated principal binding, expiry, replay protection, revocation, and task isolation.
- Acceptance: exact-SHA source review; reproducible concurrency/revocation tests; no claim of provider-signed conversation identity; explicit live-provider blockers.
- Do not block A, C, D, or E preparation.

### C — CI and regression automation

- First inventory the actual test entry points and supported runtime requirements; do not assume all tests can run on one OS or interpreter.
- Propose a staged CI matrix:
  1. fast syntax/import/static checks;
  2. deterministic stdlib unit tests;
  3. extension/relay integration tests on the required OS/runtime;
  4. optional HTTP tests in an isolated dependency environment;
  5. artifact upload for logs, exact SHA, command, environment, duration, and exit code.
- Keep secrets and provider credentials out of CI unless a separately approved secret-handling design exists.
- Acceptance: workflow runs against PR commits, reports failures accurately, and never treats skipped optional/live tests as passed.

### D — Integration contract and boundary map

Document the currently implemented boundaries before proposing changes:

- Browser extension / CDP relay: authenticated message and document/tab ownership boundary.
- Cross Context Gateway: stdio and optional HTTP transport, principal and pair-enrollment enforcement, task ledger.
- External MCP Proxy / ActionPolicy: reviewed tool invocation and execution authority boundary.
- Orchestra / Supervisor / JobFSM / QA: existing execution authority; cross-context text remains untrusted input.
- Dashboard / operator configuration: explicit provisioning and operator-controlled enablement.

For each boundary, record:
- owner and source-of-truth module;
- request/response or event schema;
- authentication/authorization checks;
- timeout, retry, idempotency, and revocation semantics;
- failure behavior and trust classification;
- unit/integration test seam.

Do not invent an API or schema where source evidence is absent. Mark it `TBD — needs source inspection`.

Acceptance: another developer can implement against the documented contract without needing a synchronous clarification, and contract changes are versioned/reviewed.

### E — Provider acceptance readiness

Prepare separate gates for ChatGPT, Claude, and Gemini. For each, list required product entitlement, connector/transport capability, OAuth/OIDC requirements, approved HTTPS exposure, operator setup, and observable success/failure evidence.

- Local mocks, synthetic JWT/JWKS, and loopback tests are not live-provider acceptance.
- Do not expose a tunnel or use credentials without explicit Project Owner approval.
- Do not claim a provider can supply conversation-bound identity unless a verifiable provider-signed claim is actually available.

### F — Performance and contention

The current PR #7 source-level fix uses SQLite `BEGIN IMMEDIATE` for serialized reads to make revocation ordering explicit. Correctness review does not establish acceptable throughput under contention.

Measure separately:
- read-only task throughput without concurrent writes;
- read latency with concurrent task writers;
- revocation latency under active readers;
- multi-process contention, lock wait, and timeout behavior;
- WAL growth/checkpoint behavior under sustained load.

Acceptance: benchmark methodology, hardware/runtime, workload, repetitions, percentiles, and raw output are recorded. Do not weaken revocation semantics merely to improve a benchmark.

## 4. Dependency graph

```text
A Tab Lifecycle ------------------------------+
                                               |
B Pair Enrollment ----------------------------+--> Integration checkpoint --> Project Owner decision
                                               |
C CI / Regression Infrastructure -------------+
                                               |
D Integration Contract -----------------------+
                                               |
E Provider Acceptance readiness --------------+--> Live provider gate (separately authorized)
                                               |
F Performance / contention -------------------+--> Capacity/risk decision
```

A/B implementation does not depend on C/D completion. C/D can be authored against current source and exact PR heads. E readiness can be prepared without credentials; live acceptance cannot. F can be measured independently of provider access.

## 5. Coordination protocol

Each workstream publishes a short GitHub update with:

- owner and branch/PR;
- exact base/head SHA;
- scope and files/interfaces touched;
- completed items;
- next independently actionable task;
- blockers with a named dependency;
- test commands, environment, exit codes, and evidence provenance;
- any contract change requiring another workstream's attention.

Use GitHub comments for asynchronous questions. If no response is available, continue only on the documented contract and mark unresolved assumptions; do not silently change a shared interface.

## 6. Current baseline observations

As of the repository refresh on 2026-12-30:

- PR #3 is OPEN at `d400684ce36985c15a5de1cf5ed2fe30edf6ab8d`.
- PR #7 is OPEN at `c1a7a1c9c408cd7086a8edabd29c67b9d1103fcd`; the Gatekeeper's source review acceptance is tied to this exact SHA.
- PR #7 description still references the prior head `2624574fe824dad93df6ce830c9764ebef2a73ad` and old aggregate diff/test details; refresh is requested.
- PR #4 and PR #6 are documentation PRs and remain separate from implementation work.
- The prior review refresh found no GitHub Actions runs or commit status checks for PR #7; this is **no CI evidence**, not a CI pass.
- Live ChatGPT/Claude/Gemini provider acceptance remains NOT RUN / BLOCKED.

These observations are snapshots, not permanent declarations. Refresh live GitHub state before acting.

## 7. Integration and release gates

1. **Contract gate:** interface/schema changes documented and reviewed.
2. **Source gate:** exact-SHA Gatekeeper review has no blocking findings.
3. **Regression gate:** reproducible test evidence with provenance; CI evidence distinguished from local reports.
4. **Integration gate:** cross-workstream behavior tested on an agreed integration base.
5. **Provider gate:** live-provider tests reported independently and only after explicit authorization.
6. **Owner gate:** Project Owner explicitly decides merge/release/deployment/activation.

Passing one gate does not imply passing the next. No merge or production activation is authorized by this roadmap.

## 8. Immediate next actions

1. AGY continues A and B independently on existing branches; update PR #7 summary and attach evidence.
2. WebUI authors D as a source-backed interface/boundary map without editing AGY branches.
3. WebUI proposes C's CI matrix and required test artifacts; AGY can implement workflow-specific test fixes in its own branch.
4. Prepare E's provider matrix without attempting live connections or exposing infrastructure.
5. Start F's benchmark design; execute only in an authorized project runtime.
6. Reconcile interfaces at integration checkpoints rather than serializing the workstreams.

