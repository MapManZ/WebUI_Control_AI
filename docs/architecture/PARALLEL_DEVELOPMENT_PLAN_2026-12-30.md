# Parallel Development Roadmap — 2026-12-30

**Repository:** `MapManZ/WebUI_Control_AI`  
**Planning baseline:** `main` at `1c482c175474bd06453cd8c14bd6300f52bbdb65` (2026-12-30); current repository status is recorded in Section 6.  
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

## 6. Repository status snapshot

**Refreshed:** 2026-12-30 09:49 UTC  
**Current `main` head after documentation merges:** `a6550c7159b2ef61c42cd5a70ff38e7c13fbe24b`.

This section is a point-in-time snapshot. Refresh GitHub state and exact head SHAs before taking action.

### WebUI-owned PRs

- **PR #8 — Parallel Development Roadmap:** MERGED at `769faeb9ea646a6f91d9ccb0ab37fb47152f09dc`.
- **PR #9 — Integration Boundary Contract:** MERGED at `a46725de71ee7a08a067dd73531a2dd45fdbd1ea`.
- **PR #10 — CI & Provider Acceptance Matrix:** MERGED at `a6550c7159b2ef61c42cd5a70ff38e7c13fbe24b`.
- **PR #11 — Windows Regression CI:** OPEN at `db539f2f09e596d0eb911e0d515c264e48a1778e`. Its latest recorded run `52709809778` passed Cross Context stdlib (32/32) and HTTP/JWT/JWKS (60/60), but Core Orchestra + Relay failed (5 failures / 383 tests). It is not a green CI gate. Re-run after the baseline fixes in PR #13 are integrated.
- **PR #4 — Cross-Context Development Governance:** OPEN at `c4d79345ab73ed1c700c67697e08bfa85347b71d`.
- **PR #6 — Context Continuity Full Summary Handoff:** OPEN at `06dc9101057ae6c3686079c06fda8e2f136ee261`.

### AGY-owned implementation and follow-up PRs

- **PR #3 — Tab Lifecycle:** OPEN at `d400684ce36985c15a5de1cf5ed2fe30edf6ab8d`; Gatekeeper source review accepted this exact SHA. This is not independent runtime-test evidence.
- **PR #7 — Pair Enrollment:** OPEN at `c1a7a1c9c408cd7086a8edabd29c67b9d1103fcd`; Gatekeeper source review accepted this exact SHA. Reported tests remain AGY evidence unless independently executed.
- **PR #12 — TaskStore contention benchmark:** OPEN at `06386f063064efc15569f1cb6a981b23adb13302`, stacked on PR #7. WebUI posted technical findings on WAL peak sampling and post-revocation leak classification; these need correction before the benchmark conclusions can be accepted. No benchmark was executed by WebUI.
- **PR #13 — Core baseline test fixes:** OPEN at `f97aa5c315205ce89fe0aa0b9b9173a503dd967a`. Gatekeeper source review accepted this exact SHA. AGY reports 56/56 targeted and 383/383 clean-archive tests, but there is no GitHub Actions evidence on this PR yet. The source review is not a test pass.

### CI and provider evidence boundaries

- PR #11 is the executable workflow proposal; its current Core job failure remains visible and must not be hidden by skipping additional tests.
- PR #13 is the proposed baseline test repair dependency for PR #11. The Core CI gate remains pending until the fixes are integrated and the workflow passes on the resulting exact head.
- Synthetic/local tests do not establish live ChatGPT, Claude, or Gemini connector acceptance. Live provider acceptance remains **NOT RUN / BLOCKED** pending explicit Project Owner authorization and required access.
- No merge, release, deployment, tunnel exposure, or production activation is implied by this status snapshot.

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

1. AGY updates PR #3 and PR #7 summaries/evidence against their exact current heads; no provider-conversation identity claim may exceed the available proof.
2. AGY resolves the two benchmark evidence issues recorded on PR #12, then requests a fresh exact-SHA review. Preserve PR #7 revocation semantics.
3. PR #13 is integrated through the Project Owner's merge process; then PR #11 must rerun all jobs against the updated base. Do not call the current failed Core job a pass.
4. WebUI maintains PR #11's fail-visible workflow and reviews the post-integration run, including raw logs and skipped-test reporting.
5. PR #4 and PR #6 remain separate documentation PRs; review/merge decisions remain with the Project Owner.
6. Live provider acceptance remains a separately authorized gate. Do not create tunnels, expose endpoints, or use provider credentials as part of routine CI.
7. Reconcile interfaces at integration checkpoints rather than serializing independent workstreams.



## 9. Status refresh addendum — 2026-12-30 10:37 UTC

This addendum supersedes conflicting status details in the earlier Section 6 snapshot where noted. It is based on a fresh GitHub read at the timestamp above; it is not a test execution.

### Exact-head and CI recheck

| PR | Current state | Exact head | Current evidence / action |
|---|---|---|---|
| #3 Tab Lifecycle | OPEN | `d400684ce36985c15a5de1cf5ed2fe30edf6ab8d` | Existing Gatekeeper ACCEPTED — Code Review remains scoped to this exact SHA. PR description still asks for AGY's raw clean-archive regression output; reported tests are not independently reproduced. |
| #7 Pair Enrollment | OPEN | `c1a7a1c9c408cd7086a8edabd29c67b9d1103fcd` | Existing Gatekeeper ACCEPTED — Code Review remains scoped to this exact SHA. PR description now contains the current 19-file diff and AGY-reported evidence; no GitHub Actions run/status was found on this head in the prior exact-head check. |
| #11 Windows Regression CI | OPEN | `db539f2f09e596d0eb911e0d515c264e48a1778e` | Latest associated PR workflow run remains `52709815684`, conclusion `failure`; combined commit statuses returned no entries. The recorded run has two Cross Context jobs passing and Core Orchestra + Relay failing 5/383. No new run was found in this refresh. |
| #12 TaskStore Benchmark | OPEN | `06386f063064efc15569f1cb6a981b23adb13302` | No new PR head. The technical findings posted by WebUI remain outstanding in the available PR discussion; no AGY response was present in the fetched PR comments. WAL peak sampling and post-revocation read classification remain unresolved. |
| #13 Core Baseline Test Fixes | OPEN | `f97aa5c315205ce89fe0aa0b9b9173a503dd967a` | Existing Gatekeeper ACCEPTED — Code Review remains scoped to this exact SHA. AGY-reported 56/56 targeted and 383/383 clean-archive results are not GitHub Actions evidence; no workflow run/status was present in the prior exact-head check. |
| #14 Roadmap Status Refresh | OPEN | `b916e207400073e2224efe6131c6ff4fb03302f5` | This addendum is a follow-up documentation commit on the same WebUI-owned PR branch. |

### Authority and execution notes

- PRs #3, #7, #12, and #13 remain AGY-owned. This refresh did not write to their branches.
- PRs #4 and #6 remain OPEN documentation PRs; no merge decision is inferred from their mergeable metadata.
- No tests, benchmark, local archive run, provider acceptance, or production operation was executed as part of this refresh.
- The PR #11 Core CI failure remains fail-visible. PR #13 integration and an exact-head PR #11 rerun are still required before a green Core CI claim.
- The PR #12 findings require a new exact-head review after AGY publishes corrections; prior comments do not establish acceptance of a future head.
- Project Owner authority over merge, release, deployment, tunnel exposure, and production activation is unchanged.


## 10. PR #11 CI hardening refresh — 2026-12-30 11:40 UTC

This addendum supersedes only the PR #11 head and workflow-selection details in Section 9. It does not change the recorded results for the historical tested SHA.

- PR #11 remains OPEN. Updated WebUI-owned branch head: `f8f611351957f1e77de0ce46c291059906fda8bc`.
- Cross Context stdlib module selection now distinguishes required modules (`test_task_store`, `test_cross_context_mcp`) from the optional PR #7 enrollment module. Missing required modules fail the job; an absent optional module is explicitly logged as an integration-dependent skip.
- Cross Context HTTP/JWT lane now conditionally includes `test_pair_enrollment` when present, so the enrollment test suite can exercise the HTTP/stdio cross-transport path in both relevant lanes after integration.
- The workflow file was fetched back from GitHub and inspected. No GitHub Actions run or status was returned for the new exact head at the latest check. No local Windows/PowerShell execution was performed.
- Historical run `52709809778` applies only to SHA `db539f2f09e596d0eb911e0d515c264e48a1778e`: Cross Context stdlib 32/32 PASS, Cross Context HTTP/JWT/JWKS 60/60 PASS, Core Orchestra + Relay 5 failures / 383 tests. These results are not evidence for the new head.
- PR #11 description and discussion were updated to preserve exact-SHA evidence provenance. No AGY-owned branch, production code, credential, tunnel, or deployment configuration was changed.
- PR #13 integration remains a dependency for the next Core regression proof. Do not claim Core CI green until a new run against a revision containing the PR #13 fixes succeeds.

No merge, release, deployment, tunnel exposure, or production activation is authorized by this addendum.


## 11. CI evidence and WebUI workstream refresh — 2026-12-30 11:43 UTC

This addendum supersedes the PR #11 run-status statements in earlier snapshots where they conflict. It records a new exact-head Actions run and a new WebUI documentation workstream.

### PR #11 — latest exact-head hosted CI

- Current workflow head: `f8f611351957f1e77de0ce46c291059906fda8bc`.
- Run: [52742376094](https://github.com/MapManZ/WebUI_Control_AI/actions/runs/52742376094).
- Cross Context stdlib: **SUCCESS**.
- Cross Context HTTP + JWT/JWKS: **SUCCESS**.
- Core Orchestra + Relay: **FAILURE — 5 failures / 383 tests**.
- Core failures: `test_11_expired_or_fenced_lease_writer_rejection`, `test_fenced_lease_fails_g1`, `test_list_and_get_supervisor_job_isolated_and_live_db`, `test_run_job_cli_harness_nontrivial_qa_provenance_and_human_gate`, and `test_supervisor_api_live_and_isolated_redaction_and_errors`.
- Core log artifact: [core-regression-log](https://github.com/MapManZ/WebUI_Control_AI/actions/runs/52742376094/artifacts/18236907385).

The five failures are the known baseline failures. PR #13's proposed test repairs are not present in the tested revision. The run is not a green overall CI result. The PR #11 description and discussion now record the exact-head result; the historical earlier failure remains tied to its original SHA.

### PR #15 — WebUI CI operations runbook

- PR: [#15](https://github.com/MapManZ/WebUI_Control_AI/pull/15).
- Branch: `docs/ci-workflow-operations-20261230`.
- Head: `5832735875c0ff4a7b840225580a87630272dc1f`.
- Adds `docs/architecture/WINDOWS_REGRESSION_CI_OPERATIONS_2026-12-30.md`, covering exact-SHA evidence identity, per-lane review, skip semantics, failure triage, rerun policy, artifact handling, and separation of source review / CI / clean archive / provider acceptance / production gates.
- Document was fetched back and inspected. Documentation-only; no runtime test claim.

### Ownership and authority

- No AGY-owned branch or implementation file was modified.
- PR #13 remains a separate, unmerged dependency; its reported local results are not hosted CI evidence.
- Project Owner authority over merge, release, deployment, tunnel exposure, provider access, and production activation is unchanged.


## 12. Outstanding PR and issue recheck — 2026-12-30

This addendum records a fresh GitHub metadata, discussion, branch-comparison, and workflow-evidence review. It does not execute tests or change any AGY-owned branch.

### Open PR inventory

| PR | Owner / workstream | Current head | State and next action |
|---|---|---|---|
| #3 | AGY — Tab Lifecycle | `d400684ce36985c15a5de1cf5ed2fe30edf6ab8d` | OPEN. Gatekeeper source acceptance remains scoped to this SHA. AGY's clean-archive evidence is present in the discussion; it is developer-reported, not Gatekeeper-executed. No newer head found. |
| #4 | WebUI — Cross-Context Governance | `c4d79345ab73ed1c700c67697e08bfa85347b71d` | OPEN. Branch is 2 commits ahead / 3 behind current main; changed surface is README plus the governance workflow. No merge decision inferred. |
| #6 | WebUI — Context Continuity / Handoff | `06dc9101057ae6c3686079c06fda8e2f136ee261` | OPEN. Branch is 8 commits ahead / 3 behind current main; adds continuity protocol, review checklist, and dated handoffs. No merge decision inferred. |
| #7 | AGY — Pair Enrollment | `c1a7a1c9c408cd7086a8edabd29c67b9d1103fcd` | OPEN. Gatekeeper source acceptance remains scoped to this SHA. Issue #5 implementation is represented by this PR; provider-level conversation identity remains unproven and live provider acceptance remains blocked. |
| #11 | WebUI — Windows Regression CI | `f8f611351957f1e77de0ce46c291059906fda8bc` | OPEN. Exact-head run #52742376094 completed FAILURE: stdlib and HTTP/JWT jobs succeeded; Core failed 5/383. This is the current workflow evidence, not a green gate. |
| #12 | AGY — TaskStore contention benchmark | `06386f063064efc15569f1cb6a981b23adb13302` | OPEN. Same head; two evidence-validity findings remain unresolved in the PR diff: WAL peak sampling is post-operation without an anchor connection, and revocation leak accounting classifies only by read start time. AGY acknowledged both findings in PR #14 discussion and indicated planned correction, but no updated PR #12 head was present at this recheck. |
| #13 | AGY — Core baseline test fixes | `f97aa5c315205ce89fe0aa0b9b9173a503dd967a` | OPEN. Gatekeeper source acceptance remains scoped to this SHA. AGY-reported 56/56 targeted and 383/383 clean-archive results remain local evidence; no Actions run was found for this exact head. |
| #14 | WebUI — Roadmap status | `d52c99d1e2924c80e265cd4bb8194a95d4b2a78a` | OPEN. This addendum updates the same documentation PR with the latest open-work inventory and dependency status. |
| #15 | WebUI — CI operations runbook | `5832735875c0ff4a7b840225580a87630272dc1f` | OPEN. One documentation-only commit, 1 ahead / 0 behind current main. Self-review is recorded; no independent review or merge is recorded. |

### Issue inventory

- **Issue #5 — Cross Context Gateway: explicit conversation-pair enrollment and session binding:** OPEN. Its implementation is linked to PR #7, which is also OPEN at the reviewed head. Do not close the issue or infer completion from PR existence; Project Owner should decide closure after integration and acceptance.
- The repository search for open issues returned Issue #5 as the only open issue at this recheck. This is a search result, not proof that no unindexed or permission-hidden issue exists.

### Dependency and branch observations

- Current `main` is `a6550c7159b2ef61c42cd5a70ff38e7c13fbe24b`.
- PR #4, #6, #11, and #13 were created from the earlier baseline `1c482c175474bd06453cd8c14bd6300f52bbdb65` and are 3 commits behind current main. GitHub reports them mergeable at this recheck, but mergeability is not approval. Their changed-file scopes were inspected; no branch was rebased or modified.
- PR #14 and #15 are based directly on current main and are respectively 4 ahead / 0 behind and 1 ahead / 0 behind.
- PR #12 remains stacked on PR #7. Its benchmark conclusions must not be accepted until the two measurement issues are corrected and the new exact head is reviewed.
- PR #13 remains the proposed test-fix dependency for PR #11. The latest PR #11 Core failure predates those fixes; a valid green Core result requires a new run on a revision that actually includes the PR #13 changes after Project Owner integration.
- No PR was merged or closed, no issue was closed, and no AGY-owned branch was modified in this refresh.
- No tests, benchmarks, clean-archive runs, live provider tests, deployments, or production operations were executed by this refresh.

### Required next actions

1. AGY: publish the two PR #12 benchmark corrections on its existing branch, update the report and raw evidence, then request exact-head re-review.
2. Project Owner: decide integration order for PR #13 and PR #11; after PR #13 is integrated, require a new PR #11 run and inspect the exact tested SHA and all job logs.
3. AGY: refresh PR #3 and #7 evidence only if their branch heads change; existing Gatekeeper source acceptance does not automatically extend to a new SHA.
4. Project Owner: decide whether the still-open Issue #5 is ready for closure after PR #7 integration and provider-boundary acceptance review.
5. Project Owner: decide merge order for WebUI documentation PRs #4, #6, #14, and #15. Their open/mergeable state is not authorization to merge.

No merge, release, deployment, tunnel exposure, live provider acceptance, or production activation is authorized by this status addendum.


## 13. Workstream F re-review and current branch evidence — 2026-12-30 12:00 UTC

This addendum supersedes the PR #12 head and finding status in Section 12. It also records the current WebUI roadmap/runbook branch comparisons. It does not imply merge approval.

### PR #12 — benchmark correction review

- PR remains OPEN on AGY-owned branch `perf/taskstore-serialized-read-contention`.
- Updated head: `e41730bf09e5405951d8966afefdf263ce5b18a5` (parent: `06386f063064efc15569f1cb6a981b23adb13302`), still stacked on PR #7 head `c1a7a1c9c408cd7086a8edabd29c67b9d1103fcd`.
- WebUI re-inspected `benchmark_contention.py`, `test_benchmark_contention.py`, and the benchmark report at the updated exact head.
- **Finding 1 — WAL sampling:** addressed. The benchmark holds an observer SQLite read snapshot during sustained writes, records sampled in-flight WAL growth separately from post-observer-close and post-checkpoint sizes, and the smoke test asserts non-zero WAL before checkpoint. The reported value is a sampled peak, not continuous filesystem tracing.
- **Finding 2 — revocation classification:** addressed. Successful reads capture start, in-transaction linearization, and completion timestamps. Reads started or linearized after revocation completion are classified as leaks; pre-revocation-linearized reads returning later are separately tracked. A deterministic interleaving test checks that a reader blocked behind revocation is rejected with `enrollment_revoked`.
- **Percentile convention:** nearest-rank is implemented, labeled, and covered by tests.
- WebUI posted a technical re-review comment on PR #12 stating that the previous findings are addressed. GitHub rejected a formal APPROVE because the linked review account is also the PR author; therefore the recorded action is a **COMMENT review**, not a formal approval.
- No tests or benchmarks were executed by WebUI. AGY's updated local report states 3/3 benchmark tests passed and the standard benchmark exited 0; these remain AGY-reported local evidence. No exact-head hosted CI or live-provider evidence was established.
- No changes were made to PR #7 or any AGY-owned branch.

### Current WebUI documentation branches

- PR #14's branch comparison immediately before this addendum's follow-up correction was 6 ahead / 0 behind current `main`. Because this file is itself on PR #14's branch, its own update necessarily advances that branch; use the live PR head and compare for the current values.
- PR #15 CI runbook branch: `docs/ci-workflow-operations-20261230`, head `5832735875c0ff4a7b840225580a87630272dc1f`; compare against current `main`: **1 ahead / 0 behind**.
- Both PRs remain OPEN in the latest PR metadata snapshot. Mergeability is not merge authorization.
- Current `main` remains `a6550c7159b2ef61c42cd5a70ff38e7c13fbe24b` in the latest compare responses.
- Issue #5 remains OPEN; no issue closure was performed.
- PR #11 remains blocked on the separate PR #13 integration and a new exact-revision Core CI run. No new green Core result is claimed here.

### Authority and evidence boundary

- Source re-review is not a test run, hosted CI pass, provider acceptance, or production acceptance.
- AGY local benchmark output is not relabeled as WebUI-executed evidence.
- No merge, issue closure, release, deployment, tunnel exposure, live provider test, or production activation is authorized by this addendum.
