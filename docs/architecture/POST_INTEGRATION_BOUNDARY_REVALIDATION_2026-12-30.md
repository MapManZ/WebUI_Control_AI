# Post-Integration Boundary Revalidation — 2026-12-30

**Repository:** `MapManZ/WebUI_Control_AI`  
**Validated baseline:** `main` at `29e87299c4d3e18a9388dc1fab300110d9b0175e`  
**Branch purpose:** Reconcile the earlier source-backed integration contract with the now-merged implementation PRs.  
**Evidence class:** GitHub source inspection and PR/CI metadata inspection. This document does not claim local test execution by WebUI.

## 1. Why this revalidation exists

The original `INTEGRATION_BOUNDARY_CONTRACT_2026-12-30.md` described PR #3 and PR #7 as proposed/unmerged work and cited their pre-integration branch heads. Those changes have since been merged. This document is the post-integration status overlay; it does not silently rewrite historical review evidence or claim that integration itself proves runtime acceptance.

The baseline was checked against GitHub:
- `main` resolves to `29e87299c4d3e18a9388dc1fab300110d9b0175e`.
- Comparing `main` with that SHA returned `identical` (0 ahead / 0 behind).
- The baseline contains the integrated relay/context-continuity, pair-enrollment, regression workflow, baseline-test repair, contention benchmark, roadmap and CI runbook work described below.

## 2. Integrated change inventory

| PR | Integrated scope | Merge commit |
|---|---|---|
| #3 | Tab lifecycle, authenticated relay cleanup, document-binding and TOCTOU hardening | `d17e6268fc8cdf7c5936fa49270fe252c19e488d` |
| #4 | Cross-context development/review governance | `089d01870eafb9d7e7ec1b5eb020d534cdc9c302` |
| #6 | WebUI context continuity and full-summary handoff | `6fc47bdc8eb15a248ec97c23f9bc1c900290b121` |
| #7 | Bilateral pair enrollment, session binding and revocation | `8b3ac6e97084e0dd2aa7e47785d7fa4afcd2c859` |
| #8–#10 | Parallel roadmap, integration boundary contract, CI/provider acceptance matrix | #10 merge: `a6550c7159b2ef61c42cd5a70ff38e7c13fbe24b` |
| #11 | Windows regression workflow | `4a35c72418e182b2a3c1639c0ac5d558d30aab73` |
| #13 | Five pre-existing Core baseline test repairs (test-only) | `8e5ead775157060f2d4ce680c2f372ce0b18ff16` |
| #14 | Roadmap status refresh | `b5c80855d8783093e86643b891052adeff1644a7` |
| #15 | Windows regression CI operations runbook | `90219feea801f322822e850cb7ef72be45e7ecd6` |
| #12 | TaskStore serialized-read contention benchmark and report | `29e87299c4d3e18a9388dc1fab300110d9b0175e` |

PR merge status is not equivalent to acceptance of every runtime, provider, security or production gate.

## 3. Current source-of-truth map

The following files were fetched from the validated baseline SHA.

| Boundary | Current source of truth | Revalidation observation |
|---|---|---|
| Extension ↔ local CDP relay | `src/webui/cdp_extension/background.js`, `src/workers/cdp_extension_relay.cjs` | Relay still constrains listener host to loopback; extension host policy is HTTPS allowlist based; document/tab ownership remains a distinct proof boundary. |
| Relay ↔ Context Continuity | `src/orchestra/context_continuity.py` | Launch and restore flow requires relay-issued document binding and direct restore verification; authority transfer remains ledger/lock guarded. |
| Cross Context stdio ↔ TaskStore | `extensions/cross_context/cross_context_mcp.py`, `extensions/cross_context/task_store.py` | stdio identity comes from trusted operator process configuration; task operations default to active bilateral enrollment and endpoint session binding. |
| Cross Context HTTP ↔ TaskStore | `extensions/cross_context/cross_context_http.py`, `extensions/cross_context/task_store.py` | OAuth/JWT authenticates a configured principal; principal-to-scope mapping and enrollment/session checks remain separate requirements. |
| Enrollment threat boundary | `extensions/cross_context/THREAT_MODEL_PAIR_ENROLLMENT.md` | Account/client authentication is not provider-attested identity for an individual conversation thread. |
| Contention characterization | `extensions/cross_context/benchmark_contention.py`, `extensions/cross_context/test_benchmark_contention.py`, `docs/benchmarks/TASKSTORE_SERIALIZED_READ_CONTENTION_2026-12-30.md` | Benchmark is synthetic/local SQLite characterization; it does not establish provider/network SLA or production capacity. |
| Regression automation | `.github/workflows/windows-regression.yml` | Three separate Windows lanes: Core + Relay, Cross Context stdlib, and isolated HTTP + JWT/JWKS. |

## 4. Invariants that remain mandatory after integration

1. **Relay document binding is not Cross Context session binding.** Never substitute one identifier/proof for the other.
2. **OAuth account/client identity is not conversation identity.** Do not claim a provider-signed conversation claim unless a verifiable provider-signed proof is implemented and documented.
3. **Task payloads and provider page content are untrusted.** They cannot directly execute commands, write files, grant ActionPolicy authority, or advance Supervisor/JobFSM/QA state.
4. **Enrollment is bilateral and revocable.** Reads and writes must preserve the serialized ordering with revocation; do not weaken the `BEGIN IMMEDIATE` boundary to improve benchmark numbers without a new security review.
5. **Restore is proof-driven.** Do not fabricate launch success, document binding, restore acknowledgement, or handoff confirmation.
6. **Tool approval and pair enrollment are independent.** Neither replaces the other; schema drift, stale grants, replay, and revoked authorization must fail closed.
7. **No cross-ledger atomicity is implied.** There is no single transaction spanning Relay, Context Continuity, TaskStore, ActionPolicy and Supervisor state.

## 5. Regression and acceptance evidence status

### 5.1 Historical Core failure and required revalidation

PR #11's historical exact-head run `52742376094` tested `f8f611351957f1e77de0ce46c291059906fda8bc` before PR #13's baseline repairs were integrated. Its two Cross Context lanes passed, but Core failed 5 of 383 tests. This remains valid historical evidence for that SHA; it must not be overwritten or described as a current-main failure.

PR #13 subsequently merged the test-only fixes. The integrated-baseline push run was then completed and all three required jobs succeeded:
- Run ID: `52747989707`
- Workflow: `Windows Regression`
- Tested SHA: `29e87299c4d3e18a9388dc1fab300110d9b0175e`
- Overall conclusion: **SUCCESS**.
- Job IDs: Core `163257553431`; HTTP/JWT `163257553834`; stdlib `163257554088`.

Raw job logs were fetched and inspected:
- **Core Orchestra + Relay:** `Ran 385 tests`, `OK`; the three documented environment-bound acceptance tests were skipped by the workflow filter. The log also contains a Doctor diagnostic report with unavailable runner-local tools (Bun, Moli, uv and CLI harnesses), missing workstation-specific REA root, and a TEMP/TMP health warning followed by a scoped fallback. Those diagnostic messages do not change the unittest result or job conclusion, but they are not evidence that those machine-bound capabilities work on the hosted runner. A Node `punycode` deprecation warning was also emitted during cleanup.
- **Cross Context HTTP + JWT/JWKS:** 70 tests passed in the main HTTP suite and 3 bridge tests passed in the additional bridge suite (73 total). The log contains an asyncio slow-task diagnostic during the cross-transport enrollment test; the test passed.
- **Cross Context stdlib:** `Ran 40 tests`, `OK (skipped=1)`. The single skip is the optional HTTP-dependent cross-transport test, which is exercised in the isolated HTTP/JWT lane.

Artifacts:
- Core: https://github.com/MapManZ/WebUI_Control_AI/actions/runs/52747989707/artifacts/18239658831
- HTTP/JWT: https://github.com/MapManZ/WebUI_Control_AI/actions/runs/52747989707/artifacts/18238639453
- stdlib: https://github.com/MapManZ/WebUI_Control_AI/actions/runs/52747989707/artifacts/18239309433

This is a **hosted regression PASS for the exact integrated baseline SHA**, not live-provider acceptance, production acceptance, or proof of the machine-bound Doctor checks. The historical PR #11 failure on its older SHA remains preserved as historical evidence.

### 5.2 Evidence provenance

| Evidence | Status | Limitation |
|---|---|---|
| Source review | Prior exact-SHA reviews exist for PR #3, #7, #12 and #13 | Review acceptance is tied to the reviewed SHA and is not runtime acceptance. |
| Hosted Windows CI | **PASS** — run `52747989707` on exact SHA `29e87299c4d3e18a9388dc1fab300110d9b0175e`; Core 385, HTTP/JWT 73, stdlib 39 passed + 1 optional skip | Hosted regression only; machine-bound Doctor diagnostics remain non-accepted and live-provider/production gates remain separate. |
| PR #12 benchmark tests and standard profile | Reported by AGY as local Windows runs | Not independently executed by WebUI and not hosted CI evidence. |
| Live ChatGPT / Claude / Gemini acceptance | **NOT RUN / BLOCKED** | Requires separately authorized provider access, approved identity/transport setup and owner authorization. |
| Production activation | **NOT AUTHORIZED** | Requires a separate Project Owner decision and operational gate. |

## 6. Remaining non-contracts / explicit unknowns

The following remain unestablished by the integrated source inspected here:

- Cryptographic provider-signed identity for a particular WebUI conversation.
- A direct protocol that maps relay `document_binding_id` to Cross Context `session_id` or session-binding token.
- Automatic conversion of a Cross Context task result into a relay restore acknowledgement or Context Continuity handoff confirmation.
- One atomic transaction spanning all component ledgers.
- Live-provider compatibility, OAuth entitlement, connector behavior, account isolation, or original-conversation reuse.
- Production throughput/capacity limits derived from the synthetic SQLite benchmark.

Treat these as **TBD / NOT PROVEN**, not as implemented features.

## 7. Required next integration checks

1. Re-fetch the exact current `main` SHA and the Windows Regression run associated with it.
2. Inspect Core, Cross Context stdlib and HTTP/JWT job conclusions, raw logs and artifacts. Verify test counts, skips, warnings and exact tested SHA.
3. If Core fails, classify each failure before proposing a code or workflow change. Do not add tests to the skip list to manufacture a green result.
4. Run cross-boundary regression on the integrated baseline, with emphasis on:
   - Relay disconnect/reconnect and stale document binding;
   - handoff restore proof and authority-transfer failure paths;
   - bilateral enrollment, endpoint/session isolation and both revocation interleavings;
   - stdio and HTTP parity for authorization and task state;
   - ActionPolicy grant replay/staleness and proxy schema drift;
   - task-result non-escalation into Supervisor/JobFSM execution.
5. Keep live-provider acceptance separate and blocked until the Project Owner explicitly authorizes the required access and exposure design.

## 8. Authority

This revalidation is documentation and source-boundary reconciliation only. It does not authorize modifying AGY-owned branches, merging additional PRs, closing Issue #5, issuing credentials, exposing a tunnel/public endpoint, running live-provider acceptance, releasing, deploying, or activating production.
