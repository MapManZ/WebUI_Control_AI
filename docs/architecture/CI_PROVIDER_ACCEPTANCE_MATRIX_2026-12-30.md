# CI Regression and Live Provider Acceptance Matrix — 2026-12-30

**Status:** Implementation-ready validation design; no CI workflow is installed by this document.  
**Repository baseline:** `main` at `1c482c175474bd06453cd8c14bd6300f52bbdb65`  
**Reviewed implementation refs:**
- PR #3: `dev/agy-desktop` at `d400684ce36985c15a5de1cf5ed2fe30edf6ab8d`
- PR #7: `feat/cross-context-pair-enrollment` at `c1a7a1c9c408cd7086a8edabd29c67b9d1103fcd`

**External provider documentation checked:** 2026-12-30. Provider capabilities, plan eligibility, regional availability, and admin policies can change; re-check official documentation immediately before live acceptance.

## 1. Why CI is split into independent jobs

The project does not have a committed `.github/workflows/` workflow at the inspected main baseline. The runtime matrix is not a single Python environment:

| Area | Runtime / platform observed in source | Validation entry point |
|---|---|---|
| Core Orchestra | Python >=3.14; project is Windows-oriented; no mandatory pip dependencies | `python -m unittest discover -s tests -p "test_*.py" -v` |
| Tab lifecycle / relay | Python 3.14 test driver + Node.js real relay/extension harness | Root unittest discovery, including `tests.test_relay_restore_integration` and `tests.test_browser_document_binding` |
| Cross Context stdlib core | Python 3.14, standard library | `extensions/cross_context/verify_cross_context.py` (core subset) |
| Cross Context HTTP | Isolated Python 3.13 venv; pinned `mcp==2.3.0`, `PyJWT[crypto]==2.15.1`; PowerShell + uv on Windows | `Setup-CrossContextMCP.ps1`, then `Verify-CrossContextMCP.ps1 -SkipHttpBenchmark` |
| Live provider | Real account, connector permissions, approved public HTTPS/tunnel, real OAuth and user confirmation | Manual gated acceptance; never a default pull-request job |

Do not combine these environments by installing optional HTTP dependencies into the core runtime. The repository's `pyproject.toml` requires Python >=3.14 and declares no base dependencies. The Cross Context HTTP setup explicitly creates an isolated Python 3.13 environment.

## 2. Proposed GitHub Actions topology

Create independent jobs after maintainers confirm runner availability and repository CI policy:

### Job A — Core Windows regression

- Runner: `windows-latest`.
- Python: 3.14.
- Node: current supported LTS compatible with the relay harness; pin an explicit major once maintainers choose the project baseline.
- Run:
  ```powershell
  python -m unittest discover -s tests -p "test_*.py" -v
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  ```
- Must include relay restore integration and document-binding tests from PR #3.
- A test skipped because Node is missing must not be represented as a full pass; CI must install Node and preserve the test summary.

### Job B — Cross Context stdlib core

- Runner: `windows-latest`.
- Python: 3.14.
- Run the stdlib-only suite from `extensions/cross_context` using the exact modules confirmed by the current `verify_cross_context.py`.
- Keep `-W default` enabled to surface resource warnings.
- Do not require the optional MCP HTTP SDK in this job.

### Job C — Cross Context HTTP / signed OAuth protocol

- Runner: `windows-latest`.
- Install Python 3.13 and 3.14; install/pin uv.
- Run `Setup-CrossContextMCP.ps1`, then `Verify-CrossContextMCP.ps1 -SkipHttpBenchmark`.
- Preserve the isolated venv boundary and pinned dependency file.
- Include loopback Streamable HTTP, signed JWT/JWKS, authorization/scope failures, and cross-transport exchange tests.
- Keep performance benchmarks separate from correctness tests to avoid flaky PR gates.

### Job D — Evidence aggregation

Each job publishes:
- repository and exact tested commit SHA;
- OS image and runtime versions;
- exact command line and working directory;
- exit code and test count (passed/failed/skipped);
- raw test log as an artifact;
- duration and warnings;
- dependency versions.

A workflow conclusion of success must not erase skipped tests, warnings, or missing platform coverage. No artifact, no reproducible evidence.

### CI security requirements

- No provider credentials, OAuth client secrets, signing keys, session bindings, or private tokens in pull-request jobs.
- Use ephemeral synthetic secrets only in test processes; never upload them in logs/artifacts.
- Do not expose a tunnel, local dashboard, browser profile, Serena, or private operator service to CI.
- Pin third-party Actions to reviewed immutable commit SHAs before enabling required checks.
- Set least-privilege workflow permissions and avoid `pull_request_target` for untrusted code execution.
- Run on pull requests and pushes to protected development branches; live provider tests remain manual and separately authorized.

## 3. Current evidence status

At the last GitHub refresh on 2026-12-30, PR #7 had no associated Actions workflow runs and no commit status checks. This means **NO CI EVIDENCE**, not a failed workflow and not a passing workflow.

The PR #7 description still contains a stale head SHA (`2624574...`) and old test totals, while the currently reviewed head is `c1a7a1c9c408cd7086a8edabd29c67b9d1103fcd`. AGY has been asked to refresh the PR description and attach current raw logs. Do not use the stale table as evidence for the current SHA.

AGY-reported test evidence is useful as developer evidence but must be labeled as such until CI artifacts or an independent reproduction are available. Gatekeeper source review is a separate result and is not a test run.

## 4. Provider acceptance matrix

The Gateway's optional HTTP server currently documents Streamable HTTP at `127.0.0.1:9122`, OAuth JWT/JWKS validation, scope checks, principal-to-logical-scope mapping, and pair enrollment. Providers connect to a remote endpoint; loopback tests do not prove provider reachability or account compatibility.

| Provider target | Officially documented remote MCP path | Current prerequisites / restrictions | Acceptance status |
|---|---|---|---|
| ChatGPT web custom MCP | Custom MCP server connection, public HTTPS endpoint or Secure MCP Tunnel; tool discovery and read/write actions | Business and Enterprise/Edu. Business creation/publishing is restricted to workspace admins/owners. Enterprise/Edu has admin/RBAC controls. OAuth must provide refresh-token behavior for durable sessions. Web experience; mobile custom MCP is not supported in the current Help Center article. | NOT RUN — requires eligible workspace, authorized admin, real OAuth issuer/JWKS, approved endpoint/tunnel, and two-context isolation test. |
| Claude remote MCP connector | Custom remote MCP connectors on Claude, Cowork, and Claude Desktop | Help Center currently lists Free, Pro, Max, Ultra, Team, Enterprise. Cloud connector traffic originates from Anthropic infrastructure, not the user's laptop. Without an Enterprise MCP tunnel, server must be publicly reachable over HTTPS port 443. Team/Enterprise connector setup has organization-owner permissions. | NOT RUN — requires eligible account/org, reachable endpoint or approved Enterprise tunnel, OAuth client configuration, and two-context isolation test. |
| Gemini Apps custom connected app | Consumer Gemini Apps custom MCP app | Current Google Help Center says user must be 18+, in the US, use a personal Google Account, have History enabled; English only. Connect from web; then available on web and mobile. This is not evidence of Gemini Enterprise support. | NOT RUN — consumer eligibility may block the test outside the US; verify account and region before attempting. |
| Gemini Team custom MCP server | Gemini Team admin-configured custom MCP server | StreamableHTTP only; public HTTPS endpoint and public IdP required. OAuth requires authorization-code flow, client ID and client secret, and a refresh token; client-credentials-only and secretless PKCE clients are not supported. Requires Gemini Team admin setup. | NOT RUN — separate enterprise target; do not conflate with Gemini Apps consumer connector. |

### Important compatibility consequence

The current Cross Context HTTP server must be tested against each provider's actual OAuth and transport requirements. Do not assume the same generic OIDC configuration will work for all three providers.

In particular:
- ChatGPT requires refresh-token support for persistent OAuth connectivity; validate provider discovery metadata and actual refresh behavior.
- Claude remote MCP calls originate from Anthropic cloud infrastructure. A server reachable only on the user's loopback interface is insufficient. Enterprise MCP tunnel availability is account/org-specific.
- Gemini Apps consumer custom apps are currently documented as US-only and require a personal Google Account and History. If these prerequisites are unavailable, record the target as blocked by provider eligibility, not as a Gateway defect.
- Gemini Team is a distinct product path with a different OAuth contract and StreamableHTTP restriction. Validate its authorization-code + client-secret + refresh-token flow separately.

## 5. Provider live acceptance procedure

Run each provider independently. Do not run live acceptance until the Project Owner explicitly authorizes endpoint exposure, account use, and the selected OAuth/tunnel setup.

### Gate 0 — Authorization and prerequisites

Record:
- product and plan / workspace type;
- user eligibility and region (without recording personal account secrets);
- workspace admin approval;
- approved public HTTPS endpoint or provider-supported tunnel;
- OAuth issuer, audience, JWKS and redirect URI configuration;
- scopes and refresh-token behavior;
- provider connector setup date and documentation version.

No tunnel or public endpoint is created by this test plan.

### Gate 1 — Protocol discovery and authentication

- Fetch protected-resource metadata and OAuth authorization-server metadata.
- Verify exact issuer, audience, JWKS signature, subject, client identity, expiry, and scopes.
- Reject missing/invalid signature, wrong issuer/audience, expired token, unknown client mapping, missing read scope, and mutation without both read and write scopes.
- Verify refresh-token renewal if the provider requires persistent access.
- Verify Streamable HTTP initialization and `tools/list` without exposing secrets in logs.

### Gate 2 — Least-privilege tool discovery

- Confirm only the reviewed Cross Context tool catalog is visible.
- Confirm unknown arguments and unknown tools are rejected.
- Confirm no operator enrollment secret, session-binding secret, task from another pair, or internal runtime path is exposed by tool discovery.
- Confirm write operations require the provider's normal user confirmation and the Gateway's own authorization.

### Gate 3 — Bilateral pair and conversation isolation

Use two distinct authorized test contexts, A and B:
1. Operator creates a short-lived bilateral enrollment out-of-band.
2. A and B confirm using their separate one-time challenges through the intended provider sessions.
3. A submits a harmless synthetic task with a unique marker.
4. B lists and claims only its authorized pending task.
5. B returns a synthetic result.
6. A reads the result.
7. An unrelated context C attempts list/read/claim and must receive no task data.
8. Revoke the pair and verify both endpoints lose access immediately.
9. Replay old challenge, binding, and task-version operations; all must fail.
10. Repeat after provider reconnect/session refresh where supported.

A provider account/client identity is not a conversation identity. Unless the provider returns a verifiable provider-signed conversation-bound claim, the test proves only the operator-enrolled logical pair and its session-binding behavior.

### Gate 4 — Failure and recovery

Test:
- OAuth expiry and refresh failure;
- provider disconnect/reconnect;
- duplicate submission/idempotency;
- network timeout during claim/publish;
- revocation while reads are in flight;
- stale task version;
- provider retries and duplicate tool invocation;
- unavailable server / invalid TLS / wrong path;
- manual confirmation denied by the user.

Expected behavior is fail-closed, no cross-pair data disclosure, and no automatic execution of returned text.

### Gate 5 — Evidence and disposition

For each provider publish:
- provider product/plan category and date;
- endpoint transport and OAuth flow (never secrets);
- tool catalog hash;
- test case IDs and pass/fail/blocked status;
- sanitized logs and timestamps;
- test account/context aliases (not real names, emails, tokens, or conversation contents);
- exact Gateway commit SHA;
- outstanding limitations.

Disposition values: `PASS`, `FAIL`, `BLOCKED — PROVIDER ELIGIBILITY`, `BLOCKED — OWNER AUTHORIZATION`, `NOT RUN`. Never turn a blocked or skipped test into a pass.

## 6. Required test case identifiers

| ID | Expected result |
|---|---|
| CI-CORE-01 | Root unittest suite passes on Python 3.14 Windows runner |
| CI-RELAY-01 | Real Node relay + extension harness tests execute; no Node-related skip |
| CI-CC-CORE-01 | Stdlib-only enrollment/task tests pass without optional HTTP dependencies |
| CI-CC-HTTP-01 | Signed JWT/JWKS and Streamable HTTP tests pass in isolated Python 3.13 venv |
| CI-EVIDENCE-01 | Artifacts include exact SHA, command, versions, counts, exit code, raw log |
| LIVE-OAI-01 | ChatGPT discovers reviewed tools and completes authorized OAuth flow |
| LIVE-OAI-02 | ChatGPT pair-isolation, revocation, replay, and two-context exchange pass |
| LIVE-CLAUDE-01 | Claude remote connector reaches endpoint over supported network path and completes auth |
| LIVE-CLAUDE-02 | Claude pair-isolation, revocation, replay, and two-context exchange pass |
| LIVE-GEMINI-APP-01 | Gemini Apps consumer eligibility and custom app connection verified |
| LIVE-GEMINI-APP-02 | Gemini Apps pair-isolation, revocation, replay, and two-context exchange pass |
| LIVE-GEMINI-TEAM-01 | Gemini Team StreamableHTTP + auth-code/client-secret/refresh-token verification passes |
| LIVE-GEMINI-TEAM-02 | Gemini Team pair-isolation, revocation, replay, and two-context exchange pass |

## 7. Official provider references

Checked 2026-12-30:

- OpenAI Help Center — [Connecting custom MCP servers in ChatGPT](https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt)
- OpenAI Developers — [Add a custom MCP server](https://developers.openai.com/api/docs/guides/custom-mcp-server)
- Anthropic Help Center — [Get started with custom connectors using remote MCP](https://support.claude.com/en/articles/11175166-get-started-with-custom-connectors-using-remote-mcp)
- Google Gemini Apps Help — [Connect & manage custom apps for Gemini Apps](https://support.google.com/gemini/answer/17209137)
- Google Cloud Gemini Team — [Set up a custom MCP server connection](https://docs.cloud.google.com/gemini-enterprise/client/team/admin/custom-mcp-server)

## 8. Next implementation sequence

1. Add a CI workflow only after maintainers confirm the Windows runner, Python 3.14 availability, Node major, uv installation, and artifact-retention policy.
2. Implement independent core, relay, and HTTP jobs; do not gate one on live provider credentials.
3. Update PR #3 and #7 with raw logs/artifacts tied to exact head SHAs.
4. Obtain Project Owner authorization for one provider at a time before public endpoint/tunnel setup.
5. Run live provider acceptance separately and publish a sanitized evidence report.
6. Revisit this matrix whenever provider docs, entitlements, region availability, OAuth behavior, or MCP transport support changes.
