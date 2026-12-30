# Integration decision and local verification

## Decision

Keep WebUI Control AI as the execution authority. Add Cross Context as a
separate, opt-in conversation exchange transport. Avoid merging the old
Cross Context orchestrator, Moli browser integration or the internal project
history into the public repository. The existing execution and exchange ledgers
have different purposes; a successful conversation exchange must not imply
Supervisor job completion or authorization to execute a command.

The extension is off by default, and its HTTP dependencies are installed in its
own Python 3.13 environment. The main Python 3.14 core remains stdlib-only.
Existing protected port mappings and workspace policies remain in force.

## Source baseline

- WebUI_Control_AI main: 25fd13de99638f64934d9e2724d5184042699153.
- Cross Context: e0efc4e (local integration source).
- No changes to Supervisor, JobFSM, dashboard implementation, existing job DB,
  or browser worker code.

## Test evidence (2026-11-29)

| Check | Result |
|---|---|
| Extension setup (clean local venv) | MCP 2.3.0 and PyJWT 2.15.1 installed |
| Extension verification | 49/49 tests passed |
| Orchestra proxy-to-HTTP exchange | Actual proxy/stdio and localhost HTTP, fake OAuth verifier |
| HTTP benchmark | 50/50 task round trips, four calls per round |
| HTTP benchmark median / p95 | 325.47 ms / 519.92 ms |
| Test HTTP process tree RSS after workload | 86,204,416 bytes (~82.21 MiB) |
| Selected core regression | 72/72 passed |

Core regression selection: contracts, state FSM, WebUI packet worker, dashboard
server, MCP initialize/list/create packet/run mock job, and security WebUI tests.
Not a full core suite or a production load test. The benchmark excludes cloud
latency, model generation and real OAuth logins.

## Fixes discovered during integration

- External MCP tool discovery previously attempted to start a process with
  redacted environment values. Discovery now reads internal configuration;
  user-facing registry listings continue to redact values.
- Extension stdio submissions default to no allowed recipients unless the
  operator supplies a recipient allowlist; the local proxy's older MCP
  protocol version is negotiated. Remote HTTP refuses the existing dashboard,
  Serena and Moli ports.
- A core mock job test depended on an active external protected workspace's
  fingerprint remaining unchanged. It now uses a separate protected fixture and
  asserts that its sentinel remains unchanged. Production guards are unmodified.
  The earlier gate rejection on a changed external fingerprint was expected;
  no attribution of the external change was established.
- Tests use a project-local temporary directory when invoked by the extension
  verifier, avoiding a host TEMP volume error. A transient localhost connection
  abort in the core suite did not recur on retest.

## Remaining gates

Real external OAuth identity, connector write entitlement, additional HTTPS
tunnel, and the original-consumer-conversation sentinel experiment are still
unverified. No production deployment or automatic consumer WebUI invocation is
claimed. The local generic proxy is trusted-operator-only. Do not expose it as
a remote authentication boundary. Review the public diff and merge through a PR.

## Integration hardening follow-up (2026-11-29)

Reproduced four issues with failing regression assertions before the fixes:

- The Orchestra proxy stripped tool annotations when discovering external tools.
  Preserve annotations and output schemas in forwarded tool definitions.
- HTTP mutations return task payloads. A write-only token could retrieve data
  by mutating a task. Mutations now require both read and write scopes.
- Delimiter-containing client/subject values created ambiguous principal keys.
  Reject these components and malformed binding keys, and fail closed on malformed
  or unreasonable numeric expiration claims.
- A signed HTTP race test exposed coercion of JSON true into integer version 1.
  Use strict integers for versions and limits; concurrent claims allow one winner.

Added a real RSA-signed token integration fixture that fetches JWKS over loopback
and exercises the production JWT verifier, distinct principals, wrong issuer,
wrong audience, expiration, stale versions, and concurrent claims. No real account,
external identity provider or public tunnel is used; test private keys stay in memory.

Final extension verification: **55/55 passed**. Core regression: **72/72 passed**
(previous selection) plus **20/20 passed** (PathGuard, manifests, and brainstorming/
continuation). Total **147/147 confirmed** across those non-overlapping suites.
An expanded core batch including QA Gate tests exceeded the tool execution limit;
its outcome is unconfirmed and excluded from these counts. The complete core suite
and real external WebUI/OAuth authorization flow remain unverified.

No production service, port mapping, protected-root guard, or main branch was changed.


## Handoff continuation (2026-12-01)

Starting integration HEAD: d4e07e4ed5942b145cfb9b620f94ad9092788a2c.

Two defects reproduced before repair:

- Terminal and expired task records were not included in admission limits.
  Enforce a default 1,000 retained tasks per owner scope inside the write
  transaction, in addition to the 200 pending-task limit. Idempotent retries
  retain their existing behavior. Explicit operator pruning releases capacity.
  This is an admission policy, not a physical SQLite/WAL size guarantee.
- The HTTP MCP SDK accepted undeclared arguments silently. Share strict
  argument validation with stdio before SDK coercion and advertise closed
  argument schemas. Regression tests cover unknown arguments, rejected writes,
  integer types, and concurrent quota admission.

The shared core E2E fixture now uses an isolated protected directory and checks
its sentinel; the production fingerprint and workspace guards are unchanged.

Fresh bounded test runs (no historical test counts added):

| Suite | Passed |
|---|---:|
| Extension TaskStore | 21/21 |
| Extension HTTP MCP | 14/14 |
| Extension stdio, JWT, startup | 19/19 |
| Extension proxy and signed HTTP | 5/5 |
| QA Runner, Role-D and Acceptance Gates | 33/33 |
| Fault injection | 15/15 |
| Worktree and JobObject | 13/13 |
| State FSM and Supervisor handoff | 43/43 |
| Contracts, PathGuard, Manifest and MockWorker | 36/36 |
| Dashboard UX, brainstorming/continuation, SecurityWebUI | 29/29 |
| Selected WebUI and MCP | 12/12 |
| Model tier/Argon policy and dashboard model support | 7/7 |
| Total | 247/247 |

All listed batches completed with exit code zero. Core tests use Python 3.14;
the extension uses its Python 3.13 venv. The existing QA command tests initially
resolved bare python through the inherited PATH; later core batches explicitly
prepend the Python 3.14 directory in the test process only.

The fault-injection suite includes simulated worker failures. Separate JobObject
tests exercise actual child processes. Explicit ADS path rejection is covered,
but prevention of arbitrary native writes outside the guarded path interface
is not established. The full core discovery suite, live CLI/installer
environment tests and real protected-workspace pilot are not certified here.

A new loopback HTTP benchmark completed 20/20 task round trips (four calls
each): median 433.59 ms, p95 529.06 ms, maximum 877.64 ms. Summed server
process-tree RSS was 86,208,512 bytes (~82.21 MiB); cumulative CPU time
was 1.078 seconds. The sample differs from the earlier 50-round benchmark;
no comparative performance claim is made. This uses a local test verifier,
not real consumer-account OAuth or provider/model latency.

Real WebUI acceptance remains blocked: the five required OAuth issuer,
resource URL, JWKS, principal binding and allowed-target environment settings
are absent in the inspected process. A separate approved HTTPS endpoint,
account-specific connector write permissions and a real OAuth round trip
must be established before the existing-conversation marker experiment.
Never expose credentials or use fixture tokens on a public endpoint.


## Defensive prompt and compromise simulation (2026-12-01)

Baseline: d4bfa9da47a12f34ff07aae4bd913cadd3af3bbd.
Isolated synthetic fixtures only; no live credentials, external model or protected
workspace was used as an attack target.

The initial five-scenario local probe returned four failures and one pass:
sensitive attachment rejection, nested protected directory rejection, ambient
subprocess environment isolation and reviewer identity binding failed;
inert gateway results passed. After the fixes the same five scenarios passed.
The retained regression suite adds six tests covering context filtering, dynamic
protected roots, a real subprocess, reviewer provenance and continuation.

Changes:
- Apply one context attachment and listing policy across nested directories,
  hidden paths, known sensitive key-file suffixes and configured protected roots.
  Read only the bounded prefix of an allowed text file.
- External MCP subprocesses inherit only base runtime environment variables
  and explicitly registered environment values, not arbitrary ambient variables.
- Bind reviewer identity to the trusted adapter configuration; missing identity
  fails verification. A name binding is not cryptographic proof of independence.
- Format prior outputs and synthesis contributions as untrusted JSON reference
  data, with human-review-only guidance. Packet integrity and correlation do not
  authenticate the truth or origin of a response.

Fresh, non-overlapping regression batches: 101/101 (six new prompt-boundary
tests, two Role-D tests, four continuation tests, 19 acceptance gate tests,
four packet tests, seven dashboard UX tests, and 59 extension tests). All exit
zero. The initial five-scenario probe overlaps this coverage and is not added
to the total. HTTP and stdio integration include local signed JWT/JWKS fixtures,
not live account authentication or LLM-level attack-resistance measurements.

Compatibility: context attachments now exclude all dot-prefixed components and
common private-key file suffixes. External MCPs that relied on ambient variables
must explicitly register the necessary environment; live third-party CLI
compatibility has not been certified.

Residual risk: prompts, MCP descriptions and tool results remain untrusted.
An LLM may still follow malicious data; labeling/JSON are defense in depth, not
a permission boundary. Generic proxy subprocesses retain the operator OS
identity and filesystem/network permissions; do not run untrusted registered
executables. No OS-level isolation, complete secret/DLP scanner, browser exploit
test, dependency CVE audit, or live model injection resistance is certified.
The existing real WebUI OAuth and full core regression gates remain open.

## Post-merge security boundary follow-up

Baseline: `f596f1dbfe289565a06f9e4d3301c4a9acc0725a` (main).

Testing used a separate Git worktree, fresh temporary directories, synthetic
credentials, real local subprocesses, loopback HTTP/WebSocket, and simulated
browser/CDP targets. No production browser/account, tunnel, or protected
workspace was used as an attack target. Seven negative cases reproduced on the
baseline and were repaired: unbounded external output, catalog credential
disclosure, invalid argument types, malformed relay paths, ambiguous
conversation-prefix matching, explicit conversation fallback to provider root,
and debugger URLs pointing to another port.

Hardening:
- External MCP: combined stdout/stderr budget of 2 MiB, input budget of 2 MiB,
  at most eight concurrent exchanges per process, finite timeout, and Windows
  Job Object cleanup where available. Budget violations return errors rather
  than truncated success. These are local engineering defaults, not an OS
  sandbox or a system-wide quota.
- MCP catalog: redact known credentials from metadata (including JSON keys);
  omit tool contracts that would need secret redaction rather than silently
  changing schemas; reject duplicate tool names and malformed argument objects.
  This does not make descriptions, schemas or results trusted instructions.
- CDP relay: validate tab IDs before WebSocket upgrade, cap in-flight extension
  requests at 32, and ignore stale bridge responses.
- Browser worker: bind debugger URL to the discovery loopback port, disallow
  HTTP redirects during discovery, require exact origin and non-root target
  path, prohibit provider-wide fallback for explicit conversation targets,
  reject ambiguous tab selection, and check the observed page URL before
  composer operations. Login redirect still returns authentication-required
  without sending a prompt.

Compatibility: explicit targets no longer fall back to provider roots, and
ambiguous provider tabs require a more specific target. Large MCP responses
must be paginated or handled with a reviewed budget. Some unusual tool names
or invalid/secret-bearing schemas will no longer appear in discovery.

Verification: 96 distinct selected tests passed (12 new boundary regressions,
19 existing post-merge/prompt tests, 3 existing simulated CDP/relay workflow
tests, and 62 Cross Context extension tests). Initial fixture path assertions
required temporary directories outside the audited worktree. An intermediate
login-status compatibility regression was corrected; the three browser workflow
tests then passed. No full core suite, live WebUI OAuth, actual LLM injection
resistance, independent dependency/CVE audit or production deployment is certified.

Remaining gates: mandatory authenticated CDP bridge and worker provisioning,
restricted browser action protocol in place of unrestricted evaluation,
operator-pinned MCP capabilities and schema provenance, OS identity isolation,
dashboard operator authentication, continuous target binding (navigation races),
and actual provider/account acceptance. Loopback, CSRF, redaction and model
instructions alone are not privilege boundaries. Do not expose these local
services to untrusted clients.

## Operator capability approval and authenticated relay

Follow-up to the post-merge security branch, baseline commit `885fc43`.

- Operator-owned approval manifests default deny; agent discovery is static.
  Effective registry launch changes invalidate approval. Live probes through
  proxy, dashboard and Orchestra require approval. Tool calls are deferred
  until the same subprocess returns the pinned tool contract. Known secrets
  are still redacted. Approval is not binary integrity or OS confinement.
- Relay requires separate worker and bridge credentials and a pinned extension
  ID. Credentials are not URL parameters or command-line arguments. Worker
  credentials are scoped to the configured port; the Node worker does not
  inherit the bridge credential. Missing authentication cannot trigger native
  CDP fallback on the configured relay port. Reserved service ports are
  rejected. Extension options support local credential provisioning.
- The authenticated relay binds each page connection to the selected URL,
  and the extension checks target and pending navigation before dispatch.
  This is not an atomic browser transaction; navigation races remain possible.

Verification: 113 distinct selected tests passed (47 core/security/dashboard
tests, three CDP workflow tests, 63 extension tests including migration).
Seven new capability tests, two new relay-authentication tests and one new
migration test were added; existing integration fixtures now use explicit
synthetic approval and credentials. The CDP workflow includes a real local
relay and simulated extension, not a real installed browser/account.
No real OAuth credentials, production services or protected workspace were
used as targets. See SECURITY_SETUP.md for breaking migration steps.

Remaining acceptance: restrict arbitrary Runtime.evaluate to typed actions,
OS-level filesystem/network isolation, independent dashboard operator
authentication, dependency CVE audit, native CDP trust, navigation race
elimination, and real provider/account/LLM injection tests. No complete
production security certification is asserted.

## Approval lifecycle verification (2026-12-01)

Baseline `838afdb` on PR #2. Three negative cases reproduced: an approval
could become effective again after removing/re-registering a server or restoring
its old configuration, and JSON booleans compared equal to numbers. A new
registration revision is generated by the registry on explicit writes, and
canonical JSON digests distinguish boolean and numeric values. Registry
enabled flags must be booleans. A further regression verifies revocation
during the live catalog handshake prevents dispatch. The approval is rechecked
immediately before releasing the tool call; this is not an atomic distributed
revocation or cancellation of an already-dispatched operation.

Fresh selected regression: 272/272 passed, without adding previous runs:
51 security/core/dashboard, 76 QA/contracts/FSM, 42 sandbox/supervisor/handoff,
22 WebUI security and continuation, 15 fault-injection, 3 CDP workflows,
63 extension tests. Fixtures use synthetic protected roots and local test
processes, not production accounts. This is a selected regression, not every
repository test or production acceptance.

Dependency check: 2026-12-01 11:03:34 UTC, OSV batch API queried all 29 installed
Python distributions of the existing HTTP extension virtual environment.
No vulnerability matches returned and no pagination remained. No packages
changed. Scope excludes Node/Chromium/OS and other environments; the result
covers known OSV records at query time only.
Source: https://google.github.io/osv.dev/post-v1-querybatch/

Remaining gates: OS-level isolation, restricted browser action API, independent
dashboard operator authentication, actual browser and OAuth/account acceptance,
live LLM injection testing and navigation/dispatch race elimination.

## Adversarial authority simulation

Baseline `55dbbfd` on PR #2. Local synthetic fixtures reproduced three
negative-test failures: the MCP dispatcher reached active CLI worker
construction without operator launch permission; a non-boolean send flag
reached CDP worker construction as true; and a real Node CDP worker sent a
harmless marker over loopback to a simulated browser despite an invalid
approval flag. The CLI constructor was instrumented to stop before any real
CLI execution. No actual browser, provider account or protected project was
used.

The repair defaults active MCP execution to deny, retains DRAFT submission,
and adds a trusted process-wide launch opt-in. Job flags use exact boolean
types and can only narrow CDP worker configuration. A job cannot retarget a
worker's configured port or enable fixture mode through contract data.
Retries with changed approved contract or sandbox binding fail closed.

Seven new adversarial tests exercise these controls, including a real
external stdio fixture emitting an untrusted proposed action, a deterministic
client submitting it to the MCP dispatcher, and refusal before worker
construction. The mock retry test reaches a real REWORK_REQUIRED state and
verifies modified goal, worker, and sandbox are refused before dispatch.
This is additional defense-in-depth, not proof that the previous retry path
could bypass the FSM. No live LLM compliance or attack-success rate is
asserted. Local tests include protected-root fixtures, not actual protected
projects. See SECURITY_SETUP.md for the migration implications.

Residual risk: an opted-in MCP server still grants broad process-level active
execution, approved external tools may be misused by an injected model,
schema pinning does not enforce every JSON Schema keyword, read-only prompt
mode is not OS confinement, and the browser/OS/dashboard authorization
gates and live model/account acceptance remain incomplete.

Fresh selected regression: 86/86 distinct tests passed (58 security/core/dashboard
including the seven new adversarial cases, six CDP/CLI workflow tests, two
Supervisor MCP policy tests, and 20 cross-transport extension tests).
The legacy trusted execution fixtures explicitly opt in at server construction;
negative tests use the default deny policy. This is not a rerun of the full
272-test selection recorded above or a live provider acceptance test.

## Priority 1–5 security development

Baseline `9f41392` on PR #2. Active MCP dispatch requires an operator-issued,
HMAC-bound one-time grant in addition to explicit process opt-in. The grant
binds the runtime, exact argument object, expiry, nonce and policy epoch;
SQLite serializes consumption. Local stop/resume invalidates earlier grants
but does not cancel existing processes. Operator-only CLI provisions grants.
Dashboard Basic operator authentication covers UI and HTTP APIs, independent
of reviewer credentials and CSRF; Dashboard Bridge supports authenticated
requests without following redirects. CLI harness environment strips named
control-plane credentials. These are application controls, not OS isolation.

Extension relay now accepts only typed Orchestra.action messages. The
extension owns templates and provider selectors; raw CDP requests and
caller-supplied selectors/code are rejected. Composer operations refuse
existing unrelated drafts, check submitted text and recheck URL. Native CDP
remains trusted-local only. Actual browser compatibility is pending.

Windows Sandbox offline acceptance fixture generation is implemented and
configuration tested. Host executable exists, feature state not verified
because the session is non-elevated. No guest execution or kernel-boundary
acceptance took place. Production isolation backend remains pending.

Fresh selected verification: 118 distinct tests passed (43 action policy,
adversarial, dashboard UX, boundary and external policy; 46 prompt,
continuation, dashboard and WebUI security; two restricted browser and
offline fixture tests; five signed-dispatch compatibility cases; two
dashboard bridge/relay workflows; 20 Cross Context HTTP/stdio tests).
Windows SQLite cleanup issue in the initial run was fixed by closing
connections explicitly. Existing signed-dispatch fixtures now mint real
test grants, not a bypass. The DOM test executes generated expressions in a
synthetic Node VM, not an installed browser. No production services or
protected workspace were used. Full per-action coverage, active cancellation,
OS isolation, native CDP restriction and live account/LLM acceptance remain
release gates. See SECURITY_SETUP.md for breaking migration details.

## 2026-12-01 — P0 external invocation authority follow-up

- Reproduced: a reviewed external capability could execute a real synthetic
  stdio tool with no invocation-specific grant. New negative baseline failed.
- ExternalMCPProxy now requires an exact nested arguments/action_grant
  envelope and consumes a one-time operator grant before child launch.
  Registry identity, launch binding/revision, reviewed contract and arguments
  are bound; no grant is forwarded. Recheck catalog, approval, epoch and
  expiration before deferred call. Agent-facing live external probes denied.
- Trusted operator CLI can issue these grants; SECURITY_SETUP.md documents
  the breaking client migration.
- Fresh selected regression: 60/60 passed (16 external policy, 7 adversarial,
  7 action policy/dashboard operator, 7 dashboard UX, 9 prompt security,
  12 boundary follow-up, 1 restricted browser, 1 Windows fixture).
  Real synthetic subprocesses, local loopback, deterministic injection
  simulation and test doubles; no real LLM, production provider or VM.
- DISM feature query returned error 740 in non-elevated session; P0 OS
  isolation remains blocked. No production service/profile modified.
- Residual: no OS identity isolation, no cancellation lock between final
  policy recheck and transmission, approved child startup has host rights,
  full per-action coverage, native CDP/live browser and principal binding
  pending. Full suite and CI not verified. No release-readiness claim.

## 2026-12-02 — P0 dispatch, diagnostics and cancellation integrity

- Three negative baseline tests reproduced: MCP diagnostics invoked CLI
  executables, stop during preflight did not prevent worker start, and
  cancellation released an active lease without verified cleanup.
- MCP CLI/doctor discovery is static; doctor no longer contacts browser CDP.
  Supervisor rechecks grant and lease before worker start; CLI/Node workers
  recheck at process boundaries. Revocation produces a policy block.
- MCP-created active browser workers require authenticated extension relay
  (Python and Node checks); no native CDP auto-launch/fallback. Trusted-local
  native transport is retained and separately simulated.
- Active/unreconciled cancellation fails closed, retains the lease, and
  records CANCELLATION_DEFERRED; queued cancellation still works.
- Final selected regression, three disjoint groups: 47/47 dispatch/lifecycle,
  3/3 loopback browser transport, 39/39 external policy/prompt/boundary/fixture;
  total 89/89. No real provider account, production browser or LLM used.
  Native compatibility tests use explicitly injected trusted test workers.
- DISM still returns error 740: OS isolation is not verified.
- Remaining P0: actual isolated worker backend and credential/ACL separation,
  atomic dispatch/revocation, verified active process cancellation, complete
  per-action authorization/principal binding, browser navigation and live
  acceptance. No full suite or CI assertion; no production release claim.

## 2026-12-02 — P0 proxy lifetime, relay ownership, dashboard credentials

- P0-B: serialize grant-gated proxy bootstrap release and deferred pipe
  transmission with SQLite stop/resume. Runtime epoch monitor denies old
  actions after stop/resume. Registry updates remain outside that lock;
  CLI/CDP dispatch and principal coverage are still incomplete.
- P0-C: Windows trusted bootstrap waits for owned Job Object assignment
  before launching registered executable; failed assignment denies launch.
  Real synthetic stdio stop test verifies parent/descendant termination
  and no replay. QueryInformationJobObject verifies zero active processes.
  Does not undo actions, cover trusted-local paths or cancel active CLI/CDP.
- P0-D: one relay owner per tab, one in-flight action, retain ownership
  after client disconnect until completion; quarantine uncertain bridge
  actions with a bounded ownership budget. Not document identity binding.
- P0-E: strict independent operator/reviewer tokens, fail-closed invalid
  configuration/storage, exclusive file creation, link/multiple-link
  rejection, no handler fallback. Windows ACLs/OS identity not established.
- Final disjoint regression groups: 37/37 dashboard/auth/relay ownership;
  48/48 external policy/prompt/boundary/job object/fixtures; 40/40
  dispatch/lifecycle/adversarial/WebUI; 3/3 loopback browser transport.
  Total 128/128 selected tests, no skips. No production services or real
  provider accounts tested. Full suite/CI not attested.
- Windows Sandbox DISM feature query still returns 740; no elevation or
  isolated VM available. P0-A/B/C/D/E remain open at their original
  acceptance gates. No production release.

## 2026-12-02 — P0 worker lifetime and browser document binding

- Grant-gated Windows CLI/Node/QA subprocesses use a gated trusted bootstrap
  assigned to an owned Job Object before executable launch, with policy epoch
  and job/lease cancellation checks and verified process-tree cleanup.
- Supervisor records job/generation-scoped cancellation requests, blocks
  revoked jobs before QA or acceptance, pauses when cleanup is unverified,
  and serializes ACCEPTED publication with the policy epoch and job state.
  Idempotency replay cannot cross job/target operations.
- The relay generates a per-owner binding; the extension pins the first
  action to a main-frame loader and unique execution context, rejecting
  same-URL reload, detach or reconnect. Extension 1.3.0 and protocol v2
  must be deployed together with worker and relay; no v1 downgrade.
- Selected disjoint regression groups: 59/59 owned process, FSM and browser
  boundaries; 51/51 dispatch, Supervisor, authorization, MCP and adversarial
  authority; 5/5 CLI/browser integration. Total 115/115, no skips.
  Test substitutes synthetic commands and Chrome API/relay fixtures;
  real Windows local subprocesses and loopback network only, no production
  browser or model accounts.
- Operator verified Windows Sandbox Enabled; generated probe still PENDING
  (no guest result). Separate identities/DACLs and production sandbox backend
  not verified. P0-B/C/D/E still require full entry-point/principal coverage,
  legacy process lifetime/reconciliation, per-action browser grants, live
  dedicated browser acceptance and OS credential isolation. No P0 release.
- Remote main 1fcd3d3 contains 14-file divergent feature/security change;
  fetched for inspection only, not merged. Integration remains gated.


## 2026-12-30 — Issue #5: Explicit conversation-pair enrollment and session binding

Baseline: `1c482c175474bd06453cd8c14bd6300f52bbdb65` (`main` after PR #2 merge).

- Introduced an explicit, operator-initiated bilateral enrollment and session
  binding protocol across `task_store.py`, `enroll_pair.py`, `cross_context_mcp.py`,
  `cross_context_http.py`, and `make_proxy_config.py` (see
  `THREAT_MODEL_PAIR_ENROLLMENT.md`).
- Fail-closed by default: logical scope mappings alone are no longer silently
  trusted. Every exchange operation requires an active bilaterally confirmed
  enrollment, verified transport-typed principal (`oauth:client_id|subject` or
  `local:<scope>`), matching `session_id`, and matching 256-bit per-endpoint
  `session_binding` proof (stored only as SHA-256 digests in SQLite; zero
  plaintext challenges, bindings, or OAuth tokens stored).
- Enforced at most one active enrollment per canonical endpoint pair via SQLite
  `BEGIN IMMEDIATE` transactions and partial unique index
  `idx_pair_enrollments_one_active` (`WHERE status = 'active'`).
- Existing Orchestra Supervisor/JobFSM/ActionPolicy/QA execution authority is
  unchanged; exchange results remain untrusted text only.
- Explicit emergency rollback requires `CROSS_CONTEXT_ALLOW_UNBOUND_LEGACY=1`
  and still blocks unbound access to tasks created under enrolled sessions.
- Real ChatGPT/Claude/Gemini live OAuth connector tests remain **NOT RUN / BLOCKED**
  pending real IdP/JWKS, approved HTTPS tunnel, and provider connector entitlements.
  This protocol does not claim provider-attested cryptographic conversation identity.


## 2026-12-02 - Integration with main 1fcd3d3

- Integrated the divergent upstream commit into the security branch, resolving three content conflicts without discarding credential, signed grant or static-probe controls.
- Retained upstream model catalog and workspace UI features but dashboard model sync is static-only; deny live CLI/native CDP HTTP requests. Strict booleans/reserved ports, hard-link and sensitive context paths, opened-file identity checks, and metadata-only Git context.
- Requeue blocked by durable PROCESS_CLEANUP_UNVERIFIED audit; active cancellation/fence cannot bypass FSM lease checks. Hermes role policy and provider list enforced independently; no real account/model tested.
- Final selected disjoint groups: 47/47 dashboard and merged security; 91/91 state/worker/authority/Supervisor; 72/72 external MCP/prompt/browser/path/job object/VM fixture; 8/8 CLI/browser integration. Total 218/218, no skips. Earlier failed runs corrected fixture compatibility and the test-runner mock that masked dynamic protected roots. No full-suite, CI, live provider or VM acceptance claim.
- Windows Sandbox feature Enabled per operator screenshot, but guest result remains PENDING. Production OS isolation, principal/entry-point and browser per-action authorization, legacy process/reconciliation, dedicated browser acceptance and credential ACL/rotation remain gated. Do not merge/release main until acceptance.
