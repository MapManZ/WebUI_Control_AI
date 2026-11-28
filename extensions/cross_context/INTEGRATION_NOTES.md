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
