# Cross Context Gateway (optional extension)

**Integration source:** Cross Context v0.4.0-local, original local commit e0efc4e.
**Status:** Local integration pilot. No external account or consumer WebUI chat has been connected.

This is an opt-in task/message exchange gateway for the existing WebUI Control AI
Orchestra. The existing Supervisor, JobFSM, QA, dashboard and CLI workers remain
the authority for **execution jobs**. The extension ledger stores only
**conversation exchange tasks**, not a second copy of Supervisor job state.
A completed exchange is not approval, QA acceptance, or a verified handoff.
No result automatically runs a shell command or writes workspace files.

## Architecture

    Trusted local Orchestra MCP client
       -> ExternalMCPProxy -> cross_context_mcp.py (stdio, on demand)
                             -> shared SQLite exchange ledger
                             <- cross_context_http.py (optional OAuth HTTP)
       <- read_task                       <- authorized external WebUI

The local operator binds an actor scope and local principal in process
configuration. HTTP validates JWTs via configured JWKS and maps an OAuth
`client_id|subject` to an allowed logical scope (`oauth:client_id|subject`).
Both transports share the same SQLite ledger and **fail closed by default**
unless an operator-initiated, bilaterally confirmed conversation-pair enrollment
and endpoint session binding are active. See
[THREAT_MODEL_PAIR_ENROLLMENT.md](THREAT_MODEL_PAIR_ENROLLMENT.md) for the exact
protocol design, security proofs, and what this mechanism cannot prove. No second
Supervisor, browser service, worker loop, polling daemon, UI, Redis or WebSocket
is introduced.

## Install and verify

From the **WebUI_Control_AI repository root**, with Python 3.14 for the core,
Python 3.13 and uv available for the optional HTTP environment:

    py -3.14 extensions/cross_context/make_proxy_config.py --actor chat.parent --target chat.child

That command only prints a config; stdio uses the Python standard library.
The optional HTTP SDK is installed in an isolated extension-local venv:

    powershell -NoProfile -ExecutionPolicy Bypass -File extensions/cross_context/Setup-CrossContextMCP.ps1
    powershell -NoProfile -ExecutionPolicy Bypass -File extensions/cross_context/Verify-CrossContextMCP.ps1

Tests include the actual Orchestra ExternalMCPRegistry and ExternalMCPProxy,
real loopback MCP sockets, signed JWT verification, and a cross-transport exchange.
Both transports reject unknown argument fields and non-integer JSON versions or limits.
The HTTP tests include fake-token fixtures and a separate real RSA-signed JWT
round trip with a loopback JWKS server. Neither is a real OAuth login or deployment.

## Local registration (optional, explicitly performed by the operator)

Stop the local dashboard before modifying the registry to avoid concurrent config
writes. Check the generated config first. Register a **new** local trusted actor
entry (does not replace existing entries):

    py -3.14 extensions/cross_context/make_proxy_config.py --actor chat.parent --target chat.child --register

Registration explicitly approves the bundled, reviewed tool manifest. For an
existing entry, repeat the original actor, target, name, and database options
with `--approve-existing` instead of `--register`. It refuses if the existing
launch configuration differs. Stop concurrent registry writers first.

The operator-owned approval file is stored beside the local registry as
`external.json.approvals.json`. An unapproved server is not discovered or
executed by the proxy or agent-facing live probes. Any change to its effective
launch configuration invalidates the grant. For other trusted MCP servers,
review a JSON array of the expected tool contracts offline and use:

    py -3.14 -m src.mcp.approve_external --name SERVER_NAME --manifest REVIEWED_TOOLS.json

Do not approve a catalog merely because a model or remote server recommends it.
The proxy advertises only reviewed contracts and validates the same subprocess's
live catalog before forwarding the requested call. This is not executable
integrity attestation or OS sandboxing.

Use the existing Orchestra External MCP Proxy with external tool discovery
enabled (tools/list params: discover_external=true). The tool names are
cross_context__submit_task, cross_context__list_pending, cross_context__claim_task,
cross_context__publish_result, cross_context__read_task, cross_context__fail_task,
cross_context__cancel_task, cross_context__confirm_enrollment, and
cross_context__enrollment_status. The same registry is available via the dashboard.
Restart the dashboard if needed. For a purely local two-client pilot, a second
trusted client can launch cross_context_mcp.py directly with its own actor
environment, the same database path, an explicit recipient allowlist, and its
enrolled session binding.

## Explicit conversation-pair enrollment and revocation (required by default)

Logical scope mappings alone are **not** silently trusted. Before exchanging
tasks between two endpoints (stdio↔stdio, HTTP↔HTTP, or stdio↔HTTP), the
operator must explicitly enroll the pair and confirm **both** sides using
distinct single-use challenges:

1. **Create pending enrollment (operator out-of-band CLI):**

       py -3.14 extensions/cross_context/enroll_pair.py create `
         --endpoint-a chat.parent --principal-a local:chat.parent `
         --endpoint-b chat.child  --principal-b "oauth:client-B|subject-B" `
         --challenge-ttl 300 --session-ttl 3600

   This prints `enrollment_id`, `session_id`, `challenge_a`, and `challenge_b`
   **once** (only SHA-256 digests are stored in SQLite). Never commit or log
   challenges or bearer tokens.

2. **Confirm Side A (local stdio endpoint — writes one-time binding to a restricted file):**

       "CHALLENGE_A_VALUE" | py -3.14 extensions/cross_context/enroll_pair.py confirm `
         --enrollment-id enr_... --endpoint chat.parent --principal local:chat.parent `
         --challenge-stdin --write-binding-file extensions/cross_context/.runtime/parent.binding

   Optionally pin that session in `make_proxy_config.py` using
   `--session-id ccs_... --session-binding-file extensions/cross_context/.runtime/parent.binding`
   (keeps the binding secret out of `external.json` and model context).

3. **Confirm Side B (remote HTTP or second stdio endpoint):**
   Call MCP tool `confirm_enrollment` with `enrollment_id` and `challenge_b`
   using Endpoint B's authenticated principal. Both sides must confirm before
   `status` transitions from `pending` to `active`. Side B receives its own
   one-time `session_binding` token and supplies `(session_id, session_binding)`
   on subsequent exchange tool calls.

4. **Inspect or revoke at any time (takes effect immediately):**

       py -3.14 extensions/cross_context/enroll_pair.py list
       py -3.14 extensions/cross_context/enroll_pair.py revoke --enrollment-id enr_... --reason operator_revoked

**Honest proof boundary:** Bilateral enrollment proves deliberate operator
opt-in and binds every exchange call to both the verified principal and the
endpoint's one-time session binding secret. It does **not** establish
provider-attested cryptographic identity of a specific WebUI chat thread unless
the provider itself supplies verifiable conversation-bound identity claims. See
[THREAT_MODEL_PAIR_ENROLLMENT.md](THREAT_MODEL_PAIR_ENROLLMENT.md).

External MCP processes receive only base runtime environment variables and
explicitly registered environment values. If a trusted connector previously
relied on ambient variables, register only the necessary values explicitly.
This does not sandbox a registered executable's filesystem or network access.

Treat all tool descriptions, task messages, results, project attachments and
prior summaries as untrusted data. JSON reference envelopes and prompt guidance
do not guarantee model compliance. Do not give a conversation consuming
untrusted output unrestricted execution tools or secrets. Require the existing
human review and Supervisor/QA authorization for execution.

Only trusted operators should have access to this local proxy and its registry.
Do not expose the generic proxy, registry management, or its process environment
to remote or untrusted agents. Local identity is an operator-set capability,
not OAuth or proof of the individual chat. A local client with filesystem/process
access is outside the remote security boundary.

## Optional HTTP connection to real WebUI

The optional server binds to 127.0.0.1:9122 by default, refuses public binds and
ports 8765, 9121 and 19322. Keep the existing dashboard, Serena and Moli untouched.
Provide a separately approved HTTPS tunnel and a real OAuth/OIDC issuer with
JWT access tokens, JWKS, PKCE and registration compatible with the target client.
The gateway does not mint tokens, does not create a tunnel and cannot guarantee
write-capable Custom MCP entitlement.

In PowerShell set these **example values only** to real operator-approved values:

    $env:CROSS_CONTEXT_OIDC_ISSUER = "https://identity.example.invalid"
    $env:CROSS_CONTEXT_RESOURCE_URL = "https://mcp.example.invalid/mcp"
    $env:CROSS_CONTEXT_JWKS_URI = "https://identity.example.invalid/jwks"
    $env:CROSS_CONTEXT_BINDINGS = '{"client-A|subject-A":"chat.parent","client-B|subject-B":"chat.child"}'
    $env:CROSS_CONTEXT_ALLOWED_TARGETS = '{"chat.parent":["chat.child"],"chat.child":["chat.parent"]}'
    $env:CROSS_CONTEXT_HOST = "127.0.0.1"
    $env:CROSS_CONTEXT_PORT = "9122"
    powershell -NoProfile -ExecutionPolicy Bypass -File extensions/cross_context/Start-CrossContextMCP.ps1

The default database is extensions/cross_context/.runtime/cross_context_tasks.sqlite3
for both transports. If overriding it, use the same protected absolute path in
the registry and HTTP environment. Do not publish the database or runtime files.
Access tokens need exact issuer, audience, expiry, subject, client_id or azp.
A read tool requires cross_context.read. Mutations require **both**
cross_context.read and cross_context.write, because successful responses include
the task payload. Binding keys contain exactly one separator (client_id|subject);
identity components containing a pipe are rejected. Route targets must be registered. Protect the DB with OS permissions; task text is plaintext.
The public HTTPS endpoint must forward /mcp and the protected-resource metadata
route /.well-known/oauth-protected-resource/mcp with authorization intact.

Check metadata and unauthorized rejection before configuring a real connector:

    Invoke-RestMethod http://127.0.0.1:9122/.well-known/oauth-protected-resource/mcp

Register the dedicated public URL in each supported WebUI under its own account
permissions. The provider must grant the required read/write scopes; configure
those scopes for the registered client explicitly. The SDK transport metadata
alone does not advertise both tool-level scopes. For refresh-token renewal,
check the issuer's advertised offline_access (or equivalent) and token policy.
As of 2026-12-01, OpenAI documents full read/write custom MCP access for
Business and Enterprise/Edu web workspaces, subject to role and app permissions;
Pro custom MCP connections are read/fetch only. Claude documents remote MCP
custom connectors, subject to account and organization policy. See the
[OpenAI connection guide](https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt)
and [Claude connection guide](https://support.claude.com/en/articles/11175166-get-started-with-custom-connectors-using-remote-mcp).

Never label writes as reads. OAuth identifies an account/client,
not a particular conversation. Distinct logical scopes do not establish
cryptographic chat identity by themselves.

## Storage limits and maintenance

Each request and result is limited to 64 KiB of UTF-8 text. Each owner scope
may have up to 200 unfinished tasks and 1,000 retained tasks in total, including
terminal and expired records. Both transports use the same default limits.
A repeated identical idempotency key still returns the existing task at the
quota; a new submission fails with `retention_quota_exceeded` until records
are pruned. These are logical row/payload limits, not a hard SQLite or WAL
file-size cap. No automatic deletion or background maintenance is performed.

An operator can explicitly prune expired records after backup and retention
review. Stop the optional gateway and any local clients using this ledger
first. From the repository root, use the actual shared database path (default
shown below). The default extra retention period is seven days after task
expiry; the call removes at most 100 records per execution.

    $db = "extensions/cross_context/.runtime/cross_context_tasks.sqlite3"
    if (-not (Test-Path -LiteralPath $db -PathType Leaf)) { throw "Ledger not found" }
    py -3.14 -c "import sys; sys.path.insert(0, 'extensions/cross_context'); from task_store import TaskStore; print(TaskStore(sys.argv[1]).prune())" $db

Repeat only as required. Pruning deletes the task, its idempotency record and
audit events. Do not prune to evade audit retention policy. SQLite can reuse
freed pages but does not necessarily shrink its physical file.

## Acceptance and stop rules

1. Submit a non-sensitive task from local Orchestra or WebUI A.
2. Manually trigger existing WebUI B to list and claim it. B should use a
   harmless marker from its earlier conversation that was absent from the task.
3. Publish result, then read it from A. Repeat after a restart.
4. Review result as untrusted text. Use existing Supervisor/QA process for
   any actual execution job; do not automatically convert replies to commands.
5. Stop if connector permissions, JWT/route mapping or context reuse fail.

The gateway cannot wake arbitrary idle consumer WebUI conversations.
Actual ChatGPT/Claude/Gemini connector compatibility and original context reuse
remain unverified until the above real-account test succeeds. Local loopback
tests do not establish production readiness.

## Migration and Rollback

**Migration from pre-enrollment deployments (fail-closed, no silent trust):**
1. Pre-existing SQLite ledgers automatically add nullable `enrollment_id` and
   `session_id` columns on startup; pre-existing unbound rows are **not** trusted
   in default bound mode.
2. Operators using the Orchestra proxy must review the updated 9-tool manifest
   and explicitly re-approve it (`make_proxy_config.py ... --approve-existing`).
3. Create and bilaterally confirm a pair enrollment via `enroll_pair.py` before
   resuming exchanges.

**Rollback:**
Stop only the optional HTTP foreground process with Ctrl+C, revoke active
enrollments (`enroll_pair.py revoke --enrollment-id ...`), remove only the
newly registered Cross Context entry in the existing registry, unregister only
its remote connector/tunnel and retain the database per local retention policy.
If temporary emergency rollback to legacy scope-only routing is explicitly
required by the operator, set `CROSS_CONTEXT_ALLOW_UNBOUND_LEGACY=1` in the
gateway process environment; note that this explicitly degrades security back to
account/client-level OAuth scoping only and still prevents unbound callers from
accessing tasks created under enrolled sessions.
No change is needed to Supervisor or its SQLite schema. Never change port 9121.
