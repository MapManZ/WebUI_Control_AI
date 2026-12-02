# Operator security setup

## External MCP migration

Existing registry entries are not automatically trusted. Keep registry writers
stopped during approval changes. Review the exact executable, launch arguments,
environment, working directory, and capability manifest out of band. Do not copy
unreviewed model or remote tool output into a manifest.

For the bundled Cross Context extension, use the original registration options
with `--approve-existing`; new entries use `--register`. For other trusted
servers use the local command `py -3.14 -m src.mcp.approve_external --name NAME
--manifest REVIEWED_TOOLS.json`. The manifest is a JSON array of reviewed
tool definitions. The approval file beside the registry is local runtime data;
never commit it. Remove the approval file to invalidate all grants, then
reapprove only needed servers. Every explicit registry write creates a fresh registration revision and invalidates
the corresponding grant, even if old settings are restored. Bulk settings
replacement invalidates grants for all replaced entries. Reapprove the reviewed
capabilities after such writes; earlier approval files also require reapproval. Restrict access to the registry and approval files
using OS permissions. Approvals are not binary hashes or signatures, and the
operator must trust the actual registered process.

Discovery and agent-facing readiness probes are static and do not run external
code. Live external handshakes are now restricted to trusted local operator
workflows (including the authenticated dashboard), not agent MCP probes.
An approved capability alone does not authorize a call. Configure the same
trusted ORCHESTRA_ACTION_SIGNING_KEY and runtime ledger for the proxy and the
operator grant issuer. Never put the key in an external server's registered
environment. The default proxy runtime is its workspace root's .runtime.

For each exact reviewed call, write a local JSON request (example):

    {"tool":"SERVER__TOOL","arguments":{"message":"reviewed value"}}

From the trusted control-plane workspace, issue a short-lived single-use grant:

    py -3.14 -m src.orchestra.authorize_action --runtime .runtime issue --action external_mcp_call --arguments REVIEWED_EXTERNAL_CALL.json

For non-default registry/workspace/cwd, pass --registry, --workspace-root and
--external-cwd to match the proxy's trusted startup configuration. The
--runtime must match its action runtime. Call the advertised SERVER__TOOL
with an envelope, not the old flat arguments:

    {"arguments":{"message":"reviewed value"},"action_grant":"<operator-issued token>"}

Only the inner arguments are forwarded to the external process. The grant
binds the registry identity, registration revision and launch binding,
approved tool contract and exact inner arguments. It is consumed before
subprocess creation. The same subprocess must return the reviewed catalog;
registration, capability approval, grant expiration and policy epoch are
rechecked before the deferred tools/call is released. On Windows, grant-gated
proxy calls launch a trusted Python bootstrap, assign it to an owned Job
Object, then release it to start the registered executable. Assignment failure
does not release the bootstrap. The policy ledger serializes bootstrap
release and actual deferred pipe transmission with stop/resume; approval
registry writes do not share this transaction. Blocking pipe I/O is bounded
by the exchange timeout/cleanup; a contending stop can fail with a busy
ledger and must not be interpreted as committed.
The exchange checks the runtime policy epoch while running. On revocation
it aborts and terminates the owned Windows job, verifies zero active
processes, and returns an error; it does not undo already performed actions.
Grant expiration prevents new dispatch, not completion of an authorized
action. Resume never revives a revoked epoch. A failed or interrupted
attempt requires a fresh grant. These are process-lifetime controls, not OS
identity or filesystem isolation. Trusted-local probe paths are separate;
Windows job-tree verification does not establish POSIX containment.
Server results remain untrusted data.

## Authenticated CDP extension relay

This is a breaking migration for the optional extension relay, not a change to
Serena, the dashboard, the gateway port, or the existing tunnel. Keep the relay
on loopback only. Use a dedicated browser profile and a trusted local operator.

1. In the browser extension manager, load/reload the unpacked extension from
   `src/webui/cdp_extension`. Record its actual extension ID.
2. Generate two independent random URL-safe credentials (32 bytes of entropy
   each) locally. Do not use example or shared credentials.
3. Set these variables in the trusted operator process environment:
   - `ORCHESTRA_CDP_EXTENSION_ID`: installed extension ID.
   - `ORCHESTRA_CDP_BRIDGE_TOKEN`: bridge credential.
   - `ORCHESTRA_CDP_WORKER_TOKEN`: distinct worker credential.
   - `ORCHESTRA_CDP_AUTH_PORT`: dedicated relay port (default 9222).
4. In the extension's options page, enter the bridge credential only and the
   same port. The credential is stored locally in extension storage, not in
   source files. Do not enter the worker credential in the extension.
5. Start the relay from the trusted operator environment using the existing
   extension-relay workflow or `node src/workers/cdp_extension_relay.cjs --port
   9222` (adjust the port consistently). Do not tunnel or expose the endpoint.
6. Start the trusted worker using its configured port and worker credential.
   Do not give agents the bridge credential or unrestricted process access.
   Check the existing probe and verify the target conversation before sending.

The relay refuses to start without valid distinct credentials and a pinned
extension ID. HTTP discovery/open operations and page WebSockets require the
worker credential; the bridge requires the bridge credential and extension
origin. Credentials are not placed in URLs, command arguments, or discovery
responses. The public loopback version endpoint exposes only status. A missing
credential is not a reason to switch automatically to unauthenticated native CDP.
The worker environment excludes the bridge credential. Browser commands bind
to the selected tab URL; the extension rechecks it before execution.
Each tab has an exclusive relay client owner while that client's socket
remains open. Concurrent operations and other clients for the same tab are
denied. Ownership is retained until an in-flight action settles, even if
the client disconnects. A timed-out/disconnected extension action can
quarantine the tab until the trusted operator verifies the browser state and
restarts the relay. This does not undo a submitted action or bind a browser
document identity atomically.

Rotate both credentials and restart the relay if a credential is suspected
exposed. Update the extension options and worker environment together. Real
browser compatibility and account-level acceptance require operator testing.

## MCP active execution authority

By default, `orchestra_run_job` does not dispatch active CLI or CDP workers
from MCP callers. Such requests can be submitted as DRAFT with
`require_human_approval: true` for the existing operator workflow. A caller's
boolean flags or tool result cannot grant execution authority.

Active dispatch requires both operator launch opt-in and a single-use signed
grant for the exact argument object. Set ORCHESTRA_MCP_ALLOW_ACTIVE_EXECUTION=1
and ORCHESTRA_ACTION_SIGNING_KEY (independently generated URL-safe random secret,
at least 32 bytes of entropy) in the trusted control-plane environment only.
Never provide the signing key to agents or workers.

Review the complete request JSON, including an explicit job_id, then issue a
grant from a trusted local operator terminal:

    py -3.14 -m src.orchestra.authorize_action --runtime .runtime issue --arguments REVIEWED_REQUEST.json

The resulting short-lived token is the action_grant field of that exact MCP
request. Do not change any other argument or reuse the grant. Tokens expire
after 120 seconds by default (maximum 300). The runtime path must match the
server's Supervisor runtime. The grant binds the action, runtime, argument
digest, epoch and nonce; the SQLite ledger records one-time consumption.
MCP jobs recheck the consumed grant and lease after preflight. Grant-gated
CLI discovery is static. On Windows, CLI, Node and independent QA subprocesses
use a trusted bootstrap that waits for owned Job Object assignment before
releasing the executable. Release is serialized with the policy epoch and
lease/cancellation checks. During execution, the control plane monitors
revocation and scoped cancellation. Each new subprocess (including QA)
requires a current unexpired grant; long jobs can therefore block at QA
rather than dispatch under expired authority. Final ACCEPTED publication is
serialized with the running policy epoch and job state. This is not a
transaction with remote provider side effects.

Agent-facing orchestra_probe_cli and orchestra_doctor are now static discovery
only. CLI availability means executable presence; ready is null and version is
empty. Doctor no longer contacts browser endpoints. Use trusted local operator
workflows for live diagnostics.

MCP-created active WebUI workers require the authenticated extension relay.
Provision the worker token and matching auth port; native CDP and native browser
auto-launch are not available from this MCP dispatch path. Missing relay
credentials/readiness produce the existing manual-packet fallback.
The Node worker independently requires the relay credential for this path.
Trusted local native CDP workflows remain separate.

    py -3.14 -m src.orchestra.authorize_action --runtime .runtime stop
    py -3.14 -m src.orchestra.authorize_action --runtime .runtime resume

Stop prevents future grant-gated MCP dispatch and invalidates outstanding grants
in the matching runtime. Resume requires newly issued grants. Grant-gated
external proxy exchanges and MCP CLI/Node/QA subprocesses observe epoch
revocation and terminate their owned Windows process jobs. Supervisor
cancel_job persists a CANCELLATION_REQUESTED audit event bound to the job
and current lease generation and still reports cancellation deferred while
a live lease exists. The guarded worker monitors that request; verified
local cleanup results in a non-retryable policy block, not a claim that
remote browser effects were undone. Unverified owned-process cleanup
pauses for reconciliation. Queued cancellation remains available.
Trusted-local, unowned legacy paths are not covered by the same process
lifetime proof. This mechanism is not an OS identity boundary.
Protect the ledger and signing
key by OS access control; same-user compromise is not contained by HMAC.
Mock/manual packet workflows remain available. Other local entry points
and browser sub-actions still have their own existing controls and are not
universally per-action grant-gated.

Security-related flags must be actual JSON booleans. A CDP job can narrow a
worker's configured send/open/launch permissions but cannot grant them or
change its configured port. Fixture mode is a trusted test-harness option.
Changed retry contracts (including the worker selection and sandbox binding)
are rejected before dispatch. Existing jobs created before the new binding
may require a new reviewed contract for a retry. This does not implement
automatic requeue from REWORK_REQUIRED.

## Dashboard operator authentication

The dashboard now requires HTTP Basic authentication for UI, health and API
requests. Username: operator. Password: the independent operator credential.
By default it is generated in the runtime keys/operator.key beside the hub
storage. Alternatively provision ORCHESTRA_DASHBOARD_OPERATOR_TOKEN with a
random URL-safe secret (at least 32 bytes entropy). Restrict the credential
file to the operator OS identity. Do not copy it into agent prompts, Git or
URLs. Dashboard Bridge requires the explicitly provisioned operator credential
in its trusted local environment. Reviewer authentication remains additional;
mutating requests still require CSRF protection. Basic authentication is
intended only for loopback HTTP; do not expose or tunnel the service.
Both operator and reviewer credentials must be independently provisioned
valid URL-safe tokens; invalid configured or persisted tokens fail startup
rather than silently falling back or being overwritten. File storage rejects
direct links/reparse points and multiple hard links; POSIX files must not
grant group/other access. New files are created exclusively. Windows DACL,
ancestor-path/TOCTOU risks and OS identity separation require independent
verification; these checks do not establish an OS security boundary.
Rotate both tokens from a trusted stopped service environment and restart
the dashboard/clients with the matching credentials.

## Restricted extension relay actions

Reload extension version 1.3.0 and update worker and relay together.
Protocol orchestra-cdp-v2 is required; v1 is rejected. Authenticated HTTP
discovery also requires document_binding=cdp_unique_context_v1.
The relay supplies a random owner binding and invalidates it on extension
reconnect. The extension pins the main-frame loader and system-unique CDP
execution context on the first restricted operation; subsequent operations
reject a changed document or detached debugger, including same-URL reload.
Runtime.evaluate uses uniqueContextId rather than a reusable numeric context
id. Unsupported browsers fail closed; test with a dedicated browser profile.
The binding starts at the first action, not at earlier tab discovery, and
does not independently authorize each browser action. The
authenticated relay exposes only Orchestra.action with fixed typed commands
for composer, reply, supported model selection and tab activation. The
extension owns the JavaScript templates and provider selectors. It does not
accept caller-supplied JavaScript or selector strings. Existing drafts are
not cleared by the restricted composer; submission checks expected text and
the selected URL. Changes in provider DOM require a reviewed adapter update.
Native CDP remains a separate trusted-local surface and is NOT a restricted
action API. Actual provider DOM compatibility has not yet been accepted.

## OS isolation acceptance fixture (not a production sandbox)

Windows Sandbox is a candidate for the offline pilot. The current host has
WindowsSandbox.exe. The operator reported the feature Enabled in an
elevated PowerShell session on 2026-12-02. The generated offline fixture
still has no bounded guest result; actual VM acceptance is pending.
No feature or OS account was modified.

    py -3.14 -m src.sandbox.windows_isolation_probe

This generates a .wsb and two fresh synthetic folders under the runtime. No
VM is launched automatically. Inspect the config, then a trusted operator
can launch the fixture in Windows Sandbox and close it after the probe.
Only the synthetic input (read-only) and output folders are mapped. Networking,
clipboard and device redirection are disabled. Check the resulting fixture:

    py -3.14 -m src.sandbox.windows_isolation_probe --check PATH_TO_PROBE.wsb

Fixture results do not attest the VM identity or prove production isolation.
Do not map the repository, protected workspace, keys or browser profile.
A production broker, restricted identity, egress policy and actual kernel
boundary testing remain required before autonomous use. The fixture does not
run the production worker or replace existing PathGuard/Job Object checks.

Microsoft configuration reference:
https://learn.microsoft.com/en-us/windows/security/application-security/application-isolation/windows-sandbox/windows-sandbox-configure-using-wsb-file

## Residual risks

Action grants cover active MCP job dispatch and external proxy tool calls,
not every sensitive operation or browser sub-action. Operator and reviewer credentials still need OS identity
separation. Native CDP is trusted-local only. URL, frame loader and unique
execution-context checks reduce wrong-document execution risks but do not
make an atomic browser transaction or prove live provider compatibility. An approved external
executable still runs with its host OS permissions. Live provider/account
acceptance, independent OS isolation, DLP and LLM injection testing remain
release gates. Never expose these control-plane services to untrusted networks
or agents.


## Integration security constraints (2026-12-02)

Dashboard catalog synchronization is config/manifest-only. HTTP live CLI or native CDP discovery requests return 403; discovery flags must be actual JSON booleans. Reserved service ports remain denied. The upstream live-discovery helpers are not an authorized isolated backend. Do not enable them through the dashboard until the execution policy and dedicated browser/OS acceptance gates are met.

Workspace context excludes sensitive directories, databases, keys, reparse points, nonregular files and multiple hard links. Explicit attachments recheck the opened file identity. Git context includes metadata/log only, not status/filter execution, and uses a control-plane-filtered environment. This is defense in depth, not an OS ACL or complete DLP boundary. Attach only reviewed non-sensitive files.

FSM fencing is limited to reconciliation or non-active cancellation. Active leases cannot be marked CANCELLED by a transition alone; jobs with an unverified cleanup audit event cannot be requeued. Operator recovery requires independent verification and a separate reviewed recovery workflow.

The Hermes global worker-role model policy and concrete provider allowlist are checked separately. A concrete model must be on the configured provider allowlist; a catalog listing is not execution authorization. Live profile/model identity remains unverified.
