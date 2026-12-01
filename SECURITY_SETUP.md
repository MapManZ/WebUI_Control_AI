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

Discovery is static and does not run external code. Agent-facing live probes
and calls require approval. The same subprocess must return the reviewed
contract before receiving the tool call. Server results remain untrusted data.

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

Rotate both credentials and restart the relay if a credential is suspected
exposed. Update the extension options and worker environment together. Real
browser compatibility and account-level acceptance require operator testing.

## MCP active execution authority

By default, `orchestra_run_job` does not dispatch active CLI or CDP workers
from MCP callers. Such requests can be submitted as DRAFT with
`require_human_approval: true` for the existing operator workflow. A caller's
boolean flags or tool result cannot grant execution authority.

For an intentionally trusted local automation process only, the operator may
set `ORCHESTRA_MCP_ALLOW_ACTIVE_EXECUTION=1` before starting the Orchestra MCP
server. The policy is read at server construction. Do not set this flag on a
server exposed to untrusted models or clients. The flag is a process-wide
capability, not independent human approval of each action. The existing
programmatic provenance remains distinct from human approval. Mock/manual
packet workflows remain available without this opt-in.

Security-related flags must be actual JSON booleans. A CDP job can narrow a
worker's configured send/open/launch permissions but cannot grant them or
change its configured port. Fixture mode is a trusted test-harness option.
Changed retry contracts (including the worker selection and sandbox binding)
are rejected before dispatch. Existing jobs created before the new binding
may require a new reviewed contract for a retry. This does not implement
automatic requeue from REWORK_REQUIRED.

## Residual risks

Native Chromium CDP remains a separate trusted-local debugging surface. The
authenticated extension relay still permits Runtime.evaluate for trusted
workers; it is not a general restricted browser action API. URL rechecks reduce
but do not eliminate navigation races. The proxy does not restrict OS-level
filesystem or network permissions of an approved executable. The dashboard's
CSRF and loopback safeguards are not operator authentication. Prompt injection
may still influence a model within the capabilities that have been granted.
Do not expose generic MCP, the dashboard, or CDP to untrusted networks/agents.
