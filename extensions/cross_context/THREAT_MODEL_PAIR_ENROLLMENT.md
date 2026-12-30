# Threat Model & Protocol Design: Explicit Conversation-Pair Enrollment and Session Binding

**Issue:** `MapManZ/WebUI_Control_AI#5`  
**Scope:** `extensions/cross_context` (shared SQLite ledger, stdio MCP bridge, optional Streamable HTTP OAuth MCP resource server)  
**Execution Authority Boundary:** Unchanged. WebUI Control AI `Supervisor`, `JobFSM`, `ActionPolicy`, and `QA` remain the sole authority for execution jobs. Cross Context exchange payloads remain untrusted text and never trigger shell commands, file writes, or job execution automatically.

---

## 1. Problem Statement & Proof Boundary

### Why logical scopes + OAuth alone are insufficient
In the prior Cross Context Gateway model:
- HTTP OAuth (`JWTVerifier`) authenticated an **account/client principal** (`client_id|subject`) and mapped it to a logical scope (`chat.parent`, `chat.child`).
- Local stdio bound an operator-configured `CROSS_CONTEXT_ACTOR_SCOPE`.
- Any caller holding an OAuth token for that account/client could read or mutate tasks for that logical scope regardless of which conversation thread initiated the request.

**Fundamental platform constraint (explicitly acknowledged):**
Consumer WebUI MCP connectors (ChatGPT, Claude, Gemini) currently authenticate the **account/client** via OAuth, **not** an individual WebUI conversation thread. Neither OAuth `client_id`/`sub` nor prompt instructions cryptographically prove that an HTTP tool call originated from a specific WebUI chat URL/ID.

---

## 2. Protocol Design

### Actors & Principals
Every endpoint is bound to an explicit transport-typed principal derived **server-side** (never from model-controlled tool arguments):
- **HTTP OAuth endpoint:** `oauth:<client_id>|<subject>` (from verified JWT `AccessToken`).
- **Trusted local stdio endpoint:** `local:<actor_id>` (default `local:<CROSS_CONTEXT_ACTOR_SCOPE>`, validated to start with `local:`).

Cross-transport spoofing is structurally impossible: a local stdio instance cannot claim an `oauth:` principal, and an HTTP OAuth caller cannot claim a `local:` principal.

### Enrollment & Session Lifecycle

```text
Operator (out-of-band CLI: enroll_pair.py create)
   │
   │  Generates enrollment_id (enr_*), session_id (ccs_*),
   │  and two independent 256-bit single-use challenges (challenge_a, challenge_b).
   │  Stores ONLY SHA-256(challenge_a) and SHA-256(challenge_b) in SQLite.
   ▼
pair_enrollments.status = 'pending'  (bounded challenge_expires_at: 60..900s)
   │
   ├──► Side A (endpoint_a, principal_a) calls confirm_enrollment(enrollment_id, challenge_a)
   │      • Verifies endpoint_a + principal_a + unexpired + unrevoked + unused + SHA-256(challenge_a)
   │      • Consumes challenge_a (single-use; replay -> challenge_replayed)
   │      • Mints 256-bit session_binding_a, stores ONLY SHA-256(session_binding_a)
   │      • Returns session_binding_a ONCE; enrollment stays 'pending_peer'
   │
   └──► Side B (endpoint_b, principal_b) calls confirm_enrollment(enrollment_id, challenge_b)
          • Verifies endpoint_b + principal_b + unexpired + unrevoked + unused + SHA-256(challenge_b)
          • Consumes challenge_b (single-use)
          • Mints 256-bit session_binding_b, stores ONLY SHA-256(session_binding_b)
          • Atomically activates enrollment (status = 'active', session_expires_at = now + ttl)
          • Enforced by SQLite partial unique index:
              UNIQUE(pair_key) WHERE status = 'active'
          • Marks any competing pending enrollments for the same pair_key as 'superseded'
          • Returns session_binding_b ONCE; session is now ACTIVE
   │
   ▼
Bound Task Exchange (submit_task / list_pending / claim_task / publish_result / fail_task / read_task / cancel_task)
   • Every call verifies inside the SAME SQLite transaction:
       1. Authenticated principal == enrolled principal for caller endpoint
       2. session_id exists, enrollment status == 'active', session unexpired
       3. Constant-time SHA-256(session_binding) == stored binding_{a|b}_hash
       4. Target scope matches enrolled peer (on submit_task)
       5. Task's (enrollment_id, session_id) matches caller's active bound session
   │
   ▼
Revocation (enroll_pair.py revoke) or Session Expiry
   • Sets status = 'revoked', wipes binding_a_hash = NULL and binding_b_hash = NULL
   • Immediately blocks all subsequent submits, reads, claims, publishes, fails, cancels
```

### Concurrency & Atomicity Guarantees
- All enrollment creations, confirmations, revocations, and task mutations execute inside SQLite `BEGIN IMMEDIATE` transactions (`_write()`).
- All enrollment-dependent and multi-statement read paths (`list_pending`, `read_task`, `get_enrollment_status`, `list_enrollments`, `enrollment_event_types`, `event_types`) execute inside explicitly serialized read-only SQLite transactions (`_serialized_read()`: `BEGIN IMMEDIATE` followed by read-only `ROLLBACK` on exit).
- **Strict linearization with revocation:** Because SQLite permits only one `BEGIN IMMEDIATE` transaction at a time (including in WAL mode, where plain `BEGIN DEFERRED` would still allow a concurrent writer to commit ahead of an in-flight snapshot reader), `_serialized_read()` establishes a strict total ordering between every read and `revoke_pair_enrollment()`:
  1. If a read acquires `BEGIN IMMEDIATE` first, a concurrent `revoke_pair_enrollment()` blocks until the read finishes session validation and task retrieval and releases its lock — revocation cannot commit between `_verify_bound_session()` and the task query.
  2. If `revoke_pair_enrollment()` acquires `BEGIN IMMEDIATE` first, any concurrent `list_pending()` or `read_task()` blocks until revocation commits, then observes `status = 'revoked'` and fails closed with `enrollment_revoked` (returning zero task data).
- As defense-in-depth inside `_serialized_read()`, bound `list_pending()` queries also `INNER JOIN pair_enrollments` requiring `status = 'active'` and `session_expires_at > now`.
- Canonical unordered pair key `pair_key = min(endpoint_a, endpoint_b) + "\0" + max(endpoint_a, endpoint_b)` plus a database-level partial unique index `CREATE UNIQUE INDEX idx_pair_enrollments_one_active ON pair_enrollments(pair_key) WHERE status = 'active'` guarantee at most **one** active enrollment per logical endpoint pair regardless of concurrent confirmations or swapped `(A, B)` / `(B, A)` ordering.
- Competing pending enrollments for the same pair are atomically marked `superseded` with cleared binding hashes as soon as a winner activates.
- Single-use challenge updates check `side_{a|b}_confirmed_at IS NULL` inside `BEGIN IMMEDIATE`, guaranteeing concurrent replays of the same challenge produce exactly 1 success and `N-1` `challenge_replayed` failures.

### Secret Hygiene & Ledger Minimization
- SQLite stores **only** SHA-256 digests (`challenge_a_hash`, `challenge_b_hash`, `binding_a_hash`, `binding_b_hash`).
- Plaintext challenges, plaintext `session_binding` tokens, OAuth bearer tokens, JWTs, cookies, and passwords are **never** stored in `pair_enrollments`, `enrollment_events`, `tasks`, or `task_events`.
- For local stdio endpoints, operators should store the one-time `session_binding` in a restricted file (`enroll_pair.py confirm --write-binding-file ...`) referenced via `CROSS_CONTEXT_SESSION_BINDING_FILE` so the model context never sees the binding secret and `external.json` never stores a plaintext token.

---

## 3. What This Mechanism Proves vs. What It Cannot Prove

### What it PROVES
| Property | Mechanism |
|---|---|
| **Deliberate bilateral operator opt-in** | Neither endpoint can activate a pair alone; the operator must create the pair out-of-band and deliver two distinct single-use challenges to both sides within a bounded TTL (`60..900s`). |
| **Dual-factor endpoint authorization** | Every task operation requires **both** the server-verified transport principal (`oauth:client_id\|subject` or `local:<scope>`) **and** possession of that endpoint's unique 256-bit `session_binding` secret bound to the active `session_id`. |
| **Same-account unauthorized chat resistance (without secret leak)** | A second conversation C using the same OAuth account as enrolled Conversation A cannot obtain `challenge_a` (already consumed) or `session_binding_a` (never stored in plaintext, never returned by `enrollment_status`), so C cannot read, claim, or submit tasks on A's bound session. |
| **Cross-endpoint & cross-session isolation** | Endpoint B cannot reuse Endpoint A's `session_binding_a`; tasks created in Session 1 cannot be read, claimed, or modified using Session 2; legacy unbound tasks (`enrollment_id IS NULL`) are never silently trusted in default bound mode. |
| **Immediate atomic revocation** | Revoking an enrollment wipes its binding hashes and linearizes atomically with every exchange read and mutation inside SQLite `BEGIN IMMEDIATE` transactions (revocation cannot commit between session validation and task retrieval, and no read or mutation can succeed after revocation commits). |
| **No ambiguous duplicate active bindings** | Enforced both in transaction logic and by SQLite's partial unique index `WHERE status = 'active'`. |

### What it CANNOT Prove (Explicit Non-Claims)
| Limitation | Reason |
|---|---|
| **Provider-attested conversation identity** | **Cannot** cryptographically prove that a remote WebUI provider routed a tool call from a specific chat thread URL/UUID, because current consumer WebUI OAuth/MCP connectors do not issue verifiable, provider-signed conversation-bound claims. |
| **Operator mis-delivery or manual token copying** | **Cannot** prevent an operator (or a compromised local client sharing the same OAuth account) from pasting a challenge or `session_binding` into an unintended chat thread under the same account. |
| **Prompt-injection exfiltration of tool-argument bindings on HTTP** | When a remote WebUI connector passes `session_binding` as a tool argument, the value enters that conversation's context. A prompt-injected model could echo it in text. Defense-in-depth still requires an attacker to **also** hold the matching authenticated OAuth principal (`oauth:client_id\|subject`) to use it, and operators can revoke the enrollment immediately. |
| **Autonomous provider wake-up or entitlement** | Cannot wake idle consumer WebUI chats or guarantee write-capable custom MCP permissions on ChatGPT/Claude/Gemini accounts. |
| **Execution authorization** | A valid enrolled session only authorizes **untrusted text exchange** in the Cross Context ledger — never shell execution, file writes, or Orchestra Supervisor job approval. |

---

## 4. Migration & Rollback Policy (No Silent Trust)

- **Default fail-closed:** `TaskStore`, `cross_context_mcp.py`, and `cross_context_http.py` all default to `require_session_binding=True`. Existing logical scope mappings (`CROSS_CONTEXT_BINDINGS` + `CROSS_CONTEXT_ALLOWED_TARGETS`, or `CROSS_CONTEXT_ACTOR_SCOPE` + `CROSS_CONTEXT_LOCAL_TARGETS`) are **no longer accepted on their own**.
- **Pre-existing tasks:** Existing SQLite databases are migrated non-destructively by adding nullable `enrollment_id` and `session_id` columns. Pre-existing rows retain `NULL` and are **rejected** in default bound mode rather than silently trusted.
- **Tool manifest re-approval (stdio / Orchestra proxy):** Because `confirm_enrollment` and `enrollment_status` were added to `TOOLS` (now 9 tools) and task tools accept optional `session_id`/`session_binding` parameters, operators must explicitly review and re-approve the updated manifest (`make_proxy_config.py ... --approve-existing`).
- **Explicit emergency rollback only:** Rollback to legacy unbound logical-scope mode requires explicitly setting `CROSS_CONTEXT_ALLOW_UNBOUND_LEGACY=1` in the gateway process environment (any value other than `0`/`1` fails closed at startup). Even when enabled, legacy unbound callers **still cannot read or mutate tasks created under an enrolled session** (`session_id IS NOT NULL`). Rollback degrades security back to account/client-level OAuth scoping only and should be treated as temporary maintenance.

---

## 5. Remaining Provider-Specific Live Acceptance Blockers

All automated verification in this PR uses local SQLite, real local stdio subprocesses, real loopback HTTP MCP SDK v2 servers, and in-memory RSA-signed JWKS fixtures. **No real external OAuth IdP or consumer WebUI account was tested.**

| Provider / Gate | Status | Blocking Prerequisites |
|---|---|---|
| **ChatGPT Custom MCP (remote OAuth)** | `NOT RUN / BLOCKED` | Real OIDC issuer + JWKS, approved public HTTPS tunnel forwarding `/mcp` + `/.well-known/oauth-protected-resource/mcp`, Business/Enterprise/Edu write-capable custom MCP entitlement, and live two-chat isolation test (enrolled Chat A vs. non-enrolled Chat C on same account). |
| **Claude Custom Connector (remote MCP)** | `NOT RUN / BLOCKED` | Account/organization remote MCP entitlement, real OAuth/PKCE flow against operator IdP, approved HTTPS tunnel, and live bilateral enrollment + revocation test. |
| **Gemini WebUI Connector** | `NOT RUN / BLOCKED` | Provider support for remote OAuth Custom MCP write connectors (not currently available as a general consumer WebUI connector). |
| **Provider-signed conversation identity claim** | `BLOCKED (Upstream Platform)` | Requires upstream provider OAuth/MCP protocols to sign an immutable `conversation_id` claim inside verified tokens; until providers ship this, bilateral enrollment + session binding remains the strongest honest boundary. |
