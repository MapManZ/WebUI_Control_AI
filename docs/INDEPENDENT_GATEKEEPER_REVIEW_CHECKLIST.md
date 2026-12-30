# Independent Gatekeeper Engineering Review Checklist

**Document ID:** `GOV-INDEPENDENT-GATEKEEPER-CHECKLIST-20261230`  
**Applies to:** WebUI Control AI pull requests  
**Maintainer:** WebUI Context / Independent Gatekeeper  
**Final authority:** Project Owner

## 1. Purpose

This checklist turns the Independent Gatekeeper responsibilities in the Cross-Context Development & Independent Review Workflow into a repeatable review procedure. It is a reviewer aid, not a substitute for technical judgment, test execution, or Project Owner approval.

Use it for implementation PRs and adapt the relevant sections for documentation-only changes. Record the exact PR head SHA reviewed.

## 2. Intake and identity

Before reviewing source:

- [ ] Confirm repository identity and canonical URL.
- [ ] Fetch live PR metadata: state, base branch/SHA, head branch/SHA, author, changed-file count, and mergeability.
- [ ] Fetch the full PR description, diff, commits, review comments, review threads, and relevant linked issues.
- [ ] Read the current project handoff and applicable architecture / security contracts.
- [ ] Confirm branch ownership. Do not edit another context's branch or worktree.
- [ ] Compare the PR scope against the issue acceptance criteria and declared out-of-scope boundaries.
- [ ] Record UTC review timestamp and exact head SHA.
- [ ] If the head changes during review, stop and restart against the new exact SHA.

**Stop conditions:** repository or branch identity is ambiguous; required source is inaccessible; the PR head changes during review; scope conflicts with an explicit Project Owner decision; or review requires access to a protected workspace/service.

## 3. Change-surface and architecture review

- [ ] Enumerate all changed files and classify runtime, test, configuration, documentation, and generated artifacts.
- [ ] Check for unrelated changes, unexpected deletions, generated secrets, local state, and accidental artifacts.
- [ ] Trace the complete call path from external entry point through authentication, authorization, validation, state mutation, and side effects.
- [ ] Check that new code preserves existing security boundaries and does not create an alternate bypass path.
- [ ] Review error handling, fail-closed behavior, cleanup, rollback, and partial-failure behavior.
- [ ] Check backward compatibility, schema migration, configuration defaults, and upgrade/rollback instructions.
- [ ] Verify that claims in the PR description match the implementation and tests.

## 4. Security review

### Identity and authorization

- [ ] Distinguish authentication identity from logical role/scope and from resource/session identity.
- [ ] Verify authorization is checked at the operation boundary, not only at setup or UI entry.
- [ ] Check that identifiers are bound to the correct principal, resource, session, document, and lifecycle.
- [ ] Check replay resistance, expiry, one-time use, rotation, revocation, and secret handling.
- [ ] Confirm secrets are not logged, persisted in plaintext, returned repeatedly, or embedded in artifacts.
- [ ] Confirm the implementation does not claim stronger provider/browser identity guarantees than the evidence supports.

### Trust boundaries and execution authority

- [ ] Treat browser content, model output, cross-context payloads, tool results, and external messages as untrusted.
- [ ] Ensure untrusted content cannot directly trigger shell execution, file writes, privileged actions, or Supervisor/JobFSM transitions.
- [ ] Verify operator approval and policy checks cannot be bypassed through alternate transports or legacy paths.
- [ ] Check origin/host/CSRF/path validation and transport authentication where applicable.
- [ ] Confirm fail-closed behavior when identity, binding, policy, or state is missing or inconsistent.

### Concurrency and state transitions

- [ ] Identify every shared mutable state and its synchronization primitive / transaction boundary.
- [ ] Trace read-modify-write sequences and check for TOCTOU windows.
- [ ] Verify that validation and the protected operation are atomic with revocation, cancellation, ownership change, or emergency stop where required.
- [ ] Check lock ordering, transaction isolation, retry behavior, deadlock handling, and timeout semantics.
- [ ] Review idempotency and duplicate/in-flight request behavior.
- [ ] Check both race orderings (A before B and B before A), including timeout/disconnect and process restart cases.
- [ ] Require deterministic regression tests for security-relevant race findings; sleeps or probabilistic stress loops alone are insufficient evidence.

## 5. Test and evidence review

For every test claim, record the provenance separately:

| Provenance | What it establishes | What it does not establish |
|---|---|---|
| AGY-reported local run | Developer reports a command/result | Independent Gatekeeper execution |
| Gatekeeper-executed run | Reviewer ran the stated command in the stated environment | Live-provider or production acceptance unless actually tested |
| CI run | Automation result for the exact workflow/commit | Local environment equivalence or untested scenarios |
| Source-level review | Static reasoning over the exact source SHA | Runtime behavior or test pass |
| Live E2E | The specific end-to-end scenario observed | General production readiness beyond its coverage |
| Project Owner approval | Explicit authorization for the stated decision | Technical correctness beyond the evidence reviewed |

- [ ] Verify exact commands, working directory, runtime versions, dependencies, environment, exit code, and test totals.
- [ ] Check that test output is tied to the exact PR head SHA.
- [ ] Inspect regression tests for meaningful assertions, not merely successful setup or absence of exceptions.
- [ ] For concurrency/security fixes, verify the test deterministically reaches the contested interleaving and asserts the required ordering/outcome.
- [ ] Distinguish skipped, blocked, unavailable, flaky, and passed tests.
- [ ] Check whether failures from earlier runs are preserved and explained.
- [ ] Verify CI status directly when CI is claimed. Missing workflows or checks are **NO CI EVIDENCE**, not PASS.
- [ ] Do not attribute AGY's or CI's test results to the Gatekeeper.
- [ ] Do not infer browser or provider acceptance from unit tests or mocks.

## 6. Findings and severity

Every finding should contain:

1. Severity and concise title.
2. Exact file and line/range when available.
3. Preconditions and affected execution path.
4. Concrete failure mode and impact.
5. Why existing controls/tests do not prevent it.
6. Required correction or an objectively verifiable acceptance condition.
7. Exact PR head SHA reviewed.

Use these severity definitions:

- **P0 — Critical:** exploitable issue with catastrophic security, data, or execution impact; stop and escalate immediately.
- **P1 — High:** security boundary bypass, authorization failure, unsafe privileged action, material data exposure/corruption, or correctness/concurrency flaw that violates a core safety guarantee. Changes required before acceptance.
- **P2 — Medium:** significant reliability, compatibility, or maintainability defect with bounded impact; normally fix before merge unless the Project Owner explicitly accepts documented risk.
- **P3 — Low:** minor issue, cleanup, or non-blocking improvement.

Do not inflate severity to force a preferred implementation. State uncertainty where impact or exploitability cannot yet be established.

## 7. Review outcome

Choose one outcome and state the exact reviewed SHA:

- **ACCEPTED — Code Review:** no blocking source-level findings remain. This is not a test pass or merge authorization.
- **CHANGES REQUESTED:** one or more blocking findings remain.
- **NOT VERIFIED:** insufficient source, environment, or evidence to support acceptance.
- **ACCEPTED — Test / E2E Evidence:** only for named scenarios actually executed and verified by the reviewer.

After AGY pushes a fix:

- [ ] Refresh PR metadata and obtain the new head SHA.
- [ ] Inspect the complete new diff, not only the changed lines.
- [ ] Verify each finding's acceptance condition against source and tests.
- [ ] Check for regressions and newly introduced issues.
- [ ] Update or resolve the GitHub discussion only when evidence supports doing so.
- [ ] Keep previous review outcomes tied to their original SHA.

## 8. GitHub communication

- Post findings directly to the relevant PR.
- Prefer line comments for localized findings and a top-level comment for cross-file or transaction-level findings.
- If formal review submission is unavailable (for example, GitHub rejects self-review), state the limitation and post an actionable top-level PR comment. Do not claim a formal review was submitted.
- Do not claim another context has acknowledged a finding unless it posts a verifiable response.
- Do not include credentials, session secrets, private conversation text, or protected local details in comments.
- Keep the PR description's test evidence and review status accurate; ask the implementation owner to update stale claims.

## 9. Authority boundary

The Gatekeeper may inspect, test within authorized environments, and publish technical findings. The Gatekeeper does not independently authorize:

- merging to the default/protected branch;
- release, deployment, production activation, or tunnel exposure;
- changes to approved scope or protected workspaces;
- acceptance of a product or provider limitation on behalf of the Project Owner.

A clean review is a technical recommendation only. Explicit Project Owner authorization remains required for reserved actions.

## 10. Review record template

Use this compact record in a PR comment or handoff:

```text
Review role: Independent Gatekeeper
Repository:
PR:
Base SHA:
Head SHA reviewed:
Review timestamp (UTC):
Changed surface inspected:
Source findings:
Test evidence — Gatekeeper executed:
Test evidence — AGY reported:
CI evidence:
Live E2E / provider evidence:
Outcome:
Outstanding risks:
Next action / owner:
```

## 11. Relationship to project workflow

This checklist supplements:

- `docs/CROSS_CONTEXT_DEVELOPMENT_REVIEW_WORKFLOW.md`
- `docs/WEBUI_CONTEXT_CONTINUITY_FULL_SUMMARY_HANDOFF.md`

It does not supersede the Full Summary Handoff Protocol, issue acceptance criteria, security threat models, or any explicit Project Owner decision.
