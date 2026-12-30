# Windows Regression CI Operations Runbook

**Date:** 2026-12-30  
**Scope:** Operating and reviewing `.github/workflows/windows-regression.yml` and its GitHub Actions evidence.  
**Authority:** This runbook defines evidence handling; it does not authorize PR merges, releases, deployments, tunnels, or live provider acceptance.

## 1. Purpose and non-goals

The Windows Regression workflow has three independent runtime lanes:

| Lane | Runtime | Required evidence |
|---|---|---|
| Core Orchestra + Relay | Windows, Python 3.14, Node 24 | Root regression suite; relay and browser lifecycle tests must execute, not silently disappear |
| Cross Context stdlib | Windows, Python 3.14 | TaskStore, stdio Gateway, contention benchmark, and benchmark worker-cleanup regression modules pass; enrollment module is included when present |
| Cross Context HTTP + JWT/JWKS | Windows, isolated Python 3.13 venv | Protocol, signed-token, Streamable HTTP and enrollment tests pass when present |

A workflow result is not a universal project acceptance result. In particular, it does not prove live ChatGPT, Claude, or Gemini compatibility, provider-signed conversation identity, production readiness, or security of an untested integration base.

## 2. Evidence identity

Every CI statement must be tied to all of the following:

1. Repository: `MapManZ/WebUI_Control_AI`.
2. Workflow name and workflow run ID.
3. Exact `head_sha` tested by that run.
4. Trigger event and ref (PR head / push branch / manual dispatch).
5. Job name and job conclusion.
6. Raw log or artifact for the relevant job.
7. Runtime versions and exact test counts where the log exposes them.

Do not infer that a run tested the current PR head merely because it belongs to the same PR. A newer push may have superseded an earlier run. Do not attribute a result to a later SHA.

### Evidence vocabulary

| Term | Meaning |
|---|---|
| `PASS` | Exact-head job completed successfully and the required tests are visible in the raw log |
| `FAIL` | Exact-head job completed unsuccessfully; preserve the failure and log |
| `IN_PROGRESS` | Run or job has not completed; no pass/fail claim |
| `CANCELLED` | Run was cancelled or superseded; not a pass |
| `NO CI EVIDENCE` | No workflow run/status was found for the exact SHA |
| `SKIPPED` | Test/module was deliberately not executed; never count as a pass |
| `BLOCKED` | Required prerequisite or owner authorization is unavailable |

A successful workflow conclusion does not override an unexpected test skip, missing artifact, or missing required module.

## 3. Review procedure

For each PR head update:

1. Read the current PR metadata and record the exact head SHA.
2. Query workflow runs for that exact SHA and expected event.
3. If no run exists, report `NO CI EVIDENCE`; do not infer success from local results.
4. If a run exists, inspect its jobs and latest attempt.
5. For each job, record status and conclusion separately. If any job is in progress, keep the overall result pending.
6. For completed jobs, inspect the raw job log and uploaded artifact. Verify test counts, skips, warnings, runtime versions, and exit status.
7. Compare the run's tested SHA with the PR's current head again before publishing the result. If they differ, label the run historical/superseded.
8. Record any rerun as a separate run ID; never overwrite the earlier failure in the evidence history.

### Push / pull-request concurrency

The workflow concurrency group is keyed by the PR head branch name for `pull_request` events and `github.ref_name` for `push` events. These resolve to the same branch key for the same PR branch, so the later event cancels the earlier duplicate run. Treat the cancelled run as `CANCELLED`, not as partial evidence; use the surviving run's exact SHA and inspect all required jobs. Branches without a PR continue to use their own push branch key.

### Required lane checks

**Core Orchestra + Relay**
- Confirm Python and Node versions were recorded.
- Confirm the root suite actually ran and the test count is non-zero.
- Confirm the only explicit environment-bound skips are the three documented machine-bound acceptance cases.
- Confirm relay, extension document-binding, and context-continuity tests were discovered and executed on a base that contains them.
- A Core job failure blocks a green workflow claim even if both Cross Context jobs pass.

**Cross Context stdlib**
- Confirm `test_task_store`, `test_cross_context_mcp`, `test_benchmark_contention`, and `test_benchmark_worker_cleanup` are present and executed; all four are required modules and a missing module must fail the job.
- `test_benchmark_contention` runs its deterministic quick-profile scenarios in the stdlib lane. Do not substitute the longer standard benchmark profile for this regression gate.
- `test_benchmark_worker_cleanup` must cover later-worker spawn failure, stdin write failure, communication failure with a live sibling, and cleanup exceptions that must not mask the primary worker error.
- If `test_pair_enrollment` exists on the tested SHA, confirm it was included. If absent, record an integration-dependent skip.
- Keep `-W default` enabled and report warnings.

**Cross Context HTTP + JWT/JWKS**
- Confirm the isolated Python 3.13 environment was created from the checked-in requirements file.
- Confirm dependency versions are visible in the log.
- Confirm `test_pair_enrollment` is included when present.
- Confirm the bridge test is included only when its enrolled action-grant fixture exists; otherwise preserve the explicit baseline-dependent skip message.
- Confirm no live provider credentials or public tunnel were used.

## 4. Failure triage and rerun policy

Classify failures before proposing a change:

- **Workflow/bootstrap:** checkout, runtime setup, dependency installation, PowerShell, artifact upload.
- **Environment mismatch:** temp-path canonicalization, runner image, missing host executable, filesystem assumptions.
- **Test discovery/selection:** missing required module, unexpected skip, incorrect module path or count.
- **Product regression:** assertion, exception, protocol, authorization, lifecycle, or security invariant failure.
- **Flaky/concurrency:** timing-dependent failure requiring a deterministic reproduction before changing the test or product behavior.

For every failure, retain the first failing assertion/traceback, the test ID, exact SHA, runtime, and relevant preceding log lines. Do not suppress a failing test by adding it to the skip list merely to obtain a green workflow.

A rerun is appropriate only when the cause is plausibly transient infrastructure or after a code/workflow correction. Record why it was rerun and preserve both run IDs. A rerun of an unchanged deterministic failure is not a fix.

### PR #13 integration and Core preflight diagnostic

PR #13's test-only repairs for the five earlier Core baseline failures were merged into `main` (merge commit `8e5ead775157060f2d4ce680c2f372ce0b18ff16`). Hosted Windows Regression run [52747989707](https://github.com/MapManZ/WebUI_Control_AI/actions/runs/52747989707) tested main SHA `29e87299c4d3e18a9388dc1fab300110d9b0175e` after that integration:
- Core root suite: `Ran 385 tests`, `OK`; three documented machine-bound acceptance tests were explicitly skipped.
- The workflow job completed successfully. The separate non-gating Doctor/preflight diagnostic later reported unavailable runner-local tools and a missing private REA workspace, including an informational `ONE OR MORE CHECKS FAILED` line. Do not reinterpret that diagnostic as a unittest failure or as a live-provider acceptance result.
- Preserve the original five-failure history against its original SHA; do not rewrite historical evidence using the later green integrated run.
- Any future claim must still cite its own exact tested SHA and raw job log.

## 5. Artifact and log handling

The workflow uploads per-lane text logs with a 14-day retention period. Reviewers should retrieve artifacts promptly after completion and retain only sanitized evidence in durable project records.

Before quoting or attaching logs:
- check for tokens, session bindings, OAuth values, private paths, personal data, and environment secrets;
- do not copy credentials into PR comments or committed documentation;
- quote only the minimum lines needed to establish test identity, result, warning, or failure;
- if an artifact is missing, report the missing artifact explicitly even if the job conclusion is success.

The CI workflow must remain least-privilege and must not use provider credentials, private browser profiles, local operator services, or externally reachable tunnels.

## 6. Evidence record template

Use this compact record in PR comments or handoffs:

```text
Workflow:
Run ID / URL:
Trigger event:
PR number (if applicable):
Tested head SHA:
Current PR head SHA:
Relationship: exact-current-head | historical | superseded
Job:
Job status / conclusion:
Runtime:
Test count: passed / failed / skipped (as reported by log)
Warnings:
Artifact:
Disposition: PASS | FAIL | IN_PROGRESS | CANCELLED | NO CI EVIDENCE | BLOCKED
Notes / follow-up:
```

For a multi-job workflow, publish one record per job plus an overall disposition. The overall disposition is `PASS` only when every required job is complete and passing on the same exact head, with required coverage present and no unexplained skips.

## 7. Separation from higher acceptance gates

Keep these gates separate:

1. **Source review:** exact-SHA code inspection.
2. **Automated CI:** reproducible tests on a hosted runner.
3. **Clean-archive verification:** independent execution from a source archive without workstation-only state.
4. **Live provider acceptance:** real provider account, OAuth, network path, and two-context isolation; requires separate Project Owner authorization.
5. **Production activation:** separate operational approval and deployment controls.

Passing one gate does not imply passing another. CI must never open a tunnel, expose an endpoint, or attempt live provider acceptance.

## 8. Ownership

- WebUI owns this runbook and its CI evidence interpretation.
- AGY owns its implementation branches and developer-local test evidence.
- Independent Gatekeeper review is scoped to the exact source SHA and does not merge code.
- Project Owner retains merge, release, deployment, tunnel, provider-access, and production-activation authority.
