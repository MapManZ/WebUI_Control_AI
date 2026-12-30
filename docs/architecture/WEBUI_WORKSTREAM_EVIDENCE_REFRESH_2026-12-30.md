# WebUI Workstream Evidence Refresh — 2026-12-30

**Repository:** `MapManZ/WebUI_Control_AI`  
**Main revision verified:** `29e87299c4d3e18a9388dc1fab300110d9b0175e`  
**Purpose:** Preserve exact-revision integration and hosted CI evidence after the AGY implementation PRs and WebUI CI/runbook PRs were merged. This is an evidence snapshot, not production authorization.

## 1. Integrated PR state

The following PRs are confirmed merged into `main`:

| PR | Workstream | Merge commit |
|---|---|---|
| #3 | AGY — Tab lifecycle | `d17e6268fc8cdf7c5936fa49270fe252c19e488d` |
| #7 | AGY — Pair enrollment | `8b3ac6e97084e0dd2aa7e47785d7fa4afcd2c859` |
| #11 | WebUI — Windows regression CI | `4a35c72418e182b2a3c1639c0ac5d558d30aab73` |
| #12 | AGY — TaskStore contention benchmark | `29e87299c4d3e18a9388dc1fab300110d9b0175e` |
| #13 | AGY — Core baseline test fixes | `8e5ead775157060f2d4ce680c2f372ce0b18ff16` |
| #14 | WebUI — Roadmap status refresh | `b5c80855d8783093e86643b891052adeff1644a7` |
| #15 | WebUI — CI operations runbook | `90219feea801f322822e850cb7ef72be45e7ecd6` |

PRs #4 and #6 are also present in the recent mainline merge history:
- #4 merge: `089d01870eafb9d7e7ec1b5eb020d534cdc9c302`
- #6 merge: `6fc47bdc8eb15a248ec97c23f9bc1c900290b121`

Issue #5 remains OPEN. Its implementation PR #7 is merged, but issue closure and any provider-level acceptance remain separate owner decisions.

## 2. Windows Regression CI — exact-main evidence

- Workflow: `.github/workflows/windows-regression.yml`
- Run: [52747989707](https://github.com/MapManZ/WebUI_Control_AI/actions/runs/52747989707)
- Trigger: `push` to `main`
- Exact tested head: `29e87299c4d3e18a9388dc1fab300110d9b0175e`
- Run conclusion: **SUCCESS**
- All three jobs completed successfully:

| Job | Test evidence from raw job log | Result |
|---|---:|---|
| Core Orchestra + Relay (Python 3.14 / Node 24) | 385 tests, 100.174 s; 3 environment-bound acceptance tests explicitly skipped | **PASS** |
| Cross Context stdlib (Python 3.14) | 40 discovered; 39 passed, 1 optional HTTP-dependent test skipped | **PASS** |
| Cross Context HTTP + JWT/JWKS (Python 3.13 isolated) | 70 protocol tests + 3 Orchestra proxy bridge tests | **PASS** |

Artifacts were uploaded for all three lanes:
- [Core regression log](https://github.com/MapManZ/WebUI_Control_AI/actions/runs/52747989707/artifacts/18239658831)
- [Cross Context stdlib log](https://github.com/MapManZ/WebUI_Control_AI/actions/runs/52747989707/artifacts/18239309433)
- [Cross Context HTTP log](https://github.com/MapManZ/WebUI_Control_AI/actions/runs/52747989707/artifacts/18238639453)

### Core diagnostic caveat

The Core test runner ended with `Ran 385 tests` and `OK`, and the GitHub Actions job concluded SUCCESS. The same log also contains the output of a non-gating preflight doctor report showing unavailable optional/local tools and a missing machine-specific protected REA path. Those diagnostics did not fail the test runner or workflow job; they are **not** evidence that those tools or the protected path are available on the hosted runner. The three environment-bound acceptance tests remain skipped, not passed.

A separate push run, [52748275547](https://github.com/MapManZ/WebUI_Control_AI/actions/runs/52748275547), was cancelled by workflow concurrency while subsequent mainline updates were arriving. It is not a test failure and is not used as acceptance evidence.

## 3. Evidence classification

- **Hosted CI:** PASS for all three workflow jobs on exact main SHA `29e87299c4d3e18a9388dc1fab300110d9b0175e`.
- **Core regression:** 385/385 executed tests passed; 3 environment-bound acceptance tests were skipped.
- **Cross Context stdlib:** 39 passed; 1 optional HTTP-dependent test skipped (40 discovered).
- **Cross Context HTTP/JWT + bridge:** 73/73 passed across the two test invocations.
- **Live ChatGPT / Claude / Gemini acceptance:** NOT RUN / BLOCKED. Hosted CI does not authenticate to live provider accounts or prove provider-specific conversation identity.
- **Production acceptance:** NOT RUN. CI success is not release or production authorization.

## 4. Remaining owner gates

1. Project Owner decides whether Issue #5 can be closed after reviewing the merged pair-enrollment implementation and its remaining provider-boundary limitations.
2. Project Owner decides when and how to perform authorized live-provider acceptance. No credentials, cookies, private conversation content, or provider secrets belong in GitHub evidence.
3. Project Owner retains final authority over release, deployment, tunnel exposure, and production activation.

No production operation, provider credential use, tunnel exposure, release, or deployment is authorized by this document.
