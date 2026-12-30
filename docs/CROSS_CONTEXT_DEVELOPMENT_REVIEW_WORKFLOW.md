# Cross-Context Development & Independent Review Workflow

**Document ID:** `GOV-CROSS-CONTEXT-DEV-REVIEW-20261230`  
**Status:** Proposed for adoption through PR review  
**Applies to:** WebUI Control AI repository and collaborating development/review contexts  
**Repository:** `MapManZ/WebUI_Control_AI`  
**Owner / final authority:** Project Owner

## 1. Purpose

This document establishes a shared operating workflow for multiple AI development and review contexts working on the same repository. Its purpose is to let AGY Develop and the Independent Gatekeeper exchange implementation, review findings, fixes, and evidence directly through GitHub, without requiring the Project Owner to relay routine technical information by copy/paste.

This is a collaboration and delivery process. It does not create an always-on agent, guarantee background execution, or grant one context control over another context's runtime.

## 2. Roles and responsibilities

### 2.1 Project Owner

The Project Owner:
- Owns product direction, priorities, scope, and final acceptance decisions.
- Authorizes material scope changes, merges to protected/default branches, releases, production-impacting actions, and other explicitly reserved operations.
- Resolves product or architecture trade-offs when the development and review contexts cannot establish a safe, evidence-based resolution.
- Does not act as a routine courier for GitHub PR descriptions, diffs, review comments, or test logs when the collaborating contexts can access them directly.

### 2.2 AGY Develop — Implementation Owner

AGY Develop:
- Owns implementation, bug fixes, refactoring, documentation updates, and developer-side tests within the approved project scope.
- Reads this workflow and the current project plans / handoff documents before starting or resuming work.
- Uses a dedicated feature branch and publishes changes to GitHub through a PR; keeps commits scoped and reviewable.
- Provides a concise PR description, changed-file summary, rationale, exact test commands, exit codes, and links to raw logs or artifacts.
- Responds to review findings by fixing the issue or explaining, with evidence, why a finding is not applicable.
- Requests clarification from the Project Owner when requirements, scope, or authority are ambiguous.
- Does not merge its own work into the default branch unless the Project Owner has explicitly delegated that authority for the specific task.

### 2.3 Independent Gatekeeper — Review Owner

The Independent Gatekeeper:
- Independently reviews the exact PR head SHA, not an assumed or stale local copy.
- Reviews architecture, security boundaries, correctness, concurrency, compatibility, maintainability, regression risk, and test/evidence quality.
- Posts actionable findings directly to the relevant GitHub PR as review comments or a formal review when the available integration supports it.
- Re-checks the updated head after AGY Develop publishes fixes.
- Clearly distinguishes:
  - source/code review;
  - tests personally executed by the Gatekeeper;
  - tests reported by AGY Develop;
  - CI results;
  - live E2E evidence;
  - operator / Project Owner approval.
- Does not claim tests, CI, browser sessions, or local actions were performed unless they were actually performed and evidenced.
- Does not merge PRs or authorize production actions without explicit authority.

## 3. GitHub is the shared handoff and evidence channel

GitHub is the shared source of truth for cross-context code collaboration:
- Feature branches and commit SHAs identify the exact implementation under review.
- Pull requests contain the scope, rationale, changed files, test evidence, and review discussion.
- Review comments and requested changes are posted directly to the PR whenever supported.
- Follow-up fixes are pushed to the same PR branch unless a separate PR is justified by scope, dependency, or release sequencing.
- Each context must refresh the current PR state and head SHA before acting. Never assume that another context's local checkout or chat transcript is current.

The Project Owner should not need to copy/paste PR content or test output between contexts when GitHub access is available. If a context lacks the required GitHub permission or tool, it must state that limitation and request the minimum necessary access or evidence; it must not pretend to have communicated with the other context.

## 4. Standard development and review lifecycle

```text
Project Owner sets / approves scope
        |
        v
AGY Develop reads plan + this workflow
        |
        v
AGY Develop implements on feature branch
        |
        v
AGY Develop publishes GitHub PR + evidence
        |
        v
Independent Gatekeeper reviews exact PR head
        |
        +---- Changes requested ----> AGY Develop fixes and updates PR
        |                                  |
        |                                  +---- Gatekeeper re-reviews
        |
        +---- Accepted --------------> Project Owner decision
                                           |
                                           v
                                  Explicit merge authorization
                                           |
                                           v
                                  Merge + post-merge verification
```

### Required PR contents

Every implementation PR should include, as applicable:
1. Problem statement and intended outcome.
2. Scope and explicit out-of-scope items.
3. Design / implementation summary and important trade-offs.
4. Changed files and relevant migration or compatibility notes.
5. Tests run, exact commands, environment, exit codes, and test totals.
6. Evidence links or artifacts for security, concurrency, integration, and live E2E claims.
7. Known limitations, unresolved risks, and follow-up work.
8. Confirmation that no protected workspace or unrelated repository was modified.

### Review outcomes

Use clear review outcomes:
- **ACCEPTED — Code Review:** no blocking source-level findings remain. This does not imply tests were independently run or that the PR is approved to merge.
- **CHANGES REQUESTED:** one or more actionable blocking findings remain.
- **NOT VERIFIED:** evidence, environment, or access is insufficient to support an acceptance claim.
- **ACCEPTED — Test / E2E Evidence:** use only for the specific tests or E2E scenarios actually executed and verified by the reviewer.

A review must identify the reviewed head SHA. If the PR head changes after review, the previous review does not automatically cover the new changes.

## 5. Test and evidence integrity

- Test claims must identify who ran the test: AGY Develop, Gatekeeper, or CI.
- Report exact command, environment, timestamp where relevant, exit code, and test totals.
- Preserve failed runs and retest evidence separately. Do not replace or rewrite failure evidence to make a later run appear continuously green.
- A passing unit test suite is not proof of live browser integration, security under real conditions, or production readiness.
- A source-level review is not a test execution result.
- Empty CI status or absent workflow runs must be reported as **no CI evidence**, not PASS.
- Screenshots, DOM captures, logs, and artifacts must be tied to the exact commit / PR head and test run when practical.
- Redact credentials, session tokens, cookies, private user data, and other secrets from PR comments and artifacts.

## 6. Branch, commit, and merge controls

- AGY Develop may create and push feature branches for approved implementation work and open/update PRs.
- Keep unrelated work out of the same PR. Prefer separate PRs for independently reviewable changes or different risk profiles.
- Do not force-push shared branches or rewrite history in a way that invalidates another context's work without coordination.
- Do not merge a PR, push directly to the default branch, create a release, or deploy to production without explicit Project Owner authorization, unless that authority has been specifically delegated in writing for the exact action.
- Gatekeeper review acceptance is a technical review result, not merge authorization.
- Before merge, verify the PR head SHA, base branch, review outcome, required checks, and unresolved conversations. After merge, verify the merge commit and relevant post-merge checks.

## 7. Workspace and security boundaries

The following existing project boundaries remain in force:
- Work only inside the explicitly authorized WebUI Control AI repository / workspace.
- Do not modify AGY's local worktree from another context. Collaborate through GitHub branches and PRs.
- Do not access or modify protected workspaces, protected repositories, private browser profiles, or protected local services.
- Use only the dedicated, authorized browser profile for project testing.
- Preserve localhost binding, authentication, CSRF / Origin / Host validation, path guards, and other existing security controls. Never weaken a control merely to make a test pass.
- Stop and report if repository identity, branch, workspace path, or protected-boundary status is uncertain.
- Never include secrets or sensitive local paths in public artifacts unless explicitly approved and necessary.

## 8. Context continuity and operating limitations

At the start of each development or review session:
1. Read this workflow and the relevant current plan / handoff.
2. Refresh GitHub PR and branch state.
3. Identify the current task, base/head SHA, previous review findings, and outstanding evidence.
4. Continue only within the approved scope and the permissions actually available.

A context may work only while its session and tools are active. This workflow does not guarantee that AGY Develop or Gatekeeper will run continuously, wake another context, or autonomously perform work between sessions. Any scheduled or always-on execution must be provided by a separately configured and authorized automation system.

If a context cannot access GitHub or a required artifact, it must report the limitation precisely. The other context should publish the required information to the shared PR / repository rather than relying on informal chat relay.

## 9. Current adoption and immediate continuation

- This document is introduced as a separate documentation PR so it can be reviewed without mixing governance changes into implementation PRs.
- Existing implementation PRs remain separate and must not be merged as a side effect of adopting this workflow.
- AGY Develop should read this document and the current implementation PR / plan, then continue the approved engineering work on its existing feature branch where appropriate.
- The current open implementation PR and its latest head SHA must be checked live before further work; this document does not declare that PR accepted or authorize its merge.
- After this document is merged, future development and review contexts should treat it as the default collaboration workflow unless the Project Owner explicitly supersedes it.

## 10. Definition of successful collaboration

The workflow is operating correctly when:
- AGY Develop can implement and publish reviewable changes without waiting for the Project Owner to relay technical context.
- Gatekeeper can inspect the PR directly and post findings to GitHub.
- AGY Develop can address findings in the same shared PR and Gatekeeper can verify the new head.
- Test and acceptance claims retain clear provenance.
- The Project Owner retains control over scope decisions and merge / production authorization.
- No context claims autonomous background activity or permissions it does not have.
