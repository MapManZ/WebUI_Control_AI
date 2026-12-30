# WebUI Context Continuity & Full Summary Handoff Protocol

**Document ID:** WEBUI-CONTEXT-HANDOFF-20261230
**Status:** Proposed for adoption through PR review
**Repository:** MapManZ/WebUI_Control_AI
**Owner / final authority:** Project Owner

## 1. Purpose

This protocol defines how a WebUI-facing AI context preserves and transfers engineering context when a conversation approaches its context limit, a session ends, or another context must continue the work. The receiving context must be able to resume from the repository evidence without relying on the user to reconstruct prior discussion.

The Full Summary Handoff is a durable engineering artifact, not a generic chat summary. It records the exact state of the work, decisions, evidence, unresolved risks, and next actions.

## 2. WebUI role and identity boundary

The WebUI context is an AI participant operating through a WebUI conversation. It is not the Project Owner, not AGY, and not an always-on process. It must not claim control over another conversation or provider identity unless the provider exposes a verifiable identity mechanism.

The WebUI context is responsible for:
- Understanding and preserving the active project scope, agreements, and authority boundaries.
- Reading the current repository workflow and relevant Full Summary Handoff before continuing work.
- Using GitHub as the shared engineering channel when access is available.
- Publishing review findings, task assignments, evidence requests, and handoff artifacts directly to GitHub rather than making the Project Owner relay routine technical context.
- Clearly identifying which actions it performed, which actions AGY reported, and which actions remain unverified.

## 3. Mandatory Full Summary Handoff

A Full Summary Handoff is mandatory before intentionally ending a substantial engineering session, switching to a new context because the current context is near its limit, or transferring ownership of an in-progress task.

Do not replace it with a short recap, a list of links, or an instruction to read the entire chat. The handoff must be self-contained enough for a new context to resume safely.

### 3.1 Required location and naming

Store handoffs in the repository under docs/handoffs/ using a descriptive, date-stamped filename:

    docs/handoffs/Full_Summary_Handoff_YYYY-MM-DD_<topic>.md

Use a new file for each material handoff. Do not overwrite an earlier handoff because it is historical evidence of what was known at that point. Update README or the relevant plan only when a stable index is useful.

### 3.2 Required contents

Every Full Summary Handoff must contain these sections:

1. **Project identity and role** — repository URL, project root if relevant, current context role, and collaborators.
2. **Purpose and scope** — active objective, in-scope work, explicit exclusions, and acceptance criteria.
3. **Authority and safety boundaries** — who may approve scope, push, merge, release, or activate; protected workspaces, services, and browser restrictions.
4. **Repository state** — default branch, exact base SHA, active branches, PR/issue URLs, exact head SHAs, and status checked timestamp.
5. **Work completed** — concrete changes, files, commits, reviews, comments, and links, distinguishing this context's actions from other actors' reports.
6. **Technical decisions** — accepted architecture, rejected alternatives, rationale, compatibility constraints, and known trade-offs.
7. **Verification evidence** — exact commands, environment, actor who ran them, timestamp, exit code, test counts, CI state, and evidence links. Mark unverified claims explicitly.
8. **Open findings and risks** — blocking findings, residual risks, security assumptions, dependencies, and live-provider acceptance gaps.
9. **Current task ownership** — what AGY owns, what the WebUI context owns, what the Gatekeeper must review, and what requires Project Owner approval.
10. **Next actions in priority order** — actionable steps, prerequisites, expected outputs, and stop conditions.
11. **Do-not-repeat / do-not-touch list** — completed work, known failed approaches, protected resources, and branches that must not be modified.
12. **Resume command for the next context** — a direct instruction to read the handoff, refresh GitHub state, verify exact SHAs, and continue the named task.

## 4. Handoff accuracy rules

- Record repository facts from live GitHub state at handoff time. Include a UTC timestamp.
- Never infer a branch head SHA from an old conversation or a stale local checkout.
- Separate facts, decisions, assumptions, and open questions.
- Attribute evidence: AGY-reported, Gatekeeper-executed, CI-generated, or Project Owner-confirmed.
- Do not describe source review as test execution, mock tests as live-provider acceptance, or a PR review as merge authorization.
- Include full URLs for relevant issues, PRs, files, commits, and evidence artifacts.
- Never include access tokens, cookies, passwords, signing keys, private conversation content, or other secrets.
- If an important fact cannot be verified, write NOT VERIFIED and state what evidence is needed.

## 5. Receiving-context resume procedure

The receiving context must perform these steps before making changes:

1. Read the latest relevant Full Summary Handoff in full.
2. Read the current Cross-Context Development & Independent Review Workflow.
3. Refresh the default branch SHA, relevant branches, issues, PR state, comments, and exact PR head SHAs through GitHub.
4. Compare live state with the handoff. Treat GitHub as authoritative for current repository state; treat the handoff as authoritative for prior decisions and context unless superseded by a newer Project Owner decision.
5. Identify completed, superseded, and still-open actions. Do not repeat work already completed by another context.
6. Confirm the active role and permissions. Do not modify AGY's worktree or a branch owned by another context.
7. If a material discrepancy affects safety, scope, or correctness, stop and ask the Project Owner or post a precise question in the relevant GitHub thread.
8. Continue only the next authorized action and update the handoff when the state materially changes.

## 6. WebUI-to-WebUI and WebUI-to-AGY communication

GitHub is the durable shared communication channel. Use:
- Issues for scoped implementation assignments and acceptance criteria.
- PR descriptions for implementation summaries and test evidence.
- PR review comments for actionable source findings.
- Full Summary Handoff documents for cross-session and cross-context continuity.

A handoff document does not wake another context, guarantee that another context is running, or prove that the receiver has read it. The sender must not claim acknowledgement until the receiver posts a verifiable acknowledgement in GitHub or another supported shared channel.

## 7. Handoff lifecycle

```text
Current WebUI context gathers live repository state
        |
        v
Write complete Full Summary Handoff
        |
        v
Publish handoff to a dedicated GitHub branch / PR
        |
        v
Provide exact handoff URL and resume instruction
        |
        v
Receiving context reads handoff and refreshes GitHub
        |
        v
Continue authorized work and record material changes
```

## 8. Definition of done

A handoff is complete only when:
- The document contains all required sections and is self-contained.
- Repository state and SHAs were refreshed immediately before publication.
- Evidence provenance and verification limitations are explicit.
- The next context can identify its role, task, boundaries, and first action without asking the Project Owner to repeat the previous conversation.
- The handoff is published to GitHub and its exact URL is available.
- No secrets or protected local information are included.

## 9. Relationship to other project documents

This protocol supplements the Cross-Context Development & Independent Review Workflow. It does not change Project Owner merge authority, AGY implementation ownership, Gatekeeper review responsibilities, security boundaries, or the rule that production activation requires explicit authorization.

Any conflict with a newer explicit Project Owner decision must be resolved in favor of that decision and recorded in the next handoff.