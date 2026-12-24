# ADR 0006: Retire v1 from the default branch

Status: accepted; supersedes ADR 0004 only on source-tree coexistence

Date: 2026-08-16

## Context

ADR 0004 deferred retirement through encrypted end-to-end success. PR #247
demonstrated independent Rust CI, bounded canonical envelopes and negative
parser tests. No repository evidence justified maintaining Rush, Angular,
NestJS, Socket.IO, Redis, Docker, browser tests and deployments for active
migration. Git and the annotated tag preserve history and UX more faithfully
than a copied tree.

## Decision

Remove v1 runtime and dedicated tooling from `master` in one reviewable follow-up
PR. Preserve these items first.

1. Complete source and tests at `legacy-v1`, peeled to
   `98178d943a201b61e61a79a79766c7f3599ca7a4`.
2. An [archive index](../legacy-v1/README.md) with exact inspection and worktree
   commands, product flow, events, state, security failures and lessons, plus an
   evidence brief citing paths and commits.
3. The root MIT license.

Keep v2 designs, ADRs, Rust workspace, sealed invitation-provider spike and AI
Central integration. Align CI and guidance with retained code only. Forbid
`legacy/` copies, published builds, shims and v2 reuse of Socket.IO/JWT
structures.

## Consequences

Master loses runnable chat UI and network service at retirement, along with v1
dependency, CI and attack-surface obligations. Inspect history via tag and docs.
Running v1 requires a detached worktree and fresh security review.

ADR 0004's two-person capability-only in-memory headless scope and evidence
still apply. Future desktop UI starts fresh around proven contracts, leaving
Angular undecided.

## Alternatives considered

### Keep v1 beside v2 until the complete encrypted milestone

Rejected as costly and misleading. Phase 1 requires no runtime compatibility.

### Move v1 into a `legacy/` directory

Rejected as duplicate history retaining unnecessary dependency and security
scanning.

### Export a source archive into the repository

Rejected for drift risk and harder review, search and patching.

## Recovery

Use `git worktree add --detach ../session-chat-legacy-v1 legacy-v1` without
touching this checkout. Retirement remains reversible without ongoing
compatibility guarantees.
