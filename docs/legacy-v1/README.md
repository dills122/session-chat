# Legacy v1 archive index

Git preserves the full v1 source retired after the first v2 protocol foundation.

## Canonical snapshot

- Tag: `legacy-v1`
- Peeled commit: `98178d943a201b61e61a79a79766c7f3599ca7a4`
- Snapshot date: 2026-08-16
- Retirement decision: [ADR 0006](../adr/0006-retire-v1-from-the-default-branch.md)

The tag includes the Angular frontend, NestJS/Socket.IO backend, Redis state,
shared TypeScript contracts, Docker/Rush tooling, tests, and the initial v2
design baseline. It predates the Rust protocol crate added by PR #247.

## Inspect or run the archived source

Inspect one file without changing the working tree:

```sh
git show legacy-v1:apps/chat-backend/src/chat/chat.gateway.ts
```

List the complete snapshot:

```sh
git ls-tree -r --name-only legacy-v1
```

Create a detached worktree when the old application itself is needed:

```sh
git worktree add --detach ../session-chat-legacy-v1 legacy-v1
```

The archived dependencies are historical and may contain known vulnerabilities.
Do not deploy or expose the snapshot without a fresh security review.

## What was preserved as documentation

- [Behavior and security lessons](BEHAVIOR_AND_LESSONS.md) covers product flow,
  events, state and security limits.
- [Evidence brief](EVIDENCE_BRIEF.md) traces the pivot through commits and their
  limitations.
- The [threat model](../THREAT_MODEL.md) identifies legacy attacks to prevent.

## What remains live on the default branch

At retirement, master retained v2 design and roadmap documents, ADRs (including
the superseded parallel build), `crates/session-protocol` and deterministic wire
tests, sealed invitation-provider research, AI Central setup and agent guidance.

The archive supports recovery without promising compatibility.
