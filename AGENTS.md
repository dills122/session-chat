# Session Chat

Build an open, self-hostable platform for temporary, end-to-end encrypted
conversations between two people. Support independent clients and replaceable
services without requiring accounts or building a social graph. Minimize
metadata and retention. Use synthetic data only.

Follow the [product](docs/PRODUCT_V2.md) and [queue](docs/ROADMAP_V2.md#build-queue).
Prove [first contact](docs/plans/FIRST_CONTACT_GAP_REVIEW.md), refusal and
recovery headlessly on both sides before another UI or SDK. The terminal is
experimental. Limit claims to [evidence](docs/INDEPENDENT_AUDIT_BRIEF.md).
Never infer anonymity, deletion, interoperability or production readiness.

## Security requirements

Use the [security invariants](docs/SECURITY_INVARIANTS.md) to identify the
owner, forbidden side effects and evidence limits for changes to these boundaries.

- Clients own keys. Generate fresh session-scoped credentials and keys for
  each new join. Separate admission, rendezvous, opaque delivery and MLS. Only MLS
  grants membership. Choose identity and transport independently.
- Enforce local policy on both clients before endpoint startup or provider
  contact. Recheck on restart and retry without changing operator or
  expanding access. Private fails closed without Fast or direct fallback.
  Anonymous sessions make no identity-provider calls.
- Never publish capabilities. The one exception is a public card's right to drop off a
  message. Possession, previews and matching codes alone cannot establish identity.
  Guest approval cannot authenticate the host.
- For secret invitations, keep the handoff confidential and authenticated.
  Independently compare the pending request before explicit approval.
- Public cards contain no secret. Name who vouched. Never connect outside Tor.
  A person approves each request. The [design](docs/plans/PUBLIC_CARD_CHAT.md)
  is approved, its [decisions](docs/ROADMAP_V2.md#public-card-chat) are proposed,
  and nothing is built. Write no vouching or joining code before the outside review.
- Validate the [full proof binding](docs/adr/0009-bind-admission-to-the-mls-key-package.md)
  before reservation. Check invitation, challenge, request, audience, lifetime,
  versions, ciphersuite, KeyPackage reference, credential type and identity,
  and leaf signature key. Add the exact verified package once. Consume the
  invitation only when membership commits. Resolve uncertain commits with
  the authoritative owner before retry. For public cards only, proposed
  [ADR 0043](docs/adr/0043-admit-a-guest-through-a-public-card.md) would replace
  the invitation and challenge with the exact card and a request ID. Each request is
  used up, not the card.
- Require the exact open [vault](docs/adr/0016-use-a-session-scoped-sealed-vault-contract.md)
  and generation for privileged operations. Keep plaintext, keys, capabilities,
  proofs, tokens and stable identifiers out of transport envelopes, logs, crash
  reports and CI artifacts.
- Treat all inputs as untrusted. Bound parsing, decompression, storage, queues,
  retries and unauthenticated work. Use reviewed protocols and libraries.
  No custom cryptography, production dependencies on spikes or reuse of
  v1 security state.

## Changes

Read the relevant [contracts, threat model and ADRs](docs/README.md#document-map).
Change shared contracts first. Update the ADR and threat model together for
consequential decisions. Version wire formats. Test compatibility and rejection
for format or lifecycle changes. Extend [models and corpora](docs/GENERATED_TESTING.md)
and retain minimized regressions.

Use `codex/<topic>` branches against `master`. Preserve other work.
Keep one provider-neutral baseline across Linux, macOS and Windows from day one.
Run focused tests and [applicable gates](docs/SECURE_DEVELOPMENT.md) with pinned
tools. Update affected docs. Report exact checks, failures and omissions.
Use relevant [steering](.codex/steering/). Project rules override generic
[AI Central](.codex/AI_CENTRAL.md) guidance.

<!-- codebase-memory-mcp:start -->
## Codebase Memory MCP

For structural codebase exploration, use the installed `codebase-memory` skill.
When Codebase Memory MCP tools are available, call `list_projects` or
`index_status` first; index this checkout with `index_repository` if needed.
Use `search_graph` for symbols, `trace_path` for callers and dependencies,
and `get_code_snippet` for source. Check `check_index_coverage` for cited paths
and scopes, and paginate relevant results.
When Codebase Memory MCP tools are unavailable, or coverage is incomplete,
use `rg`, `rg --files`, and focused source reads; state the limitation and continue.
Record durable decisions in repository documentation or `manage_adr`.
<!-- codebase-memory-mcp:end -->
