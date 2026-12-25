# Session Chat contributor guidance

Build an open protocol platform for temporary, end-to-end encrypted
two-person text conversations. The terminal is one experimental client.
Preserve client choice, provider-free admission and independently hosted
services as design goals. Use synthetic data only.

## Start with the task

- [Document map](docs/README.md) · [Product](docs/PRODUCT_V2.md) ·
  [Current queue](docs/ROADMAP_V2.md#build-queue)
- For platform work, map the use case to the [29 scenarios](docs/plans/FIRST_CONTACT_GAP_REVIEW.md)
  and [canonical test IDs](docs/plans/REAL_WORLD_E2E_TESTING.md#canonical-scenario-catalog).
  Start with headless flows, policy and lifecycle. Leave shell and SDK
  selection to their own decisions. Keep future work in its roadmap phase.
- Before changing behavior, read [architecture](docs/ARCHITECTURE_V2.md),
  [admission](docs/IDENTITY_AND_ADMISSION.md), [transport](docs/TRANSPORTS.md),
  [threat model](docs/THREAT_MODEL.md), the relevant [specs](docs/specs/)
  and [ADRs](docs/adr/). Update the shared contract first.
- Distinguish implemented behavior from [research](docs/RESEARCH_BACKLOG.md).
  Scope claims to the actual revision, platform and path in the
  [audit brief](docs/INDEPENDENT_AUDIT_BRIEF.md). Never infer anonymity,
  deletion, interoperability or production readiness from a lab pass.

## Non-negotiable boundaries

- Keep client-owned keys, MLS membership, admission, rendezvous and opaque
  delivery separate. Neither a UI, account, directory nor mailbox grants
  membership. Distinguish guest approval from the proposed recipient checks.
- Bind proof to the [exact ADR 0009 tuple](docs/adr/0009-bind-admission-to-the-mls-key-package.md)
  including invitation, challenge, request, audience, expiry, KeyPackage,
  credential and leaf signature key. Validate before reservation. Consume
  only with successful membership. Recover uncertain commits from the owner.
- Keep terminal handoffs confidential and authenticated. Compare the pending
  request independently before explicit approval. Possession alone cannot
  identify a person. Never publish a capability or treat a preview as proof.
- Keep provider credentials and stable external identities out of transport
  envelopes and logs, along with plaintext, keys and bearer capabilities.
  Preserve right-specific authority and sealed-vault restrictions.
- Private transport fails closed before contact and on retry. Never
  automatically downgrade to Fast or direct. Treat every input as untrusted.
  Bound parsing, queues, storage, retries, decompression and unauthenticated work.
- Use reviewed protocols and libraries. No custom cryptographic primitives.
  Keep Phase 1 two-party, headless, capability-only and locally delivered.
  Production packages cannot depend on `spikes/`. Never reuse retired v1
  JWT, Socket.IO, Redis or invitation-hash state as v2 security state.

## Delivery and verification

Use `codex/<topic>` branches against `master`. Preserve other work. Keep
patches small. Record consequential protocol or security changes in an ADR
and the threat model together. Version serialized formats and include
canonical compatibility and negative fixtures for format or lifecycle
changes. Test malformed, expired, replayed, duplicate, reordered,
unauthorized, saturated and rollback cases where applicable.

When order, retries or ownership affect the outcome, extend the state model.
For parsers and codecs, extend the valid and malformed corpus. Follow the
[generated testing guide](docs/GENERATED_TESTING.md) to check expectations
independently and retain a small, synthetic regression for each confirmed bug.

Use the pinned toolchains. Keep retained Node tooling dependency-free.
Require one provider-neutral baseline on Linux, macOS and Windows from the
first local-app increment under [ADR 0018](docs/adr/0018-require-cross-platform-local-app-baselines.md).
Keep native enhancements behind measured capabilities.

Run focused checks, then the [applicable gates](docs/SECURE_DEVELOPMENT.md).
See [local commands](Readme.md#local-checks) and
[testing guidance](.codex/steering/testing-quality-gates-steering.md).
Report exact commands, failures and unrun checks. Update docs when claims,
setup or behavior change. For local skills see [AI Central](.codex/AI_CENTRAL.md).
This file takes precedence over generic steering.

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
