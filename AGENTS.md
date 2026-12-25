# Session Chat

Build an open platform for temporary, end-to-end encrypted conversations
between two people. Design for independent clients, separately operated
services and admission without an account. The terminal is one experimental
client. Use synthetic data only.

Start with the [product](docs/PRODUCT_V2.md) and [engineering queue](docs/ROADMAP_V2.md#build-queue).
Prove [first contact](docs/plans/FIRST_CONTACT_GAP_REVIEW.md) headlessly,
including refusal and recovery on both sides, before investing in another UI
or SDK. Limit claims to the [evidence](docs/INDEPENDENT_AUDIT_BRIEF.md).
Never infer anonymity, deletion, interoperability or production readiness.

## Security invariants

- Clients own session keys. Separate admission, rendezvous, opaque delivery
  and MLS. Only MLS grants membership.
  Guest approval and recipient authentication are distinct decisions.
- Bind proof to the [exact request](docs/adr/0009-bind-admission-to-the-mls-key-package.md),
  invitation, challenge, audience, expiry, KeyPackage reference, credential
  identity, leaf signature key, MLS version and ciphersuite. Validate before
  reservation. Consume only on successful membership. Resolve uncertain
  commits with the authoritative owner before retry.
- Keep handoffs confidential and authenticated. Never publish capabilities.
  Compare the pending request independently before explicit approval.
  Possession, previews and matching codes alone cannot establish identity.
- Keep plaintext, keys, capabilities, provider tokens and stable external
  identifiers out of transport envelopes, logs and CI artifacts. Enforce
  scoped rights and sealed-vault restrictions.
- Private transport fails closed before contact and on retry. Never
  automatically fall back to Fast or direct. Treat all inputs as untrusted.
  Bound parsing, decompression, storage, queues, retries and unauthenticated work.
- Use reviewed cryptographic libraries and protocols. No custom primitives,
  production dependencies on spikes or reuse of v1 security state.

## Changes

Before changing behavior, read the relevant [architecture, admission, transport,
threat model, specs and ADRs](docs/README.md#document-map). Change the shared
contract first. Record consequential decisions in an ADR and the threat model
together. Version wire formats. Test compatibility and rejection for format
or lifecycle changes. Extend [models and corpora](docs/GENERATED_TESTING.md)
for stateful behavior and parsers. Retain small synthetic regressions.

Use `codex/<topic>` branches against `master`. Preserve other work.
Require one provider-neutral baseline on Linux, macOS and Windows from the
first increment. Run focused tests and [applicable gates](docs/SECURE_DEVELOPMENT.md)
with pinned tools. Update affected docs. Report exact checks, failures and
omissions. These rules override generic guidance. See [AI Central](.codex/AI_CENTRAL.md) for setup.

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
