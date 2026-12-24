# V1-to-v2 evidence brief

> August 2026 retirement snapshot. For current v2 status see
> [docs/README.md](../README.md) and the [roadmap](../ROADMAP_V2.md).

## Scope

Public repository evidence for future maintainers and agents on retiring Session
Chat's 2021–2026 web prototype from master.

## One-sentence journey

Session Chat shifted toward client-owned keys when review showed
server-authoritative TLS, JWTs, one-use links and Redis rooms couldn't guarantee
end-to-end encryption or identity independence.

## Timeline

Direct commit evidence unless indicated.

| Date | Change and significance | Source |
| --- | --- | --- |
| 2021-08 | Web foundations with Redis, Docker, backend and frontend | `c52858f`, `45fa218`, `498c5fc` |
| 2021-09 | TLS replaced client crypto, a trust decision v2 reversed | `0058397` |
| 2023-12 | Repository and dependency revival, shared SDK consolidated contracts | `a534102`, `8a50759`, `5cf17a5` |
| 2024-01 | Expanded one-use links and Redis rooms informed invitation UX | `9e8f07f`, `1900cd6`, `7b328ef` |
| 2024-11 | Final meaningful v1 changes refined Redis metadata and notifications | PRs ending `cf02b6b`, `c2fb403` |
| 2026-03 | Security review prompted first rearchitecture plan | `525751f` |
| 2026-08 | V2 architecture, threat model and invitation-provider spike established `legacy-v1` baseline | merge `98178d9`, PR #246 |
| 2026-08 | First retained v2 slice introduced bounded deterministic CBOR envelopes | merge `7e4353c`, PR #247 |
| 2026-08 | Retirement ended dual-stack maintenance with recovery evidence | ADR 0006, implementation PR (direct upon merge) |

## Evidence ledger

All sources are public. Inferences are marked.

| Evidence | Finding | Unproven |
| --- | --- | --- |
| Archived `MessageFormat`, `ChatGateway`, `CryptoService`, threat model | Server rebroadcast plaintext, ruling out E2EE | Valid TLS everywhere |
| Link-generation and Redis services | Deterministic hashes, deletion on successful join | Expiry, unguessability, recipient authentication |
| Create/login/chat components | Useful two-person prompts and flow (inference) | User validation or production usability |
| Upgrades, Rush/Docker configuration | Substantial recurring maintenance and CI work | Future costs |
| V2 docs, ADRs 0001–0005 | Stronger architecture through explicit separation and invariants | Production security |
| Retirement diff | Fewer runtime paths and manifests reduce current exposure (inference) | Historical GitHub alert removal or future v2 safety |

## Turning points

Temporary-looking rooms and server tokens still left membership and content
under server control amid aging dependencies and deployment complexity. We
rejected reinterpreting JWT, Socket.IO, Redis and deterministic hashes. The
headless Rust laboratory separates security, admission, rendezvous and
transport.

At retirement we had design and threat-model baselines, bounded opaque framing
and negative parser tests. Invitation signing, encrypted join, replay state,
MLS, persistence, transports and clients remained unimplemented.

## Contradictions and gaps

The old README overstated TLS/JWT security. Active room/link creation skipped
Redis expiry. Commits demonstrate activity alone, leaving users, deployments and
research unverified. Deterministic framing alone provides no encryption or
secure conversation.

## Publication and privacy review

Never publish historical private keys, generated certificates, tokens or
environment values. Limit contributor details to their public disclosures. Treat
dependency findings as historical unless rechecked against the tag at
publication.

## Story candidates

1. **From “TLS is enough” to client-owned keys.** Compare `0058397`, the
   plaintext path and v2 threat model to illustrate design learning without
   implying shipment.
2. **Retire code, preserve evidence.** Tags and compact records replaced live
   `legacy/` maintenance without user migration.
3. **Envelopes first.** ADR 0005 and PR #247 put bounded canonical objects
   before GitHub, SSI, mailbox or mixnet work.

## Handoff

For future retrospectives, use “server-authoritative v1 prototype” and
“capability-first v2 protocol laboratory.” Cite `legacy-v1`, ADRs 0004–0006,
PRs #246–#247, and the current tests. Do not call v2 production-ready or imply
that v1 had end-to-end encryption.
