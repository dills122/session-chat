# Security Hardening Review: Client vault and portable realm hosting

## Evidence Basis

This 2026-08-16 review used the v2 contracts and primary platform, storage,
container, TLS, discovery and database sources in [`evidence-manifest.txt`](evidence-manifest.txt). At review there was no
desktop client, encrypted storage adapter, production service or deployable
realm. See `context.md` for the reviewed revision.

## Constraints

Clients own MLS keys. Keep admission, rendezvous, transport and session
state independent. Phase 1 stays headless, in-memory and capability-only
without deployed dependencies. Leave desktop shell, encrypted database and
production deployment choices open. Defer synchronization, recovery,
federation and strong anonymity claims. Performance, resource, restore and
prompt effects remain unmeasured.

## Opportunity Portfolio

| Opportunity | Evidence | Options | Recommendation | Proposal |
| --- | --- | --- | --- | --- |
| Seal client secret state outside active use | Local-storage threat boundary, MLS persistence, and platform unlock semantics (`V001`–`V008`) | Whole-store wrapping; session-scoped sealed vault; portable recovery wrapper | Spike the session-scoped sealed vault; retain whole-store wrapping as fallback and defer recovery | [Client state vault](proposals/client-state-vault.md) |
| Make realms replaceable without content trust | Realm/transport contracts and portable deployment primitives (`H001`–`H010`) | Compose appliance; signed portable appliance; split operators | Build toward a signed portable appliance in two increments; defer split operation | [Portable realm hosting](proposals/portable-realm-hosting.md) |

## Recommendation Summary

A sealed client appends only bounded opaque work. User presence unlocks a
narrow Rust vault and selected session keys, limiting exposure while preserving
offline receipt. Malware can still compromise open sessions.

Clients pin an offline-root-signed descriptor for a single-host Compose realm.
Online services get role keys only. Members authenticate endpoint rotation.
Host replacement conveys neither client recovery secrets nor content authority.

## Next Decisions

1. Review both Option 2 experiments against their stop conditions.
2. The original macOS-first versus simultaneous protector question was later
   resolved by ADR 0018 in favor of a three-OS baseline.
3. Set acceptable opaque mail loss, restore time and offline-root recovery
   bundle requirements.
4. Record storage and descriptor choices in ADRs only after successful experiments.
