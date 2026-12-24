# Welcome delivery coordinator research

Status: historical implementation map for the in-memory coordinator and
SQLCipher owner integration

Date: 2026-08-25

## Recommendation

LocalV1 `WelcomeDeliveryCoordinator` in `session-transport` deposits only.
It neither polls nor acknowledges and owns no persistence or retry ledger.

- `WelcomeOutboxStore` (implemented as `WelcomeOutboxPort` at `4a1934c`)
  exclusively owns leased jobs, attempts, expiry, retry
  eligibility, terminal state, envelopes and encoded destinations.
- A `DepositEndpointResolver<D>` without durable state checks profile, adapter, mailbox,
  operation and expiry. Return only typed deposit rights.

Make one call with one adapter attempt per lease. Retry identical canonical
envelope and destination with fresh lease and budget. `Delivered` means
adapter acceptance only, without recipient receipt or processing.

## Required corrections first

The inviter conformance model implemented four corrections.

1. Store-issued scoped monotonic leases exclude caller selection, reuse
   and foreign stores.
2. Retain exhausted jobs as terminal outside pending work.
3. Decode canonical envelope and LocalV1 endpoint at commit. Require
   `outbox_expiry <= envelope_expiry <= endpoint_expiry`.
4. Reuse the canonical transferable Welcome endpoint schema.

Cross-platform `DispatchControl` remains observational. Optional standard
blocking supervision waits for wakeups, cancellation or monotonic deadline
then drops unfinished work without preemption or UI runtime selection.
Corrected plans cite ADR 0008 and actual SQLCipher inviter schema.

## Owner transitions

- Atomic membership commit creates one pending outbox item.
- Leasing increments the owner attempt exactly once and issues a unique token.
- Known pre-provider cancellation releases the exact lease to pending.
- Ambiguous post-provider failure releases it or lets the lease expire; exact
  identity is retried without repeating MLS.
- Adapter acceptance completes only the exact live lease.
- A crash after remote acceptance leaves the lease to expire and exact retry
  reconciles idempotently.
- Expired or exhausted work remains retained terminal state and is never leased.
- Stale, foreign, reused, or expired lease results cannot mutate current work.

No new ADR was required because the retained implementation preserves ADRs
0008 and 0015. A new decision is required for coordinator-owned persistence,
dynamic adapters, a second endpoint schema, or non-Local authenticated profile
selection. SQLCipher sole-owner integration and graceful restart were demonstrated. This evidence alone
cannot support Welcome-delivery process-kill, power-loss, rollback-resistance
or production claims.
