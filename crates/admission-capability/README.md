# Session Chat capability admission

`admission-capability` implements the in-memory admission and explicit simulated
approval boundary for ADR 0014's local secret-capability profile.

Pending requests implement ADR 0022's provider-neutral `PendingAdmission`
seam. The returned approval context contains only redacted, non-authorizing
metadata; the capability adapter retains its original exact proof, KeyPackage,
and reservation authorities. `take_review` hands out the request's one live
review. Its answer works once, for this pending request only, and is not a
detachable or reconstructible membership token.

The verifier accepts only an `OpenedCapabilityJoinRequest` privately produced
by the HPKE PSK adapter. It independently validates the request's exact MLS
KeyPackage through the pinned MLS provider, compares the canonical reference,
`BasicCredential` identity, and leaf signature key, and returns a private,
non-`Clone`, non-`Debug` `VerifiedCapabilityAdmission`. That value owns both
the HPKE proof provenance, exact signed-invitation signature, and parsed
provider object. It never hands callers a byte string or reference that could
be paired with a replacement KeyPackage.

After automated verification, `reserve_v2_for_approval` binds the full HPKE
generation and exact invitation signature to the locally issued v2 record.
`decide_v2` consumes the pending value and one answer. An answer from another
review, approve or reject, returns `Misdirected` with both values and changes
nothing. That check comes first, so a wrong answer cannot trigger any release.
`cancel_v2` withdraws a pending request without an answer and never grants. Use
it when the review was lost. Only the returned approved one-shot value is
accepted by `prepare_approved_add`; the former direct verified-to-MLS public
path no longer exists. A value from an unrelated verifier cannot mutate MLS
state. Deciding or cancelling through the wrong verifier still frees the
invitation, but leaves the owner's replay entry. If the wrong verifier holds an
entry for the same request, that one stays too.

Replay reservations bind the invitation ID, challenge, encryption key ID,
intended verifier, request ID, and nonce. Request IDs and nonces are single-use
within one invitation generation, while a freshly reissued generation is
independent. Request lifetime and retained state are bounded. Rejection cannot
evict a live reservation. Each reservation shares one live in-memory instance
with its retained entry. A stale release cannot delete a replacement, and one
verifier cannot use a reservation that another made for the same request.

Explicit rejection, request expiry, failed MLS preparation, or dropping a
prepared Add releases invitation and replay reservations and clears any pending
MLS Commit. Apply requires a fresh caller-supplied time and rechecks request,
response-endpoint, and invitation expiry before MLS mutation. Successful apply
advances MLS, consumes
the exact invitation in memory, and keeps replay state through request expiry.
Provider contradiction after MLS apply preserves the remaining authorities
fail-closed.

This crate's provider state is single-process and in memory. An approval shows
which live review was answered, not that a person looked or compared anything. Durable
composition transfers the exact provider-applied Add to the SQLCipher
authorization owner while a separate one-shot settlement value keeps the
provider's invitation and replay shadows fail-closed until storage proves the
transaction committed or uncommitted. The storage owner retains replay and the
ADR 0008 membership/Welcome transaction across restart without serializing the
parsed KeyPackage. Rollback resistance, human approval UX, and network
transport remain unimplemented.

Transient and durable MLS modes are distinct. Transient approval returns
transport outputs for process-local tests. A durability-pending approval exposes
no Welcome or Commit; it transfers an output-hidden durable Add to the owner
transaction, which releases `PersistedAddition` outputs only after the exact
bound provider write succeeds.
