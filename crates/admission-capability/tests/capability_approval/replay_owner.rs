//! SEC-002, SEC-003 and #277. Two verifiers that each hold the same request.
//!
//! Every field of the two replay entries is equal. When both verifiers are
//! equally busy, so is anything they merely count. Only the verifier that made
//! a reservation may use it, and the other must keep its own.

use super::*;
use admission_capability::VerifiedCapabilityAdmission;

/// The host's verifier owns the request under review. `foreign` has separately
/// verified an exact copy after `earlier` unrelated requests.
fn foreign_with_a_copy<C: SessionMlsConfig, G: SessionMlsConfig>(
    host: &RealHost<C, G>,
    earlier: usize,
) -> (CapabilityAdmissionVerifier, VerifiedCapabilityAdmission) {
    let mut foreign = verifier();
    for _ in 0..earlier {
        foreign
            .verify_and_reserve(approval_fixture().opened, NOW)
            .expect("unrelated request");
    }
    let copy = foreign
        .verify_and_reserve(host.open(A), NOW)
        .expect("the foreign verifier has not seen this request");
    (foreign, copy)
}

fn assert_mismatch<T>(result: Result<T, CapabilityAdmissionError>, case: &str) {
    match result {
        Err(CapabilityAdmissionError::ReservationMismatch) => {}
        Err(error) => panic!("{case}: {error}"),
        Ok(_) => panic!("{case}: the foreign verifier used another's reservation"),
    }
}

/// #277 frees the invitation on each of these calls. Neither replay entry goes
/// with it, so neither verifier can be shown the same request again.
#[test]
fn a_foreign_verifier_with_an_equal_request_only_frees_the_invitation() {
    for earlier in [0, 1] {
        for call in ["cancel", "decline", "approve", "add"] {
            let case = format!("{call} after {earlier} earlier");
            let mut host = real_host();
            let (_, review) = host.submit(A);
            let review = review.expect("A's review");
            let (mut foreign, copy) = foreign_with_a_copy(&host, earlier);
            let mut pending = host.slots[0].pending.take().expect("A waits");
            assert!(pending.take_review().is_none());

            match call {
                "cancel" => {
                    drop(review);
                    let result = foreign.cancel_v2(&mut host.registry, pending, NOW);
                    assert_mismatch(result, &case);
                }
                "decline" | "approve" => {
                    let answer = if call == "approve" {
                        review.approve()
                    } else {
                        review.reject()
                    };
                    let result = foreign.decide_v2(&mut host.registry, pending, answer, NOW);
                    assert_mismatch(result, &case);
                }
                _ => {
                    host.slots[0].pending = Some(pending);
                    assert_eq!(host.deliver(0, review.approve(), A).0, Outcome::Approved);
                    let approved = host.slots[0].approved.take().expect("approved");
                    let group = &mut host.slots[0].group;
                    let result =
                        foreign.prepare_approved_add(&mut host.registry, approved, group, NOW);
                    assert_mismatch(result, &case);
                }
            }

            let after = host.look();
            assert_eq!(after.slots[0].invitation, Invitation::Available, "{case}");
            assert_eq!((after.slots[0].members, after.slots[0].epoch), (1, 0));
            assert_eq!(after.replay_entries, 1, "{case}");
            assert_eq!(foreign.pending_count(), earlier + 1, "{case}");
            assert_eq!(host.submit(A).0, Outcome::Replay, "{case}");
            assert!(matches!(
                foreign.verify_and_reserve(host.open(A), NOW),
                Err(CapabilityAdmissionError::Replay)
            ));

            // The foreign verifier's own reservation was never touched.
            foreign.release(copy).expect("its own release");
            assert_eq!(foreign.pending_count(), earlier, "{case}");
        }
    }
}

/// Before any invitation is reserved there is nothing to free, so a foreign
/// verifier changes nothing at all.
#[test]
fn a_foreign_verifier_cannot_use_an_equal_verified_request() {
    for earlier in [0, 1] {
        for reserve in [false, true] {
            let case = format!("reserve={reserve} after {earlier} earlier");
            let mut host = real_host();
            let verified = host
                .verifier
                .verify_and_reserve(host.open(A), NOW)
                .expect("the owner verifies");
            let (mut foreign, copy) = foreign_with_a_copy(&host, earlier);
            if reserve {
                let result = foreign.reserve_v2_for_approval(
                    &mut host.registry,
                    &host.slots[0].validated,
                    verified,
                    NOW,
                );
                assert_mismatch(result, &case);
            } else {
                assert_mismatch(foreign.release(verified), &case);
            }
            let after = host.look();
            assert_eq!(after.slots[0].invitation, Invitation::Available, "{case}");
            assert_eq!(after.replay_entries, 1, "{case}");
            assert_eq!(foreign.pending_count(), earlier + 1, "{case}");
            assert_eq!(host.submit(A).0, Outcome::Replay, "{case}");
            foreign.release(copy).expect("its own release");
        }
    }
}

/// The control. The owner still releases its own entry, and only that one.
#[test]
fn the_owner_releases_its_own_entry_beside_an_equal_one() {
    for decline in [false, true] {
        let mut host = real_host();
        let (_, review) = host.submit(A);
        let (mut foreign, _copy) = foreign_with_a_copy(&host, 0);
        if decline {
            let answer = review.expect("A's review").reject();
            assert_eq!(host.deliver(0, answer, A).0, Outcome::Declined);
        } else {
            drop(review);
            assert_eq!(host.cancel(0), Outcome::Cancelled);
        }
        assert_eq!(host.look().replay_entries, 0);
        assert_eq!(foreign.pending_count(), 1);
        assert!(matches!(
            foreign.verify_and_reserve(host.open(A), NOW),
            Err(CapabilityAdmissionError::Replay)
        ));

        // The owner may review the request again and admit its guest.
        let (outcome, review) = host.submit(A);
        assert_eq!(outcome, Outcome::Review);
        let answer = review.expect("a new review").approve();
        assert_eq!(host.deliver(0, answer, A).0, Outcome::Approved);
        assert_eq!(host.add(0), Outcome::Added(A));
        assert_eq!(host.check_welcomes(), [Some(A), None]);
    }
}
