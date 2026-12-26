//! Request clock rules and KeyPackage lifetime at the admission boundary.
//!
//! The request policy accepts an issue time slightly ahead of the host clock.
//! The KeyPackage has no such allowance: it is valid from its creation second
//! through 3,600 seconds later, both inclusive. These tests record how the two
//! combine. They describe current behavior and do not define a skew policy.
//!
//! Expected results are literals chosen with the inputs. Nothing here repeats
//! the verifier's comparisons.

use admission_capability::VerifiedCapabilityAdmission;

use super::*;

const SKEW: u64 = 5;
const HOUR: u64 = 3_600;

fn at(base: u64, offset: i64) -> u64 {
    base.checked_add_signed(offset).expect("bounded test time")
}

fn verifier(lifetime: u64, skew: u64, capacity: usize) -> CapabilityAdmissionVerifier {
    CapabilityAdmissionVerifier::new(
        CapabilityAdmissionPolicy::new(lifetime, skew, capacity).expect("valid policy"),
    )
}

/// Keeps owned request material out of assertion output.
fn outcome(
    result: &Result<VerifiedCapabilityAdmission, CapabilityAdmissionError>,
) -> Result<(), CapabilityAdmissionError> {
    result.as_ref().map(|_| ()).map_err(|error| *error)
}

/// Fills one of two slots with an unrelated invitation's live request, so that
/// a refusal that spends capacity or disturbs another owner becomes visible.
fn verifier_with_another_owner(
    skew: u64,
    clock: u64,
) -> (CapabilityAdmissionVerifier, VerifiedCapabilityAdmission) {
    let mut verifier = verifier(HOUR, skew, 2);
    let other = opened_fixture(FixtureOptions {
        invitation_id: [0x12; 16],
        invitation_issued_at: clock,
        challenge: [0x23; 32],
        key_id: [0x34; 16],
        signing_seed: [0xa6; 32],
        request_id: [0x45; 16],
        nonce: [0x56; 32],
        request_issued_at: clock,
        request_expires_at: clock + HOUR,
        key_package_created_at: clock,
        ..FixtureOptions::default()
    });
    let reservation = verifier
        .verify_and_reserve(other.opened, clock)
        .expect("another owner reserves first");
    (verifier, reservation)
}

/// A guest clock three seconds ahead is inside the five-second request
/// allowance, but a package made in that same second is not valid yet.
#[test]
fn package_made_at_request_issue_waits_for_the_host_clock_then_reserves_once() {
    let guest_clock = NOW + 3;
    let options = FixtureOptions {
        request_issued_at: guest_clock,
        ..FixtureOptions::default()
    };
    let older_package = sealed_fixture(FixtureOptions {
        key_package_created_at: NOW,
        ..options
    });
    assert_eq!(
        outcome(&verifier(HOUR, SKEW, 1).verify_and_reserve(older_package.open(), NOW)),
        Ok(()),
        "the request allowance alone admits an early request"
    );

    let same_second = sealed_fixture(FixtureOptions {
        key_package_created_at: guest_clock,
        ..options
    });
    // One slot: any capacity spent by a refusal would block the recovery.
    let mut host = verifier(HOUR, SKEW, 1);
    for early in [NOW, NOW + 2] {
        assert_eq!(
            outcome(&host.verify_and_reserve(same_second.open(), early)),
            Err(CapabilityAdmissionError::Rejected)
        );
        assert_eq!(host.pending_count(), 0);
    }
    let admitted = host
        .verify_and_reserve(same_second.open(), guest_clock)
        .expect("the unchanged request recovers when its package becomes valid");
    assert_eq!(
        admitted.key_package_reference(),
        &same_second.key_package_reference
    );
    assert_eq!(
        outcome(&host.verify_and_reserve(same_second.open(), guest_clock)),
        Err(CapabilityAdmissionError::Replay)
    );
    assert_eq!(host.pending_count(), 1);
}

#[test]
fn full_hour_request_meets_the_lifetime_limit_exactly() {
    let request = sealed_fixture(FixtureOptions {
        request_issued_at: NOW,
        ..FixtureOptions::default()
    });
    for (limit, expected) in [
        (HOUR, Ok(())),
        (HOUR - 1, Err(CapabilityAdmissionError::Rejected)),
    ] {
        let mut host = verifier(limit, SKEW, 1);
        assert_eq!(
            outcome(&host.verify_and_reserve(request.open(), NOW)),
            expected,
            "limit={limit}"
        );
        assert_eq!(host.pending_count(), usize::from(expected.is_ok()));
    }
}

/// Seconds relative to the issue time of a request that lasts one full hour.
#[derive(Clone, Copy, Debug)]
struct Window {
    package_created: i64,
    first_without_skew: i64,
    first_with_skew: i64,
    last: i64,
}

const fn window(
    package_created: i64,
    first_without_skew: i64,
    first_with_skew: i64,
    last: i64,
) -> Window {
    Window {
        package_created,
        first_without_skew,
        first_with_skew,
        last,
    }
}

/// The allowance helps only as far as the package predates the request, and
/// that same head start later ends admission before the request expires.
const WINDOWS: [Window; 6] = [
    window(1, 1, 1, 3_599),
    window(0, 0, 0, 3_599),
    window(-1, 0, -1, 3_599),
    window(-2, 0, -2, 3_598),
    window(-5, 0, -5, 3_595),
    window(-6, 0, -5, 3_594),
];

#[test]
fn one_request_is_admitted_only_while_request_and_package_are_both_live() {
    for window in WINDOWS {
        let request = sealed_fixture(FixtureOptions {
            request_issued_at: NOW,
            request_expires_at: NOW + HOUR,
            key_package_created_at: at(NOW, window.package_created),
            ..FixtureOptions::default()
        });
        for (skew, first) in [
            (0, window.first_without_skew),
            (SKEW, window.first_with_skew),
        ] {
            // Opening edge: refuse early, reserve once, then report replay.
            let (mut host, other) = verifier_with_another_owner(skew, at(NOW, -7));
            for clock in -7..=2 {
                let expected = if clock < first {
                    Err(CapabilityAdmissionError::Rejected)
                } else if clock == first {
                    Ok(())
                } else {
                    Err(CapabilityAdmissionError::Replay)
                };
                let result = host.verify_and_reserve(request.open(), at(NOW, clock));
                assert_eq!(
                    outcome(&result),
                    expected,
                    "{window:?} skew={skew} clock={clock}"
                );
                assert_eq!(
                    host.pending_count(),
                    if clock < first { 1 } else { 2 },
                    "{window:?} skew={skew} clock={clock}"
                );
            }
            host.release(other).expect("another owner is undisturbed");

            // Closing edge: release each admission so that only time decides.
            let (mut host, other) = verifier_with_another_owner(skew, at(NOW, 3_592));
            for clock in 3_592..=3_601 {
                let result = host.verify_and_reserve(request.open(), at(NOW, clock));
                let expected = if clock <= window.last {
                    Ok(())
                } else {
                    Err(CapabilityAdmissionError::Rejected)
                };
                assert_eq!(
                    outcome(&result),
                    expected,
                    "{window:?} skew={skew} clock={clock}"
                );
                if let Ok(admitted) = result {
                    host.release(admitted).expect("release the exact admission");
                }
                assert_eq!(
                    host.pending_count(),
                    1,
                    "{window:?} skew={skew} clock={clock}"
                );
            }
            host.release(other).expect("another owner is undisturbed");
        }
    }
}

/// One timestamp, in seconds from the host clock, and whether its own rule
/// admits it.
type Choice = (i64, bool);

// An endpoint cannot outlive its request, so a request at its expiry always
// carries an expired endpoint too. The request expiry check therefore cannot be
// isolated here; the endpoint check can.
const ISSUED: [Choice; 4] = [(-10, true), (4, true), (5, true), (6, false)];
const EXPIRES: [Choice; 4] = [(600, true), (2, true), (1, true), (0, false)];
const PACKAGE_CREATED: [Choice; 6] = [
    (-3_601, false),
    (-3_600, true),
    (-3_599, true),
    (-1, true),
    (0, true),
    (1, false),
];

#[test]
fn every_clock_rule_must_pass_and_a_refusal_changes_nothing() {
    let clock = NOW + 10;
    let (mut host, other) = verifier_with_another_owner(SKEW, clock);
    let mut admitted_cells = 0;
    let mut refused_cells = 0;

    for issued in ISSUED {
        for expires in EXPIRES {
            for endpoint in EXPIRES {
                // The wire types cannot express these two orderings.
                if expires.0 <= issued.0 || endpoint.0 > expires.0 {
                    continue;
                }
                for package in PACKAGE_CREATED {
                    let cell = format!(
                        "issued={issued:?} expires={expires:?} endpoint={endpoint:?} package={package:?}"
                    );
                    let request = sealed_fixture(FixtureOptions {
                        request_issued_at: at(clock, issued.0),
                        request_expires_at: at(clock, expires.0),
                        endpoint_expires_at: Some(at(clock, endpoint.0)),
                        key_package_created_at: at(clock, package.0),
                        ..FixtureOptions::default()
                    });
                    // Same request, package layer alone.
                    let opened = request.open();
                    assert_eq!(
                        create_key_package_validator()
                            .validate_key_package(opened.request().key_package(), clock)
                            .is_ok(),
                        package.1,
                        "package layer: {cell}"
                    );

                    let result = host.verify_and_reserve(opened, clock);
                    if issued.1 && expires.1 && endpoint.1 && package.1 {
                        admitted_cells += 1;
                        assert_eq!(outcome(&result), Ok(()), "{cell}");
                        assert_eq!(host.pending_count(), 2, "{cell}");
                        assert_eq!(
                            outcome(&host.verify_and_reserve(request.open(), clock)),
                            Err(CapabilityAdmissionError::Replay),
                            "{cell}"
                        );
                        if let Ok(admitted) = result {
                            host.release(admitted).expect("release the exact admission");
                        }
                    } else {
                        refused_cells += 1;
                        assert_eq!(
                            outcome(&result),
                            Err(CapabilityAdmissionError::Rejected),
                            "{cell}"
                        );
                    }
                    assert_eq!(host.pending_count(), 1, "{cell}");
                }
            }
        }
    }

    // Exact counts keep the ordering filter from hiding cells.
    assert_eq!((admitted_cells, refused_cells), (48, 84));
    host.release(other).expect("another owner is undisturbed");
}
