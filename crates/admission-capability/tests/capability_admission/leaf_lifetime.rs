//! A package that lasts too long never reaches the reservation (ADR 0041).
//!
//! Our clients cannot make such a package, so these are frozen public ones.
//! See `tests/fixtures/leaf-lifetime/README.md`.

use super::*;

const ONE_HOUR: &str = include_str!("../fixtures/leaf-lifetime/one-hour.hex");
const ONE_HOUR_REFERENCE: &str = "99c02455efaffbeabe6433e4e1076637dec399704b86defb922fe89ddf6a60f1";
const ONE_SECOND_OVER: &str = include_str!("../fixtures/leaf-lifetime/one-second-over.hex");
const ONE_SECOND_OVER_REFERENCE: &str =
    "6b7cc0e415ed0f8e60a6aabaee3097da717f1b9ef5b7cc9b191e9f27233cfb0f";

fn decode_hex(hex: &str) -> Vec<u8> {
    let hex = hex.trim();
    assert!(hex.len().is_multiple_of(2));
    (0..hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).expect("fixture is valid hex"))
        .collect()
}

/// Takes the claimed values from fixed positions in the bytes, because a
/// refused package never yields them through the validator.
fn frozen_package(hex: &str, reference: &str, lasts: u64) -> PackageFixture {
    let encoded = decode_hex(hex);
    let time = |start: usize| {
        u64::from_be_bytes(encoded[start..start + 8].try_into().expect("eight bytes"))
    };
    assert_eq!((time(154), time(162)), (NOW, NOW + lasts));
    PackageFixture {
        reference: decode_hex(reference).try_into().expect("32-byte reference"),
        leaf_signature_key: encoded[75..107].try_into().expect("32-byte key"),
        credential_identity: encoded[110..142].try_into().expect("32-byte identity"),
        encoded,
    }
}

fn outcome<T>(
    result: &Result<T, CapabilityAdmissionError>,
) -> Result<(), CapabilityAdmissionError> {
    result.as_ref().map(|_| ()).map_err(|error| *error)
}

/// Both requests use the same invitation ID, request ID and nonce. Anything the
/// refusal kept would make the good request a replay or leave it no room.
#[test]
fn an_overlong_package_reserves_nothing_and_a_good_one_then_reserves_once() {
    let options = FixtureOptions::default();
    let overlong = sealed_package_fixture(
        options,
        frozen_package(ONE_SECOND_OVER, ONE_SECOND_OVER_REFERENCE, 3_601),
    );
    let good = sealed_package_fixture(options, frozen_package(ONE_HOUR, ONE_HOUR_REFERENCE, 3_600));
    let mut host = CapabilityAdmissionVerifier::new(
        CapabilityAdmissionPolicy::new(3_600, 5, 2).expect("valid policy"),
    );
    let other = host
        .verify_and_reserve(
            opened_fixture(FixtureOptions {
                invitation_id: [0x12; 16],
                challenge: [0x23; 32],
                key_id: [0x34; 16],
                signing_seed: [0xa6; 32],
                request_id: [0x45; 16],
                nonce: [0x56; 32],
                ..options
            })
            .opened,
            NOW + 1,
        )
        .expect("another owner reserves first");

    // The last clock is inside the longer package but only a second from the
    // end of the request, so neither age nor time left changes the answer.
    for clock in [NOW + 1, NOW + 1_800, NOW + 3_599] {
        assert_eq!(
            outcome(&host.verify_and_reserve(overlong.open(), clock)),
            Err(CapabilityAdmissionError::Rejected),
            "{} seconds after the package starts",
            clock - NOW
        );
        assert_eq!(host.pending_count(), 1);
    }

    let admitted = host
        .verify_and_reserve(good.open(), NOW + 1)
        .expect("a package of exactly one hour is admitted");
    assert_eq!(
        admitted.key_package_reference(),
        &good.key_package_reference
    );
    assert_eq!(host.pending_count(), 2);
    assert_eq!(
        outcome(&host.verify_and_reserve(good.open(), NOW + 1)),
        Err(CapabilityAdmissionError::Replay)
    );
    assert_eq!(host.pending_count(), 2);
    host.release(other).expect("another owner is undisturbed");
    host.release(admitted)
        .expect("the good admission is releasable");
    assert_eq!(host.pending_count(), 0);
}
