#[path = "support/hex.rs"]
mod hex;
#[path = "../../../fuzz/replay.rs"]
mod replay;
#[path = "support/join_wire.rs"]
mod scenario;

use hex::decode_hex;
use scenario::{Codec, Field, Join, Outcome, PRODUCTION, Refusal, check, check_with};
use session_protocol::{
    CapabilityJoinRequest, DepositCapability, LocalWelcomeDepositEndpoint, WireError,
};
use std::{cmp::Ordering, collections::HashSet, panic};

const REQUEST_HEX: &str = include_str!("fixtures/join-v1/request.hex");
const WIDTHS: [usize; 5] = [1, 2, 3, 5, 9];

fn published() -> Join {
    Join {
        invitation_id: [0x11; 16],
        challenge: [0x22; 32],
        key_id: [0x44; 16],
        request_id: [0x99; 16],
        nonce: [0xaa; 32],
        reference: [0xbb; 32],
        credential: [0xcc; 32],
        transport: [0x66; 16],
        mailbox: [0x77; 16],
        deposit: [0x88; 32],
        encapsulated: [0xee; 32],
        issued: 1_700_000_001,
        expires: 1_700_003_600,
        endpoint_expires: 1_700_003_600,
        package: b"key-package".to_vec(),
        ciphertext: b"authenticated ciphertext".to_vec(),
    }
}

#[test]
fn expected_bytes_match_the_published_vectors() {
    let join = published();
    for (bytes, hex) in [
        (
            join.endpoint_bytes(None),
            include_str!("fixtures/join-v1/endpoint.hex"),
        ),
        (join.request_bytes(None), REQUEST_HEX),
        (
            join.protected_bytes(None),
            include_str!("fixtures/join-v1/protected.hex"),
        ),
        (join.aad_bytes(), include_str!("fixtures/join-v1/aad.hex")),
    ] {
        assert!(bytes == decode_hex(hex), "expected bytes left the contract");
    }
    check_with(&join, &PRODUCTION);
}

#[test]
fn seeds_reach_every_outcome() {
    let mut expected = HashSet::new();
    for expiry in WIDTHS {
        expected.insert(Outcome::Endpoint(Ordering::Equal, expiry, expiry));
        for earlier in WIDTHS.into_iter().filter(|w| *w <= expiry) {
            expected.insert(Outcome::Lifetime(earlier, expiry));
            expected.insert(Outcome::Endpoint(Ordering::Less, earlier, expiry));
        }
    }
    for size in 1..=3 {
        expected.extend([Outcome::Package(size), Outcome::Ciphertext(size)]);
    }
    expected.extend(
        [
            Refusal::ExpiresAtIssue,
            Refusal::ExpiresBeforeIssue,
            Refusal::EndpointOutlives,
            Refusal::EmptyPackage,
            Refusal::LargePackage,
            Refusal::EmptyCiphertext,
            Refusal::LargeCiphertext,
        ]
        .map(Outcome::Refused),
    );
    expected.extend(
        [
            Field::Issued,
            Field::Expires,
            Field::EndpointExpires,
            Field::Package,
            Field::Ciphertext,
        ]
        .map(Outcome::Nonpreferred),
    );
    // fuzz/targets.mjs requires the same count from a seeded run.
    assert_eq!(expected.len(), 53);

    let seeds = replay::seeds(include_str!("../../../fuzz/seeds/join_wire.hex"));
    let reached: HashSet<_> = seeds.iter().flat_map(|seed| check(seed)).collect();
    let missing: Vec<_> = expected.difference(&reached).collect();
    assert!(missing.is_empty(), "missing outcomes {missing:?}");
    assert_eq!(reached.len(), expected.len(), "unlisted outcome");

    // No input means zero times, an empty package and an empty ciphertext.
    assert_eq!(check(&[]), [Outcome::Refused(Refusal::EmptyCiphertext)]);
}

// Two paired runs reached these neighbours only from the empty control.
#[test]
fn endpoint_just_before_expiry_sits_beside_a_long_package() {
    let seeds = replay::seeds(include_str!("../../../fuzz/seeds/join_wire.hex"));
    let retained = &seeds[seeds.len() - 2..];
    for (seed, issued, expiry) in [(&retained[0], 1, 1), (&retained[1], 5, 5)] {
        assert_eq!(
            check(seed)[..3],
            [
                Outcome::Lifetime(issued, expiry),
                Outcome::Endpoint(Ordering::Less, expiry, expiry),
                Outcome::Package(3),
            ]
        );
    }
}

#[test]
fn times_keep_their_order_at_every_width_boundary() {
    let edges = [
        0,
        23,
        24,
        0xff,
        0x100,
        0xffff,
        0x1_0000,
        0xffff_ffff,
        0x1_0000_0000,
        u64::MAX,
    ];
    let mut accepted = 0;
    for issued in edges {
        for expires in edges {
            for endpoint_expires in edges {
                let join = Join {
                    issued,
                    expires,
                    endpoint_expires,
                    ..published()
                };
                let outcomes = check_with(&join, &PRODUCTION);
                accepted += usize::from(outcomes.contains(&Outcome::Package(1)));
            }
        }
    }
    // For the nth edge as expiry there are n issue times and n + 1 endpoints.
    assert_eq!(accepted, (0..edges.len()).map(|n| n * (n + 1)).sum());
}

type Edit = fn(&CapabilityJoinRequest) -> Result<Vec<u8>, WireError>;

// The published vector has five-byte times at these offsets.
fn swap_times(bytes: &[u8]) -> Vec<u8> {
    [
        &bytes[..123],
        &bytes[128..133],
        &bytes[123..128],
        &bytes[133..],
    ]
    .concat()
}

fn sample() -> CapabilityJoinRequest {
    CapabilityJoinRequest::decode_canonical(&decode_hex(REQUEST_HEX)).unwrap()
}

#[test]
fn a_matching_encoder_and_decoder_mistake_survives_only_a_round_trip() {
    let encode: Edit = |request| request.encode_canonical().map(|bytes| swap_times(&bytes));
    let decode = |bytes: &[u8]| CapabilityJoinRequest::decode_canonical(&swap_times(bytes));
    let wire = encode(&sample()).unwrap();
    assert!(decode(&wire).is_ok_and(|request| request == sample()));
    let codec = Codec {
        encode,
        decode,
        ..PRODUCTION
    };
    assert_eq!(failure(&published(), codec), "wrong request bytes");
}

#[test]
fn broken_codecs_fail_at_the_intended_rule() {
    let good = published();
    let late = Join {
        endpoint_expires: good.expires + 1,
        ..published()
    };
    let early = Join {
        endpoint_expires: good.expires - 1,
        ..published()
    };
    let cases: [(&Join, Codec, &str); 7] = [
        // The nested endpoint silently takes the request's own expiry.
        (
            &early,
            Codec {
                encode: |request| {
                    let endpoint = request.response_endpoint();
                    let kept =
                        request.encode_canonical()?.len() - endpoint.encode_canonical()?.len();
                    let copied = LocalWelcomeDepositEndpoint::new(
                        *endpoint.transport_instance_id(),
                        *endpoint.mailbox_id(),
                        DepositCapability::new(*endpoint.deposit_capability().expose_secret())?,
                        request.expires_at_unix_seconds(),
                    )?;
                    let mut bytes = request.encode_canonical()?;
                    bytes.truncate(kept);
                    bytes.extend(copied.encode_canonical()?);
                    Ok(bytes)
                },
                ..PRODUCTION
            },
            "wrong request bytes",
        ),
        (
            &good,
            Codec {
                decode: |_| Err(WireError::Malformed),
                ..PRODUCTION
            },
            "valid request refused",
        ),
        (
            &good,
            Codec {
                decode: |bytes| match CapabilityJoinRequest::decode_canonical(bytes) {
                    Err(WireError::NonDeterministicEncoding) => Ok(sample()),
                    result => result,
                },
                ..PRODUCTION
            },
            "nonpreferred request accepted",
        ),
        (
            &late,
            Codec {
                decode: |bytes| match CapabilityJoinRequest::decode_canonical(bytes) {
                    Err(WireError::ResponseEndpointOutlivesRequest) => Ok(sample()),
                    result => result,
                },
                ..PRODUCTION
            },
            "invalid request accepted",
        ),
        (
            &late,
            Codec {
                decode: |bytes| {
                    CapabilityJoinRequest::decode_canonical(bytes).map_err(|_| WireError::Malformed)
                },
                ..PRODUCTION
            },
            "wrong request refusal",
        ),
        // The seven-field header authenticates a different array.
        (
            &good,
            Codec {
                aad: |protected| {
                    let mut bytes = protected.aad_canonical()?;
                    bytes[0] = 0x87;
                    Ok(bytes)
                },
                ..PRODUCTION
            },
            "wrong associated data",
        ),
        (
            &good,
            Codec {
                aad: |protected| protected.encode_canonical(),
                ..PRODUCTION
            },
            "wrong associated data",
        ),
    ];
    for (join, codec, rule) in cases {
        check_with(join, &PRODUCTION);
        assert_eq!(failure(join, codec), rule);
    }
}

fn failure(join: &Join, codec: Codec) -> &'static str {
    let panic = panic::catch_unwind(panic::AssertUnwindSafe(|| check_with(join, &codec)));
    let payload = panic.expect_err("broken codec passed");
    payload.downcast_ref::<&str>().expect("coarse message")
}

#[test]
#[ignore = "private local discovery corpus"]
fn replay_local_fuzz_corpus() {
    replay::compare(64, check);
}
