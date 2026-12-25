#[path = "support/invitation_decoder.rs"]
mod decoder;

use decoder::{V2, check, check_result, decode_hex};
use session_protocol::{
    MAX_SIGNED_INVITATION_BYTES, SignedCapabilityInvitation, SignedCapabilityInvitationV2,
    WireError,
};

#[test]
fn published_vectors_and_all_short_prefixes() {
    let v1 = decode_hex(include_str!("fixtures/signed-invitation-v1.hex"));
    assert!(SignedCapabilityInvitation::decode_and_verify(&v1).is_ok());
    assert!(check(&v1).is_err());
    assert!(check(&V2).is_ok());
    for end in 0..V2.len() {
        assert!(check(&V2[..end]).is_err(), "accepted prefix length {end}");
    }
}

#[test]
fn v2_reports_unknown_version_and_object_type_independently() {
    // Preserve the two header refusals found during corpus replay. The
    // published v1 vector alone fails earlier on the array field count.
    let mut version = V2.clone();
    version[1] = 3;
    assert_eq!(check(&version), Err(WireError::UnsupportedVersion(3)));

    let mut object_type = V2.clone();
    object_type[2] = 0;
    assert_eq!(
        check(&object_type),
        Err(WireError::UnsupportedObjectType(0))
    );
}

#[test]
fn size_limit_precedes_trailing_data_validation() {
    assert_eq!(MAX_SIGNED_INVITATION_BYTES, 512);
    for len in [V2.len() + 1, 511, 512, 513] {
        let mut padded = V2.clone();
        padded.resize(len, 0);
        let expected = if len > 512 {
            WireError::WireObjectTooLarge {
                actual: len,
                maximum: 512,
            }
        } else {
            WireError::TrailingData
        };
        assert_eq!(check(&padded), Err(expected));
    }
}

#[test]
#[should_panic(expected = "rejected the published v2 vector")]
fn catches_reject_everything() {
    let _ = check_result(&V2, Err(WireError::Malformed));
}

#[test]
#[should_panic(expected = "accepted bytes changed on re-encoding")]
fn catches_normalized_trailing_data() {
    let mut padded = V2.clone();
    padded.push(0);
    let _ = check_result(
        &padded,
        SignedCapabilityInvitationV2::decode_and_verify(&V2),
    );
}

#[test]
#[should_panic(expected = "wrong size-limit result")]
fn catches_skipped_size_check() {
    let _ = check_result(&[0; 513], Err(WireError::Malformed));
}

#[derive(Default)]
struct Replay {
    units: usize,
    accepted: usize,
    refusals: std::collections::HashSet<std::mem::Discriminant<WireError>>,
}

fn replay(path: &std::path::Path) -> Replay {
    use std::{fs, io::Read, mem::discriminant};

    let mut stats = Replay::default();
    for entry in fs::read_dir(path).expect("local corpus directory") {
        let entry = entry.expect("read local entry");
        assert!(
            entry.file_type().unwrap().is_file(),
            "expected a regular unit"
        );
        stats.units += 1;
        assert!(stats.units <= 4096, "too many corpus units");
        let mut bytes = Vec::new();
        fs::File::open(entry.path())
            .unwrap()
            .take(514)
            .read_to_end(&mut bytes)
            .unwrap();
        assert!(bytes.len() <= 513, "unit exceeds pilot limit");
        match check(&bytes) {
            Ok(()) => stats.accepted += 1,
            Err(error) => {
                stats.refusals.insert(discriminant(&error));
            }
        }
    }
    assert!(stats.units > 0, "empty replay directory");
    stats
}

#[test]
#[ignore = "replay synthetic fuzz/run.mjs corpora"]
fn replay_local_fuzz_corpus() {
    use std::{env, path::Path};

    let path = env::var_os("INVITATION_CORPUS").expect("set INVITATION_CORPUS");
    let stats = replay(Path::new(&path));
    println!(
        "units={} accepted={} distinct_refusals={}",
        stats.units,
        stats.accepted,
        stats.refusals.len()
    );
    if let Some(reference) = env::var_os("INVITATION_SEEDED_CORPUS") {
        let seeded = replay(Path::new(&reference));
        assert!(seeded.accepted > 0, "missing valid seed");
        println!(
            "shared_refusals={} seeded_only={} empty_only={}",
            seeded.refusals.intersection(&stats.refusals).count(),
            seeded.refusals.difference(&stats.refusals).count(),
            stats.refusals.difference(&seeded.refusals).count()
        );
    }
}
