#[path = "capability_admission/leaf_lifetime.rs"]
mod leaf_lifetime;
#[path = "capability_admission/timing.rs"]
mod timing;

use admission_capability::{
    CapabilityAdmissionError, CapabilityAdmissionPolicy, CapabilityAdmissionVerifier,
};
use ed25519_dalek::SigningKey;
use session_crypto_hpke::{
    AwsLcInvitationJoinProtector, InvitationHpkePrivateKey, InvitationJoinProtector,
    OpenedCapabilityJoinRequest,
};
use session_crypto_mls::{KeyPackageReference, create_client, create_key_package_validator};
use session_protocol::{
    CapabilityInvitationClaims, CapabilityInvitationV2Claims, CapabilityJoinRequest,
    DepositCapability, InvitationJoinBinding, JoinRequestBinding, LocalWelcomeDepositEndpoint,
    MlsKeyPackageBinding, ProtectedJoinRequest, SecretCapability, SignedCapabilityInvitationV2,
};

const NOW: u64 = 1_700_000_000;
const INVITATION_ID: [u8; 16] = [0x11; 16];
const CHALLENGE: [u8; 32] = [0x22; 32];
const KEY_ID: [u8; 16] = [0x33; 16];
const REQUEST_ID: [u8; 16] = [0x44; 16];
const NONCE: [u8; 32] = [0x55; 32];

#[derive(Clone, Copy)]
struct FixtureOptions {
    invitation_id: [u8; 16],
    invitation_issued_at: u64,
    challenge: [u8; 32],
    key_id: [u8; 16],
    signing_seed: [u8; 32],
    request_id: [u8; 16],
    nonce: [u8; 32],
    request_issued_at: u64,
    request_expires_at: u64,
    /// `None` uses the request expiry.
    endpoint_expires_at: Option<u64>,
    key_package_created_at: u64,
    reference_override: Option<[u8; 32]>,
    credential_override: Option<[u8; 32]>,
    leaf_override: Option<[u8; 32]>,
    substitute_key_package: bool,
}

impl Default for FixtureOptions {
    fn default() -> Self {
        Self {
            invitation_id: INVITATION_ID,
            invitation_issued_at: NOW,
            challenge: CHALLENGE,
            key_id: KEY_ID,
            signing_seed: [0xa5; 32],
            request_id: REQUEST_ID,
            nonce: NONCE,
            request_issued_at: NOW + 1,
            request_expires_at: NOW + 3_600,
            endpoint_expires_at: None,
            key_package_created_at: NOW,
            reference_override: None,
            credential_override: None,
            leaf_override: None,
            substitute_key_package: false,
        }
    }
}

struct OpenedFixture {
    opened: OpenedCapabilityJoinRequest,
    key_package_reference: KeyPackageReference,
}

fn opened_fixture(options: FixtureOptions) -> OpenedFixture {
    let sealed = sealed_fixture(options);
    OpenedFixture {
        opened: sealed.open(),
        key_package_reference: sealed.key_package_reference,
    }
}

/// One protected request that the host can open again, as after a retry.
struct SealedFixture {
    invitation: SignedCapabilityInvitationV2,
    invitation_private_key: InvitationHpkePrivateKey,
    protected: ProtectedJoinRequest,
    key_package_reference: KeyPackageReference,
}

impl SealedFixture {
    fn open(&self) -> OpenedCapabilityJoinRequest {
        AwsLcInvitationJoinProtector::new()
            .open_capability_request(
                &self.invitation_private_key,
                &self.invitation,
                &self.protected,
            )
            .expect("open request")
    }
}

/// One package as the guest sends it, with the values the request claims.
struct PackageFixture {
    encoded: Vec<u8>,
    reference: KeyPackageReference,
    credential_identity: [u8; 32],
    leaf_signature_key: [u8; 32],
}

fn sealed_fixture(options: FixtureOptions) -> SealedFixture {
    sealed_package_fixture(options, generated_package(options))
}

fn generated_package(options: FixtureOptions) -> PackageFixture {
    let joiner = create_client().expect("create joiner");
    let key_package = joiner
        .generate_key_package(options.key_package_created_at)
        .expect("generate KeyPackage");
    let expected = create_key_package_validator()
        .validate_key_package(key_package.as_bytes(), options.key_package_created_at)
        .expect("validate fixture KeyPackage");
    let encoded = if options.substitute_key_package {
        create_client()
            .expect("create substitute joiner")
            .generate_key_package(options.key_package_created_at)
            .expect("generate substitute KeyPackage")
            .as_bytes()
            .to_vec()
    } else {
        key_package.as_bytes().to_vec()
    };
    PackageFixture {
        encoded,
        reference: *expected.key_package_reference(),
        credential_identity: *expected.credential_identity(),
        leaf_signature_key: *expected.leaf_signature_key(),
    }
}

fn sealed_package_fixture(options: FixtureOptions, package: PackageFixture) -> SealedFixture {
    let hpke = AwsLcInvitationJoinProtector::new();
    let generated_hpke = hpke
        .generate_invitation_key()
        .expect("generate invitation HPKE key");
    let invitation_signing_key = SigningKey::from_bytes(&options.signing_seed);
    let claims = CapabilityInvitationClaims::new(
        options.invitation_id,
        options.invitation_issued_at,
        options.invitation_issued_at + 3_600,
        options.challenge,
        SecretCapability::new([0x66; 32]).expect("nonzero capability"),
    )
    .expect("valid invitation claims");
    let claims =
        CapabilityInvitationV2Claims::new(claims, options.key_id, *generated_hpke.public_key())
            .expect("valid invitation v2 claims");
    let invitation = SignedCapabilityInvitationV2::sign(claims, &invitation_signing_key)
        .expect("sign invitation");
    let invitation_private_key = generated_hpke.into_private_key();

    let invitation_binding = InvitationJoinBinding::new(
        options.invitation_id,
        options.challenge,
        options.key_id,
        invitation_signing_key.verifying_key().to_bytes(),
    )
    .expect("valid invitation binding");
    let request_binding = JoinRequestBinding::new(
        options.request_id,
        options.request_issued_at,
        options.request_expires_at,
        options.nonce,
    )
    .expect("valid request binding");
    let mls_binding = MlsKeyPackageBinding::new(
        options.reference_override.unwrap_or(package.reference),
        package.encoded,
        options
            .credential_override
            .unwrap_or(package.credential_identity),
        options.leaf_override.unwrap_or(package.leaf_signature_key),
    )
    .expect("valid MLS binding");
    let response_endpoint = LocalWelcomeDepositEndpoint::new(
        [0x77; 16],
        [0x88; 16],
        DepositCapability::new([0x99; 32]).expect("nonzero deposit capability"),
        options
            .endpoint_expires_at
            .unwrap_or(options.request_expires_at),
    )
    .expect("valid response endpoint");
    let request = CapabilityJoinRequest::new(
        invitation_binding,
        request_binding,
        mls_binding,
        response_endpoint,
    )
    .expect("valid request");
    let protected = hpke
        .seal_capability_request(&invitation, &request)
        .expect("seal request");

    SealedFixture {
        invitation,
        invitation_private_key,
        protected,
        key_package_reference: package.reference,
    }
}

#[test]
fn hpke_opened_request_reserves_exact_validated_key_package() {
    let fixture = opened_fixture(FixtureOptions::default());
    let policy = CapabilityAdmissionPolicy::new(3_600, 5, 8).expect("valid policy");
    let mut verifier = CapabilityAdmissionVerifier::new(policy);

    let verified = verifier
        .verify_and_reserve(fixture.opened, NOW + 1)
        .expect("verify exact admission binding");

    assert_eq!(verified.invitation_id(), &INVITATION_ID);
    assert_eq!(verified.join_request_id(), &REQUEST_ID);
    assert_eq!(
        verified.key_package_reference(),
        &fixture.key_package_reference
    );
    assert_eq!(verifier.pending_count(), 1);
}

#[test]
fn zero_lifetime_or_capacity_policy_is_rejected() {
    assert!(matches!(
        CapabilityAdmissionPolicy::new(0, 5, 8),
        Err(CapabilityAdmissionError::InvalidPolicy)
    ));
    assert!(matches!(
        CapabilityAdmissionPolicy::new(3_600, 5, 0),
        Err(CapabilityAdmissionError::InvalidPolicy)
    ));
}

#[test]
fn key_package_reference_credential_and_leaf_substitution_leave_no_replay_state() {
    let alternate_leaf = SigningKey::from_bytes(&[0xb7; 32])
        .verifying_key()
        .to_bytes();
    let mismatches = [
        FixtureOptions {
            reference_override: Some([0xa1; 32]),
            ..FixtureOptions::default()
        },
        FixtureOptions {
            credential_override: Some([0xa2; 32]),
            ..FixtureOptions::default()
        },
        FixtureOptions {
            leaf_override: Some(alternate_leaf),
            ..FixtureOptions::default()
        },
        FixtureOptions {
            substitute_key_package: true,
            ..FixtureOptions::default()
        },
    ];
    let policy = CapabilityAdmissionPolicy::new(3_600, 5, 8).expect("valid policy");
    let mut verifier = CapabilityAdmissionVerifier::new(policy);

    for mismatch in mismatches {
        let result = verifier.verify_and_reserve(opened_fixture(mismatch).opened, NOW + 1);
        assert!(matches!(result, Err(CapabilityAdmissionError::Rejected)));
        assert_eq!(verifier.pending_count(), 0);
    }
}

#[test]
fn capacity_rejection_does_not_evict_or_replace_a_live_reservation() {
    let policy = CapabilityAdmissionPolicy::new(3_600, 5, 1).expect("valid policy");
    let mut verifier = CapabilityAdmissionVerifier::new(policy);
    verifier
        .verify_and_reserve(opened_fixture(FixtureOptions::default()).opened, NOW + 1)
        .expect("first request reserves the only slot");
    let another_generation = opened_fixture(FixtureOptions {
        invitation_id: [0x12; 16],
        challenge: [0x23; 32],
        key_id: [0x34; 16],
        signing_seed: [0xa6; 32],
        request_id: [0x45; 16],
        nonce: [0x56; 32],
        ..FixtureOptions::default()
    });

    assert!(matches!(
        verifier.verify_and_reserve(another_generation.opened, NOW + 1),
        Err(CapabilityAdmissionError::CapacityExceeded)
    ));
    assert_eq!(verifier.pending_count(), 1);
}

#[test]
fn public_errors_are_coarse_and_do_not_echo_key_or_capability_material() {
    assert_eq!(
        CapabilityAdmissionError::Rejected.to_string(),
        "capability admission rejected"
    );
    assert_eq!(
        format!("{:?}", CapabilityAdmissionError::Rejected),
        "Rejected"
    );
    assert!(
        !CapabilityAdmissionError::Rejected
            .to_string()
            .contains("6666")
    );
}

#[test]
fn expired_future_and_overlong_requests_leave_no_replay_state() {
    let policy = CapabilityAdmissionPolicy::new(120, 5, 8).expect("valid policy");
    let mut verifier = CapabilityAdmissionVerifier::new(policy);
    let expired = opened_fixture(FixtureOptions {
        request_expires_at: NOW + 10,
        ..FixtureOptions::default()
    });
    let future = opened_fixture(FixtureOptions {
        request_issued_at: NOW + 10,
        ..FixtureOptions::default()
    });
    let overlong = opened_fixture(FixtureOptions::default());

    for (opened, now) in [
        (expired.opened, NOW + 10),
        (future.opened, NOW + 1),
        (overlong.opened, NOW + 1),
    ] {
        assert!(matches!(
            verifier.verify_and_reserve(opened, now),
            Err(CapabilityAdmissionError::Rejected)
        ));
        assert_eq!(verifier.pending_count(), 0);
    }
}

#[test]
fn request_id_and_nonce_replays_fail_within_one_invitation_generation() {
    let policy = CapabilityAdmissionPolicy::new(3_600, 5, 8).expect("valid policy");
    let mut verifier = CapabilityAdmissionVerifier::new(policy);
    verifier
        .verify_and_reserve(opened_fixture(FixtureOptions::default()).opened, NOW + 1)
        .expect("first request reserves replay state");

    for replay in [
        FixtureOptions {
            nonce: [0x56; 32],
            ..FixtureOptions::default()
        },
        FixtureOptions {
            request_id: [0x45; 16],
            ..FixtureOptions::default()
        },
    ] {
        assert!(matches!(
            verifier.verify_and_reserve(opened_fixture(replay).opened, NOW + 1),
            Err(CapabilityAdmissionError::Replay)
        ));
        assert_eq!(verifier.pending_count(), 1);
    }
}

#[test]
fn same_request_values_are_independent_after_fresh_invitation_reissue() {
    let policy = CapabilityAdmissionPolicy::new(3_600, 5, 8).expect("valid policy");
    let mut verifier = CapabilityAdmissionVerifier::new(policy);
    verifier
        .verify_and_reserve(opened_fixture(FixtureOptions::default()).opened, NOW + 1)
        .expect("first generation reserves replay state");
    let reissued = opened_fixture(FixtureOptions {
        challenge: [0x23; 32],
        key_id: [0x34; 16],
        signing_seed: [0xa6; 32],
        ..FixtureOptions::default()
    });

    verifier
        .verify_and_reserve(reissued.opened, NOW + 1)
        .expect("fresh invitation generation has independent replay state");

    assert_eq!(verifier.pending_count(), 2);
}

#[test]
fn release_is_one_shot_and_stale_release_cannot_remove_replacement() {
    let policy = CapabilityAdmissionPolicy::new(3_600, 5, 8).expect("valid policy");
    let mut verifier = CapabilityAdmissionVerifier::new(policy);
    let stale = verifier
        .verify_and_reserve(
            opened_fixture(FixtureOptions {
                request_expires_at: NOW + 10,
                ..FixtureOptions::default()
            })
            .opened,
            NOW + 1,
        )
        .expect("short request reserves replay state");
    let replacement = verifier
        .verify_and_reserve(
            opened_fixture(FixtureOptions {
                request_issued_at: NOW + 10,
                request_expires_at: NOW + 20,
                ..FixtureOptions::default()
            })
            .opened,
            NOW + 10,
        )
        .expect("expired replay state is replaced safely");

    assert!(matches!(
        verifier.release(stale),
        Err(CapabilityAdmissionError::ReservationMismatch)
    ));
    assert_eq!(verifier.pending_count(), 1);
    verifier
        .release(replacement)
        .expect("current reservation releases once");
    assert_eq!(verifier.pending_count(), 0);
}
