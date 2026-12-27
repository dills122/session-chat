//! Maximum total lifetime of a KeyPackage leaf, on both sides (ADR 0041).
//!
//! A separate `mls-rs` client makes real packages and groups whose leaves last
//! as long as each case says. Our clients cannot make them. Expected results
//! are literals chosen with the inputs, never a comparison copied from the
//! adapter. All identities are synthetic.

use mls_rs::{
    CipherSuite, CipherSuiteProvider, Client, CryptoProvider, Group, MlsMessage, ProtocolVersion,
    client_builder::MlsConfig,
    crypto::{SignaturePublicKey, SignatureSecretKey},
    group::{LeafNodeSource, Node},
    identity::{
        SigningIdentity,
        basic::{BasicCredential, BasicIdentityProvider},
    },
    storage_provider::in_memory::{InMemoryGroupStateStorage, InMemoryKeyPackageStorage},
};
use mls_rs_crypto_awslc::AwsLcCryptoProvider;
use session_crypto_mls::{
    DurableClientIdentityRecord, DurableClientIdentityStorage, DurableStorage, IncomingMessage,
    MlsAdapterError, MlsWireMessage, SessionGroupId, SessionMlsClient, SessionMlsConfig,
    WelcomeMessage, create_client, create_key_package_validator, create_local_stream_guest,
    create_transient_client_with_storage, load_durable_client_with_storage,
};
use std::time::Duration;

const SUITE: CipherSuite = CipherSuite::CURVE25519_AES128;
const CREATED: u64 = 1_800_000_000;
const HOUR: u64 = 3_600;
const YEAR: u64 = 31_536_000;
const GROUP_ID: [u8; 32] = [0x5a; 32];

// RFC 8032 test vector 1. Public test-only bytes, never a production identity.
const FIXED_CREDENTIAL: [u8; 32] = [0x42; 32];
const FIXED_SIGNING_SEED: [u8; 32] = [
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
];
const FIXED_SIGNING_PUBLIC_KEY: [u8; 32] = [
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
];

#[derive(Clone, Default)]
struct Stores {
    groups: InMemoryGroupStateStorage,
    key_packages: InMemoryKeyPackageStorage,
}

fn crypto() -> AwsLcCryptoProvider {
    AwsLcCryptoProvider::with_enabled_cipher_suites(vec![SUITE])
}

/// A client outside the adapter, identical to ours except for `lifetime`.
fn raw_client(
    credential: [u8; 32],
    secret: SignatureSecretKey,
    public: SignaturePublicKey,
    lifetime: u64,
    stores: Stores,
) -> Client<impl MlsConfig> {
    Client::builder()
        .identity_provider(BasicIdentityProvider)
        .crypto_provider(crypto())
        .key_package_repo(stores.key_packages)
        .group_state_storage(stores.groups)
        .protocol_version(ProtocolVersion::MLS_10)
        .key_package_lifetime(Duration::from_secs(lifetime))
        .signing_identity(
            SigningIdentity::new(
                BasicCredential::new(credential.to_vec()).into_credential(),
                public,
            ),
            secret,
            SUITE,
        )
        .build()
}

fn fresh_raw_client(credential: u8, lifetime: u64) -> Client<impl MlsConfig> {
    let (secret, public) = crypto()
        .cipher_suite_provider(SUITE)
        .expect("selected ciphersuite")
        .signature_key_generate()
        .expect("signature key");
    raw_client(
        [credential; 32],
        secret,
        public,
        lifetime,
        Stores::default(),
    )
}

/// Same credential and signer as [`fixed_durable_client`].
fn fixed_raw_client(lifetime: u64, stores: Stores) -> Client<impl MlsConfig> {
    raw_client(
        FIXED_CREDENTIAL,
        SignatureSecretKey::from([FIXED_SIGNING_SEED, FIXED_SIGNING_PUBLIC_KEY].concat()),
        SignaturePublicKey::from(FIXED_SIGNING_PUBLIC_KEY.to_vec()),
        lifetime,
        stores,
    )
}

#[derive(Clone)]
struct FixedIdentity;

impl DurableClientIdentityStorage for FixedIdentity {
    type Error = ();

    fn load_client_identity(
        &self,
        _group_id: &SessionGroupId,
    ) -> Result<Option<DurableClientIdentityRecord>, ()> {
        let record = [
            b"SCMLSID1".as_slice(),
            &[1, 1, 0, 1, 1],
            &FIXED_CREDENTIAL,
            &FIXED_SIGNING_PUBLIC_KEY,
            &FIXED_SIGNING_SEED,
            &FIXED_SIGNING_PUBLIC_KEY,
        ]
        .concat();
        DurableClientIdentityRecord::from_storage_bytes(record)
            .map(Some)
            .map_err(|_| ())
    }

    fn insert_client_identity(
        &self,
        _group_id: &SessionGroupId,
        _encoded: DurableClientIdentityRecord,
    ) -> Result<(), ()> {
        Err(())
    }
}

fn group_id() -> SessionGroupId {
    SessionGroupId::new(GROUP_ID).expect("nonzero group id")
}

fn fixed_durable_client(
    stores: &Stores,
) -> SessionMlsClient<impl SessionMlsConfig, DurableStorage> {
    load_durable_client_with_storage(
        group_id(),
        stores.groups.clone(),
        stores.key_packages.clone(),
        FixedIdentity,
    )
    .expect("fixed identity loads")
}

fn raw_package(client: &Client<impl MlsConfig>, created: u64) -> Vec<u8> {
    client
        .generate_key_package_message(Default::default(), Default::default(), Some(created.into()))
        .expect("raw KeyPackage")
        .to_bytes()
        .expect("serialize KeyPackage")
}

/// Reads both times straight from the TLS bytes, without the library. Every
/// earlier field has a fixed length in the only shape the adapter accepts.
fn package_times(message: &[u8]) -> (u64, u64) {
    const SOURCE: usize = 153;
    assert_eq!(message[SOURCE], 1, "KeyPackage leaf source");
    let time = |start: usize| {
        u64::from_be_bytes(message[start..start + 8].try_into().expect("eight bytes"))
    };
    (time(SOURCE + 1), time(SOURCE + 9))
}

fn raw_group<C: MlsConfig>(client: &Client<C>, created: u64) -> Group<C> {
    client
        .create_group_with_id(
            GROUP_ID.to_vec(),
            Default::default(),
            Default::default(),
            Some(created.into()),
        )
        .expect("raw group")
}

/// Adds one package and commits, as a host must before it sends a Welcome.
fn raw_add(group: &mut Group<impl MlsConfig>, package: &[u8], clock: u64) -> WelcomeMessage {
    let output = group
        .commit_builder()
        .add_member(MlsMessage::from_bytes(package).expect("package"))
        .expect("Add")
        .commit_time(clock.into())
        .build()
        .expect("Add commit");
    group.apply_pending_commit().expect("host commits first");
    WelcomeMessage::from_bytes(
        &output.welcome_messages[0]
            .to_bytes()
            .expect("serialize Welcome"),
    )
    .expect("bounded Welcome")
}

/// Total lifetime in seconds and whether the limit allows it.
const TOTALS: [(&str, u64, bool); 8] = [
    ("one second", 1, true),
    ("one below the limit", 3_599, true),
    ("the limit", 3_600, true),
    ("one above the limit", 3_601, false),
    ("an hour plus five backdated seconds", 3_605, false),
    ("an hour backdated by an hour", 7_200, false),
    ("a year", 31_536_000, false),
    ("a century", 3_153_600_000, false),
];

/// The checking client's clock, and whether the leaf is valid at that moment.
#[derive(Clone, Copy, Debug)]
enum Clock {
    SecondBefore,
    FirstSecond,
    Middle,
    LastSecond,
    SecondAfter,
}

const CLOCKS: [(Clock, bool); 5] = [
    (Clock::SecondBefore, false),
    (Clock::FirstSecond, true),
    (Clock::Middle, true),
    (Clock::LastSecond, true),
    (Clock::SecondAfter, false),
];

fn clock_time(clock: Clock, total: u64) -> u64 {
    match clock {
        Clock::SecondBefore => CREATED - 1,
        Clock::FirstSecond => CREATED,
        Clock::Middle => CREATED + total / 2,
        Clock::LastSecond => CREATED + total,
        Clock::SecondAfter => CREATED + total + 1,
    }
}

/// Runs every total at every clock and returns (accepted, refused) counts.
fn leaf_lifetime_matrix(mut check: impl FnMut(u64, u64, bool, &str)) -> (u32, u32) {
    let (mut accepted, mut refused) = (0, 0);
    for (name, total, total_allowed) in TOTALS {
        for (clock, valid_now) in CLOCKS {
            let expected = total_allowed && valid_now;
            check(
                total,
                clock_time(clock, total),
                expected,
                &format!("{name}, {clock:?}"),
            );
            *(if expected {
                &mut accepted
            } else {
                &mut refused
            }) += 1;
        }
    }
    (accepted, refused)
}

#[test]
fn host_matrix_requires_a_short_total_and_a_current_package() {
    let counts = leaf_lifetime_matrix(|total, now, accepted, cell| {
        let package = raw_package(&fresh_raw_client(0x21, total), CREATED);
        assert_eq!(
            package_times(&package),
            (CREATED, CREATED + total),
            "{cell}"
        );
        assert_eq!(
            create_key_package_validator()
                .validate_key_package(&package, now)
                .map(|validated| validated.credential_identity() == &[0x21; 32]),
            if accepted {
                Ok(true)
            } else {
                Err(MlsAdapterError::RejectedKeyPackage)
            },
            "{cell}"
        );
    });
    assert_eq!(counts, (9, 31));
}

#[test]
fn guest_matrix_requires_a_short_total_and_a_current_host_leaf() {
    let counts = leaf_lifetime_matrix(|total, now, accepted, cell| {
        let mut host = raw_group(&fresh_raw_client(0x31, total), CREATED);
        // The guest's own leaf is always ours, short and current.
        let guest = create_client().expect("guest");
        let package = guest.generate_key_package(now).expect("guest KeyPackage");
        assert_eq!(package_times(package.as_bytes()), (now, now + HOUR));
        let welcome = raw_add(&mut host, package.as_bytes(), now);

        assert_eq!(
            guest
                .join_group(welcome, now)
                .map(|group| (group.epoch(), group.member_count())),
            if accepted {
                Ok((1, 2))
            } else {
                Err(MlsAdapterError::ProtocolRejected)
            },
            "{cell}"
        );
        // The host committed before the guest could decide either way.
        assert_eq!(host.roster().members().len(), 2, "{cell}");
    });
    assert_eq!(counts, (9, 31));
}

#[test]
fn backdating_uses_up_the_total() {
    let validator = create_key_package_validator();
    let now = CREATED;

    let extended = raw_package(&fresh_raw_client(0x22, HOUR + 5), now - 5);
    assert_eq!(package_times(&extended), (now - 5, now + HOUR));
    assert!(matches!(
        validator.validate_key_package(&extended, now),
        Err(MlsAdapterError::RejectedKeyPackage)
    ));

    let shortened = raw_package(&fresh_raw_client(0x23, HOUR), now - 5);
    assert_eq!(package_times(&shortened), (now - 5, now + 3_595));
    for (clock, accepted) in [(now, true), (now + 3_595, true), (now + 3_596, false)] {
        assert_eq!(
            validator.validate_key_package(&shortened, clock).is_ok(),
            accepted,
            "{} seconds after now",
            clock - now
        );
    }
}

#[test]
fn local_stream_requires_both_exact_endpoints_on_each_side() -> Result<(), MlsAdapterError> {
    let validator = create_key_package_validator();
    for (start, duration, accepted) in [
        (CREATED - 5, HOUR, true),
        (CREATED - 5, HOUR - 1, false),
        (CREATED - 4, HOUR - 1, false),
    ] {
        let peer = fresh_raw_client(0x36, duration);
        let package = raw_package(&peer, start);
        validator.validate_key_package(&package, CREATED)?;
        assert_eq!(
            validator
                .validate_local_stream_key_package(&package, CREATED, CREATED)
                .is_ok(),
            accepted
        );
        let mut host = raw_group(&peer, start);
        let guest = create_local_stream_guest(CREATED, CREATED)?;
        let welcome = raw_add(&mut host, guest.key_package().as_bytes(), CREATED);
        assert_eq!(
            guest.check_welcome(welcome)?.join(CREATED).is_ok(),
            accepted
        );
    }
    Ok(())
}

#[test]
fn local_stream_refuses_two_recipients_even_when_one_matches() -> Result<(), MlsAdapterError> {
    let guest = create_local_stream_guest(CREATED, CREATED)?;
    let other = create_local_stream_guest(CREATED, CREATED)?;
    let mut host = raw_group(&fresh_raw_client(0x37, HOUR), CREATED - 5);
    let mut builder = host.commit_builder();
    for package in [guest.key_package(), other.key_package()] {
        builder = builder
            .add_member(MlsMessage::from_bytes(package.as_bytes()).expect("package"))
            .expect("add");
    }
    let output = builder
        .commit_time(CREATED.into())
        .build()
        .expect("two Adds");
    let welcome = &output.welcome_messages[0];
    assert_eq!(welcome.welcome_key_package_references().len(), 2);
    let bytes = welcome.to_bytes().expect("Welcome");
    assert!(
        guest
            .check_welcome(WelcomeMessage::from_bytes(&bytes)?)
            .is_err()
    );
    Ok(())
}

#[test]
fn local_stream_rejects_valid_mls_outside_the_message_profile() -> Result<(), MlsAdapterError> {
    for (length, aad, accepted) in [
        (1_036, vec![], true),
        (1_037, vec![], false),
        (8, vec![1], false),
    ] {
        let mut host = raw_group(&fresh_raw_client(0x38, HOUR), CREATED - 5);
        let guest = create_local_stream_guest(CREATED, CREATED)?;
        let welcome = raw_add(&mut host, guest.key_package().as_bytes(), CREATED);
        let mut joined = guest.check_welcome(welcome)?.join(CREATED)?;
        let message = host
            .encrypt_application_message(&vec![0; length], aad)
            .expect("application");
        let bytes = message.to_bytes().expect("wire");
        assert_eq!(joined.decrypt(&bytes).is_ok(), accepted);
    }
    Ok(())
}

/// The case that passed before the limit existed. One second is left, so a
/// check of the time remaining would still accept it.
#[test]
fn a_year_long_leaf_is_refused_on_both_sides_with_one_second_left() {
    let now = CREATED + YEAR - 1;
    let package = raw_package(&fresh_raw_client(0x24, YEAR), CREATED);
    assert!(matches!(
        create_key_package_validator().validate_key_package(&package, now),
        Err(MlsAdapterError::RejectedKeyPackage)
    ));

    let mut host = raw_group(&fresh_raw_client(0x34, YEAR), CREATED);
    let guest = create_client().expect("guest");
    let package = guest.generate_key_package(now).expect("guest KeyPackage");
    let welcome = raw_add(&mut host, package.as_bytes(), now);
    assert!(matches!(
        guest.join_group(welcome, now),
        Err(MlsAdapterError::ProtocolRejected)
    ));
}

#[test]
fn a_package_that_never_ends_is_refused() {
    let package = raw_package(&fresh_raw_client(0x25, u64::MAX - CREATED), CREATED);
    assert_eq!(package_times(&package), (CREATED, u64::MAX));
    assert!(matches!(
        create_key_package_validator().validate_key_package(&package, CREATED),
        Err(MlsAdapterError::RejectedKeyPackage)
    ));
}

/// The host's leaf is first in the tree. This covers the guest's leaf behind
/// it, which only a package made outside the adapter can make too long.
#[test]
fn the_guest_also_checks_its_own_leaf() {
    for (total, accepted) in [(HOUR, true), (HOUR + 1, false), (YEAR, false)] {
        let stores = Stores::default();
        let package = raw_package(&fixed_raw_client(total, stores.clone()), CREATED);
        let mut host = raw_group(&fresh_raw_client(0x35, HOUR), CREATED);
        let welcome = raw_add(&mut host, &package, CREATED);

        assert_eq!(
            fixed_durable_client(&stores)
                .join_group(welcome, CREATED)
                .map(|group| group.member_count()),
            if accepted {
                Ok(2)
            } else {
                Err(MlsAdapterError::ProtocolRejected)
            },
            "own leaf lasts {total} seconds"
        );
        assert!(stores.groups.stored_groups().is_empty());
        assert_eq!(stores.key_packages.key_packages().len(), 1);
    }
}

/// A key update replaces the leaf, and the new one has no lifetime to check.
/// The limit therefore cannot see how long this host's first leaf lasted.
#[test]
fn a_host_leaf_from_a_key_update_has_no_lifetime_and_is_accepted() {
    let mut host = raw_group(&fresh_raw_client(0x36, YEAR), CREATED);
    host.commit_builder().build().expect("key update");
    host.apply_pending_commit().expect("apply key update");
    assert!(matches!(
        &host.export_tree().nodes()[0],
        Some(Node::Leaf(leaf)) if matches!(leaf.leaf_node_source, LeafNodeSource::Commit(_))
    ));

    let guest = create_client().expect("guest");
    let package = guest.generate_key_package(CREATED).expect("KeyPackage");
    let welcome = raw_add(&mut host, package.as_bytes(), CREATED);
    let joined = guest
        .join_group(welcome, CREATED)
        .expect("a Commit leaf carries no lifetime");
    assert_eq!((joined.epoch(), joined.member_count()), (2, 2));
}

/// A refused join stores nothing and keeps the KeyPackage. The transient
/// identity is still spent, because that happens before the Welcome is read.
#[test]
fn a_refused_transient_join_stores_nothing_and_spends_the_one_attempt() {
    let stores = Stores::default();
    let guest =
        create_transient_client_with_storage(stores.groups.clone(), stores.key_packages.clone())
            .expect("guest");
    let package = guest.generate_key_package(CREATED).expect("KeyPackage");

    for (credential, total) in [(0x37, HOUR + 1), (0x38, HOUR)] {
        let mut host = raw_group(&fresh_raw_client(credential, total), CREATED);
        let welcome = raw_add(&mut host, package.as_bytes(), CREATED);
        assert!(
            matches!(
                guest.join_group(welcome, CREATED),
                Err(MlsAdapterError::ProtocolRejected)
            ),
            "host leaf lasts {total} seconds"
        );
        assert!(stores.groups.stored_groups().is_empty());
        assert_eq!(stores.key_packages.key_packages().len(), 1);
    }
}

/// The same refusal leaves a durable guest able to join a good group. This is
/// also the control for the transient case above.
#[test]
fn a_durable_guest_can_still_join_after_refusing_a_long_leaf() {
    let stores = Stores::default();
    let guest = fixed_durable_client(&stores);
    let package = guest.generate_key_package(CREATED).expect("KeyPackage");

    let mut long_host = raw_group(&fresh_raw_client(0x39, HOUR + 1), CREATED);
    let refused = raw_add(&mut long_host, package.as_bytes(), CREATED);
    assert!(matches!(
        guest.join_group(refused, CREATED),
        Err(MlsAdapterError::ProtocolRejected)
    ));
    assert!(stores.groups.stored_groups().is_empty());
    assert_eq!(stores.key_packages.key_packages().len(), 1);

    let mut host = raw_group(&fresh_raw_client(0x3a, HOUR), CREATED);
    let welcome = raw_add(&mut host, package.as_bytes(), CREATED);
    let mut joined = guest.join_group(welcome, CREATED).expect("good Welcome");
    joined.write_to_storage().expect("guest state stored");
    assert_eq!(stores.groups.stored_groups(), [GROUP_ID.to_vec()]);
    assert!(stores.key_packages.key_packages().is_empty());

    let message = host
        .encrypt_application_message(b"synthetic", Vec::new())
        .expect("host message")
        .to_bytes()
        .expect("serialize message");
    assert_eq!(
        joined.process_message(MlsWireMessage::from_bytes(&message).expect("bounded message")),
        Ok(IncomingMessage::Application(b"synthetic".to_vec()))
    );
}

/// Loading never applies the limit, so a committed member is not stranded.
/// Both leaves here last a year and could no longer be admitted or joined.
#[test]
fn a_stored_group_with_long_leaves_still_loads_and_works() {
    let stores = Stores::default();
    let mut stored = raw_group(&fixed_raw_client(YEAR, stores.clone()), CREATED);
    let peer = fresh_raw_client(0x3b, YEAR);
    let output = stored
        .commit_builder()
        .add_member(MlsMessage::from_bytes(&raw_package(&peer, CREATED)).expect("package"))
        .expect("Add")
        .commit_time(CREATED.into())
        .build()
        .expect("Add commit");
    stored.apply_pending_commit().expect("committed membership");
    stored.write_to_storage().expect("stored membership");
    drop(stored);
    let (mut peer_group, _) = peer
        .join_group(None, &output.welcome_messages[0], Some(CREATED.into()))
        .expect("peer joins");

    let mut loaded = fixed_durable_client(&stores)
        .load_group(group_id())
        .expect("committed group still loads");
    assert_eq!((loaded.epoch(), loaded.member_count()), (1, 2));

    // An update leaves our year-long leaf in place and must still apply.
    let update = peer_group
        .commit_builder()
        .build()
        .expect("peer update")
        .commit_message
        .to_bytes()
        .expect("serialize update");
    peer_group.apply_pending_commit().expect("apply update");
    assert_eq!(
        loaded.process_message(MlsWireMessage::from_bytes(&update).expect("bounded update")),
        Ok(IncomingMessage::EpochAdvanced)
    );
    let sent = loaded
        .encrypt_application_message(b"still here")
        .expect("message after update");
    let received = peer_group
        .process_incoming_message(MlsMessage::from_bytes(sent.as_bytes()).expect("message"))
        .expect("peer reads it");
    assert!(matches!(
        received,
        mls_rs::group::ReceivedMessage::ApplicationMessage(message)
            if message.data() == b"still here"
    ));
}
