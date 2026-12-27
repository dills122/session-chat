//! A small test peer written from the same documents. It checks this guest
//! against the specs, not against the real host. Refusals sit beside controls.

use crate::{
    Refused, Result,
    body::{self, Body},
    cbor::{Reader, Writer},
    clock::{Clock, Reading},
    invitation::{self, Invitation, Limits},
    member::{self, Session},
    request::{self, Window},
};
use ed25519_dalek::SigningKey;
use hpke::{
    Deserializable, Kem as KemTrait, OpModeR, PskBundle, Serializable, aead::AesGcm128,
    kdf::HkdfSha256, kem::X25519HkdfSha256 as Kem, setup_receiver,
};
use mls_rs::{ExtensionList, Group, MlsMessage, client_builder::MlsConfig, time::MlsTime};
use zeroize::Zeroizing;

const ISSUED: u64 = 2_000_000_000;

fn fields(key: &SigningKey, recipient: [u8; 32], issued: u64, life: u64) -> Invitation {
    Invitation {
        id: [1; 16],
        issued,
        expires: issued + life,
        challenge: [2; 32],
        capability: Zeroizing::new([3; 32]),
        inviter: key.verifying_key().to_bytes(),
        key_id: [4; 16],
        recipient,
    }
}

fn reading(unix: u64, now: u64) -> Reading {
    Reading { unix, now }
}

fn hex(text: &str) -> Vec<u8> {
    let digits = text.trim().as_bytes();
    let pairs = digits
        .chunks(2)
        .map(|pair| std::str::from_utf8(pair).unwrap());
    pairs
        .map(|pair| u8::from_str_radix(pair, 16).unwrap())
        .collect()
}

macro_rules! fixture {
    ($path:literal) => {
        hex(include_str!(concat!(
            "../../../crates/session-protocol/tests/fixtures/",
            $path
        )))
    };
}

#[test]
fn published_wire_examples_reencode_exactly() {
    let endpoint = fixture!("join-v1/endpoint.hex");
    let request = fixture!("join-v1/request.hex");
    let protected = fixture!("join-v1/protected.hex");
    let aad = fixture!("join-v1/aad.hex");

    // 'u' is an integer and 'b' a byte string, in the published field order.
    let copy = |bytes: &[u8], layout: &str, items: u64| {
        let mut reader = Reader::array(bytes, items).unwrap();
        layout
            .chars()
            .fold(Writer::array(items, 1_024), |writer, kind| match kind {
                'u' => writer.uint(reader.uint().unwrap()),
                _ => writer.bytes(reader.bytes().unwrap()),
            })
    };
    assert_eq!(*copy(&endpoint, "uuubbbu", 7).finish(), endpoint);
    assert_eq!(
        *copy(&request, "uuubbbbbuubuubbubbuu", 21)
            .item(&endpoint)
            .finish(),
        request
    );
    assert_eq!(*copy(&protected, "uuubbbb", 7).finish(), protected);
    let mut reader = Reader::array(&protected, 7).unwrap();
    let rebuilt = Writer::array(6, 128)
        .uint(reader.uint().unwrap())
        .uint(reader.uint().unwrap())
        .uint(reader.uint().unwrap())
        .bytes(reader.bytes().unwrap())
        .bytes(reader.bytes().unwrap())
        .bytes(reader.bytes().unwrap());
    assert_eq!(*rebuilt.finish(), aad);
}

#[test]
fn only_a_signed_2_2_invitation_opens() {
    let key = SigningKey::from_bytes(&[9; 32]);
    let fields = fields(&key, [5; 32], ISSUED, 600);
    let good = invitation::sign(&fields, (2, 2), &key);
    assert!(Invitation::open(&good).is_ok());

    for pair in [(1, 1), (1, 2), (2, 1), (2, 3), (3, 2), (0, 0)] {
        assert!(Invitation::open(&invitation::sign(&fields, pair, &key)).is_err());
    }
    assert!(Invitation::open(&fixture!("signed-invitation-v2.hex")).is_err());
    assert!(Invitation::open(&fixture!("signed-invitation-v1.hex")).is_err());
    assert!(
        Invitation::open(&invitation::sign(
            &fields,
            (2, 2),
            &SigningKey::from_bytes(&[8; 32])
        ))
        .is_err()
    );
    for index in 0..good.len() {
        let mut changed = good.clone();
        changed[index] ^= 1;
        assert!(Invitation::open(&changed).is_err(), "byte {index}");
        assert!(Invitation::open(&good[..index]).is_err(), "length {index}");
    }
    assert!(Invitation::open(&[&good[..], &[0]].concat()).is_err());
}

#[test]
fn invitation_and_request_times_hold_at_each_boundary() {
    let key = SigningKey::from_bytes(&[9; 32]);
    let invitation = fields(&key, [5; 32], ISSUED, 600);
    let limits = Limits {
        leaf_from: ISSUED - 5,
        leaf_to: ISSUED + 3_595,
        session_end: ISSUED + 1_800,
    };
    assert_eq!(
        invitation.check_time(reading(ISSUED - 5, ISSUED - 5)),
        Ok(limits)
    );
    assert_eq!(
        invitation.check_time(reading(ISSUED - 6, ISSUED - 6)),
        Err(Refused)
    );
    // Guarded time cannot excuse a raw clock that is behind.
    assert_eq!(
        invitation.check_time(reading(ISSUED - 6, ISSUED)),
        Err(Refused)
    );
    assert_eq!(
        invitation.check_time(reading(ISSUED, ISSUED + 599)),
        Ok(limits)
    );
    assert_eq!(
        invitation.check_time(reading(ISSUED, ISSUED + 600)),
        Err(Refused)
    );
    assert!(
        fields(&key, [5; 32], ISSUED, 601)
            .check_time(reading(ISSUED, ISSUED))
            .is_err()
    );
    assert!(
        fields(&key, [5; 32], 4, 600)
            .check_time(reading(4, 4))
            .is_err()
    );
    assert!(
        fields(&key, [5; 32], u64::MAX - 600, 600)
            .check_time(reading(u64::MAX - 600, u64::MAX - 600))
            .is_err()
    );

    let window = |unix| Window::starting(&invitation, unix);
    assert_eq!(
        window(ISSUED - 5),
        Ok(Window {
            issued: ISSUED,
            end: ISSUED + 120
        })
    );
    assert_eq!(
        window(ISSUED + 100),
        Ok(Window {
            issued: ISSUED + 100,
            end: ISSUED + 220
        })
    );
    assert_eq!(
        window(ISSUED + 555),
        Ok(Window {
            issued: ISSUED + 555,
            end: ISSUED + 600
        })
    );
    assert_eq!(window(ISSUED + 600), Err(Refused));
}

#[test]
fn the_sealed_request_opens_only_in_its_exact_context() {
    let (secret, public) = Kem::derive_keypair(&[6; 32]);
    let key = SigningKey::from_bytes(&[9; 32]);
    let invitation = fields(&key, public.to_bytes().into(), ISSUED, 600);
    let limits = invitation.check_time(reading(ISSUED, ISSUED)).unwrap();
    let package = member::new_candidate(limits).unwrap().package;
    let window = Window::starting(&invitation, ISSUED).unwrap();
    let sealed = request::seal(&invitation, &package, window).unwrap();

    let mut outer = Reader::array(&sealed, 7).unwrap();
    for value in [1, 3, 1] {
        outer.expect(value).unwrap();
    }
    assert_eq!(outer.fixed::<16>(), Ok(&invitation.id));
    assert_eq!(outer.fixed::<16>(), Ok(&invitation.key_id));
    let encapsulated = <Kem as KemTrait>::EncappedKey::from_bytes(outer.bytes().unwrap()).unwrap();
    let ciphertext = outer.bytes().unwrap();
    // The associated data is the first six items under their own header.
    let tail = ciphertext.len() + if ciphertext.len() > 255 { 3 } else { 2 };
    let mut aad = sealed[..sealed.len() - tail].to_vec();
    aad[0] = 0x86;

    let info = invitation.hpke_info();
    let open = |info: &[u8], capability: &[u8], aad: &[u8]| {
        let id = invitation.psk_id();
        let mode = OpModeR::Psk(PskBundle::new(capability, &id).unwrap());
        setup_receiver::<AesGcm128, HkdfSha256, Kem>(&mode, &secret, &encapsulated, info)
            .and_then(|mut context| context.open(ciphertext, aad))
    };
    let inner = open(&info, &[3; 32], &aad).unwrap();
    let mut foreign = info.clone();
    let pair = b"session-chat/join-request-hpke/v1\0".len() + 6;
    assert_eq!(foreign[pair..pair + 4], [0, 2, 0, 2]);
    foreign[pair..pair + 4].copy_from_slice(&[0, 1, 0, 1]);
    assert!(open(&foreign, &[3; 32], &aad).is_err());
    assert!(open(&info, &[7; 32], &aad).is_err());
    assert!(open(&info, &[3; 32], &sealed[..aad.len()]).is_err());

    let mut inner = Reader::array(&inner, 21).unwrap();
    for value in [1, 4, 1] {
        inner.expect(value).unwrap();
    }
    assert_eq!(inner.fixed::<16>(), Ok(&invitation.id));
    assert_eq!(inner.fixed::<32>(), Ok(&invitation.challenge));
    assert_eq!(inner.fixed::<16>(), Ok(&invitation.key_id));
    assert_eq!(inner.fixed::<32>(), Ok(&invitation.inviter));
    inner.nonzero::<16>().unwrap();
    inner.expect(window.issued).unwrap();
    inner.expect(window.end).unwrap();
    inner.nonzero::<32>().unwrap();
    inner.expect(1).unwrap();
    inner.expect(1).unwrap();
    assert_eq!(inner.fixed::<32>(), Ok(&package.reference));
    assert_eq!(inner.bytes(), Ok(&package.message[..]));
    inner.expect(1).unwrap();
    assert_eq!(inner.fixed::<32>(), Ok(&package.leaf.identity));
    assert_eq!(inner.fixed::<32>(), Ok(&package.leaf.signature_key));
    inner.expect(2).unwrap();
    inner.expect(2).unwrap();
}

/// What the test host does differently from the profile.
#[derive(Default)]
pub struct Change {
    group_id: Option<Vec<u8>>,
    leaf_from: i64,
    expiry: i64,
    extra_member: bool,
    other_recipient: bool,
    extra_epoch: bool,
    flip: Option<usize>,
}

pub struct Table {
    pub clock: Clock,
    pub limits: Limits,
    end: u64,
}

impl Table {
    pub fn new() -> Self {
        let mut clock = Clock::start().unwrap();
        let issued = clock.read().unwrap().unix;
        let limits = Limits {
            leaf_from: issued - 5,
            leaf_to: issued + 3_595,
            session_end: issued + 1_800,
        };
        Self {
            clock,
            limits,
            end: issued + 120,
        }
    }

    pub fn join(
        &mut self,
        change: Change,
    ) -> Result<(
        Group<impl MlsConfig + use<>>,
        Session<impl MlsConfig + use<>>,
    )> {
        let guest = member::new_candidate(self.limits)?;
        let other = member::new_candidate(self.limits)?;
        let mut host = member::new_client()?
            .create_group_with_id(
                change.group_id.unwrap_or_else(|| vec![7; 32]),
                ExtensionList::new(),
                ExtensionList::new(),
                Some(MlsTime::from(
                    self.limits.leaf_from.strict_add_signed(change.leaf_from),
                )),
            )
            .unwrap();
        if change.extra_epoch {
            host.commit(Vec::new()).unwrap();
            host.apply_pending_commit().unwrap();
        }
        let now = MlsTime::from(self.clock.read()?.now);
        let parse = |bytes: &[u8]| MlsMessage::from_bytes(bytes).unwrap();
        let mut commit = host.commit_builder().commit_time(now);
        if !change.other_recipient {
            commit = commit.add_member(parse(&guest.package.message)).unwrap();
        }
        if change.extra_member || change.other_recipient {
            commit = commit.add_member(parse(&other.package.message)).unwrap();
        }
        let output = commit.build().unwrap();
        host.apply_pending_commit().unwrap();
        let mut welcome = output.welcome_messages[0].to_bytes().unwrap();
        if let Some(index) = change.flip {
            welcome[index] ^= 1;
        }
        let envelope = body::wrap(
            &[8; 16],
            self.end.strict_add_signed(change.expiry),
            &welcome,
        )?;
        let session = guest.join(&envelope, &mut self.clock, self.end, self.limits)?;
        Ok((host, session))
    }
}

#[test]
fn only_the_exact_group_is_joined() {
    let mut table = Table::new();
    let default = Change::default;
    assert!(table.join(default()).is_ok());
    let changes = [
        Change {
            group_id: Some(vec![7; 31]),
            ..default()
        },
        Change {
            group_id: Some(vec![0; 32]),
            ..default()
        },
        Change {
            leaf_from: 1,
            ..default()
        },
        Change {
            leaf_from: -1,
            ..default()
        },
        Change {
            expiry: 1,
            ..default()
        },
        Change {
            expiry: -1,
            ..default()
        },
        Change {
            extra_member: true,
            ..default()
        },
        Change {
            other_recipient: true,
            ..default()
        },
        Change {
            extra_epoch: true,
            ..default()
        },
        Change {
            flip: Some(3),
            ..default()
        },
        Change {
            flip: Some(5),
            ..default()
        },
        Change {
            flip: Some(20),
            ..default()
        },
        Change {
            flip: Some(200),
            ..default()
        },
    ];
    for (index, change) in changes.into_iter().enumerate() {
        assert!(table.join(change).is_err(), "change {index}");
    }
    assert!(table.join(default()).is_ok());
    table.end = table.clock.read().unwrap().now;
    assert!(table.join(default()).is_err(), "an ended request");
}

#[test]
fn messages_follow_one_exact_sequence() {
    let mut table = Table::new();
    let host_says = |host: &mut Group<_>, plain: &[u8], aad: &[u8], id: u8, end: u64| {
        let message = host
            .encrypt_application_message(plain, aad.to_vec())
            .unwrap();
        body::wrap(&[id; 16], end, &message.to_bytes().unwrap()).unwrap()
    };
    let text = |sequence| Body::text("hello").encode(sequence).unwrap();
    let end = table.limits.session_end;

    let (mut host, mut guest) = table.join(Change::default()).unwrap();
    // The three short bodies give the published 217-byte envelope.
    let ready = guest.seal(&Body::Ready).unwrap();
    assert_eq!(ready.len(), 217);
    let opened = host.process_incoming_message(
        MlsMessage::from_bytes(body::unwrap(&ready, end).unwrap()).unwrap(),
    );
    let mls_rs::group::ReceivedMessage::ApplicationMessage(opened) = opened.unwrap() else {
        panic!("not an application message");
    };
    assert_eq!(
        (opened.sender_index, opened.data()),
        (1, &*Body::Ready.encode(0).unwrap() as &[u8])
    );
    let largest = guest.seal(&Body::text(&"x".repeat(1_024))).unwrap();
    assert_eq!(largest.len(), 1_402);
    // The same envelope ID twice is accepted. The same message is not.
    let first = host_says(&mut host, &text(0), b"", 5, end);
    assert_eq!(
        guest.open(&first, &mut table.clock),
        Ok(Body::text("hello"))
    );
    let second = host_says(&mut host, &text(1), b"", 5, end);
    assert_eq!(
        guest.open(&second, &mut table.clock),
        Ok(Body::text("hello"))
    );
    assert!(guest.open(&second, &mut table.clock).is_err());

    let refused: [(&str, &[u8], &[u8], u64); 6] = [
        ("skipped number", &text(1), b"", end),
        (
            "ready from the host",
            &Body::Ready.encode(0).unwrap(),
            b"",
            end,
        ),
        ("authenticated data", &text(0), b"x", end),
        ("early expiry", &text(0), b"", end - 1),
        ("late expiry", &text(0), b"", end + 1),
        ("not a body", b"hello", b"", end),
    ];
    for (name, plain, aad, expiry) in refused {
        let (mut host, mut guest) = table.join(Change::default()).unwrap();
        let envelope = host_says(&mut host, plain, aad, 5, expiry);
        assert!(guest.open(&envelope, &mut table.clock).is_err(), "{name}");
    }

    // Reordered, reflected and a commit after joining.
    let (mut host, mut guest) = table.join(Change::default()).unwrap();
    let _skipped = host_says(&mut host, &text(0), b"", 5, end);
    let next = host_says(&mut host, &text(1), b"", 6, end);
    assert!(guest.open(&next, &mut table.clock).is_err());
    let own = guest.seal(&Body::Ready).unwrap();
    assert!(guest.open(&own, &mut table.clock).is_err());
    let commit = host
        .commit(Vec::new())
        .unwrap()
        .commit_message
        .to_bytes()
        .unwrap();
    let commit = body::wrap(&[7; 16], end, &commit).unwrap();
    assert!(guest.open(&commit, &mut table.clock).is_err());
}

#[test]
fn only_the_exact_invocations_are_accepted() {
    let accepts = |line: &[&str]| {
        let arguments: Vec<_> = line.iter().map(std::ffi::OsString::from).collect();
        crate::script(&arguments).is_some()
    };
    assert!(accepts(&["--child-guest"]));
    for count in ["1", "2", "3", "4", "5", "6", "7", "8"] {
        assert!(accepts(&["--dialogue-guest", count, "host"]));
        assert!(accepts(&["--dialogue-guest", count, "guest"]));
    }
    for count in [
        "", "0", "9", "10", "01", "+1", "-1", " 1", "1 ", "1\n", "1.0", "0x1", "\u{661}", "host",
    ] {
        assert!(!accepts(&["--dialogue-guest", count, "host"]), "{count:?}");
    }
    for closer in ["", "Host", "GUEST", "host ", "hos", "guests", "both", "1"] {
        assert!(!accepts(&["--dialogue-guest", "1", closer]), "{closer:?}");
    }
    for line in [
        &[][..],
        &["--child-host"],
        &["--child-guest", "1"],
        &["--child-guest", "1", "host"],
        &["--dialogue-guest"],
        &["--dialogue-guest", "1"],
        &["--dialogue-guest", "host", "1"],
        &["--dialogue-guest", "1", "host", ""],
        &["--dialogue-guest=1", "host"],
        &["--dialogue-host", "1", "host"],
        &["--dialogue", "1", "host"],
        &["--dialogue-guests", "1", "host"],
        &["", "--dialogue-guest", "1", "host"],
    ] {
        assert!(!accepts(line), "{line:?}");
    }
}

#[test]
fn a_crash_or_a_stall_is_not_a_refusal() {
    use crate::{ENDED, JOIN_FAILED, NO_RESULT, NOT_STARTED, status, supervise};
    use std::{
        sync::atomic::{AtomicU8, Ordering},
        thread,
        time::Duration,
    };

    // A start that fails leaves no result either, in whatever phase.
    for phase in [NOT_STARTED, JOIN_FAILED, ENDED] {
        assert_eq!(status(None, phase), NO_RESULT);
        assert_eq!(status(Some(Err(Refused)), phase), phase);
        assert_eq!(status(Some(Ok(())), phase), 0);
    }

    let long = Duration::from_secs(10);
    assert_eq!(supervise(|_| Ok(()), long), 0);
    assert_eq!(supervise(|_| Err(Refused), long), NOT_STARTED);
    for reached in [JOIN_FAILED, ENDED] {
        let refuse = move |phase: &AtomicU8| {
            phase.store(reached, Ordering::SeqCst);
            Err(Refused)
        };
        assert_eq!(supervise(refuse, long), reached);
        let crash = move |phase: &AtomicU8| {
            phase.store(reached, Ordering::SeqCst);
            panic!("test crash")
        };
        assert_eq!(supervise(crash, long), NO_RESULT);
        let stall = move |phase: &AtomicU8| {
            phase.store(reached, Ordering::SeqCst);
            thread::sleep(Duration::from_secs(1));
            Err(Refused)
        };
        assert_eq!(supervise(stall, Duration::from_millis(50)), NO_RESULT);
        // A refusal that is seen only after the limit is not a refusal either.
        assert_eq!(supervise(refuse, Duration::ZERO), NO_RESULT);
    }
}

#[test]
fn a_lost_reader_is_not_a_refusal() {
    use crate::{
        JOIN_FAILED, NO_RESULT,
        pipes::{Inbox, started},
        supervise,
    };
    use std::{
        io::{self, Read},
        sync::atomic::Ordering,
        time::Duration,
    };

    /// Gives its bytes, then stops in one of three ways.
    struct Input(&'static [u8], Stop);
    #[derive(Clone, Copy)]
    enum Stop {
        End,
        Error,
        Crash,
    }
    impl Read for Input {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            match (self.0.read(buffer)?, self.1) {
                (0, Stop::Error) => Err(io::ErrorKind::Other.into()),
                (0, Stop::Crash) => panic!("test crash"),
                (length, _) => Ok(length),
            }
        }
    }
    type Use = fn(&mut Inbox, &mut Clock, u64) -> Result<()>;
    let after_contact = |input: Input, act: Use| {
        let work = move |phase: &std::sync::atomic::AtomicU8| {
            phase.store(JOIN_FAILED, Ordering::SeqCst);
            let mut clock = Clock::start()?;
            let end = clock.read()?.unix + 5;
            act(&mut Inbox::open(input), &mut clock, end)
        };
        supervise(work, Duration::from_secs(10))
    };
    let uses: [(&str, Use); 3] = [
        ("frame", |inbox, clock, end| {
            inbox.frame(8, clock, end).map(|_| ())
        }),
        ("end", |inbox, clock, end| {
            inbox.exact(2, clock, end)?;
            inbox.exact(1, clock, end).map(|_| ())
        }),
        ("quiet", |inbox, clock, end| {
            inbox.exact(2, clock, end)?;
            while inbox.quiet().is_ok() {
                clock.before(end)?;
            }
            Err(Refused)
        }),
    ];
    for (name, act) in uses {
        // Two bytes of a length, so that the reader stops while it is needed.
        let run = |stop| after_contact(Input(&[0, 0], stop), act);
        assert_eq!(run(Stop::End), JOIN_FAILED, "{name}");
        assert_eq!(run(Stop::Error), JOIN_FAILED, "{name}");
        assert_eq!(run(Stop::Crash), NO_RESULT, "{name}");
    }
    let whole = |stop| {
        after_contact(Input(&[0, 0, 0, 1, 7], stop), |inbox, clock, end| {
            inbox.frame(1, clock, end).map(|_| ())
        })
    };
    assert_eq!(whole(Stop::End), 0);
    assert_eq!(whole(Stop::Crash), 0);

    // A thread that never starts. The test cannot make the system refuse one.
    let start = |result: io::Result<()>| {
        let work = move |phase: &std::sync::atomic::AtomicU8| {
            phase.store(JOIN_FAILED, Ordering::SeqCst);
            started(result);
            Err(Refused)
        };
        supervise(work, Duration::from_secs(10))
    };
    assert_eq!(start(Ok(())), JOIN_FAILED);
    assert_eq!(start(Err(io::ErrorKind::OutOfMemory.into())), NO_RESULT);
}
