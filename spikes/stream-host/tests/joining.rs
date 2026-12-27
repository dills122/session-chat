//! Verification, approval, the one Add and the message rules, without pipes.

mod guest;

use guest::{Ask, CLOSE, Guest, Invitation, Package, READY, TEXT, body, envelope, random};
use mls_rs::{CipherSuite, identity::basic::BasicCredential};
use stream_host::{
    admission::{Issued, Request},
    clock::Now,
    group::Candidate,
    talk::Talk,
    wire::Message,
};

const I: u64 = 2_000_000_000;

fn at(second: u64) -> Now {
    Now {
        unix: I + second,
        guarded: I + second,
    }
}

fn issue() -> (Issued, Invitation) {
    let issued = Issued::new(at(0)).expect("an invitation");
    let read = Invitation::read(issued.bytes());
    (issued, read)
}

/// Verifies a request after one change, at a chosen host time.
fn verify(now: Now, change: impl FnOnce(&mut Ask)) -> bool {
    let (issued, invitation) = issue();
    let guest = Guest::new(&invitation);
    let mut ask = Ask::new(&invitation, &guest, I);
    change(&mut ask);
    issued.verify(&ask.seal(), now).is_ok()
}

#[test]
fn invitation_is_fresh_live_for_ten_minutes_and_strictly_signed() {
    let (issued, a) = issue();
    let (_, b) = issue();
    assert_eq!((a.issued, a.expires), (I, I + 600));
    assert_eq!(issued.session_end(), I + 1800);
    assert_ne!(a.id, b.id);
    assert_ne!(a.challenge, b.challenge);
    assert_ne!(a.capability, b.capability);
    assert_ne!(a.verifier, b.verifier);
    assert_ne!(a.key_id, b.key_id);
    assert_ne!(a.hpke_key, b.hpke_key);

    let bytes = issued.bytes();
    // Positions 0 to 16 under a 17-item header, after the domain string.
    let mut signed = b"session-chat/signed-invitation/v2\0\x91".to_vec();
    signed.extend(&bytes[1..bytes.len() - 66]);
    let signature = bytes[bytes.len() - 64..].try_into().unwrap();
    ed25519_dalek::VerifyingKey::from_bytes(&a.verifier)
        .unwrap()
        .verify_strict(&signed, &ed25519_dalek::Signature::from_bytes(signature))
        .expect("strict signature");
}

#[test]
fn an_invitation_cannot_be_issued_where_time_would_overflow_or_underflow() {
    for unix in [4, u64::MAX - 10] {
        assert!(
            Issued::new(Now {
                unix,
                guarded: unix
            })
            .is_err()
        );
    }
}

#[test]
fn an_exact_request_verifies() {
    assert!(verify(at(0), |_| ()));
}

#[test]
fn every_changed_binding_refuses() {
    type Change = (&'static str, fn(&mut Ask));
    let changes: &[Change] = &[
        ("outer invitation", |a| a.outer_id[0] ^= 1),
        ("outer key ID", |a| a.outer_key_id[0] ^= 1),
        ("info pair (1,1)", |a| a.info_pair = (1, 1)),
        ("info pair (1,2)", |a| a.info_pair = (1, 2)),
        ("info pair (2,1)", |a| a.info_pair = (2, 1)),
        ("secret", |a| a.context.capability[0] ^= 1),
        ("context challenge", |a| a.context.challenge[0] ^= 1),
        ("context verifier", |a| a.context.verifier[0] ^= 1),
        ("schema", |a| a.proof[0] = 2),
        ("object type", |a| a.proof[1] = 3),
        ("proof version", |a| a.proof[2] = 2),
        ("invitation", |a| a.id[0] ^= 1),
        ("challenge", |a| a.challenge[0] ^= 1),
        ("key ID", |a| a.key_id[0] ^= 1),
        ("verifier", |a| a.verifier[0] ^= 1),
        ("zero request ID", |a| a.request_id = [0; 16]),
        ("zero nonce", |a| a.nonce = [0; 32]),
        ("MLS version", |a| a.mls[0] = 2),
        ("MLS suite", |a| a.mls[1] = 2),
        ("reference", |a| a.reference[31] ^= 1),
        ("credential type", |a| a.credential = 2),
        ("identity", |a| a.identity[0] ^= 1),
        ("leaf key", |a| a.leaf_key[0] ^= 1),
        ("pair (1,1)", |a| a.pair = (1, 1)),
        ("pair (1,2)", |a| a.pair = (1, 2)),
        ("pair (2,1)", |a| a.pair = (2, 1)),
        ("endpoint schema", |a| a.endpoint[0] = 2),
        ("endpoint type", |a| a.endpoint[1] = 4),
        ("endpoint transport", |a| a.endpoint[2] = 1),
        ("zero instance", |a| a.instance = [0; 16]),
        ("zero mailbox", |a| a.mailbox = [0; 16]),
        ("zero deposit", |a| a.deposit = [0; 32]),
        ("shorter endpoint", |a| a.endpoint_expires -= 1),
        ("longer endpoint", |a| a.endpoint_expires += 1),
        ("package header", |a| a.key_package[3] = 1),
        ("package version", |a| a.key_package[5] = 2),
        ("package signature", |a| {
            *a.key_package.last_mut().unwrap() ^= 1
        }),
        ("package trailing byte", |a| a.key_package.push(0)),
    ];
    for (name, change) in changes {
        assert!(!verify(at(0), change), "{name} was accepted");
    }
    assert!(verify(at(0), |_| ()), "control");
}

#[test]
fn a_consistent_foreign_pair_refuses_everywhere_it_can_appear() {
    for pair in [(1, 1), (1, 2), (2, 1), (3, 3)] {
        assert!(!verify(at(0), |a| {
            a.info_pair = pair;
            a.pair = (pair.0.into(), pair.1.into());
            a.endpoint[2] = pair.1.into();
        }));
    }
}

#[test]
fn every_flipped_bit_of_a_request_refuses() {
    let (issued, invitation) = issue();
    let guest = Guest::new(&invitation);
    let frame = Ask::new(&invitation, &guest, I).seal();
    for position in 0..frame.len() {
        let mut changed = frame.clone();
        changed[position] ^= 1;
        assert!(issued.verify(&changed, at(0)).is_err(), "byte {position}");
    }
    assert!(issued.verify(&frame, at(0)).is_ok());
}

#[test]
fn request_times_pass_and_refuse_at_each_boundary() {
    let times = |now: u64, issued: u64, expires: u64| {
        verify(at(now), |a| {
            a.issued = I + issued;
            a.expires = I + expires;
            a.endpoint_expires = a.expires;
        })
    };
    assert!(times(0, 0, 120));
    assert!(!times(0, 0, 121), "121 seconds long");
    assert!(times(100, 105, 225), "5 s ahead");
    assert!(!times(100, 106, 226), "6 s ahead");
    assert!(times(119, 0, 120), "last live second");
    assert!(!times(120, 0, 120), "at its end");
    assert!(times(599, 500, 600), "invitation's last second");
    assert!(!times(599, 500, 601), "outlives the invitation");
    assert!(!times(600, 500, 600), "invitation ended");
    let before = |second: u64| {
        verify(at(0), |a| {
            a.issued = I - second;
            a.expires = I + 100;
            a.endpoint_expires = a.expires;
        })
    };
    assert!(before(0));
    assert!(!before(1), "issued before the invitation");
    assert!(!times(10, 20, 20), "empty lifetime");
}

#[test]
fn issue_time_uses_the_raw_clock_and_expiry_the_guarded_one() {
    let ahead = Now {
        unix: I + 100,
        guarded: I + 102,
    };
    let times = |issued: u64, expires: u64| {
        verify(ahead, |a| {
            a.issued = I + issued;
            a.expires = I + expires;
            a.endpoint_expires = a.expires;
        })
    };
    assert!(times(105, 225));
    assert!(!times(106, 226));
    assert!(times(0, 103));
    assert!(!times(0, 102));
}

#[test]
fn only_the_closed_key_package_is_accepted() {
    let closed = |change: fn(&mut Package)| {
        let (issued, invitation) = issue();
        let mut package = Package {
            not_before: I - 5,
            lifetime: 3600,
            suites: vec![CipherSuite::CURVE25519_AES128],
            extension: None,
            identity: random::<32>().to_vec(),
        };
        change(&mut package);
        let guest = Guest::with(package);
        issued
            .verify(&Ask::new(&invitation, &guest, I).seal(), at(0))
            .is_ok()
    };
    assert!(closed(|_| ()));
    assert!(!closed(|p| p.not_before -= 1));
    assert!(!closed(|p| p.not_before += 1));
    assert!(!closed(|p| p.lifetime -= 1));
    assert!(!closed(|p| {
        // Only the start moves. The end stays exact.
        p.not_before += 1;
        p.lifetime -= 1;
    }));
    assert!(!closed(|p| p.lifetime += 1));
    assert!(!closed(|p| p.suites.push(CipherSuite::P256_AES128)));
    assert!(!closed(|p| p.extension = Some(0xff01)));
    assert!(!closed(|p| p.identity.truncate(31)));
    assert!(!closed(|p| p.identity.push(1)));
    assert!(!closed(|p| p.identity.fill(0)));
}

#[test]
fn a_valid_package_from_someone_else_does_not_match_the_claim() {
    assert!(!verify(at(0), |a| {
        let other = Guest::new(&a.context);
        a.key_package = other.key_package;
    }));
    assert!(verify(at(0), |a| {
        let other = Guest::new(&a.context);
        a.key_package = other.key_package;
        a.reference = other.reference;
        a.identity = other.identity;
        a.leaf_key = other.leaf_key;
    }));
}

#[test]
fn a_damaged_signature_refuses_even_with_a_matching_reference() {
    let changed = |from_end: Option<usize>| {
        verify(at(0), |a| {
            if let Some(from_end) = from_end {
                let at = a.key_package.len() - from_end;
                a.key_package[at] ^= 1;
            }
            a.reference = guest::reference(&a.key_package[4..]);
        })
    };
    assert!(changed(None));
    assert!(!changed(Some(1)), "KeyPackage signature");
    // Two length bytes, 64 signature bytes and the empty extensions follow it.
    assert!(!changed(Some(68)), "leaf signature");
}

fn verified() -> (Issued, Invitation, Guest, Request) {
    let (issued, invitation) = issue();
    let guest = Guest::new(&invitation);
    let frame = Ask::new(&invitation, &guest, I).seal();
    let request = issued.verify(&frame, at(0)).expect("a verified request");
    (issued, invitation, guest, request)
}

fn digits(reference: &[u8; 32]) -> Vec<u8> {
    reference
        .iter()
        .flat_map(|b| format!("{b:02x}").into_bytes())
        .collect()
}

#[test]
fn approval_needs_the_exact_64_lowercase_digits() {
    let (_, _, guest, request) = verified();
    let exact = digits(&guest.reference);
    assert!(request.is_approved_by(&exact));
    assert!(!request.is_approved_by(&exact[..63]));
    assert!(!request.is_approved_by(b""));
    assert!(!request.is_approved_by(&[&exact[..], b"\n"].concat()));
    assert!(!request.is_approved_by(&digits(&random())));
    assert!(!request.is_approved_by(&exact.to_ascii_uppercase()));
    for position in 0..64 {
        let mut changed = exact.clone();
        changed[position] ^= 1;
        assert!(!request.is_approved_by(&changed), "digit {position}");
    }
}

fn joined() -> (Talk, guest::Member) {
    let (issued, _, guest, request) = verified();
    let candidate = Candidate::stage(request, at(1)).expect("one Add");
    let peer = guest.join(candidate.welcome(), I + 1);
    let member = candidate.commit(issued);
    (Talk::new(member, I + 1800), peer)
}

#[test]
fn one_add_gives_both_sides_the_exact_two_member_group() {
    let (issued, _, guest, request) = verified();
    let candidate = Candidate::stage(request, at(1)).unwrap();
    let welcome = candidate.welcome().to_vec();
    let member = candidate.commit(issued);
    assert_eq!(welcome[..4], [0, 1, 0, 3]);
    let message = mls_rs::MlsMessage::from_bytes(&welcome).unwrap();
    let recipients = message.welcome_key_package_references();
    assert_eq!(recipients.len(), 1);
    assert_eq!(recipients[0][..], guest.reference);

    // The guest whose clock is five seconds slow must still be able to join.
    let peer = guest.join(&welcome, I - 5);
    let context = peer.group.context();
    assert_eq!((context.epoch, context.group_id.len()), (1, 32));
    assert_eq!(member.group_id(), &context.group_id[..]);
    assert!(context.extensions.is_empty());
    let roster = peer.group.roster().members();
    assert_eq!(roster.len(), 2);
    assert_eq!((roster[0].index, roster[1].index), (0, 1));
    let expected = BasicCredential::new(guest.identity.clone()).into_credential();
    assert_eq!(roster[1].signing_identity.credential, expected);
    assert_ne!(roster[0].signing_identity.credential, expected);
    for member in roster {
        assert_eq!(
            member.capabilities.cipher_suites,
            [CipherSuite::CURVE25519_AES128]
        );
        assert!(member.capabilities.extensions.is_empty());
        assert!(member.capabilities.proposals.is_empty());
        assert!(member.extensions.is_empty());
    }
}

const END: u64 = I + 1800;

fn accepts(talk: &mut Talk, frame: &[u8]) -> bool {
    talk.receive(frame).is_ok()
}

#[test]
fn the_whole_conversation_runs_in_order() {
    let (mut talk, mut peer) = joined();
    assert!(talk.receive(&peer.say(READY, b"", END)) == Ok(Message::Ready));
    let greeting = talk.text("synthetic greeting").unwrap();
    assert_eq!(
        peer.hear(&greeting, END),
        body(0, TEXT, b"synthetic greeting")
    );
    let reply = Ok(Message::Text("synthetic reply".into()));
    assert!(talk.receive(&peer.say(TEXT, b"synthetic reply", END)) == reply);
    let close = talk.close().unwrap();
    assert_eq!(peer.hear(&close, END), body(1, CLOSE, b""));
    assert!(talk.close().is_err(), "one close per side");
    assert!(talk.text("late").is_err(), "no text after our close");
    let crossing = Ok(Message::Text("crossing".into()));
    assert!(talk.receive(&peer.say(TEXT, b"crossing", END)) == crossing);
    assert!(talk.receive(&peer.say(CLOSE, b"", END)) == Ok(Message::Close));
    assert!(!accepts(&mut talk, &peer.say(TEXT, b"after close", END)));
}

#[test]
fn after_the_guests_close_only_our_close_is_left() {
    let (mut talk, mut peer) = joined();
    assert!(accepts(&mut talk, &peer.say(READY, b"", END)));
    assert!(accepts(&mut talk, &peer.say(CLOSE, b"", END)));
    assert!(talk.text("late").is_err());
    let close = talk.close().unwrap();
    assert_eq!(peer.hear(&close, END), body(0, CLOSE, b""));
}

#[test]
fn nothing_is_sent_or_accepted_before_ready() {
    let (mut talk, mut peer) = joined();
    assert!(talk.text("early").is_err());
    assert!(talk.close().is_err());
    assert!(!accepts(&mut talk, &peer.say(TEXT, b"early", END)));

    let (mut talk, mut peer) = joined();
    assert!(!accepts(&mut talk, &peer.say(CLOSE, b"", END)));

    let (mut talk, mut peer) = joined();
    assert!(accepts(&mut talk, &peer.say(READY, b"", END)));
    assert!(
        !accepts(&mut talk, &peer.say(READY, b"", END)),
        "ready once"
    );
}

/// Runs `ready`, then one frame made by the closure.
fn after_ready(make: impl FnOnce(&mut guest::Member) -> Vec<u8>) -> bool {
    let (mut talk, mut peer) = joined();
    assert!(accepts(&mut talk, &peer.say(READY, b"", END)));
    let frame = make(&mut peer);
    accepts(&mut talk, &frame)
}

#[test]
fn sequence_gaps_repeats_and_reordering_refuse() {
    let raw = |peer: &mut guest::Member, sequence| {
        let message = peer.encrypt(&body(sequence, TEXT, b"x"), b"");
        envelope(random(), END, &message)
    };
    assert!(after_ready(|p| raw(p, 1)));
    assert!(!after_ready(|p| raw(p, 0)));
    assert!(!after_ready(|p| raw(p, 2)));
    // The library alone accepts this gap. The skipped message is really lost.
    assert!(!after_ready(|p| {
        p.say(TEXT, b"lost", END);
        p.say(TEXT, b"next", END)
    }));

    let (mut talk, mut peer) = joined();
    let ready = peer.say(READY, b"", END);
    assert!(accepts(&mut talk, &ready));
    assert!(!accepts(&mut talk, &ready), "exact replay");
}

#[test]
fn a_refusal_is_final_even_if_a_valid_message_follows() {
    let (mut talk, mut peer) = joined();
    assert!(accepts(&mut talk, &peer.say(READY, b"", END)));
    assert!(!accepts(&mut talk, b"noise"));
    assert!(!accepts(&mut talk, &peer.say(TEXT, b"valid", END)));
    assert!(talk.text("mine").is_err());
}

#[test]
fn envelope_fields_are_checked_but_a_repeated_id_is_not() {
    let with = |id: [u8; 16], end: u64| {
        after_ready(|p| {
            let message = p.encrypt(&body(1, TEXT, b"x"), b"");
            envelope(id, end, &message)
        })
    };
    assert!(with([1; 16], END));
    assert!(!with([0; 16], END));
    assert!(!with([1; 16], END - 1));
    assert!(!with([1; 16], END + 1));

    let (mut talk, mut peer) = joined();
    for (sequence, kind) in [(0, READY), (1, TEXT)] {
        let text: &[u8] = if kind == TEXT { b"x" } else { b"" };
        let message = peer.encrypt(&body(sequence, kind, text), b"");
        assert!(accepts(&mut talk, &envelope([9; 16], END, &message)));
    }
}

#[test]
fn only_plain_application_messages_from_the_guest_are_accepted() {
    assert!(!after_ready(|p| {
        let message = p.encrypt(&body(1, TEXT, b"x"), b"visible");
        envelope(random(), END, &message)
    }));
    assert!(!after_ready(|p| {
        let commit = p.group.commit(Vec::new()).unwrap().commit_message;
        envelope(random(), END, &commit.to_bytes().unwrap())
    }));
    assert!(!after_ready(|p| {
        let mut message = p.encrypt(&body(1, TEXT, b"x"), b"");
        message.push(0);
        envelope(random(), END, &message)
    }));
    // Another session's message.
    assert!(!after_ready(|p| {
        let _ = p;
        let (_, mut other) = joined();
        other.sent = 1;
        other.say(TEXT, b"x", END)
    }));
    // Our own message sent back.
    let (mut talk, mut peer) = joined();
    assert!(accepts(&mut talk, &peer.say(READY, b"", END)));
    let own = talk.text("mine").unwrap();
    assert!(!accepts(&mut talk, &own));
}

#[test]
fn each_header_byte_is_checked_before_decryption() {
    for position in 0..47 {
        assert!(!after_ready(|p| {
            let mut message = p.encrypt(&body(1, TEXT, b"x"), b"");
            message[position] ^= 1;
            envelope(random(), END, &message)
        }));
    }
}

#[test]
fn the_host_stops_at_its_last_number_with_only_close_left() {
    let (mut talk, mut peer) = joined();
    assert!(accepts(&mut talk, &peer.say(READY, b"", END)));
    for _ in 0..1023 {
        talk.text("x").expect("numbers 0 to 1022");
    }
    assert!(talk.text("x").is_err());
    assert!(talk.close().is_ok(), "number 1023");
    let (mut talk, mut peer) = joined();
    assert!(accepts(&mut talk, &peer.say(READY, b"", END)));
    for _ in 1..1023 {
        assert!(accepts(&mut talk, &peer.say(TEXT, b"x", END)));
    }
    assert!(
        accepts(&mut talk, &peer.say(CLOSE, b"", END)),
        "number 1023"
    );
}
