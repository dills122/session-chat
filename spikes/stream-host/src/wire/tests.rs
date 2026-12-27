use super::*;
use ed25519_dalek::{Signature, VerifyingKey};

fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    digits
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

macro_rules! published {
    ($name:literal) => {
        hex(include_str!(concat!(
            "../../../../crates/session-protocol/tests/fixtures/",
            $name
        )))
    };
}

/// Reads the published (1,1) invitation with nothing but its documented layout.
fn published_terms() -> (Terms, [u8; 64], Vec<u8>) {
    let bytes = published!("signed-invitation-v2.hex");
    let mut d = minicbor::Decoder::new(&bytes);
    assert_eq!(d.array().unwrap(), Some(18));
    for expected in [2, 2, 1, 1, 1, 1, 1] {
        assert_eq!(d.u64().unwrap(), expected);
    }
    let id = d.bytes().unwrap().try_into().unwrap();
    let issued = d.u64().unwrap();
    let expires = d.u64().unwrap();
    assert_eq!((d.u64().unwrap(), d.u64().unwrap()), (1, 1));
    let terms = Terms {
        id,
        issued,
        expires,
        challenge: d.bytes().unwrap().try_into().unwrap(),
        capability: Zeroizing::new(d.bytes().unwrap().try_into().unwrap()),
        verifier: d.bytes().unwrap().try_into().unwrap(),
        key_id: d.bytes().unwrap().try_into().unwrap(),
        hpke_key: d.bytes().unwrap().try_into().unwrap(),
    };
    (terms, d.bytes().unwrap().try_into().unwrap(), bytes)
}

#[test]
fn the_published_invitation_is_reproduced_and_its_signature_covers_our_input() {
    let (terms, signature, bytes) = published_terms();
    assert_eq!(*terms.signed((1, 1), &signature), bytes);
    let key = VerifyingKey::from_bytes(&terms.verifier).unwrap();
    let signature = Signature::from_bytes(&signature);
    key.verify_strict(&terms.signature_input((1, 1)), &signature)
        .expect("published signature");
    assert!(
        key.verify_strict(&terms.signature_input(PAIR), &signature)
            .is_err()
    );
}

#[test]
fn a_new_invitation_starts_with_the_published_nine_bytes() {
    let (terms, signature, _) = published_terms();
    let bytes = terms.signed(PAIR, &signature);
    assert_eq!(bytes[..9], hex("920202010101020250")[..]);
    assert!(bytes.len() <= 512);
}

#[test]
fn hpke_context_is_the_documented_byte_string() {
    let (terms, _, _) = published_terms();
    let info = terms.hpke_info(PAIR).unwrap();
    let domain = b"session-chat/join-request-hpke/v1\0";
    assert_eq!(&info[..domain.len()], domain);
    let rest = &info[domain.len()..];
    assert_eq!(rest[..10], hex("00020001000100020002")[..]);
    assert_eq!(
        rest[10..],
        [
            &terms.id[..],
            &terms.challenge,
            &terms.key_id,
            &terms.hpke_key,
            &terms.verifier
        ]
        .concat()
    );
    assert_eq!(
        terms.psk_id(),
        [
            &b"session-chat/invitation-capability-psk/v1\0"[..],
            &terms.id,
            &terms.challenge,
            &terms.key_id
        ]
        .concat()
    );
}

#[test]
fn published_outer_request_round_trips_with_its_associated_data() {
    let bytes = published!("join-v1/protected.hex");
    let sealed = Sealed::decode(&bytes).expect("published request");
    assert_eq!(sealed.ciphertext, b"authenticated ciphertext");
    assert_eq!(sealed.encode(), bytes);
    assert_eq!(sealed.aad(), published!("join-v1/aad.hex"));
    refuses_every_damaged_form(&bytes, |b| Sealed::decode(b).is_ok());
}

#[test]
fn published_inner_request_is_read_and_its_pair_is_exact() {
    let bytes = published!("join-v1/request.hex");
    let inner = Inner::decode(&bytes, (1, 1)).expect("published request");
    assert_eq!(
        (inner.issued, inner.expires),
        (1_700_000_001, 1_700_003_600)
    );
    assert_eq!(inner.key_package, b"key-package");
    assert_eq!(inner.endpoint_expires, 1_700_003_600);
    for foreign in [(2, 2), (1, 2), (2, 1), (3, 3)] {
        assert!(Inner::decode(&bytes, foreign).is_err(), "{foreign:?}");
    }
    refuses_every_damaged_form(&bytes, |b| Inner::decode(b, (1, 1)).is_ok());
}

/// Structure only: every cut, a trailing byte, and a longer array header.
fn refuses_every_damaged_form(bytes: &[u8], accepts: impl Fn(&[u8]) -> bool) {
    assert!(accepts(bytes));
    for end in 0..bytes.len() {
        assert!(!accepts(&bytes[..end]), "cut at {end}");
    }
    assert!(!accepts(&[bytes, &[0]].concat()), "trailing byte");
    // The same array with a one-byte count, then with an indefinite length.
    let count = bytes[0] & 0x1f;
    assert!(!accepts(&[&[0x98, count][..], &bytes[1..]].concat()));
    assert!(!accepts(&[&[0x9f][..], &bytes[1..], &[0xff]].concat()));
}

#[test]
fn envelopes_are_canonical_with_a_nonzero_id() {
    let envelope = Envelope {
        id: [7; 16],
        expires: 2_000_001_800,
        ciphertext: vec![9; 300],
    };
    let bytes = envelope.encode().unwrap();
    assert_eq!(bytes[..4], [0x85, 1, 1, 0x50]);
    assert_eq!(bytes[20..25], hex("1a77359b08")[..]);
    let read = Envelope::decode(&bytes).unwrap();
    assert_eq!(
        (read.id, read.expires, read.ciphertext),
        ([7; 16], 2_000_001_800, vec![9; 300])
    );
    refuses_every_damaged_form(&bytes, |b| Envelope::decode(b).is_ok());
    let zero = [&bytes[..4], &[0; 16], &bytes[20..]].concat();
    assert!(Envelope::decode(&zero).is_err());
    for position in [1, 2] {
        let mut unknown = bytes.clone();
        unknown[position] = 2;
        assert!(Envelope::decode(&unknown).is_err());
    }
    assert!(
        Envelope {
            id: [0; 16],
            expires: 1,
            ciphertext: vec![1]
        }
        .encode()
        .is_err()
    );
    let full = Envelope {
        id: [1; 16],
        expires: 1,
        ciphertext: vec![0; MAX_CIPHERTEXT],
    };
    assert!(Envelope::decode(&full.encode().unwrap()).is_ok());
    let over = Envelope {
        id: [1; 16],
        expires: 1,
        ciphertext: vec![0; MAX_CIPHERTEXT + 1],
    };
    assert!(over.encode().is_err());
}

fn body(sequence: u64, message: Message) -> Vec<u8> {
    Body { sequence, message }.encode().unwrap().to_vec()
}

#[test]
fn bodies_match_the_published_bytes() {
    assert_eq!(body(0, Message::Ready), hex("8701060202000140"));
    assert_eq!(
        body(1, Message::Text("hi".into())),
        hex("87010602020102426869")
    );
    assert_eq!(body(2, Message::Close), hex("8701060202020340"));
    let read = Body::decode(&hex("87010602020102426869")).unwrap();
    assert!(read.sequence == 1 && read.message == Message::Text("hi".into()));
}

#[test]
fn foreign_or_unknown_body_values_refuse() {
    let good = hex("87010602020102426869");
    refuses_every_damaged_form(&good, |b| Body::decode(b).is_ok());
    for (position, value) in [
        (1, 2),
        (2, 5),
        (3, 1),
        (4, 1),
        (3, 3),
        (4, 3),
        (6, 0),
        (6, 4),
    ] {
        let mut changed = good.clone();
        changed[position] = value;
        assert!(Body::decode(&changed).is_err(), "{position} = {value}");
    }
    // `ready` and `close` with content, then `text` without any.
    for bytes in [
        "870106020200014101",
        "870106020200034101",
        "8701060202000240",
    ] {
        assert!(Body::decode(&hex(bytes)).is_err(), "{bytes}");
    }
}

#[test]
fn only_close_may_use_the_last_number() {
    let last = |message| {
        Body {
            sequence: 1023,
            message,
        }
        .encode()
    };
    assert!(Body::decode(&last(Message::Close).unwrap()).is_ok());
    assert!(last(Message::Text("x".into())).is_err());
    assert!(
        Body {
            sequence: 1022,
            message: Message::Text("x".into())
        }
        .encode()
        .is_ok()
    );
    assert!(
        Body {
            sequence: 1024,
            message: Message::Close
        }
        .encode()
        .is_err()
    );
    assert!(Body::decode(&hex("870106020219040003 40")).is_err());
    assert!(Body::decode(&hex("870106020219 03ff 024178")).is_err());
}

#[test]
fn text_rules_accept_exact_bytes_or_refuse() {
    let accepts = |text: &str| {
        let encoded = Body {
            sequence: 1,
            message: Message::Text(text.into()),
        }
        .encode();
        encoded.is_ok_and(|bytes| {
            matches!(Body::decode(&bytes), Ok(Body { message: Message::Text(t), .. }) if t == text)
        })
    };
    let longest = "x".repeat(1024);
    for text in [
        "a",
        " a ",
        "e\u{301}",
        "\u{200d}a",
        "\u{2070}",
        "\u{a0}a",
        longest.as_str(),
    ] {
        assert!(accepts(text), "{text:?}");
    }
    assert!(!accepts(&"x".repeat(1025)));
    for text in [
        "",
        " ",
        "\u{3000}\u{a0}\u{1680}\u{2000}\u{200a}\u{202f}\u{205f} ",
    ] {
        assert!(!accepts(text), "{text:?}");
    }
    for refused in [
        0x00, 0x0a, 0x1f, 0x7f, 0x85, 0x9f, 0x61c, 0x200e, 0x200f, 0x2028, 0x202e, 0x2066, 0x2069,
    ] {
        assert!(
            !accepts(&format!("a{}", char::from_u32(refused).unwrap())),
            "{refused:#x}"
        );
    }
    assert!(
        Body::decode(&hex("870106020201 0242c328")).is_err(),
        "invalid UTF-8"
    );
}
