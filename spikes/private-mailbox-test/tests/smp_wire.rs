//! The bytes that we exchange with a SimpleX server. These tests build and open
//! them with the key libraries directly, so that they check the published layout
//! and not only that our own functions agree.

use crypto_box::{
    PublicKey, SalsaBox, SecretKey,
    aead::{Aead, AeadCore, OsRng},
};
use ed25519_dalek::{Signature, SigningKey, Verifier};
use private_mailbox_test::{
    TestError,
    object::{LockedObject, OBJECT_BYTES},
    path::Address,
    smp::{
        SmpDropOff, SmpMailbox, SmpServer,
        wire::{self, Answer, BLOCK_BYTES, Content, DROP_OFF_BYTES, LARGEST_MESSAGE},
    },
};

const ED25519: &[u8] = b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00";
const X25519: &[u8] = b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x6e\x03\x21\x00";
/// Version 1, "with a key", the length of the key, the key and the nonce.
const DROP_OFF_HEAD: usize = 2 + 1 + 1 + 44 + 24;

fn object(byte: u8) -> LockedObject {
    LockedObject::from_bytes(&[byte; OBJECT_BYTES]).unwrap()
}

fn is_protocol<T>(result: Result<T, TestError>) -> bool {
    matches!(result, Err(TestError::Protocol(_)))
}

/// What a visitor with another program would send, around any `content`.
fn foreign_drop_off(reader: &SecretKey, content: &[u8]) -> Vec<u8> {
    let sender = SecretKey::from([9; 32]);
    let nonce = SalsaBox::generate_nonce(&mut OsRng);
    let mut padded = (content.len() as u16).to_be_bytes().to_vec();
    padded.extend(content);
    padded.resize(15_904, b'#');
    let locked = SalsaBox::new(&reader.public_key(), &sender)
        .encrypt(&nonce, padded.as_slice())
        .unwrap();
    [
        b"\x00\x01".as_slice(),
        b"1",
        b"\x2c",
        X25519,
        sender.public_key().as_bytes(),
        nonce.as_slice(),
        &locked,
    ]
    .concat()
}

#[test]
fn new_command_bytes() {
    let expected = [
        b"NEW ".as_slice(),
        b"\x2c",
        ED25519,
        &[1; 32],
        b"\x2c",
        X25519,
        &[2; 32],
        b"0C1C00",
    ]
    .concat();
    assert_eq!(wire::new_command(&[1; 32], &[2; 32]), expected);
}

#[test]
fn block_is_padded() {
    let block = wire::pad(b"content", BLOCK_BYTES).unwrap();
    assert_eq!(block.len(), 16_384);
    assert_eq!(&block[..9], b"\x00\x07content");
    assert!(block[9..].iter().all(|byte| *byte == b'#'));
    assert_eq!(wire::unpad(&block).unwrap(), b"content");

    // The largest content has no padding. One more byte does not fit.
    let full = wire::pad(&[7; BLOCK_BYTES - 2], BLOCK_BYTES).unwrap();
    assert_eq!(full.len(), BLOCK_BYTES);
    assert_eq!(wire::unpad(&full).unwrap(), &[7; BLOCK_BYTES - 2]);
    assert!(is_protocol(wire::pad(&[7; BLOCK_BYTES - 1], BLOCK_BYTES)));

    // A length that points outside, other padding, or no length at all.
    assert!(is_protocol(wire::unpad(b"\x00\x03ab")));
    assert!(is_protocol(wire::unpad(b"\x00\x02ab#\x00")));
    assert!(is_protocol(wire::unpad(b"\x00")));
}

#[test]
fn drop_off_body_fits() {
    let reader = SecretKey::from([3; 32]);
    let queue_key = reader.public_key().to_bytes();
    let body = wire::lock_drop_off(&queue_key, &object(7)).unwrap();
    assert_eq!(body.len(), 15_992);
    assert_eq!(body.len(), DROP_OFF_BYTES);
    assert_eq!(LARGEST_MESSAGE, 16_048);
    assert!(body.len() <= LARGEST_MESSAGE);

    // The written layout, opened without our own code.
    assert_eq!(&body[..4], b"\x00\x011\x2c");
    assert_eq!(&body[4..16], X25519);
    let sender = PublicKey::from_slice(&body[16..48]).unwrap();
    let nonce: [u8; 24] = body[48..DROP_OFF_HEAD].try_into().unwrap();
    let padded = SalsaBox::new(&sender, &reader)
        .decrypt(&nonce.into(), &body[DROP_OFF_HEAD..])
        .unwrap();
    assert_eq!(padded.len(), 15_904);
    assert_eq!(&padded[..3], b"\x3a\x99_"); // 15,001 is the header and the object
    assert_eq!(&padded[3..15_003], &[7; OBJECT_BYTES]);
    assert!(padded[15_003..].iter().all(|byte| *byte == b'#'));

    // Every drop-off has a sender key and a nonce of its own.
    let again = wire::lock_drop_off(&queue_key, &object(7)).unwrap();
    assert_ne!(again[16..48], body[16..48]);
    assert_ne!(again[48..DROP_OFF_HEAD], body[48..DROP_OFF_HEAD]);
}

#[test]
fn only_our_own_kind_of_drop_off_opens() {
    let reader = SecretKey::from([3; 32]);
    let good = [b"_".as_slice(), &[7; OBJECT_BYTES]].concat();
    let body = foreign_drop_off(&reader, &good);
    let opened = wire::unlock_drop_off(&reader, &body).unwrap();
    assert_eq!(opened.as_bytes(), &[7; OBJECT_BYTES]);

    // Another header, or an object of another size.
    let mut other_header = good.clone();
    other_header[0] = b'K';
    for content in [&other_header, &good[..OBJECT_BYTES], b"_", b""] {
        let body = foreign_drop_off(&reader, content);
        assert!(is_protocol(wire::unlock_drop_off(&reader, &body)));
    }
    let longer = [good.as_slice(), b"x"].concat();
    let longer = foreign_drop_off(&reader, &longer);
    assert!(is_protocol(wire::unlock_drop_off(&reader, &longer)));

    // Another size, a changed byte anywhere that matters, or another reader.
    for size in [0, 1, DROP_OFF_HEAD, DROP_OFF_BYTES - 1] {
        assert!(is_protocol(wire::unlock_drop_off(&reader, &body[..size])));
    }
    let longer = [body.as_slice(), b"x"].concat();
    assert!(is_protocol(wire::unlock_drop_off(&reader, &longer)));
    for position in [0, 1, 2, 3, 4, 16, 48, DROP_OFF_HEAD, DROP_OFF_BYTES - 1] {
        let mut changed = body.clone();
        changed[position] ^= 1;
        assert!(
            is_protocol(wire::unlock_drop_off(&reader, &changed)),
            "{position}"
        );
    }
    let stranger = SecretKey::from([4; 32]);
    assert!(is_protocol(wire::unlock_drop_off(&stranger, &body)));
}

/// The server encrypts each message once more on the way to the owner.
#[test]
fn a_delivery_is_opened_and_checked() {
    let (server, owner) = (SecretKey::from([1; 32]), SecretKey::from([2; 32]));
    // The message ID is also the nonce.
    let id: [u8; 24] = SalsaBox::generate_nonce(&mut OsRng).into();
    let deliver = |content: &[u8]| {
        let sealed = SalsaBox::new(&owner.public_key(), &server)
            .encrypt(&id.into(), wire::pad(content, 16_066).unwrap().as_slice())
            .unwrap();
        [b"MSG \x18".as_slice(), &id, &sealed].concat()
    };
    let open = |answer: &[u8]| wire::open_delivery(&owner, server.public_key().as_bytes(), answer);

    let time = [0, 0, 0, 0, 107, 50, 182, 57];
    let body = [7; DROP_OFF_BYTES];
    let answer = deliver(&[time.as_slice(), b"F ", &body].concat());
    assert_eq!(answer.len(), 16_111);
    let delivery = open(&answer).unwrap();
    assert_eq!(delivery.id, id);
    assert_eq!(delivery.content, Content::Message(body.to_vec()));

    // The server's own note that the mailbox was full.
    let note = open(&deliver(&[b"QUOTA ".as_slice(), &time].concat())).unwrap();
    assert_eq!((note.id, note.content), (id, Content::WasFull));

    // A visitor chose the flags and the body, so these can be skipped by their ID.
    for foreign in [
        [time.as_slice(), b"T ", &body].concat(),
        [time.as_slice(), b"FT ", &body[1..]].concat(),
        [time.as_slice(), b"F ", &body[1..]].concat(),
        [time.as_slice(), b"F ", &body, b"x"].concat(),
        [time.as_slice(), b"F "].concat(),
    ] {
        let delivery = open(&deliver(&foreign)).unwrap();
        assert_eq!((delivery.id, delivery.content), (id, Content::NotOurs));
    }

    // The rest is the server's fault. No ID from it is used.
    for (position, value) in [(0, b'm'), (4, 23), (5, 7), (29, answer[29] ^ 1)] {
        let mut changed = answer.clone();
        changed[position] = value;
        assert!(is_protocol(open(&changed)), "{position}");
    }
    for size in [0, 3, 4, 5, 28, 29, 45, answer.len() - 1] {
        assert!(is_protocol(open(&answer[..size])), "{size}");
    }
    assert!(is_protocol(open(&[answer.as_slice(), b"x"].concat())));
}

#[test]
fn commands_are_signed_over_the_session() {
    let key = SigningKey::from_bytes(&[6; 32]);
    let (session, correlation, queue) = ([1; 32], [2; 24], [3; 24]);
    let block = wire::command_block(&session, &correlation, &queue, b"DEL", Some(&key)).unwrap();
    assert_eq!(block.len(), BLOCK_BYTES);

    let common = [b"\x18".as_slice(), &correlation, b"\x18", &queue, b"DEL"].concat();
    let content = wire::unpad(&block).unwrap();
    // One transmission: its length, a signature, "0" for no second signature, then
    // the rest without the session.
    let length = 1 + 64 + 1 + common.len();
    assert_eq!(&content[..4], &[1, 0, length as u8, 64]);
    assert_eq!(content[68], b'0');
    assert_eq!(&content[69..], common.as_slice());
    let signed = [b"\x20".as_slice(), &session, &common].concat();
    let signature = Signature::from_slice(&content[4..68]).unwrap();
    key.verifying_key().verify(&signed, &signature).unwrap();

    // Without a key the signature is empty, and there is no "0".
    let block = wire::command_block(&session, &correlation, &queue, b"DEL", None).unwrap();
    let content = wire::unpad(&block).unwrap();
    assert_eq!(&content[..4], &[1, 0, 1 + common.len() as u8, 0]);
    assert_eq!(&content[4..], common.as_slice());
}

#[test]
fn a_drop_off_fits_in_one_block() {
    let body = wire::lock_drop_off(&[8; 32], &object(7)).unwrap();
    let command = wire::send_command(&body);
    assert_eq!(&command[..7], b"SEND F ");
    assert_eq!(&command[7..], body.as_slice());
    let block = wire::command_block(&[1; 32], &[2; 24], &[3; 24], &command, None).unwrap();
    assert_eq!(block.len(), BLOCK_BYTES);
}

#[test]
fn answers_must_stay_inside_their_block() {
    let one = [b"\x00\x18".as_slice(), &[2; 24], b"\x02id", b"OK"].concat();
    let notice = b"\x00\x00\x02idEND".as_slice();
    let part = |bytes: &[u8]| [&(bytes.len() as u16).to_be_bytes(), bytes].concat();
    let both = [b"\x02".as_slice(), &part(&one), &part(notice)].concat();
    let block = wire::pad(&both, BLOCK_BYTES).unwrap();
    let answers = wire::answers(&block).unwrap();
    assert_eq!(
        answers,
        [
            Answer {
                correlation: vec![2; 24],
                queue: b"id".to_vec(),
                body: b"OK".to_vec(),
            },
            Answer {
                correlation: vec![],
                queue: b"id".to_vec(),
                body: b"END".to_vec(),
            },
        ]
    );

    for content in [
        b"".as_slice(),                                              // no count
        b"\x00",                                                     // no transmission
        b"\x01",                                                     // one is missing
        &[b"\x03".as_slice(), &both[1..]].concat(),                  // so is the third
        &[both.as_slice(), b"x"].concat(),                           // something left over
        &[b"\x01\xff\xff".as_slice(), &one].concat(),                // too long
        &[b"\x01".as_slice(), &part(b"\x00\x18")].concat(),          // ends inside a part
        &[b"\x01".as_slice(), &part(b"\x01x\x00\x00OK")].concat(),   // signed by a server
        &[b"\x01".as_slice(), &part(b"\x00\x03abc\x00OK")].concat(), // other correlation
    ] {
        let block = wire::pad(content, BLOCK_BYTES).unwrap();
        assert!(is_protocol(wire::answers(&block)), "{content:?}");
    }
}

#[test]
fn public_parts_have_a_byte_form() {
    let server = SmpServer {
        address: Address {
            host: "mailbox.example".to_owned(),
            port: 5223,
        },
        identity: [4; 32],
    };
    let bytes = server.to_bytes().unwrap();
    assert_eq!(SmpServer::from_bytes(&bytes).unwrap(), server);

    let drop_off = SmpDropOff {
        server,
        sender_id: vec![5; 24],
        queue_key: [6; 32],
    };
    let bytes = drop_off.to_bytes().unwrap();
    assert_eq!(SmpDropOff::from_bytes(&bytes).unwrap(), drop_off);
    for size in 0..bytes.len() {
        assert!(is_protocol(SmpDropOff::from_bytes(&bytes[..size])));
    }
    let longer = [bytes.as_slice(), b"x"].concat();
    assert!(is_protocol(SmpDropOff::from_bytes(&longer)));

    let mut long_name = drop_off;
    long_name.server.address.host = "x".repeat(256);
    assert!(is_protocol(long_name.to_bytes()));
    long_name.server.address.host = String::new();
    long_name.sender_id = vec![5; 256];
    assert!(is_protocol(long_name.to_bytes()));
}

/// The byte form is written out here, because it holds the secrets of a mailbox
/// that another process will use.
#[test]
fn a_mailbox_has_a_byte_form_and_hides_its_secrets() {
    let bytes = [
        [4; 32].as_slice(), // identity
        &5223u16.to_be_bytes(),
        b"\x0fmailbox.example",
        b"\x18",
        &[5; 24],   // recipient ID
        &[201; 32], // signing key
        &[202; 32], // our key for the server's encryption
        &[203; 32], // the server's key for it
        &[204; 32], // the key that opens drop-offs
    ]
    .concat();
    let mailbox = SmpMailbox::from_bytes(&bytes).unwrap();
    assert_eq!(*mailbox.to_bytes().unwrap(), bytes);
    assert_eq!(mailbox.server.address.port, 5223);
    for size in 0..bytes.len() {
        assert!(is_protocol(SmpMailbox::from_bytes(&bytes[..size])));
    }
    let longer = [bytes.as_slice(), b"x"].concat();
    assert!(is_protocol(SmpMailbox::from_bytes(&longer)));

    assert_eq!(format!("{mailbox:?}"), "SmpMailbox(hidden)");
}

#[test]
fn another_version_is_refused_with_its_range() {
    let hello = |oldest: u16, newest: u16| {
        let content = [
            oldest.to_be_bytes().as_slice(),
            &newest.to_be_bytes(),
            b"\x20",
            &[1; 32],
            b"parts that we do not use",
        ]
        .concat();
        wire::pad(&content, BLOCK_BYTES).unwrap()
    };
    for (oldest, newest) in [(15, 23), (19, 19), (1, 19), (19, 30)] {
        let session = wire::read_hello(&hello(oldest, newest)).unwrap();
        assert_eq!(session, [1; 32]);
    }
    for (oldest, newest) in [(15, 18), (20, 23), (23, 15)] {
        let error = wire::read_hello(&hello(oldest, newest)).unwrap_err();
        assert_eq!(error, TestError::Version { oldest, newest });
    }
    let short = wire::pad(b"\x00\x0f\x00\x17\x20abc", BLOCK_BYTES).unwrap();
    assert!(is_protocol(wire::read_hello(&short)));
    // Without a session ID, a signature would be good on every connection.
    let empty = wire::pad(b"\x00\x0f\x00\x17\x00", BLOCK_BYTES).unwrap();
    assert!(is_protocol(wire::read_hello(&empty)));
}
