//! The fixed-size locked message. `Peer` uses HPKE directly, so that these tests
//! check the published layout and not only that our two functions agree.

use hpke::{
    Deserializable, OpModeR, OpModeS, Serializable, aead::AesGcm128, kdf::HkdfSha256,
    kem::X25519HkdfSha256, setup_receiver, setup_sender,
};
use private_mailbox_test::{
    TestError,
    object::{LockedObject, OBJECT_BYTES, ReaderPublicKey, ReaderSecretKey, lock, unlock},
};

type Kem = X25519HkdfSha256;
const INFO: &[u8] = b"session-chat/private-mailbox-test/v1";
const PLAINTEXT_BYTES: usize = 14_952;
const LARGEST_TEXT: usize = 14_950;

/// What a second implementation would do with only the written layout.
struct Peer;

impl Peer {
    fn open(reader: &ReaderSecretKey, object: &LockedObject) -> Vec<u8> {
        let (key, sealed) = object.as_bytes().split_at(32);
        let secret = <Kem as hpke::Kem>::PrivateKey::from_bytes(&*reader.to_bytes()).unwrap();
        let key = <Kem as hpke::Kem>::EncappedKey::from_bytes(key).unwrap();
        setup_receiver::<AesGcm128, HkdfSha256, Kem>(&OpModeR::Base, &secret, &key, INFO)
            .unwrap()
            .open(sealed, b"")
            .unwrap()
    }

    fn seal(reader: &ReaderPublicKey, plaintext: &[u8]) -> LockedObject {
        let public = <Kem as hpke::Kem>::PublicKey::from_bytes(&reader.to_bytes()).unwrap();
        let (key, mut context) =
            setup_sender::<AesGcm128, HkdfSha256, Kem>(&OpModeS::Base, &public, INFO).unwrap();
        let mut bytes = key.to_bytes().to_vec();
        bytes.extend(context.seal(plaintext, b"").unwrap());
        LockedObject::from_bytes(&bytes).unwrap()
    }
}

fn text(length: usize) -> Vec<u8> {
    (1..=251_u8).cycle().take(length).collect()
}

#[test]
fn every_text_gives_the_same_size() {
    let reader = ReaderSecretKey::generate();
    for length in [0, 1, LARGEST_TEXT] {
        let text = text(length);
        let object = lock(&reader.public(), &text).unwrap();
        assert_eq!(object.as_bytes().len(), 15_000);
        assert_eq!(OBJECT_BYTES, 15_000);
        assert_eq!(unlock(&reader, &object).unwrap(), text);

        let plaintext = Peer::open(&reader, &object);
        assert_eq!(plaintext.len(), PLAINTEXT_BYTES);
        let (size, rest) = plaintext.split_at(2);
        assert_eq!(usize::from(size[0]) * 256 + usize::from(size[1]), length);
        assert_eq!(rest[..length], text);
        assert!(rest[length..].iter().all(|byte| *byte == 0));
    }
}

#[test]
fn text_that_does_not_fit_is_refused() {
    let reader = ReaderSecretKey::generate().public();
    for length in [LARGEST_TEXT + 1, 65_536, 65_537] {
        let refused = lock(&reader, &text(length));
        assert!(matches!(refused.err(), Some(TestError::Protocol(_))));
    }
}

#[test]
fn a_changed_byte_does_not_open() {
    let reader = ReaderSecretKey::generate();
    let object = lock(&reader.public(), b"synthetic text").unwrap();
    let unchanged = LockedObject::from_bytes(object.as_bytes()).unwrap();
    assert_eq!(unlock(&reader, &unchanged).unwrap(), b"synthetic text");

    // X25519 ignores the top bit of its last byte, so change that bit as well.
    for position in [0, 31, 32, 14_999] {
        for bit in [0x01, 0x80] {
            let mut bytes = *object.as_bytes();
            bytes[position] ^= bit;
            let changed = LockedObject::from_bytes(&bytes).unwrap();
            let result = unlock(&reader, &changed);
            assert!(result.is_err(), "position {position}, bit {bit:#x}");
        }
    }
}

#[test]
fn another_key_does_not_open() {
    let reader = ReaderSecretKey::generate();
    let object = lock(&reader.public(), b"synthetic text").unwrap();
    assert!(unlock(&reader, &object).is_ok());
    assert!(unlock(&ReaderSecretKey::generate(), &object).is_err());
}

#[test]
fn a_wrong_length_or_padding_is_refused() {
    let reader = ReaderSecretKey::generate();
    let open = |plaintext: &[u8]| unlock(&reader, &Peer::seal(&reader.public(), plaintext));
    let mut valid = vec![0; PLAINTEXT_BYTES];
    valid[..5].copy_from_slice(&[0, 3, b'a', b'b', b'c']);
    assert_eq!(open(&valid).unwrap(), b"abc");

    let mut largest = vec![7; PLAINTEXT_BYTES];
    largest[..2].copy_from_slice(&14_950_u16.to_be_bytes());
    assert_eq!(open(&largest).unwrap(), vec![7; LARGEST_TEXT]);

    for length in [14_951, u16::MAX] {
        let mut wrong = vec![0; PLAINTEXT_BYTES];
        wrong[..2].copy_from_slice(&length.to_be_bytes());
        assert!(open(&wrong).is_err(), "length {length}");
    }
    for position in [5, 6, 9_000, PLAINTEXT_BYTES - 1] {
        let mut wrong = valid.clone();
        wrong[position] = 1;
        assert!(open(&wrong).is_err(), "padding {position}");
    }
}

#[test]
fn an_object_of_another_size_is_refused() {
    for length in [0, 32, 14_999, 15_001] {
        assert!(LockedObject::from_bytes(&vec![0; length]).is_err());
    }
    assert!(LockedObject::from_bytes(&[0; 15_000]).is_ok());
}

#[test]
fn keys_survive_as_bytes() {
    let reader = ReaderSecretKey::generate();
    let public = ReaderPublicKey::from_bytes(&reader.public().to_bytes()).unwrap();
    let secret = ReaderSecretKey::from_bytes(&*reader.to_bytes()).unwrap();
    let object = lock(&public, b"synthetic text").unwrap();
    assert_eq!(unlock(&secret, &object).unwrap(), b"synthetic text");
    for length in [0, 31, 33] {
        assert!(ReaderPublicKey::from_bytes(&vec![1; length]).is_err());
        assert!(ReaderSecretKey::from_bytes(&vec![1; length]).is_err());
    }
    // With this public key anyone could open the message.
    let worthless = ReaderPublicKey::from_bytes(&[0; 32]).unwrap();
    assert!(lock(&worthless, b"synthetic text").is_err());
}

#[test]
fn printing_a_secret_key_shows_nothing() {
    let reader = ReaderSecretKey::from_bytes(&[0xab; 32]).unwrap();
    assert_eq!(format!("{reader:?}"), "ReaderSecretKey(hidden)");
}
