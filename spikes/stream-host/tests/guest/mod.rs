//! A small test guest written from the published documents. It has its own CBOR
//! writer and seals with a different HPKE library, so it shares neither with
//! the host. Every field of a request can be changed one at a time.
#![allow(dead_code)]

use hpke::{Deserializable, OpModeS, PskBundle, Serializable};
use mls_rs::{
    CipherSuite, CipherSuiteProvider, Client, CryptoProvider, ExtensionList, Group, MlsMessage,
    client_builder::{BaseConfig, WithCryptoProvider, WithIdentityProvider},
    group::ReceivedMessage,
    identity::{
        SigningIdentity,
        basic::{BasicCredential, BasicIdentityProvider},
    },
    time::MlsTime,
};
use mls_rs_crypto_awslc::AwsLcCryptoProvider;
use std::time::Duration;

type Config = WithIdentityProvider<
    BasicIdentityProvider,
    WithCryptoProvider<AwsLcCryptoProvider, BaseConfig>,
>;
type Kem = hpke::kem::X25519HkdfSha256;

pub fn random<const N: usize>() -> [u8; N] {
    let mut out = [0; N];
    suite().random_bytes(&mut out).unwrap();
    out
}

fn suite() -> impl CipherSuiteProvider {
    AwsLcCryptoProvider::default()
        .cipher_suite_provider(CipherSuite::CURVE25519_AES128)
        .unwrap()
}

/// Shortest-form CBOR, written by hand.
#[derive(Default)]
pub struct Cbor(pub Vec<u8>);

impl Cbor {
    fn head(&mut self, major: u8, value: u64) {
        let major = major << 5;
        match value {
            0..=23 => self.0.push(major | value as u8),
            24..=0xff => self.0.extend([major | 24, value as u8]),
            0x100..=0xffff => {
                self.0.push(major | 25);
                self.0.extend((value as u16).to_be_bytes());
            }
            0x1_0000..=0xffff_ffff => {
                self.0.push(major | 26);
                self.0.extend((value as u32).to_be_bytes());
            }
            _ => {
                self.0.push(major | 27);
                self.0.extend(value.to_be_bytes());
            }
        }
    }
    pub fn array(mut self, n: u64) -> Self {
        self.head(4, n);
        self
    }
    pub fn int(mut self, v: u64) -> Self {
        self.head(0, v);
        self
    }
    pub fn bytes(mut self, v: &[u8]) -> Self {
        self.head(2, v.len() as u64);
        self.0.extend(v);
        self
    }
}

/// The fields a guest needs from an invitation, at their documented offsets.
#[derive(Clone)]
pub struct Invitation {
    pub id: [u8; 16],
    pub issued: u64,
    pub expires: u64,
    pub challenge: [u8; 32],
    pub capability: [u8; 32],
    pub verifier: [u8; 32],
    pub key_id: [u8; 16],
    pub hpke_key: [u8; 32],
}

impl Invitation {
    /// Uses fixed offsets, which hold for any time from 1970 plus 65,536 s to 2106.
    pub fn read(bytes: &[u8]) -> Self {
        assert_eq!(bytes[..9], [0x92, 2, 2, 1, 1, 1, 2, 2, 0x50]);
        let int = |at: usize| u64::from(u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap()));
        assert_eq!((bytes[25], bytes[30]), (0x1a, 0x1a));
        assert_eq!(bytes[35..39], [1, 1, 0x58, 0x20]);
        assert_eq!(bytes.len(), 39 + 32 + 34 + 34 + 17 + 34 + 66);
        Self {
            id: bytes[9..25].try_into().unwrap(),
            issued: int(26),
            expires: int(31),
            challenge: bytes[39..71].try_into().unwrap(),
            capability: bytes[73..105].try_into().unwrap(),
            verifier: bytes[107..139].try_into().unwrap(),
            key_id: bytes[140..156].try_into().unwrap(),
            hpke_key: bytes[158..190].try_into().unwrap(),
        }
    }
}

/// How the test guest builds its KeyPackage.
#[derive(Clone)]
pub struct Package {
    pub not_before: u64,
    pub lifetime: u64,
    pub suites: Vec<CipherSuite>,
    pub extension: Option<u16>,
    pub identity: Vec<u8>,
}

pub struct Guest {
    pub client: Client<Config>,
    /// The MLS message form, with its four-byte header.
    pub key_package: Vec<u8>,
    pub reference: [u8; 32],
    pub identity: Vec<u8>,
    pub leaf_key: Vec<u8>,
}

impl Guest {
    pub fn new(invitation: &Invitation) -> Self {
        Self::with(Package {
            not_before: invitation.issued - 5,
            lifetime: 3600,
            suites: vec![CipherSuite::CURVE25519_AES128],
            extension: None,
            identity: random::<32>().to_vec(),
        })
    }

    pub fn with(package: Package) -> Self {
        let (secret, public) = suite().signature_key_generate().unwrap();
        let credential = BasicCredential::new(package.identity.clone()).into_credential();
        let mut builder = Client::builder();
        if let Some(extension) = package.extension {
            builder = builder.extension_type(extension.into());
        }
        let client = builder
            .key_package_lifetime(Duration::from_secs(package.lifetime))
            .crypto_provider(AwsLcCryptoProvider::with_enabled_cipher_suites(
                package.suites,
            ))
            .identity_provider(BasicIdentityProvider::new())
            .signing_identity(
                SigningIdentity::new(credential, public.clone()),
                secret,
                CipherSuite::CURVE25519_AES128,
            )
            .build();
        let message = client
            .generate_key_package_message(
                ExtensionList::new(),
                ExtensionList::new(),
                Some(MlsTime::from(package.not_before)),
            )
            .unwrap();
        let key_package = message.to_bytes().unwrap();
        Self {
            client,
            reference: reference(&key_package[4..]),
            key_package,
            identity: package.identity,
            leaf_key: public.as_bytes().to_vec(),
        }
    }

    pub fn join(&self, welcome: &[u8], now: u64) -> Member {
        let welcome = MlsMessage::from_bytes(welcome).unwrap();
        let (group, info) = self
            .client
            .join_group(None, &welcome, Some(MlsTime::from(now)))
            .expect("the Welcome joins");
        assert_eq!(info.sender, 0);
        Member { group, sent: 0 }
    }
}

/// RFC 9420 section 5.2, `RefHash("MLS 1.0 KeyPackage Reference", package)`.
pub fn reference(package: &[u8]) -> [u8; 32] {
    let label = b"MLS 1.0 KeyPackage Reference";
    let mut input = vec![label.len() as u8];
    input.extend(label);
    let length = package.len();
    assert!((64..16384).contains(&length));
    input.extend((0x4000 | length as u16).to_be_bytes());
    input.extend(package);
    suite().hash(&input).unwrap().try_into().unwrap()
}

/// One request with every authenticated value open to change.
#[derive(Clone)]
pub struct Ask {
    pub outer_id: [u8; 16],
    pub outer_key_id: [u8; 16],
    pub context: Invitation,
    pub info_pair: (u16, u16),
    pub proof: [u64; 3],
    pub id: [u8; 16],
    pub challenge: [u8; 32],
    pub key_id: [u8; 16],
    pub verifier: [u8; 32],
    pub request_id: [u8; 16],
    pub issued: u64,
    pub expires: u64,
    pub nonce: [u8; 32],
    pub mls: [u64; 2],
    pub reference: [u8; 32],
    pub key_package: Vec<u8>,
    pub credential: u64,
    pub identity: Vec<u8>,
    pub leaf_key: Vec<u8>,
    pub pair: (u64, u64),
    pub endpoint: [u64; 3],
    pub instance: [u8; 16],
    pub mailbox: [u8; 16],
    pub deposit: [u8; 32],
    pub endpoint_expires: u64,
}

impl Ask {
    pub fn new(invitation: &Invitation, guest: &Guest, now: u64) -> Self {
        let issued = now.max(invitation.issued);
        let expires = (issued + 120).min(invitation.expires);
        Self {
            outer_id: invitation.id,
            outer_key_id: invitation.key_id,
            context: invitation.clone(),
            info_pair: (2, 2),
            proof: [1, 4, 1],
            id: invitation.id,
            challenge: invitation.challenge,
            key_id: invitation.key_id,
            verifier: invitation.verifier,
            request_id: random(),
            issued,
            expires,
            nonce: random(),
            mls: [1, 1],
            reference: guest.reference,
            key_package: guest.key_package.clone(),
            credential: 1,
            identity: guest.identity.clone(),
            leaf_key: guest.leaf_key.clone(),
            pair: (2, 2),
            endpoint: [1, 5, 2],
            instance: random(),
            mailbox: random(),
            deposit: random(),
            endpoint_expires: expires,
        }
    }

    pub fn plaintext(&self) -> Vec<u8> {
        let mut c = Cbor::default().array(21);
        for value in self.proof {
            c = c.int(value);
        }
        c = c.bytes(&self.id).bytes(&self.challenge).bytes(&self.key_id);
        c = c.bytes(&self.verifier).bytes(&self.request_id);
        c = c.int(self.issued).int(self.expires).bytes(&self.nonce);
        c = c.int(self.mls[0]).int(self.mls[1]);
        c = c.bytes(&self.reference).bytes(&self.key_package);
        c = c.int(self.credential).bytes(&self.identity);
        c = c.bytes(&self.leaf_key).int(self.pair.0).int(self.pair.1);
        c = c.array(7);
        for value in self.endpoint {
            c = c.int(value);
        }
        c = c.bytes(&self.instance).bytes(&self.mailbox);
        c.bytes(&self.deposit).int(self.endpoint_expires).0
    }

    pub fn seal(&self) -> Vec<u8> {
        self.seal_plaintext(&self.plaintext())
    }

    pub fn seal_plaintext(&self, plaintext: &[u8]) -> Vec<u8> {
        let context = &self.context;
        let ids = [&context.id[..], &context.challenge, &context.key_id].concat();
        let psk_id = [&b"session-chat/invitation-capability-psk/v1\0"[..], &ids].concat();
        let mut info = b"session-chat/join-request-hpke/v1\0\0\x02\0\x01\0\x01".to_vec();
        info.extend(self.info_pair.0.to_be_bytes());
        info.extend(self.info_pair.1.to_be_bytes());
        info.extend(&ids);
        info.extend(context.hpke_key);
        info.extend(context.verifier);

        let key = <Kem as hpke::Kem>::PublicKey::from_bytes(&context.hpke_key).unwrap();
        let mode = OpModeS::Psk(PskBundle::new(&context.capability, &psk_id).unwrap());
        // The associated data needs the encapsulated value, so seal in two steps.
        let (encapsulated, mut sealer) =
            hpke::setup_sender::<hpke::aead::AesGcm128, hpke::kdf::HkdfSha256, Kem>(
                &mode, &key, &info,
            )
            .unwrap();
        let header = |items| {
            Cbor::default()
                .array(items)
                .int(1)
                .int(3)
                .int(1)
                .bytes(&self.outer_id)
                .bytes(&self.outer_key_id)
                .bytes(&encapsulated.to_bytes())
        };
        let ciphertext = sealer.seal(plaintext, &header(6).0).unwrap();
        header(7).bytes(&ciphertext).0
    }
}

pub struct Member {
    pub group: Group<Config>,
    pub sent: u64,
}

pub const READY: u64 = 1;
pub const TEXT: u64 = 2;
pub const CLOSE: u64 = 3;

pub fn body(sequence: u64, kind: u64, content: &[u8]) -> Vec<u8> {
    let c = Cbor::default().array(7).int(1).int(6).int(2).int(2);
    c.int(sequence).int(kind).bytes(content).0
}

pub fn envelope(id: [u8; 16], expires: u64, ciphertext: &[u8]) -> Vec<u8> {
    let c = Cbor::default().array(5).int(1).int(1).bytes(&id);
    c.int(expires).bytes(ciphertext).0
}

/// Splits an envelope into its expiry and ciphertext.
pub fn open_envelope(bytes: &[u8]) -> (u64, &[u8]) {
    let mut d = minicbor::Decoder::new(bytes);
    assert_eq!(d.array().unwrap(), Some(5));
    assert_eq!((d.u64().unwrap(), d.u64().unwrap()), (1, 1));
    assert_ne!(d.bytes().unwrap(), [0; 16]);
    (d.u64().unwrap(), d.bytes().unwrap())
}

impl Member {
    /// Encrypts any body bytes with any authenticated data.
    pub fn encrypt(&mut self, body: &[u8], data: &[u8]) -> Vec<u8> {
        self.group
            .encrypt_application_message(body, data.to_vec())
            .unwrap()
            .to_bytes()
            .unwrap()
    }

    pub fn say(&mut self, kind: u64, content: &[u8], session_end: u64) -> Vec<u8> {
        let plaintext = body(self.sent, kind, content);
        self.sent += 1;
        envelope(random(), session_end, &self.encrypt(&plaintext, b""))
    }

    pub fn hear(&mut self, frame: &[u8], session_end: u64) -> Vec<u8> {
        let (expires, ciphertext) = open_envelope(frame);
        assert_eq!(expires, session_end);
        let message = MlsMessage::from_bytes(ciphertext).unwrap();
        match self.group.process_incoming_message(message).unwrap() {
            ReceivedMessage::ApplicationMessage(message) => {
                assert_eq!(message.sender_index, 0);
                message.data().to_vec()
            }
            _ => panic!("not an application message"),
        }
    }
}
