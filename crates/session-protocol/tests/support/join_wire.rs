//! Typed join requests compared with bytes written straight from the v1 tables.
//!
//! Limits and layouts come from docs/specs/PROTECTED_CAPABILITY_JOIN_V1.md,
//! never from the codec. Panics name the broken rule and omit field values.
use session_protocol::{
    CapabilityJoinRequest, DepositCapability, InvitationJoinBinding, JoinRequestBinding,
    LocalWelcomeDepositEndpoint, MlsKeyPackageBinding, ProtectedJoinRequest, WireError,
};
use std::{array, cmp::Ordering};

const PACKAGE_LIMIT: usize = 16 * 1024;
const PROTECTED_LIMIT: usize = 32 * 1024;
const CIPHERTEXT_LIMIT: usize = PROTECTED_LIMIT - 75;

// Public halves of the disposable keys in fixtures/join-v1/request.hex.
const VERIFIER: [u8; 32] = [
    0x29, 0xe5, 0x83, 0x3a, 0x91, 0x5a, 0x64, 0x29, 0xa4, 0xe3, 0xa7, 0x94, 0x84, 0x75, 0xc3, 0x38,
    0xef, 0x43, 0x6e, 0xb8, 0x2b, 0xe8, 0x9c, 0x92, 0xf0, 0x59, 0x70, 0x44, 0x03, 0xdb, 0x9d, 0x55,
];
const LEAF: [u8; 32] = [
    0x80, 0x54, 0x40, 0xee, 0x48, 0x05, 0x1f, 0xc8, 0x2e, 0xa6, 0x4d, 0x90, 0x5a, 0xca, 0xbf, 0xf0,
    0xd2, 0x17, 0x80, 0xf7, 0xfc, 0xab, 0xa6, 0x90, 0x0e, 0x0e, 0x41, 0x38, 0x7b, 0x1d, 0x4a, 0x57,
];

/// Fields whose CBOR header has more than one readable width.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Field {
    Issued,
    Expires,
    EndpointExpires,
    Package,
    Ciphertext,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Refusal {
    ExpiresAtIssue,
    ExpiresBeforeIssue,
    EndpointOutlives,
    EmptyPackage,
    LargePackage,
    EmptyCiphertext,
    LargeCiphertext,
}

/// One checked outcome. Numbers are encoded header widths, not field values.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Outcome {
    /// Issue time and request expiry.
    Lifetime(usize, usize),
    /// Endpoint expiry against request expiry, then both widths.
    Endpoint(Ordering, usize, usize),
    Package(usize),
    Ciphertext(usize),
    /// Constructor and decoder agree on this sole reason.
    Refused(Refusal),
    /// The decoder refused a longer header for an otherwise valid object.
    Nonpreferred(Field),
}

/// Codec entry points that a test double can replace.
#[derive(Clone, Copy)]
pub struct Codec {
    pub encode: fn(&CapabilityJoinRequest) -> Result<Vec<u8>, WireError>,
    pub decode: fn(&[u8]) -> Result<CapabilityJoinRequest, WireError>,
    pub aad: fn(&ProtectedJoinRequest) -> Result<Vec<u8>, WireError>,
}

pub const PRODUCTION: Codec = Codec {
    encode: CapabilityJoinRequest::encode_canonical,
    decode: CapabilityJoinRequest::decode_canonical,
    aad: ProtectedJoinRequest::aad_canonical,
};

pub struct Join {
    pub invitation_id: [u8; 16],
    pub challenge: [u8; 32],
    pub key_id: [u8; 16],
    pub request_id: [u8; 16],
    pub nonce: [u8; 32],
    pub reference: [u8; 32],
    pub credential: [u8; 32],
    pub transport: [u8; 16],
    pub mailbox: [u8; 16],
    pub deposit: [u8; 32],
    pub encapsulated: [u8; 32],
    pub issued: u64,
    pub expires: u64,
    pub endpoint_expires: u64,
    pub package: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

// Shortest CBOR argument width, including the initial byte.
pub fn width(n: u64) -> usize {
    match n {
        0..=23 => 1,
        24..=0xff => 2,
        0x100..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

fn head(major: u8, n: u64, longer: bool) -> Vec<u8> {
    let size = match (width(n), longer) {
        (1, true) => 2,
        (2, true) => 3,
        (3, true) => 5,
        (5, true) => 9,
        (size, _) => size,
    };
    let argument = match size {
        1 => n as u8,
        2 => 24,
        3 => 25,
        5 => 26,
        _ => 27,
    };
    let mut out = vec![major << 5 | argument];
    out.extend_from_slice(&n.to_be_bytes()[9 - size..]);
    out
}

impl Join {
    /// Byte 0 holds two order selectors, 1..5 two lengths, 5..29 three times.
    /// Any remaining bytes repeat through identifiers, package and ciphertext.
    pub fn from_input(input: &[u8]) -> Self {
        let mut fixed = [0; 29];
        let used = fixed.len().min(input.len());
        fixed[..used].copy_from_slice(&input[..used]);
        let length = |at: usize, limit: usize| {
            usize::from(u16::from_be_bytes([fixed[at], fixed[at + 1]])) % (limit + 2)
        };
        let time = |at: usize| u64::from_be_bytes(array::from_fn(|i| fixed[at + i]));
        let expires = time(5);
        // Random 64-bit values almost never land on or beside each other.
        let ordered = |selector: u8, raw: u64| match selector & 3 {
            0 => raw,
            1 => expires.saturating_sub(1),
            2 => expires,
            _ => expires.saturating_add(1),
        };
        let pattern = input.get(29..).filter(|p| !p.is_empty()).unwrap_or(&[0x5a]);
        let fill = |skip: usize, length: usize| -> Vec<u8> {
            pattern
                .iter()
                .copied()
                .cycle()
                .skip(skip)
                .take(length)
                .collect()
        };
        Self {
            invitation_id: tagged(1, pattern),
            challenge: tagged(2, pattern),
            key_id: tagged(3, pattern),
            request_id: tagged(4, pattern),
            nonce: tagged(5, pattern),
            reference: tagged(6, pattern),
            credential: tagged(7, pattern),
            transport: tagged(8, pattern),
            mailbox: tagged(9, pattern),
            deposit: tagged(10, pattern),
            encapsulated: tagged(11, pattern),
            issued: ordered(fixed[0], time(13)),
            expires,
            endpoint_expires: ordered(fixed[0] >> 2, time(21)),
            package: fill(0, length(1, PACKAGE_LIMIT)),
            ciphertext: fill(1, length(3, CIPHERTEXT_LIMIT)),
        }
    }

    pub fn endpoint_bytes(&self, longer: Option<Field>) -> Vec<u8> {
        [
            &[0x87, 1, 5, 1, 0x50][..],
            &self.transport,
            &[0x50],
            &self.mailbox,
            &[0x58, 32],
            &self.deposit,
            &head(
                0,
                self.endpoint_expires,
                longer == Some(Field::EndpointExpires),
            ),
        ]
        .concat()
    }

    pub fn request_bytes(&self, longer: Option<Field>) -> Vec<u8> {
        let package = self.package.len() as u64;
        [
            &[0x95, 1, 4, 1, 0x50][..],
            &self.invitation_id,
            &[0x58, 32],
            &self.challenge,
            &[0x50],
            &self.key_id,
            &[0x58, 32],
            &VERIFIER,
            &[0x50],
            &self.request_id,
            &head(0, self.issued, longer == Some(Field::Issued)),
            &head(0, self.expires, longer == Some(Field::Expires)),
            &[0x58, 32],
            &self.nonce,
            &[1, 1, 0x58, 32],
            &self.reference,
            &head(2, package, longer == Some(Field::Package)),
            &self.package,
            &[1, 0x58, 32],
            &self.credential,
            &[0x58, 32],
            &LEAF,
            &[1, 1],
            &self.endpoint_bytes(longer),
        ]
        .concat()
    }

    pub fn aad_bytes(&self) -> Vec<u8> {
        [
            &[0x86, 1, 3, 1, 0x50][..],
            &self.invitation_id,
            &[0x50],
            &self.key_id,
            &[0x58, 32],
            &self.encapsulated,
        ]
        .concat()
    }

    pub fn protected_bytes(&self, longer: Option<Field>) -> Vec<u8> {
        let ciphertext = self.ciphertext.len() as u64;
        [
            &[0x87][..],
            &self.aad_bytes()[1..],
            &head(2, ciphertext, longer == Some(Field::Ciphertext)),
            &self.ciphertext,
        ]
        .concat()
    }

    fn check_request(&self, codec: &Codec, outcomes: &mut Vec<Outcome>) {
        let mut faults = Vec::new();
        let invitation =
            InvitationJoinBinding::new(self.invitation_id, self.challenge, self.key_id, VERIFIER)
                .expect("synthetic invitation");
        let endpoint = LocalWelcomeDepositEndpoint::new(
            self.transport,
            self.mailbox,
            DepositCapability::new(self.deposit).expect("synthetic deposit right"),
            self.endpoint_expires,
        )
        .expect("synthetic endpoint");
        assert!(
            endpoint.encode_canonical().unwrap() == self.endpoint_bytes(None),
            "wrong endpoint bytes"
        );
        let alone = LocalWelcomeDepositEndpoint::decode_canonical(&self.endpoint_bytes(None));
        self.compare_endpoint(&alone.expect("valid endpoint"));
        if width(self.endpoint_expires) < 9 {
            let bytes = self.endpoint_bytes(Some(Field::EndpointExpires));
            assert!(
                LocalWelcomeDepositEndpoint::decode_canonical(&bytes).err()
                    == Some(WireError::NonDeterministicEncoding),
                "nonpreferred endpoint accepted"
            );
        }

        let times = JoinRequestBinding::new(self.request_id, self.issued, self.expires, self.nonce);
        let reason = match self.expires.cmp(&self.issued) {
            Ordering::Greater => None,
            Ordering::Equal => Some(Refusal::ExpiresAtIssue),
            Ordering::Less => Some(Refusal::ExpiresBeforeIssue),
        };
        let fault = reason.map(|reason| {
            let error = WireError::InvalidJoinRequestTimeRange {
                issued_at: self.issued,
                expires_at: self.expires,
            };
            (reason, error)
        });
        agree(times.as_ref().err(), &fault, "wrong lifetime decision");
        faults.extend(fault);

        let mls =
            MlsKeyPackageBinding::new(self.reference, self.package.clone(), self.credential, LEAF);
        let fault = match self.package.len() {
            0 => Some((Refusal::EmptyPackage, WireError::EmptyKeyPackage)),
            1..=PACKAGE_LIMIT => None,
            actual => Some((
                Refusal::LargePackage,
                WireError::KeyPackageTooLarge {
                    actual,
                    maximum: PACKAGE_LIMIT,
                },
            )),
        };
        agree(mls.as_ref().err(), &fault, "wrong package decision");
        faults.extend(fault);

        let fault = (self.endpoint_expires > self.expires).then_some((
            Refusal::EndpointOutlives,
            WireError::ResponseEndpointOutlivesRequest,
        ));
        if let (Ok(times), Ok(mls)) = (times, mls) {
            let request = CapabilityJoinRequest::new(invitation, times, mls, endpoint);
            agree(request.as_ref().err(), &fault, "wrong endpoint decision");
            if let Ok(request) = request {
                assert!(
                    (codec.encode)(&request).unwrap() == self.request_bytes(None),
                    "wrong request bytes"
                );
            }
        }
        faults.extend(fault);

        // Invalid values reach the decoder as well formed canonical bytes. The
        // contract fixes no order between independent refusals.
        match (codec.decode)(&self.request_bytes(None)) {
            Ok(request) => {
                assert!(faults.is_empty(), "invalid request accepted");
                self.compare_request(request);
            }
            Err(error) => {
                assert!(!faults.is_empty(), "valid request refused");
                assert!(
                    faults.iter().any(|(_, expected)| *expected == error),
                    "wrong request refusal"
                );
                if let [(reason, _)] = faults[..] {
                    outcomes.push(Outcome::Refused(reason));
                }
                return;
            }
        }

        let expiry = width(self.expires);
        outcomes.extend([
            Outcome::Lifetime(width(self.issued), expiry),
            Outcome::Endpoint(
                self.endpoint_expires.cmp(&self.expires),
                width(self.endpoint_expires),
                expiry,
            ),
            Outcome::Package(width(self.package.len() as u64)),
        ]);
        for (field, value) in [
            (Field::Issued, self.issued),
            (Field::Expires, self.expires),
            (Field::EndpointExpires, self.endpoint_expires),
            (Field::Package, self.package.len() as u64),
        ] {
            // Nine bytes is already the longest CBOR header.
            if width(value) < 9 {
                let error = (codec.decode)(&self.request_bytes(Some(field))).err();
                assert!(
                    error == Some(WireError::NonDeterministicEncoding),
                    "nonpreferred request accepted"
                );
                outcomes.push(Outcome::Nonpreferred(field));
            }
        }
    }

    fn compare_request(&self, request: CapabilityJoinRequest) {
        assert!(
            request.invitation_id() == &self.invitation_id
                && request.join_challenge() == &self.challenge
                && request.invitation_key_id() == &self.key_id
                && request.intended_verifier() == &VERIFIER
                && request.join_request_id() == &self.request_id
                && request.request_nonce() == &self.nonce,
            "request binding changed"
        );
        assert!(
            request.key_package_reference() == &self.reference
                && request.key_package() == self.package
                && request.credential_identity() == &self.credential
                && request.leaf_signature_key() == &LEAF,
            "package binding changed"
        );
        assert!(
            request.issued_at_unix_seconds() == self.issued
                && request.expires_at_unix_seconds() == self.expires,
            "request lifetime changed"
        );
        self.compare_endpoint(&request.into_response_endpoint());
    }

    fn compare_endpoint(&self, endpoint: &LocalWelcomeDepositEndpoint) {
        assert!(
            endpoint.transport_instance_id() == &self.transport
                && endpoint.mailbox_id() == &self.mailbox
                && endpoint.deposit_capability().expose_secret() == &self.deposit
                && endpoint.expires_at_unix_seconds() == self.endpoint_expires,
            "endpoint fields changed"
        );
    }

    fn check_protected(&self, codec: &Codec, outcomes: &mut Vec<Outcome>) {
        let actual = self.ciphertext.len();
        let bytes = self.protected_bytes(None);
        let built = ProtectedJoinRequest::new(
            self.invitation_id,
            self.key_id,
            self.encapsulated,
            self.ciphertext.clone(),
        );
        let decoded = ProtectedJoinRequest::decode_canonical(&bytes);
        // The decoder bounds the whole frame before it can see the field.
        let refusal = match actual {
            0 => Some((
                Refusal::EmptyCiphertext,
                WireError::EmptyProtectedJoinCiphertext,
                WireError::EmptyProtectedJoinCiphertext,
            )),
            1..=CIPHERTEXT_LIMIT => None,
            _ => Some((
                Refusal::LargeCiphertext,
                WireError::ProtectedJoinCiphertextTooLarge {
                    actual,
                    maximum: CIPHERTEXT_LIMIT,
                },
                WireError::WireObjectTooLarge {
                    actual: bytes.len(),
                    maximum: PROTECTED_LIMIT,
                },
            )),
        };
        if let Some((reason, constructor, decoder)) = refusal {
            assert!(
                built.err() == Some(constructor) && decoded.err() == Some(decoder),
                "wrong protected refusal"
            );
            outcomes.push(Outcome::Refused(reason));
            return;
        }
        let built = built.expect("synthetic protected request");
        let decoded = decoded.expect("valid protected request");
        assert!(
            built.encode_canonical().unwrap() == bytes,
            "wrong protected bytes"
        );
        assert!(
            decoded.invitation_id() == &self.invitation_id
                && decoded.invitation_key_id() == &self.key_id
                && decoded.encapsulated_key() == &self.encapsulated
                && decoded.ciphertext() == self.ciphertext,
            "protected fields changed"
        );
        // The sender derives this from its own object, the host from the wire.
        for side in [&built, &decoded] {
            assert!(
                (codec.aad)(side).unwrap() == self.aad_bytes(),
                "wrong associated data"
            );
        }
        outcomes.push(Outcome::Ciphertext(width(actual as u64)));

        let bytes = self.protected_bytes(Some(Field::Ciphertext));
        let error = ProtectedJoinRequest::decode_canonical(&bytes).err();
        if bytes.len() > PROTECTED_LIMIT {
            let expected = WireError::WireObjectTooLarge {
                actual: bytes.len(),
                maximum: PROTECTED_LIMIT,
            };
            assert!(error == Some(expected), "oversized frame accepted");
        } else {
            assert!(
                error == Some(WireError::NonDeterministicEncoding),
                "nonpreferred ciphertext accepted"
            );
            outcomes.push(Outcome::Nonpreferred(Field::Ciphertext));
        }
    }
}

// The distinct first byte keeps every identifier nonzero and tells them apart.
fn tagged<const N: usize>(tag: u8, pattern: &[u8]) -> [u8; N] {
    array::from_fn(|i| {
        if i == 0 {
            tag
        } else {
            pattern[(i + usize::from(tag)) % pattern.len()]
        }
    })
}

fn agree(actual: Option<&WireError>, expected: &Option<(Refusal, WireError)>, rule: &str) {
    assert!(
        actual == expected.as_ref().map(|(_, error)| error),
        "{rule}"
    );
}

pub fn check_with(join: &Join, codec: &Codec) -> Vec<Outcome> {
    let mut outcomes = Vec::new();
    join.check_request(codec, &mut outcomes);
    join.check_protected(codec, &mut outcomes);
    outcomes
}

/// Checks one typed request and returns the outcomes it reached.
pub fn check(input: &[u8]) -> Vec<Outcome> {
    check_with(&Join::from_input(input), &PRODUCTION)
}
