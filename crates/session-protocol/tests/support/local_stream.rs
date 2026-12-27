//! One selector byte and raw synthetic parser input. Never log the bytes.
use session_protocol::{
    CapabilityJoinRequest, LocalWelcomeDepositEndpoint, OpaqueEnvelope,
    SignedCapabilityInvitationV2,
    local_stream::{Frame, Message},
};

pub const LIMIT: usize = 24 * 1024 + 2;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Outcome {
    Ready,
    Text,
    Close,
    BadBody,
    Frame(bool),
    Envelope(bool),
    Invitation(bool),
    Request(bool),
    Endpoint(bool),
}

pub fn verify_body(bytes: &[u8], seq: u16, message: Message<'_>) -> Outcome {
    assert!(bytes.starts_with(&[0x87, 1, 6, 2, 2]), "wrong body header");
    assert!(bytes.len() <= 1036 && seq <= 1023);
    let outcome = match message {
        Message::Ready => {
            assert_eq!(seq, 0);
            Outcome::Ready
        }
        Message::Text(text) => {
            assert!(seq < 1023 && text.len() <= 1024 && !text.trim().is_empty());
            assert!(bytes.ends_with(text.as_bytes()));
            assert!(!text.chars().any(|c| matches!(c as u32,
                0..=31 | 127..=159 | 1564 | 8206..=8207 | 8232..=8238 | 8294..=8297)));
            Outcome::Text
        }
        Message::Close => Outcome::Close,
    };
    assert!(message.encode(seq).unwrap() == bytes);
    outcome
}

pub fn check(input: &[u8]) -> [Outcome; 1] {
    assert!(input.len() <= LIMIT);
    let (&tag, bytes) = input.split_first().unwrap_or((&0, &[]));
    [match tag % 6 {
        0 => match Message::decode(bytes) {
            Ok((seq, message)) => verify_body(bytes, seq, message),
            Err(_) => Outcome::BadBody,
        },
        1 => {
            let expected = bytes
                .split_first_chunk::<4>()
                .and_then(|(prefix, payload)| {
                    let len = u32::from_be_bytes(*prefix);
                    ((1..=4096).contains(&len) && len as usize == payload.len()).then_some(payload)
                });
            let actual = Frame::Message.decode(bytes).ok();
            assert!(actual == expected);
            Outcome::Frame(actual.is_some())
        }
        2 => {
            let end = 2_000_001_800;
            let expected = bytes.len() <= 4096
                && OpaqueEnvelope::decode_canonical(bytes).is_ok_and(|e| {
                    *e.envelope_id() != [0; 16] && e.expires_at_unix_seconds() == end
                });
            let actual = Frame::Message.envelope(bytes, end);
            assert_eq!(actual.is_ok(), expected);
            Outcome::Envelope(expected)
        }
        3 => {
            let result = SignedCapabilityInvitationV2::decode_and_verify_local_stream(bytes);
            if let Ok(invitation) = &result {
                assert!(bytes.starts_with(&[0x92, 2, 2, 1, 1, 1, 2, 2, 0x50]));
                assert!(invitation.encode_canonical().unwrap() == bytes);
                assert!(SignedCapabilityInvitationV2::decode_and_verify(bytes).is_err());
            }
            Outcome::Invitation(result.is_ok())
        }
        4 => {
            let result = CapabilityJoinRequest::decode_local_stream(bytes);
            if let Ok(request) = &result {
                assert!(
                    request.expires_at_unix_seconds()
                        == request.response_endpoint().expires_at_unix_seconds()
                );
                assert!(request.encode_canonical().unwrap() == bytes);
                assert!(CapabilityJoinRequest::decode_canonical(bytes).is_err());
            }
            Outcome::Request(result.is_ok())
        }
        _ => {
            let result = LocalWelcomeDepositEndpoint::decode_local_stream(bytes);
            if let Ok(endpoint) = &result {
                assert!(bytes.starts_with(&[0x87, 1, 5, 2, 0x50]));
                assert!(endpoint.encode_canonical().unwrap() == bytes);
                assert!(LocalWelcomeDepositEndpoint::decode_canonical(bytes).is_err());
            }
            Outcome::Endpoint(result.is_ok())
        }
    }]
}
