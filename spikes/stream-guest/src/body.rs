//! Message body, text rules and the opaque envelope v1.

use crate::{
    Refused, Result,
    cbor::{Reader, Writer},
};
use zeroize::Zeroizing;

const LAST_SEQUENCE: u64 = 1_023;
const LARGEST_TEXT: usize = 1_024;
const LARGEST_CIPHERTEXT: usize = 60 * 1_024;

#[derive(Debug, PartialEq, Eq)]
pub enum Body {
    Ready,
    Text(Zeroizing<String>),
    Close,
}

impl Body {
    pub fn text(text: &str) -> Self {
        Self::Text(Zeroizing::new(text.to_owned()))
    }

    pub fn encode(&self, sequence: u64) -> Result<Zeroizing<Vec<u8>>> {
        let (kind, content) = match self {
            Self::Ready => (1, ""),
            Self::Text(text) => (2, text.as_str()),
            Self::Close => (3, ""),
        };
        self.check(sequence)?;
        Ok(Writer::array(7, content.len() + 32)
            .uint(1)
            .uint(6)
            .uint(2)
            .uint(2)
            .uint(sequence)
            .uint(kind)
            .bytes(content.as_bytes())
            .finish())
    }

    /// Accepts only the exact next `sequence`.
    pub fn decode(bytes: &[u8], sequence: u64) -> Result<Self> {
        let mut reader = Reader::array(bytes, 7)?;
        for value in [1, 6, 2, 2, sequence] {
            reader.expect(value)?;
        }
        let kind = reader.uint()?;
        let content = reader.bytes()?;
        reader.end()?;
        let body = match kind {
            1 if content.is_empty() => Self::Ready,
            2 => Self::text(std::str::from_utf8(content).map_err(|_| Refused)?),
            3 if content.is_empty() => Self::Close,
            _ => return Err(Refused),
        };
        body.check(sequence)?;
        Ok(body)
    }

    fn check(&self, sequence: u64) -> Result<()> {
        let allowed = match self {
            Self::Ready => sequence == 0,
            Self::Text(text) => sequence < LAST_SEQUENCE && is_allowed(text),
            Self::Close => sequence <= LAST_SEQUENCE,
        };
        allowed.then_some(()).ok_or(Refused)
    }
}

fn is_allowed(text: &str) -> bool {
    let forbidden = |c| {
        matches!(c, '\u{0}'..='\u{1f}' | '\u{7f}'..='\u{9f}' | '\u{61c}' | '\u{200e}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    };
    let space = |c| {
        matches!(
            c,
            ' ' | '\u{a0}' | '\u{1680}' | '\u{2000}'
                ..='\u{200a}' | '\u{202f}' | '\u{205f}' | '\u{3000}'
        )
    };
    // An empty text is also "only spaces".
    text.len() <= LARGEST_TEXT && !text.contains(forbidden) && !text.chars().all(space)
}

pub fn wrap(id: &[u8; 16], expires: u64, ciphertext: &[u8]) -> Result<Vec<u8>> {
    if id == &[0; 16] || ciphertext.len() > LARGEST_CIPHERTEXT {
        return Err(Refused);
    }
    let envelope = Writer::array(5, ciphertext.len() + 64)
        .uint(1)
        .uint(1)
        .bytes(id)
        .uint(expires)
        .bytes(ciphertext);
    Ok(envelope.finish().to_vec())
}

/// The payload, if the envelope is canonical and has exactly this expiry. A
/// repeated ID is accepted, because the ID is not authenticated.
pub fn unwrap(envelope: &[u8], expires: u64) -> Result<&[u8]> {
    let mut reader = Reader::array(envelope, 5)?;
    reader.expect(1)?;
    reader.expect(1)?;
    reader.nonzero::<16>()?;
    reader.expect(expires)?;
    let ciphertext = reader.bytes()?;
    reader.end()?;
    (ciphertext.len() <= LARGEST_CIPHERTEXT)
        .then_some(ciphertext)
        .ok_or(Refused)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn published_bodies_match() {
        for (body, sequence, bytes) in [
            (Body::Ready, 0, &[0x87, 1, 6, 2, 2, 0, 1, 0x40][..]),
            (
                Body::text("hi"),
                1,
                &[0x87, 1, 6, 2, 2, 1, 2, 0x42, 0x68, 0x69],
            ),
            (Body::Close, 2, &[0x87, 1, 6, 2, 2, 2, 3, 0x40]),
        ] {
            assert_eq!(*body.encode(sequence).unwrap(), bytes);
            assert_eq!(Body::decode(bytes, sequence), Ok(body));
            assert!(Body::decode(bytes, sequence + 1).is_err());
            // Every one-byte change outside the text itself is refused.
            for index in (0..bytes.len()).filter(|index| *index < 8) {
                let mut changed = bytes.to_vec();
                changed[index] ^= 1;
                assert!(Body::decode(&changed, sequence).is_err(), "byte {index}");
            }
        }
        let largest = Body::text(&"x".repeat(1_024));
        assert_eq!(largest.encode(1_022).unwrap().len(), 1_036);
        assert!(largest.encode(1_023).is_err());
        assert!(Body::Close.encode(1_023).is_ok());
        assert!(Body::Close.encode(1_024).is_err());
    }

    #[test]
    fn text_rules() {
        for good in ["a", " a ", "é", "\u{200b}", "a\u{3000}"] {
            assert!(is_allowed(good), "{good:?}");
        }
        for bad in [
            "",
            " ",
            "\u{3000}\u{a0}",
            "a\n",
            "a\u{0}",
            "\u{85}",
            "a\u{202e}",
            "\u{2066}a",
            "a\u{61c}",
            "\u{200f}a",
        ] {
            assert!(!is_allowed(bad), "{bad:?}");
        }
        assert!(!is_allowed(&"x".repeat(1_025)));
        assert!(Body::decode(&[0x87, 1, 6, 2, 2, 1, 2, 0x41, 0xff], 1).is_err());
    }

    #[test]
    fn envelope_fields_are_exact() {
        let end = 2_000_001_800;
        let envelope = wrap(&[7; 16], end, &[1, 2, 3]).unwrap();
        assert_eq!(envelope[20..25], [0x1a, 0x77, 0x35, 0x9b, 0x08]);
        assert_eq!(unwrap(&envelope, end), Ok(&[1, 2, 3][..]));
        assert!(unwrap(&envelope, end - 1).is_err());
        assert!(unwrap(&envelope, end + 1).is_err());
        assert!(unwrap(&[&envelope[..], &[0]].concat(), end).is_err());
        assert!(wrap(&[0; 16], end, &[1]).is_err());
        let mut zero = envelope;
        zero[4..20].fill(0);
        assert!(unwrap(&zero, end).is_err());
    }
}
