//! The restricted CBOR in ADR 0005: definite arrays, byte strings and
//! shortest unsigned integers. Every accepted input has exactly one encoding.

use crate::{Refused, Result};
use zeroize::Zeroizing;

const UINT: u8 = 0;
const BYTES: u8 = 2;
const ARRAY: u8 = 4;

pub struct Writer(Zeroizing<Vec<u8>>);

impl Writer {
    /// `capacity` should cover the whole object, so that growth never leaves
    /// an uncleared copy behind.
    pub fn array(items: u64, capacity: usize) -> Self {
        let mut writer = Self(Zeroizing::new(Vec::with_capacity(capacity)));
        writer.head(ARRAY, items);
        writer
    }

    pub fn uint(mut self, value: u64) -> Self {
        self.head(UINT, value);
        self
    }

    pub fn bytes(mut self, value: &[u8]) -> Self {
        self.head(BYTES, value.len() as u64);
        self.0.extend_from_slice(value);
        self
    }

    /// Appends one item that is already canonical.
    pub fn item(mut self, encoded: &[u8]) -> Self {
        self.0.extend_from_slice(encoded);
        self
    }

    pub fn finish(self) -> Zeroizing<Vec<u8>> {
        self.0
    }

    fn head(&mut self, major: u8, value: u64) {
        let major = major << 5;
        let bytes = value.to_be_bytes();
        match value {
            0..=23 => self.0.push(major | bytes[7]),
            24..=0xff => self.0.extend_from_slice(&[major | 24, bytes[7]]),
            0x100..=0xffff => {
                self.0.push(major | 25);
                self.0.extend_from_slice(&bytes[6..]);
            }
            0x1_0000..=0xffff_ffff => {
                self.0.push(major | 26);
                self.0.extend_from_slice(&bytes[4..]);
            }
            _ => {
                self.0.push(major | 27);
                self.0.extend_from_slice(&bytes);
            }
        }
    }
}

pub struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    /// Opens a top-level array of exactly `items`.
    pub fn array(input: &'a [u8], items: u64) -> Result<Self> {
        let mut reader = Self(input);
        if reader.head(ARRAY)? != items {
            return Err(Refused);
        }
        Ok(reader)
    }

    pub fn uint(&mut self) -> Result<u64> {
        self.head(UINT)
    }

    pub fn expect(&mut self, value: u64) -> Result<()> {
        (self.uint()? == value).then_some(()).ok_or(Refused)
    }

    pub fn bytes(&mut self) -> Result<&'a [u8]> {
        let length = usize::try_from(self.head(BYTES)?).map_err(|_| Refused)?;
        self.take(length)
    }

    pub fn fixed<const N: usize>(&mut self) -> Result<&'a [u8; N]> {
        self.bytes()?.try_into().map_err(|_| Refused)
    }

    /// Fixed bytes for which the specs reserve the all-zero value.
    pub fn nonzero<const N: usize>(&mut self) -> Result<&'a [u8; N]> {
        let value = self.fixed()?;
        (value != &[0; N]).then_some(value).ok_or(Refused)
    }

    pub fn end(self) -> Result<()> {
        self.0.is_empty().then_some(()).ok_or(Refused)
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(length).ok_or(Refused)?;
        self.0 = rest;
        Ok(taken)
    }

    fn head(&mut self, major: u8) -> Result<u64> {
        let first = self.take(1)?[0];
        if first >> 5 != major {
            return Err(Refused);
        }
        let (width, least) = match first & 0x1f {
            small @ 0..=23 => return Ok(u64::from(small)),
            24 => (1, 24),
            25 => (2, 0x100),
            26 => (4, 0x1_0000),
            27 => (8, 0x1_0000_0000),
            _ => return Err(Refused),
        };
        let value = self
            .take(width)?
            .iter()
            .fold(0, |value, byte| value << 8 | u64::from(*byte));
        (value >= least).then_some(value).ok_or(Refused)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_width_round_trips_and_longer_forms_are_refused() {
        for value in [
            0,
            23,
            24,
            255,
            256,
            65_535,
            65_536,
            u64::from(u32::MAX),
            1 << 32,
            u64::MAX,
        ] {
            let encoded = Writer::array(1, 16).uint(value).finish();
            let mut reader = Reader::array(&encoded, 1).unwrap();
            assert_eq!(reader.uint(), Ok(value));
            assert_eq!(reader.end(), Ok(()));
            for cut in 0..encoded.len() {
                let read = Reader::array(&encoded[..cut], 1).and_then(|mut reader| reader.uint());
                assert_eq!(read, Err(Refused));
            }
        }
        for overlong in [
            &[0x81, 0x18, 23][..],
            &[0x81, 0x19, 0, 255],
            &[0x81, 0x1a, 0, 0, 255, 255],
            &[0x81, 0x1b, 0, 0, 0, 0, 255, 255, 255, 255],
            &[0x98, 1, 0],
            &[0x9f, 0, 0xff],
            &[0x81, 0x1c],
        ] {
            let read = Reader::array(overlong, 1).and_then(|mut reader| reader.uint());
            assert_eq!(read, Err(Refused));
        }
        // An indefinite byte string, a text string and a huge length.
        for wrong in [
            &[0x81, 0x5f, 0xff][..],
            &[0x81, 0x61, 0x61],
            &[0x81, 0x5a, 255, 255, 255, 255],
        ] {
            let mut reader = Reader::array(wrong, 1).unwrap();
            assert!(reader.bytes().is_err());
        }
    }
}
