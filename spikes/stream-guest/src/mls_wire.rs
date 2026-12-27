//! A small strict reader for the public MLS structures this guest must judge
//! itself. RFC 9420 defines the layouts. Nothing here is cryptographic.

use crate::{Refused, Result};

const VERSION_AND_PACKAGE: [u8; 4] = [0, 1, 0, 5];
const VERSION_AND_WELCOME: [u8; 4] = [0, 1, 0, 3];
const SUITE: [u8; 2] = [0, 1];
const BASIC: [u8; 2] = [0, 1];

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(length).ok_or(Refused)?;
        self.0 = rest;
        Ok(taken)
    }

    fn expect(&mut self, bytes: &[u8]) -> Result<()> {
        (self.take(bytes.len())? == bytes)
            .then_some(())
            .ok_or(Refused)
    }

    fn u64(&mut self) -> Result<u64> {
        let bytes = self.take(8)?.try_into().map_err(|_| Refused)?;
        Ok(u64::from_be_bytes(bytes))
    }

    /// A vector with the shortest RFC 9420 section 2.1.2 length.
    fn vector(&mut self) -> Result<&'a [u8]> {
        let first = self.take(1)?[0];
        let (more, least) = match first >> 6 {
            0 => (0, 0),
            1 => (1, 64),
            2 => (3, 16_384),
            _ => return Err(Refused),
        };
        let length = self
            .take(more)?
            .iter()
            .fold(usize::from(first & 0x3f), |length, byte| {
                length << 8 | usize::from(*byte)
            });
        if length < least {
            return Err(Refused);
        }
        self.take(length)
    }

    fn vector_is(&mut self, bytes: &[u8]) -> Result<()> {
        (self.vector()? == bytes).then_some(()).ok_or(Refused)
    }

    fn fixed<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.vector()?.try_into().map_err(|_| Refused)
    }

    fn end(self) -> Result<()> {
        self.0.is_empty().then_some(()).ok_or(Refused)
    }
}

/// A leaf that came from a KeyPackage and has only the closed capabilities.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Leaf {
    pub encryption_key: [u8; 32],
    pub signature_key: [u8; 32],
    pub identity: [u8; 32],
    pub not_before: u64,
    pub not_after: u64,
    pub signature: [u8; 64],
}

fn leaf(reader: &mut Reader<'_>) -> Result<Leaf> {
    let encryption_key = reader.fixed()?;
    let signature_key = reader.fixed()?;
    reader.expect(&BASIC)?;
    let identity = reader.fixed()?;
    if identity == [0; 32] {
        return Err(Refused);
    }
    reader.vector_is(&[0, 1])?; // MLS 1.0
    reader.vector_is(&SUITE)?;
    reader.vector_is(&[])?; // extensions
    reader.vector_is(&[])?; // proposals
    reader.vector_is(&BASIC)?;
    reader.expect(&[1])?; // from a KeyPackage, so a lifetime follows
    let not_before = reader.u64()?;
    let not_after = reader.u64()?;
    reader.vector_is(&[])?; // leaf extensions
    let signature = reader.fixed()?;
    Ok(Leaf {
        encryption_key,
        signature_key,
        identity,
        not_before,
        not_after,
        signature,
    })
}

/// Reads a KeyPackage in its MLS message form.
pub fn key_package(message: &[u8]) -> Result<Leaf> {
    let mut reader = Reader(message);
    reader.expect(&VERSION_AND_PACKAGE)?;
    reader.expect(&[0, 1])?; // the package's own version
    reader.expect(&SUITE)?;
    let _init_key: [u8; 32] = reader.fixed()?;
    let leaf = leaf(&mut reader)?;
    reader.vector_is(&[])?; // package extensions
    let _signature: [u8; 64] = reader.fixed()?;
    reader.end()?;
    Ok(leaf)
}

/// `RefHashInput` for a KeyPackage reference, RFC 9420 section 5.2. The value
/// is the package without the 4-byte message header.
pub fn reference_input(message: &[u8]) -> Result<Vec<u8>> {
    const LABEL: &[u8] = b"MLS 1.0 KeyPackage Reference";
    let package = message.get(4..).ok_or(Refused)?;
    let length = u16::try_from(package.len()).map_err(|_| Refused)?;
    if !(64..16_384).contains(&length) {
        return Err(Refused);
    }
    let mut input = vec![LABEL.len() as u8];
    input.extend_from_slice(LABEL);
    input.extend_from_slice(&(length | 0x4000).to_be_bytes());
    input.extend_from_slice(package);
    Ok(input)
}

/// The one recipient that a Welcome names, in clear.
pub fn welcome_recipient(message: &[u8]) -> Result<[u8; 32]> {
    let mut reader = Reader(message);
    reader.expect(&VERSION_AND_WELCOME)?;
    reader.expect(&SUITE)?;
    let mut secrets = Reader(reader.vector()?);
    let recipient = secrets.fixed()?;
    let _encapsulated: [u8; 32] = secrets.fixed()?;
    secrets.vector()?;
    secrets.end()?;
    reader.vector()?;
    reader.end()?;
    Ok(recipient)
}

/// Exactly two leaves under a blank parent.
pub fn two_leaves(tree: &[u8]) -> Result<[Leaf; 2]> {
    const LEAF: [u8; 2] = [1, 1];
    let mut reader = Reader(tree);
    let mut nodes = Reader(reader.vector()?);
    reader.end()?;
    nodes.expect(&LEAF)?;
    let host = leaf(&mut nodes)?;
    nodes.expect(&[0])?;
    nodes.expect(&LEAF)?;
    let guest = leaf(&mut nodes)?;
    nodes.end()?;
    Ok([host, guest])
}
