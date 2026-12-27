//! Reads the few RFC 9420 structures whose exact values the library hides.
//! It parses bytes and performs no cryptography.

use crate::{Refused, Result, quiet, require};

pub struct Tls<'b>(&'b [u8]);

impl<'b> Tls<'b> {
    pub fn new(bytes: &'b [u8]) -> Self {
        Self(bytes)
    }

    fn take(&mut self, length: usize) -> Result<&'b [u8]> {
        let (taken, rest) = self.0.split_at_checked(length).ok_or(Refused)?;
        self.0 = rest;
        Ok(taken)
    }

    pub fn expect(&mut self, bytes: &[u8]) -> Result<()> {
        require(self.take(bytes.len())? == bytes)
    }

    /// A variable-length vector whose length must use its shortest form.
    pub fn vector(&mut self) -> Result<&'b [u8]> {
        let first = *self.0.first().ok_or(Refused)?;
        let (width, least) = match first >> 6 {
            0 => (1, 0),
            1 => (2, 64),
            2 => (4, 16_384),
            _ => return Err(Refused),
        };
        let length = self
            .take(width)?
            .iter()
            .enumerate()
            .fold(0usize, |total, (index, byte)| {
                let byte = if index == 0 { byte & 0x3f } else { *byte };
                total << 8 | usize::from(byte)
            });
        require(length >= least)?;
        self.take(length)
    }

    pub fn end(self) -> Result<()> {
        require(self.0.is_empty())
    }
}

/// A leaf with the closed values already checked.
pub struct Leaf<'b> {
    pub raw: &'b [u8],
    pub identity: [u8; 32],
    pub key: [u8; 32],
}

impl<'b> Leaf<'b> {
    /// Accepts only Basic, MLS 1.0, suite 1, no extensions or proposals, and
    /// the exact lifetime. `start` is the invitation's issue time.
    pub fn read(tls: &mut Tls<'b>, start: u64) -> Result<Self> {
        let whole = tls.0;
        require(tls.vector()?.len() == 32)?;
        let key = quiet(tls.vector()?.try_into())?;
        tls.expect(&[0, 1])?;
        let identity = quiet(tls.vector()?.try_into())?;
        require(identity != [0; 32])?;
        // Versions, suites, extensions, proposals and credentials.
        tls.expect(&[2, 0, 1, 2, 0, 1, 0, 0, 2, 0, 1])?;
        let not_before = start.checked_sub(5).ok_or(Refused)?;
        let not_after = start.checked_add(3595).ok_or(Refused)?;
        tls.expect(&[1])?;
        tls.expect(&not_before.to_be_bytes())?;
        tls.expect(&not_after.to_be_bytes())?;
        tls.expect(&[0])?;
        require(tls.vector()?.len() == 64)?;
        let raw = &whole[..whole.len() - tls.0.len()];
        Ok(Self { raw, identity, key })
    }
}

/// The MLS message form of one KeyPackage, header included.
pub fn key_package(bytes: &[u8], start: u64) -> Result<Leaf<'_>> {
    let mut tls = Tls::new(bytes);
    tls.expect(&[0, 1, 0, 5, 0, 1, 0, 1])?;
    require(tls.vector()?.len() == 32)?;
    let leaf = Leaf::read(&mut tls, start)?;
    tls.expect(&[0])?;
    require(tls.vector()?.len() == 64)?;
    tls.end()?;
    Ok(leaf)
}

/// Exactly two leaves under a blank parent.
pub fn two_leaves(tree: &[u8], start: u64) -> Result<[Leaf<'_>; 2]> {
    let mut outer = Tls::new(tree);
    let mut nodes = Tls::new(outer.vector()?);
    outer.end()?;
    nodes.expect(&[1, 1])?;
    let host = Leaf::read(&mut nodes, start)?;
    nodes.expect(&[0, 1, 1])?;
    let guest = Leaf::read(&mut nodes, start)?;
    nodes.end()?;
    Ok([host, guest])
}

/// The only recipient of a Welcome, header included.
pub fn only_recipient(welcome: &[u8]) -> Result<&[u8]> {
    let mut tls = Tls::new(welcome);
    tls.expect(&[0, 1, 0, 3, 0, 1])?;
    let mut secrets = Tls::new(tls.vector()?);
    let reference = secrets.vector()?;
    secrets.vector()?;
    secrets.vector()?;
    secrets.end()?;
    tls.vector()?;
    tls.end()?;
    Ok(reference)
}
