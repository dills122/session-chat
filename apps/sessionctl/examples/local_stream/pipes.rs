//! Only the parent creates pipes. Child stdin is exclusively inbound peer
//! frames. The third standard handle is a read-only private control pipe.
//! Child stdout uses fixed phases for private controls and length-bounded
//! frames. The parent strips all controls, including the half-close signal.
use std::{
    fs::File,
    io::{self, IsTerminal, Read, Write},
};

use session_protocol::local_stream::Frame;
use zeroize::Zeroizing;

use super::{Result, require};

pub const INVITE: u8 = 0xf1;
pub const COMPARISON: u8 = 0xf2;
pub const PROMPT: u8 = 0xf3;
pub const FINISH: u8 = 0xf4;
pub const OPT_IN: &[u8; 16] = b"local-stream-2-2";

pub fn control() -> Result<File> {
    require(
        !io::stdin().is_terminal() && !io::stdout().is_terminal() && !io::stderr().is_terminal(),
    )?;
    // Duplicate the inherited handle through safe std APIs. No path lookup,
    // descriptor numbers, or inherited secrets in arguments/environment.
    #[cfg(unix)]
    let owned = {
        use std::os::fd::AsFd;
        io::stderr().as_fd().try_clone_to_owned()?
    };
    #[cfg(windows)]
    let owned = {
        use std::os::windows::io::AsHandle;
        io::stderr().as_handle().try_clone_to_owned()?
    };
    Ok(File::from(owned))
}

pub fn exact<const N: usize>(reader: &mut impl Read) -> Result<[u8; N]> {
    let mut bytes = [0; N];
    reader.read_exact(&mut bytes)?;
    Ok(bytes)
}

pub fn eof(reader: &mut impl Read) -> Result<()> {
    require(reader.read(&mut [0])? == 0)
}

pub fn invitation(reader: &mut impl Read) -> Result<Zeroizing<Vec<u8>>> {
    let size = usize::from(u16::from_be_bytes(exact(reader)?));
    require((1..=512).contains(&size))?;
    let mut value = Zeroizing::new(vec![0; size]);
    reader.read_exact(&mut value)?;
    Ok(value)
}

pub fn handoff(writer: &mut impl Write, bytes: &[u8]) -> Result<()> {
    require((1..=512).contains(&bytes.len()))?;
    writer.write_all(&u16::try_from(bytes.len())?.to_be_bytes())?;
    writer.write_all(bytes)?;
    Ok(())
}

pub fn output(bytes: &[u8]) -> Result<()> {
    let mut out = io::stdout().lock();
    out.write_all(bytes)?;
    out.flush()?;
    Ok(())
}

pub fn payload(reader: &mut impl Read, frame: Frame, first: u8) -> Result<Vec<u8>> {
    let [b, c, d] = exact(reader)?;
    let mut bytes = vec![0; frame.length([first, b, c, d])?];
    reader.read_exact(&mut bytes)?;
    Ok(bytes)
}
