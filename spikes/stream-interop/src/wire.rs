//! Bounded reads and forwarding. Errors never carry bytes, lengths or causes.
use std::{
    io::{ErrorKind, Read, Write},
    sync::{
        atomic::{AtomicUsize, Ordering},
        mpsc::{Receiver, Sender},
    },
};

pub const INVITE: u8 = 0xf1;
pub const COMPARISON: u8 = 0xf2;
pub const PROMPT: u8 = 0xf3;
pub const FINISH: u8 = 0xf4;
pub const OPT_IN: &[u8; 16] = b"local-stream-2-2";

pub const REQUEST_LIMIT: usize = 32 * 1024;
pub const WELCOME_LIMIT: usize = 64 * 1024;
pub const MESSAGE_LIMIT: usize = 4 * 1024;
const INVITATION_LIMIT: usize = 512;

/// Bounds on what one direction may forward after approval.
#[derive(Clone, Copy)]
pub struct Limits {
    /// The largest first frame. Every later one is a message.
    pub first: usize,
    /// The number of frames.
    pub frames: usize,
}

#[derive(Debug)]
pub struct Refused;
pub type Result<T> = std::result::Result<T, Refused>;

impl From<std::io::Error> for Refused {
    fn from(_: std::io::Error) -> Self {
        Self
    }
}

pub fn require(ok: bool) -> Result<()> {
    ok.then_some(()).ok_or(Refused)
}

pub fn exact<const N: usize>(from: &mut impl Read) -> Result<[u8; N]> {
    let mut bytes = [0; N];
    from.read_exact(&mut bytes)?;
    Ok(bytes)
}

/// One byte, or `None` at the actual end of input.
fn next(from: &mut impl Read) -> Result<Option<u8>> {
    let mut one = [0];
    loop {
        match from.read(&mut one) {
            Ok(0) => return Ok(None),
            Ok(_) => return Ok(Some(one[0])),
            Err(error) if error.kind() == ErrorKind::Interrupted => (),
            Err(_) => return Err(Refused),
        }
    }
}

pub fn tag(from: &mut impl Read, expected: u8) -> Result<()> {
    require(next(from)? == Some(expected))
}

pub fn eof(from: &mut impl Read) -> Result<()> {
    require(next(from)?.is_none())
}

/// The invitation with its checked two-byte length still in front.
pub fn invitation(from: &mut impl Read) -> Result<Vec<u8>> {
    let prefix = exact::<2>(from)?;
    let size = usize::from(u16::from_be_bytes(prefix));
    body(from, &prefix, size, INVITATION_LIMIT)
}

/// One whole frame with its checked four-byte length still in front.
pub fn frame(from: &mut impl Read, limit: usize) -> Result<Vec<u8>> {
    let first = next(from)?.ok_or(Refused)?;
    frame_after(from, first, limit)
}

fn frame_after(from: &mut impl Read, first: u8, limit: usize) -> Result<Vec<u8>> {
    let [b, c, d] = exact(from)?;
    let prefix = [first, b, c, d];
    let size = usize::try_from(u32::from_be_bytes(prefix)).map_err(|_| Refused)?;
    body(from, &prefix, size, limit)
}

fn body(from: &mut impl Read, prefix: &[u8], size: usize, limit: usize) -> Result<Vec<u8>> {
    // Refuse before allocating or reading any more.
    require((1..=limit).contains(&size))?;
    let mut bytes = vec![0; prefix.len() + size];
    let (head, rest) = bytes.split_at_mut(prefix.len());
    head.copy_from_slice(prefix);
    from.read_exact(rest)?;
    Ok(bytes)
}

/// The guest's private answer: exactly 64 lowercase hex digits.
pub fn comparison(from: &mut impl Read) -> Result<[u8; 64]> {
    tag(from, COMPARISON)?;
    let digits = exact::<64>(from)?;
    require(
        digits
            .iter()
            .all(|d| matches!(d, b'0'..=b'9' | b'a'..=b'f')),
    )?;
    Ok(digits)
}

/// Test only: change one bit without touching the length.
pub fn damage(bytes: &mut [u8]) {
    if let Some(last) = bytes.last_mut() {
        *last ^= 1;
    }
}

/// Test only: what to do to one side's outgoing frames.
pub enum Fault {
    None,
    DamageWelcome,
    TruncateWelcome,
    /// Send one byte after this side's close, once the other has also finished.
    TrailingByte(Receiver<()>),
}

/// Forward whole frames until the sender finishes or ends. Returns whether it
/// finished. Dropping `to` gives the other child an actual EOF.
pub fn relay(
    mut from: impl Read,
    mut to: impl Write,
    limits: Limits,
    frames: &AtomicUsize,
    fault: Fault,
    finished: &Sender<()>,
) -> Result<bool> {
    loop {
        let Some(first) = next(&mut from)? else {
            // Without a Welcome there was nothing to cut short.
            require(!matches!(fault, Fault::TruncateWelcome))?;
            return Ok(false);
        };
        if first == FINISH {
            // Nobody listens unless a test is waiting for this moment.
            let _ = finished.send(());
            if let Fault::TrailingByte(other_finished) = &fault {
                other_finished.recv().map_err(|_| Refused)?;
                to.write_all(&[0])?;
            }
            drop(to);
            eof(&mut from)?;
            return Ok(true);
        }
        let count = frames.load(Ordering::Relaxed);
        require(count < limits.frames)?;
        let limit = if count == 0 {
            limits.first
        } else {
            MESSAGE_LIMIT
        };
        let mut bytes = frame_after(&mut from, first, limit)?;
        match fault {
            Fault::DamageWelcome if count == 0 => damage(&mut bytes),
            Fault::TruncateWelcome => {
                to.write_all(&bytes[..bytes.len() - 1])?;
                drop(to);
                eof(&mut from)?;
                return Ok(false);
            }
            _ => (),
        }
        to.write_all(&bytes)?;
        frames.store(count + 1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(size: u32) -> Vec<u8> {
        let mut bytes = size.to_be_bytes().to_vec();
        bytes.resize(4 + size as usize, 7);
        bytes
    }

    fn run(input: &[u8], first: usize) -> (Result<bool>, Vec<u8>, usize) {
        let (mut output, frames) = (Vec::new(), AtomicUsize::new(0));
        let done = std::sync::mpsc::channel().0;
        let limits = Limits { first, frames: 3 };
        let result = relay(input, &mut output, limits, &frames, Fault::None, &done);
        (result, output, frames.into_inner())
    }

    #[test]
    fn frames_are_checked_before_they_are_read() {
        for (limit, size, ok) in [
            (REQUEST_LIMIT, 0, false),
            (REQUEST_LIMIT, 1, true),
            (REQUEST_LIMIT, 32 * 1024, true),
            (REQUEST_LIMIT, 32 * 1024 + 1, false),
            (WELCOME_LIMIT, 64 * 1024, true),
            (WELCOME_LIMIT, 64 * 1024 + 1, false),
            (MESSAGE_LIMIT, 4096, true),
            (MESSAGE_LIMIT, 4097, false),
        ] {
            let bytes = message(size);
            assert_eq!(frame(&mut &bytes[..], limit).is_ok(), ok, "{limit} {size}");
        }
        assert!(frame(&mut &[0xff; 4][..], WELCOME_LIMIT).is_err());
        let short = message(8);
        for cut in 0..short.len() {
            assert!(frame(&mut &short[..cut], MESSAGE_LIMIT).is_err());
        }
    }

    #[test]
    fn invitations_are_bounded() {
        for (size, ok) in [(0u16, false), (1, true), (512, true), (513, false)] {
            let mut bytes = size.to_be_bytes().to_vec();
            bytes.resize(2 + usize::from(size), 7);
            assert_eq!(invitation(&mut &bytes[..]).is_ok(), ok);
            assert!(invitation(&mut &bytes[..bytes.len() - 1]).is_err());
        }
    }

    #[test]
    fn only_an_exact_comparison_is_accepted() {
        let good = [&[COMPARISON][..], &[b'a'; 64]].concat();
        assert!(comparison(&mut &good[..]).is_ok());
        assert!(comparison(&mut &good[..64]).is_err());
        assert!(comparison(&mut &good[1..]).is_err());
        for bad in [b'A', b'g', b' ', b'\n', 0, 0xf2] {
            let mut changed = good.clone();
            changed[64] = bad;
            assert!(comparison(&mut &changed[..]).is_err());
        }
    }

    #[test]
    fn relay_strips_the_finish_and_refuses_anything_after_it() {
        let frames = [message(9), message(3)].concat();
        let finished = [&frames[..], &[FINISH]].concat();
        let (result, output, count) = run(&finished, MESSAGE_LIMIT);
        assert!(matches!(result, Ok(true)));
        assert_eq!((output, count), (frames.clone(), 2));

        let trailing = [&finished[..], &[0]].concat();
        assert!(run(&trailing, MESSAGE_LIMIT).0.is_err());
        let (result, output, _) = run(&frames, MESSAGE_LIMIT);
        assert!(matches!(result, Ok(false)));
        assert_eq!(output, frames);
    }

    #[test]
    fn relay_forwards_no_control_partial_or_extra_frame() {
        for control in [INVITE, COMPARISON, PROMPT] {
            let input = [&message(2)[..], &[control; 80]].concat();
            let (result, output, count) = run(&input, MESSAGE_LIMIT);
            assert!(result.is_err());
            assert_eq!((output, count), (message(2), 1));
        }
        let cut = message(20);
        let (result, output, count) = run(&cut[..12], MESSAGE_LIMIT);
        assert!(result.is_err() && output.is_empty() && count == 0);

        let (result, output, count) = run(&message(1).repeat(4), MESSAGE_LIMIT);
        assert!(result.is_err());
        assert_eq!((output, count), (message(1).repeat(3), 3));
    }

    #[test]
    fn a_truncated_welcome_needs_a_welcome() {
        let cut = |input: &[u8]| {
            let (mut output, frames) = (Vec::new(), AtomicUsize::new(0));
            let fault = Fault::TruncateWelcome;
            let done = std::sync::mpsc::channel().0;
            let limits = Limits {
                first: WELCOME_LIMIT,
                frames: 3,
            };
            let result = relay(input, &mut output, limits, &frames, fault, &done);
            (result.ok(), output, frames.into_inner())
        };
        assert_eq!(
            cut(&message(9)),
            (Some(false), message(9)[..12].to_vec(), 0)
        );
        assert_eq!(cut(&[]), (None, Vec::new(), 0));
    }

    #[test]
    fn only_the_first_host_frame_may_be_large() {
        let large = message(5000);
        assert!(run(&large, WELCOME_LIMIT).0.is_ok());
        assert!(run(&large, MESSAGE_LIMIT).0.is_err());
        assert!(run(&[message(1), large].concat(), WELCOME_LIMIT).0.is_err());
    }
}
