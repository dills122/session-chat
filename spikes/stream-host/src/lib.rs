//! Independent host for the proposed (2,2) local stream profile. See README.md.

pub mod clock;
pub mod wire;

/// The one failure. It carries no reason, so no reason can leak.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refused;

pub type Result<T> = core::result::Result<T, Refused>;

/// Turns a condition into the one failure.
pub fn require(condition: bool) -> Result<()> {
    if condition { Ok(()) } else { Err(Refused) }
}
