//! Independent host for the proposed (2,2) local stream profile. See README.md.

pub mod admission;
pub mod clock;
pub mod group;
pub mod guard;
pub mod io;
pub mod pipes;
pub mod run;
pub mod script;
pub mod talk;
mod tls;
pub mod wire;

/// The one failure. It carries no reason, so no reason can leak.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refused;

pub type Result<T> = core::result::Result<T, Refused>;

/// Turns a condition into the one failure.
pub fn require(condition: bool) -> Result<()> {
    if condition { Ok(()) } else { Err(Refused) }
}

/// Drops a library error, so its text can go nowhere.
fn quiet<T, E>(result: core::result::Result<T, E>) -> Result<T> {
    result.map_err(|_| Refused)
}
