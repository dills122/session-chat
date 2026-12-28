//! Throwaway test of leaving a locked message for someone who is offline. The
//! limits are in `README.md`.

pub mod object;
pub mod path;
pub mod servers;

use std::fmt;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TestError {
    /// Tor did not start, or cannot be reached or used now. Nothing else was tried.
    TorUnavailable,
    /// The destination cannot be reached, or the connection ended while nothing was
    /// being sent.
    Closed,
    /// The connection ended during a send. The message may not have arrived.
    Uncertain,
    /// The server said no. The text is the server's own, so do not trust it.
    Refused(String),
    /// The mailbox has no room.
    Full,
    /// The server is not the one that we were told to expect.
    Identity,
    /// Somebody broke the rules: the server, or our own caller.
    Protocol(&'static str),
}

impl fmt::Display for TestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TorUnavailable => f.write_str("Tor is not available, and nothing else was tried"),
            Self::Closed => f.write_str("the connection is closed"),
            Self::Uncertain => f.write_str("the message may not have arrived"),
            // Escaped, so that a server cannot write control codes to a terminal.
            Self::Refused(reason) => write!(f, "the server refused: {reason:?}"),
            Self::Full => f.write_str("mailbox full"),
            Self::Identity => f.write_str("this is not the expected server"),
            Self::Protocol(what) => f.write_str(what),
        }
    }
}

impl std::error::Error for TestError {}
