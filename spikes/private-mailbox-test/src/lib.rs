//! Throwaway test of leaving a locked message for someone who is offline. The
//! limits are in `README.md`.

pub mod object;
pub mod path;
pub mod relay;
pub mod servers;
pub mod smp;

use std::fmt;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TestError {
    /// Tor did not start, or cannot be reached or used now. Nothing else was tried.
    TorUnavailable,
    /// No connection could be opened, or it ended before an answer came. A command that
    /// was on its way may have worked. Only a message left in a mailbox has `Uncertain`
    /// for that.
    Closed,
    /// A send ended without a definite answer. The message may not have arrived.
    Uncertain,
    /// The server said no. The text is the server's own, so do not trust it.
    Refused(String),
    /// The mailbox has no room.
    Full,
    /// More than `most` answers came to one question, and we take no more at once. This
    /// counts answers, not messages that wait: repeats and what we cannot read count too.
    /// `opened` of them were messages for this mailbox. Anyone who knows the mailbox can
    /// cause it with real messages, and a faulty relay can cause it alone. We cannot tell
    /// the two apart. Asking again does not help.
    TooMany { most: usize, opened: usize },
    /// The server is not the one that we were told to expect.
    Identity,
    /// The server offers only these versions of its protocol, and we speak none.
    Version { oldest: u16, newest: u16 },
    /// Somebody broke the rules: the server, or our own caller.
    Protocol(&'static str),
}

impl fmt::Display for TestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TorUnavailable => f.write_str("Tor is not available, and nothing else was tried"),
            Self::Closed => {
                f.write_str("there is no connection to the server, or it ended without an answer")
            }
            Self::Uncertain => f.write_str("the message may not have arrived"),
            // Escaped, so that a server cannot write control codes to a terminal.
            Self::Refused(reason) => write!(f, "the server refused: {reason:?}"),
            Self::Full => f.write_str("mailbox full"),
            Self::TooMany { most, opened } => write!(
                f,
                "more than {most} answers came for this mailbox, and {opened} of them were \
                 messages that we could open. Somebody has filled the mailbox, or the server \
                 is faulty"
            ),
            Self::Identity => f.write_str("this is not the expected server"),
            Self::Version { oldest, newest } => write!(
                f,
                "the server speaks other versions of its protocol: {oldest} to {newest}"
            ),
            Self::Protocol(what) => f.write_str(what),
        }
    }
}

impl std::error::Error for TestError {}
