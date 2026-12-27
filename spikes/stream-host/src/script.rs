//! The fixed synthetic conversations, chosen only by the exact arguments.

use std::ffi::OsString;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Closer {
    Host,
    Guest,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Script {
    /// One greeting and one reply. The host closes.
    Original,
    /// 1 to 8 questions, each answered before the next.
    Dialogue { rounds: u8, closer: Closer },
}

impl Script {
    /// Accepts the two documented argument lists and nothing else.
    pub fn from_arguments(arguments: &[OsString]) -> Option<Self> {
        let arguments: Option<Vec<_>> = arguments.iter().map(|a| a.to_str()).collect();
        match arguments?.as_slice() {
            ["--child-host"] => Some(Self::Original),
            ["--dialogue-host", rounds, closer] => {
                let rounds = match rounds.as_bytes() {
                    [digit @ b'1'..=b'8'] => digit - b'0',
                    _ => return None,
                };
                let closer = match *closer {
                    "host" => Closer::Host,
                    "guest" => Closer::Guest,
                    _ => return None,
                };
                Some(Self::Dialogue { rounds, closer })
            }
            _ => None,
        }
    }

    pub(crate) fn closer(self) -> Closer {
        match self {
            Self::Original => Closer::Host,
            Self::Dialogue { closer, .. } => closer,
        }
    }

    /// What the host says and the exact answer it needs, in order.
    pub(crate) fn exchanges(self) -> Vec<(String, String)> {
        match self {
            Self::Original => vec![("synthetic greeting".into(), "synthetic reply".into())],
            Self::Dialogue { rounds, .. } => (1..=rounds)
                .map(|i| {
                    (
                        format!("synthetic question {i} of {rounds}"),
                        format!("synthetic answer {i} of {rounds}"),
                    )
                })
                .collect(),
        }
    }
}
