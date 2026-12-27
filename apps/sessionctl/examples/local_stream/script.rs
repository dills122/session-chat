//! Strict role arguments and the exact synthetic script. Arguments are never
//! secret. Both children must be given the same script.
use std::ffi::OsString;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Supervisor,
    Host,
    Guest,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Script {
    Original,
    /// Only [`parse`] and fixed process checks choose the 1 to 8 rounds.
    Dialogue {
        rounds: u8,
        host_closes: bool,
    },
}

/// Accept one whole argument list. No prefix, suffix or alternate spelling.
pub fn parse(args: &[OsString]) -> Option<(Role, Script)> {
    match args {
        [] => Some((Role::Supervisor, Script::Original)),
        [flag] => match flag.to_str()? {
            "--child-host" => Some((Role::Host, Script::Original)),
            "--child-guest" => Some((Role::Guest, Script::Original)),
            _ => None,
        },
        [flag, rounds, closer] => {
            let role = match flag.to_str()? {
                "--dialogue-host" => Role::Host,
                "--dialogue-guest" => Role::Guest,
                "--dialogue" => Role::Supervisor,
                _ => return None,
            };
            let &[digit @ b'1'..=b'8'] = rounds.to_str()?.as_bytes() else {
                return None;
            };
            let host_closes = match closer.to_str()? {
                "host" => true,
                "guest" => false,
                _ => return None,
            };
            let script = Script::Dialogue {
                rounds: digit - b'0',
                host_closes,
            };
            Some((role, script))
        }
        _ => None,
    }
}

impl Script {
    /// The argument list that selects this script for one role.
    pub fn child(self, role: Role) -> Vec<String> {
        let flag = match (self, role) {
            (Self::Original, Role::Supervisor) => return Vec::new(),
            (Self::Original, Role::Host) => "--child-host",
            (Self::Original, Role::Guest) => "--child-guest",
            (Self::Dialogue { .. }, Role::Supervisor) => "--dialogue",
            (Self::Dialogue { .. }, Role::Host) => "--dialogue-host",
            (Self::Dialogue { .. }, Role::Guest) => "--dialogue-guest",
        };
        let mut args = vec![flag.to_owned()];
        if let Self::Dialogue { rounds, .. } = self {
            args.extend([rounds.to_string(), self.closer().to_owned()]);
        }
        args
    }

    pub fn rounds(self) -> u8 {
        match self {
            Self::Original => 1,
            Self::Dialogue { rounds, .. } => rounds,
        }
    }

    pub fn host_closes(self) -> bool {
        match self {
            Self::Original => true,
            Self::Dialogue { host_closes, .. } => host_closes,
        }
    }

    pub fn closer(self) -> &'static str {
        if self.host_closes() { "host" } else { "guest" }
    }

    pub fn question(self, round: u8) -> String {
        match self {
            Self::Original => "synthetic greeting".into(),
            Self::Dialogue { rounds, .. } => format!("synthetic question {round} of {rounds}"),
        }
    }

    pub fn answer(self, round: u8) -> String {
        match self {
            Self::Original => "synthetic reply".into(),
            Self::Dialogue { rounds, .. } => format!("synthetic answer {round} of {rounds}"),
        }
    }
}
