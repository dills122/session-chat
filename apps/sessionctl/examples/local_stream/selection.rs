//! Test-only selection for the harness-free example. Child stdout is binary.
use std::ffi::OsString;

// A private role must never fall through to a test run on its binary pipes.
const ROLES: [&str; 5] = [
    "--child-host",
    "--child-guest",
    "--dialogue-host",
    "--dialogue-guest",
    "--dialogue",
];

#[derive(Default)]
pub struct Selection<'a> {
    filters: Vec<&'a str>,
    skips: Vec<&'a str>,
    exact: bool,
    ignored: bool,
    pub list: bool,
}

impl<'a> Selection<'a> {
    pub fn parse(args: &'a [OsString]) -> Option<Self> {
        if args
            .iter()
            .filter_map(|arg| arg.to_str())
            .any(|arg| ROLES.contains(&arg))
        {
            return None;
        }
        let mut selection = Self::default();
        let mut args = args.iter();
        while let Some(arg) = args.next() {
            match arg.to_str()? {
                "--list" => selection.list = true,
                "--exact" => selection.exact = true,
                "--ignored" => selection.ignored = true,
                "--skip" => selection.skips.push(args.next()?.to_str()?),
                // Cases always run serially and report only fixed names and outcomes.
                "--test" | "--include-ignored" | "--nocapture" | "--no-capture"
                | "--show-output" | "--quiet" | "-q" => (),
                "--test-threads" | "--format" | "--color" => {
                    args.next()?;
                }
                flag if flag.starts_with('-') => match flag.split_once('=')? {
                    ("--skip", pattern) => selection.skips.push(pattern),
                    ("--test-threads" | "--format" | "--color", _) => (),
                    _ => return None,
                },
                filter => selection.filters.push(filter),
            }
        }
        Some(selection)
    }

    pub fn includes(&self, name: &str) -> bool {
        let matches = |&pattern: &&str| {
            if self.exact {
                name == pattern
            } else {
                name.contains(pattern)
            }
        };
        !self.ignored
            && (self.filters.is_empty() || self.filters.iter().any(matches))
            && !self.skips.iter().any(matches)
    }
}
