//! Trusted synthetic reviewer and pipe owner. Never derive the comparison
//! from the host. Neither child can direct a peer frame into a control pipe.
use std::{
    env,
    io::{self, PipeWriter, Read, Write},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use session_protocol::local_stream::Frame;
use zeroize::Zeroizing;

use super::{
    LIMIT, Result, Status, pipes, require,
    script::{Role, Script},
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Case {
    Agree,
    #[cfg(test)]
    NoPermission,
    #[cfg(test)]
    ForeignProfile,
    #[cfg(test)]
    BadRequest,
    #[cfg(test)]
    BadWelcome,
    #[cfg(test)]
    Mismatch,
    #[cfg(test)]
    EarlyByte,
    #[cfg(test)]
    Queued,
    #[cfg(test)]
    Withhold,
    #[cfg(test)]
    Trailing,
    /// The guest direction ends after `ready` and one answer.
    #[cfg(test)]
    EarlyStop,
    /// The closer never receives the other side's `close`.
    #[cfg(test)]
    MissingClose,
    /// The children were started with different scripts.
    #[cfg(test)]
    Disagree,
}

struct Process(Child);

struct Ports {
    control: PipeWriter,
    input: ChildStdin,
    output: ChildStdout,
}

impl Process {
    fn spawn(args: &[String]) -> Result<(Self, Ports)> {
        let (reader, control) = io::pipe()?;
        let mut process = Self(
            Command::new(env::current_exe()?)
                .args(args)
                .env_clear()
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(reader)
                .spawn()?,
        );
        let ports = Ports {
            control,
            input: process.0.stdin.take().ok_or("peer input")?,
            output: process.0.stdout.take().ok_or("child output")?,
        };
        Ok((process, ports))
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        // Includes partial startup, panic and stalled control or peer I/O.
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
            // Reap on exit without an unbounded wait on an OS failure.
            let start = Instant::now();
            while start.elapsed() < Duration::from_secs(1) {
                if matches!(self.0.try_wait(), Ok(Some(_))) {
                    return;
                }
                thread::sleep(Duration::from_millis(5));
            }
        }
    }
}

struct Direction {
    count: usize,
    finished: bool,
}

#[cfg(test)]
fn silent(host: &mut ChildStdout, guest: &mut ChildStdout) -> Result<(Direction, Direction)> {
    pipes::eof(host)?;
    pipes::eof(guest)?;
    let none = || Direction {
        count: 0,
        finished: false,
    };
    Ok((none(), none()))
}

fn relay(
    mut out: ChildStdout,
    mut peer: ChildStdin,
    host: bool,
    case: Case,
    script: Script,
) -> Result<Direction> {
    let rounds = usize::from(script.rounds());
    #[cfg(test)]
    let cut = match case {
        Case::EarlyStop if !host => Some(2),
        Case::MissingClose if host != script.host_closes() => Some(rounds + 1),
        _ => None,
    };
    let mut count = 0;
    loop {
        let mut tag = [0];
        if out.read(&mut tag)? == 0 {
            return Ok(Direction {
                count,
                finished: false,
            });
        }
        if tag == [pipes::FINISH] {
            #[cfg(test)]
            if host && case == Case::Trailing {
                peer.write_all(&[0])?;
            }
            drop(peer); // Actual EOF, independently of the reverse direction.
            pipes::eof(&mut out)?;
            return Ok(Direction {
                count,
                finished: true,
            });
        }
        let _ = case;
        // The host sends a Welcome, its texts and a close. After the request
        // the guest sends ready, its texts and a close. Never relay more.
        require(count < rounds + 2)?;
        let frame = if host && count == 0 {
            Frame::Welcome
        } else {
            Frame::Message
        };
        let payload = pipes::payload(&mut out, frame, tag[0])?;
        #[cfg(test)]
        let payload = damage(payload, host && count == 0 && case == Case::BadWelcome)?;
        let bytes = frame.encode(&payload)?;
        count += 1;
        #[cfg(test)]
        if cut == Some(count) {
            // Stop reading first, so the sender's next write cannot succeed.
            drop(out);
            peer.write_all(&bytes)?;
            return Ok(Direction {
                count,
                finished: false,
            });
        }
        peer.write_all(&bytes)?;
    }
}

#[cfg(test)]
fn damage(mut value: Vec<u8>, corrupt: bool) -> Result<Vec<u8>> {
    if corrupt {
        *value.last_mut().ok_or("empty frame")? ^= 1;
    }
    Ok(value)
}

fn coordinate(
    mut host: Ports,
    mut guest: Ports,
    case: Case,
    [host_script, guest_script]: [Script; 2],
) -> Result<(Direction, Direction)> {
    #[cfg(test)]
    if case == Case::NoPermission {
        host.control.write_all(&[0; 16])?;
        guest.control.write_all(&[0; 16])?;
        return silent(&mut host.output, &mut guest.output);
    }
    host.control.write_all(pipes::OPT_IN)?;
    guest.control.write_all(pipes::OPT_IN)?;
    require(pipes::exact::<1>(&mut host.output)? == [pipes::INVITE])?;
    let invitation = pipes::invitation(&mut host.output)?;
    #[cfg(test)]
    if case == Case::ForeignProfile {
        use session_crypto_hpke::{AwsLcInvitationJoinProtector, InvitationJoinProtector};
        use std::time::{SystemTime, UNIX_EPOCH};
        // Valid signature and live times. Only the profile should stop the guest.
        let issue = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let other = AwsLcInvitationJoinProtector::new()
            .generate_capability_invitation(issue, issue.checked_add(600).ok_or("time")?)?;
        let bytes = Zeroizing::new(other.invitation().encode_canonical()?);
        pipes::handoff(&mut guest.control, &bytes)?;
        drop(guest.control);
        pipes::eof(&mut guest.output)?;
        drop(host.input);
        return silent(&mut host.output, &mut guest.output);
    }
    pipes::handoff(&mut guest.control, &invitation)?;
    drop(invitation);

    let [first] = pipes::exact(&mut guest.output)?;
    let request = pipes::payload(&mut guest.output, Frame::Request, first)?;
    #[cfg(test)]
    let request = damage(request, case == Case::BadRequest)?;
    #[cfg(test)]
    if case == Case::EarlyByte {
        host.control.write_all(&[0])?;
    }
    host.input.write_all(&Frame::Request.encode(&request)?)?;
    #[cfg(test)]
    if case == Case::BadRequest {
        // No prompt or Welcome. Closing the private gate must leave the
        // guest without a comparison or any further outgoing peer bytes.
        pipes::eof(&mut host.output)?;
        drop(guest.control);
        return silent(&mut host.output, &mut guest.output);
    }

    // No answer exists until this exact host has opened its one prompt.
    require(pipes::exact::<1>(&mut host.output)? == [pipes::PROMPT])?;
    let challenge = pipes::exact::<32>(&mut host.output)?;
    guest.control.write_all(&[pipes::COMPARISON])?;
    drop(guest.control);
    require(pipes::exact::<1>(&mut guest.output)? == [pipes::COMPARISON])?;
    let comparison = Zeroizing::new(pipes::exact::<64>(&mut guest.output)?);
    let mut answer = Zeroizing::new([0u8; 96]);
    answer[..32].copy_from_slice(&challenge);
    answer[32..].copy_from_slice(comparison.as_ref());
    #[cfg(test)]
    match case {
        Case::Mismatch => answer[32] = if answer[32] == b'0' { b'1' } else { b'0' },
        Case::Queued => host.control.write_all(answer.as_ref())?,
        Case::Withhold => {
            // Hold the pipe open. The host must end its own wait without
            // receiving an answer, sending a Welcome or needing a parent kill.
            pipes::eof(&mut host.output)?;
        }
        _ => (),
    }
    #[cfg(test)]
    let respond = case != Case::Withhold;
    #[cfg(not(test))]
    let respond = true;
    if respond {
        host.control.write_all(answer.as_ref())?;
    }
    drop(host.control);

    // Independently drain even when one direction is blocked writing.
    let from_guest =
        thread::spawn(move || relay(guest.output, host.input, false, case, guest_script));
    let from_host = relay(host.output, guest.input, true, case, host_script);
    let guest = from_guest.join().map_err(|_| "relay")??;
    Ok((from_host?, guest))
}

fn check(case: Case, scripts: [Script; 2]) -> Result<()> {
    let [host_script, guest_script] = scripts;
    let full = usize::from(host_script.rounds()) + 2;
    let (expected, counts, finishes) = match case {
        Case::Agree => ((Status::Closed, Status::Closed), (full, full), (true, true)),
        #[cfg(test)]
        Case::NoPermission => (
            (Status::NotStarted, Status::NotStarted),
            (0, 0),
            (false, false),
        ),
        #[cfg(test)]
        Case::ForeignProfile => (
            (Status::Refused, Status::NotStarted),
            (0, 0),
            (false, false),
        ),
        #[cfg(test)]
        Case::BadRequest | Case::Mismatch | Case::EarlyByte | Case::Queued | Case::Withhold => (
            (Status::Refused, Status::JoinFailed),
            (0, 0),
            (false, false),
        ),
        #[cfg(test)]
        Case::BadWelcome => (
            (Status::CommittedWithoutReady, Status::JoinFailed),
            (1, 0),
            (false, false),
        ),
        #[cfg(test)]
        Case::Trailing => ((Status::Closed, Status::Ended), (full, full), (true, true)),
        #[cfg(test)]
        Case::EarlyStop => ((Status::Ended, Status::Ended), (3, 2), (false, false)),
        #[cfg(test)]
        Case::MissingClose => {
            let host = host_script.host_closes();
            let sent = |closer| if closer { full } else { full - 1 };
            (
                (Status::Ended, Status::Ended),
                (sent(host), sent(!host)),
                (host, !host),
            )
        }
        #[cfg(test)]
        Case::Disagree => ((Status::Ended, Status::Ended), (2, 1), (false, false)),
    };
    let start = Instant::now();
    let (mut host, host_ports) = Process::spawn(&host_script.child(Role::Host))?;
    let (mut guest, guest_ports) = Process::spawn(&guest_script.child(Role::Guest))?;
    let relay = thread::spawn(move || coordinate(host_ports, guest_ports, case, scripts));
    loop {
        require(start.elapsed() < LIMIT)?;
        if let (Some(h), Some(g)) = (host.0.try_wait()?, guest.0.try_wait()?)
            && relay.is_finished()
        {
            let (out, back) = relay.join().map_err(|_| "controller")??;
            require(h.code() == Some(expected.0 as i32) && g.code() == Some(expected.1 as i32))?;
            require(
                (out.count, back.count) == counts && (out.finished, back.finished) == finishes,
            )?;
            return Ok(());
        }
        thread::sleep(Duration::from_millis(5));
    }
}

#[cfg(not(test))]
pub fn demonstrate(script: Script) -> Result<()> {
    check(Case::Agree, [script; 2])
}

#[cfg(test)]
pub fn tests(selection: &super::selection::Selection<'_>) -> Result<()> {
    let original = [Script::Original; 2];
    let one = |rounds, host_closes| Script::Dialogue {
        rounds,
        host_closes,
    };
    let both = |rounds, host_closes| [one(rounds, host_closes); 2];
    for (name, case, scripts) in [
        ("local_stream::conversation", Case::Agree, original),
        ("local_stream::denied_policy", Case::NoPermission, original),
        (
            "local_stream::foreign_profile",
            Case::ForeignProfile,
            original,
        ),
        ("local_stream::damaged_request", Case::BadRequest, original),
        ("local_stream::approval_mismatch", Case::Mismatch, original),
        (
            "local_stream::approval_early_byte",
            Case::EarlyByte,
            original,
        ),
        ("local_stream::approval_queued", Case::Queued, original),
        ("local_stream::approval_timeout", Case::Withhold, original),
        ("local_stream::damaged_welcome", Case::BadWelcome, original),
        ("local_stream::trailing_byte", Case::Trailing, original),
        ("local_stream::dialogue_1_host", Case::Agree, both(1, true)),
        (
            "local_stream::dialogue_1_guest",
            Case::Agree,
            both(1, false),
        ),
        ("local_stream::dialogue_4_host", Case::Agree, both(4, true)),
        (
            "local_stream::dialogue_4_guest",
            Case::Agree,
            both(4, false),
        ),
        ("local_stream::dialogue_8_host", Case::Agree, both(8, true)),
        (
            "local_stream::dialogue_8_guest",
            Case::Agree,
            both(8, false),
        ),
        // The new flags carry no permission and skip no approval.
        (
            "local_stream::dialogue_denied_policy",
            Case::NoPermission,
            both(3, true),
        ),
        (
            "local_stream::dialogue_approval_mismatch",
            Case::Mismatch,
            both(3, false),
        ),
        (
            "local_stream::dialogue_damaged_welcome",
            Case::BadWelcome,
            both(3, true),
        ),
        (
            "local_stream::dialogue_early_stop",
            Case::EarlyStop,
            both(3, true),
        ),
        (
            "local_stream::dialogue_no_guest_close",
            Case::MissingClose,
            both(3, true),
        ),
        (
            "local_stream::dialogue_no_host_close",
            Case::MissingClose,
            both(3, false),
        ),
        (
            "local_stream::dialogue_trailing_byte",
            Case::Trailing,
            both(3, false),
        ),
        (
            "local_stream::dialogue_other_count",
            Case::Disagree,
            [one(3, true), one(2, true)],
        ),
        (
            "local_stream::dialogue_original_guest",
            Case::Disagree,
            [one(1, true), Script::Original],
        ),
        (
            "local_stream::dialogue_original_host",
            Case::Disagree,
            [Script::Original, one(1, true)],
        ),
        ("local_stream::fresh_conversation", Case::Agree, original),
    ] {
        if !selection.includes(name) {
            continue;
        }
        if selection.list {
            println!("{name}: test");
        } else {
            print!("test {name} ... ");
            check(case, scripts)?;
            println!("ok");
        }
    }
    let name = "local_stream::broken_is_not_refused";
    if selection.includes(name) {
        if selection.list {
            println!("{name}: test");
        } else {
            print!("test {name} ... ");
            super::client::broken_is_not_refused()?;
            println!("ok");
        }
    }
    Ok(())
}
