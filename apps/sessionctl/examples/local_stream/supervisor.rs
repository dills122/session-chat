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

use super::{LIMIT, Result, Status, pipes, require};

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
}

struct Process(Child);

struct Ports {
    control: PipeWriter,
    input: ChildStdin,
    output: ChildStdout,
}

impl Process {
    fn spawn(role: &str) -> Result<(Self, Ports)> {
        let (reader, control) = io::pipe()?;
        let mut process = Self(
            Command::new(env::current_exe()?)
                .arg(role)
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

fn relay(mut out: ChildStdout, mut peer: ChildStdin, host: bool, case: Case) -> Result<Direction> {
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
        // This script permits one Welcome and two host messages, or three
        // guest messages after the request. Never buffer an unbounded stream.
        require(count < 3)?;
        let frame = if host && count == 0 {
            Frame::Welcome
        } else {
            Frame::Message
        };
        let payload = pipes::payload(&mut out, frame, tag[0])?;
        #[cfg(test)]
        let payload = damage(payload, host && count == 0 && case == Case::BadWelcome)?;
        peer.write_all(&frame.encode(&payload)?)?;
        count += 1;
    }
}

#[cfg(test)]
fn damage(mut value: Vec<u8>, corrupt: bool) -> Result<Vec<u8>> {
    if corrupt {
        *value.last_mut().ok_or("empty frame")? ^= 1;
    }
    Ok(value)
}

fn coordinate(mut host: Ports, mut guest: Ports, case: Case) -> Result<(Direction, Direction)> {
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
    let from_guest = thread::spawn(move || relay(guest.output, host.input, false, case));
    let from_host = relay(host.output, guest.input, true, case);
    let guest = from_guest.join().map_err(|_| "relay")??;
    Ok((from_host?, guest))
}

fn check(case: Case) -> Result<()> {
    let (expected, counts, finishes) = match case {
        Case::Agree => ((Status::Closed, Status::Closed), (3, 3), (true, true)),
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
        Case::Trailing => ((Status::Closed, Status::Ended), (3, 3), (true, true)),
    };
    let start = Instant::now();
    let (mut host, host_ports) = Process::spawn("--child-host")?;
    let (mut guest, guest_ports) = Process::spawn("--child-guest")?;
    let relay = thread::spawn(move || coordinate(host_ports, guest_ports, case));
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
pub fn demonstrate() -> Result<()> {
    check(Case::Agree)
}

#[cfg(test)]
pub fn tests(selection: &super::selection::Selection<'_>) -> Result<()> {
    for (name, case) in [
        ("local_stream::conversation", Case::Agree),
        ("local_stream::denied_policy", Case::NoPermission),
        ("local_stream::foreign_profile", Case::ForeignProfile),
        ("local_stream::damaged_request", Case::BadRequest),
        ("local_stream::approval_mismatch", Case::Mismatch),
        ("local_stream::approval_early_byte", Case::EarlyByte),
        ("local_stream::approval_queued", Case::Queued),
        ("local_stream::approval_timeout", Case::Withhold),
        ("local_stream::damaged_welcome", Case::BadWelcome),
        ("local_stream::trailing_byte", Case::Trailing),
        ("local_stream::fresh_conversation", Case::Agree),
    ] {
        if !selection.includes(name) {
            continue;
        }
        if selection.list {
            println!("{name}: test");
        } else {
            print!("test {name} ... ");
            check(case)?;
            println!("ok");
        }
    }
    Ok(())
}
