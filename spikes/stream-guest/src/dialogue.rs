//! The fixed scripts after the Welcome: `ready`, the texts and both closes.

use crate::{
    Refused, Result,
    body::Body,
    clock::Clock,
    member::Session,
    pipes::{Inbox, send, send_frame},
};
use mls_rs::client_builder::MlsConfig;
use std::io::Write;

const HALF_CLOSE: u8 = 0xf4;
const CLOSE_WAIT: u64 = 5;
const LARGEST_MESSAGE: usize = 4_096;

pub struct Script {
    /// Each host text with the guest's answer to it.
    exchanges: Vec<(Body, Body)>,
    guest_closes_first: bool,
    /// Refuse host input that is visibly early. The original script does not.
    strict_turns: bool,
}

impl Script {
    pub fn original() -> Self {
        let exchange = (
            Body::text("synthetic greeting"),
            Body::text("synthetic reply"),
        );
        Self {
            exchanges: vec![exchange],
            guest_closes_first: false,
            strict_turns: false,
        }
    }

    /// `count` is one digit from 1 to 8 and `closer` is `host` or `guest`.
    pub fn dialogue(count: &str, closer: &str) -> Option<Self> {
        let count = match count.as_bytes() {
            [digit @ b'1'..=b'8'] => digit - b'0',
            _ => return None,
        };
        let guest_closes_first = match closer {
            "host" => false,
            "guest" => true,
            _ => return None,
        };
        let say = |what, i| Body::text(&format!("synthetic {what} {i} of {count}"));
        Some(Self {
            exchanges: (1..=count)
                .map(|i| (say("question", i), say("answer", i)))
                .collect(),
            guest_closes_first,
            strict_turns: true,
        })
    }

    /// Runs the whole conversation. Success needs every message of the script,
    /// both closes and then the actual end of input.
    pub fn converse<C: MlsConfig>(
        &self,
        session: Session<C>,
        clock: &mut Clock,
        peer: &mut Inbox,
        output: &mut impl Write,
        ready_end: u64,
    ) -> Result<()> {
        let end = session.end;
        let mut talk = Talk {
            session,
            clock,
            peer,
            output,
        };
        self.turn(&mut talk)?;
        talk.say(&Body::Ready, ready_end.min(end))?;
        for (question, answer) in &self.exchanges {
            talk.expect(question, end)?;
            self.turn(&mut talk)?;
            talk.say(answer, end)?;
        }
        if self.guest_closes_first {
            self.turn(&mut talk)?;
        } else {
            talk.expect(&Body::Close, end)?;
        }

        let started = talk.clock.read()?.unix;
        let close_end = started.checked_add(CLOSE_WAIT).ok_or(Refused)?.min(end);
        talk.say(&Body::Close, close_end)?;
        send(talk.output, &[HALF_CLOSE])?;
        if self.guest_closes_first {
            talk.expect(&Body::Close, close_end)?;
        }
        let Talk {
            session,
            clock,
            peer,
            ..
        } = talk;
        drop(session);
        peer.end(clock, close_end)
    }

    fn turn<C: MlsConfig, W: Write>(&self, talk: &mut Talk<'_, C, W>) -> Result<()> {
        if self.strict_turns {
            talk.peer.quiet()?;
        }
        Ok(())
    }
}

struct Talk<'a, C: MlsConfig, W: Write> {
    session: Session<C>,
    clock: &'a mut Clock,
    peer: &'a mut Inbox,
    output: &'a mut W,
}

impl<C: MlsConfig, W: Write> Talk<'_, C, W> {
    fn say(&mut self, body: &Body, end: u64) -> Result<()> {
        let envelope = self.session.seal(body)?;
        self.clock.before(end)?;
        send_frame(self.output, &envelope, LARGEST_MESSAGE)
    }

    /// The host's next message, which must be exactly `body`.
    fn expect(&mut self, body: &Body, end: u64) -> Result<()> {
        let envelope = self.peer.frame(LARGEST_MESSAGE, self.clock, end)?;
        let received = self.session.open(&envelope, self.clock)?;
        self.clock.before(end)?;
        (received == *body).then_some(()).ok_or(Refused)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        body,
        tests::{Change, Table},
    };
    use mls_rs::{Group, MlsMessage, group::ReceivedMessage};
    use std::{
        io::{PipeWriter, pipe},
        thread,
    };

    /// What the test host does, one step at a time.
    #[derive(Clone)]
    enum Step {
        /// Messages sent in one write.
        Say(Vec<String>),
        Hear(String),
        Raw(Vec<u8>),
        HearHalfClose,
    }
    use Step::{Hear, HearHalfClose, Raw, Say};

    fn say(text: &str) -> Step {
        Say(vec![text.to_owned()])
    }

    fn hear(text: &str) -> Step {
        Hear(text.to_owned())
    }

    /// `ready` and `close` stand for those kinds. Everything else is a text.
    fn body_of(text: &str) -> Body {
        match text {
            "ready" => Body::Ready,
            "close" => Body::Close,
            text => Body::text(text),
        }
    }

    /// The host's half, written out from the contract.
    fn plan(count: usize, closer: &str) -> Vec<Step> {
        let mut steps = vec![hear("ready")];
        for i in 1..=count {
            steps.push(say(&format!("synthetic question {i} of {count}")));
            steps.push(hear(&format!("synthetic answer {i} of {count}")));
        }
        steps.extend(match closer {
            "host" => [say("close"), hear("close"), HearHalfClose],
            _ => [hear("close"), HearHalfClose, say("close")],
        });
        steps
    }

    struct Host<C: MlsConfig> {
        group: Group<C>,
        clock: Clock,
        inbox: Inbox,
        output: PipeWriter,
        end: u64,
        sent: u64,
        heard: u64,
    }

    impl<C: MlsConfig> Host<C> {
        fn frame(&mut self, body: &Body) -> Vec<u8> {
            let plain = body.encode(self.sent).unwrap();
            self.sent += 1;
            let message = self.group.encrypt_application_message(&plain, Vec::new());
            let message = message.unwrap().to_bytes().unwrap();
            let envelope = body::wrap(&[9; 16], self.end, &message).unwrap();
            let mut frame = Vec::new();
            send_frame(&mut frame, &envelope, LARGEST_MESSAGE).unwrap();
            frame
        }

        fn step(&mut self, step: &Step) -> Result<()> {
            match step {
                Say(texts) => {
                    let frames: Vec<_> = texts
                        .iter()
                        .flat_map(|text| self.frame(&body_of(text)))
                        .collect();
                    send(&mut self.output, &frames)
                }
                Raw(bytes) => send(&mut self.output, bytes),
                Hear(text) => {
                    let envelope = self
                        .inbox
                        .frame(LARGEST_MESSAGE, &mut self.clock, self.end)?;
                    let message = MlsMessage::from_bytes(body::unwrap(&envelope, self.end)?);
                    let opened = self.group.process_incoming_message(message.unwrap());
                    let ReceivedMessage::ApplicationMessage(opened) = opened.unwrap() else {
                        panic!("not an application message");
                    };
                    assert_eq!(Body::decode(opened.data(), self.heard), Ok(body_of(text)));
                    self.heard += 1;
                    Ok(())
                }
                HearHalfClose => {
                    let tag = self.inbox.exact(1, &mut self.clock, self.end)?;
                    assert_eq!(*tag, [HALF_CLOSE]);
                    Ok(())
                }
            }
        }
    }

    /// Runs one fresh pair. Gives the guest's result, and how many guest frames
    /// arrived if the test host finished its plan and saw nothing after it.
    fn run(script: &Script, steps: &[Step], keep_open: bool) -> (Result<()>, Option<u64>) {
        let mut table = Table::new();
        let end = table.limits.session_end;
        let (group, session) = table.join(Change::default()).unwrap();
        let (from_host, to_guest) = pipe().unwrap();
        let (from_guest, mut to_host) = pipe().unwrap();
        let mut host = Host {
            group,
            clock: Clock::start().unwrap(),
            inbox: Inbox::open(from_guest).unwrap(),
            output: to_guest,
            end,
            sent: 0,
            heard: 0,
        };
        thread::scope(|scope| {
            let guest = scope.spawn(move || {
                let mut peer = Inbox::open(from_host).unwrap();
                let mut clock = Clock::start().unwrap();
                script.converse(session, &mut clock, &mut peer, &mut to_host, end)
            });
            let finished = steps.iter().try_for_each(|step| host.step(step));
            let Host {
                mut clock,
                mut inbox,
                output,
                heard,
                ..
            } = host;
            let kept = keep_open.then_some(output);
            let result = guest.join().unwrap();
            drop(kept);
            let only = finished.and_then(|()| inbox.end(&mut clock, end));
            (result, only.ok().map(|()| heard))
        })
    }

    #[test]
    fn every_length_and_closer_completes() {
        for closer in ["host", "guest"] {
            for count in 1..=8 {
                let script = Script::dialogue(&count.to_string(), closer).unwrap();
                let steps = plan(count, closer);
                let guest_frames = u64::try_from(count).unwrap() + 2;
                assert_eq!(
                    run(&script, &steps, false),
                    (Ok(()), Some(guest_frames)),
                    "{count} {closer}"
                );
            }
        }
    }

    #[test]
    fn no_shorter_conversation_succeeds() {
        for closer in ["host", "guest"] {
            let script = Script::dialogue("3", closer).unwrap();
            let steps = plan(3, closer);
            let last = steps.iter().rposition(|step| matches!(step, Say(_)));
            for length in 0..=last.unwrap() {
                let cut = run(&script, &steps[..length], false).0;
                assert_eq!(cut, Err(Refused), "{closer}, {length} steps");
            }
            // A cut inside the frame that should have been the host's close.
            let mut partial = steps[..last.unwrap()].to_vec();
            partial.push(Raw(vec![0, 0, 0, 217, 0x85]));
            assert_eq!(run(&script, &partial, false).0, Err(Refused));
            assert_eq!(run(&script, &steps, false).0, Ok(()));
        }
    }

    #[test]
    fn any_other_message_is_refused() {
        for closer in ["host", "guest"] {
            let script = Script::dialogue("3", closer).unwrap();
            let steps = plan(3, closer);
            let refused = |position: usize, other: Step| {
                let mut changed = steps.clone();
                assert!(matches!(changed[position], Say(_)));
                changed[position] = other;
                run(&script, &changed, false).0 == Err(Refused)
            };
            // Step 3 is question 2.
            for other in [
                "synthetic question 1 of 3",
                "synthetic question 3 of 3",
                "synthetic question 2 of 2",
                "synthetic question 02 of 3",
                "Synthetic question 2 of 3",
                "synthetic question 2 of 3 ",
                "\"synthetic question 2 of 3\"",
                "synthetic answer 2 of 3",
                "synthetic greeting",
                "close",
            ] {
                assert!(refused(3, say(other)), "{closer}: {other}");
            }
            let last = steps.iter().rposition(|step| matches!(step, Say(_)));
            let last = last.unwrap();
            for other in ["synthetic question 3 of 3", "synthetic question 4 of 3"] {
                assert!(refused(last, say(other)), "{closer}: {other}");
            }
            // Bytes after the host's close.
            let mut trailing = steps.clone();
            trailing.insert(last + 1, Raw(vec![0]));
            assert_eq!(run(&script, &trailing, false).0, Err(Refused));
        }
    }

    #[test]
    fn visibly_early_host_messages_are_refused() {
        let both = |first: &str, second: &str| Say(vec![first.to_owned(), second.to_owned()]);
        for closer in ["host", "guest"] {
            let script = Script::dialogue("2", closer).unwrap();
            let mut steps = plan(2, closer);
            steps[1] = both("synthetic question 1 of 2", "synthetic question 2 of 2");
            steps.remove(3);
            assert_eq!(run(&script, &steps, false).0, Err(Refused));

            let mut steps = plan(2, closer);
            steps[3] = both("synthetic question 2 of 2", "close");
            assert_eq!(run(&script, &steps, false).0, Err(Refused));
        }
        // The original script keeps accepting this, as the profile allows.
        let steps = [
            hear("ready"),
            both("synthetic greeting", "close"),
            hear("synthetic reply"),
            hear("close"),
            HearHalfClose,
        ];
        assert_eq!(run(&Script::original(), &steps, false), (Ok(()), Some(3)));
    }

    #[test]
    fn host_bytes_before_ready_are_refused() {
        for (script, expected) in [
            (Script::dialogue("1", "host").unwrap(), 0),
            (Script::original(), 1),
        ] {
            let mut table = Table::new();
            let end = table.limits.session_end;
            let (_, session) = table.join(Change::default()).unwrap();
            // One read holds both bytes, so the second is certainly waiting.
            let mut peer = Inbox::open(&[1, 0][..]).unwrap();
            peer.exact(1, &mut table.clock, end).unwrap();
            let mut output = Vec::new();
            let result = script.converse(session, &mut table.clock, &mut peer, &mut output, end);
            assert_eq!(result, Err(Refused));
            assert_eq!(usize::from(!output.is_empty()), expected);
        }
    }

    #[test]
    fn a_missing_end_of_input_times_out() {
        thread::scope(|scope| {
            for closer in ["host", "guest"] {
                scope.spawn(move || {
                    let script = Script::dialogue("1", closer).unwrap();
                    let steps = plan(1, closer);
                    assert_eq!(run(&script, &steps, true).0, Err(Refused));
                    // The guest closed first and the host never answers.
                    if closer == "guest" {
                        let silent = &steps[..steps.len() - 1];
                        assert_eq!(run(&script, silent, true).0, Err(Refused));
                    }
                });
            }
        });
    }
}
