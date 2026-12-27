//! The whole host over real anonymous pipes, with a clock the test can move.

mod guest;

use guest::{Ask, CLOSE, Guest, Invitation, READY, TEXT, body};
use std::{
    io::{PipeReader, PipeWriter, Read, Write, pipe},
    sync::{
        Arc,
        atomic::{AtomicI32, AtomicU64, Ordering},
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};
use stream_host::{
    clock::Source,
    run::{BROKEN, COMMITTED, ENDED, NOT_STARTED, Policy, REFUSED, Step, Streams, run},
    script::{Closer, Script},
};

const I: u64 = 2_000_000_000;

/// Stands still until the test moves it, so every boundary is exact.
struct Shifted(Arc<AtomicU64>);

impl Source for Shifted {
    fn unix(&mut self) -> Option<u64> {
        Some(I + self.0.load(Ordering::SeqCst))
    }
    fn elapsed(&mut self) -> Duration {
        Duration::from_secs(self.0.load(Ordering::SeqCst))
    }
}

/// Refuses at one chosen step, after a pause.
struct Denies(Option<Step>, Duration);

impl Policy for Denies {
    fn allows(&mut self, step: Step) -> bool {
        if self.0 == Some(step) {
            std::thread::sleep(self.1);
        }
        self.0 != Some(step)
    }
}

struct Rig {
    control: Option<PipeWriter>,
    to_host: Option<PipeWriter>,
    from_host: PipeReader,
    shift: Arc<AtomicU64>,
    phase: Arc<AtomicI32>,
    host: JoinHandle<bool>,
}

impl Rig {
    fn new(denied: Option<Step>, limit: Duration) -> Self {
        Self::start(Script::Original, denied, limit)
    }

    fn start(script: Script, denied: Option<Step>, limit: Duration) -> Self {
        Self::with(script, Denies(denied, Duration::ZERO), limit)
    }

    fn with(script: Script, mut policy: Denies, limit: Duration) -> Self {
        let (control_in, control) = pipe().unwrap();
        let (peer, to_host) = pipe().unwrap();
        let (from_host, output) = pipe().unwrap();
        let shift = Arc::new(AtomicU64::new(0));
        let phase = Arc::new(AtomicI32::new(NOT_STARTED));
        let source = Shifted(shift.clone());
        let seen = phase.clone();
        let host = std::thread::spawn(move || {
            let streams = Streams {
                peer,
                output,
                control: control_in,
            };
            run(streams, source, script, &mut policy, &seen, limit).is_ok()
        });
        Self {
            control: Some(control),
            to_host: Some(to_host),
            from_host,
            shift,
            phase,
            host,
        }
    }

    fn normal() -> Self {
        Self::new(None, Duration::from_secs(20))
    }

    fn control(&mut self, bytes: &[u8]) {
        // The host may already have refused and closed its end.
        let _ = self.control.as_mut().unwrap().write_all(bytes);
    }

    fn peer(&mut self, bytes: &[u8]) {
        let _ = self.to_host.as_mut().unwrap().write_all(bytes);
    }

    fn send(&mut self, object: &[u8]) {
        self.peer(&(object.len() as u32).to_be_bytes());
        self.peer(object);
    }

    fn read<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0; N];
        self.from_host.read_exact(&mut out).expect("host output");
        out
    }

    fn frame(&mut self) -> Vec<u8> {
        let length = u32::from_be_bytes(self.read()) as usize;
        assert!((1..=65_536).contains(&length));
        let mut out = vec![0; length];
        self.from_host.read_exact(&mut out).expect("host frame");
        out
    }

    fn invitation(&mut self) -> Invitation {
        self.control(b"local-stream-2-2");
        assert_eq!(self.read(), [0xf1]);
        let length = usize::from(u16::from_be_bytes(self.read()));
        let mut bytes = vec![0; length];
        self.from_host.read_exact(&mut bytes).unwrap();
        Invitation::read(&bytes)
    }

    fn advance(&self, seconds: u64) {
        self.shift.fetch_add(seconds, Ordering::SeqCst);
    }

    /// Waits for the host, then checks its result and that nothing more came.
    fn ends(mut self, clean: bool, phase: i32) {
        assert_eq!(self.host.join().unwrap(), clean);
        assert_eq!(self.phase.load(Ordering::SeqCst), phase);
        let mut rest = Vec::new();
        self.from_host.read_to_end(&mut rest).unwrap();
        assert!(rest.is_empty(), "{} more bytes", rest.len());
    }

    /// Moves the clock to the end of a wait. The host must stop because of it,
    /// long before the laboratory limit.
    fn times_out_after(self, seconds: u64, phase: i32) {
        let begun = Instant::now();
        self.advance(seconds);
        self.ends(false, phase);
        assert!(begun.elapsed() < Duration::from_secs(5), "stopped too late");
    }

    fn requested(self) -> Prompted {
        self.requested_until(I + 120)
    }

    fn requested_until(mut self, expires: u64) -> Prompted {
        let invitation = self.invitation();
        let guest = Guest::new(&invitation);
        let mut ask = Ask::new(&invitation, &guest, invitation.issued);
        ask.expires = expires;
        ask.endpoint_expires = expires;
        self.send(&ask.seal());
        assert_eq!(self.read(), [0xf3]);
        let challenge = self.read();
        Prompted {
            rig: self,
            invitation,
            guest,
            challenge,
        }
    }
}

struct Prompted {
    rig: Rig,
    invitation: Invitation,
    guest: Guest,
    challenge: [u8; 32],
}

impl Prompted {
    fn answer(&self) -> Vec<u8> {
        let mut answer = self.challenge.to_vec();
        for byte in self.guest.reference {
            answer.extend(format!("{byte:02x}").bytes());
        }
        answer
    }

    fn reply(&mut self, answer: &[u8]) {
        self.rig.control(answer);
        self.rig.control = None;
    }

    fn approve(&mut self) {
        self.reply(&self.answer());
    }

    fn joined(mut self) -> Joined {
        self.approve();
        let frame = self.rig.frame();
        let (expires, welcome) = guest::open_envelope(&frame);
        assert_eq!(expires, self.invitation.issued + 120);
        let member = self.guest.join(welcome, self.invitation.issued);
        Joined {
            rig: self.rig,
            member,
            end: self.invitation.issued + 1800,
        }
    }
}

struct Joined {
    rig: Rig,
    member: guest::Member,
    end: u64,
}

impl Joined {
    fn say(&mut self, kind: u64, content: &[u8]) {
        let frame = self.member.say(kind, content, self.end);
        self.rig.send(&frame);
    }

    fn hears(&mut self, expected: &[u8]) {
        let frame = self.rig.frame();
        assert_eq!(self.member.hear(&frame, self.end), expected);
    }

    /// Runs the script until the host has closed its own side.
    fn until_host_close(mut self) -> Self {
        self.say(READY, b"");
        self.hears(&body(0, TEXT, b"synthetic greeting"));
        self.say(TEXT, b"synthetic reply");
        self.hears(&body(1, CLOSE, b""));
        assert_eq!(self.rig.read(), [0xf4]);
        self
    }
}

fn joined() -> Joined {
    Rig::normal().requested().joined()
}

#[test]
fn the_whole_script_closes_cleanly() {
    let mut run = joined().until_host_close();
    run.say(CLOSE, b"");
    run.rig.to_host = None;
    run.rig.ends(true, ENDED);
}

#[test]
fn nothing_leaves_without_the_exact_opt_in() {
    for opt_in in [
        &b""[..],
        b"local-stream-2-",
        b"local-stream-1-1",
        b"local-stream-2-2x",
    ] {
        let mut rig = Rig::normal();
        rig.control(opt_in);
        rig.control = None;
        rig.ends(false, NOT_STARTED);
    }
}

#[test]
fn the_laboratory_limit_is_never_a_refusal_in_any_phase() {
    let limited = || Rig::new(None, Duration::from_secs(2));
    // Every pipe stays open, so nothing but the limit can end these waits.
    std::thread::scope(|scope| {
        scope.spawn(|| limited().ends(false, BROKEN));
        scope.spawn(|| {
            let mut issued = limited();
            issued.invitation();
            issued.ends(false, BROKEN);
        });
        scope.spawn(|| limited().requested().rig.ends(false, BROKEN));
        scope.spawn(|| limited().requested().joined().rig.ends(false, BROKEN));
        scope.spawn(|| {
            let mut greeted = limited().requested().joined();
            greeted.say(READY, b"");
            greeted.hears(&body(0, TEXT, b"synthetic greeting"));
            greeted.rig.ends(false, BROKEN);
        });
    });
}

#[test]
fn a_refusal_after_the_laboratory_limit_is_not_a_refusal() {
    let limit = Duration::from_secs(1);
    for (pause, phase) in [(Duration::ZERO, REFUSED), (limit, BROKEN)] {
        let mut rig = Rig::with(Script::Original, Denies(Some(Step::Prompt), pause), limit);
        let invitation = rig.invitation();
        let guest = Guest::new(&invitation);
        rig.send(&Ask::new(&invitation, &guest, I).seal());
        rig.ends(false, phase);
    }
}

#[test]
fn policy_is_asked_again_before_every_effect() {
    let mut rig = Rig::new(Some(Step::Issue), Duration::from_secs(20));
    rig.control(b"local-stream-2-2");
    rig.ends(false, NOT_STARTED);

    let mut rig = Rig::new(Some(Step::Prompt), Duration::from_secs(20));
    let invitation = rig.invitation();
    let guest = Guest::new(&invitation);
    rig.send(&Ask::new(&invitation, &guest, I).seal());
    rig.ends(false, REFUSED);

    for (step, phase) in [
        (Step::Add, REFUSED),
        (Step::Commit, REFUSED),
        (Step::Welcome, COMMITTED),
    ] {
        let mut prompted = Rig::new(Some(step), Duration::from_secs(20)).requested();
        prompted.approve();
        prompted.rig.ends(false, phase);
    }
}

#[test]
fn a_bad_first_frame_ends_the_run_without_a_prompt() {
    for bytes in [
        &[0, 0, 0, 0][..],
        &[0, 0, 0x80, 1],
        &[0xff; 4],
        &[0, 0, 0, 2, 0x87, 1],
    ] {
        let mut rig = Rig::normal();
        rig.invitation();
        rig.peer(bytes);
        // The length alone decides. The host must not wait for the rest.
        let begun = Instant::now();
        rig.ends(false, REFUSED);
        assert!(begun.elapsed() < Duration::from_secs(5), "{bytes:?}");
    }
    for cut in [0, 3, 4, 50] {
        let mut rig = Rig::normal();
        rig.invitation();
        rig.peer(&[&[0, 0, 1, 0][..], &[0x87; 50]].concat()[..cut]);
        rig.to_host = None;
        rig.ends(false, REFUSED);
    }
}

#[test]
fn a_second_request_is_never_read_as_another_chance() {
    let mut rig = Rig::normal();
    let invitation = rig.invitation();
    let guest = Guest::new(&invitation);
    let mut bad = Ask::new(&invitation, &guest, I);
    bad.pair = (1, 1);
    rig.send(&bad.seal());
    rig.send(&Ask::new(&invitation, &guest, I).seal());
    rig.ends(false, REFUSED);
}

#[test]
fn a_prompt_accepts_only_its_own_exact_answer() {
    type Change = fn(&mut Vec<u8>);
    let changes: [Change; 8] = [
        |a| a.clear(),
        |a| a.truncate(95),
        |a| a.push(b'\n'),
        |a| a[0] ^= 1,
        |a| a[32] ^= 1,
        |a| a[95] ^= 1,
        |a| a.drain(..32).for_each(drop),
        |a| a[32..].make_ascii_uppercase(),
    ];
    for change in changes {
        let mut prompted = Rig::normal().requested();
        let mut answer = prompted.answer();
        change(&mut answer);
        prompted.reply(&answer);
        prompted.rig.ends(false, REFUSED);
    }
}

#[test]
fn an_answer_without_its_end_is_not_an_answer() {
    let mut prompted = Rig::normal().requested();
    let answer = prompted.answer();
    prompted.rig.control(&answer);
    // The control pipe stays open, so the host must not go on.
    prompted.rig.times_out_after(60, REFUSED);
}

#[test]
fn control_bytes_waiting_before_the_prompt_refuse() {
    let mut rig = Rig::normal();
    let invitation = rig.invitation();
    rig.control(b"0");
    std::thread::sleep(Duration::from_millis(100));
    let guest = Guest::new(&invitation);
    rig.send(&Ask::new(&invitation, &guest, I).seal());
    rig.ends(false, REFUSED);
}

#[test]
fn guest_bytes_or_an_ended_guest_during_review_prevent_the_add() {
    let mut prompted = Rig::normal().requested();
    prompted.rig.peer(&[0]);
    std::thread::sleep(Duration::from_millis(100));
    prompted.approve();
    prompted.rig.ends(false, REFUSED);

    let mut prompted = Rig::normal().requested();
    prompted.rig.to_host = None;
    std::thread::sleep(Duration::from_millis(100));
    prompted.approve();
    prompted.rig.ends(false, REFUSED);
}

#[test]
fn the_request_wait_ends_with_the_invitation() {
    let mut rig = Rig::normal();
    let invitation = rig.invitation();
    rig.advance(599);
    let guest = Guest::new(&invitation);
    rig.send(&Ask::new(&invitation, &guest, I + 599).seal());
    assert_eq!(rig.read(), [0xf3], "last live second");

    let mut rig = Rig::normal();
    rig.invitation();
    rig.times_out_after(600, REFUSED);
}

#[test]
fn approval_ends_after_60_seconds_or_with_the_request() {
    for (expires, last) in [(120, 59), (30, 29)] {
        let mut prompted = Rig::normal().requested_until(I + expires);
        prompted.rig.advance(last);
        prompted.approve();
        prompted.rig.frame();

        let prompted = Rig::normal().requested_until(I + expires);
        prompted.rig.times_out_after(last + 1, REFUSED);
    }
}

#[test]
fn ready_is_accepted_for_30_seconds_even_after_the_request_end() {
    let run = |seconds| {
        let mut prompted = Rig::normal().requested_until(I + 10);
        prompted.approve();
        let welcome = prompted.rig.frame();
        let (_, welcome) = guest::open_envelope(&welcome);
        let member = prompted.guest.join(welcome, I);
        let run = Joined {
            rig: prompted.rig,
            member,
            end: I + 1800,
        };
        run.rig.advance(seconds);
        run
    };
    let mut live = run(29);
    live.say(READY, b"");
    live.hears(&body(0, TEXT, b"synthetic greeting"));
    run(0).rig.times_out_after(30, COMMITTED);
}

#[test]
fn the_session_ends_1800_seconds_after_the_invitation() {
    let greeted = || {
        let mut run = joined();
        run.say(READY, b"");
        run.hears(&body(0, TEXT, b"synthetic greeting"));
        run
    };
    let mut run = greeted();
    run.rig.advance(1799);
    run.say(TEXT, b"synthetic reply");
    run.hears(&body(1, CLOSE, b""));
    greeted().rig.times_out_after(1800, ENDED);
}

#[test]
fn the_guest_has_five_seconds_for_close_and_for_the_end() {
    let mut run = joined().until_host_close();
    run.rig.advance(4);
    run.say(CLOSE, b"");
    run.rig.to_host = None;
    run.rig.ends(true, ENDED);

    joined().until_host_close().rig.times_out_after(5, ENDED);

    let mut run = joined().until_host_close();
    run.say(CLOSE, b"");
    run.rig.times_out_after(5, ENDED);
}

#[test]
fn no_valid_ready_ends_as_committed() {
    let mut run = joined();
    run.rig.to_host = None;
    run.rig.ends(false, COMMITTED);

    for (kind, text) in [(TEXT, &b"synthetic reply"[..]), (CLOSE, b"")] {
        let mut run = joined();
        run.say(kind, text);
        run.rig.ends(false, COMMITTED);
    }
}

#[test]
fn anything_off_script_after_ready_is_not_a_clean_close() {
    let greeted = || {
        let mut run = joined();
        run.say(READY, b"");
        run.hears(&body(0, TEXT, b"synthetic greeting"));
        run
    };
    let mut run = greeted();
    run.say(TEXT, b"another reply");
    run.rig.ends(false, ENDED);

    let mut run = greeted();
    run.say(CLOSE, b"");
    run.rig.ends(false, ENDED);

    // End of input without `close`, text after our `close`, and a byte after theirs.
    let mut run = joined().until_host_close();
    run.rig.to_host = None;
    run.rig.ends(false, ENDED);

    let mut run = joined().until_host_close();
    run.say(TEXT, b"late");
    run.rig.ends(false, ENDED);

    let mut run = joined().until_host_close();
    run.say(CLOSE, b"");
    run.rig.peer(&[0]);
    run.rig.to_host = None;
    run.rig.ends(false, ENDED);
}

fn dialogue(rounds: u8, closer: Closer) -> Joined {
    let script = Script::Dialogue { rounds, closer };
    let rig = Rig::start(script, None, Duration::from_secs(20));
    let mut run = rig.requested().joined();
    run.say(READY, b"");
    run
}

impl Joined {
    fn hears_question(&mut self, i: u8, rounds: u8) {
        let text = format!("synthetic question {i} of {rounds}");
        self.hears(&body(u64::from(i) - 1, TEXT, text.as_bytes()));
    }

    fn rounds(&mut self, rounds: u8) {
        for i in 1..=rounds {
            self.hears_question(i, rounds);
            self.say(TEXT, format!("synthetic answer {i} of {rounds}").as_bytes());
        }
    }

    fn hears_close(&mut self, rounds: u8) {
        self.hears(&body(u64::from(rounds), CLOSE, b""));
        assert_eq!(self.rig.read(), [0xf4]);
    }
}

#[test]
fn every_dialogue_length_closes_from_either_side() {
    for rounds in 1..=8 {
        let mut run = dialogue(rounds, Closer::Host);
        run.rounds(rounds);
        run.hears_close(rounds);
        run.say(CLOSE, b"");
        run.rig.to_host = None;
        run.rig.ends(true, ENDED);

        let mut run = dialogue(rounds, Closer::Guest);
        run.rounds(rounds);
        run.say(CLOSE, b"");
        run.hears_close(rounds);
        run.rig.to_host = None;
        run.rig.ends(true, ENDED);
    }
}

#[test]
fn a_wrong_dialogue_message_ends_the_run_at_once() {
    // Each would be the third guest message, where answer 2 of 3 belongs.
    for (kind, text) in [
        (TEXT, "synthetic answer 1 of 3"),
        (TEXT, "synthetic answer 3 of 3"),
        (TEXT, "synthetic answer 2 of 4"),
        (TEXT, "synthetic answer 2 of 3\u{a0}"),
        (TEXT, "synthetic question 2 of 3"),
        (CLOSE, ""),
        (READY, ""),
    ] {
        let mut run = dialogue(3, Closer::Guest);
        run.hears_question(1, 3);
        run.say(TEXT, b"synthetic answer 1 of 3");
        run.hears_question(2, 3);
        run.say(kind, text.as_bytes());
        run.rig.ends(false, ENDED);
    }
}

#[test]
fn a_truncated_or_overlong_dialogue_is_never_clean() {
    for answered in 0..3 {
        let mut run = dialogue(3, Closer::Guest);
        for i in 1..=answered {
            run.hears_question(i, 3);
            run.say(TEXT, format!("synthetic answer {i} of 3").as_bytes());
        }
        run.hears_question(answered + 1, 3);
        run.rig.to_host = None;
        run.rig.ends(false, ENDED);
    }
    // All answers, then the end without the guest's `close`.
    for closer in [Closer::Host, Closer::Guest] {
        let mut run = dialogue(2, closer);
        run.rounds(2);
        if closer == Closer::Host {
            run.hears_close(2);
        }
        run.rig.to_host = None;
        run.rig.ends(false, ENDED);
    }
    // One answer too many instead of `close`.
    let mut run = dialogue(2, Closer::Guest);
    run.rounds(2);
    run.say(TEXT, b"synthetic answer 3 of 2");
    run.rig.ends(false, ENDED);
    // A byte after the guest's `close`, and an end that never comes.
    let mut run = dialogue(1, Closer::Guest);
    run.rounds(1);
    run.say(CLOSE, b"");
    run.hears_close(1);
    run.rig.peer(&[0]);
    run.rig.ends(false, ENDED);
    let mut run = dialogue(1, Closer::Guest);
    run.rounds(1);
    run.say(CLOSE, b"");
    run.hears_close(1);
    run.rig.times_out_after(5, ENDED);
}

#[test]
fn crossing_closes_are_allowed() {
    let mut run = dialogue(1, Closer::Host);
    run.hears_question(1, 1);
    run.say(TEXT, b"synthetic answer 1 of 1");
    run.say(CLOSE, b"");
    run.hears_close(1);
    run.rig.to_host = None;
    run.rig.ends(true, ENDED);
}
