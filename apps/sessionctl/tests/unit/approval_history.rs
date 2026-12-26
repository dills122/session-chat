//! H3. Short histories of input at the host's approval prompt.
//!
//! A history is up to two retries, one last line, and sometimes an approval
//! already queued behind it. Expected results follow from the labels: only a
//! line typed since the latest prompt and handled inside one fixed minute
//! counts. Being typed in time is not enough if the host handles it late.
//!
//! Only the prompt runs, on a paused clock. `approval_clock` covers what a
//! decision does to the real invitation, reservation and MLS group.
//!
//! In a history, input closes after the last line. Nothing drives `approve`'s
//! own timer there, so an open but silent prompt would wait forever. That also
//! ends any unexpected extra read at once. A separate test covers silence.

use super::*;
use session_admission::{
    AdmissionMethod, ApprovalContext, ApprovalDecision as ManualApprovalDecision, ReviewBinding,
};
use tokio::time::advance;

/// Milliseconds on the history's own clock, which starts before the prompt so
/// that a line can be typed too early.
const PROMPTED: u64 = 1_000;
const LIMIT: u64 = 61_000;
const REQUEST: [u8; 32] = [0xab; 32];

#[derive(Clone, Copy, Debug)]
enum Command {
    Review,
    Unrecognized,
    Approve,
    ApproveWithCode,
    Decline,
    Stop,
}

impl Command {
    const RETRIES: [Self; 2] = [Self::Review, Self::Unrecognized];
    const ALL: [Self; 6] = [
        Self::Review,
        Self::Unrecognized,
        Self::Approve,
        Self::ApproveWithCode,
        Self::Decline,
        Self::Stop,
    ];

    const fn text(self) -> &'static str {
        match self {
            Self::Review => "/verify",
            Self::Unrecognized => "hello",
            Self::Approve => "/approve",
            Self::ApproveWithCode => "/approve abababababab",
            Self::Decline => "/reject",
            Self::Stop => "/quit",
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Timing {
    /// Typed just before the latest prompt.
    TooEarly,
    /// Typed as the prompt appears, handled up to ten seconds later.
    Prompt,
    /// Handled with one millisecond to spare after any later line.
    LastMoment,
    /// Typed inside the limit, handled exactly at it.
    HeldToLimit,
    /// Typed exactly at the limit, handled after it.
    Late,
}

impl Timing {
    const IN_TIME: [Self; 2] = [Self::Prompt, Self::LastMoment];
    const ALL: [Self; 5] = [
        Self::TooEarly,
        Self::Prompt,
        Self::LastMoment,
        Self::HeldToLimit,
        Self::Late,
    ];

    /// When the line was completed and when the host handles it. `left` counts
    /// this line and those after it, so typing order stays possible.
    fn typed_and_handled(self, prompted: u64, left: u64) -> (u64, u64) {
        let latest = LIMIT - left;
        match self {
            Self::TooEarly => (prompted - 1, prompted),
            Self::Prompt => (prompted, latest.min(prompted + 10_000)),
            Self::LastMoment => (latest - 1, latest),
            Self::HeldToLimit => (LIMIT - 1, LIMIT),
            Self::Late => (LIMIT, LIMIT + 1),
        }
    }
}

type Line = (Command, Timing);

#[derive(Debug, Eq, PartialEq)]
struct Outcome {
    decision: ManualApprovalDecision,
    prompts: usize,
    unread: usize,
}

fn schedule(history: &[Line]) -> Vec<(u64, u64, &'static str)> {
    let mut prompted = PROMPTED;
    let mut left = history.len() as u64;
    history
        .iter()
        .map(|(command, timing)| {
            let (typed, handled) = timing.typed_and_handled(prompted, left);
            prompted = handled;
            left -= 1;
            (typed, handled, command.text())
        })
        .collect()
}

/// Every line but the last is a retry in time, so only the last can decide.
fn expected(history: &[Line], queued_approval: bool) -> Outcome {
    use ManualApprovalDecision::{Approve, Reject};
    let decided = |decision| Outcome {
        decision,
        prompts: history.len(),
        unread: usize::from(queued_approval),
    };
    match history.last() {
        Some((_, Timing::TooEarly | Timing::HeldToLimit | Timing::Late))
        | Some((Command::Decline | Command::Stop, _)) => decided(Reject),
        Some((Command::Approve | Command::ApproveWithCode, _)) => decided(Approve),
        // Still waiting. The queued approval was typed with the new prompt.
        None | Some((Command::Review | Command::Unrecognized, _)) => Outcome {
            decision: if queued_approval { Approve } else { Reject },
            prompts: history.len() + 1,
            unread: 0,
        },
    }
}

fn observe(rt: &Runtime, history: &[Line], queued_approval: bool) -> Outcome {
    let origin = Instant::now();
    let at = |ms| origin + Duration::from_millis(ms);
    let wait_until = |ms| rt.block_on(advance(at(ms) - Instant::now()));
    let lines = schedule(history);
    let (tx, input) = mpsc::channel(2);
    let mut tx = Some(tx);
    let mut prompts = 0;
    let mut show = |notice: &str| {
        if !notice.contains("Type /approve") {
            return;
        }
        let send = |completed, text: &str| {
            let text = Zeroizing::new(text.to_owned());
            let tx = tx.as_ref().expect("input is open until the last line");
            assert!(tx.try_send(InputLine { completed, text }).is_ok());
        };
        if let Some((typed, handled, text)) = lines.get(prompts) {
            wait_until(*handled);
            send(at(*typed), text);
        }
        prompts += 1;
        // An empty history still gets its first prompt.
        if prompts == lines.len().max(1) {
            if queued_approval {
                send(Instant::now(), "/approve");
            }
            tx = None;
        }
    };
    let mut ui = Terminal {
        input,
        show: &mut show,
    };
    wait_until(PROMPTED);
    let (binding, review) = review_of(REQUEST);
    let answer = approve(rt.handle(), &mut ui, review, APPROVAL_WAIT);
    assert!(binding.accepts(&answer), "answered another review");
    let decision = answer.decision();
    let mut unread = 0;
    while ui.input.try_recv().is_ok() {
        unread += 1;
    }
    Outcome {
        decision,
        prompts,
        unread,
    }
}

fn lines(commands: &[Command], timings: &[Timing]) -> Vec<Line> {
    commands
        .iter()
        .flat_map(|command| timings.iter().map(|timing| (*command, *timing)))
        .collect()
}

/// One live review of a synthetic request, and the half that recognizes its answer.
pub(super) fn review_of(reference: [u8; 32]) -> (ReviewBinding, ApprovalReview) {
    let method = AdmissionMethod::SecretCapability;
    let context = ApprovalContext::new(method, [1; 16], [2; 16], reference, 3).unwrap();
    let mut binding = ReviewBinding::open(context);
    let review = binding.take_review().unwrap();
    (binding, review)
}

fn paused_runtime() -> Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap()
}

#[test]
fn only_fresh_input_inside_one_fixed_minute_can_approve() {
    let rt = paused_runtime();
    let _guard = rt.enter();
    let retries = lines(&Command::RETRIES, &Timing::IN_TIME);
    let last_lines = lines(&Command::ALL, &Timing::ALL);

    // Shortest first, so the first failure is already minimal.
    let mut histories = vec![Vec::new()];
    let mut prefixes = vec![Vec::new()];
    for _ in 0..3 {
        let extend = |by: &[Line]| -> Vec<Vec<Line>> {
            prefixes
                .iter()
                .flat_map(|prefix| by.iter().map(|line| [prefix.as_slice(), &[*line]].concat()))
                .collect()
        };
        histories.extend(extend(&last_lines));
        prefixes = extend(&retries);
    }

    let (mut approved, mut refused) = (0, 0);
    for history in &histories {
        for queued_approval in [false, true] {
            let outcome = observe(&rt, history, queued_approval);
            assert_eq!(
                outcome,
                expected(history, queued_approval),
                "{history:?} queued_approval={queued_approval}"
            );
            match outcome.decision {
                ManualApprovalDecision::Approve => approved += 1,
                ManualApprovalDecision::Reject => refused += 1,
            }
        }
    }
    // Fixed totals keep a generator mistake from dropping either result.
    assert_eq!((approved, refused), (253, 1_009));
}

/// Two requests that look the same on screen. The prompt was given one of them,
/// so its answer must not count for the other, whether typed or timed out.
#[test]
fn a_prompt_answers_only_the_request_it_was_given() {
    let rt = paused_runtime();
    let _guard = rt.enter();
    for (wait, expected) in [
        (APPROVAL_WAIT, ManualApprovalDecision::Approve),
        (Duration::ZERO, ManualApprovalDecision::Reject),
    ] {
        let (given, review) = review_of(REQUEST);
        let (other, _unanswered) = review_of(REQUEST);
        let (tx, input) = mpsc::channel(1);
        let line = InputLine {
            completed: Instant::now() + Duration::from_secs(1),
            text: Zeroizing::new(Command::ApproveWithCode.text().to_owned()),
        };
        assert!(tx.try_send(line).is_ok());
        let mut ui = Terminal {
            input,
            show: &mut |_| {},
        };
        let answer = approve(rt.handle(), &mut ui, review, wait);
        assert_eq!(answer.decision(), expected);
        assert!(given.accepts(&answer) && !other.accepts(&answer));
    }
}

/// The host reviews after 20 seconds, then nobody types. This thread drives the
/// paused runtime while another runs the prompt. The prompt's own timer is the
/// only one, so the clock can move only to the moment that wait really ends.
#[test]
fn silence_after_a_review_ends_at_the_original_limit() {
    let rt = paused_runtime();
    let (tx, input) = mpsc::channel(1);
    let mut review = Some(tx.clone());
    let (done, finished) = tokio::sync::oneshot::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let outcome = std::thread::scope(|scope| {
        // Input stays open until the prompt ends. A wait with no timer at all
        // gives no signal to act on, so real time closes the input and fails
        // the test instead of hanging. No other result depends on it.
        scope.spawn(move || {
            let _ = released.recv_timeout(Duration::from_secs(30));
            drop(tx);
        });
        let rt = &rt;
        scope.spawn(move || {
            let _guard = rt.enter();
            let prompted = Instant::now();
            let mut prompts = 0;
            let mut show = |notice: &str| {
                prompts += usize::from(notice.contains("Type /approve"));
                if let Some(tx) = review.take() {
                    rt.handle().block_on(advance(Duration::from_secs(20)));
                    let line = InputLine {
                        completed: Instant::now(),
                        text: Zeroizing::new(Command::Review.text().to_owned()),
                    };
                    assert!(tx.try_send(line).is_ok());
                }
            };
            let mut ui = Terminal {
                input,
                show: &mut show,
            };
            let (binding, review) = review_of(REQUEST);
            let answer = approve(rt.handle(), &mut ui, review, APPROVAL_WAIT);
            assert!(binding.accepts(&answer), "answered another review");
            let decision = answer.decision();
            let _ = done.send((decision, prompts, prompted.elapsed()));
        });
        let outcome = rt.block_on(finished);
        drop(release);
        outcome
    });
    assert_eq!(
        outcome.expect("the prompt returned"),
        (ManualApprovalDecision::Reject, 2, Duration::from_secs(60))
    );
}
