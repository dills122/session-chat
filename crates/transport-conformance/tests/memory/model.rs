//! Generate LocalV1 verdicts independently of the adapter. The four delivery
//! aliases exist throughout a history, so deleting any action is a valid shrink.
use std::{cell::RefCell, collections::BTreeSet, fmt::Write};

use proptest::{
    prelude::*,
    test_runner::{Config, RngAlgorithm, RngSeed, TestError, TestRunner},
};

use super::{
    AdapterBehavior, AdverseTraceV1, MemoryTraceAdapter, RunErrorCategoryV1,
    run_adverse_trace_twice_v1,
};

const READY: &str = "5000|4096|1|live:0:0;live:0:0|ready|expect";
const REJECTED: &str = "5000|4096|1|live:0:0|ready|expect|failed";

// Each mailbox starts with the same two envelopes. Envelope 3 reuses
// envelope 1's logical ID with different bytes.
fn mailbox(id: u8) -> u8 {
    (id - 1) / 2 + 1
}

fn envelope(id: u8) -> u8 {
    (id - 1) % 2 + 1
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Loss {
    None,
    Before,
    After,
}

#[derive(Clone, Debug)]
enum Action {
    Ack(u8, BTreeSet<u8>, Loss),
    Replay(u8),
    Retry(u8),
    Conflict(u8),
}

fn action() -> impl Strategy<Value = Action> {
    let loss = prop_oneof![Just(Loss::None), Just(Loss::Before), Just(Loss::After)];
    prop_oneof![
        4 => (1..=2u8, prop::collection::btree_set(1..=4u8, 1..=4), loss)
            .prop_map(|(scope, ids, loss)| Action::Ack(scope, ids, loss)),
        2 => (1..=4u8).prop_map(Action::Replay),
        2 => (1..=4u8).prop_map(Action::Retry),
        1 => (1..=2u8).prop_map(Action::Conflict),
    ]
}

#[derive(Debug, Default)]
struct Coverage {
    before_visible: usize,
    after_visible: usize,
    mixed_scope: usize,
    stale_replays: usize,
    retries_after_ack: usize,
    conflicts: usize,
}

struct Model {
    // Zero means acknowledged. Explicit stale copies can still appear in
    // polls, but an exact deposit retry must never make them live again.
    attempts: [u8; 4],
    visible: Vec<u8>,
    steps: Vec<String>,
}

impl Model {
    fn new() -> Self {
        let mut steps = Vec::new();
        for scope in 1..=2 {
            steps.push(format!(
                "open-mailbox|{scope}|300|expect|mailbox-opened|{scope}"
            ));
            steps.push("arm-deposit|duplicate|expect|fault-applied".into());
            for id in (1..=4).filter(|&id| mailbox(id) == scope) {
                steps.push(format!(
                    "deposit|{scope}|{}|{READY}|deposit-accepted|{id}",
                    envelope(id)
                ));
            }
        }
        Self {
            attempts: [1; 4],
            visible: vec![1, 2, 3, 4],
            steps,
        }
    }

    fn poll_both(&mut self) {
        for scope in 1..=2 {
            let items = self
                .visible
                .iter()
                .copied()
                .filter(|&id| mailbox(id) == scope)
                .map(|id| format!("{id}:{}", envelope(id)))
                .collect::<Vec<_>>();
            let batch = if items.is_empty() {
                "none".into()
            } else {
                items.join(",")
            };
            self.steps.push(format!(
                "poll|{scope}|none|8|4096|0|{READY}|poll-accepted|{batch}|none"
            ));
        }
    }

    fn apply(&mut self, action: &Action, coverage: &mut Coverage) {
        match *action {
            Action::Ack(scope, ref ids, loss) => {
                let targeted = |id: &u8| mailbox(*id) == scope && ids.contains(id);
                let effective = self.visible.iter().any(targeted);
                if effective && ids.iter().any(|&id| mailbox(id) != scope) {
                    coverage.mixed_scope += 1;
                }
                let outcome = if loss == Loss::None {
                    "ack-accepted"
                } else {
                    let phase = if loss == Loss::Before {
                        coverage.before_visible += usize::from(effective);
                        "before-commit"
                    } else {
                        coverage.after_visible += usize::from(effective);
                        "after-commit"
                    };
                    self.steps
                        .push(format!("lose-next-ack|{phase}|expect|fault-applied"));
                    "failed|unavailable|never"
                };
                if loss != Loss::Before {
                    self.visible.retain(|id| !targeted(id));
                    for &id in ids.iter().filter(|id| targeted(id)) {
                        self.attempts[usize::from(id - 1)] = 0;
                    }
                }
                let list = ids.iter().map(u8::to_string).collect::<Vec<_>>().join(",");
                self.steps
                    .push(format!("ack|{scope}|{list}|{READY}|{outcome}"));
            }
            Action::Replay(id) => {
                if !self.visible.contains(&id) {
                    self.visible.push(id);
                    coverage.stale_replays += 1;
                }
                self.steps
                    .push(format!("replay-stale|{id}|expect|fault-applied"));
            }
            Action::Retry(id) => {
                let count = &mut self.attempts[usize::from(id - 1)];
                let outcome = if *count == 8 {
                    format!("{REJECTED}|queue-full|never")
                } else {
                    if *count == 0 {
                        coverage.retries_after_ack += 1;
                    } else {
                        *count += 1;
                    }
                    format!("{READY}|deposit-accepted|{id}")
                };
                self.steps.push(format!(
                    "deposit|{}|{}|{outcome}",
                    mailbox(id),
                    envelope(id)
                ));
            }
            Action::Conflict(scope) => {
                coverage.conflicts += 1;
                self.steps.push(format!(
                    "deposit|{scope}|3|{REJECTED}|idempotency-conflict|never"
                ));
            }
        }
        self.poll_both();
    }
}

fn trace(actions: &[Action], coverage: &mut Coverage) -> AdverseTraceV1 {
    let mut model = Model::new();
    model.poll_both();
    for action in actions {
        model.apply(action, coverage);
    }
    for (scope, ids) in [(1, "1,2"), (2, "3,4")] {
        model
            .steps
            .push(format!("ack|{scope}|{ids}|{READY}|ack-accepted"));
    }
    model.visible.clear();
    model.poll_both();

    let mut text = String::from(
        "session-chat.transport.adverse-trace/v1\n\
         profile|local\n\
         wall-start|1700000000\n\
         envelope|1|1|1|32|240\n\
         envelope|2|2|2|32|240\n\
         envelope|3|1|3|32|240\n",
    );
    for (index, step) in model.steps.iter().enumerate() {
        writeln!(text, "step|{}|{step}", index + 1).unwrap();
    }
    AdverseTraceV1::parse(text.as_bytes()).expect("generated trace must be valid")
}

fn exercise(seed: u64, cases: u32, steps: usize) -> Coverage {
    let config = Config {
        cases,
        rng_seed: RngSeed::Fixed(seed),
        rng_algorithm: RngAlgorithm::ChaCha,
        failure_persistence: None,
        max_shrink_iters: 128,
        max_shrink_time: 0,
        fork: false,
        timeout: 0,
        verbose: 0,
        ..Config::default()
    };
    let coverage = RefCell::new(Coverage::default());
    let result =
        TestRunner::new(config).run(&prop::collection::vec(action(), 1..=steps), |actions| {
            let trace = trace(&actions, &mut coverage.borrow_mut());
            run_adverse_trace_twice_v1(&trace, MemoryTraceAdapter::new).map_err(|error| {
                TestCaseError::fail(format!(
                    "step={:?} category={:?}",
                    error.step(),
                    error.category()
                ))
            })?;
            Ok(())
        });
    match result {
        Err(TestError::Fail(reason, actions)) => panic!("seed={seed} {reason} history={actions:?}"),
        Err(TestError::Abort(reason)) => panic!("seed={seed} generation aborted: {reason}"),
        Ok(()) => {}
    }
    let coverage = coverage.into_inner();
    println!("seed={seed} cases={cases} steps={steps} {coverage:?}");
    coverage
}

#[test]
fn generated_histories() {
    let coverage = exercise(0xa11ce, 64, 24);
    assert!(coverage.before_visible > 0 && coverage.after_visible > 0);
    assert!(coverage.mixed_scope > 0 && coverage.stale_replays > 0);
    assert!(coverage.retries_after_ack > 0 && coverage.conflicts > 0);
}

#[test]
#[ignore = "extended exploration for scheduled and explicit runs"]
fn extended_histories() {
    let seed = std::env::var("TRANSPORT_MODEL_SEED")
        .map(|value| value.parse().expect("expected a decimal u64 seed"))
        .unwrap_or(123456);
    exercise(seed, 512, 48);
}

#[test]
fn retry_limit_then_ack_and_retry_without_resurrection() {
    let mut actions = vec![Action::Retry(1); 8];
    actions.push(Action::Ack(1, BTreeSet::from([1, 3]), Loss::None));
    actions.push(Action::Retry(1));
    actions.push(Action::Conflict(1));
    run_adverse_trace_twice_v1(
        &trace(&actions, &mut Coverage::default()),
        MemoryTraceAdapter::new,
    )
    .expect("only live attempts count towards saturation");
}

#[test]
fn detects_reversed_ack_loss() {
    for loss in [Loss::Before, Loss::After] {
        let actions = [Action::Ack(1, BTreeSet::from([1]), loss)];
        let trace = trace(&actions, &mut Coverage::default());
        run_adverse_trace_twice_v1(&trace, MemoryTraceAdapter::new).expect("conforming loss");
        let Err(failure) = run_adverse_trace_twice_v1(&trace, || MemoryTraceAdapter {
            behavior: AdapterBehavior::ReversedAckLoss,
            ..MemoryTraceAdapter::new()
        }) else {
            panic!("missed reversed acknowledgement loss for {loss:?}");
        };
        assert_eq!(failure.category(), RunErrorCategoryV1::UnexpectedEvent);
        assert_eq!(failure.step(), Some(13), "first poll following loss");
    }
}
