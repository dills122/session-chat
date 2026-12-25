#[path = "../../../fuzz/replay.rs"]
mod replay;
#[path = "support/inbox_history.rs"]
mod scenario;

use scenario::Observation::*;

#[test]
fn retry_at_capacity_then_expire_and_reuse_the_slot() {
    let observed = scenario::check(&[3, 1, 3, 0, 2, 6, 0]);
    assert_eq!(
        observed,
        [Stored, Stored, Retry, Conflict, CountFull, Expired, Reused]
    );
}

#[test]
fn fixtures_cover_both_limits_and_exact_deadlines() {
    let seeds = replay::seeds(include_str!("../../../fuzz/seeds/inbox_history.hex"));
    let cases: std::collections::HashSet<_> =
        seeds.iter().flat_map(|s| scenario::check(s)).collect();
    assert_eq!(
        cases,
        [
            Stored, Retry, Conflict, CountFull, BytesFull, Expired, Reused, Tick
        ]
        .into()
    );
}

#[test]
#[should_panic(expected = "retained size")]
fn catches_a_retry_charged_twice() {
    scenario::verify_totals(1, 48, 1, 24);
}

#[test]
#[ignore = "private local discovery corpus"]
fn replay_local_fuzz_corpus() {
    replay::compare(32, scenario::check);
}
