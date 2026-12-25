#[path = "../../../fuzz/replay.rs"]
mod replay;
#[path = "support/join_history.rs"]
mod scenario;

use scenario::Event::*;

#[test]
fn lost_response_and_retry_leave_the_other_delivery_alone() {
    // A loses its commit response. B commits and leases. A retries while
    // leased. B finishes first. The successful report on A is repeatable.
    assert_eq!(
        scenario::check(&[6, 0x10, 0x17, 7, 0, 0x19, 9, 9]),
        [
            LostResponse,
            Committed,
            Leased,
            Leased,
            BothLive,
            Retried,
            Delivered,
            Delivered,
            Repeated
        ]
    );
}

#[test]
fn replaced_worker_cannot_complete_or_release_the_new_lease() {
    assert_eq!(
        scenario::check(&[0, 7, 12, 7, 10, 11, 9]),
        [Committed, Leased, Replaced, Stale, Stale, Delivered]
    );
}

#[test]
fn exhausted_delivery_and_expiry_never_repeat_the_join() {
    assert_eq!(
        scenario::check(&[0, 7, 8, 7, 8, 7, 13, 13, 7, 0]),
        [
            Committed, Leased, Failed, Leased, Exhausted, Exhausted, Expired, Retried
        ]
    );
}

#[test]
fn fixtures_cover_each_staging_fault_and_delivery_outcome() {
    use std::collections::HashSet;
    let seeds = replay::seeds(include_str!("../../../fuzz/seeds/join_history.hex"));
    let outcomes: HashSet<_> = seeds
        .iter()
        .flat_map(|seed| scenario::check(seed))
        .collect();
    let mut expected = HashSet::from([
        Committed,
        LostResponse,
        Retried,
        Leased,
        Replaced,
        BothLive,
        Unavailable,
        Failed,
        Exhausted,
        Delivered,
        Repeated,
        Stale,
        Expired,
    ]);
    expected.extend((1..=5).map(RolledBack));
    assert_eq!(outcomes, expected);
}

#[test]
#[should_panic(expected = "pending work")]
fn catches_retry_that_requeues_a_delivered_welcome() {
    scenario::verify_pending(&[[1; 16], [2; 16]], &[false, true]);
}

#[test]
fn deadlines_are_per_join_and_do_not_reset_on_retry() {
    // Commit both at 100, then advance to A's deadline of 106. B still
    // has time for a delivery. Its report remains repeatable after 109.
    assert_eq!(
        scenario::check(&[0, 0x10, 13, 13, 0, 7, 0x17, 0x19, 13, 0x19]),
        [
            Committed, Committed, Retried, Expired, Leased, Delivered, Repeated
        ],
    );
}

#[test]
#[should_panic(expected = "delivery material")]
fn catches_welcome_from_a_different_join() {
    scenario::verify_material((&[1], &[2], 106), (&[3], &[2], 106));
}

#[test]
#[ignore = "private local discovery corpus"]
fn replay_local_fuzz_corpus() {
    replay::compare(32, scenario::check);
}

#[test]
fn ordered_pairs_respect_order_and_never_bridge_histories() {
    use std::collections::HashSet;
    let mut pairs = HashSet::new();
    for history in [
        vec![LostResponse, Retried, Leased],
        vec![],
        vec![Delivered],
        vec![Failed, Leased],
    ] {
        pairs.extend(replay::adjacent(&history));
    }
    assert_eq!(
        pairs,
        HashSet::from([(LostResponse, Retried), (Retried, Leased), (Failed, Leased)])
    );
}

#[test]
fn seeds_retain_control_only_interleavings() {
    let seeds = replay::seeds(include_str!("../../../fuzz/seeds/join_history.hex"));
    let mut pairs = std::collections::HashSet::new();
    for history in seeds {
        pairs.extend(replay::adjacent(&scenario::check(&history)));
    }
    for pair in [
        (LostResponse, RolledBack(5)),
        (RolledBack(5), RolledBack(4)),
        (RolledBack(4), RolledBack(2)),
        (RolledBack(1), Expired),
        (Committed, Stale),
        (Failed, Unavailable),
        (Committed, Exhausted),
    ] {
        assert!(pairs.contains(&pair), "missing observation pair {pair:?}");
    }
}
