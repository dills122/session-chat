#[path = "../../../fuzz/replay.rs"]
mod replay;
#[path = "support/envelope_encoding.rs"]
mod scenario;

#[test]
fn exercises_all_time_and_payload_widths() {
    let seeds = replay::seeds(include_str!("../../../fuzz/seeds/envelope_encoding.hex"));
    let cases: std::collections::HashSet<_> =
        seeds.iter().flat_map(|s| scenario::check(s)).collect();
    for time in [1, 2, 3, 5, 9] {
        for size in 1..=3 {
            assert!(
                cases.contains(&(time, size)),
                "missing time={time} size={size}"
            );
        }
    }
    assert_eq!(scenario::check(&[]), [(1, 1)]);
}

#[test]
#[should_panic(expected = "wrong expiration encoding")]
fn catches_a_timestamp_written_in_the_wrong_byte_order() {
    scenario::verify_uint(&[0x19, 0, 1], 256);
}

#[test]
#[ignore = "private local discovery corpus"]
fn replay_local_fuzz_corpus() {
    replay::compare(64, scenario::check);
}
