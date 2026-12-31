use super::*;

/// The sample at which each packet stands of a source whose packets are
/// `taken`: (ms it arrived at, sequence number, timestamp in ms), 20 ms each.
fn placed(taken: &[(i64, u16, u32)]) -> Vec<i64> {
    let (at, seq, ms) = taken[0];
    let mut source = Source::from(at * PER_MS, (seq, ms.wrapping_mul(8)));
    taken
        .iter()
        .map(|&(at, seq, ms)| source.takes(at * PER_MS, (seq, ms.wrapping_mul(8)), 160) / PER_MS)
        .collect()
}

#[test]
fn a_packet_early_late_or_out_of_order_stands_where_its_timestamp_puts_it() {
    assert_eq!(placed(&[(50, 0, 0), (65, 1, 20), (140, 3, 60), (145, 2, 40)]), [50, 70, 110, 90]);
    let wraps = [(50, u16::MAX, u32::MAX / 8 - 19), (70, 0, 0)];
    assert_eq!(placed(&wraps), [50, 70], "numbers that wrap count on (RFC 3550 section 5.1)");
}

#[test]
fn a_source_whose_timestamps_jump_goes_on_where_it_arrived() {
    assert_eq!(placed(&[(0, 0, 0), (20, 1, 90_020), (40, 2, 90_040)]), [0, 20, 40]);
    assert_eq!(placed(&[(0, 0, 5000), (20, 1, 0), (40, 2, 20)]), [0, 20, 40]);
}

#[test]
fn what_a_stall_kept_back_is_heard_whole_after_it() {
    let kept_back = (1..=16u16).map(|n| (320, n, 20 * u32::from(n)));
    let after = [(340, 17, 340), (360, 18, 360)];
    let taken: Vec<_> = [(0, 0, 0)].into_iter().chain(kept_back).chain(after).collect();
    let end_to_end: Vec<i64> = [0].into_iter().chain((0..18).map(|n| 320 + 20 * n)).collect();
    assert_eq!(placed(&taken), end_to_end);
}
