//! The interarrival jitter of RFC 3550 appendix A.8, by hand.

use std::time::Duration;

use rtp_wire::{Jitter, Timestamp};

/// `jitter` after packets of one `step` of the clock each from `first`, read
/// at each of `read_ms`.
fn heard(mut jitter: Jitter, (first, step): (u32, u32), read_ms: &[u64]) -> Jitter {
    for (n, ms) in (0..).zip(read_ms) {
        let timestamp = Timestamp::new(first).advanced_by(step * n);
        assert_eq!(jitter.observe(Duration::from_millis(*ms), timestamp), n > 0, "packet {n}");
    }
    jitter
}

/// Packets read at 0, 20, 50 and 60 ms and not at 0, 20, 40 and 60: 10 ms late
/// once, 160 ticks at 16 kHz, moves the estimate by 160/16 to 10, then by
/// (160 - 10)/16 to 19.375.
#[test]
fn a_packet_late_moves_the_estimate_in_ticks_of_the_clock_given() {
    let jitter = heard(Jitter::on_clock(16_000), (0, 320), &[0, 20, 50, 60]);
    assert_eq!((jitter.ticks(), jitter.sixteenths()), (19, 310));
}

/// A day into the relay's clock, the timestamps wrapping on the way: packets on
/// time are on time, at a rate that divides no millisecond.
#[test]
fn neither_a_timestamp_s_wrap_nor_a_late_origin_is_jitter() {
    let day = 86_400_000;
    let read = [day, day + 20, day + 40, day + 60];
    assert_eq!(heard(Jitter::on_clock(11_025), (u32::MAX - 300, 220), &read).ticks(), 0);
}

/// A second later and on a timestamp of its own, the packet after a resume moves
/// nothing, and the estimate goes on from where it stood.
#[test]
fn a_resume_keeps_the_estimate_and_forgets_the_transit() {
    let mut jitter = heard(Jitter::on_clock(8_000), (0, 160), &[0, 20, 50]);
    let stood = jitter.sixteenths();
    jitter.resume();
    assert!(!jitter.observe(Duration::from_secs(1), Timestamp::new(77)));
    assert_eq!((jitter.sixteenths(), stood), (80, 80));
    assert!(jitter.observe(Duration::from_millis(1_020), Timestamp::new(237)));
    assert_eq!(jitter.sixteenths(), 75, "a packet on time decays it by a sixteenth");
}

/// The step a packet would make is told before it is taken, and moves nothing.
#[test]
fn a_step_is_told_either_way_and_taken_by_none() {
    let mut jitter = Jitter::on_clock(8_000);
    assert_eq!(jitter.step(Duration::ZERO, Timestamp::new(0)), None);
    jitter.observe(Duration::ZERO, Timestamp::new(0));
    let late = jitter.step(Duration::from_millis(30), Timestamp::new(160));
    let early = jitter.step(Duration::from_millis(10), Timestamp::new(160));
    assert_eq!((late, early, jitter.sixteenths()), (Some(80), Some(80), 0));
}

/// 10 ms late from the third packet on, one change of transit: the estimate of 80
/// sixteenths loses 5, then 5 again, a sixteenth of 75 rounding up.
#[test]
fn the_decay_rounds_to_the_nearest_sixteenth() {
    let jitter = heard(Jitter::on_clock(8_000), (0, 160), &[0, 20, 50, 70, 90]);
    assert_eq!(jitter.sixteenths(), 70);
}

/// The reader's clock passing a whole second between two packets on time.
#[test]
fn a_second_s_turn_is_not_jitter() {
    let jitter = heard(Jitter::on_clock(8_000), (0, 160), &[980, 1_000, 1_020]);
    assert_eq!(jitter.sixteenths(), 0);
}
