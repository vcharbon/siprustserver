//! The reception figures of RFC 3550 appendix A.3, counted by the tracker
//! over hand-built arrivals and computed here by hand: packets expected
//! and received, the cumulative loss, and the interval since the previous
//! snapshot.

use rtp_wire::rtcp::MAX_CUMULATIVE_LOST;
use rtp_wire::{Reception, Seq, SeqLimits, SeqTracker};

fn tracker(first: u16, then: &[u16]) -> SeqTracker {
    let mut t = SeqTracker::start(Seq::new(first), SeqLimits::default());
    feed(&mut t, then);
    t
}

fn feed(t: &mut SeqTracker, seqs: &[u16]) {
    for seq in seqs {
        t.observe(Seq::new(*seq));
    }
}

/// RFC 3550 appendix A.3: 100 to 105 expected, 102 lost; then 106 to 110,
/// 106 twice, 108 and 109 lost. Each interval's fraction is its lost share
/// in 1/256, rounded down: 256 / 6 and 256 / 5.
#[test]
fn rfc3550_a3_two_intervals() {
    let mut t = tracker(100, &[101, 103, 104, 105]);
    assert_eq!(
        t.snapshot(),
        Reception {
            expected: 6,
            received: 5,
            cumulative_lost: 1,
            expected_interval: 6,
            received_interval: 5,
            fraction_lost: 42,
        }
    );
    feed(&mut t, &[106, 106, 107, 110]);
    assert_eq!(
        t.snapshot(),
        Reception {
            expected: 11,
            received: 9,
            cumulative_lost: 2,
            expected_interval: 5,
            received_interval: 4,
            fraction_lost: 51,
        }
    );
}

/// RFC 3550 appendix A.3: duplicates make the loss negative, and an
/// interval with more received than expected loses no fraction.
#[test]
fn rfc3550_a3_duplicates_make_the_loss_negative() {
    let mut t = tracker(7, &[7, 7, 8, 8]);
    let r = t.snapshot();
    assert_eq!((r.expected, r.received, r.cumulative_lost), (2, 5, -3));
    assert_eq!(r.fraction_lost, 0);
}

/// RFC 3550 appendix A.3: a late packet fills the gap it left: the loss
/// it counted in one interval is given back in the next.
#[test]
fn rfc3550_a3_a_late_packet_counts_in_its_own_interval() {
    let mut t = tracker(0, &[1, 3]);
    let r = t.snapshot();
    assert_eq!((r.cumulative_lost, r.fraction_lost), (1, 64));
    feed(&mut t, &[2]);
    let r = t.snapshot();
    assert_eq!((r.cumulative_lost, r.expected_interval, r.received_interval), (0, 0, 1));
    assert_eq!(r.fraction_lost, 0);
}

/// RFC 3550 appendix A.3: an interval with no packet expected loses no
/// fraction.
#[test]
fn rfc3550_a3_an_empty_interval() {
    let mut t = tracker(500, &[501, 503]);
    t.snapshot();
    let r = t.snapshot();
    assert_eq!((r.expected_interval, r.received_interval, r.fraction_lost), (0, 0, 0));
    assert_eq!(r.cumulative_lost, 1);
}

/// RFC 3550 appendix A.1: a restart resets the counts and the previous
/// snapshot; the first interval after it starts at the restart's packet.
#[test]
fn rfc3550_a1_a_restart_resets_the_reception_counts() {
    let mut t = tracker(1000, &[1001, 1005]);
    assert_eq!(t.snapshot().cumulative_lost, 3);
    feed(&mut t, &[30000, 30001, 30003]);
    assert_eq!(
        t.snapshot(),
        Reception {
            expected: 3,
            received: 2,
            cumulative_lost: 1,
            expected_interval: 3,
            received_interval: 2,
            fraction_lost: 85,
        }
    );
}

/// RFC 3550 appendix A.3: a loss past the 24 signed bits of the report
/// field is clamped to it, not wrapped.
#[test]
fn rfc3550_a3_cumulative_loss_clamped_to_the_field() {
    let mut t = tracker(0, &[]);
    let mut seq = Seq::new(0);
    for _ in 0..3000 {
        seq = seq.advanced_by(2999);
        t.observe(seq);
    }
    let r = t.snapshot();
    assert_eq!(r.expected, 3000 * 2999 + 1);
    assert_eq!(r.received, 3001);
    assert_eq!(r.cumulative_lost, MAX_CUMULATIVE_LOST);
    assert_eq!(r.fraction_lost, 255);
}
