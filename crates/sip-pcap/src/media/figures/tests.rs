use rtp_trace::RtpFields;
use rtp_wire::{PayloadType, Seq, Ssrc, Timestamp};

use super::{intervals, sequence, timestamp_step};

fn rtp(seq: u16, timestamp: u32, pt: u8) -> RtpFields {
    RtpFields {
        payload_type: PayloadType::new(pt).unwrap(),
        marker: false,
        seq: Seq::new(seq),
        timestamp: Timestamp::new(timestamp),
        ssrc: Ssrc::new(1),
        payload_len: 160,
        padding: 0,
    }
}

#[test]
fn the_intervals_figures_are_nearest_rank() {
    let figures = intervals((1..=100).rev().collect()).unwrap();
    assert_eq!(
        (figures.p10, figures.p50, figures.p90, figures.p99, figures.max),
        (10, 50, 90, 99, 100)
    );
    let one = intervals(vec![20]).unwrap();
    assert_eq!((one.p10, one.p99, one.max), (20, 20, 20));
    assert!(intervals(Vec::new()).is_none());
}

#[test]
fn the_numbering_counts_loss_and_reordering_across_a_wrap() {
    let packets: Vec<RtpFields> =
        [65_533, 65_534, 0, 65_535, 2, 3].iter().map(|s| rtp(*s, 0, 8)).collect();
    let refs: Vec<&RtpFields> = packets.iter().collect();
    let figures = sequence(&refs);
    assert_eq!((figures.lost, figures.reordered), (1, 1), "65535 late, 1 never seen");
}

/// A numbering that jumps past RFC 3550 appendix A.1's dropout limit and
/// goes on from there restarted: no packet of it is lost, and a loss in
/// each numbering still counts.
#[test]
fn a_jump_in_the_numbering_is_a_restart_and_no_loss() {
    let packets: Vec<RtpFields> =
        [1, 2, 3, 5, 10_005, 10_006, 10_008].iter().map(|s| rtp(*s, 0, 8)).collect();
    let refs: Vec<&RtpFields> = packets.iter().collect();
    let figures = sequence(&refs);
    assert_eq!((figures.lost, figures.reordered), (2, 0), "4 and 10 007 never seen");
}

#[test]
fn the_timestamp_step_is_the_commonest_of_the_first_payload_type() {
    let packets = [rtp(1, 0, 8), rtp(2, 160, 8), rtp(3, 320, 8), rtp(4, 320, 101), rtp(5, 800, 8)];
    let refs: Vec<&RtpFields> = packets.iter().collect();
    assert_eq!(timestamp_step(&refs, PayloadType::new(8).unwrap()), Some(160));
    assert_eq!(timestamp_step(&refs[..1], PayloadType::new(8).unwrap()), None);
}
