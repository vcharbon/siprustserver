//! Rule 1 (RFC 3550 §5.1, appendix A.1): sequence numbers advance by one.
//! A gap gates a test unless the trace records the missing numbers lost or
//! refused on a hop before; loss, reordering and copies are notes on a
//! capture; a jump gates both.

use std::time::Duration;

use rtp_player_core::{RtpStep, Script, Stream, StreamConfig};
use rtp_rules::{Fitness, Kind, Level};
use rtp_trace::Fate;

use crate::records::{asserted, hand, kinds, only, played, screened, talk, Rtp, Sent, ALICE, BOB};

const RELAY: &str = "203.0.113.1:30002";
const RELAY_IN: &str = "203.0.113.1:30000";

#[test]
fn a_played_clip_advances_its_sequence_by_one() {
    let report = asserted(played(Script::say(vec![0; 8000]), crate::records::ms(0), ALICE, BOB));
    assert_eq!(kinds(&report), []);
}

#[test]
fn a_number_the_sender_skipped_is_a_gap_that_fails_a_test() {
    let mut sent = talk(0x1111, 6, 0);
    sent.remove(3);
    let report = asserted(sent);
    let gap = only(&report);
    assert_eq!((gap.kind, gap.level), (Kind::SequenceGap, Level::Gate));
    assert_eq!(gap.fact, "sequence 1004 after 1002");
    assert_eq!((gap.stamp, gap.at_ms), (6, 80), "at the packet after the gap");
}

#[test]
fn the_same_gap_in_a_capture_is_a_note() {
    let mut sent = talk(0x1111, 6, 0);
    sent.remove(3);
    let report = screened(sent);
    assert_eq!(only(&report).level, Level::Advisory);
    assert_eq!(report.screen()[0].fitness, Fitness::FitWithNotes);
}

/// The relay's outgoing flow misses what the incoming hop lost: the loss
/// is counted, it fails nothing.
#[test]
fn a_gap_on_a_later_hop_of_numbers_recorded_lost_is_a_loss() {
    let mut sent = talk(0x1111, 6, 0);
    for s in &mut sent {
        s.to = crate::records::addr(RELAY_IN);
    }
    sent[3].fate = Fate::Lost;
    let mut forwarded: Vec<_> = (0..6u16)
        .filter(|k| *k != 3)
        .map(|k| hand(20 * u64::from(k) + 100, RELAY, BOB, Rtp::pcmu(0x1111, k), 0xd5))
        .collect();
    sent.append(&mut forwarded);
    let report = asserted(sent);
    let loss = only(&report);
    assert_eq!((loss.kind, loss.level), (Kind::SequenceLoss, Level::Advisory));
    assert_eq!(loss.from, crate::records::addr(RELAY));
    assert_eq!(report.failing().count(), 0);
}

/// Sent 1000, 1001, 1003, 1002, 1004 a packet time apart: the skip, the
/// late number, and the two timestamp steps off their send intervals.
/// Numbers 65535 and 0 lost on the hop in: the gap across the wrap is
/// explained; a gap of one more number, never sent, is not.
#[test]
fn a_loss_across_the_sequence_wrap_is_explained_number_by_number() {
    let numbered = |k: u16, at: u64, from: &str, to: &str| {
        let seq = 65533u16.wrapping_add(k);
        let fields = Rtp { seq, ..Rtp::pcmu(0x1111, k) };
        hand(at + 20 * u64::from(k), from, to, fields, 0xd5)
    };
    let mut sent: Vec<_> = (0..5u16).map(|k| numbered(k, 0, ALICE, RELAY_IN)).collect();
    sent[2].fate = Fate::Lost;
    sent[3].fate = Fate::Lost;
    let forwarded = [0u16, 1, 4].map(|k| numbered(k, 100, RELAY, BOB));
    sent.extend(forwarded);
    assert_eq!(kinds(&asserted(sent.clone())), [(Kind::SequenceLoss, 1)]);

    sent[3].fate = Fate::InFlight;
    let report = asserted(sent);
    assert_eq!(kinds(&report), [(Kind::SequenceGap, 1)]);
    assert_eq!(only(&report).fact, "sequence 1 after 65534");
}

/// Sent 1000, 1001, 1003, 1002, 1004 a packet time apart: the skip, the
/// late number, and the two timestamp steps off their send intervals.
#[test]
fn a_number_sent_late_is_a_gap_then_a_reordering() {
    let mut sent = talk(0x1111, 5, 0);
    sent.swap(2, 3);
    sent[2].at_ms = 40;
    sent[3].at_ms = 60;
    let report = asserted(sent);
    assert_eq!(
        kinds(&report),
        [(Kind::SequenceGap, 1), (Kind::TimestampStep, 2), (Kind::SequenceReordered, 1)]
    );
    assert_eq!(report.findings()[2].fact, "sequence 1002 after 1003");
}

#[test]
fn the_highest_number_sent_again_is_a_duplicate() {
    let mut sent = talk(0x1111, 4, 0);
    let mut copy = sent[1].clone();
    copy.at_ms = 21;
    sent.insert(2, copy);
    let report = asserted(sent);
    assert_eq!(kinds(&report), [(Kind::SequenceDuplicate, 1)]);
    assert_eq!(only(&report).fact, "sequence 1001 again");
}

#[test]
fn a_number_far_from_the_highest_under_the_same_ssrc_is_a_jump_in_both_uses() {
    let mut sent = talk(0x1111, 3, 0);
    let mut far = Rtp::pcmu(0x1111, 3);
    far.seq = 9000;
    sent.push(hand(60, ALICE, BOB, far, 0xd5));
    for report in [asserted(sent.clone()), screened(sent)] {
        let jump = only(&report);
        assert_eq!((jump.kind, jump.level), (Kind::SequenceJump, Level::Gate));
        assert_eq!(jump.fact, "sequence 9000 after 1002");
    }
}

#[test]
fn gaps_of_one_flow_are_one_finding_counted() {
    let sent: Vec<_> = talk(0x1111, 40, 0).into_iter().step_by(2).collect();
    let report = asserted(sent);
    assert_eq!(kinds(&report), [(Kind::SequenceGap, 19)]);
}

/// A jump of 5000 numbers under one SSRC: the screened stream is unfit.
#[test]
fn a_capture_with_a_gating_finding_is_unfit() {
    let mut sent = talk(0x5555, 5, 0);
    sent.push(hand(100, ALICE, BOB, Rtp { seq: 6005, ..Rtp::pcmu(0x5555, 5) }, 0xd5));
    let report = screened(sent);
    let screen = report.screen();
    assert_eq!(screen.len(), 1);
    assert_eq!((screen[0].fitness, screen[0].packets), (Fitness::Unfit, 6));
    assert_eq!(screen[0].counts.get(&Kind::SequenceJump), Some(&1));
}

/// A PCMU stream of 20 packets due 20 ms apart, the 7 due from 100 ms to
/// 220 ms withheld (a sending direction its session closed, RFC 3264 §5.1):
/// the sequence goes on from the last packet sent, the timestamp follows
/// the time, the first packet after carries the marker, and no rule finds
/// anything.
#[test]
fn a_stream_that_withheld_through_a_closed_direction_breaks_no_rule() {
    let config = StreamConfig::default();
    let mut stream = Stream::new(config, crate::records::SEED, Duration::ZERO).unwrap();
    let play = stream.play(Script::say(vec![0; 160 * 20]), Duration::ZERO);
    let mut sent = Vec::new();
    for at_ms in (0..20u64).map(|n| n * 20) {
        stream.withhold((100..240).contains(&at_ms));
        if let RtpStep::Send(packet) = stream.next_rtp(Duration::from_millis(at_ms), play) {
            let (from, to) = (crate::records::addr(ALICE), crate::records::addr(BOB));
            sent.push(Sent { at_ms, from, to, bytes: packet.bytes, fate: Fate::InFlight });
        }
    }
    assert_eq!(sent.len(), 13, "7 of the 20 withheld");
    assert_eq!(kinds(&asserted(sent)), []);
}
