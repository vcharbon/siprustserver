//! Rule 11 (this project's): through an element that does not touch RTP,
//! every packet out equals a packet in (SSRC, sequence, timestamp, payload
//! type, marker, payload length and hash) within the delay bound; nothing
//! is invented; what the element did not forward is counted per hop in, by
//! cause where the trace shows it.

use std::net::SocketAddr;

use rtp_rules::{check, Elements, Forwarding, Kind, Level, Options, Report, Tolerance};
use rtp_trace::{Fate, MediaTrace};

use crate::records::{addr, formats, hand, kinds, only, records, Rtp, Sent, ALICE, BOB};

const SIDE_A: &str = "203.0.113.1:30000";
const SIDE_B: &str = "203.0.113.1:30002";
const HOP_MS: u64 = 100;

/// Alice's packets `0..n` to side A, each delivered a hop later.
fn to_relay(n: u16) -> Vec<Sent> {
    (0..n)
        .map(|k| {
            let mut s = hand(20 * u64::from(k), ALICE, SIDE_A, Rtp::pcmu(0x1111, k), 0xd5);
            s.fate = Fate::Delivered { stamp: 0, at_ms: s.at_ms + HOP_MS };
            s
        })
        .collect()
}

/// The relay's copy of each of `sent` toward bob from side B, `held_ms`
/// after it reached the relay.
fn forwarded(sent: &[Sent], held_ms: u64) -> Vec<Sent> {
    sent.iter()
        .filter_map(|s| match s.fate {
            Fate::Delivered { at_ms, .. } => Some(Sent {
                at_ms: at_ms + held_ms,
                from: addr(SIDE_B),
                to: addr(BOB),
                bytes: s.bytes.clone(),
                fate: Fate::InFlight,
            }),
            _ => None,
        })
        .collect()
}

fn through(sent: Vec<Sent>, tolerance: Tolerance) -> Report {
    let elements = Elements::none().with_pair(addr(SIDE_A), addr(SIDE_B), 0);
    let options = Options { formats: formats(), elements, tolerance, ..Options::assert_exact() };
    check(&MediaTrace::new(records(sent)), options)
}

fn hop_in(report: &Report) -> Forwarding {
    match report.forwarding() {
        [(hop, counts)] => {
            assert_eq!(*hop, (addr(ALICE), addr(SIDE_A)));
            *counts
        }
        other => panic!("one hop in: {other:?}"),
    }
}

#[test]
fn every_packet_out_equal_to_one_in_at_its_arrival_trips_no_rule() {
    let sent = to_relay(10);
    let out = forwarded(&sent, 0);
    let report = through([sent, out].concat(), Tolerance::EXACT);
    assert_eq!(kinds(&report), []);
    let counts = Forwarding { sent: 10, forwarded: 10, ..Forwarding::default() };
    assert_eq!(hop_in(&report), counts);
}

/// The hop in loses packet 3: the loss is counted on that hop, the gap out
/// of the relay is explained, nothing is invented.
#[test]
fn a_lossy_hop_in_counts_the_loss_and_invents_nothing() {
    let mut sent = to_relay(10);
    sent[3].fate = Fate::Lost;
    let out = forwarded(&sent, 0);
    let report = through([sent, out].concat(), Tolerance::EXACT);
    assert_eq!(kinds(&report), [(Kind::SequenceLoss, 1)]);
    assert_eq!(report.failing().count(), 0);
    let counts = Forwarding { sent: 10, lost: 1, forwarded: 9, ..Forwarding::default() };
    assert_eq!(hop_in(&report), counts);
}

#[test]
fn a_packet_out_equal_to_none_in_is_invented() {
    let sent = to_relay(5);
    let mut out = forwarded(&sent, 0);
    out.push(hand(200, SIDE_B, BOB, Rtp::pcmu(0x1111, 5), 0xd5));
    let report = through([sent, out].concat(), Tolerance::EXACT);
    let invented = only(&report);
    assert_eq!((invented.kind, invented.level), (Kind::PassThroughInvented, Level::Gate));
    assert_eq!(invented.fact, "left 203.0.113.1:30002, equal to no packet that reached it");
}

/// The packet in the relay altered never left it as it came.
#[test]
fn a_packet_out_numbered_as_one_in_but_unlike_it_is_altered() {
    let sent = to_relay(5);
    let mut out = forwarded(&sent, 0);
    out[2] = hand(out[2].at_ms, SIDE_B, BOB, Rtp::pcmu(0x1111, 2), 0x55);
    let report = through([sent, out].concat(), Tolerance::EXACT);
    assert_eq!(kinds(&report), [(Kind::PassThroughDropped, 1), (Kind::PassThroughAltered, 1)]);
    assert_eq!(
        report.findings()[1].fact,
        "sequence 1002 of SSRC 0x00001111 left 203.0.113.1:30002 unlike it came in"
    );
}

/// Held 4 ms: past the paused clock's bound, within a capture's.
#[test]
fn a_packet_held_past_the_delay_bound_is_late() {
    let sent = to_relay(5);
    let out = forwarded(&sent, 4);
    let all = [sent, out].concat();
    let report = through(all.clone(), Tolerance::EXACT);
    let late = only(&report);
    assert_eq!((late.kind, late.count), (Kind::PassThroughLate, 5));
    assert_eq!(late.fact, "left the element 4 ms after it reached it, past 0 ms");
    assert_eq!(kinds(&through(all, Tolerance::CAPTURE)), []);
}

/// With no signalling known, nothing entitles the packet to be forwarded:
/// the element may have kept it by its own rules, a note.
#[test]
fn a_packet_the_element_kept_is_counted_not_forwarded() {
    let sent = to_relay(6);
    let mut out = forwarded(&sent, 0);
    out.remove(5);
    let report = through([sent, out].concat(), Tolerance::EXACT);
    let kept = only(&report);
    assert_eq!((kept.kind, kept.level), (Kind::PassThroughDropped, Level::Advisory));
    assert_eq!(kept.from, addr(ALICE));
    let counts = Forwarding { sent: 6, forwarded: 5, not_forwarded: 1, ..Forwarding::default() };
    assert_eq!(hop_in(&report), counts);
}

/// Alice skips sequence 3: the gap is her hop in's; the relay's faithful
/// copy of packet 4 repeats none of it.
#[test]
fn a_faithful_copy_repeats_no_finding_of_its_hop_in() {
    let mut sent = to_relay(10);
    sent.remove(3);
    let out = forwarded(&sent, 0);
    let report = through([sent, out].concat(), Tolerance::EXACT);
    let found: Vec<(Kind, SocketAddr)> =
        report.findings().iter().map(|f| (f.kind, f.from)).collect();
    assert_eq!(found, [(Kind::SequenceGap, addr(ALICE))]);
}

/// The relay keeps packet 3: the gap out of it is on its copies alone.
#[test]
fn a_finding_on_a_copy_alone_stands_on_the_element() {
    let sent = to_relay(10);
    let mut out = forwarded(&sent, 0);
    out.remove(3);
    let report = through([sent, out].concat(), Tolerance::EXACT);
    let failing: Vec<(Kind, SocketAddr)> = report.failing().map(|f| (f.kind, f.from)).collect();
    assert_eq!(failing, [(Kind::SequenceGap, addr(SIDE_B))]);
}
