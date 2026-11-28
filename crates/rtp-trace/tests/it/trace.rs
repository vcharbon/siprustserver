//! A trace orders its records by stamp, answers a flow with that flow's
//! records alone, RTCP by its sender's SSRC among them, and the packets
//! sent within a window around an instant.

use rtp_trace::{Fate, Flow, MediaTrace};
use rtp_wire::Ssrc;

use crate::packets::{addr, pcmu, record, sender_report_and_cname, ALICE, BOB, RELAY};

fn flow(from: &str, to: &str, ssrc: u32) -> Flow {
    Flow { from: addr(from), to: addr(to), ssrc: Ssrc::new(ssrc) }
}

#[test]
fn the_records_are_in_stamp_order_whatever_order_they_came_in() {
    let trace = MediaTrace::new(vec![
        pcmu(30, 40, ALICE, RELAY, 1, 2),
        pcmu(10, 20, ALICE, RELAY, 1, 0),
        pcmu(20, 30, ALICE, RELAY, 1, 1),
    ]);
    let stamps: Vec<u64> = trace.records().iter().map(|r| r.stamp).collect();
    assert_eq!(stamps, [10, 20, 30]);
}

#[test]
fn a_flow_answers_its_own_records_and_no_other() {
    let rtcp = record(5, 5, ALICE, RELAY, &sender_report_and_cname(1), Fate::InFlight);
    let trace = MediaTrace::new(vec![
        pcmu(1, 0, ALICE, RELAY, 1, 0),
        pcmu(2, 0, RELAY, BOB, 1, 0),
        pcmu(3, 20, ALICE, RELAY, 2, 0),
        pcmu(4, 20, ALICE, RELAY, 1, 1),
        rtcp,
    ]);
    let stamps = |f: Flow| trace.flow(&f).map(|r| r.stamp).collect::<Vec<_>>();
    assert_eq!(stamps(flow(ALICE, RELAY, 1)), [1, 4, 5]);
    assert_eq!(stamps(flow(ALICE, RELAY, 2)), [3]);
    assert_eq!(stamps(flow(RELAY, BOB, 1)), [2]);
    assert_eq!(stamps(flow(BOB, RELAY, 1)), Vec::<u64>::new());
    assert_eq!(
        trace.flows().copied().collect::<Vec<_>>(),
        [flow(ALICE, RELAY, 1), flow(ALICE, RELAY, 2), flow(RELAY, BOB, 1)]
    );
}

#[test]
fn an_rtcp_packet_with_no_sender_is_in_the_trace_and_in_no_flow() {
    let sdes_of_no_chunk = [0x80, 202, 0x00, 0x00];
    let trace = MediaTrace::new(vec![record(1, 0, ALICE, RELAY, &sdes_of_no_chunk, Fate::Lost)]);
    assert_eq!(trace.records().len(), 1);
    assert_eq!(trace.flows().count(), 0);
}

#[test]
fn around_an_instant_are_the_packets_sent_in_the_window_both_ends_included() {
    let trace = MediaTrace::new(
        (0..10u16).map(|n| pcmu(u64::from(n), 20 * u64::from(n), ALICE, RELAY, 1, n)).collect(),
    );
    let seqs = |at, before, after| {
        trace.around(at, before, after).map(|r| r.seen.rtp().unwrap().seq.get()).collect::<Vec<_>>()
    };
    assert_eq!(seqs(100, 40, 20), [3, 4, 5, 6]);
    assert_eq!(seqs(10, 100, 9), [0]);
    assert_eq!(seqs(500, 10, 10), Vec::<u16>::new());
}
