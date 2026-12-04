use super::*;

use media_harness::player::Codec;
use rtp_trace::{Fate, Seen};
use rtp_wire::{PayloadType, RtpHeader, Seq, Ssrc, Timestamp};

use crate::media::fold::Stated;
use crate::media::plan::{LegPlan, Played};
use crate::media::voice::Voice;

const ALICE: &str = "127.0.0.2:40000";
const BOB: &str = "127.0.0.3:40002";
const RELAY_A: &str = "127.0.0.1:30000";
const RELAY_B: &str = "127.0.0.1:30002";

fn addr(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

/// The PCMU packet `seq` of source `ssrc`.
fn rtp(ssrc: u32, seq: u16) -> Seen {
    let header = RtpHeader {
        marker: seq == 0,
        payload_type: PayloadType::new(0).unwrap(),
        seq: Seq::new(seq),
        timestamp: Timestamp::new(160 * u32::from(seq)),
        ssrc: Ssrc::new(ssrc),
        csrcs: &[],
        extension: None,
        padding: 0,
    };
    let mut buf = [0u8; 256];
    let len = header.write(&[0xd5; 160], &mut buf).unwrap();
    Seen::of(&buf[..len])
}

/// A trace of `records`: (from, to, ssrc, seq, at_ms), stamped in order.
pub(crate) fn trace(records: &[(&str, &str, u32, u16, u64)]) -> MediaTrace {
    let records = records
        .iter()
        .zip(1u64..)
        .map(|(&(from, to, ssrc, seq, at_ms), stamp)| MediaRecord {
            stamp,
            at_ms,
            from: addr(from),
            to: addr(to),
            seen: rtp(ssrc, seq),
            fate: Fate::InFlight,
        })
        .collect();
    MediaTrace::new(records)
}

/// The alice-calls-bob fixture with a stream each way: one call, legs A
/// and B.
pub(crate) fn document() -> PivotV3 {
    PivotV3::from_json(include_str!(
        "../../tests/fixtures/cells/alice-calls-bob-with-media/scenario.json"
    ))
    .unwrap()
}

/// Alice's leg, playing stream 0 at 20 ms, and Bob's, which only listens
/// and whose dialog ended at `bob_ended_ms`.
pub(crate) fn runs(bob_ended_ms: u64) -> Vec<LegRun> {
    let played = |stream| Played { index: 0, stream, codec: Codec::Pcmu, ptime_ms: 20 };
    let stream = document().media.unwrap().streams.remove(0);
    let plan = |leg: &str, plays| LegPlan {
        leg: leg.into(),
        plays,
        unplayed: Vec::new(),
        reference: Default::default(),
    };
    let stated = |rtp: &str| vec![Stated { rtp: addr(rtp), rtcp: None, at_ms: 0 }];
    vec![
        LegRun {
            plan: plan("A", vec![played(stream)]),
            voice: Voice::Synthetic,
            local: addr(ALICE),
            stated: stated(RELAY_A),
            starts: vec![Start::Played {
                index: 0,
                due_ms: 0,
                waited_ms: 0,
                replaced: None,
                ssrc: Some(0xA),
                withheld: 0,
            }],
            ended_ms: 10_000,
            tape: Default::default(),
        },
        LegRun {
            plan: plan("B", Vec::new()),
            voice: Voice::Synthetic,
            local: addr(BOB),
            stated: stated(RELAY_B),
            starts: Vec::new(),
            ended_ms: bob_ended_ms,
            tape: Default::default(),
        },
    ]
}

/// Alice's `packets` packets, and the relay's copies to Bob of those
/// `heard`.
pub(crate) fn sent_and_relayed(
    packets: u16,
    heard: &[u16],
) -> Vec<(&'static str, &'static str, u32, u16, u64)> {
    let sent = (0..packets).map(|seq| (ALICE, RELAY_A, 0xA, seq, u64::from(seq) * 20));
    let relayed = heard.iter().map(|&seq| (RELAY_B, BOB, 0xA, seq, u64::from(seq) * 20 + 1));
    sent.chain(relayed).collect()
}

fn figures_of(trace: &MediaTrace, runs: &[LegRun]) -> Figures {
    figures(trace, runs, &peers(&document()), ListenerQuality::DEFAULT)
}

#[test]
fn the_cut_is_what_was_sent_before_the_first_heard_and_the_loss_what_went_missing_after() {
    let trace = trace(&sent_and_relayed(10, &[2, 3, 4, 6, 7, 8, 9]));
    let figures = figures_of(&trace, &runs(10_000));
    let [s] = figures.streams.as_slice() else { panic!("one stream: {figures:?}") };
    assert_eq!((s.stream, s.from_leg.as_str(), s.to_leg.as_deref()), (0, "A", Some("B")));
    assert_eq!((s.sent, s.counted, s.heard), (10, 10, 7));
    assert_eq!((s.cut_ms, s.cut, s.lost_ms, s.lost), (40, Band::Normal, 20, Band::Normal));
    let bob = &figures.legs[1];
    assert_eq!((bob.sent, bob.heard, bob.heard_streams, bob.heard_foreign), (0, 7, 1, 0));
    assert_eq!(bob.stated, [addr(RELAY_B)]);
}

#[test]
fn what_was_sent_after_the_listener_s_dialog_ended_is_not_counted() {
    let trace = trace(&sent_and_relayed(10, &[2, 3, 4]));
    let figures = figures_of(&trace, &runs(100));
    let s = &figures.streams[0];
    assert_eq!((s.counted, s.heard, s.cut_ms, s.lost_ms), (6, 3, 40, 20), "sent up to 100 ms");
}

#[test]
fn a_stream_no_endpoint_heard_is_cut_whole_and_a_foreign_source_is_the_system_s_own() {
    let mut records = sent_and_relayed(10, &[]);
    records.push((RELAY_B, BOB, 0xF, 0, 50));
    let figures = figures_of(&trace(&records), &runs(10_000));
    let s = &figures.streams[0];
    assert_eq!((s.to_leg.as_deref(), s.heard, s.cut_ms), (None, 0, 200));
    assert!(s.listened, "leg B, of its call, has an endpoint");
    assert_eq!(figures.legs[1].heard_foreign, 1);
}

#[test]
fn a_stream_its_listener_heard_none_of_is_never_normal_and_fails_past_500_ms_owed() {
    let band_of = |packets| {
        let figures = figures_of(&trace(&sent_and_relayed(packets, &[])), &runs(10_000));
        figures.streams[0].cut
    };
    assert_eq!(band_of(1), Band::Degraded, "20 ms owed, none heard");
    assert_eq!(band_of(10), Band::Degraded, "200 ms owed, none heard");
    assert_eq!(band_of(25), Band::Degraded, "500 ms owed, none heard");
    assert_eq!(band_of(26), Band::Failing, "520 ms owed, none heard");
    let heard_some = figures_of(&trace(&sent_and_relayed(10, &[9])), &runs(10_000));
    let none_heard = figures_of(&trace(&sent_and_relayed(10, &[])), &runs(10_000));
    assert_eq!(
        [heard_some.streams[0].unheard, none_heard.streams[0].unheard],
        [false, true],
        "the state is its own, shown on the stream's figures"
    );
    assert_eq!(heard_some.streams[0].cut, Band::Normal, "180 ms cut, its last packet heard");
}

#[test]
fn a_stream_no_leg_of_its_call_can_hear_is_judged_on_its_figures_alone() {
    let trace = trace(&sent_and_relayed(10, &[]));
    let figures = figures(&trace, &runs(10_000), &Peers::new(), ListenerQuality::DEFAULT);
    let s = &figures.streams[0];
    assert_eq!((s.listened, s.cut_ms, s.cut), (false, 200, Band::Normal));
}

#[test]
fn a_leg_s_rtcp_port_is_counted_apart_from_its_rtp_and_an_opaque_play_is_said_so() {
    let mut records = sent_and_relayed(3, &[0, 1, 2]);
    records.push(("127.0.0.2:40001", "127.0.0.1:30001", 0xA, 0, 30));
    records.push(("127.0.0.1:30003", "127.0.0.3:40003", 0xA, 0, 31));
    records.push(("127.0.0.1:30003", "127.0.0.3:40003", 0xA, 1, 32));
    let mut runs = runs(10_000);
    runs[0].plan.plays[0].codec = Codec::G729Opaque;
    let figures = figures_of(&trace(&records), &runs);
    let counts: Vec<(u64, u64, u64, u64)> =
        figures.legs.iter().map(|l| (l.sent, l.heard, l.rtcp_sent, l.rtcp_heard)).collect();
    assert_eq!(counts, [(3, 0, 1, 0), (0, 3, 0, 2)]);
    assert!(figures.streams[0].opaque);
}

#[test]
fn a_leg_outside_the_stream_s_call_is_no_listener() {
    let trace = trace(&sent_and_relayed(10, &[2, 3]));
    let figures = figures(&trace, &runs(10_000), &Peers::new(), ListenerQuality::DEFAULT);
    let s = &figures.streams[0];
    assert_eq!((s.to_leg.as_deref(), s.listened, s.heard), (None, false, 0));
}

#[test]
fn a_figure_is_normal_to_200_ms_degraded_to_500_ms_and_failing_past() {
    let band = |ms| Band::of(ms, ListenerQuality::DEFAULT);
    assert_eq!(
        [band(0), band(200), band(201), band(500), band(501)],
        [Band::Normal, Band::Normal, Band::Degraded, Band::Degraded, Band::Failing]
    );
}

/// Alice's run playing streams 0 then 1 of her actor, the first of which
/// sent nothing, and the second 10 packets of source 0xB that Bob heard.
#[test]
fn each_play_is_matched_to_its_own_source_whatever_the_plays_before_sent() {
    let mut runs = runs(10_000);
    let mut second = runs[0].plan.plays[0].clone();
    second.index = 1;
    runs[0].plan.plays.push(second);
    runs[0].starts = vec![
        Start::Played {
            index: 0,
            due_ms: 0,
            waited_ms: 0,
            replaced: None,
            ssrc: Some(0xC),
            withheld: 0,
        },
        Start::Played {
            index: 1,
            due_ms: 0,
            waited_ms: 0,
            replaced: None,
            ssrc: Some(0xB),
            withheld: 0,
        },
    ];
    let records: Vec<_> = sent_and_relayed(10, &(0..10).collect::<Vec<u16>>())
        .into_iter()
        .map(|(from, to, _, seq, at)| (from, to, 0xB, seq, at))
        .collect();
    let figures = figures_of(&trace(&records), &runs);
    let by_stream: Vec<(usize, u64, u64)> =
        figures.streams.iter().map(|s| (s.stream, s.sent, s.heard)).collect();
    assert_eq!(by_stream, [(0, 0, 0), (1, 10, 10)]);
}

#[test]
fn a_stream_s_instants_count_from_its_due_instant_the_first_heard_as_it_arrived() {
    let mut runs = runs(10_000);
    runs[0].starts = vec![Start::Played {
        index: 0,
        due_ms: 1_000,
        waited_ms: 0,
        replaced: None,
        ssrc: Some(0xA),
        withheld: 0,
    }];
    let records: Vec<_> = sent_and_relayed(10, &[2, 3, 4, 6, 7, 8, 9])
        .into_iter()
        .map(|(from, to, ssrc, seq, at)| (from, to, ssrc, seq, at + 1_005))
        .collect();
    let figures = figures_of(&trace(&records), &runs);
    let s = &figures.streams[0];
    assert_eq!(
        (s.first_sent_ms, s.first_heard_ms, s.last_sent_ms),
        (Some(5), Some(46), Some(185)),
        "sent from 1005 ms, packet 2 arriving at 1046 ms, the last sent at 1185 ms"
    );
}

#[test]
fn the_first_heard_is_the_earliest_arrival_of_a_counted_packet_whatever_its_place_in_send_order() {
    let mut records = sent_and_relayed(6, &[4, 5]);
    records.push((RELAY_B, BOB, 0xA, 3, 61));
    records.push((RELAY_B, BOB, 0xA, 2, 90));
    records.sort_by_key(|&(_, _, _, _, at_ms)| at_ms);
    let figures = figures_of(&trace(&records), &runs(10_000));
    let s = &figures.streams[0];
    assert_eq!(s.heard, 4);
    assert_eq!(
        s.first_heard_ms,
        Some(61),
        "packet 3 arrived at 61 ms, before packet 2, sent ahead of it, at 90 ms"
    );
}

/// The instants a stream's report states, as `media.json` holds them.
fn instants(s: &StreamFigures) -> serde_json::Value {
    let text = serde_json::to_value(s).unwrap();
    serde_json::json!([text["first_heard_ms"], text["last_heard_ms"], text["last_sent_ms"]])
}

#[test]
fn the_last_heard_is_the_latest_arrival_of_a_counted_packet_where_the_stream_lost_its_end() {
    let figures = figures_of(&trace(&sent_and_relayed(10, &[0, 1, 2, 3])), &runs(10_000));
    assert_eq!(
        instants(&figures.streams[0]),
        serde_json::json!([1, 61, 180]),
        "packets 0 to 3 heard, packet 3 arriving at 61 ms; sent to 180 ms"
    );
}

#[test]
fn the_last_heard_is_of_a_counted_packet_where_the_listener_s_dialog_ended_first() {
    let all: Vec<u16> = (0..10).collect();
    let figures = figures_of(&trace(&sent_and_relayed(10, &all)), &runs(100));
    assert_eq!(
        instants(&figures.streams[0]),
        serde_json::json!([1, 101, 180]),
        "counted to 100 ms, packet 5 arriving at 101 ms; the packets relayed after are not heard"
    );
}

#[test]
fn a_stream_that_never_played_states_no_instant() {
    let mut runs = runs(10_000);
    runs[0].starts = vec![Start::Waited { index: 0, due_ms: 500 }];
    let figures = figures_of(&trace(&[]), &runs);
    let s = &figures.streams[0];
    assert!(!s.played);
    assert_eq!((s.first_sent_ms, s.first_heard_ms, s.last_sent_ms), (None, None, None));
}

#[test]
fn packets_withheld_through_a_closed_direction_are_shown_and_are_no_loss() {
    let mut runs = runs(10_000);
    runs[0].starts = vec![Start::Played {
        index: 0,
        due_ms: 0,
        waited_ms: 0,
        replaced: None,
        ssrc: Some(0xA),
        withheld: 3,
    }];
    let figures = figures_of(&trace(&sent_and_relayed(7, &[0, 1, 2, 3, 4, 5, 6])), &runs);
    let s = &figures.streams[0];
    assert_eq!((s.sent, s.heard, s.withheld, s.lost_ms, s.lost), (7, 7, 3, 0, Band::Normal));
}
