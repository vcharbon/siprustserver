use super::*;

use crate::media::sockets::Begun;

use std::time::Duration;

use media_harness::player::{Codec, HeardEvent};
use rtp_trace::{Fate, Seen};
use rtp_wire::{PayloadType, RtpHeader, Seq, Ssrc, Timestamp};

use crate::media::fold::Stated;
use crate::media::plan::{LegPlan, Played};
use crate::media::voice::Voice;

pub(crate) const ALICE: &str = "127.0.0.2:40000";
pub(crate) const BOB: &str = "127.0.0.3:40002";
pub(crate) const RELAY_A: &str = "127.0.0.1:30000";
pub(crate) const RELAY_B: &str = "127.0.0.1:30002";

pub(crate) fn addr(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

/// The PCMU packet `seq` of source `ssrc`.
fn rtp(ssrc: u32, seq: u16) -> Seen {
    packet(ssrc, seq, 0, 160 * u32::from(seq))
}

/// The packet `seq` of source `ssrc`, of payload type `pt` at RTP
/// timestamp `timestamp`.
fn packet(ssrc: u32, seq: u16, pt: u8, timestamp: u32) -> Seen {
    let header = RtpHeader {
        marker: seq == 0,
        payload_type: PayloadType::new(pt).unwrap(),
        seq: Seq::new(seq),
        timestamp: Timestamp::new(timestamp),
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
    trace_of(records.iter().map(|&(from, to, ssrc, seq, at_ms)| (from, to, rtp(ssrc, seq), at_ms)))
}

/// A trace of `records`: (from, to, what was seen, at_ms), stamped in
/// order.
fn trace_of<'a>(records: impl Iterator<Item = (&'a str, &'a str, Seen, u64)>) -> MediaTrace {
    let records = records
        .zip(1u64..)
        .map(|((from, to, seen, at_ms), stamp)| MediaRecord {
            stamp,
            at_ms,
            from: addr(from),
            to: addr(to),
            seen,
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
        sockets: Vec::new(),
        clean_numbering: false,
        path: Default::default(),
        opening: None,
        seed: None,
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
            first_ms: Some(0),
            ended_ms: 10_000,
            tape: Default::default(),
            heard_events: Vec::new(),
            further: Vec::new(),
            begun: Default::default(),
            shut: Vec::new(),
            rebound: Vec::new(),
        },
        LegRun {
            plan: plan("B", Vec::new()),
            voice: Voice::Synthetic,
            local: addr(BOB),
            stated: stated(RELAY_B),
            starts: Vec::new(),
            first_ms: Some(0),
            ended_ms: bob_ended_ms,
            tape: Default::default(),
            heard_events: Vec::new(),
            further: Vec::new(),
            begun: Default::default(),
            shut: Vec::new(),
            rebound: Vec::new(),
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
fn a_packet_sent_straight_to_its_listener_is_heard_where_it_was_delivered() {
    let straight = trace(&(0..10).map(|seq| (ALICE, BOB, 0xA, seq, 20)).collect::<Vec<_>>());
    let fated = |fate| {
        let records = straight.records().iter().map(|r| MediaRecord { fate, ..*r });
        let figures = figures_of(&MediaTrace::new(records.collect()), &runs(10_000));
        (figures.streams[0].heard, figures.legs[1].heard)
    };
    assert_eq!(fated(Fate::Delivered { stamp: 99, at_ms: 21 }), (10, 10));
    for fate in [Fate::InFlight, Fate::Lost, Fate::Refused, Fate::Released] {
        assert_eq!(fated(fate), (0, 0), "{fate:?}");
    }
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
fn a_stretch_its_listener_heard_nothing_in_is_stated_where_a_listener_notices_it() {
    let heard_but = |missing: std::ops::Range<u16>| -> serde_json::Value {
        let heard: Vec<u16> = (0..40).filter(|n| !missing.contains(n)).collect();
        let figures = figures_of(&trace(&sent_and_relayed(40, &heard)), &runs(10_000));
        serde_json::to_value(&figures.streams[0]).unwrap()["silences"].clone()
    };
    assert_eq!(
        heard_but(5..21),
        serde_json::json!([[81, 421]]),
        "packet 4 arriving at 81 ms and packet 21 at 421 ms, none between"
    );
    assert_eq!(heard_but(5..15), serde_json::Value::Null, "200 ms pass unnoticed");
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

/// Bob's hearing of Alice's `packets` but those `lost`.
fn heard_but(packets: u16, lost: &[u16]) -> Vec<u16> {
    (0..packets).filter(|seq| !lost.contains(seq)).collect()
}

#[test]
fn the_longest_run_lost_is_one_hole_s_where_twenty_scattered_losses_lose_as_much() {
    let longest = |lost: &[u16]| {
        let records = sent_and_relayed(80, &heard_but(80, lost));
        let s = figures_of(&trace(&records), &runs(10_000)).streams.remove(0);
        (s.cut_ms, s.lost_ms, s.longest_lost_ms)
    };
    let hole: Vec<u16> = (10..30).collect();
    let scattered: Vec<u16> = (0..20).map(|i| 5 + i * 3).collect();
    assert_eq!(longest(&hole), (0, 400, 400), "one hole of 20 packets");
    assert_eq!(longest(&scattered), (0, 400, 20), "20 single packets");
    let both: Vec<u16> = hole.iter().copied().chain([40, 50, 60]).collect();
    assert_eq!(longest(&both), (0, 460, 400), "the hole and three single packets");
    assert_eq!(longest(&[0, 1, 2, 3, 4, 20, 21, 22]), (100, 60, 60), "the cut is no part of it");
}

/// Alice's 10 PCMU packets, an event of 8 packets on payload type 101 at
/// 200 ms, 2 more PCMU packets, and Bob's hearing of all but `lost`.
pub(crate) fn with_an_event(lost: &[u16]) -> MediaTrace {
    let kind = |seq: u16| match seq {
        10..18 => packet(0xA, seq, 101, 1600),
        _ => rtp(0xA, seq),
    };
    let sent = (0..20).map(|seq| (ALICE, RELAY_A, kind(seq), u64::from(seq) * 20));
    let relayed = heard_but(20, lost)
        .into_iter()
        .map(|seq| (RELAY_B, BOB, kind(seq), u64::from(seq) * 20 + 1));
    let mut records: Vec<_> = sent.chain(relayed).collect();
    records.sort_by_key(|(_, _, _, at_ms)| *at_ms);
    trace_of(records.into_iter())
}

/// [`runs`], Alice's stream scripted with one event of 8 packets at 200 ms.
pub(crate) fn runs_with_an_event() -> Vec<LegRun> {
    let mut runs = runs(10_000);
    runs[0].plan.plays[0].stream.telephone_events =
        vec![pivot_schema::media::StreamEvent { at_us: 200_000, packets: 8, digit: None }];
    runs
}

#[test]
fn an_event_sent_in_eight_packets_states_the_five_heard_and_the_digit_its_script_played() {
    let figures = figures_of(&with_an_event(&[11, 13, 15]), &runs_with_an_event());
    let s = &figures.streams[0];
    assert_eq!(
        s.events,
        [SentEvent {
            after_due_ms: 200,
            packets: 8,
            heard_packets: 5,
            nth: Some(0),
            digit: Some(1)
        }]
    );
    assert_eq!(s.payload_types, [0, 101], "PCMU, then the event's");
    assert_eq!((s.sent, s.heard, s.lost_ms, s.longest_lost_ms), (20, 17, 60, 20));
}

#[test]
fn an_event_s_packets_heard_are_those_sent_before_its_listener_s_media_ended() {
    let mut runs = runs_with_an_event();
    runs[1].ended_ms = 260;
    let figures = figures_of(&with_an_event(&[]), &runs);
    let s = &figures.streams[0];
    assert_eq!(
        s.events,
        [SentEvent {
            after_due_ms: 200,
            packets: 8,
            heard_packets: 4,
            nth: Some(0),
            digit: Some(1)
        }],
        "sent at 200 to 340 ms, all relayed; Bob's media ended at 260 ms"
    );
    assert_eq!((s.counted, s.heard), (14, 14));
}

#[test]
fn an_event_the_script_did_not_play_states_no_digit() {
    let figures = figures_of(&with_an_event(&[]), &runs(10_000));
    let s = &figures.streams[0];
    assert_eq!(
        s.events,
        [SentEvent { after_due_ms: 200, packets: 8, heard_packets: 8, nth: None, digit: None }]
    );
}

/// The event of code `event` that a listener heard from source `ssrc`, its
/// end arrived where `ended`.
pub(crate) fn heard_code(ssrc: u32, event: u8, ended: bool) -> HeardEvent {
    HeardEvent {
        ssrc: rtp_wire::Ssrc::new(ssrc),
        event,
        volume: 10,
        at: Duration::ZERO,
        start: Timestamp::new(0),
        duration: 800,
        ended,
    }
}

/// `runs` with leg `leg`'s endpoint having heard `heard`, as the director
/// hands it on.
pub(crate) fn hearing(runs: &mut [LegRun], leg: usize, heard: Vec<HeardEvent>) {
    runs[leg].heard_events = heard;
}

/// The events leg `leg` of `runs` heard off `trace`, as `media.json` states
/// them.
fn heard_by(trace: &MediaTrace, runs: &[LegRun], leg: usize) -> serde_json::Value {
    let figures = figures_of(trace, runs);
    serde_json::to_value(&figures.legs[leg]).unwrap()["heard_events"].clone()
}

/// Alice's 10 PCMU packets and no event, all relayed to Bob.
fn no_event_sent() -> MediaTrace {
    trace(&sent_and_relayed(10, &heard_but(10, &[])))
}

#[test]
fn a_heard_event_states_the_digit_its_source_s_script_played_where_it_heard_that_one() {
    let mut runs = runs_with_an_event();
    hearing(&mut runs, 1, vec![heard_code(0xA, script::EVENT_DIGIT, true)]);
    let sent = with_an_event(&[]);
    assert_eq!(heard_by(&sent, &runs, 1), serde_json::json!([{"digit": 1, "ended": true}]));
    assert_eq!(heard_by(&sent, &runs, 0), serde_json::Value::Null, "Alice heard none");
}

#[test]
fn a_heard_event_other_than_the_one_its_source_s_script_played_states_no_digit_and_says_so() {
    let mut runs = runs_with_an_event();
    hearing(&mut runs, 1, vec![heard_code(0xA, 7, true)]);
    let flagged = serde_json::json!([{"ended": true, "unexpected": true}]);
    assert_eq!(heard_by(&with_an_event(&[]), &runs, 1), flagged);
}

#[test]
fn a_heard_event_on_a_stream_whose_script_played_none_states_no_digit_and_says_so() {
    let mut runs = runs(10_000);
    hearing(&mut runs, 1, vec![heard_code(0xA, 9, true)]);
    let flagged = serde_json::json!([{"ended": true, "unexpected": true}]);
    assert_eq!(heard_by(&no_event_sent(), &runs, 1), flagged, "none sent");
    assert_eq!(heard_by(&with_an_event(&[]), &runs, 1), flagged, "one sent, none scripted");
}

#[test]
fn a_heard_event_from_a_source_no_endpoint_sent_states_no_digit_and_says_so() {
    let mut runs = runs_with_an_event();
    hearing(&mut runs, 1, vec![heard_code(0xF, script::EVENT_DIGIT, false)]);
    let flagged = serde_json::json!([{"ended": false, "unexpected": true}]);
    assert_eq!(heard_by(&with_an_event(&[]), &runs, 1), flagged);
}

#[test]
fn a_heard_event_the_script_planned_but_that_was_never_sent_states_no_digit_and_says_so() {
    let mut runs = runs_with_an_event();
    hearing(&mut runs, 1, vec![heard_code(0xA, script::EVENT_DIGIT, true)]);
    let ended_before_it = trace(&sent_and_relayed(5, &heard_but(5, &[])));
    let figures = figures_of(&ended_before_it, &runs);
    assert_eq!(figures.streams[0].events, [], "the stream ended at 80 ms, its event due at 200");
    let flagged = serde_json::json!([{"ended": true, "unexpected": true}]);
    assert_eq!(heard_by(&ended_before_it, &runs, 1), flagged);
}

#[test]
fn each_event_sent_answers_one_heard_the_others_heard_with_its_code_say_so() {
    let mut runs = runs_with_an_event();
    let one = || heard_code(0xA, script::EVENT_DIGIT, true);
    hearing(&mut runs, 1, vec![one(), one(), one()]);
    let flagged = serde_json::json!({"ended": true, "unexpected": true});
    assert_eq!(
        heard_by(&with_an_event(&[]), &runs, 1),
        serde_json::json!([{"digit": 1, "ended": true}, flagged, flagged]),
        "one sent, three heard"
    );
}

/// Alice's play of stream 0 on source 0xA, its event of digit 1 cut at
/// 270 ms by her play of stream 1 on source 0xB: 0xA's event ends with
/// three finals, then 0xB sends 5 PCMU packets, an event of 8 packets and 2 more.
/// Bob hears every packet, and the event of each source.
fn cut_mid_event() -> (MediaTrace, Vec<LegRun>) {
    let event = |at_us| pivot_schema::media::StreamEvent { at_us, packets: 8, digit: None };
    let mut runs = runs(10_000);
    runs[0].plan.plays[0].stream.telephone_events = vec![event(200_000)];
    let mut second = runs[0].plan.plays[0].clone();
    second.index = 1;
    second.stream.telephone_events = vec![event(100_000)];
    runs[0].plan.plays.push(second);
    runs[0].starts.push(Start::Played {
        index: 1,
        due_ms: 270,
        waited_ms: 0,
        replaced: Some(0),
        ssrc: Some(0xB),
        withheld: 0,
    });
    hearing(&mut runs, 1, vec![heard_code(0xA, 1, true), heard_code(0xB, 1, true)]);
    let first = (0..17u16).map(|seq| {
        let kind = if seq < 10 { rtp(0xA, seq) } else { packet(0xA, seq, 101, 1600) };
        (kind, u64::from(seq) * 20)
    });
    let after = (0..15u16).map(|seq| {
        let kind = match seq {
            5..13 => packet(0xB, seq, 101, 800),
            _ => packet(0xB, seq, 0, 160 * u32::from(seq)),
        };
        (kind, 340 + u64::from(seq) * 20)
    });
    let sent: Vec<(Seen, u64)> = first.chain(after).collect();
    let relayed = sent.iter().map(|(seen, at)| (RELAY_B, BOB, *seen, at + 1));
    let mut records: Vec<_> =
        sent.iter().map(|(seen, at)| (ALICE, RELAY_A, *seen, *at)).chain(relayed).collect();
    records.sort_by_key(|(_, _, _, at)| *at);
    (trace_of(records.into_iter()), runs)
}

#[test]
fn a_play_is_the_source_its_packets_carry_where_it_cut_the_play_before_mid_event() {
    let (trace, runs) = cut_mid_event();
    let figures = figures_of(&trace, &runs);
    let second = &figures.streams[1];
    assert_eq!((second.sent, second.heard), (15, 15), "0xB's packets are stream 1's");
    assert_eq!(
        second.events,
        [SentEvent {
            after_due_ms: 170,
            packets: 8,
            heard_packets: 8,
            nth: Some(0),
            digit: Some(1)
        }]
    );
    assert_eq!((figures.streams[0].sent, figures.streams[0].events.len()), (17, 1));
    assert_eq!(
        heard_by(&trace, &runs, 1),
        serde_json::json!([{"digit": 1, "ended": true}, {"digit": 1, "ended": true}])
    );
}

#[test]
fn the_longest_run_lost_is_broken_where_the_sender_itself_paused() {
    let sent = (0..20u16).map(|seq| {
        let at = if seq < 10 { u64::from(seq) * 20 } else { 2_000 + u64::from(seq - 10) * 20 };
        (ALICE, RELAY_A, 0xA, seq, at)
    });
    let lost = [7u16, 8, 9, 10, 11, 12];
    let relayed: Vec<_> = sent
        .clone()
        .filter(|r| !lost.contains(&r.3))
        .map(|(_, _, ssrc, seq, at)| (RELAY_B, BOB, ssrc, seq, at + 1))
        .collect();
    let mut records: Vec<_> = sent.chain(relayed).collect();
    records.sort_by_key(|r| r.4);
    let s = figures_of(&trace(&records), &runs(10_000)).streams.remove(0);
    assert_eq!((s.lost_ms, s.longest_lost_ms), (120, 60), "3 lost before 180 ms, 3 after 2000 ms");
}

/// Alice's 20 packets sent every 20 ms but packet 10, sent `late_ms` late,
/// of which Bob lost 7 to 12: the longest run lost.
fn longest_with_a_late_send(late_ms: u64) -> u64 {
    let at = |seq: u16| u64::from(seq) * 20 + if seq >= 10 { late_ms } else { 0 };
    let lost = [7u16, 8, 9, 10, 11, 12];
    let sent = (0..20u16).map(|seq| (ALICE, RELAY_A, 0xA, seq, at(seq)));
    let relayed = heard_but(20, &lost).into_iter().map(|seq| (RELAY_B, BOB, 0xA, seq, at(seq) + 1));
    let mut records: Vec<_> = sent.chain(relayed).collect();
    records.sort_by_key(|r| r.4);
    figures_of(&trace(&records), &runs(10_000)).streams.remove(0).longest_lost_ms
}

#[test]
fn a_send_gap_of_up_to_two_packet_times_is_no_pause_and_one_past_it_is() {
    assert_eq!(longest_with_a_late_send(0), 120);
    assert_eq!(longest_with_a_late_send(20), 120, "a gap of 40 ms at 20 ms is a late send");
    assert_eq!(longest_with_a_late_send(21), 60, "a gap of 41 ms is the sender's pause");
}

#[test]
fn a_hole_at_the_very_end_is_the_longest_and_a_stream_never_heard_states_none() {
    let lost: Vec<u16> = (60..80).collect();
    let s = figures_of(&trace(&sent_and_relayed(80, &heard_but(80, &lost))), &runs(10_000));
    assert_eq!((s.streams[0].lost_ms, s.streams[0].longest_lost_ms), (400, 400));
    let s = figures_of(&trace(&sent_and_relayed(10, &[])), &runs(10_000)).streams.remove(0);
    assert_eq!((s.cut_ms, s.lost_ms, s.longest_lost_ms), (200, 0, 0));
}

/// Alice's `packets` packets `spacing` ms apart at packet time `ptime`,
/// those from `late_at` on sent `late_ms` late, Bob losing `lost`: the cut,
/// the loss and the longest run lost, in ms.
fn gaps(ptime: u16, spacing: u64, late: (u16, u64), lost: &[u16], packets: u16) -> (u64, u64, u64) {
    let (late_at, late_ms) = late;
    let at = |seq: u16| u64::from(seq) * spacing + if seq >= late_at { late_ms } else { 0 };
    let sent = (0..packets).map(|seq| (ALICE, RELAY_A, 0xA, seq, at(seq)));
    let relayed =
        heard_but(packets, lost).into_iter().map(|seq| (RELAY_B, BOB, 0xA, seq, at(seq) + 1));
    let mut records: Vec<_> = sent.chain(relayed).collect();
    records.sort_by_key(|r| r.4);
    let mut runs = runs(100_000);
    runs[0].plan.plays[0].ptime_ms = ptime;
    let s = figures_of(&trace(&records), &runs).streams.remove(0);
    (s.cut_ms, s.lost_ms, s.longest_lost_ms)
}

const HOLE: [u16; 6] = [7, 8, 9, 10, 11, 12];

#[test]
fn the_pause_is_a_send_gap_past_two_of_the_stream_s_own_packet_times() {
    assert_eq!(gaps(40, 40, (10, 0), &HOLE, 20), (0, 240, 240), "no late send");
    assert_eq!(gaps(40, 40, (10, 40), &HOLE, 20), (0, 240, 240), "gap 80 ms at 40 ms: late");
    assert_eq!(gaps(40, 40, (10, 41), &HOLE, 20), (0, 240, 120), "gap 81 ms at 40 ms: pause");
    assert_eq!(gaps(10, 10, (10, 10), &HOLE, 20), (0, 60, 60), "gap 20 ms at 10 ms: late");
    assert_eq!(gaps(10, 10, (10, 11), &HOLE, 20), (0, 60, 30), "gap 21 ms at 10 ms: pause");
    assert_eq!(gaps(30, 30, (10, 30), &HOLE, 20), (0, 180, 180), "gap 60 ms at 30 ms: late");
    assert_eq!(gaps(30, 30, (10, 31), &HOLE, 20), (0, 180, 90), "gap 61 ms at 30 ms: pause");
    assert_eq!(
        gaps(20, 20, (10, 21), &HOLE, 20),
        (0, 120, 60),
        "a late send inside a hole splits it"
    );
}

#[test]
fn a_hole_ending_at_a_pause_keeps_its_length_and_a_cut_runs_across_one() {
    let lost: Vec<u16> = (5..11).collect();
    assert_eq!(gaps(20, 20, (10, 2_000), &lost, 20), (0, 120, 100), "5..9 before it, 10 after");
    let lost: Vec<u16> = (1..10).collect();
    assert_eq!(gaps(20, 20, (10, 2_000), &lost, 20), (0, 180, 180), "1..9 up to the pause");
    let cut = |to: u16| gaps(20, 20, (10, 2_000), &(0..to).collect::<Vec<_>>(), 20);
    assert_eq!(cut(5), (100, 0, 0));
    assert_eq!(cut(10), (200, 0, 0));
    assert_eq!(cut(12), (240, 0, 0), "the cut runs across the pause");
}

#[test]
fn the_longest_run_lost_is_in_the_stream_s_packet_time() {
    let mut runs = runs(10_000);
    runs[0].plan.plays[0].ptime_ms = 40;
    let s = figures_of(&trace(&sent_and_relayed(10, &[0, 1, 5, 9])), &runs).streams.remove(0);
    assert_eq!((s.lost_ms, s.longest_lost_ms), (240, 120));
}

#[test]
fn a_stream_that_lost_nothing_and_sent_no_event_writes_neither_and_a_leg_hearing_none_no_events() {
    let figures = figures_of(&trace(&sent_and_relayed(10, &heard_but(10, &[]))), &runs(10_000));
    let stream = serde_json::to_value(&figures.streams[0]).unwrap();
    let fields: Vec<&str> = stream.as_object().unwrap().keys().map(String::as_str).collect();
    assert!(!fields.contains(&"longest_lost_ms") && !fields.contains(&"events"), "{fields:?}");
    assert_eq!(stream["payload_types"], serde_json::json!([0]));
    let leg = serde_json::to_value(&figures.legs[1]).unwrap();
    assert!(leg.get("heard_events").is_none(), "{leg}");
}

/// Alice's talk as her own hold left it, the system closing the direction
/// only once it was over: none of it is the system's.
#[test]
fn a_direction_the_system_closes_after_a_talk_cost_that_talk_nothing() {
    let mut runs = runs(10_000);
    let over_ms = runs[0].plan.plays[0].lasts_ms();
    runs[0].shut = vec![(over_ms, None)];
    assert_eq!(shut_ms(&runs[0], 0, 0), 0);
    runs[0].shut = vec![(over_ms - 100, Some(over_ms + 600))];
    assert_eq!(shut_ms(&runs[0], 0, 0), 100);
}

/// Alice's talk and the one that goes on in its numbering, started
/// `late_ms` after the last frame ended, less than a packet time: each is
/// its own packets, whichever schedule an instant is nearer to.
#[test]
fn a_talk_going_on_a_little_late_keeps_its_own_packets() {
    for late_ms in [0, 2, 19] {
        let mut runs = runs(10_000);
        let mut second = runs[0].plan.plays[0].clone();
        second.index = 1;
        second.stream.play =
            Some(serde_json::from_value(serde_json::json!({ "continues": {} })).unwrap());
        runs[0].plan.plays.push(second);
        let due_ms = 1000 + late_ms;
        runs[0].starts.push(Start::Played {
            index: 1,
            due_ms,
            waited_ms: 0,
            replaced: None,
            ssrc: Some(0xA),
            withheld: 0,
        });
        let begun = |at_ms, seq| Begun { at_ms, seq, timestamp: 160 * u32::from(seq) };
        runs[0].begun = [(0, begun(0, 0)), (1, begun(due_ms, 50))].into();
        let all: Vec<u16> = (0..100).collect();
        let figures = figures_of(&trace(&sent_and_relayed(100, &all)), &runs);
        let sent: Vec<u64> = figures.streams.iter().map(|s| s.sent).collect();
        assert_eq!(sent, [50, 50], "{late_ms} ms late");
    }
}
