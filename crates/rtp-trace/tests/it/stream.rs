//! The stream view of each RTP flow: its span, counts and payload types,
//! and its events: start and stop, an SSRC new on its path, a marker, an
//! RFC 4733 event of the payload type the options name, a gap.

use rtp_trace::{
    Fate, MediaRecord, MediaTrace, StreamEventKind, StreamOptions, StreamView, DEFAULT_GAP_MS,
};
use rtp_wire::{PayloadType, Ssrc, Timestamp};

use crate::packets::{pcmu, record, rtp, sender_report_and_cname, Rtp, ALICE, BOB, RELAY};

const TELEPHONE_EVENT: u8 = 101;

/// The events of `view` as (stamp, kind).
fn events(view: &StreamView) -> Vec<(u64, StreamEventKind)> {
    view.events.iter().map(|e| (e.stamp, e.kind)).collect()
}

/// PCMU packets `seqs` of `ssrc` from Alice to the relay, packet `n` sent
/// at `20 n` ms and stamped `offset + n`.
fn talkspurt(ssrc: u32, seqs: std::ops::Range<u16>, offset: u64) -> Vec<MediaRecord> {
    seqs.map(|n| pcmu(offset + u64::from(n), 20 * u64::from(n), ALICE, RELAY, ssrc, n)).collect()
}

#[test]
fn a_stream_spans_its_first_and_last_packet_and_counts_its_losses() {
    let mut records = talkspurt(0x0a11_ce00, 0..50, 100);
    records[10].fate = Fate::Lost;
    let streams = MediaTrace::new(records).streams(&StreamOptions::default());
    let [view] = streams.as_slice() else { panic!("one stream: {streams:?}") };
    assert_eq!(view.flow.ssrc, Ssrc::new(0x0a11_ce00));
    assert_eq!((view.first_stamp, view.first_ms), (100, 0));
    assert_eq!((view.last_stamp, view.last_ms), (149, 980));
    assert_eq!((view.packets, view.lost), (50, 1));
    assert_eq!(view.payload_types, [PayloadType::new(0).unwrap()]);
    assert_eq!(events(view), [(100, StreamEventKind::Start), (149, StreamEventKind::Stop)]);
    assert!(view.events.iter().all(|e| e.delivered));
}

#[test]
fn a_new_ssrc_on_the_same_path_is_a_new_stream_marked_as_a_change() {
    let mut records = talkspurt(1, 0..10, 0);
    records.extend(
        (0..10u16).map(|n| pcmu(10 + u64::from(n), 200 + 20 * u64::from(n), ALICE, RELAY, 2, n)),
    );
    let streams = MediaTrace::new(records).streams(&StreamOptions::default());
    let [first, second] = streams.as_slice() else { panic!("two streams: {streams:?}") };
    assert_eq!(first.flow.ssrc, Ssrc::new(1));
    assert_eq!(events(first), [(0, StreamEventKind::Start), (9, StreamEventKind::Stop)]);
    assert_eq!(second.flow.ssrc, Ssrc::new(2));
    assert_eq!(
        events(second),
        [
            (10, StreamEventKind::Start),
            (10, StreamEventKind::SsrcChange { previous: Ssrc::new(1) }),
            (19, StreamEventKind::Stop),
        ]
    );
}

#[test]
fn the_same_ssrc_on_another_path_is_no_change() {
    let mut records = talkspurt(1, 0..3, 0);
    records.extend((0..3u16).map(|n| pcmu(10 + u64::from(n), 20 * u64::from(n), RELAY, BOB, 1, n)));
    let streams = MediaTrace::new(records).streams(&StreamOptions::default());
    assert_eq!(streams.len(), 2);
    for view in &streams {
        assert_eq!(view.events.len(), 2, "start and stop only: {view:?}");
    }
}

#[test]
fn a_marker_after_the_first_packet_and_a_silence_past_the_gap_are_events() {
    let mut records = talkspurt(1, 0..5, 0);
    let resumed = Rtp { marker: true, ..Rtp::pcmu(1, 5) };
    let after_silence = 80 + DEFAULT_GAP_MS + 1;
    let fate = Fate::Delivered { stamp: 6, at_ms: after_silence + 1 };
    records.push(record(5, after_silence, ALICE, RELAY, &rtp(resumed, &[0xd5; 160]), fate));
    let marked_first = Rtp { marker: true, ..Rtp::pcmu(1, 0) };
    records[0] = record(0, 0, ALICE, RELAY, &rtp(marked_first, &[0xd5; 160]), Fate::InFlight);
    let streams = MediaTrace::new(records).streams(&StreamOptions::default());
    let [view] = streams.as_slice() else { panic!("one stream: {streams:?}") };
    assert_eq!(
        events(view),
        [
            (0, StreamEventKind::Start),
            (5, StreamEventKind::Gap { silent_ms: DEFAULT_GAP_MS + 1 }),
            (5, StreamEventKind::Marker),
            (5, StreamEventKind::Stop),
        ]
    );
    assert!(!view.events[0].delivered, "the first packet is still in flight");
}

#[test]
fn a_silence_of_exactly_the_gap_is_no_gap() {
    let records = vec![pcmu(0, 0, ALICE, RELAY, 1, 0), pcmu(1, 50, ALICE, RELAY, 1, 1)];
    let options = StreamOptions { gap_ms: 50, ..StreamOptions::default() };
    let streams = MediaTrace::new(records).streams(&options);
    assert_eq!(events(&streams[0]), [(0, StreamEventKind::Start), (1, StreamEventKind::Stop)]);
}

/// Two RFC 4733 events inside PCMU: each event's first packet marked, the
/// three packets of an event at its start timestamp (RFC 4733 §2.5.1.2).
fn audio_with_two_events() -> Vec<MediaRecord> {
    let mut records = talkspurt(1, 0..2, 0);
    let event = |n: u16, start: u32, marker| Rtp {
        payload_type: TELEPHONE_EVENT,
        timestamp: start,
        marker,
        ..Rtp::pcmu(1, n)
    };
    let packets = [
        event(2, 320, true),
        event(3, 320, false),
        event(4, 320, false),
        event(5, 960, true),
        event(6, 960, false),
    ];
    for (i, fields) in packets.into_iter().enumerate() {
        let n = 2 + i as u64;
        records.push(record(
            n,
            20 * n,
            ALICE,
            RELAY,
            &rtp(fields, &[1, 0, 0, 160]),
            Fate::InFlight,
        ));
    }
    records
}

#[test]
fn the_named_telephone_event_type_reads_one_event_per_start_timestamp() {
    let options = StreamOptions {
        telephone_event: PayloadType::new(TELEPHONE_EVENT),
        ..StreamOptions::default()
    };
    let streams = MediaTrace::new(audio_with_two_events()).streams(&options);
    let [view] = streams.as_slice() else { panic!("one stream: {streams:?}") };
    assert_eq!(
        events(view),
        [
            (0, StreamEventKind::Start),
            (2, StreamEventKind::TelephoneEvent { timestamp: Timestamp::new(320) }),
            (5, StreamEventKind::TelephoneEvent { timestamp: Timestamp::new(960) }),
            (6, StreamEventKind::Stop),
        ]
    );
    assert_eq!(
        view.payload_types,
        [PayloadType::new(0).unwrap(), PayloadType::new(TELEPHONE_EVENT).unwrap()]
    );
}

#[test]
fn with_no_telephone_event_type_named_an_events_marker_is_a_marker() {
    let streams = MediaTrace::new(audio_with_two_events()).streams(&StreamOptions::default());
    let markers: Vec<u64> = streams[0]
        .events
        .iter()
        .filter(|e| e.kind == StreamEventKind::Marker)
        .map(|e| e.stamp)
        .collect();
    assert_eq!(markers, [2, 5]);
}

#[test]
fn streams_are_ordered_by_their_first_packet_and_rtcp_is_no_stream() {
    let rtcp = record(0, 0, BOB, RELAY, &sender_report_and_cname(9), Fate::InFlight);
    let mut records = vec![rtcp, pcmu(7, 0, BOB, RELAY, 9, 0)];
    records.extend(talkspurt(3, 0..2, 3));
    let streams = MediaTrace::new(records).streams(&StreamOptions::default());
    let firsts: Vec<(u32, u64, u64)> =
        streams.iter().map(|v| (v.flow.ssrc.get(), v.first_stamp, v.packets)).collect();
    assert_eq!(firsts, [(3, 3, 2), (9, 7, 1)]);
}
