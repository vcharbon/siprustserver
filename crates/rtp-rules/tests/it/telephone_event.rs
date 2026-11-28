//! Rule 6 (RFC 4733 §2.5.1), as far as a record reads an event: its
//! packets by their one timestamp, the marker on its first packet alone
//! (§2.5.1.2, MUST), none on a long event's next segment (§2.5.1.3, MUST
//! NOT), and its final packet sent three times (§2.5.1.4, SHOULD), read by
//! equal payload hashes. The record keeps no duration and no end bit.

use rtp_player_core::{Script, ToneEvent, Verb};
use rtp_rules::{Kind, Level};
use rtp_wire::TelephoneEvent;

use crate::records::{asserted, kinds, ms, only, played, rtp_bytes, Rtp, Sent, ALICE, BOB, EVENTS};

/// An event packet of `ssrc` at sequence `seq` for the event at
/// `timestamp`, stating `duration` and `end`.
fn event(at_ms: u64, seq: u16, timestamp: u32, marker: bool, duration: u16, end: bool) -> Sent {
    let block = TelephoneEvent { event: 5, end, volume: 10, duration }.to_bytes().unwrap();
    let fields = Rtp { ssrc: 0x6666, seq, timestamp, payload_type: EVENTS, marker };
    Sent {
        at_ms,
        from: crate::records::addr(ALICE),
        to: crate::records::addr(BOB),
        bytes: rtp_bytes(fields, &block),
        fate: rtp_trace::Fate::InFlight,
    }
}

#[test]
fn played_events_between_audio_and_a_long_event_in_segments_are_well_formed() {
    let short = ToneEvent::new(5, ms(120), 10).unwrap();
    let long = ToneEvent::new(1, ms(10_000), 10).unwrap();
    let script = Script::say(vec![0; 800])
        .then(Verb::Event(short))
        .then(Verb::Say(vec![0; 800]))
        .then(Verb::Event(long))
        .then(Verb::Say(vec![0; 160]));
    let report = asserted(played(script, ms(0), ALICE, BOB));
    assert_eq!(kinds(&report), []);
}

/// The event follows an audio packet in order: its first packet is seen,
/// and carries no marker.
#[test]
fn an_event_begun_without_the_marker_fails_a_test() {
    let audio = Rtp { ssrc: 0x6666, seq: 9, timestamp: 640, payload_type: 0, marker: true };
    let sent = vec![
        crate::records::hand(0, ALICE, BOB, audio, 0xd5),
        event(20, 10, 800, false, 160, false),
        event(40, 11, 800, false, 320, true),
        event(60, 12, 800, false, 320, true),
        event(80, 13, 800, false, 320, true),
    ];
    let report = asserted(sent);
    let missing = only(&report);
    assert_eq!((missing.kind, missing.level), (Kind::EventMarkerMissing, Level::Gate));
    assert_eq!(missing.fact, "the event at timestamp 800 begins without the marker");
}

#[test]
fn the_marker_on_a_later_packet_of_an_event_fails_a_test() {
    let sent = vec![
        event(0, 10, 800, true, 160, false),
        event(20, 11, 800, true, 320, true),
        event(40, 12, 800, false, 320, true),
        event(60, 13, 800, false, 320, true),
    ];
    let report = asserted(sent);
    assert_eq!(kinds(&report), [(Kind::EventMarkerRepeated, 1)]);
    assert_eq!(report.failing().count(), 1);
}

#[test]
fn the_marker_on_a_long_events_next_segment_fails_a_test() {
    let segment = 800 + 0xffff;
    let sent = vec![
        event(0, 10, 800, true, 0xffff, false),
        event(20, 11, 800, false, 0xffff, false),
        event(40, 12, 800, false, 0xffff, false),
        event(60, 13, segment, true, 160, true),
        event(80, 14, segment, false, 160, true),
        event(100, 15, segment, false, 160, true),
    ];
    let report = asserted(sent);
    let repeated = only(&report);
    assert_eq!(repeated.kind, Kind::EventMarkerRepeated);
    assert_eq!(
        repeated.fact,
        format!("marker on the segment at timestamp {segment} of a longer event")
    );
}

#[test]
fn a_final_packet_sent_once_is_a_note() {
    let sent = vec![
        event(0, 10, 800, true, 160, false),
        event(20, 11, 800, false, 320, false),
        event(40, 12, 800, false, 400, true),
        event(60, 13, 2000, true, 160, true),
        event(80, 14, 2000, false, 160, true),
        event(100, 15, 2000, false, 160, true),
    ];
    let report = asserted(sent);
    let once = only(&report);
    assert_eq!((once.kind, once.level), (Kind::EventFinalNotRepeated, Level::Advisory));
    assert_eq!(once.fact, "the final packet of the event at timestamp 800 sent 1 time(s)");
    assert_eq!((once.stamp, once.at_ms), (4, 40), "at the event's last packet");
}

/// A capture that starts in mid-event: the event's first packet was never
/// seen, so its missing marker is a note in both uses.
#[test]
fn an_event_seen_from_its_middle_is_a_note() {
    let sent = vec![
        event(0, 10, 8000, false, 320, false),
        event(20, 11, 8000, false, 480, true),
        event(40, 12, 8000, false, 480, true),
        event(60, 13, 8000, false, 480, true),
    ];
    let asserted_report = asserted(sent.clone());
    assert_eq!(asserted_report.failing().count(), 0, "{:?}", asserted_report.findings());
    assert_eq!(asserted_report.findings().len(), 1, "{:?}", asserted_report.findings());
    assert_eq!(asserted_report.findings()[0].rule(), rtp_rules::Rule::TelephoneEvent);
    let screened = crate::records::screened(sent);
    let fitness: Vec<rtp_rules::Fitness> = screened.screen().iter().map(|s| s.fitness).collect();
    assert_eq!(fitness, [rtp_rules::Fitness::FitWithNotes]);
}

/// The event's first packet is lost on the hop in to a relay: the relay's
/// copies start in mid-event after an explained gap, a note.
#[test]
fn an_event_whose_first_packet_was_lost_before_a_relay_passes_a_test() {
    let (side_a, side_b) =
        (crate::records::addr("203.0.113.1:30000"), crate::records::addr("203.0.113.1:30002"));
    let mut ins = vec![
        event(0, 5, 8000, true, 160, false),
        event(20, 6, 8000, false, 320, false),
        event(40, 7, 8000, false, 480, true),
        event(60, 8, 8000, false, 480, true),
        event(80, 9, 8000, false, 480, true),
    ];
    for s in &mut ins {
        s.to = side_a;
    }
    ins[0].fate = rtp_trace::Fate::Lost;
    let outs: Vec<Sent> = ins[1..]
        .iter()
        .map(|s| Sent {
            at_ms: s.at_ms + 1,
            from: side_b,
            to: crate::records::addr(BOB),
            bytes: s.bytes.clone(),
            fate: rtp_trace::Fate::InFlight,
        })
        .collect();
    let options = rtp_rules::Options {
        formats: crate::records::formats(),
        elements: rtp_rules::Elements::none().with_pair(side_a, side_b, 0),
        ..rtp_rules::Options::assert_exact()
    };
    let report = rtp_rules::check(
        &rtp_trace::MediaTrace::new(crate::records::records([ins, outs].concat())),
        options,
    );
    assert_eq!(report.failing().count(), 0, "{:?}", report.findings());
}

/// The final packet is sent first without the end bit, then twice with it
/// (RFC 4733 §2.5.1.4: a sender MAY delay setting it): three sends.
#[test]
fn an_end_bit_set_on_the_retransmissions_alone_is_three_sends() {
    let sent = vec![
        event(0, 1, 8000, true, 160, false),
        event(20, 2, 8000, false, 320, false),
        event(40, 3, 8000, false, 320, true),
        event(60, 4, 8000, false, 320, true),
    ];
    assert_eq!(kinds(&asserted(sent)), []);
}
