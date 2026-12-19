//! Telephone events (RFC 4733 §2.5.1): the stream's SSRC and sequence
//! space, one timestamp for an event's packets with a growing duration, the
//! M bit on its first packet, its final packet sent three times, long
//! events in segments, and the audio timestamp advancing across an event.

use std::time::Duration;

use rtp_player_core::{Script, ScriptError, ToneEvent, Verb};

use crate::wire::{instants, markers, ms, played, seq_steps, timestamp_steps};

#[test]
fn an_event_shares_the_stream_and_sends_its_final_packet_three_times() {
    let tone = ToneEvent::new(5, ms(50), 10).unwrap();
    let script = Script::say(vec![0; 160]).then(Verb::Event(tone)).then(Verb::Say(vec![0; 160]));
    let packets = played(script, Duration::ZERO);
    assert_eq!(packets.len(), 1 + 5 + 1);
    assert!(packets.iter().all(|p| p.ssrc == packets[0].ssrc));
    assert_eq!(seq_steps(&packets), [0, 1, 2, 3, 4, 5, 6]);
    assert_eq!(timestamp_steps(&packets), [0, 160, 160, 160, 160, 160, 1040]);
    assert_eq!(instants(&packets), [0, 40, 60, 70, 90, 110, 130].map(ms));
    assert_eq!(markers(&packets), [true, true, false, false, false, false, true]);

    let event = &packets[1..6];
    assert!(event.iter().all(|p| p.payload_type == 101));
    let blocks: Vec<_> = event.iter().map(|p| p.event()).collect();
    assert!(blocks.iter().all(|b| b.event == 5 && b.volume == 10));
    let durations: Vec<u16> = blocks.iter().map(|b| b.duration).collect();
    assert_eq!(durations, [160, 320, 400, 400, 400], "50 ms are 400 ticks");
    let ends: Vec<bool> = blocks.iter().map(|b| b.end).collect();
    assert_eq!(ends, [false, false, true, true, true]);
}

/// RFC 4733 §2.3.5: an event packet states how long the event lasted so far,
/// so each one is due once the event lasted what it states; the final at
/// the tone's end, sent twice again a packet time apart (§2.5.1.4).
#[test]
fn each_event_packet_is_due_once_the_event_lasted_the_duration_it_states() {
    let tone = ToneEvent::new(5, ms(50), 10).unwrap();
    let packets = played(Script::new().then(Verb::Event(tone)), ms(1000));
    let stated: Vec<(Duration, u16)> = packets.iter().map(|p| (p.at, p.event().duration)).collect();
    let expected = [(1020, 160), (1040, 320), (1050, 400), (1070, 400), (1090, 400)];
    assert_eq!(stated, expected.map(|(at, duration)| (ms(at), duration)));
}

#[test]
fn an_event_shorter_than_a_packet_time_is_its_final_packet_three_times() {
    let tone = ToneEvent::new(11, ms(10), 0).unwrap();
    let packets = played(Script::new().then(Verb::Event(tone)), Duration::ZERO);
    let durations: Vec<(u16, bool)> =
        packets.iter().map(|p| (p.event().duration, p.event().end)).collect();
    assert_eq!(durations, [(80, true); 3]);
    assert_eq!(markers(&packets), [true, false, false]);
}

#[test]
fn a_long_event_is_sent_in_segments_of_the_largest_duration() {
    let tone = ToneEvent::new(1, ms(10_000), 20).unwrap();
    let packets = played(Script::new().then(Verb::Event(tone)), Duration::ZERO);
    let first_segment = 409 + 3;
    let second_segment = 88 + 3;
    assert_eq!(packets.len(), first_segment + second_segment);
    let steps = seq_steps(&packets);
    assert!(steps.iter().enumerate().all(|(n, step)| usize::from(*step) == n), "one step each");
    assert_eq!(markers(&packets).iter().filter(|m| **m).count(), 1, "the event's first packet");
    assert!(packets[0].marker);

    let start = packets[0].timestamp;
    let (one, two) = packets.split_at(first_segment);
    assert!(one.iter().all(|p| p.timestamp == start));
    assert!(two.iter().all(|p| p.timestamp == start.wrapping_add(65_535)), "the end of the first");
    let finals = |segment: &[crate::wire::Rtp]| -> Vec<(u16, bool)> {
        segment[segment.len() - 3..].iter().map(|p| (p.event().duration, p.event().end)).collect()
    };
    assert_eq!(finals(one), [(65_535, false); 3], "the maximum, no E bit");
    assert_eq!(finals(two), [(14_465, true); 3], "80 000 ticks in all");
    assert_eq!(one[408].event().duration, 409 * 160, "growing by one packet time");
    assert_eq!(two[0].event().duration, 480, "counted from its start, three finals before it");
    assert_eq!(two[0].at - one[first_segment - 3].at, ms(60), "the first's finals at its end");
}

#[test]
fn an_event_is_refused_under_one_tick_or_past_the_largest_volume() {
    assert_eq!(ToneEvent::new(1, Duration::from_micros(100), 10), Err(ScriptError::EventTooShort));
    assert_eq!(ToneEvent::new(1, ms(100), 64), Err(ScriptError::Volume(64)));
    let tone = ToneEvent::new(1, ms(100), 63).unwrap();
    assert_eq!((tone.event(), tone.ticks(), tone.volume()), (1, 800, 63));
}
