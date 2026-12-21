use super::*;

use pivot_schema::media::{StreamPayload, StreamStart, Talkspurt};

/// A stream of `talkspurts` (ms from its first packet) and `events` (ms,
/// packets), PCMU every 20 ms.
fn shaped(talkspurts: &[(u64, u64)], events: &[(u64, u64)]) -> MediaStream {
    let ms = |ms: u64| ms * 1000;
    let span_us = talkspurts.iter().map(|t| ms(t.1)).max().unwrap_or(0);
    MediaStream {
        leg: "A".into(),
        sender: pivot_schema::placement::Side::Peer,
        observed: None,
        ssrc: 1,
        replaces_ssrc: None,
        start: StreamStart { step: "s1".into(), after_us: 0 },
        span_us,
        packets: 1,
        payload_types: vec![StreamPayload { pt: 0, packets: 1, from_us: 0, until_us: span_us }],
        interval_us_p50: Some(20_000),
        timestamp_step: Some(160),
        talkspurts: talkspurts
            .iter()
            .map(|t| Talkspurt { from_us: ms(t.0), until_us: ms(t.1) })
            .collect(),
        markers_us: Vec::new(),
        telephone_events: events
            .iter()
            .map(|e| StreamEvent { at_us: ms(e.0), packets: e.1, digit: None })
            .collect(),
        rtcp: None,
        play: None,
    }
}

/// Each verb of `script` in words: `say N` samples, `silence N` ms,
/// `event D` ticks.
fn words(script: &Script) -> Vec<String> {
    script
        .verbs()
        .iter()
        .map(|verb| match verb {
            Verb::Say(samples) => format!("say {}", samples.len()),
            Verb::Silence(d) => format!("silence {}", d.as_millis()),
            Verb::Event(tone) => format!("event {} for {}", tone.event(), tone.ticks()),
            Verb::Hold => "hold".into(),
            Verb::Restart => "restart".into(),
            Verb::Number(_) | Verb::Leap { .. } | Verb::Marker(_) => format!("{verb:?}"),
        })
        .collect()
}

fn voice() -> Vec<i16> {
    (0..1000).collect()
}

#[test]
fn a_talkspurt_is_said_from_its_first_packet_to_one_packet_time_past_its_last() {
    let script = script(&shaped(&[(0, 380)], &[]), 20, &voice());
    assert_eq!(words(&script), ["say 3200"]);
}

#[test]
fn a_gap_is_silent_and_a_late_first_talkspurt_starts_silent() {
    let script = script(&shaped(&[(40, 100), (400, 500)], &[]), 20, &voice());
    assert_eq!(words(&script), ["silence 40", "say 640", "silence 280", "say 960"]);
}

#[test]
fn an_event_interrupts_its_talkspurt_for_its_packets_but_the_finals() {
    let script = script(&shaped(&[(0, 380)], &[(60, 8)]), 20, &voice());
    assert_eq!(
        words(&script),
        ["say 480", &format!("event {EVENT_DIGIT} for 800"), "say 1920"],
        "60 ms said, five packets of event (8 less the 3 finals), the rest said"
    );
}

#[test]
fn an_event_in_a_gap_or_past_the_last_talkspurt_is_sent_in_silence() {
    let script = script(&shaped(&[(0, 80)], &[(300, 2), (500, 4)]), 20, &voice());
    assert_eq!(
        words(&script),
        ["say 800", "silence 200", "event 1 for 160", "silence 180", "event 1 for 160"]
    );
}

#[test]
fn the_voice_goes_on_where_the_last_talkspurt_left_it() {
    let script = script(&shaped(&[(0, 20), (100, 120)], &[]), 20, &voice());
    let says: Vec<&Vec<i16>> = script
        .verbs()
        .iter()
        .filter_map(|v| match v {
            Verb::Say(samples) => Some(samples),
            _ => None,
        })
        .collect();
    assert_eq!(says[0].first(), Some(&0));
    assert_eq!(says[1].first(), Some(&320), "the second takes the voice up at its 320th sample");
}

/// An event's plan follows its stream's own codec: G.729 says whole 10 ms
/// frames, so one at 205 ms starts where the frame before it ends.
#[test]
fn the_plan_places_each_event_where_the_stream_s_own_player_starts_it() {
    let stream = shaped(&[(0, 980)], &[(205, 8), (600, 8)]);
    for codec in [Codec::Pcmu, Codec::G729Opaque] {
        let script = script(&stream, 20, &[0]);
        let config = StreamConfig { codec, ..StreamConfig::default() };
        let mut player = Stream::new(config, 7, Duration::ZERO).unwrap();
        let play = player.play(script, Duration::ZERO);
        let first = player.began(play).unwrap().timestamp;
        let mut now = Duration::ZERO;
        let mut starts = Vec::new();
        loop {
            match player.next_rtp(now, play) {
                RtpStep::Wait(until) => now = until,
                RtpStep::Send(packet) => starts.extend(event_start(&packet.bytes)),
                _ => break,
            }
        }
        let after: Vec<u32> = starts.iter().map(|start| start.wrapping_sub(first.get())).collect();
        let planned: Vec<u32> = events(&stream, 20, codec).iter().map(|p| p.after).collect();
        assert_eq!(planned, after, "{codec:?}");
        assert_eq!(planned.len(), 2);
    }
    let of = |codec| events(&stream, 20, codec)[0].after;
    assert_ne!(of(Codec::Pcmu), of(Codec::G729Opaque));
}
