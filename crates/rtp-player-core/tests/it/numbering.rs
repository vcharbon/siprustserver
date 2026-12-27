//! A stream broken on purpose (RFC 3550 §5.1): a leap under one SSRC, a
//! marker stated, a numbering left and taken up again by the same stream or
//! another one on the same clock.

use std::time::Duration;

use rtp_player_core::{Opening, RtpStep, Script, Stream, StreamConfig, ToneEvent, Verb};

use crate::wire::{markers, ms, played, run, stream, Rtp};

const FRAME: usize = 160;

fn frames(count: usize) -> Verb {
    Verb::Say(vec![0; FRAME * count])
}

fn on(s: &mut Stream, script: Script, now: Duration) -> Vec<Rtp> {
    let play = s.play_on(script, now);
    run(s, play, now).iter().map(Rtp::of).collect()
}

#[test]
fn a_leap_moves_the_timestamp_and_the_sequence_under_the_same_ssrc() {
    let script = Script::new()
        .then(frames(1))
        .then(Verb::Leap { ticks: 480_000, numbers: 1000 })
        .then(frames(2));
    let packets = played(script, Duration::ZERO);
    let [before, after, next] = &packets[..] else { panic!("three packets: {packets:?}") };
    assert_eq!(after.ssrc, before.ssrc);
    assert_eq!(after.timestamp, before.timestamp.wrapping_add(160 + 480_000));
    assert_eq!(after.seq, before.seq.wrapping_add(1 + 1000));
    assert_eq!(next.timestamp, after.timestamp.wrapping_add(160), "it goes on from there");
    assert_eq!(next.seq, after.seq.wrapping_add(1));
    assert_eq!(markers(&packets), [true, false, false], "a leap states no marker");
}

/// A numbering opened at the end of both its fields goes on at their start
/// (RFC 3550 §5.1), whenever its first play comes and whatever said nothing
/// before; the one a restart draws after it is its own.
#[test]
fn a_stated_opening_wraps_both_fields() {
    let opening = Some(Opening { seq: 65_534, timestamp: u32::MAX - 159 });
    let mut s = Stream::new(StreamConfig { opening, ..Default::default() }, 7, ms(40)).unwrap();
    assert!(on(&mut s, Script::new(), ms(60)).is_empty());
    let packets = on(&mut s, Script::new().then(frames(3)), ms(900));
    let numbers = |p: &Rtp| (p.seq, p.timestamp);
    let wrapped: Vec<_> = packets.iter().map(numbers).collect();
    assert_eq!(wrapped, [(65_534, u32::MAX - 159), (65_535, 0), (0, 160)]);
    let restarted = on(&mut s, Script::new().then(Verb::Restart).then(frames(1)), ms(960));
    assert_ne!(numbers(&restarted[0]), (1, 320));
}

#[test]
fn a_play_begins_past_the_finals_of_the_event_it_cuts_and_past_its_opening() {
    let mut s = stream();
    let tone = ToneEvent::new(5, ms(200), 10).unwrap();
    let cut = s.play(Script::new().then(Verb::Event(tone)), Duration::ZERO);
    let mut now = Duration::ZERO;
    while now < ms(50) {
        if let RtpStep::Wait(until) = s.next_rtp(now, cut) {
            now = until;
        }
    }
    let opening = Script::new().then(Verb::Restart).then(Verb::Silence(ms(40)));
    let play = s.play(opening.then(frames(2)), ms(50));
    assert_eq!(s.began(play), None, "the finals go first");
    let packets: Vec<Rtp> = run(&mut s, play, ms(50)).iter().map(Rtp::of).collect();
    let began = s.began(play).unwrap();
    let first = &packets[packets.len() - 2];
    let stands = (began.ssrc.get(), began.seq.get(), began.timestamp.get());
    assert_eq!(stands, (first.ssrc, first.seq, first.timestamp));
    assert_ne!(first.ssrc, packets[0].ssrc);
    assert_eq!(began.after, ms(3 * 20 + 40), "the finals, and its silence");
    assert_eq!(s.began(cut), None);
}

#[test]
fn a_leap_goes_backwards() {
    let script = Script::new()
        .then(frames(1))
        .then(Verb::Leap { ticks: -8000, numbers: -50 })
        .then(frames(1));
    let packets = played(script, Duration::ZERO);
    let [before, after] = &packets[..] else { panic!("two packets: {packets:?}") };
    assert_eq!(after.timestamp, before.timestamp.wrapping_add(160).wrapping_sub(8000));
    assert_eq!(after.seq, before.seq.wrapping_add(1).wrapping_sub(50));
}

#[test]
fn a_stated_marker_holds_for_one_audio_packet() {
    let set = Script::new().then(frames(1)).then(Verb::Marker(true)).then(frames(2));
    assert_eq!(markers(&played(set, Duration::ZERO)), [true, true, false]);
    let unset =
        Script::new().then(Verb::Marker(false)).then(frames(1)).then(Verb::Restart).then(frames(1));
    assert_eq!(markers(&played(unset, Duration::ZERO)), [false, true]);
}

#[test]
fn a_stream_returns_to_the_numbering_it_left() {
    let mut s = stream();
    let first = on(&mut s, Script::new().then(frames(1)), Duration::ZERO);
    let left = s.numbering().clone();
    let second = on(&mut s, Script::new().then(Verb::Restart).then(frames(5)), ms(20));
    let back = on(&mut s, Script::new().then(Verb::Number(left)).then(frames(1)), ms(120));
    assert_ne!(second[0].ssrc, first[0].ssrc);
    assert_eq!(back[0].ssrc, first[0].ssrc);
    assert_eq!(back[0].seq, first[0].seq.wrapping_add(1), "its own count");
    assert_eq!(back[0].timestamp, first[0].timestamp.wrapping_add(960), "the 120 ms since");
    assert!(back[0].marker, "another source's audio came between");
}

#[test]
fn another_stream_on_the_same_clock_goes_on_in_a_numbering() {
    let mut s = stream();
    let first = on(&mut s, Script::new().then(frames(1)), Duration::ZERO);
    let mut other = Stream::new(StreamConfig::default(), 99, ms(10)).unwrap();
    let script = Script::new().then(Verb::Number(s.numbering().clone())).then(frames(1));
    let moved = on(&mut other, script, ms(20));
    assert_eq!(moved[0].ssrc, first[0].ssrc);
    assert_eq!(moved[0].seq, first[0].seq.wrapping_add(1));
    assert_eq!(moved[0].timestamp, first[0].timestamp.wrapping_add(160));
}

#[test]
fn a_play_started_within_a_packet_time_of_the_last_frame_goes_on_without_a_gap() {
    let mut s = stream();
    let first = on(&mut s, Script::new().then(frames(1)), Duration::ZERO);
    let near = on(&mut s, Script::new().then(frames(1)), ms(25));
    assert_eq!(near[0].timestamp, first[0].timestamp.wrapping_add(160));
    assert!(!near[0].marker);
    let far = on(&mut s, Script::new().then(frames(1)), ms(60));
    assert_eq!(far[0].timestamp, first[0].timestamp.wrapping_add(480), "a whole packet time late");
    assert!(far[0].marker);
}
