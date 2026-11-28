//! A play that replaces one sending an event ends that event first: its
//! three finals, with the E bit, at the duration it reached (RFC 4733
//! §2.5.1.2, §2.5.1.4), then the new play's script.

use std::time::Duration;

use rtp_player_core::{Packet, PlayId, RtpStep, Script, Stream, ToneEvent, Verb};

use crate::wire::{markers, ms, run, stream, Rtp};

/// The first `n` packets of `play` from `from`, and the instant the last
/// one was due.
fn take(s: &mut Stream, play: PlayId, from: Duration, n: usize) -> (Vec<Packet>, Duration) {
    let mut now = from;
    let mut sent = Vec::new();
    for _ in 0..100_000 {
        if sent.len() == n {
            return (sent, now);
        }
        match s.next_rtp(now, play) {
            RtpStep::Send(packet) => sent.push(packet),
            RtpStep::Wait(at) => now = at,
            step => panic!("{n} packets are due before {step:?}"),
        }
    }
    panic!("never {n} packets");
}

fn event_play(s: &mut Stream, length: Duration) -> PlayId {
    let tone = ToneEvent::new(7, length, 15).unwrap();
    s.play(Script::new().then(Verb::Event(tone)), Duration::ZERO)
}

#[test]
fn a_play_replacing_one_in_an_event_sends_its_finals_at_the_duration_reached() {
    let mut s = stream();
    let first = event_play(&mut s, ms(200));
    let (before, now) = take(&mut s, first, Duration::ZERO, 2);
    let second = s.play(Script::say(vec![0; 160]), now);
    let after = run(&mut s, second, now);
    let packets: Vec<Rtp> = before.iter().chain(&after).map(Rtp::of).collect();

    let blocks: Vec<(u16, bool)> =
        packets[..5].iter().map(|p| (p.event().duration, p.event().end)).collect();
    assert_eq!(blocks, [(160, false), (320, false), (320, true), (320, true), (320, true)]);
    assert!(packets[..5].iter().all(|p| p.timestamp == packets[0].timestamp));
    assert_eq!(packets[5].payload_type, 0, "then the new play's audio");
    assert_eq!(packets[5].at, ms(100));
    assert_eq!(packets.len(), 6);
}

#[test]
fn a_cut_after_the_first_event_packet_sets_the_marker_on_none_of_its_finals() {
    let mut s = stream();
    let first = event_play(&mut s, ms(200));
    let (before, sent_at) = take(&mut s, first, Duration::ZERO, 1);
    let cut_at = sent_at + ms(5);
    let second = s.play(Script::new(), cut_at);
    let after = run(&mut s, second, cut_at);
    let packets: Vec<Rtp> = before.iter().chain(&after).map(Rtp::of).collect();
    assert_eq!(markers(&packets), [true, false, false, false], "M on the event's first packet");
    let ends: Vec<bool> = packets.iter().map(|p| p.event().end).collect();
    assert_eq!(ends, [false, true, true, true]);
}

#[test]
fn a_second_play_before_the_finals_changes_nothing_of_the_first_cut() {
    let mut s = stream();
    let first = event_play(&mut s, ms(200));
    let (before, sent_at) = take(&mut s, first, Duration::ZERO, 2);
    s.play(Script::new(), sent_at + ms(5));
    let third = s.play(Script::new(), sent_at + ms(10));
    let after: Vec<Rtp> = run(&mut s, third, sent_at + ms(10)).iter().map(Rtp::of).collect();
    let reached = Rtp::of(&before[1]).event().duration;
    assert_eq!(reached, 320);
    let finals: Vec<(u16, bool, bool)> =
        after.iter().map(|p| (p.event().duration, p.event().end, p.marker)).collect();
    assert_eq!(finals, [(320 + 40, true, false); 3], "the 5 ms past the last update, then no more");
}

#[test]
fn a_cut_during_finals_with_the_e_bit_leaves_them_as_they_were() {
    let mut s = stream();
    let first = event_play(&mut s, ms(50));
    let (before, sent_at) = take(&mut s, first, Duration::ZERO, 3);
    assert!(Rtp::of(&before[2]).event().end, "the first final at 50 ms");
    let second = s.play(Script::new(), sent_at + ms(5));
    let after: Vec<Rtp> = run(&mut s, second, sent_at + ms(5)).iter().map(Rtp::of).collect();
    let finals: Vec<(Duration, u16, bool)> =
        after.iter().map(|p| (p.at, p.event().duration, p.event().end)).collect();
    assert_eq!(finals, [(ms(70), 400, true), (ms(90), 400, true)]);
}

#[test]
fn a_play_replacing_an_event_that_sent_nothing_sends_none_of_it() {
    let mut s = stream();
    event_play(&mut s, ms(200));
    let second = s.play(Script::say(vec![0; 160]), Duration::ZERO);
    let packets: Vec<Rtp> = run(&mut s, second, Duration::ZERO).iter().map(Rtp::of).collect();
    assert_eq!(packets.len(), 1);
    assert_eq!(packets[0].payload_type, 0);
}

#[test]
fn a_play_replacing_one_between_two_segments_ends_the_event_at_the_first() {
    let mut s = stream();
    let first = event_play(&mut s, ms(10_000));
    let (before, now) = take(&mut s, first, Duration::ZERO, 412);
    let second = s.play(Script::new(), now);
    let after: Vec<Rtp> = run(&mut s, second, now).iter().map(Rtp::of).collect();
    let start = Rtp::of(&before[0]).timestamp;
    let blocks: Vec<(u32, u16, bool)> =
        after.iter().map(|p| (p.timestamp, p.event().duration, p.event().end)).collect();
    assert_eq!(blocks, [(start, 65_535, true); 3], "the first segment's final, now the last");
}

#[test]
fn a_play_replacing_one_in_a_segments_finals_sends_them_again_with_the_e_bit() {
    let mut s = stream();
    let first = event_play(&mut s, ms(10_000));
    let (before, now) = take(&mut s, first, Duration::ZERO, 410);
    assert_eq!(Rtp::of(&before[409]).event().duration, 65_535, "the first segment's final");
    let second = s.play(Script::new(), now);
    let after: Vec<Rtp> = run(&mut s, second, now).iter().map(Rtp::of).collect();
    let start = Rtp::of(&before[0]).timestamp;
    let blocks: Vec<(u32, u16, bool, bool)> =
        after.iter().map(|p| (p.timestamp, p.event().duration, p.event().end, p.marker)).collect();
    assert_eq!(blocks, [(start, 65_535, true, false); 3], "the event ends with its first segment");
}
