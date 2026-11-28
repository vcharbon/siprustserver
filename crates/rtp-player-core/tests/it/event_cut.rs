//! A play that replaces one sending an event ends that event first: its
//! three finals, with the E bit, at the duration it reached (RFC 4733
//! §2.5.1.2, §2.5.1.4), then the new play's script.

use std::time::Duration;

use rtp_player_core::{Packet, PlayId, RtpStep, Script, Stream, ToneEvent, Verb};

use crate::wire::{ms, run, stream, Rtp};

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
