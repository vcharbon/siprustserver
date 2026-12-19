//! Saying PCM, staying silent and holding: one frame per packet time, the
//! sequence stepping by one, the timestamp following elapsed time, and the
//! marker on the first packet of each talkspurt (RFC 3550 §5.1, RFC 3551
//! §4.1).

use std::time::Duration;

use rtp_player_core::{Codec, RtpStep, Script, Stream, StreamConfig, Verb};

use crate::wire::{
    instants, markers, ms, played, run, seq_steps, stream, timestamp_steps, Rtp, SEED,
};

#[test]
fn a_say_sends_one_frame_per_packet_time_from_the_play_instant() {
    let packets = played(Script::say(vec![0; 480]), ms(1000));
    assert_eq!(instants(&packets), [ms(1000), ms(1020), ms(1040)]);
    assert_eq!(seq_steps(&packets), [0, 1, 2]);
    assert_eq!(timestamp_steps(&packets), [0, 160, 320]);
    assert_eq!(markers(&packets), [true, false, false]);
    for packet in &packets {
        assert_eq!(packet.payload_type, 0, "PCMU");
        assert_eq!(packet.payload, [0xff; 160], "μ-law silence is 0xff");
        assert_eq!(packet.ssrc, packets[0].ssrc);
    }
}

#[test]
fn a_pcma_stream_sends_payload_type_8() {
    let config = StreamConfig { codec: Codec::Pcma, ..StreamConfig::default() };
    let mut s = Stream::new(config, SEED, Duration::ZERO).unwrap();
    let play = s.play(Script::say(vec![0; 160]), Duration::ZERO);
    let packets: Vec<Rtp> = run(&mut s, play, Duration::ZERO).iter().map(Rtp::of).collect();
    assert_eq!(packets.len(), 1);
    assert_eq!(packets[0].payload_type, 8);
    assert_eq!(packets[0].payload, [0xd5; 160], "A-law silence is 0xd5");
}

#[test]
fn a_short_last_frame_is_sent_as_it_is() {
    let packets = played(Script::say(vec![0; 200]), Duration::ZERO);
    let lengths: Vec<usize> = packets.iter().map(|p| p.payload.len()).collect();
    assert_eq!(lengths, [160, 40]);
}

#[test]
fn after_a_silence_the_sequence_continues_the_timestamp_jumps_and_the_marker_is_set() {
    let script =
        Script::say(vec![0; 320]).then(Verb::Silence(ms(100))).then(Verb::Say(vec![0; 160]));
    let packets = played(script, Duration::ZERO);
    assert_eq!(instants(&packets), [ms(0), ms(20), ms(140)]);
    assert_eq!(seq_steps(&packets), [0, 1, 2]);
    assert_eq!(timestamp_steps(&packets), [0, 160, 320 + 800], "the 100 ms are 800 ticks");
    assert_eq!(markers(&packets), [true, false, true]);
}

#[test]
fn a_hold_sends_nothing_until_resumed_then_starts_a_talkspurt() {
    let mut s = stream();
    let script = Script::say(vec![0; 160]).then(Verb::Hold).then(Verb::Say(vec![0; 160]));
    let play = s.play(script, Duration::ZERO);
    let before = run(&mut s, play, Duration::ZERO);
    assert_eq!(before.len(), 1);
    assert_eq!(s.next_rtp(ms(900), play), RtpStep::Held, "held, nothing due");
    assert!(s.resume(ms(1000)));
    assert!(!s.resume(ms(1000)), "a stream not held is not resumed");
    let after = run(&mut s, play, ms(1000));
    let packets: Vec<Rtp> = before.iter().chain(&after).map(Rtp::of).collect();
    assert_eq!(instants(&packets), [ms(0), ms(1000)]);
    assert_eq!(seq_steps(&packets), [0, 1]);
    assert_eq!(timestamp_steps(&packets), [0, 8000], "one second of the 8 kHz clock");
    assert_eq!(markers(&packets), [true, true]);
}

#[test]
fn a_play_ends_at_its_last_packet_and_the_next_play_continues_its_talkspurt() {
    let mut s = stream();
    let first = s.play(Script::say(vec![0; 320]), Duration::ZERO);
    let mut sent = run(&mut s, first, Duration::ZERO);
    assert_eq!(s.next_rtp(ms(20), first), RtpStep::Done, "over at its last packet's instant");
    let second = s.play(Script::say(vec![0; 160]), ms(20));
    sent.extend(run(&mut s, second, ms(20)));
    let third = s.play(Script::say(vec![0; 160]), ms(1000));
    sent.extend(run(&mut s, third, ms(1000)));
    let packets: Vec<Rtp> = sent.iter().map(Rtp::of).collect();
    assert_eq!(instants(&packets), [ms(0), ms(20), ms(40), ms(1000)]);
    assert_eq!(seq_steps(&packets), [0, 1, 2, 3]);
    assert_eq!(timestamp_steps(&packets), [0, 160, 320, 8000]);
    assert_eq!(markers(&packets), [true, false, false, true]);
}

#[test]
fn a_play_ending_in_a_silence_ends_with_it() {
    let mut s = stream();
    let play = s.play(Script::say(vec![0; 160]).then(Verb::Silence(ms(500))), Duration::ZERO);
    assert!(matches!(s.next_rtp(Duration::ZERO, play), RtpStep::Send(_)));
    assert_eq!(s.next_rtp(ms(100), play), RtpStep::Wait(ms(520)));
    assert_eq!(s.next_rtp(ms(520), play), RtpStep::Done);
}

#[test]
fn a_play_during_the_trailing_silence_of_the_one_before_starts_at_once() {
    let mut s = stream();
    let first = s.play(Script::say(vec![0; 160]).then(Verb::Silence(ms(10_000))), Duration::ZERO);
    assert!(matches!(s.next_rtp(Duration::ZERO, first), RtpStep::Send(_)));
    let second = s.play(Script::say(vec![0; 160]), ms(1000));
    let packets: Vec<Rtp> = run(&mut s, second, ms(1000)).iter().map(Rtp::of).collect();
    assert_eq!(instants(&packets), [ms(1000)], "the frame before ended at 20 ms");
    assert_eq!(markers(&packets), [true]);
}

#[test]
fn a_play_during_a_silence_inside_the_one_before_starts_at_once() {
    let mut s = stream();
    let script =
        Script::say(vec![0; 160]).then(Verb::Silence(ms(10_000))).then(Verb::Say(vec![0; 160]));
    let first = s.play(script, Duration::ZERO);
    assert!(matches!(s.next_rtp(Duration::ZERO, first), RtpStep::Send(_)));
    let second = s.play(Script::say(vec![0; 160]), ms(1000));
    let packets: Vec<Rtp> = run(&mut s, second, ms(1000)).iter().map(Rtp::of).collect();
    assert_eq!(instants(&packets), [ms(1000)], "the frame before ended at 20 ms");
}

#[test]
fn a_later_play_replaces_the_one_before() {
    let mut s = stream();
    let first = s.play(Script::say(vec![0; 16_000]), Duration::ZERO);
    assert!(matches!(s.next_rtp(Duration::ZERO, first), RtpStep::Send(_)));
    let second = s.play(Script::say(vec![0; 160]), ms(5));
    assert_eq!(s.next_rtp(ms(20), first), RtpStep::Done);
    let packets: Vec<Rtp> = run(&mut s, second, ms(5)).iter().map(Rtp::of).collect();
    assert_eq!(instants(&packets), [ms(20)], "after the frame already sent");
}

#[test]
fn a_stopped_stream_ends_its_play() {
    let mut s = stream();
    let play = s.play(Script::say(vec![0; 16_000]), Duration::ZERO);
    assert!(matches!(s.next_rtp(Duration::ZERO, play), RtpStep::Send(_)));
    s.stop();
    assert_eq!(s.next_rtp(ms(20), play), RtpStep::Done);
}
