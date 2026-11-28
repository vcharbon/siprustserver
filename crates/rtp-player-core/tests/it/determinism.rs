//! One seed, one sequence of bytes: a script run twice from a seed gives the
//! same packets, and another seed another SSRC, sequence and timestamp.

use std::time::Duration;

use rtp_player_core::{Packet, Script, Stream, StreamConfig, ToneEvent, Verb};

use crate::wire::{ms, run, Rtp};

fn bytes_of(seed: u64) -> Vec<Packet> {
    let script = Script::say(vec![1000; 400])
        .then(Verb::Silence(ms(60)))
        .then(Verb::Event(ToneEvent::new(9, ms(60), 12).unwrap()))
        .then(Verb::Restart)
        .then(Verb::Say(vec![-1000; 320]));
    let mut s = Stream::new(StreamConfig::default(), seed, Duration::ZERO).unwrap();
    let play = s.play(script, Duration::ZERO);
    run(&mut s, play, Duration::ZERO)
}

#[test]
fn a_script_run_twice_from_one_seed_gives_the_same_bytes() {
    let once = bytes_of(42);
    assert_eq!(once.len(), 3 + 5 + 2);
    assert_eq!(once, bytes_of(42));
}

#[test]
fn another_seed_draws_another_ssrc_sequence_and_timestamp() {
    let one = Rtp::of(&bytes_of(42)[0]);
    let other = Rtp::of(&bytes_of(43)[0]);
    assert_ne!(one.ssrc, other.ssrc);
    assert_ne!(one.seq, other.seq);
    assert_ne!(one.timestamp, other.timestamp);
    assert_eq!(one.payload, other.payload, "the media is the script's");
}
