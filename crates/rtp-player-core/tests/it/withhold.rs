//! A stream that withholds (a sending direction its session closed, RFC
//! 3264 §5.1): the packets due meanwhile are not written, their time
//! passes, the sequence numbers go on from the last packet sent, and the
//! first audio packet sent after starts a talkspurt.

use std::time::Duration;

use rtp_player_core::{RtpStep, Script};

use crate::wire::{instants, markers, ms, seq_steps, stream, timestamp_steps, Rtp};

#[test]
fn packets_due_while_withheld_are_not_written_and_take_no_sequence_number() {
    let mut s = stream();
    let play = s.play(Script::say(vec![0; 160 * 10]), Duration::ZERO);
    let mut sent = Vec::new();
    let mut withheld = 0;
    for at in 0..10u64 {
        s.withhold((3..6).contains(&at));
        match s.next_rtp(ms(at * 20), play) {
            RtpStep::Send(packet) => sent.push(Rtp::of(&packet)),
            RtpStep::Withheld => withheld += 1,
            other => panic!("a packet is due at {} ms: {other:?}", at * 20),
        }
    }
    assert_eq!(withheld, 3);
    assert_eq!(instants(&sent), [0, 20, 40, 120, 140, 160, 180].map(ms));
    assert_eq!(seq_steps(&sent), [0, 1, 2, 3, 4, 5, 6]);
    assert_eq!(timestamp_steps(&sent), [0, 160, 320, 960, 1120, 1280, 1440]);
    assert_eq!(markers(&sent), [true, false, false, true, false, false, false]);
}
