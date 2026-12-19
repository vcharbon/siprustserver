//! The SSRC is drawn at the stream's start, kept across every verb but a
//! restart, and a restart draws a new SSRC, sequence and timestamp
//! (RFC 3550 §5.1, §8).

use std::time::Duration;

use rtp_player_core::{Script, ToneEvent, Verb};

use crate::wire::{markers, ms, played, stream, Rtp};

#[test]
fn the_ssrc_is_kept_across_a_silence_a_hold_and_an_event() {
    let mut s = stream();
    let ssrc = s.ssrc().get();
    let script = Script::say(vec![0; 160])
        .then(Verb::Silence(ms(40)))
        .then(Verb::Event(ToneEvent::new(1, ms(20), 10).unwrap()))
        .then(Verb::Hold);
    let play = s.play(script, Duration::ZERO);
    let packets: Vec<Rtp> =
        crate::wire::run(&mut s, play, Duration::ZERO).iter().map(Rtp::of).collect();
    assert!(s.resume(ms(500)));
    assert_eq!(packets.len(), 1 + 3, "one frame, then the event's one update sent three times");
    assert!(packets.iter().all(|p| p.ssrc == ssrc), "{packets:?}");
}

#[test]
fn a_restart_draws_a_new_ssrc_sequence_and_timestamp() {
    let script = Script::say(vec![0; 160]).then(Verb::Restart).then(Verb::Say(vec![0; 160]));
    let packets = played(script, Duration::ZERO);
    let [before, after] = &packets[..] else { panic!("two packets: {packets:?}") };
    assert_ne!(after.ssrc, before.ssrc);
    assert_ne!(after.seq, before.seq.wrapping_add(1), "the sequence starts anew");
    assert_ne!(after.timestamp, before.timestamp.wrapping_add(160), "the timestamp starts anew");
    assert_eq!(markers(&packets), [true, true], "each numbering's first packet");
    assert_eq!(after.at, ms(20), "the timeline goes on");
}

#[test]
fn the_audio_after_a_restart_continues_its_new_numbering() {
    let script = Script::new().then(Verb::Restart).then(Verb::Say(vec![0; 480]));
    let packets = played(script, Duration::ZERO);
    let steps: Vec<u16> = packets.iter().map(|p| p.seq.wrapping_sub(packets[0].seq)).collect();
    assert_eq!(steps, [0, 1, 2]);
    assert!(packets.iter().all(|p| p.ssrc == packets[0].ssrc));
}
