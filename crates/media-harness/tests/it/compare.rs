//! The frame-by-frame comparison on stated audio: a copy is sought from the
//! instant its frame was sent to one second after, only forward of the copy
//! before; a frame with no energy takes the verdict of its neighbour; the
//! frames of a stream are its audio packets alone.

use std::time::Duration;

use media_harness::audio::{heard_frames, sent_frames, HeardAudio, SentFrame, LATEST_HEARD};
use media_harness::{reference_clip, ClipName};
use rtp_player_core::{Codec, Script, ToneEvent, Verb};

use crate::reoriginated::sent;

const FRAME: usize = 160;

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// Bob's first `n` frames, each sent 20 ms after the one before from 0.
fn frames(n: usize) -> Vec<SentFrame> {
    let clip = reference_clip(ClipName::Bob);
    clip.chunks(FRAME)
        .take(n)
        .zip(0u64..)
        .map(|(samples, k)| SentFrame { at: ms(20 * k), samples: samples.to_vec() })
        .collect()
}

/// The frames of `sent` at the indices `order` names, end to end, heard
/// from `from`.
fn heard_of(sent: &[SentFrame], order: &[usize]) -> Vec<i16> {
    order.iter().flat_map(|n| sent[*n].samples.clone()).collect()
}

fn verdicts(sent: &[SentFrame], from: Duration, heard: &[i16]) -> Vec<bool> {
    heard_frames(sent, HeardAudio { from, samples: heard }).iter().map(Option::is_some).collect()
}

#[test]
fn a_copy_is_heard_from_its_sending_up_to_one_second_after_and_at_the_instant_it_plays() {
    let sent = frames(5);
    let heard = heard_of(&sent, &[0, 1, 2, 3, 4]);
    let found = heard_frames(&sent, HeardAudio { from: ms(900), samples: &heard });
    assert_eq!(found, [900, 920, 940, 960, 980].map(|n| Some(ms(n))));
    assert_eq!(verdicts(&sent, LATEST_HEARD + ms(1), &heard), [false; 5]);
    assert_eq!(verdicts(&sent, LATEST_HEARD, &heard), [true; 5]);
}

#[test]
fn a_copy_that_plays_before_its_frame_was_sent_is_not_heard() {
    let mut sent = frames(3);
    for frame in &mut sent {
        frame.at += ms(100);
    }
    assert_eq!(verdicts(&sent, ms(99), &heard_of(&sent, &[0, 1, 2])), [false; 3]);
    assert_eq!(verdicts(&sent, ms(100), &heard_of(&sent, &[0, 1, 2])), [true; 3]);
}

#[test]
fn a_delay_that_grows_mid_stream_is_followed() {
    let sent = frames(5);
    let heard = [heard_of(&sent, &[0, 1]), vec![0; 3 * FRAME / 2], heard_of(&sent, &[2, 3, 4])];
    let found = heard_frames(&sent, HeardAudio { from: ms(40), samples: &heard.concat() });
    assert_eq!(found, [40, 60, 110, 130, 150].map(|n| Some(ms(n))));
}

#[test]
fn copies_heard_out_of_order_are_followed_forward_only() {
    let sent = frames(4);
    let heard = heard_of(&sent, &[0, 2, 1, 3]);
    assert_eq!(verdicts(&sent, ms(50), &heard), [true, true, false, true]);
}

#[test]
fn a_frame_with_no_energy_takes_the_verdict_of_the_frame_before_or_at_the_start_after() {
    let mut sent = frames(5);
    sent[0].samples = vec![0; FRAME];
    sent[3].samples = vec![0; FRAME];
    let whole = heard_of(&sent, &[0, 1, 2, 3, 4]);
    assert_eq!(verdicts(&sent, ms(30), &whole), [true; 5]);
    let without_two = heard_of(&sent, &[0, 1]);
    assert_eq!(verdicts(&sent, ms(30), &without_two), [true, true, false, false, false]);
    let without_one = [vec![0; 2 * FRAME], heard_of(&sent, &[2, 3, 4])].concat();
    assert_eq!(verdicts(&sent, ms(30), &without_one), [false, false, true, true, true]);
}

#[test]
fn a_stream_s_frames_are_its_audio_packets_decoded_at_their_instants() {
    let said: Vec<i16> = reference_clip(ClipName::Alice)[..2 * FRAME].to_vec();
    let script =
        Script::say(said.clone()).then(Verb::Event(ToneEvent::new(1, ms(60), 10).unwrap()));
    let packets = sent(Codec::Pcma, script);
    let frames = sent_frames(&packets, Codec::Pcma);
    let decoded: Vec<i16> =
        Codec::Pcma.encode(&said).iter().map(|o| rtp_player_core::alaw_decode(*o)).collect();
    assert!(packets.len() > 2, "the event's packets were sent");
    assert_eq!(frames.iter().map(|f| f.at).collect::<Vec<_>>(), [ms(0), ms(20)]);
    assert_eq!(frames.into_iter().flat_map(|f| f.samples).collect::<Vec<i16>>(), decoded);
    assert!(sent_frames(&packets, Codec::Pcmu).is_empty(), "the other law is no frame");
}
