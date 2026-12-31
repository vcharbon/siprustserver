use std::sync::Arc;

use pivot_interpreter::Recording;
use pivot_schema::bundle::Dir;

use super::*;
use crate::media::keep::tests::{keeping, samples_of, two_streams, Bundle};
use crate::spec::DEFAULT_AUDIO_MAX_BYTES;

/// The start of the first of the two streams [`two_streams`] plays.
fn start_of(runs: &[LegRun], play: usize) -> &StreamStart {
    &runs[0].plan.plays[play].stream.start
}

/// The clock of a run whose streams' start step is recorded at 1 s, repeated
/// at 1.05 s, and whose last message is at `last_ms`.
fn clock(runs: &[LegRun], last_ms: u64) -> RunClock {
    let recording = Recording::new(Arc::new(sip_message::CustomParser::built()));
    recording.push("A", Dir::Out, 0, "INVITE\r\n", None, None);
    for at_us in [1_000_000, 1_050_000] {
        recording.push("A", Dir::Out, at_us, "ACK\r\n", Some(&start_of(runs, 0).step), None);
    }
    recording.push("B", Dir::In, last_ms * 1000, "BYE\r\n", None, None);
    RunClock::of(&recording.legs())
}

/// The two streams kept, the second falling due 100 ms after the first, over
/// a run that lasts `last_ms`, under `max_bytes`.
fn kept(out: &Bundle, last_ms: u64, max_bytes: u64) -> MediaReport {
    let (trace, mut runs, mut report) = two_streams();
    for (at, after_us) in [(0, 40_000), (1, 140_000)] {
        runs[0].plan.plays[at].stream.start.after_us = after_us;
    }
    keep::keep(&out.0, &mut report, &trace, &runs, keeping(max_bytes)).unwrap();
    keep(&out.0, &mut report, &trace, &runs, &clock(&runs, last_ms)).unwrap();
    report
}

/// Each stretch of one level in `samples`: the level, and how many ms.
fn levels(samples: &[i16]) -> Vec<(i16, usize)> {
    samples.chunk_by(|a, b| a == b).map(|run| (run[0], run.len() / 8)).collect()
}

#[test]
fn a_leg_s_file_lasts_the_call_and_adds_what_it_heard_at_once_at_its_place() {
    let out = Bundle::new("listeners");
    let report = kept(&out, 3_000, DEFAULT_AUDIO_MAX_BYTES);
    let audio = report.audio_kept.unwrap();
    let heard_by = |leg: &str| ListenerAudio {
        leg: leg.into(),
        file: format!("media/heard-by-{leg}.wav"),
        samples: 24_000,
        rate: 8000,
    };
    assert_eq!(audio.listeners, [heard_by("A"), heard_by("B")]);
    assert_eq!((audio.dropped_listeners.len(), audio.left_out.len()), (0, 0));
    assert_eq!(out.kept(), ["heard-by-A.wav", "heard-by-B.wav", "stream-0.wav", "stream-1.wav"]);
    let of = |leg: &str| levels(&samples_of(&out.0.join(heard_by(leg).file)));
    assert_eq!(of("B"), [(0, 1040), (300, 100), (600, 100), (300, 100), (0, 1660)]);
    assert_eq!(of("A"), [(0, 3000)], "nobody talked to it");
}

#[test]
fn a_leg_that_heard_audio_past_the_last_message_has_a_file_as_long_as_that() {
    let out = Bundle::new("listeners-past");
    kept(&out, 1_100, DEFAULT_AUDIO_MAX_BYTES);
    assert_eq!(samples_of(&out.0.join("media/heard-by-B.wav")).len(), 1340 * 8);
}

#[test]
fn the_listeners_files_share_a_bound_of_their_own_and_one_past_it_is_named() {
    let out = Bundle::new("listeners-bound");
    let report = kept(&out, 3_000, 2 * wave::file_bytes(24_000) - 1);
    let audio = report.audio_kept.unwrap();
    assert_eq!(audio.dropped_listeners, ["B"]);
    assert_eq!(audio.dropped_streams, 0, "the files per stream lose no place to them");
    assert_eq!(out.kept(), ["heard-by-A.wav", "stream-0.wav", "stream-1.wav"]);
}

#[test]
fn a_stream_whose_audio_reached_its_listener_changed_is_left_out_with_the_reason() {
    let out = Bundle::new("listeners-left-out");
    let (trace, mut runs, mut report) = two_streams();
    runs[1].tape.packets.retain(|packet| packet.ssrc.get() == 0xA);
    keep::keep(&out.0, &mut report, &trace, &runs, keeping(DEFAULT_AUDIO_MAX_BYTES)).unwrap();
    keep(&out.0, &mut report, &trace, &runs, &clock(&runs, 3_000)).unwrap();
    let left_out = report.audio_kept.unwrap().left_out;
    assert_eq!(left_out.iter().map(|one| one.stream).collect::<Vec<_>>(), [1]);
    assert!(left_out[0].why.contains("other audio"), "{left_out:?}");
}

#[test]
fn a_leg_s_name_is_written_in_letters_a_file_name_takes() {
    assert_eq!(name_of("B-1"), "heard-by-B-1.wav");
    assert_eq!(name_of("../x y"), "heard-by-.._x_y.wav");
    assert!(is_kept(&name_of("../x y")));
}

#[test]
fn what_one_socket_played_out_is_never_doubled_and_what_two_did_is_added() {
    let on = |socket: &str, at| Heard {
        leg: "B".into(),
        track: (Some(socket.into()), 0),
        at,
        samples: vec![5; 4],
    };
    let (first, over_it, elsewhere) = (on("a", 0), on("a", 2), on("b", 5));
    assert_eq!(mixed(vec![&first, &elsewhere, &over_it], 10), [5, 5, 5, 5, 5, 10, 5, 5, 5, 0]);
}
