use std::sync::Arc;
use std::time::Duration;

use pivot_interpreter::Recording;
use pivot_schema::bundle::Dir;
use rtp_trace::MediaRecord;

use super::*;
use crate::media::keep::tests::{keeping, samples_of, two_streams, Bundle};
use crate::spec::DEFAULT_AUDIO_MAX_BYTES;

/// The clock of a run whose legs' first message is recorded 1 s after its
/// start, and whose last one at `last_ms`.
fn clock(last_ms: u64) -> RunClock {
    let recording = Recording::new(Arc::new(sip_message::CustomParser::built()));
    for leg in ["A", "B"] {
        recording.push(leg, Dir::Out, 1_000_000, "INVITE\r\n", None, None);
    }
    recording.push("B", Dir::In, last_ms * 1000, "BYE\r\n", None, None);
    RunClock::of(&recording.legs())
}

/// Bob's endpoint heard two sources from 41 ms after his leg's first message
/// on, the second one 100 ms after the first, each for 200 ms: kept over a run
/// that lasts `last_ms`, under `max_bytes`.
fn kept(out: &Bundle, last_ms: u64, max_bytes: u64) -> MediaReport {
    let (trace, mut runs, mut report) = two_streams();
    for packet in &mut runs[1].tape.packets {
        packet.at += Duration::from_millis(if packet.ssrc.get() == 0xB { 140 } else { 40 });
    }
    let at = |record: &MediaRecord| if record.seen.ssrc().unwrap().get() == 0xB { 140 } else { 40 };
    let records = trace.records().iter().map(|r| MediaRecord { at_ms: r.at_ms + at(r), ..*r });
    let trace = MediaTrace::new(records.collect());
    keep::keep(&out.0, &mut report, &trace, &runs, keeping(max_bytes)).unwrap();
    keep(&out.0, &mut report, &trace, &runs, &clock(last_ms)).unwrap();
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
        audio: Some(ListenerFile {
            file: format!("media/heard-by-{leg}.wav"),
            samples: 24_000,
            rate: 8000,
        }),
        lacks: Vec::new(),
    };
    assert_eq!(audio.listeners, [heard_by("A"), heard_by("B")]);
    assert_eq!(out.kept(), ["heard-by-A.wav", "heard-by-B.wav", "stream-0.wav", "stream-1.wav"]);
    let of = |leg: &str| levels(&samples_of(&out.0.join(format!("media/heard-by-{leg}.wav"))));
    assert_eq!(of("B"), [(0, 1041), (300, 100), (600, 100), (300, 100), (0, 1659)]);
    assert_eq!(of("A"), [(0, 3000)], "nobody talked to it");
}

#[test]
fn a_leg_that_heard_audio_past_the_last_message_has_a_file_as_long_as_that() {
    let out = Bundle::new("listeners-past");
    kept(&out, 1_100, DEFAULT_AUDIO_MAX_BYTES);
    assert_eq!(samples_of(&out.0.join("media/heard-by-B.wav")).len(), 1341 * 8);
}

#[test]
fn the_listeners_files_share_a_bound_of_their_own_and_one_past_it_is_named() {
    let out = Bundle::new("listeners-bound");
    let report = kept(&out, 3_000, 2 * wave::file_bytes(24_000) - 1);
    let audio = report.audio_kept.unwrap();
    let without: Vec<_> = audio.listeners.iter().filter(|one| one.audio.is_none()).collect();
    let [b] = without.as_slice() else { panic!("one: {without:?}") };
    assert_eq!((b.leg.as_str(), b.lacks.len()), ("B", 1));
    assert!(b.lacks[0].why.contains(&format!("held to {} bytes", audio.max_bytes)), "{b:?}");
    assert_eq!(audio.dropped_streams, 0, "the files per stream lose no place to them");
    assert_eq!(out.kept(), ["heard-by-A.wav", "stream-0.wav", "stream-1.wav"]);
}

#[test]
fn a_leg_s_name_is_written_in_letters_a_file_name_takes() {
    assert_eq!(name_of("B-1"), "heard-by-B-1.wav");
    assert_eq!(name_of("../x y"), "heard-by-.._x_y.wav");
    assert!(is_kept(&name_of("../x y")));
}
