use super::*;

use std::path::PathBuf;

use media_harness::player::TapedPacket;
use rtp_wire::{Seq, Ssrc, Timestamp};

use crate::media::figures::tests::{document, runs, sent_and_relayed, trace};
use crate::media::report::judge;
use crate::spec::DEFAULT_AUDIO_MAX_BYTES;

/// A bundle directory of its own for `label`, empty.
fn bundle(label: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("pivot-replay-keep-{label}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Alice's ten packets, of which the relay handed Bob those `heard` and his
/// tape holds each, judged: the trace, the runs and the report.
fn judged(heard: &[u16]) -> (MediaTrace, Vec<LegRun>, MediaReport) {
    let trace = trace(&sent_and_relayed(10, heard));
    let mut runs = runs(10_000);
    runs[1].tape.packets = heard
        .iter()
        .map(|&seq| TapedPacket {
            ssrc: Ssrc::new(0xA),
            seq: Seq::new(seq),
            timestamp: Timestamp::new(160 * u32::from(seq)),
            samples: vec![300; 160],
        })
        .collect();
    let (report, _) = judge(&trace, &runs, None, &document());
    (trace, runs, report)
}

fn keeping(max_bytes: u64) -> AudioKeeping {
    AudioKeeping { level: KeepAudio::All, max_bytes }
}

fn samples_of(file: &Path) -> Vec<i16> {
    let bytes = std::fs::read(file).unwrap();
    bytes[44..].chunks(2).map(|pair| i16::from_le_bytes([pair[0], pair[1]])).collect()
}

#[test]
fn each_taped_stream_is_one_wav_named_on_its_stream_with_its_offset_and_length() {
    let out = bundle("one");
    let (trace, runs, mut report) = judged(&[0, 1, 2, 4, 5, 6, 7, 8, 9]);
    keep(&out, &mut report, &trace, &runs, keeping(DEFAULT_AUDIO_MAX_BYTES)).unwrap();
    let stream = &report.figures.streams[0];
    let audio = stream.audio.clone().expect("the stream names its file");
    assert_eq!(
        audio,
        StreamAudio {
            file: "media/stream-0.wav".into(),
            starts_after_due_ms: stream.first_sent_ms.unwrap(),
            samples: 1600,
            rate: 8000,
        }
    );
    let samples = samples_of(&out.join(&audio.file));
    assert_eq!(samples.len(), 1600);
    let silent: Vec<usize> = samples
        .chunks(160)
        .enumerate()
        .filter(|(_, f)| f.iter().all(|s| *s == 0))
        .map(|(i, _)| i)
        .collect();
    assert_eq!(silent, [3], "the packet lost, one packet time at its place");
    assert_eq!(
        report.audio_kept,
        Some(AudioKept {
            level: KeepAudio::All,
            max_bytes: DEFAULT_AUDIO_MAX_BYTES,
            dropped_streams: 0,
            untaped: 0
        })
    );
    let named: Vec<String> = std::fs::read_dir(out.join(DIR))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(named, ["stream-0.wav"], "the files written are those named");
}

#[test]
fn a_stream_whose_file_passes_the_bound_is_not_written_and_is_counted() {
    let out = bundle("bound");
    let (trace, runs, mut report) = judged(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
    let one_file = wave::file_bytes(1600);
    keep(&out, &mut report, &trace, &runs, keeping(one_file - 1)).unwrap();
    assert_eq!(report.figures.streams[0].audio, None);
    assert_eq!(report.audio_kept.as_ref().map(|kept| kept.dropped_streams), Some(1));
    assert!(!out.join(DIR).exists());
    let (trace, runs, mut report) = judged(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
    keep(&out, &mut report, &trace, &runs, keeping(one_file)).unwrap();
    assert_eq!(std::fs::metadata(out.join(DIR).join("stream-0.wav")).unwrap().len(), one_file);
}

#[test]
fn the_writer_refuses_a_report_whose_audio_is_not_the_replay_s_synthetic_one() {
    for (mode, audio) in [("shape", "captured"), ("exact", "synthetic"), ("exact", "captured")] {
        let out = bundle("refused");
        let (trace, runs, mut report) = judged(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
        report.mode = mode.into();
        report.audio = audio.into();
        let refused = keep(&out, &mut report, &trace, &runs, keeping(DEFAULT_AUDIO_MAX_BYTES));
        assert!(refused.is_err_and(|why| why.contains(audio)), "{mode} {audio}");
        assert!(!out.join(DIR).exists(), "{mode} {audio}");
        assert_eq!(
            (report.figures.streams[0].audio.as_ref(), report.audio_kept.as_ref()),
            (None, None)
        );
    }
}

#[test]
fn a_report_that_kept_no_audio_states_none_of_its_keys() {
    let (_, _, report) = judged(&[0, 1, 2]);
    let text = serde_json::to_value(&report).unwrap();
    let mut keys: Vec<&str> = text.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["audio", "figures", "findings", "hops", "mode", "thresholds"]);
    for stream in text["figures"]["streams"].as_array().unwrap() {
        assert!(stream.get("audio").is_none(), "{stream}");
    }
}

#[test]
fn clearing_a_bundle_removes_the_audio_a_previous_cell_kept() {
    let out = bundle("clear");
    let (trace, runs, mut report) = judged(&[0, 1, 2]);
    keep(&out, &mut report, &trace, &runs, keeping(DEFAULT_AUDIO_MAX_BYTES)).unwrap();
    assert!(out.join(DIR).join("stream-0.wav").exists());
    clear(&out).unwrap();
    assert!(!out.join(DIR).exists());
    clear(&out).unwrap();
}
