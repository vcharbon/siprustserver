use super::*;

use media_harness::player::TapedPacket;
use rtp_wire::{Seq, Ssrc, Timestamp};

use crate::media::figures::tests::{document, runs, sent_and_relayed, trace};
use crate::media::fold::Start;
use crate::media::report::judge;
use crate::spec::{MediaJudging, DEFAULT_AUDIO_MAX_BYTES};

/// A bundle directory of its own for `label`, empty, removed when dropped.
pub(in crate::media) struct Bundle(pub(in crate::media) PathBuf);

impl Bundle {
    pub(in crate::media) fn new(label: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("pivot-replay-keep-{label}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn media(&self) -> PathBuf {
        self.0.join(DIR)
    }

    /// The names under its [`DIR`], sorted.
    pub(in crate::media) fn kept(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(self.media())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort_unstable();
        names
    }
}

impl Drop for Bundle {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// What Bob's tape holds of packet `seq` of source `ssrc`.
fn taped(ssrc: u32, seq: u16) -> TapedPacket {
    TapedPacket {
        at: std::time::Duration::from_millis(20 * u64::from(seq) + 1),
        ssrc: Ssrc::new(ssrc),
        seq: Seq::new(seq),
        timestamp: Timestamp::new(160 * u32::from(seq)),
        payload_type: 0,
        marker: seq == 0,
        samples: vec![300; 160],
    }
}

/// Alice's ten packets, of which the relay handed Bob those `heard` and his
/// tape holds each, judged: the trace, the runs and the report.
fn judged(heard: &[u16]) -> (MediaTrace, Vec<LegRun>, MediaReport) {
    let trace = trace(&sent_and_relayed(10, heard));
    let mut runs = runs(10_000);
    runs[1].tape.packets = heard.iter().map(|&seq| taped(0xA, seq)).collect();
    let (report, _) =
        judge(MediaReplay::Shape, MediaJudging::default(), &trace, &runs, None, &document());
    (trace, runs, report)
}

/// Alice playing two streams to Bob, 0 from source 0xA and 1 from 0xB, ten
/// packets each, every one relayed to Bob and on his tape, judged.
pub(in crate::media) fn two_streams() -> (MediaTrace, Vec<LegRun>, MediaReport) {
    let all: Vec<u16> = (0..10).collect();
    let first = sent_and_relayed(10, &all);
    let second = first.iter().map(|&(from, to, _, seq, at)| (from, to, 0xB, seq, at));
    let trace = trace(&first.iter().copied().chain(second).collect::<Vec<_>>());
    let mut runs = runs(10_000);
    let mut play = runs[0].plan.plays[0].clone();
    play.index = 1;
    runs[0].plan.plays.push(play);
    let played = |index, ssrc| Start::Played {
        index,
        due_ms: 0,
        waited_ms: 0,
        replaced: None,
        ssrc: Some(ssrc),
        withheld: 0,
    };
    runs[0].starts = vec![played(0, 0xA), played(1, 0xB)];
    runs[1].tape.packets = [0xA, 0xB]
        .into_iter()
        .flat_map(|ssrc| all.iter().map(move |&seq| taped(ssrc, seq)))
        .collect();
    let (report, _) =
        judge(MediaReplay::Shape, MediaJudging::default(), &trace, &runs, None, &document());
    (trace, runs, report)
}

pub(in crate::media) fn keeping(max_bytes: u64) -> AudioKeeping {
    AudioKeeping { level: KeepAudio::All, max_bytes }
}

pub(in crate::media) fn samples_of(file: &Path) -> Vec<i16> {
    let bytes = std::fs::read(file).unwrap();
    bytes[44..].chunks(2).map(|pair| i16::from_le_bytes([pair[0], pair[1]])).collect()
}

fn named(report: &MediaReport) -> Vec<Option<&str>> {
    report.figures.streams.iter().map(|s| s.audio.as_ref().map(|a| a.file.as_str())).collect()
}

#[test]
fn each_taped_stream_is_one_wav_named_on_its_stream_with_its_offset_and_length() {
    let out = Bundle::new("one");
    let (trace, runs, mut report) = judged(&[0, 1, 2, 4, 5, 6, 7, 8, 9]);
    keep(&out.0, &mut report, &trace, &runs, keeping(DEFAULT_AUDIO_MAX_BYTES)).unwrap();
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
    let samples = samples_of(&out.0.join(&audio.file));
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
            untaped: 0,
            listeners: Vec::new(),
            dropped_listeners: Vec::new(),
            left_out: Vec::new(),
        })
    );
    assert_eq!(out.kept(), ["stream-0.wav"], "the files written are those named");
}

#[test]
fn a_stream_whose_file_passes_the_bound_is_not_written_and_is_counted() {
    let out = Bundle::new("bound");
    let (trace, runs, mut report) = judged(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
    let one_file = wave::file_bytes(1600);
    keep(&out.0, &mut report, &trace, &runs, keeping(one_file - 1)).unwrap();
    assert_eq!(report.figures.streams[0].audio, None);
    assert_eq!(report.audio_kept.as_ref().map(|kept| kept.dropped_streams), Some(1));
    assert!(!out.media().exists());
    let (trace, runs, mut report) = judged(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
    keep(&out.0, &mut report, &trace, &runs, keeping(one_file)).unwrap();
    assert_eq!(std::fs::metadata(out.media().join("stream-0.wav")).unwrap().len(), one_file);
}

#[test]
fn the_bound_holds_for_the_cell_s_files_together() {
    let out = Bundle::new("cell-bound");
    let (trace, runs, mut report) = two_streams();
    let one_file = wave::file_bytes(1600);
    keep(&out.0, &mut report, &trace, &runs, keeping(2 * one_file - 1)).unwrap();
    assert_eq!(named(&report), [Some("media/stream-0.wav"), None]);
    assert_eq!(report.audio_kept.as_ref().map(|kept| kept.dropped_streams), Some(1));
    assert_eq!(out.kept(), ["stream-0.wav"]);
    let both = Bundle::new("cell-bound-both");
    let (trace, runs, mut report) = two_streams();
    keep(&both.0, &mut report, &trace, &runs, keeping(2 * one_file)).unwrap();
    assert_eq!(named(&report), [Some("media/stream-0.wav"), Some("media/stream-1.wav")]);
    assert_eq!(both.kept(), ["stream-0.wav", "stream-1.wav"]);
}

#[test]
fn a_cell_a_leg_of_which_said_audio_of_no_stated_source_keeps_none_and_says_why() {
    for (at, leg) in [(0, "leg A"), (1, "leg B")] {
        let out = Bundle::new("refused");
        let (trace, mut runs, _) = judged(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
        runs[at].voice = Voice::Unstated;
        let (mut report, _) =
            judge(MediaReplay::Shape, MediaJudging::default(), &trace, &runs, None, &document());
        assert_eq!(report.audio, Voice::Unstated, "the report says what its legs said");
        let refused = keep(&out.0, &mut report, &trace, &runs, keeping(DEFAULT_AUDIO_MAX_BYTES));
        assert!(refused.is_err_and(|why| why.contains(leg) && why.contains("no stated source")));
        assert!(!out.media().exists(), "{leg}");
        assert_eq!((named(&report), report.audio_kept.clone()), (vec![None], None), "{leg}");
    }
}

#[test]
fn a_cell_of_a_lane_that_replays_no_media_keeps_none() {
    let out = Bundle::new("no-media");
    let (trace, runs, mut report) = judged(&[0, 1, 2]);
    report.mode = MediaReplay::None;
    let refused = keep(&out.0, &mut report, &trace, &runs, keeping(DEFAULT_AUDIO_MAX_BYTES));
    assert!(refused.is_err_and(|why| why.contains("replays no media")));
    assert!(!out.media().exists());
}

#[test]
fn the_packets_heard_past_the_tape_s_bound_are_counted() {
    let out = Bundle::new("untaped");
    let (trace, mut runs, mut report) = judged(&[0, 1, 2]);
    runs[1].tape.dropped = 7;
    keep(&out.0, &mut report, &trace, &runs, keeping(DEFAULT_AUDIO_MAX_BYTES)).unwrap();
    assert_eq!(report.audio_kept.as_ref().map(|kept| kept.untaped), Some(7));
    let text = serde_json::to_value(&report).unwrap();
    assert_eq!(text["audio_kept"]["untaped"], 7);
}

#[test]
fn a_write_that_fails_ends_the_keeping_with_the_files_before_it_named_and_what_was_kept() {
    let out = Bundle::new("write-fails");
    std::fs::create_dir_all(out.media().join("stream-1.wav")).unwrap();
    let (trace, runs, mut report) = two_streams();
    let failed = keep(&out.0, &mut report, &trace, &runs, keeping(DEFAULT_AUDIO_MAX_BYTES));
    assert!(failed.is_err_and(|why| why.contains("write media/stream-1.wav")));
    assert_eq!(named(&report), [Some("media/stream-0.wav"), None]);
    assert_eq!(report.audio_kept.as_ref().map(|kept| kept.dropped_streams), Some(0));
    assert_eq!(samples_of(&out.media().join("stream-0.wav")).len(), 1600);
}

#[test]
fn the_keeping_writes_through_nothing_but_a_directory_of_the_bundle_s_own() {
    let out = Bundle::new("own-dir");
    let elsewhere = Bundle::new("own-dir-elsewhere");
    std::os::unix::fs::symlink(&elsewhere.0, out.media()).unwrap();
    let (trace, runs, mut report) = judged(&[0, 1, 2]);
    let refused = keep(&out.0, &mut report, &trace, &runs, keeping(DEFAULT_AUDIO_MAX_BYTES));
    assert!(refused.is_err_and(|why| why.contains("not a directory of the bundle's own")));
    assert_eq!(std::fs::read_dir(&elsewhere.0).unwrap().count(), 0);
    assert_eq!(named(&report), [None]);
}

#[test]
fn a_report_that_kept_no_audio_states_none_of_its_keys() {
    let (_, _, report) = judged(&[0, 1, 2]);
    let text = serde_json::to_value(&report).unwrap();
    let mut keys: Vec<&str> = text.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["audio", "figures", "findings", "hops", "mode", "thresholds"]);
    assert_eq!((&text["mode"], &text["audio"]), (&"shape".into(), &"synthetic".into()));
    for stream in text["figures"]["streams"].as_array().unwrap() {
        assert!(stream.get("audio").is_none(), "{stream}");
    }
}

#[test]
fn clearing_a_bundle_removes_the_audio_a_previous_cell_kept_and_nothing_else() {
    let out = Bundle::new("clear");
    let (trace, runs, mut report) = judged(&[0, 1, 2]);
    keep(&out.0, &mut report, &trace, &runs, keeping(DEFAULT_AUDIO_MAX_BYTES)).unwrap();
    assert!(out.media().join("stream-0.wav").exists());
    clear(&out.0).unwrap();
    assert!(!out.media().exists());
    clear(&out.0).unwrap();
    let left = ["heard-by-.wav", "notes.txt", "stream-.wav", "stream-1.wav.bak", "stream-x.wav"];
    for name in ["stream-2.wav", "heard-by-A.wav"].into_iter().chain(left) {
        std::fs::create_dir_all(out.media()).unwrap();
        std::fs::write(out.media().join(name), b"x").unwrap();
    }
    clear(&out.0).unwrap();
    assert_eq!(out.kept(), left);
}

#[test]
fn clearing_leaves_a_media_that_is_no_directory_of_the_bundle_s_own_as_it_stands() {
    let file = Bundle::new("clear-file");
    std::fs::write(file.media(), b"not a directory").unwrap();
    clear(&file.0).unwrap();
    assert_eq!(std::fs::read(file.media()).unwrap(), b"not a directory");
    let link = Bundle::new("clear-link");
    let elsewhere = Bundle::new("clear-link-elsewhere");
    std::fs::write(elsewhere.0.join("stream-0.wav"), b"x").unwrap();
    std::os::unix::fs::symlink(&elsewhere.0, link.media()).unwrap();
    clear(&link.0).unwrap();
    assert!(elsewhere.0.join("stream-0.wav").exists(), "a link is not followed");
    assert!(std::fs::symlink_metadata(link.media()).unwrap().file_type().is_symlink());
}
