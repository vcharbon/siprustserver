//! The audio model judged through `report::judge` on a cell built by hand:
//! alice's stream 0 as her player sends it (the fixture's 600 ms of PCMU,
//! her voice), what reaches bob, and bob's tape of it read on a player
//! clock 400 ms behind the trace's. Every instant is stated.

use std::path::PathBuf;
use std::time::Duration;

use media_harness::reoriginate::{Gap, Reoriginating};
use media_harness::{reference_clip, ClipName};
use rtp_player_core::{Flow, ListenConfig, Listener, Packet, RtpStep, Stream, StreamConfig};
use rtp_trace::{Fate, MediaRecord, MediaTrace, Seen};
use rtp_wire::RtpPacket;

use crate::media::director::LegRun;
use crate::media::figures::tests::{addr, document, runs, ALICE, BOB, RELAY_A, RELAY_B};
use crate::media::figures::{Band, StreamFigures};
use crate::media::fold::Start;
use crate::media::report::{judge, lines_in, write, MediaReport};
use crate::media::script;
use crate::spec::{JudgedBy, MediaJudging, MediaReplay};
use crate::verifications::Answer;

/// Alice's stream falls due at this instant of the trace, which reads Unix
/// milliseconds as a hosted lane's does.
const DUE_MS: u64 = 1_764_000_000_000;
const DUE: Duration = Duration::from_millis(DUE_MS);

/// How far bob's player clock stands behind the trace's.
const PLAYER_BEHIND: Duration = Duration::from_millis(400);

const AUDIO: MediaJudging =
    MediaJudging { by: JudgedBy::Audio, playout_depth: Duration::from_millis(60) };

/// Alice's stream 0 as her player sends it from `DUE`, on the trace's
/// clock: the fixture's script saying her voice.
fn alice_sent() -> Vec<Packet> {
    let stream = document().media.unwrap().streams.remove(0);
    let said = script::script(&stream, 20, &reference_clip(ClipName::Alice));
    let mut player = Stream::new(StreamConfig::default(), 7, DUE).unwrap();
    let play = player.play(said, DUE);
    let mut now = DUE;
    let mut packets = Vec::new();
    loop {
        match player.next_rtp(now, play) {
            RtpStep::Send(packet) => packets.push(packet),
            RtpStep::Wait(at) => now = at,
            _ => return packets,
        }
    }
}

/// Each of `sent` reaching bob 5 ms later, untouched, but those at `lost`.
fn untouched(sent: &[Packet], lost: &[usize]) -> Vec<Packet> {
    let kept = sent.iter().enumerate().filter(|(n, _)| !lost.contains(n));
    kept.map(|(_, p)| Packet { at: p.at + Duration::from_millis(5), bytes: p.bytes.clone() })
        .collect()
}

fn record(stamp: u64, (from, to): (&str, &str), packet: &Packet) -> MediaRecord {
    MediaRecord {
        stamp,
        at_ms: u64::try_from(packet.at.as_millis()).unwrap(),
        from: addr(from),
        to: addr(to),
        seen: Seen::of(&packet.bytes),
        fate: Fate::InFlight,
    }
}

/// The cell of alice's `sent` and what reached bob, `relayed`: its trace,
/// and its legs, bob's endpoint taping what it took.
fn cell(sent: &[Packet], relayed: &[Packet]) -> (MediaTrace, Vec<LegRun>) {
    let hops = sent.iter().map(|p| ((ALICE, RELAY_A), p));
    let records = hops.chain(relayed.iter().map(|p| ((RELAY_B, BOB), p)));
    let records = records.zip(1u64..).map(|((hop, p), stamp)| record(stamp, hop, p)).collect();
    let mut runs = runs(DUE_MS + 10_000);
    runs[0].ended_ms = DUE_MS + 10_000;
    let ssrc = RtpPacket::parse(&sent[0].bytes).unwrap().ssrc().get();
    runs[0].starts = vec![Start::Played {
        index: 0,
        due_ms: DUE_MS,
        waited_ms: 0,
        replaced: None,
        ssrc: Some(ssrc),
        withheld: 0,
    }];
    let mut listener = Listener::new(ListenConfig { tape: true, ..ListenConfig::default() });
    for p in relayed {
        listener.on_datagram(p.at - PLAYER_BEHIND, Flow::Rtp, addr(RELAY_B), &p.bytes);
    }
    runs[1].tape = listener.take_tape();
    (MediaTrace::new(records), runs)
}

/// Alice's stream judged by `judging` in the cell of `sent` and `relayed`,
/// and the failures it states.
fn judged(
    judging: MediaJudging,
    (trace, runs): &(MediaTrace, Vec<LegRun>),
) -> (MediaReport, StreamFigures, usize) {
    let (report, failures) = judge(MediaReplay::Shape, judging, trace, runs, None, &document());
    let stream = report.figures.streams[0].clone();
    (report, stream, failures.len())
}

/// A stream's cut, loss and longest run lost, in ms.
fn figures(s: &StreamFigures) -> (u64, u64, u64) {
    (s.cut_ms, s.lost_ms, s.longest_lost_ms)
}

#[test]
fn on_an_untouched_path_the_audio_model_gives_the_packet_model_s_figures() {
    let sent = alice_sent();
    for lost in [vec![], vec![12], vec![0, 1, 2], vec![8, 9, 20]] {
        let cell = cell(&sent, &untouched(&sent, &lost));
        let (_, by_packets, _) = judged(MediaJudging::default(), &cell);
        let (report, by_audio, _) = judged(AUDIO, &cell);
        assert_eq!(figures(&by_audio), figures(&by_packets), "{lost:?}: {by_audio:#?}");
        assert_eq!(by_audio.to_leg.as_deref(), Some("B"), "{lost:?}");
        assert_eq!((report.judged_by, report.playout_depth_ms), (JudgedBy::Audio, Some(60)));
    }
}

#[test]
fn a_system_that_re_originates_rtp_is_heard_by_audio_and_lost_by_packets() {
    let sent = alice_sent();
    let cell = cell(&sent, &Reoriginating::default().relayed(&sent));
    let (report, by_packets, failed) = judged(MediaJudging::default(), &cell);
    assert!(by_packets.unheard && by_packets.cut == Band::Failing, "{by_packets:#?}");
    assert_eq!((failed, report.judged_by, report.playout_depth_ms), (1, JudgedBy::Packets, None));
    let text = serde_json::to_value(&report).unwrap();
    assert!(text.get("judged_by").is_none() && text.get("playout_depth_ms").is_none(), "{text}");
    let (_, by_audio, failed) = judged(AUDIO, &cell);
    assert_eq!((figures(&by_audio), failed), ((0, 0, 0), 0), "{by_audio:#?}");
    assert_eq!((by_audio.to_leg.as_deref(), by_audio.heard), (Some("B"), 30), "{by_audio:#?}");
    let played = by_audio.first_heard_ms.unwrap();
    assert!((60..120).contains(&played), "played one depth after it arrived: {played}");
}

#[test]
fn one_frame_dropped_its_gap_closed_is_twenty_ms_lost_and_a_cut_start_is_cut() {
    let sent = alice_sent();
    let dropped = Reoriginating { dropped: vec![(12, Gap::Closed)], ..Reoriginating::default() };
    let (_, by_audio, _) = judged(AUDIO, &cell(&sent, &dropped.relayed(&sent)));
    assert_eq!((figures(&by_audio), by_audio.lost), ((0, 20, 20), Band::Normal), "{by_audio:#?}");
    let cut = Reoriginating { cut: Duration::from_millis(540), ..Reoriginating::default() };
    let (_, by_audio, failed) = judged(AUDIO, &cell(&sent, &cut.relayed(&sent)));
    assert_eq!((figures(&by_audio), by_audio.cut, failed), ((540, 0, 0), Band::Failing, 1));
}

/// The bundle directory of `label`, empty.
fn bundle(label: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("pivot-replay-audio-{label}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Each line of `report` by name: its answer and message, the cell passing.
fn lines(label: &str, report: &MediaReport) -> Vec<(String, Answer, String)> {
    let dir = bundle(label);
    write(&dir, report).unwrap();
    let verdict = pivot_schema::bundle::RunVerdict::ok("case", "lane");
    let lines = lines_in(&dir, &verdict);
    std::fs::remove_dir_all(&dir).unwrap();
    lines.into_iter().map(|l| (l.name, l.answer, l.message.unwrap_or_default())).collect()
}

/// The answer and message of `report`'s line `name`, the cell passing.
fn line(label: &str, report: &MediaReport, name: &str) -> (Answer, String) {
    let found = lines(label, report).into_iter().find(|(named, _, _)| named == name).unwrap();
    (found.1, found.2)
}

#[test]
fn a_playout_past_its_timeline_s_bound_leaves_the_stream_unverified_failing_nothing() {
    let sent = alice_sent();
    let mut relayed = untouched(&sent, &[]);
    let bound = rtp_player_core::Limits::default().pcm_samples;
    let later = u32::try_from(bound / 8000 + 1).unwrap();
    let last = relayed.len();
    let tail = relayed[last - 2..].to_vec();
    for (n, p) in tail.into_iter().enumerate() {
        let mut bytes = p.bytes.clone();
        let seq = u16::from_be_bytes([bytes[2], bytes[3]]).wrapping_add(2);
        let ts = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        bytes[2..4].copy_from_slice(&seq.wrapping_add(u16::try_from(n).unwrap()).to_be_bytes());
        bytes[4..8].copy_from_slice(&ts.wrapping_add(later * 8000).to_be_bytes());
        relayed.push(Packet { at: p.at + Duration::from_secs(later.into()), bytes });
    }
    let (report, by_audio, failed) = judged(AUDIO, &cell(&sent, &relayed));
    let why = by_audio.unverified.clone().expect("unverified");
    assert_eq!(why, "leg B's playout passed its timeline's bound");
    assert_eq!(failed, 0, "nothing judged on missing audio: {by_audio:#?}");
    let (answer, said) = line("past-bound", &report, "media");
    assert_eq!(answer, Answer::NotCheckable, "{said}");
}

#[test]
fn a_tape_that_dropped_packets_leaves_the_stream_unverified_failing_nothing() {
    let sent = alice_sent();
    let mut cell = cell(&sent, &untouched(&sent, &(0..30).collect::<Vec<_>>()));
    cell.1[1].tape.dropped = 1;
    let (report, by_audio, failed) = judged(AUDIO, &cell);
    let why = by_audio.unverified.clone().expect("unverified");
    assert!(why.contains("tape dropped 1 packets"), "{why}");
    assert_eq!(failed, 0, "nothing judged on missing audio: {by_audio:#?}");
    assert_eq!(figures(&by_audio), (0, 0, 0), "an unverified stream states nothing heard");
    assert_eq!((by_audio.to_leg.as_deref(), by_audio.unheard), (None, false), "{by_audio:#?}");
    let (answer, said) = line("truncated", &report, "media");
    assert_eq!(answer, Answer::NotCheckable, "{said}");
    assert!(said.contains("stream 0: leg B's tape dropped 1 packets"), "{said}");
    let (_, stream) = line("truncated-stream", &report, "media-stream");
    assert!(
        stream.starts_with("stream 0, leg A: 30 sent, 30 counted; not verified: leg B"),
        "{stream}"
    );
    let mut kept = report.clone();
    let dir = bundle("truncated-kept");
    let all = crate::spec::AudioKeeping {
        level: crate::spec::KeepAudio::All,
        max_bytes: crate::spec::DEFAULT_AUDIO_MAX_BYTES,
    };
    crate::media::keep::keep(&dir, &mut kept, &cell.0, &cell.1, all).unwrap();
    let files = std::fs::read_dir(dir.join("media")).map_or(0, Iterator::count);
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!((kept.figures.streams[0].audio.clone(), files), (None, 0), "no file kept");
}

#[test]
fn the_media_mode_line_states_the_audio_model_and_its_depth_and_nothing_of_it_under_packets() {
    let sent = alice_sent();
    let cell = cell(&sent, &untouched(&sent, &[]));
    let (by_audio, _, _) = judged(AUDIO, &cell);
    let (_, said) = line("mode-audio", &by_audio, "media-mode");
    let model = "judged by the audio each listener played out through a buffer of 60 ms";
    assert!(said.contains(model), "{said}");
    let (by_packets, _, _) = judged(MediaJudging::default(), &cell);
    let (_, said) = line("mode-packets", &by_packets, "media-mode");
    assert!(!said.contains("judged by"), "{said}");
}

#[test]
fn a_source_the_listener_refused_leaves_the_stream_unverified() {
    let sent = alice_sent();
    let relayed = untouched(&sent, &[]);
    let (mut trace, runs) = cell(&sent, &relayed);
    let mut records = trace.records().to_vec();
    let strays = (0..16u32).map(|n| {
        let mut bytes = relayed[0].bytes.clone();
        bytes[8..12].copy_from_slice(&(0x5000 + n).to_be_bytes());
        Packet { at: relayed[0].at, bytes }
    });
    for (stray, stamp) in strays.zip(1000u64..) {
        records.push(record(stamp, (RELAY_B, BOB), &stray));
    }
    trace = MediaTrace::new(records);
    let (_, by_audio, failed) = judged(AUDIO, &(trace, runs));
    let why = by_audio.unverified.clone().expect("unverified");
    assert!(why.contains("took 17 sources, past the 16"), "{why}");
    assert_eq!(failed, 0);
}

#[test]
fn audio_sent_that_is_no_frame_of_the_script_leaves_the_stream_unverified() {
    let sent = alice_sent();
    let cell = cell(&sent, &untouched(&sent, &[]));
    let mut document = document();
    document.legs.swap(0, 1);
    let (report, _) = judge(MediaReplay::Shape, AUDIO, &cell.0, &cell.1, None, &document);
    let why = report.figures.streams[0].unverified.clone().expect("unverified");
    assert!(why.contains("audio packet 0 it sent is no frame of its script"), "{why}");
}

#[test]
fn the_audio_kept_is_what_the_listener_played_out() {
    let sent = alice_sent();
    let dropped = Reoriginating { dropped: vec![(12, Gap::Kept)], ..Reoriginating::default() };
    let cell = cell(&sent, &dropped.relayed(&sent));
    let (mut report, failures) =
        judge(MediaReplay::Shape, AUDIO, &cell.0, &cell.1, None, &document());
    assert!(failures.is_empty());
    let dir = bundle("kept");
    let keeping = crate::spec::AudioKeeping {
        level: crate::spec::KeepAudio::All,
        max_bytes: crate::spec::DEFAULT_AUDIO_MAX_BYTES,
    };
    crate::media::keep::keep(&dir, &mut report, &cell.0, &cell.1, keeping).unwrap();
    let audio = report.figures.streams[0].audio.clone().expect("a file kept");
    let wav = std::fs::read(dir.join(&audio.file)).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    let samples: Vec<i16> =
        wav[44..].chunks(2).map(|pair| i16::from_le_bytes([pair[0], pair[1]])).collect();
    let voiced: String = samples
        .chunks(160)
        .map(|frame| if frame.iter().all(|s| *s == 0) { '.' } else { 'v' })
        .collect();
    assert_eq!(voiced, format!("{}.{}", "v".repeat(12), "v".repeat(17)), "{audio:?}");
    let first = report.figures.streams[0].first_heard_ms.unwrap();
    assert_eq!(audio.starts_after_due_ms, first, "{audio:?}");
}
