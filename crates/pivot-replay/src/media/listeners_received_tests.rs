//! A listener's file is what its endpoint took, whoever sent it and whichever
//! model judged the cell, and what it lacks is said with the reason.

use std::sync::Arc;
use std::time::Duration;

use media_harness::player::{Codec, Tape, TapedPacket};
use pivot_interpreter::Recording;
use pivot_schema::bundle::Dir;
use rtp_trace::{Fate, MediaRecord, MediaTrace, Seen};
use rtp_wire::{PayloadType, RtpHeader, Seq, Ssrc, Timestamp};
use serde_json::Value;

use super::{keep as keep_listeners, RunClock};
use crate::media::director::LegRun;
use crate::media::figures::tests::{addr, document, runs, ALICE, BOB, RELAY_A, RELAY_B};
use crate::media::keep;
use crate::media::keep::tests::{keeping, samples_of, Bundle};
use crate::media::report::judge;
use crate::spec::{JudgedBy, MediaJudging, MediaReplay, DEFAULT_AUDIO_MAX_BYTES};

/// Alice's source, and one of the system's own.
const ALICE_SSRC: u32 = 0xA;
const MUSIC: u32 = 0xF;

/// How loud what Alice says and what the system plays are on Bob's tape.
const VOICE: i16 = 300;
const TUNE: i16 = 700;

const DEPTH_MS: u64 = 60;

/// Ten packets of one source, 20 ms each, the first read at `from_ms`.
struct Burst {
    ssrc: u32,
    pt: u8,
    from_ms: u64,
    octet: u8,
    /// Its samples on Bob's tape; not taped where absent.
    taped: Option<i16>,
}

const fn talk(taped: Option<i16>, octet: u8) -> Burst {
    Burst { ssrc: ALICE_SSRC, pt: 0, from_ms: 0, octet, taped }
}

fn datagram(ssrc: u32, pt: u8, seq: u16, octet: u8) -> Seen {
    let header = RtpHeader {
        marker: seq == 0,
        payload_type: PayloadType::new(pt).unwrap(),
        seq: Seq::new(seq),
        timestamp: Timestamp::new(160 * u32::from(seq)),
        ssrc: Ssrc::new(ssrc),
        csrcs: &[],
        extension: None,
        padding: 0,
    };
    let mut buf = [0u8; 256];
    let len = header.write(&[octet; 160], &mut buf).unwrap();
    Seen::of(&buf[..len])
}

/// Alice sends ten packets of `codec` from the start of the run, and Bob
/// takes `bursts`; his endpoint kept `dropped` packets off its tape. Judged
/// and kept by `by`: `media.json`'s `audio_kept`, and Bob's file.
fn kept(
    label: &str,
    by: JudgedBy,
    codec: Codec,
    bursts: &[Burst],
    dropped: u64,
) -> (Value, Option<Vec<i16>>) {
    let at = |from_ms: u64, seq: u16| from_ms + 20 * u64::from(seq);
    let sent = (0..10).map(|seq| {
        (ALICE, RELAY_A, at(0, seq), datagram(ALICE_SSRC, codec.payload_number(), seq, 0x80))
    });
    let taken = bursts.iter().flat_map(|b| {
        (0..10).map(|seq| (RELAY_B, BOB, at(b.from_ms, seq), datagram(b.ssrc, b.pt, seq, b.octet)))
    });
    let mut crossed: Vec<_> = sent.chain(taken).collect();
    crossed.sort_by_key(|(_, _, at_ms, _)| *at_ms);
    let records = crossed.into_iter().zip(1u64..).map(|((from, to, at_ms, seen), stamp)| {
        MediaRecord { stamp, at_ms, from: addr(from), to: addr(to), seen, fate: Fate::InFlight }
    });
    let trace = MediaTrace::new(records.collect());
    let taped = bursts.iter().filter_map(|b| Some((b, b.taped?))).flat_map(|(b, sample)| {
        (0..10u16).map(move |seq| TapedPacket {
            at: Duration::from_millis(at(b.from_ms, seq)),
            ssrc: Ssrc::new(b.ssrc),
            seq: Seq::new(seq),
            timestamp: Timestamp::new(160 * u32::from(seq)),
            payload_type: b.pt,
            marker: seq == 0,
            samples: vec![sample; 160],
        })
    });
    let mut runs: Vec<LegRun> = runs(10_000);
    runs[0].plan.plays[0].codec = codec;
    runs[0].plan.plays[0].stream.start.after_us = 0;
    let step = runs[0].plan.plays[0].stream.start.step.clone();
    runs[1].tape = Tape { packets: taped.collect(), dropped, ..Tape::default() };
    runs[1].tape.packets.sort_by_key(|packet| packet.at);

    let recording = Recording::new(Arc::new(sip_message::CustomParser::built()));
    recording.push("A", Dir::Out, 0, "INVITE\r\n", Some(&step), None);
    recording.push("B", Dir::In, 0, "INVITE\r\n", None, None);
    recording.push("B", Dir::In, 1_000_000, "BYE\r\n", None, None);
    let clock = RunClock::of(&recording.legs());

    let out = Bundle::new(&format!("received-{label}-{by:?}"));
    let judging = MediaJudging { by, playout_depth: Duration::from_millis(DEPTH_MS) };
    let (mut report, _) = judge(MediaReplay::Shape, judging, &trace, &runs, None, &document());
    keep::keep(&out.0, &mut report, &trace, &runs, keeping(DEFAULT_AUDIO_MAX_BYTES)).unwrap();
    keep_listeners(&out.0, &mut report, &trace, &runs, &clock).unwrap();
    let file = out.0.join("media/heard-by-B.wav");
    let audio_kept = serde_json::to_value(&report).unwrap()["audio_kept"].clone();
    (audio_kept, file.exists().then(|| samples_of(&file)))
}

/// Each stretch of one level in `samples`: the level, and how many ms.
fn levels(samples: &[i16]) -> Vec<(i16, usize)> {
    samples.chunk_by(|a, b| a == b).map(|run| (run[0], run.len() / 8)).collect()
}

/// What `audio_kept` says that leg B's audio lacks: each reason, and the
/// streams it is of.
fn lacks_of_b(audio_kept: &Value) -> Vec<(String, Value)> {
    let of_b = audio_kept["listeners"].as_array().into_iter().flatten().find(|l| l["leg"] == "B");
    let lacks = of_b.and_then(|b| b["lacks"].as_array().cloned()).unwrap_or_default();
    lacks
        .iter()
        .map(|one| (one["why"].as_str().unwrap_or_default().to_string(), one["streams"].clone()))
        .collect()
}

#[test]
fn what_the_system_plays_from_a_source_of_its_own_is_in_the_file_where_it_was_heard() {
    let bursts = [
        talk(Some(VOICE), 0x80),
        Burst { ssrc: MUSIC, pt: 8, from_ms: 500, octet: 0x11, taped: Some(TUNE) },
    ];
    for (by, after) in [(JudgedBy::Packets, 0), (JudgedBy::Audio, 60)] {
        let (audio_kept, file) = kept("music", by, Codec::Pcmu, &bursts, 0);
        let mut expected = vec![(VOICE, 200), (0, 300), (TUNE, 200), (0, 300 - after)];
        if after > 0 {
            expected.insert(0, (0, after));
        }
        assert_eq!(levels(&file.expect("a file")), expected, "{by:?}");
        assert_eq!(lacks_of_b(&audio_kept), [], "{by:?}");
    }
}

#[test]
fn what_the_system_changed_on_its_way_is_in_the_file_as_it_was_taken() {
    let (audio_kept, file) =
        kept("changed", JudgedBy::Packets, Codec::Pcmu, &[talk(Some(-7), 0x10)], 0);
    assert_eq!(levels(&file.expect("a file")), [(-7, 200), (0, 800)]);
    assert_eq!(lacks_of_b(&audio_kept), []);
}

#[test]
fn a_leg_that_took_a_codec_nothing_decodes_alone_has_no_file_and_the_reason() {
    let opaque = [Burst { pt: 18, ..talk(None, 0x80) }];
    for by in [JudgedBy::Packets, JudgedBy::Audio] {
        let (audio_kept, file) = kept("g729", by, Codec::G729Opaque, &opaque, 0);
        assert!(file.is_none(), "{by:?}: no silence in place of what it heard");
        let lacks = lacks_of_b(&audio_kept);
        assert_eq!(lacks.len(), 1, "{by:?}: {audio_kept:#}");
        assert!(lacks[0].0.contains("10 packet(s) of payload type 18"), "{by:?}: {lacks:?}");
        assert_eq!(lacks[0].1, serde_json::json!([0]), "{by:?}: {lacks:?}");
    }
}

#[test]
fn a_leg_that_took_a_codec_nothing_decodes_beside_another_has_the_other_and_the_reason() {
    let bursts = [
        Burst { pt: 18, ..talk(None, 0x80) },
        Burst { ssrc: MUSIC, pt: 0, from_ms: 500, octet: 0x11, taped: Some(TUNE) },
    ];
    let (audio_kept, file) = kept("beside", JudgedBy::Packets, Codec::G729Opaque, &bursts, 0);
    assert_eq!(levels(&file.expect("a file")), [(0, 500), (TUNE, 200), (0, 300)]);
    let lacks = lacks_of_b(&audio_kept);
    assert!(lacks.len() == 1 && lacks[0].0.contains("payload type 18"), "{audio_kept:#}");
}

#[test]
fn the_packets_past_a_tape_s_bound_are_no_fault_of_the_system() {
    for by in [JudgedBy::Packets, JudgedBy::Audio] {
        let (audio_kept, _) = kept("untaped", by, Codec::Pcmu, &[talk(None, 0x80)], 10);
        let lacks = lacks_of_b(&audio_kept);
        assert_eq!(lacks.len(), 1, "{by:?}: {audio_kept:#}");
        assert!(lacks[0].0.contains("10 packet(s) past what the rig keeps"), "{by:?}: {lacks:?}");
        assert_eq!(lacks[0].1, serde_json::json!([0]), "{by:?}: {lacks:?}");
    }
}

#[test]
fn the_sources_past_those_an_endpoint_reads_are_named() {
    let source = |n: u32| Burst {
        ssrc: 0x100 + n,
        pt: 0,
        from_ms: 40 * u64::from(n),
        octet: 0x11,
        taped: (n < 16).then_some(1),
    };
    let bursts: Vec<Burst> = (0..18).map(source).collect();
    for by in [JudgedBy::Packets, JudgedBy::Audio] {
        let (audio_kept, file) = kept("sources", by, Codec::Pcmu, &bursts, 0);
        assert!(file.is_some_and(|samples| samples.contains(&1)), "{by:?}: the first 16 are heard");
        let lacks = lacks_of_b(&audio_kept);
        assert_eq!(lacks.len(), 1, "{by:?}: {audio_kept:#}");
        assert!(
            lacks[0].0.contains("20 packet(s) of 2 source(s) past the 16"),
            "{by:?}: {lacks:?}"
        );
    }
}
