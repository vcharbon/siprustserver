//! The audio model held to the packet model, its oracle: Alice's stream of
//! each reference voice, in either G.711 law, through a path that leaves
//! RTP untouched but cuts the start or loses packets, gives Bob the same
//! cut, loss and longest run lost under both, to one packet time; through a
//! system that re-originates RTP, the packet model hears nothing and the
//! audio model what the system relayed. Every instant is stated.

use std::time::Duration;

use media_harness::audio::{heard_frames, sent_frames, HeardAudio};
use media_harness::reoriginate::{Gap, Reoriginating};
use media_harness::{reference_clip, ClipName};
use rtp_player_core::{
    play_out, Flow, ListenConfig, Listener, Packet, PlayoutConfig, RtpStep, Script, Stream,
    StreamConfig, Verb,
};
use rtp_trace::{Fate, MediaRecord, MediaTrace, Seen};
use rtp_wire::RtpPacket;

use super::tests::{addr, document, runs, ALICE, BOB, RELAY_A, RELAY_B};
use super::*;

const VOICES: [ClipName; 3] = [ClipName::Alice, ClipName::Bob, ClipName::Charlie];

const PTIME_MS: u16 = 20;

const SEED: u64 = 0x0a11_ce00;

/// A stream's cut, loss and longest run lost, in ms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Figure {
    cut_ms: u64,
    lost_ms: u64,
    longest_lost_ms: u64,
}

impl Figure {
    fn within_a_packet_time_of(self, other: Figure) -> bool {
        let near = |a: u64, b: u64| a.abs_diff(b) <= u64::from(PTIME_MS);
        near(self.cut_ms, other.cut_ms)
            && near(self.lost_ms, other.lost_ms)
            && near(self.longest_lost_ms, other.longest_lost_ms)
    }
}

fn said(clip: ClipName, ms: usize) -> Vec<i16> {
    reference_clip(clip).into_iter().cycle().take(ms * 8).collect()
}

fn sent(codec: Codec, script: Script) -> Vec<Packet> {
    let config = StreamConfig { codec, ..StreamConfig::default() };
    let mut stream = Stream::new(config, SEED, Duration::ZERO).unwrap();
    let play = stream.play(script, Duration::ZERO);
    let mut now = Duration::ZERO;
    let mut packets = Vec::new();
    loop {
        match stream.next_rtp(now, play) {
            RtpStep::Send(packet) => packets.push(packet),
            RtpStep::Wait(at) => now = at,
            _ => return packets,
        }
    }
}

fn ms_of(at: Duration) -> u64 {
    u64::try_from(at.as_millis()).unwrap()
}

/// Alice's `sent` and the copies of them `relayed` to Bob, judged by
/// numbering: the figures of her one stream.
fn packet_model(sent: &[Packet], relayed: &[Packet]) -> StreamFigures {
    let records = sent
        .iter()
        .map(|p| (ALICE, RELAY_A, p))
        .chain(relayed.iter().map(|p| (RELAY_B, BOB, p)))
        .zip(1u64..)
        .map(|((from, to, p), stamp)| MediaRecord {
            stamp,
            at_ms: ms_of(p.at),
            from: addr(from),
            to: addr(to),
            seen: Seen::of(&p.bytes),
            fate: Fate::InFlight,
        })
        .collect();
    let ssrc = RtpPacket::parse(&sent[0].bytes).unwrap().ssrc().get();
    let mut runs = runs(10_000);
    if let Some(Start::Played { ssrc: given, .. }) = runs[0].starts.first_mut() {
        *given = Some(ssrc);
    }
    let figures =
        figures(&MediaTrace::new(records), &runs, &peers(&document()), ListenerQuality::DEFAULT);
    figures.streams.into_iter().next().unwrap()
}

fn of_packets(s: &StreamFigures) -> Figure {
    Figure { cut_ms: s.cut_ms, lost_ms: s.lost_ms, longest_lost_ms: s.longest_lost_ms }
}

/// What Bob's endpoint played of `relayed`, compared with what Alice
/// `sent`, counted as the packet model counts.
fn audio_model(sent: &[Packet], relayed: &[Packet], codec: Codec) -> Figure {
    let mut listener = Listener::new(ListenConfig { tape: true, ..ListenConfig::default() });
    for packet in relayed {
        listener.on_datagram(packet.at, Flow::Rtp, addr(RELAY_B), &packet.bytes);
    }
    let played = play_out(&listener.take_tape(), PlayoutConfig::of(codec));
    assert!(!played.truncated);
    let frames = sent_frames(sent, codec);
    let heard = heard_frames(&frames, HeardAudio { from: played.from, samples: &played.samples });
    let counted: Vec<(u64, bool)> =
        frames.iter().zip(&heard).map(|(frame, at)| (ms_of(frame.at), at.is_some())).collect();
    let Missed { cut, lost, longest_lost, .. } = missed(&counted, PTIME_MS, |heard| *heard);
    let ms = |packets: usize| u64::try_from(packets).unwrap() * u64::from(PTIME_MS);
    Figure { cut_ms: ms(cut), lost_ms: ms(lost), longest_lost_ms: ms(longest_lost) }
}

/// `sent` past its first `cut`, but those `lost`, each 1 ms later.
fn untouched(sent: &[Packet], cut: usize, lost: &[usize]) -> Vec<Packet> {
    sent.iter()
        .enumerate()
        .filter(|(n, _)| *n >= cut && !lost.contains(n))
        .map(|(_, p)| Packet { at: p.at + Duration::from_millis(1), bytes: p.bytes.clone() })
        .collect()
}

struct Case {
    name: &'static str,
    two_talkspurts: bool,
    cut: usize,
    lost: Vec<usize>,
    want: Figure,
}

fn cases() -> Vec<Case> {
    let figure = |cut_ms, lost_ms, longest_lost_ms| Figure { cut_ms, lost_ms, longest_lost_ms };
    let case =
        |name, cut, lost: Vec<usize>, want| Case { name, two_talkspurts: false, cut, lost, want };
    vec![
        case("no loss", 0, vec![], figure(0, 0, 0)),
        case("a cut of 100 ms", 5, vec![], figure(100, 0, 0)),
        case("one frame lost", 0, vec![12], figure(0, 20, 20)),
        case("a run of five lost", 0, (12..17).collect(), figure(0, 100, 100)),
        case("a cut and scattered losses", 3, vec![8, 15, 16, 22], figure(60, 80, 40)),
        case("loss at the very end", 0, vec![27, 28, 29], figure(0, 60, 60)),
        Case {
            name: "two talkspurts, a silence between, one frame lost in each",
            two_talkspurts: true,
            cut: 0,
            lost: vec![14, 15],
            want: figure(0, 40, 20),
        },
    ]
}

fn script(clip: ClipName, two_talkspurts: bool) -> Script {
    let mut voice = said(clip, 600);
    if !two_talkspurts {
        return Script::say(voice);
    }
    let rest = voice.split_off(300 * 8);
    Script::say(voice).then(Verb::Silence(Duration::from_millis(200))).then(Verb::Say(rest))
}

#[test]
fn on_an_untouched_path_the_audio_model_gives_the_packet_model_s_figures() {
    let mut rows = Vec::new();
    for case in cases() {
        for clip in VOICES {
            for codec in [Codec::Pcmu, Codec::Pcma] {
                let sent = sent(codec, script(clip, case.two_talkspurts));
                let relayed = untouched(&sent, case.cut, &case.lost);
                let packets = of_packets(&packet_model(&sent, &relayed));
                let audio = audio_model(&sent, &relayed, codec);
                eprintln!("{} {clip} {codec:?}: packets {packets:?}, audio {audio:?}", case.name);
                assert_eq!(packets, case.want, "{} {clip} {codec:?}: the packet model", case.name);
                rows.push((case.name, clip, codec, packets, audio));
            }
        }
    }
    let apart: Vec<_> = rows.iter().filter(|(.., p, a)| !a.within_a_packet_time_of(*p)).collect();
    assert!(apart.is_empty(), "the two models more than a packet time apart: {apart:#?}");
}

/// A packet of a source no endpoint sent, carrying the payload of `sent`'s
/// packet `from`, at the instant the relay hands Bob packet `at`.
fn stray(sent: &[Packet], from: usize, at: usize) -> Packet {
    let rtp = RtpPacket::parse(&sent[from].bytes).unwrap();
    let header = rtp_wire::RtpHeader {
        marker: false,
        payload_type: rtp.payload_type(),
        seq: rtp_wire::Seq::new(1),
        timestamp: rtp_wire::Timestamp::new(1),
        ssrc: rtp_wire::Ssrc::new(0x0bad_cafe),
        csrcs: &[],
        extension: None,
        padding: 0,
    };
    let mut bytes = vec![0u8; 512];
    let len = header.write(rtp.payload(), &mut bytes).unwrap();
    bytes.truncate(len);
    Packet { at: sent[at].at + Duration::from_millis(1), bytes }
}

#[test]
fn a_stray_packet_of_the_system_s_own_source_costs_the_audio_model_the_frame_it_lands_on() {
    for clip in VOICES {
        let sent = sent(Codec::Pcmu, script(clip, false));
        let mut relayed = untouched(&sent, 0, &[]);
        relayed.insert(13, stray(&sent, 20, 12));
        let packets = of_packets(&packet_model(&sent, &relayed));
        let audio = audio_model(&sent, &relayed, Codec::Pcmu);
        assert_eq!(packets, Figure { cut_ms: 0, lost_ms: 0, longest_lost_ms: 0 }, "{clip}");
        assert_eq!(audio, Figure { cut_ms: 0, lost_ms: 20, longest_lost_ms: 20 }, "{clip}");
    }
}

#[test]
fn a_system_that_re_originates_rtp_is_heard_by_audio_where_no_packet_keeps_its_numbering() {
    let cases = [
        (
            "relayed whole",
            Reoriginating::default(),
            Figure { cut_ms: 0, lost_ms: 0, longest_lost_ms: 0 },
        ),
        (
            "one frame dropped, its gap closed",
            Reoriginating { dropped: vec![(12, Gap::Closed)], ..Reoriginating::default() },
            Figure { cut_ms: 0, lost_ms: 20, longest_lost_ms: 20 },
        ),
        (
            "the first 100 ms cut",
            Reoriginating { cut: Duration::from_millis(100), ..Reoriginating::default() },
            Figure { cut_ms: 100, lost_ms: 0, longest_lost_ms: 0 },
        ),
        (
            "transcoded through the other law and back, one frame dropped",
            Reoriginating {
                dropped: vec![(12, Gap::Closed)],
                transcoded: true,
                ..Reoriginating::default()
            },
            Figure { cut_ms: 0, lost_ms: 20, longest_lost_ms: 20 },
        ),
    ];
    for (name, system, want) in cases {
        for clip in VOICES {
            for codec in [Codec::Pcmu, Codec::Pcma] {
                let sent = sent(codec, script(clip, false));
                let relayed = system.relayed(&sent);
                let packets = packet_model(&sent, &relayed);
                assert!(
                    packets.unheard && packets.heard == 0,
                    "{name} {clip} {codec:?}: {packets:?}"
                );
                assert_eq!(packets.cut, Band::Failing, "{name} {clip} {codec:?}");
                assert_eq!(audio_model(&sent, &relayed, codec), want, "{name} {clip} {codec:?}");
            }
        }
    }
}
