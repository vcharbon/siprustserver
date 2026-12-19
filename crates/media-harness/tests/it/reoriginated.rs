//! The audio comparison over a system that re-originates RTP: a stream of
//! each reference voice sent by the player, relayed by the stand-in under
//! its own numbering and clock, read by a listener that tapes it, played out
//! through the strict receiver, and compared frame by frame with what was
//! sent. Every instant is stated: no clock runs.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::time::Duration;

use media_harness::audio::{heard_frames, sent_frames, HeardAudio};
use media_harness::reoriginate::{Gap, Reoriginating};
use media_harness::{reference_clip, ClipName};
use rtp_player_core::{
    play_out, Codec, Flow, Limits, ListenConfig, Listener, Packet, Played, PlayoutConfig, RtpStep,
    Script, Stream, StreamConfig, Verb,
};
use rtp_wire::{RtpHeader, RtpPacket, Seq, Timestamp};

const VOICES: [ClipName; 3] = [ClipName::Alice, ClipName::Bob, ClipName::Charlie];

const SEED: u64 = 0x0a0d_10ff;

const FRAME: usize = 160;

fn far() -> SocketAddr {
    "192.0.2.10:40000".parse().unwrap()
}

fn said(clip: ClipName, ms: usize) -> Vec<i16> {
    reference_clip(clip).into_iter().cycle().take(ms * 8).collect()
}

/// The packets a player sends of `script` in `codec`, each at its deadline.
pub(crate) fn sent(codec: Codec, script: Script) -> Vec<Packet> {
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

fn voice(clip: ClipName, codec: Codec, ms: usize) -> Vec<Packet> {
    sent(codec, Script::say(said(clip, ms)))
}

fn played(relayed: &[Packet], codec: Codec, limits: Limits) -> Played {
    let mut listener =
        Listener::new(ListenConfig { tape: true, limits, ..ListenConfig::default() });
    for packet in relayed {
        listener.on_datagram(packet.at, Flow::Rtp, far(), &packet.bytes);
    }
    play_out(&listener.take_tape(), PlayoutConfig::of(codec))
}

/// The frames of `sent` whose copy the listener of `relayed` did not hear.
fn unheard(sent: &[Packet], relayed: &[Packet], codec: Codec) -> Vec<usize> {
    let played = played(relayed, codec, Limits::default());
    let heard = HeardAudio { from: played.from, samples: &played.samples };
    let frames = sent_frames(sent, codec);
    assert!(!frames.is_empty());
    heard_frames(&frames, heard)
        .iter()
        .enumerate()
        .filter(|(_, at)| at.is_none())
        .map(|(n, _)| n)
        .collect()
}

fn numbering(packets: &[Packet]) -> BTreeSet<(u32, u16, u32)> {
    packets
        .iter()
        .map(|p| RtpPacket::parse(&p.bytes).unwrap())
        .map(|rtp| (rtp.ssrc().get(), rtp.seq().get(), rtp.timestamp().get()))
        .collect()
}

#[test]
fn a_re_originated_stream_is_heard_whole_though_no_packet_keeps_its_numbering() {
    for clip in VOICES {
        for codec in [Codec::Pcmu, Codec::Pcma] {
            let sent = voice(clip, codec, 600);
            let relayed = Reoriginating::default().relayed(&sent);
            assert_eq!((sent.len(), relayed.len()), (30, 30));
            assert!(numbering(&sent).is_disjoint(&numbering(&relayed)), "{clip} {codec:?}");
            assert_eq!(unheard(&sent, &relayed, codec), Vec::<usize>::new(), "{clip} {codec:?}");
        }
    }
}

#[test]
fn one_frame_dropped_is_that_frame_lost_whether_its_gap_is_closed_or_kept() {
    for clip in VOICES {
        for codec in [Codec::Pcmu, Codec::Pcma] {
            for gap in [Gap::Closed, Gap::Kept] {
                let sent = voice(clip, codec, 600);
                let relayed =
                    Reoriginating { dropped: vec![(12, gap)], ..Reoriginating::default() }
                        .relayed(&sent);
                assert_eq!(relayed.len(), 29);
                assert_eq!(unheard(&sent, &relayed, codec), [12], "{clip} {codec:?} {gap:?}");
            }
        }
    }
}

#[test]
fn a_run_of_five_dropped_and_closed_is_those_five_lost() {
    for clip in VOICES {
        let sent = voice(clip, Codec::Pcmu, 600);
        let dropped = (12..17).map(|n| (n, Gap::Closed)).collect();
        let buffer = Duration::from_millis(120);
        let relayed = Reoriginating { dropped, buffer, ..Reoriginating::default() }.relayed(&sent);
        assert_eq!(relayed.len(), 25);
        let timestamps: Vec<u32> =
            relayed.iter().map(|p| RtpPacket::parse(&p.bytes).unwrap().timestamp().get()).collect();
        assert!(timestamps.windows(2).all(|t| t[1] - t[0] == 160), "every gap closed");
        assert_eq!(unheard(&sent, &relayed, Codec::Pcmu), [12, 13, 14, 15, 16], "{clip}");
    }
}

#[test]
fn the_first_100_ms_cut_is_the_first_five_frames_lost() {
    for clip in VOICES {
        let sent = voice(clip, Codec::Pcmu, 600);
        let relayed = Reoriginating { cut: Duration::from_millis(100), ..Reoriginating::default() }
            .relayed(&sent);
        assert_eq!(unheard(&sent, &relayed, Codec::Pcmu), [0, 1, 2, 3, 4], "{clip}");
    }
}

#[test]
fn a_cut_of_two_seconds_is_not_taken_for_the_clip_s_loop() {
    let sent = voice(ClipName::Alice, Codec::Pcmu, 4000);
    let relayed =
        Reoriginating { cut: Duration::from_secs(2), ..Reoriginating::default() }.relayed(&sent);
    assert_eq!(unheard(&sent, &relayed, Codec::Pcmu), (0..100).collect::<Vec<usize>>());
}

#[test]
fn transcoded_through_the_other_law_and_back_the_same_frames_are_heard() {
    for clip in VOICES {
        let sent = voice(clip, Codec::Pcmu, 600);
        let system = Reoriginating { dropped: vec![(12, Gap::Closed)], ..Reoriginating::default() };
        let transcoded = Reoriginating { transcoded: true, ..system.clone() }.relayed(&sent);
        let altered = system
            .relayed(&sent)
            .iter()
            .zip(&transcoded)
            .filter(|(a, b)| a.bytes != b.bytes)
            .count();
        assert!(altered > 0, "{clip}: the transcoding altered no payload");
        assert_eq!(unheard(&sent, &transcoded, Codec::Pcmu), [12], "{clip}");
    }
}

#[test]
fn late_duplicated_and_swapped_packets_play_as_the_receiver_s_depth_allows() {
    let sent = voice(ClipName::Bob, Codec::Pcmu, 600);
    let system = Reoriginating {
        duplicated: vec![3],
        swapped: vec![6],
        delayed: vec![(9, Duration::from_millis(200))],
        ..Reoriginating::default()
    };
    let relayed = system.relayed(&sent);
    let counts = played(&relayed, Codec::Pcmu, Limits::default()).counts;
    assert_eq!((counts.played, counts.late, counts.duplicates, counts.reordered), (29, 1, 1, 2));
    assert_eq!(unheard(&sent, &relayed, Codec::Pcmu), [9]);
}

/// `relayed` but its packets `dropped`, each later packet renumbered and
/// re-stamped onto the place of the one before it as many times as packets
/// were dropped before it, and still sent when it was: a system that closes
/// a gap in its timestamps alone.
fn restamped(relayed: &[Packet], dropped: &[usize]) -> Vec<Packet> {
    let mut gone = 0u16;
    let mut out = Vec::new();
    for (n, packet) in relayed.iter().enumerate() {
        if dropped.contains(&n) {
            gone += 1;
            continue;
        }
        let rtp = RtpPacket::parse(&packet.bytes).unwrap();
        let header = RtpHeader {
            marker: rtp.marker(),
            payload_type: rtp.payload_type(),
            seq: Seq::new(rtp.seq().get().wrapping_sub(gone)),
            timestamp: Timestamp::new(rtp.timestamp().get().wrapping_sub(160 * u32::from(gone))),
            ssrc: rtp.ssrc(),
            csrcs: &[],
            extension: None,
            padding: 0,
        };
        let mut bytes = vec![0u8; packet.bytes.len()];
        let len = header.write(rtp.payload(), &mut bytes).unwrap();
        bytes.truncate(len);
        out.push(Packet { at: packet.at, bytes });
    }
    out
}

#[test]
fn four_frames_dropped_and_closed_in_the_timestamps_alone_cost_two_late_frames_more() {
    for clip in VOICES {
        let sent = voice(clip, Codec::Pcmu, 600);
        let relayed = restamped(&Reoriginating::default().relayed(&sent), &[10, 11, 12, 13]);
        assert_eq!(unheard(&sent, &relayed, Codec::Pcmu), (10..16).collect::<Vec<_>>(), "{clip}");
        let counts = played(&relayed, Codec::Pcmu, Limits::default()).counts;
        assert_eq!((counts.played, counts.late, counts.resyncs), (24, 2, 1), "{clip}");
    }
}

#[test]
fn a_delay_step_of_100_ms_mid_stream_costs_the_two_late_frames_before_the_resync() {
    for clip in VOICES {
        let sent = voice(clip, Codec::Pcmu, 600);
        let delayed = (10..30).map(|n| (n, Duration::from_millis(100))).collect();
        let relayed = Reoriginating { delayed, ..Reoriginating::default() }.relayed(&sent);
        assert_eq!(unheard(&sent, &relayed, Codec::Pcmu), [10, 11], "{clip}");
        let counts = played(&relayed, Codec::Pcmu, Limits::default()).counts;
        assert_eq!((counts.played, counts.late, counts.resyncs), (28, 2, 1), "{clip}");
    }
}

#[test]
fn four_single_drops_closed_in_the_timestamps_alone_add_up_to_a_resync() {
    for clip in VOICES {
        let sent = voice(clip, Codec::Pcmu, 4000);
        let relayed = restamped(&Reoriginating::default().relayed(&sent), &[40, 80, 120, 160]);
        let three_drops_fit_the_depth = [40, 80, 120];
        let the_fourth_and_two_late = [160, 161, 162];
        let want: Vec<usize> =
            three_drops_fit_the_depth.into_iter().chain(the_fourth_and_two_late).collect();
        assert_eq!(unheard(&sent, &relayed, Codec::Pcmu), want, "{clip}");
        let counts = played(&relayed, Codec::Pcmu, Limits::default()).counts;
        assert_eq!((counts.late, counts.resyncs), (2, 1), "{clip}");
    }
}

#[test]
fn two_talkspurts_with_a_silence_between_the_second_going_on_with_the_voice_are_heard_whole() {
    for clip in VOICES {
        let mut voice = said(clip, 600);
        let rest = voice.split_off(300 * 8);
        let script = Script::say(voice)
            .then(Verb::Silence(Duration::from_millis(200)))
            .then(Verb::Say(rest));
        let sent = sent(Codec::Pcmu, script);
        let relayed = Reoriginating::default().relayed(&sent);
        assert_eq!(relayed.len(), 30);
        assert_eq!(unheard(&sent, &relayed, Codec::Pcmu), Vec::<usize>::new(), "{clip}");
    }
}

#[test]
fn a_tape_that_reached_its_bound_plays_out_truncated() {
    let sent = voice(ClipName::Charlie, Codec::Pcmu, 600);
    let relayed = Reoriginating::default().relayed(&sent);
    let bounded = played(&relayed, Codec::Pcmu, Limits { tape_packets: 10, ..Limits::default() });
    assert!(bounded.truncated);
    assert_eq!(bounded.samples.len(), 10 * FRAME);
    assert!(!played(&relayed, Codec::Pcmu, Limits::default()).truncated);
}
