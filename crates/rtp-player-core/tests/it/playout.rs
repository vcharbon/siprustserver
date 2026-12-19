//! The playout of a tape on stated arrival instants: a talkspurt plays one
//! depth after its first packet arrived, each packet at its timestamp's
//! place; reordering within the depth undone, a late packet silence, late
//! packets in a row re-anchoring their talkspurt, a copy played once,
//! another payload type not decoded, a lone packet of another source not
//! played, two sources at once added, a talkspurt after a silence placed at
//! its arrival and ending its source's talkspurt before, and a truncated
//! tape said so.

use std::net::SocketAddr;
use std::time::Duration;

use rtp_player_core::{
    play_out, Codec, Flow, ListenConfig, Listener, Played, PlayoutConfig, Script, Stream,
    StreamConfig, Tape, TapedPacket,
};
use rtp_wire::{Seq, Ssrc, Timestamp};

use crate::wire::{ms, run, SEED};

const FRAME: usize = 160;

const SOURCE: u32 = 0x00c0_ffee;

const FIRST_TS: u32 = 4000;

const DEPTH_MS: u64 = 60;

fn config() -> PlayoutConfig {
    PlayoutConfig { depth: ms(DEPTH_MS), ..PlayoutConfig::of(Codec::Pcmu) }
}

fn samples_of(n: u16) -> Vec<i16> {
    vec![i16::try_from(n).unwrap() + 1; FRAME]
}

/// Packet `n` of `ssrc` (sequence `n`, timestamp `n` frames after the
/// first), read at `at_ms`, its samples all `n + 1`.
fn of(ssrc: u32, n: u16, at_ms: u64) -> TapedPacket {
    TapedPacket {
        at: ms(at_ms),
        ssrc: Ssrc::new(ssrc),
        seq: Seq::new(100 + n),
        timestamp: Timestamp::new(FIRST_TS + 160 * u32::from(n)),
        payload_type: 0,
        marker: n == 0,
        samples: samples_of(n),
    }
}

fn packet(n: u16, at_ms: u64) -> TapedPacket {
    of(SOURCE, n, at_ms)
}

fn tape(packets: Vec<TapedPacket>) -> Tape {
    let samples = packets.iter().map(|p| p.samples.len()).sum();
    Tape { packets, samples, dropped: 0 }
}

/// The frames played, one value per frame of 160 samples: the packet's
/// `n + 1`, 0 where silence.
fn frames(played: &Played) -> Vec<i16> {
    played.samples.chunks(FRAME).map(|frame| frame[0]).collect()
}

#[test]
fn a_talkspurt_plays_one_depth_after_its_first_packet_arrived_each_packet_at_its_place() {
    let played =
        play_out(&tape((0..5).map(|n| packet(n, 3 + 20 * u64::from(n))).collect()), config());
    assert_eq!(played.from, ms(3 + DEPTH_MS));
    assert_eq!(frames(&played), [1, 2, 3, 4, 5]);
    let c = played.counts;
    assert_eq!((c.played, c.late, c.talkspurts, c.sources, played.truncated), (5, 0, 1, 1, false));
}

#[test]
fn a_packet_reordered_within_the_depth_plays_at_its_place() {
    let arrivals = [(0, 0), (2, 20), (1, 41), (3, 60), (4, 80)];
    let played = play_out(&tape(arrivals.map(|(n, at)| packet(n, at)).to_vec()), config());
    assert_eq!(frames(&played), [1, 2, 3, 4, 5]);
    assert_eq!((played.counts.played, played.counts.reordered, played.counts.late), (5, 1, 0));
}

#[test]
fn a_packet_read_after_its_playout_instant_is_not_played_and_counted_late() {
    let instant_of_two = 2 * 20 + DEPTH_MS;
    let arrivals = [(0, 0), (1, 20), (3, 60), (2, instant_of_two + 1), (4, 80)];
    let played = play_out(&tape(arrivals.map(|(n, at)| packet(n, at)).to_vec()), config());
    assert_eq!(frames(&played), [1, 2, 0, 4, 5]);
    assert_eq!((played.counts.played, played.counts.late, played.counts.reordered), (4, 1, 1));
}

#[test]
fn a_packet_read_at_its_playout_instant_plays() {
    let instant_of_two = 2 * 20 + DEPTH_MS;
    let arrivals = [(0, 0), (1, 20), (3, 60), (2, instant_of_two), (4, 80)];
    let played = play_out(&tape(arrivals.map(|(n, at)| packet(n, at)).to_vec()), config());
    assert_eq!(frames(&played), [1, 2, 3, 4, 5]);
    assert_eq!(played.counts.late, 0);
}

#[test]
fn the_third_late_packet_in_a_row_re_anchors_its_talkspurt_one_depth_after_its_arrival() {
    let delay_step = 80;
    let arrivals = (0..8).map(|n| (n, 20 * u64::from(n) + if n < 4 { 0 } else { delay_step }));
    let played = play_out(&tape(arrivals.map(|(n, at)| packet(n, at)).collect()), config());
    let resumed = 6 * 20 + delay_step + DEPTH_MS;
    assert_eq!(ms(resumed) - played.from, ms(10 * 20));
    assert_eq!(frames(&played), [1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 7, 8]);
    let c = played.counts;
    assert_eq!((c.played, c.late, c.resyncs, c.talkspurts), (6, 2, 1, 1));
}

#[test]
fn late_packets_with_a_played_one_between_them_re_anchor_nothing() {
    let late_by_1_ms = |n: u64| 20 * n + DEPTH_MS + 1;
    let arrivals = [(0, 0), (1, 20), (2, late_by_1_ms(2)), (3, 102), (4, 103)].into_iter().chain([
        (5, late_by_1_ms(5)),
        (6, 162),
        (7, 163),
        (8, late_by_1_ms(8)),
        (9, 222),
        (10, 223),
    ]);
    let played = play_out(&tape(arrivals.map(|(n, at)| packet(n, at)).collect()), config());
    assert_eq!(frames(&played), [1, 2, 0, 4, 5, 0, 7, 8, 0, 10, 11]);
    let c = played.counts;
    assert_eq!((c.played, c.late, c.reordered, c.resyncs), (8, 3, 0, 0));
}

#[test]
fn late_packets_that_arrive_after_one_numbered_later_re_anchor_nothing() {
    let arrivals = (0..10)
        .map(|n| (n, if (2..5).contains(&n) { 165 + u64::from(n) } else { 20 * u64::from(n) }));
    let mut packets: Vec<TapedPacket> = arrivals.map(|(n, at)| packet(n, at)).collect();
    packets.sort_by_key(|p| p.at);
    let played = play_out(&tape(packets), config());
    assert_eq!(frames(&played), [1, 2, 0, 0, 0, 6, 7, 8, 9, 10]);
    let c = played.counts;
    assert_eq!((c.played, c.late, c.reordered, c.resyncs), (7, 3, 3, 0));
}

#[test]
fn a_talkspurt_plays_nothing_past_the_instant_its_source_s_next_one_starts() {
    let next = TapedPacket { marker: true, ..packet(50, 45) };
    let packets = vec![packet(0, 0), packet(1, 20), packet(2, 30), next, packet(51, 65)];
    let played = play_out(&tape(packets), config());
    assert_eq!(played.from, ms(DEPTH_MS));
    let heard = [79, 99, 104, 105, 124, 125, 144].map(|n| at(&played, n - DEPTH_MS));
    assert_eq!(heard, [1, 2, 3, 51, 51, 52, 52]);
    assert_eq!(played.samples.len(), usize::try_from(ticks(ms(145 - DEPTH_MS))).unwrap());
}

#[test]
fn a_packet_heard_twice_plays_once() {
    let arrivals = [(0, 0), (1, 20), (1, 21), (2, 40), (0, 45)];
    let played = play_out(&tape(arrivals.map(|(n, at)| packet(n, at)).to_vec()), config());
    assert_eq!(frames(&played), [1, 2, 3]);
    assert_eq!((played.counts.played, played.counts.duplicates), (3, 2));
}

#[test]
fn a_packet_lost_is_silence_and_nothing_conceals_it() {
    let played =
        play_out(&tape([0, 1, 3, 4].map(|n| packet(n, 20 * u64::from(n))).to_vec()), config());
    assert_eq!(frames(&played), [1, 2, 0, 4, 5]);
    assert!(played.samples[2 * FRAME..3 * FRAME].iter().all(|s| *s == 0));
}

#[test]
fn a_packet_of_another_payload_type_is_not_decoded_and_counted() {
    let mut packets: Vec<TapedPacket> = (0..3).map(|n| packet(n, 20 * u64::from(n))).collect();
    packets[1].payload_type = 8;
    let played = play_out(&tape(packets), config());
    assert_eq!(frames(&played), [1, 0, 3]);
    assert_eq!((played.counts.played, played.counts.other_payload), (2, 1));
}

/// The sample `played` plays `at_ms` after it starts.
fn at(played: &Played, at_ms: u64) -> i16 {
    played.samples[usize::try_from(ticks(ms(at_ms))).unwrap()]
}

#[test]
fn two_sources_at_once_each_play_from_their_own_arrival_and_add() {
    let other = 0x0bad_cafe;
    let mut packets: Vec<TapedPacket> = (0..4).map(|n| packet(n, 20 * u64::from(n))).collect();
    packets.insert(2, TapedPacket { timestamp: Timestamp::new(90_000), ..of(other, 7, 35) });
    packets.push(TapedPacket { timestamp: Timestamp::new(90_160), ..of(other, 8, 75) });
    let played = play_out(&tape(packets), config());
    assert_eq!(played.from, ms(DEPTH_MS));
    let heard = [10, 30, 37, 45, 57, 65, 77].map(|n| at(&played, n));
    assert_eq!(heard, [1, 2, 2 + 8, 3 + 8, 3 + 9, 4 + 9, 4]);
    let c = played.counts;
    assert_eq!((c.played, c.talkspurts, c.sources), (6, 2, 2));
}

#[test]
fn a_lone_packet_of_another_source_plays_nothing() {
    let stray = TapedPacket { timestamp: Timestamp::new(90_000), ..of(0x0bad_cafe, 20, 100) };
    let mut packets: Vec<TapedPacket> = (0..10).map(|n| packet(n, 20 * u64::from(n))).collect();
    packets.insert(6, stray);
    let played = play_out(&tape(packets), config());
    assert_eq!(frames(&played), [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
    let c = played.counts;
    assert_eq!((c.played, c.unconfirmed, c.sources), (10, 1, 2));
}

#[test]
fn a_source_whose_packets_never_follow_one_another_plays_nothing() {
    let other = 0x0bad_cafe;
    let scattered = [(3, 30), (5, 50), (7, 70)].map(|(n, at)| of(other, n, at));
    let mut packets: Vec<TapedPacket> = (0..10).map(|n| packet(n, 20 * u64::from(n))).collect();
    packets.extend(scattered);
    packets.sort_by_key(|p| p.at);
    let played = play_out(&tape(packets), config());
    assert_eq!(frames(&played), [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
    assert_eq!((played.counts.played, played.counts.unconfirmed), (10, 3));
}

#[test]
fn a_source_whose_second_packet_is_lost_plays_its_first_once_two_follow_in_sequence() {
    let played =
        play_out(&tape([0, 2, 3].map(|n| packet(n, 20 * u64::from(n))).to_vec()), config());
    assert_eq!(frames(&played), [1, 0, 3, 4]);
    assert_eq!(played.counts.played, 3);
}

#[test]
fn a_source_that_stops_as_another_starts_plays_as_a_switch() {
    let other = 0x0bad_cafe;
    let packets = vec![packet(0, 0), packet(1, 20), of(other, 4, 40), of(other, 5, 60)];
    let played = play_out(&tape(packets), config());
    assert_eq!(frames(&played), [1, 2, 5, 6]);
}

#[test]
fn a_talkspurt_after_a_silence_is_placed_at_its_arrival_not_at_its_timestamp() {
    let after_silence = TapedPacket { marker: true, ..packet(50, 140) };
    let played = play_out(&tape(vec![packet(0, 0), packet(1, 20), after_silence]), config());
    let resumed = usize::try_from(ticks(ms(140 + DEPTH_MS) - played.from)).unwrap();
    assert_eq!(played.samples.len(), resumed + FRAME);
    assert_eq!(played.samples[resumed..], samples_of(50)[..]);
    assert!(played.samples[2 * FRAME..resumed].iter().all(|s| *s == 0));
    assert_eq!(played.counts.talkspurts, 2);
}

#[test]
fn a_marker_on_a_packet_that_follows_its_talkspurt_starts_none() {
    let marked = TapedPacket { marker: true, ..packet(1, 30) };
    let played = play_out(&tape(vec![packet(0, 0), marked, packet(2, 40)]), config());
    assert_eq!(frames(&played), [1, 2, 3]);
    assert_eq!(played.counts.talkspurts, 1);
}

#[test]
fn a_tape_that_dropped_packets_or_a_timeline_past_its_bound_is_truncated() {
    let mut dropped = tape((0..3).map(|n| packet(n, 20 * u64::from(n))).collect());
    dropped.dropped = 1;
    assert!(play_out(&dropped, config()).truncated);
    let whole = tape((0..3).map(|n| packet(n, 20 * u64::from(n))).collect());
    assert!(!play_out(&whole, config()).truncated);
    let bounded = play_out(&whole, PlayoutConfig { max_samples: 400, ..config() });
    assert_eq!((bounded.samples.len(), bounded.truncated), (400, true));
}

#[test]
fn what_a_listener_tapes_of_a_stream_plays_as_its_samples_said() {
    let said: Vec<i16> = (0..800).map(|n| i16::try_from(n * 37 % 2000).unwrap() - 1000).collect();
    let mut stream = Stream::new(StreamConfig::default(), SEED, Duration::ZERO).unwrap();
    let play = stream.play(Script::say(said.clone()), Duration::ZERO);
    let mut listener = Listener::new(ListenConfig { tape: true, ..ListenConfig::default() });
    let far: SocketAddr = "192.0.2.40:49180".parse().unwrap();
    for packet in run(&mut stream, play, Duration::ZERO) {
        listener.on_datagram(packet.at + ms(7), Flow::Rtp, far, &packet.bytes);
    }
    let played = play_out(&listener.take_tape(), config());
    let decoded: Vec<i16> =
        Codec::Pcmu.encode(&said).iter().map(|o| rtp_player_core::mulaw_decode(*o)).collect();
    assert_eq!(played.from, ms(7 + DEPTH_MS));
    assert_eq!(played.samples, decoded);
}

fn ticks(d: Duration) -> u128 {
    d.as_micros() / 125
}
