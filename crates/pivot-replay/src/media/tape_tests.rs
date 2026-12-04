use super::*;

use media_harness::player::{Tape, TapedPacket};
use rtp_trace::{Fate, Seen};
use rtp_wire::{PayloadType, RtpHeader, Seq, Ssrc, Timestamp};
use scenario_harness::ListenerQuality;

use crate::media::figures::tests::{document, runs};
use crate::media::figures::{figures, peers};

const ALICE: &str = "127.0.0.2:40000";
const BOB: &str = "127.0.0.3:40002";
const RELAY_A: &str = "127.0.0.1:30000";
const RELAY_B: &str = "127.0.0.1:30002";

/// Alice's source in [`runs`].
const ALICE_SSRC: u32 = 0xA;

/// The samples of a packet Alice sent, as Bob's tape holds them.
const VOICE: i16 = 1000;

/// The packets Alice sends: 200 ms at 20 ms.
const PACKETS: u16 = 10;

/// The PCMU packet `seq` of `ssrc` at `timestamp`, its 160 octets `octet`.
fn seen(ssrc: u32, seq: u16, timestamp: u32, octet: u8) -> Seen {
    let header = RtpHeader {
        marker: false,
        payload_type: PayloadType::new(0).unwrap(),
        seq: Seq::new(seq),
        timestamp: Timestamp::new(timestamp),
        ssrc: Ssrc::new(ssrc),
        csrcs: &[],
        extension: None,
        padding: 0,
    };
    let mut buf = [0u8; 256];
    let len = header.write(&[octet; 160], &mut buf).unwrap();
    Seen::of(&buf[..len])
}

fn record(stamp: u64, from: &str, to: &str, seen: Seen) -> MediaRecord {
    MediaRecord {
        stamp,
        at_ms: stamp,
        from: from.parse().unwrap(),
        to: to.parse().unwrap(),
        seen,
        fate: Fate::InFlight,
    }
}

fn on_tape(ssrc: u32, seq: u16, timestamp: u32, sample: i16) -> TapedPacket {
    TapedPacket {
        ssrc: Ssrc::new(ssrc),
        seq: Seq::new(seq),
        timestamp: Timestamp::new(timestamp),
        samples: vec![sample; 160],
    }
}

/// What Bob reached, and what his tape held of it.
struct Cell {
    trace: MediaTrace,
    runs: Vec<LegRun>,
}

/// Alice sends [`PACKETS`] packets from timestamp `base`; the relay hands
/// Bob those `relayed`, those of them in `rewritten` with another payload
/// (and his tape their other samples), and `foreign` packets (source,
/// sequence number, timestamp) Alice never sent with her voice's samples.
fn cell(base: u32, relayed: &[u16], rewritten: &[u16], foreign: &[(u32, u16, u32)]) -> Cell {
    let timestamp = |seq: u16| base.wrapping_add(160 * u32::from(seq));
    let mut records = Vec::new();
    for seq in 0..PACKETS {
        records.push(record(0, ALICE, RELAY_A, seen(ALICE_SSRC, seq, timestamp(seq), 0x80)));
    }
    let mut tape = Tape::default();
    for &seq in relayed {
        let (octet, sample) = if rewritten.contains(&seq) { (0x10, -7) } else { (0x80, VOICE) };
        records.push(record(0, RELAY_B, BOB, seen(ALICE_SSRC, seq, timestamp(seq), octet)));
        tape.packets.push(on_tape(ALICE_SSRC, seq, timestamp(seq), sample));
    }
    for &(ssrc, seq, at) in foreign {
        records.push(record(0, RELAY_B, BOB, seen(ssrc, seq, at, 0x80)));
        tape.packets.push(on_tape(ssrc, seq, at, VOICE));
    }
    let records = records
        .into_iter()
        .zip(1u64..)
        .map(|(record, stamp)| MediaRecord { stamp, at_ms: stamp, ..record })
        .collect();
    let mut runs = runs(10_000);
    runs[1].tape = tape;
    Cell { trace: MediaTrace::new(records), runs }
}

impl Cell {
    fn figures(&self) -> Figures {
        figures(&self.trace, &self.runs, &peers(&document()), ListenerQuality::DEFAULT)
    }

    /// The one stream taped: its span and what Bob heard of it.
    fn heard(&self) -> (u64, Vec<i16>) {
        let figures = self.figures();
        let streams = taped(&figures, &self.trace, &self.runs);
        let [one] = streams.as_slice() else { panic!("one stream taped") };
        (one.span(), one.heard(&self.trace))
    }
}

/// Each packet time of `samples`: `v` Alice's voice, `.` silence, `?`
/// anything else.
fn frames(samples: &[i16]) -> String {
    samples
        .chunks(160)
        .map(|frame| match frame {
            f if f.iter().all(|s| *s == VOICE) => 'v',
            f if f.iter().all(|s| *s == 0) => '.',
            _ => '?',
        })
        .collect()
}

#[test]
fn a_packet_lost_in_the_middle_is_silence_of_one_packet_time_at_its_place() {
    let relayed: Vec<u16> = (0..PACKETS).filter(|seq| *seq != 5).collect();
    let (span, heard) = cell(0, &relayed, &[], &[]).heard();
    assert_eq!(span, 1600);
    assert_eq!(frames(&heard), "vvvvv.vvvv");
}

#[test]
fn a_cut_at_the_start_is_leading_silence_of_its_length() {
    let (span, heard) = cell(0, &[3, 4, 5, 6, 7, 8, 9], &[], &[]).heard();
    assert_eq!((span, frames(&heard).as_str()), (1600, "...vvvvvvv"));
}

#[test]
fn the_timestamps_place_the_packets_across_the_clock_s_wrap() {
    let base = u32::MAX - 300;
    let relayed: Vec<u16> = (0..PACKETS).filter(|seq| *seq != 2).collect();
    let (span, heard) = cell(base, &relayed, &[], &[]).heard();
    assert_eq!((span, frames(&heard).as_str()), (1600, "vv.vvvvvvv"));
}

#[test]
fn the_system_s_own_sources_and_renumbered_copies_are_placed_nowhere() {
    let foreign =
        [(0xF, 2, 320), (0xF, 3, 480), (ALICE_SSRC, 102, 320), (ALICE_SSRC, 3, 481), (0xF, 4, 640)];
    let cell = cell(0, &[0, 1, 5, 6, 7, 8, 9], &[], &foreign);
    let (_, heard) = cell.heard();
    assert_eq!(frames(&heard), "vv...vvvvv");
    assert_eq!(cell.figures().legs[1].heard_foreign, 1, "the system's own source is heard");
}

#[test]
fn a_packet_its_listener_took_with_another_payload_than_was_sent_is_silence() {
    let all: Vec<u16> = (0..PACKETS).collect();
    let (_, heard) = cell(0, &all, &[4, 7], &[]).heard();
    assert_eq!(frames(&heard), "vvvv.vv.vv");
}

#[test]
fn a_taped_packet_the_trace_never_shows_its_listener_taking_is_silence() {
    let mut cell = cell(0, &[0, 1, 2], &[], &[]);
    cell.runs[1].tape.packets.push(on_tape(ALICE_SSRC, 3, 480, VOICE));
    let (_, heard) = cell.heard();
    assert_eq!(frames(&heard), "vvv.......");
}

#[test]
fn a_stream_no_endpoint_heard_is_silence_of_its_whole_length() {
    let cell = cell(0, &[], &[], &[]);
    let (span, heard) = cell.heard();
    assert_eq!(cell.figures().streams[0].to_leg, None);
    assert_eq!((span, frames(&heard).as_str()), (1600, ".........."));
}

#[test]
fn an_opaque_stream_and_one_no_leg_can_hear_are_not_taped() {
    let all: Vec<u16> = (0..PACKETS).collect();
    let mut opaque = cell(0, &all, &[], &[]);
    opaque.runs[0].plan.plays[0].codec = Codec::G729Opaque;
    let figures = opaque.figures();
    assert!(figures.streams[0].opaque);
    assert!(taped(&figures, &opaque.trace, &opaque.runs).is_empty());
    let mut alone = cell(0, &all, &[], &[]);
    alone.runs.truncate(1);
    let figures = alone.figures();
    assert!(!figures.streams[0].listened);
    assert!(taped(&figures, &alone.trace, &alone.runs).is_empty());
}
