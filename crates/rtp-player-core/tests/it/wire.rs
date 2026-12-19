//! What the tests read of a stream: its packets, driven from an instant to
//! the end of a play, and their header fields as the wire states them.

use std::time::Duration;

use rtp_player_core::{Packet, PlayId, RtpStep, Script, Stream, StreamConfig};
use rtp_wire::{RtpPacket, TelephoneEvent};

pub const SEED: u64 = 0x5eed_0001;

pub fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// A PCMU stream started at the origin, seeded with [`SEED`].
pub fn stream() -> Stream {
    Stream::new(StreamConfig::default(), SEED, Duration::ZERO).unwrap()
}

/// The packets of `play`, asked at each instant the stream names, from
/// `from` until it holds or ends.
pub fn run(stream: &mut Stream, play: PlayId, from: Duration) -> Vec<Packet> {
    let mut now = from;
    let mut sent = Vec::new();
    for _ in 0..100_000 {
        match stream.next_rtp(now, play) {
            RtpStep::Send(packet) => sent.push(packet),
            RtpStep::Wait(at) => {
                assert!(at > now, "a wait names a later instant");
                now = at;
            }
            RtpStep::Held | RtpStep::Done => return sent,
            RtpStep::Unwritable(e) => panic!("unwritable: {e}"),
            RtpStep::Withheld => {}
        }
    }
    panic!("the play never ended");
}

/// `script` played from `at` on a fresh [`stream`], to its end.
pub fn played(script: Script, at: Duration) -> Vec<Rtp> {
    let mut s = stream();
    let play = s.play(script, at);
    run(&mut s, play, at).iter().map(Rtp::of).collect()
}

/// The fields of one RTP packet as the wire states them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rtp {
    pub at: Duration,
    pub marker: bool,
    pub payload_type: u8,
    pub seq: u16,
    pub timestamp: u32,
    pub ssrc: u32,
    pub payload: Vec<u8>,
}

impl Rtp {
    pub fn of(packet: &Packet) -> Self {
        let rtp = RtpPacket::parse(&packet.bytes).unwrap();
        assert_eq!(rtp.header_len(), 12, "a fixed header, no CSRC, no extension");
        assert_eq!(rtp.padding(), 0);
        Self {
            at: packet.at,
            marker: rtp.marker(),
            payload_type: rtp.payload_type().get(),
            seq: rtp.seq().get(),
            timestamp: rtp.timestamp().get(),
            ssrc: rtp.ssrc().get(),
            payload: rtp.payload().to_vec(),
        }
    }

    /// The one event block of a telephone-event packet.
    pub fn event(&self) -> TelephoneEvent {
        let blocks: Vec<_> = TelephoneEvent::parse_all(&self.payload).unwrap().collect();
        assert_eq!(blocks.len(), 1, "one event per packet");
        blocks[0]
    }
}

/// Each packet's sequence number less the first's, modulo 2^16.
pub fn seq_steps(packets: &[Rtp]) -> Vec<u16> {
    packets.iter().map(|p| p.seq.wrapping_sub(packets[0].seq)).collect()
}

/// Each packet's timestamp less the first's, modulo 2^32.
pub fn timestamp_steps(packets: &[Rtp]) -> Vec<u32> {
    packets.iter().map(|p| p.timestamp.wrapping_sub(packets[0].timestamp)).collect()
}

pub fn markers(packets: &[Rtp]) -> Vec<bool> {
    packets.iter().map(|p| p.marker).collect()
}

pub fn instants(packets: &[Rtp]) -> Vec<Duration> {
    packets.iter().map(|p| p.at).collect()
}
