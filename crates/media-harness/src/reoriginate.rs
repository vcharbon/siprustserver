//! A stand-in for a system that terminates RTP and sends it again on its
//! own: a pure transform of the packets one G.711 stream sent, each at the
//! instant it reached the system, into the packets the system sends on,
//! each at the instant it reaches the far side.
//!
//! The system numbers what it sends itself: its own SSRC, sequence numbers
//! from its own first one, and timestamps on its own clock, one packet time
//! per slot from its own first. Its first slot falls `buffer` after the
//! first frame it keeps arrived; each slot sends the next frame it holds,
//! and a slot whose frame has not arrived yet sends nothing (its timestamp
//! passes). A frame it drops leaves its slot empty ([`Gap::Kept`]) or gives
//! it to the next frame ([`Gap::Closed`], which takes a buffer of one packet
//! time per gap closed). It can cut the start, pass the payload through the
//! other G.711 law and back, and the path after it can delay, duplicate and
//! swap packets. What is not G.711 audio of the stream's first payload type
//! is not relayed.

use std::time::Duration;

use rtp_player_core::{Codec, Packet, CLOCK_RATE};
use rtp_wire::{PayloadType, RtpHeader, RtpPacket, Seq, Ssrc, Timestamp};

/// What a dropped frame leaves on the system's clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gap {
    /// Its slot passes empty: the timestamps keep the gap.
    Kept,
    /// The next frame takes its slot: the timestamps close the gap.
    Closed,
}

/// How the system relays a stream: its numbering, its buffer and clock,
/// the path after it, and what it alters. Frames count from 0 among the
/// stream's audio packets as sent, packets among those the system sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reoriginating {
    pub ssrc: u32,
    pub first_seq: u16,
    pub first_timestamp: u32,
    pub ptime: Duration,
    pub buffer: Duration,
    pub transit: Duration,
    /// What arrives within this long of the stream's first frame is not
    /// relayed.
    pub cut: Duration,
    pub dropped: Vec<(usize, Gap)>,
    pub transcoded: bool,
    /// Packets that reach the far side this much later.
    pub delayed: Vec<(usize, Duration)>,
    /// Packets that reach the far side twice, the copy 1 ms after.
    pub duplicated: Vec<usize>,
    /// Packets that reach the far side 1 ms after the packet sent next.
    pub swapped: Vec<usize>,
}

impl Default for Reoriginating {
    /// A system of its own numbering that relays a 20 ms stream through a
    /// 40 ms buffer and a 5 ms path, and alters nothing.
    fn default() -> Self {
        Self {
            ssrc: 0x5eed_0b0b,
            first_seq: 7000,
            first_timestamp: 1_000_000,
            ptime: Duration::from_millis(20),
            buffer: Duration::from_millis(40),
            transit: Duration::from_millis(5),
            cut: Duration::ZERO,
            dropped: Vec::new(),
            transcoded: false,
            delayed: Vec::new(),
            duplicated: Vec::new(),
            swapped: Vec::new(),
        }
    }
}

/// A frame the system holds, or the empty slot a frame dropped with its gap
/// kept leaves.
enum Held<'p> {
    Frame { arrived: Duration, payload_type: PayloadType, payload: &'p [u8] },
    Hole { arrived: Duration },
}

impl Reoriginating {
    /// What the far side receives of `sent`, in arrival order.
    pub fn relayed(&self, sent: &[Packet]) -> Vec<Packet> {
        let held = self.held(sent);
        let Some(first) = held.first().map(Held::arrived) else { return Vec::new() };
        let start = first + self.buffer;
        let ticks = u32::try_from(self.ptime.as_micros() * u128::from(CLOCK_RATE) / 1_000_000)
            .unwrap_or(u32::MAX);
        let mut slot = 0u32;
        let mut out = Vec::new();
        for frame in &held {
            while start + self.ptime * slot < frame.arrived() {
                slot += 1;
            }
            if let Held::Frame { payload_type, payload, .. } = frame {
                let n = u16::try_from(out.len()).unwrap_or(u16::MAX);
                let header = RtpHeader {
                    marker: out.is_empty(),
                    payload_type: *payload_type,
                    seq: Seq::new(self.first_seq.wrapping_add(n)),
                    timestamp: Timestamp::new(
                        self.first_timestamp.wrapping_add(ticks.wrapping_mul(slot)),
                    ),
                    ssrc: Ssrc::new(self.ssrc),
                    csrcs: &[],
                    extension: None,
                    padding: 0,
                };
                let payload = self.payload(*payload_type, payload);
                let mut bytes = vec![0u8; 12 + payload.len()];
                let len = header.write(&payload, &mut bytes).unwrap_or(0);
                bytes.truncate(len);
                out.push(Packet { at: start + self.ptime * slot + self.transit, bytes });
            }
            slot += 1;
        }
        self.on_the_path(out)
    }

    /// The audio frames of `sent` the system holds, in order, past its cut
    /// and its drops.
    fn held<'p>(&self, sent: &'p [Packet]) -> Vec<Held<'p>> {
        let audio: Vec<(Duration, RtpPacket<'p>)> = sent
            .iter()
            .filter_map(|p| RtpPacket::parse(&p.bytes).ok().map(|rtp| (p.at, rtp)))
            .collect();
        let Some(payload_type) =
            audio.iter().map(|(_, rtp)| rtp.payload_type()).find(|pt| codec_of(*pt).is_some())
        else {
            return Vec::new();
        };
        let audio: Vec<(Duration, RtpPacket<'p>)> =
            audio.into_iter().filter(|(_, rtp)| rtp.payload_type() == payload_type).collect();
        let Some(first) = audio.first().map(|(at, _)| *at) else { return Vec::new() };
        audio
            .into_iter()
            .enumerate()
            .filter(|(_, (at, _))| *at >= first + self.cut)
            .filter_map(|(n, (arrived, rtp))| match self.dropped.iter().find(|(d, _)| *d == n) {
                Some((_, Gap::Closed)) => None,
                Some((_, Gap::Kept)) => Some(Held::Hole { arrived }),
                None => Some(Held::Frame { arrived, payload_type, payload: rtp.payload() }),
            })
            .collect()
    }

    fn payload(&self, payload_type: PayloadType, payload: &[u8]) -> Vec<u8> {
        let Some(codec) = codec_of(payload_type).filter(|_| self.transcoded) else {
            return payload.to_vec();
        };
        let other = if codec == Codec::Pcmu { Codec::Pcma } else { Codec::Pcmu };
        let mut samples = Vec::with_capacity(payload.len());
        codec.decode_into(payload, &mut samples);
        let mut through = Vec::with_capacity(samples.len());
        other.decode_into(&other.encode(&samples), &mut through);
        codec.encode(&through)
    }

    fn on_the_path(&self, mut out: Vec<Packet>) -> Vec<Packet> {
        let instants: Vec<Duration> = out.iter().map(|p| p.at).collect();
        for (n, packet) in out.iter_mut().enumerate() {
            if let Some((_, by)) = self.delayed.iter().find(|(d, _)| *d == n) {
                packet.at += *by;
            }
            if let Some(next) = instants.get(n + 1).filter(|_| self.swapped.contains(&n)) {
                packet.at = *next + Duration::from_millis(1);
            }
        }
        let copies: Vec<Packet> = self
            .duplicated
            .iter()
            .filter_map(|n| out.get(*n))
            .map(|p| Packet { at: p.at + Duration::from_millis(1), bytes: p.bytes.clone() })
            .collect();
        out.extend(copies);
        out.sort_by_key(|p| p.at);
        out
    }
}

impl Held<'_> {
    fn arrived(&self) -> Duration {
        match self {
            Held::Frame { arrived, .. } | Held::Hole { arrived } => *arrived,
        }
    }
}

fn codec_of(payload_type: PayloadType) -> Option<Codec> {
    Codec::of_payload_number(payload_type.get())
}
