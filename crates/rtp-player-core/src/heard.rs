//! What a listener heard, as its owner reads it, and the bounds of what it
//! keeps.

use std::net::SocketAddr;
use std::time::Duration;

use rtp_wire::rtcp::SenderInfo;
use rtp_wire::{Ssrc, Timestamp};

use crate::config::EVENT_PAYLOAD_NUMBER;
use crate::tape::Tape;

/// The flow a datagram arrived on: the RTP port, or the RTCP port above it
/// (RFC 3550 §11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Flow {
    Rtp,
    Rtcp,
}

/// What a listener keeps at most: `sources` SSRCs, `addresses` addresses
/// per flow, `pcm_samples` decoded samples, `events` events, and on its
/// [`Tape`] `tape_packets` packets holding `pcm_samples` samples. Past a
/// bound it counts what it no longer keeps. An SSRC holds its slot for the
/// listener's life from its first RTP packet, SR or CNAME: a far stream
/// that restarts `sources` times fills them, and its next SSRC is counted
/// in [`Heard::refused_sources`], not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub sources: usize,
    pub addresses: usize,
    pub pcm_samples: usize,
    pub events: usize,
    pub tape_packets: usize,
}

impl Default for Limits {
    /// 16 sources, 16 addresses per flow, ten minutes of 8 kHz samples,
    /// 1024 events, and ten minutes of 20 ms packets on the tape.
    fn default() -> Self {
        Self {
            sources: 16,
            addresses: 16,
            pcm_samples: 4_800_000,
            events: 1024,
            tape_packets: 30_000,
        }
    }
}

/// A listener's payload type of telephone events, its bounds, and whether
/// it keeps a [`Tape`] of the G.711 packets it hears: off by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListenConfig {
    pub event_payload_number: u8,
    pub limits: Limits,
    pub tape: bool,
}

impl Default for ListenConfig {
    fn default() -> Self {
        Self { event_payload_number: EVENT_PAYLOAD_NUMBER, limits: Limits::default(), tape: false }
    }
}

/// What a listener heard. `packets`, `bytes` and `sources` count every
/// datagram of the RTP flow, whatever it holds, and `sources` lists the
/// addresses they came from in the order first heard.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Heard {
    pub packets: u64,
    pub bytes: u64,
    pub sources: Vec<SocketAddr>,
    /// The G.711 samples of every audio packet, decoded in arrival order,
    /// late and repeated ones included, whatever their SSRC.
    pub pcm: Vec<i16>,
    /// Samples decoded past the bound and not kept.
    pub pcm_dropped: u64,
    /// The G.711 packets heard, each with its numbering; empty where the
    /// listener keeps no tape.
    pub tape: Tape,
    /// The events heard, one per event, in the order first heard.
    pub events: Vec<HeardEvent>,
    /// Events heard past the bound and not kept.
    pub events_dropped: u64,
    /// Event reports of an event that ended and was followed by another,
    /// late or repeated, ignored (RFC 4733 §2.5.2.2).
    pub stale_event_reports: u64,
    /// The sources heard, by SSRC in ascending order.
    pub streams: Vec<HeardStream>,
    pub rtcp: HeardRtcp,
    /// Datagrams read as neither RTP nor RTCP, or RTP that does not parse
    /// or arrived on the RTCP flow.
    pub unread: u64,
    /// RTP packets of a payload type neither G.711 nor telephone events.
    pub unknown_payload: u64,
    /// Packets naming an SSRC past the bound, not read further.
    pub refused_sources: u64,
}

/// The RTCP a listener heard: `packets`, `bytes` and `sources` count the
/// datagrams of the RTCP flow, the reports counted on either flow.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HeardRtcp {
    pub packets: u64,
    pub bytes: u64,
    pub sources: Vec<SocketAddr>,
    pub sender_reports: u64,
    pub receiver_reports: u64,
    pub goodbyes: u64,
    /// Compound packets whose walk or a packet's body did not read.
    pub malformed: u64,
}

/// One source a listener heard, RTP or RTCP: its RTP counts, the figures
/// of its sequence numbers (RFC 3550 appendix A.3), its talkspurts (audio
/// packets with the marker set), the CNAME and last SR it sent, and whether
/// it said goodbye.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeardStream {
    pub ssrc: Ssrc,
    pub packets: u64,
    pub octets: u64,
    pub expected: u64,
    pub received: u64,
    pub restarts: u64,
    pub talkspurts: u64,
    pub cname: Option<String>,
    pub sender: Option<SenderInfo>,
    pub said_goodbye: bool,
}

/// One telephone event heard (RFC 4733 §2.5.2): its source, code and
/// volume, the listener's instant its first packet arrived, the timestamp
/// it started at, its duration in
/// ticks across its segments, and whether a packet with the E bit arrived. Its `Debug` leaves the code out: a code keyed may
/// be sensitive, a PIN or a card number (RFC 4733 §7).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct HeardEvent {
    pub ssrc: Ssrc,
    pub event: u8,
    pub volume: u8,
    pub at: Duration,
    /// The RTP timestamp it started at (RFC 4733 §2.2.1).
    pub start: Timestamp,
    pub duration: u32,
    pub ended: bool,
}

impl std::fmt::Debug for HeardEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeardEvent")
            .field("ssrc", &self.ssrc)
            .field("volume", &self.volume)
            .field("at", &self.at)
            .field("start", &self.start)
            .field("duration", &self.duration)
            .field("ended", &self.ended)
            .finish_non_exhaustive()
    }
}
