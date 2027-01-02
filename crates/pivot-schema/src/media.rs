//! `media`: the shape of each RTP stream the
//! capture showed on a leg of the document, what a replay in shape mode
//! plays toward the system under test or expects from it. Generated from
//! the flows document's media of the case's call groups, or written by
//! hand for an authored case; read by a lane that replays media.
//!
//! A stream names no address and no payload: its leg and its sender place
//! it, its `start` times it against the signalling, and every instant
//! inside it is in microseconds after its own first packet. What a record
//! does not keep (a telephone event's code and duration, the audio) a
//! shape-mode replay chooses; an exact-mode replay reads every packet from
//! the per-flow payload cache, found by the stream's `observed`, which a
//! captured document states on every stream and an authored one on none.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::placement::Side;

mod authored;

pub use authored::{Continues, Expect, Hears, LegMedia, LegSocket, StreamPlay, OWN_SOCKET};

/// The media of a case: its streams.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CaseMedia {
    /// One per RTP stream (one sender, one destination, one SSRC) the
    /// capture showed on a leg of the document, ordered by its first
    /// packet.
    pub streams: Vec<MediaStream>,
    /// What an authored case states of a leg beyond its streams, an entry
    /// per leg it states something of.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub legs: Vec<LegMedia>,
}

/// One RTP stream on one leg.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MediaStream {
    /// The leg whose dialog's description stated one of its addresses.
    pub leg: String,
    /// Who sends it on that leg: the leg's actor (`peer`), so the replay
    /// plays it, or the system under test (`sut`), so the replay receives
    /// it.
    pub sender: Side,
    /// The stream in the flows document the case was cut from; absent on
    /// an authored case, which has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed: Option<ObservedStream>,
    /// The SSRC its packets carry.
    pub ssrc: u32,
    /// The SSRC of the stream it took over from: of the streams from its
    /// source to its destination, all stopped before its first packet,
    /// the one that stopped last.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaces_ssrc: Option<u32>,
    /// Its first packet, against the signalling.
    pub start: StreamStart,
    /// From its first packet to its last.
    pub span_us: u64,
    /// Its RTP packets, the capture's copies of one counted once.
    pub packets: u64,
    /// Each payload type it carried, in the order it first carried each;
    /// its first and last packet, not its runs.
    pub payload_types: Vec<StreamPayload>,
    /// The median time between two consecutive packets: its packet time.
    /// Absent for a stream of one packet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval_us_p50: Option<u64>,
    /// The commonest RTP timestamp step between two consecutive packets of
    /// its first payload type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_step: Option<u32>,
    /// The spans its sender sent without a silence past the flows
    /// document's gap (200 ms); a gap is the time between two. Each ends
    /// within a millisecond of its last packet.
    pub talkspurts: Vec<Talkspurt>,
    /// The packets after the first with the marker bit set, telephone
    /// events left out.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub markers_us: Vec<u64>,
    /// Its RFC 4733 events, by the telephone-event payload type its
    /// description binds.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub telephone_events: Vec<StreamEvent>,
    /// The RTCP its SSRC sent from its sender's host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtcp: Option<StreamRtcp>,
    /// How an authored stream is played, and what of it must be heard.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub play: Option<StreamPlay>,
}

/// Where a stream sits in the flows document: the per-flow payload cache's
/// key, with the capture `case.source` names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ObservedStream {
    /// The group index in the flows document.
    pub group: usize,
    /// The stream index within that group's media.
    pub stream: usize,
}

/// A stream's first packet against the signalling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StreamStart {
    /// The latest step of its leg observed at or before its first packet,
    /// else the leg's first step.
    pub step: String,
    /// Its first packet after that step's observed instant; negative only
    /// before the leg's first step.
    pub after_us: i64,
}

/// One payload type of a stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StreamPayload {
    /// The RTP payload type number.
    pub pt: u8,
    /// How many of the stream's packets carried it.
    pub packets: u64,
    /// Its first packet, in microseconds after the stream's first.
    pub from_us: u64,
    /// Its last packet, in microseconds after the stream's first.
    pub until_us: u64,
}

/// A span a stream's sender sent without a gap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Talkspurt {
    /// Its first packet, in microseconds after the stream's first.
    pub from_us: u64,
    /// Its end, in microseconds after the stream's first packet.
    pub until_us: u64,
}

/// One RFC 4733 event as a record shows it: when its first packet was
/// sent and how many it took. Its code, duration and end bit ride the
/// payload, which a record does not keep; an authored case states its code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StreamEvent {
    /// Its first packet, in microseconds after the stream's first.
    pub at_us: u64,
    /// How many packets carried it.
    pub packets: u64,
    /// The event's code (RFC 4733 §3.2, `0` to `15` the DTMF digits), sent
    /// and to be heard by the stream's listener.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digit: Option<u8>,
}

/// A stream's RTCP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StreamRtcp {
    /// How many RTCP compounds it sent.
    pub packets: u64,
    /// The median time between two compounds; absent for one compound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval_us_p50: Option<u64>,
}
