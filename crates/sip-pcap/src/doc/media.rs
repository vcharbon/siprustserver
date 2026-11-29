//! A call's media in the flows document: one entry per stream, its
//! figures and its screening by the media rules, never the payload and no
//! payload hash (ADR-0074 §7). Every instant is in microseconds after the
//! group's `t0_us`, negative before it. A capture fact, not enrichment: it
//! is read from the capture's media, not derived from the message bytes,
//! and a transformed document keeps it.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::{is_false, is_zero};

/// The media of one call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CallMediaJson {
    /// One per RTP stream, ordered by its first packet.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub streams: Vec<StreamJson>,
    pub screening: CallScreeningJson,
    /// The call's RTCP compounds whose SSRC sent no RTP in the call.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub rtcp_without_stream: u64,
    /// The call's datagrams `rtp-wire` reads as neither RTP nor RTCP.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub unreadable: u64,
}

/// Which end of the dialog seen at its hop stated a stream's description.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuthorJson {
    Caller,
    Callee,
}

/// Which of a stream's addresses a description in force at its first
/// packet states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AnnouncedByJson {
    Source,
    Destination,
    Both,
}

/// One RTP stream: a source, a destination and an SSRC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct StreamJson {
    /// The leg whose description the stream is attached to, an index into
    /// the document's `legs`.
    pub leg: usize,
    /// The hop of that leg the description was seen at.
    pub hop: usize,
    /// The end of the dialog at that hop that stated it; absent when the
    /// hop shows no initial INVITE.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<AuthorJson>,
    pub announced_by: AnnouncedByJson,
    /// `"ip:port"`, IPv6 bracketed, as `msgs[].src` is written.
    pub src: String,
    pub dst: String,
    pub ssrc: u32,
    /// Its RTP packets, the capture's copies of one counted once.
    pub packets: u64,
    pub first_us: i64,
    pub last_us: i64,
    /// Its first packet against its leg's first 2xx to an initial INVITE
    /// (no To tag, the first or a retry): negative for early media. Absent
    /// when the leg shows none, or the capture misses the opening of the
    /// stream's hop.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_answer_us: Option<i64>,
    /// In the order the stream first carried each.
    pub payload_types: Vec<PayloadTypeJson>,
    /// The time between two consecutive packets; absent for a stream of
    /// one packet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval_us: Option<IntervalsJson>,
    /// The commonest RTP timestamp step between two consecutive packets
    /// of its first payload type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_step: Option<u32>,
    pub sequence: SequenceJson,
    /// The copies of its packets the capture saw twice.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub capture_dups: u64,
    /// The packets after the first with the marker bit set, not telephone
    /// events.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub markers_us: Vec<i64>,
    /// The RFC 4733 events, by the telephone-event payload type its
    /// description binds. A record keeps no payload: an event's code,
    /// duration and end bit are not known.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub telephone_events: Vec<TelephoneEventJson>,
    /// Each silence of the sender past the reader's gap.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gaps: Vec<GapJson>,
    /// The SSRC of the stream it took over its source and destination
    /// from, when it did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssrc_change: Option<u32>,
    /// The RTCP its SSRC sent from its source's host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtcp: Option<RtcpJson>,
    pub screening: StreamScreeningJson,
}

/// One payload type of a stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PayloadTypeJson {
    pub pt: u8,
    pub packets: u64,
    pub first_us: i64,
    pub last_us: i64,
}

/// Figures over a stream's packet intervals, nearest rank.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct IntervalsJson {
    pub p10: u64,
    pub p50: u64,
    pub p90: u64,
    pub p99: u64,
    pub max: u64,
}

/// A stream's numbering (RFC 3550 appendix A.3): the packets each of its
/// numberings expected that the capture did not see, a jump the next
/// number confirms starting a new numbering (appendix A.1), and the
/// packets behind the highest number seen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SequenceJson {
    pub lost: u64,
    pub reordered: u64,
}

/// One RFC 4733 event: its RTP timestamp, its first packet and its
/// packets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TelephoneEventJson {
    pub timestamp: u32,
    pub at_us: i64,
    pub packets: u64,
}

/// A silence of a stream's sender, ended by the packet at `at_us`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GapJson {
    pub at_us: i64,
    pub silent_ms: u64,
}

/// A stream's RTCP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RtcpJson {
    pub packets: u64,
    /// The packet types its compounds carried, of 192 to 223, ascending.
    pub types: Vec<u8>,
    /// The median time between two compounds; absent for one compound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval_us_p50: Option<u64>,
}

/// Whether a stream is fit to replay, by the media rules' screening.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FitnessJson {
    Fit,
    FitWithNotes,
    Unfit,
}

/// Whether the pass-through rule judged a stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PassThroughJson {
    /// A pair of an element's ports in force while it lasts names its
    /// source or destination.
    Applied,
    /// No pair could be derived for it while it lasts: the rule was not
    /// applied.
    NoPair,
}

/// The media rules' verdict on one stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct StreamScreeningJson {
    pub fitness: FitnessJson,
    pub pass_through: PassThroughJson,
    /// Whether the capture misses the opening of the hop whose description
    /// the stream is attached to (no initial INVITE seen there): its
    /// packets before the first exchange the capture shows answered there
    /// were not judged against the signalling. Absent when false.
    #[serde(default, skip_serializing_if = "is_false")]
    pub start_unseen: bool,
    /// Per kind of finding (`<rule token>/<kind>`), its occurrences.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub kinds: BTreeMap<String, u64>,
}

/// How much of a call's negotiation of its media the capture shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SignalledJson {
    /// No message carries a description: no rule against the signalling
    /// ran.
    None,
    /// Every hop that negotiated, from its initial INVITE on.
    Read,
    /// A hop negotiated without its initial INVITE in the capture: the
    /// rules against the signalling judged what the capture shows of it.
    StartUnseen,
}

/// The media rules' verdict on one call: its streams by fitness and the
/// occurrences of each kind of finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CallScreeningJson {
    pub signalled: SignalledJson,
    pub fit: u64,
    pub fit_with_notes: u64,
    pub unfit: u64,
    /// Per kind, its occurrences over the call, on a stream or not.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub kinds: BTreeMap<String, u64>,
    /// Per kind, its occurrences on no stream.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub elsewhere: BTreeMap<String, u64>,
}
