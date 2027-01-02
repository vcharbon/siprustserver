//! What a relay says of one side's media beyond the datagrams it carried
//! ([`SideStatistics`]), as the media record writes it: a figure the relay does
//! not know is `None`, and left out of the record, never 0.

use serde::Serialize;

use super::port::Tally;

/// The statistics of one side of a session.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SideStatistics {
    /// What of the side's `received` is RTCP, by its bytes (RFC 5761 §4).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub received_rtcp: Option<Tally>,
    /// What of its `sent` is RTCP.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sent_rtcp: Option<Tally>,
    /// The RTP taken from the side's party.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtp: Option<RtpStatistics>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dropped: Option<Dropped>,
    /// The datagrams meant for the side's party that its SRTP did not protect,
    /// and that were not sent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unsealed: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reported: Option<Reported>,
}

/// The RTP of one party, in all and by source.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct RtpStatistics {
    #[serde(flatten)]
    pub all: StreamStatistics,
    /// The packets of the sources past those the relay follows, in `all` too.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unfollowed: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sources: Option<Vec<SourceStatistics>>,
}

/// The RTP of one source.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SourceStatistics {
    pub ssrc: u32,
    #[serde(flatten)]
    pub stream: StreamStatistics,
}

/// One RTP stream, or several together.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct StreamStatistics {
    /// The packets taken, copies included.
    pub packets: u64,
    #[serde(flatten)]
    pub numbers: Option<Numbers>,
    /// When the first and the last of them were taken, in epoch milliseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jitter_us: Option<JitterMicros>,
    /// The payload types seen, lowest first.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload_types: Option<Vec<u8>>,
}

/// What the sequence numbers of a stream tell.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Numbers {
    /// The numbers the stream went through.
    pub expected: u64,
    /// Those of them never taken.
    pub lost: u64,
    pub duplicated: u64,
    pub out_of_order: u64,
    /// The times a source went on from another number: an outage long enough
    /// reads as one, and is in no loss.
    pub restarts: u64,
    /// The gaps in no count of the others, as the side was stated anew across
    /// them: a loss may hide in one.
    pub gaps_forgiven: u64,
}

/// The interarrival jitter (RFC 3550 §6.4.1), in microseconds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct JitterMicros {
    pub mean: u64,
    pub highest: u64,
}

/// The datagrams from the side's party that were not forwarded, by reason.
/// `no_destination` and `withheld` are of its `received`, the others are not.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Dropped {
    pub strict_source: u64,
    pub not_stated: u64,
    pub no_destination: u64,
    pub withheld: u64,
    pub malformed: u64,
    pub not_authentic: u64,
    pub replayed: u64,
    pub key_spent: u64,
    /// Those its ports had no room for.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub overflowed: Option<u64>,
}

/// What the side's party said in RTCP (RFC 3550 §6.4) of the media sent to it:
/// the other direction from `rtp`. Each figure is the mean of the reports that give it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Reported {
    pub loss_percent: u64,
    /// `None`: the relay knows no clock to read it by.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jitter_ms: Option<u64>,
    /// From the relay to the party and back.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub round_trip_ms: Option<u64>,
    /// The reports counted.
    pub samples: u64,
}
