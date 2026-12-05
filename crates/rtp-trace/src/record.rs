//! One media datagram of a trace: when and where it was seen, what it was,
//! and what became of it.

use std::net::SocketAddr;

use rtp_wire::Ssrc;

use crate::seen::Seen;

/// What became of a recorded datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Fate {
    /// No delivery and no loss was seen: still in transit when the trace
    /// was read, sent toward an address nothing receives on, or seen at
    /// one point only, as a capture sees it.
    InFlight,
    /// Delivered to its taker, at the trace's stamp and instant of the
    /// delivery.
    Delivered { stamp: u64, at_ms: u64 },
    /// Discarded by the network's loss model, on the sending side or the
    /// receiving one.
    Lost,
    /// Not taken: the sending endpoint's send failed, or the taker's inbox
    /// was full, closed, or had no endpoint to route it to.
    Refused,
    /// Sent toward a media endpoint that was released, within the grace a
    /// recording gives a call's last packets (ADR-0078): its taker had
    /// gone, as in any call that ends.
    Released,
}

/// One media datagram of a trace: an RTP packet, an RTCP compound, or an
/// unreadable datagram between media endpoints. A record holds no heap data: its
/// size is fixed, whatever the payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MediaRecord {
    /// The trace's sequence stamp of the send: the order of this record
    /// among every event of the trace, media or not.
    pub stamp: u64,
    /// The trace's instant of the send, in milliseconds.
    pub at_ms: u64,
    pub from: SocketAddr,
    pub to: SocketAddr,
    pub seen: Seen,
    pub fate: Fate,
}

/// One direction of media between two addresses for one source: the key a
/// trace is queried by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Flow {
    pub from: SocketAddr,
    pub to: SocketAddr,
    pub ssrc: Ssrc,
}

impl MediaRecord {
    /// The flow of the record, when its packet names its source (see
    /// [`Seen::ssrc`]).
    pub fn flow(&self) -> Option<Flow> {
        self.seen.ssrc().map(|ssrc| Flow { from: self.from, to: self.to, ssrc })
    }

    /// Whether the datagram reached its taker.
    pub const fn delivered(&self) -> bool {
        matches!(self.fate, Fate::Delivered { .. })
    }
}
