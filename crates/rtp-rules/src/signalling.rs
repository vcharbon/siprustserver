//! What the signalling negotiated, as the rules against it read it: each
//! session's descriptions over time and its end. The caller fills it from
//! the descriptions it saw (a harness from its recorded SIP, a capture
//! reader from the capture's); the rules read nothing of SIP or SDP.

use std::net::SocketAddr;

use rtp_wire::PayloadType;

/// A stream's direction as its description states it, from its author's
/// side (RFC 3264 §5.1, §6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    SendRecv,
    SendOnly,
    RecvOnly,
    Inactive,
}

impl Direction {
    /// Whether the author sends.
    pub const fn sends(self) -> bool {
        matches!(self, Direction::SendRecv | Direction::SendOnly)
    }

    /// Whether the author receives.
    pub const fn receives(self) -> bool {
        matches!(self, Direction::SendRecv | Direction::RecvOnly)
    }

    pub const fn token(self) -> &'static str {
        match self {
            Direction::SendRecv => "sendrecv",
            Direction::SendOnly => "sendonly",
            Direction::RecvOnly => "recvonly",
            Direction::Inactive => "inactive",
        }
    }
}

/// One description of a session's stream: who stated it, when it was sent
/// and delivered, where its author receives RTP and RTCP, its direction and
/// the payload types its media line lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Description {
    /// The signalling address of its author: one party of the session.
    pub party: SocketAddr,
    pub sent_ms: u64,
    /// When it reached the other party; `None` when the trace saw no
    /// delivery, as a capture does.
    pub delivered_ms: Option<u64>,
    /// Where the author receives RTP; `None` for a stream on port 0 or at
    /// the unspecified address (RFC 3264 §6, §8.4).
    pub rtp: Option<SocketAddr>,
    /// Where the author receives RTCP: the port above, an `a=rtcp`'s (RFC
    /// 3605), or the RTP address itself (RFC 5761).
    pub rtcp: Option<SocketAddr>,
    pub direction: Direction,
    pub payload_types: Vec<PayloadType>,
}

impl Description {
    /// When the other party knew it: its delivery, else its send.
    pub fn known_ms(&self) -> u64 {
        self.delivered_ms.unwrap_or(self.sent_ms)
    }

    /// Whether it states `at` as an address its author receives on.
    pub fn states(&self, at: SocketAddr) -> bool {
        self.rtp == Some(at) || self.rtcp == Some(at)
    }
}

/// One session: the descriptions of its two parties in the order they were
/// sent, and when it ended.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Session {
    pub descriptions: Vec<Description>,
    /// When both parties knew the session ended (a BYE delivered, a final
    /// failure of its INVITE delivered); `None` while it lasts.
    pub ended_ms: Option<u64>,
}

/// Every session of a trace.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Signalling {
    pub sessions: Vec<Session>,
}
