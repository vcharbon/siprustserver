//! What the signalling negotiated, as the rules against it read it: each
//! session's offer/answer exchanges in order, each with its outcome, and its
//! end. The caller fills it from the descriptions it saw (a harness from its
//! recorded SIP, a capture reader from the capture's); the rules read
//! nothing of SIP or SDP.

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
    /// Its author: one end of the session (a SIP dialog's tag), whichever
    /// hop carried it.
    pub party: String,
    /// When its author sent it.
    pub sent_ms: u64,
    /// When it reached the other end; `None` when the trace saw no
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
    /// When the other end knew it: its delivery, else its send.
    pub fn known_ms(&self) -> u64 {
        self.delivered_ms.unwrap_or(self.sent_ms)
    }

    /// Whether it states `at` as an address its author receives on.
    pub fn states(&self, at: SocketAddr) -> bool {
        self.rtp == Some(at) || self.rtcp == Some(at)
    }
}

/// A message's two instants: its author's send and its delivery to the
/// other end, `None` when the trace saw none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Instants {
    pub sent_ms: u64,
    pub delivered_ms: Option<u64>,
}

impl Instants {
    /// When the other end knew it: its delivery, else its send.
    pub fn known_ms(self) -> u64 {
        self.delivered_ms.unwrap_or(self.sent_ms)
    }
}

/// What became of an offer (RFC 3264 §4): answered, refused, or neither
/// within the trace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The answer, by the session's other end.
    Answered(Description),
    /// Refused (in SIP, a failure final to the request that carried it): the
    /// session stays as it was before the offer (RFC 3264 §4).
    Refused(Instants),
    /// Neither answered nor refused when the trace ends.
    Pending,
}

/// What opens an exchange, which sets whom it holds and when it is under
/// way: from the message that opens it to its outcome known by both ends
/// (RFC 3264 §4).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Opening {
    /// Its offer, at the offer's send.
    #[default]
    Offer,
    /// A later answer to the offer of an earlier exchange, at that answer's
    /// send: the offer was settled before it (in SIP, the early dialog in
    /// force changed, or a 2xx answered otherwise than the early answer).
    Answer,
    /// The answer of a dialog the offerer does not follow (in SIP, an early
    /// dialog of a forked offer not in force, RFC 3261 §13.2.1): it holds
    /// its answerer alone, and is never under way, the offerer's side
    /// following the dialog in force.
    Unfollowed,
}

/// One offer and what became of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exchange {
    pub offer: Description,
    pub outcome: Outcome,
    pub opening: Opening,
    /// For an answer the offerer does not follow
    /// ([`Opening::Unfollowed`]), how its dialog ended before the session
    /// did (in SIP, an early dialog ended by its 199 or by a failure final
    /// to the INVITE, or a fork's that lost, ended by the answer to the
    /// CANCEL or BYE its peer sent it): its
    /// answerer leaves the session then, if this is the last exchange that
    /// held for it. `None` while the dialog lasts, and for every other
    /// exchange.
    pub dialog_ended: Option<Ending>,
    /// For an answer the offerer does not follow, the final answer to its
    /// offer (in SIP, the 2xx to the INVITE, of any dialog): until the
    /// offerer knew it, this answer lets the offerer send where it lets
    /// her, since she cannot tell which answer is followed; from then the
    /// answer she follows alone does. `None` while the offer has no final
    /// answer, and for every other exchange.
    pub offer_answered: Option<Instants>,
}

impl Exchange {
    /// An exchange its offer opens.
    pub fn offered(offer: Description, outcome: Outcome) -> Self {
        Self { offer, outcome, opening: Opening::Offer, dialog_ended: None, offer_answered: None }
    }

    /// The answer, when the offer was answered.
    pub fn answer(&self) -> Option<&Description> {
        match &self.outcome {
            Outcome::Answered(answer) => Some(answer),
            Outcome::Refused(_) | Outcome::Pending => None,
        }
    }

    /// When it is under way from: its offer's send, or, opened by a later
    /// answer, that answer's; `None` for an answer the offerer does not
    /// follow.
    pub fn under_way_from_ms(&self) -> Option<u64> {
        match (self.opening, self.answer()) {
            (Opening::Unfollowed, _) => None,
            (Opening::Answer, Some(answer)) => Some(answer.sent_ms),
            (Opening::Offer | Opening::Answer, _) => Some(self.offer.sent_ms),
        }
    }

    /// Whether it holds its offerer once answered.
    pub fn holds_offerer(&self) -> bool {
        self.opening != Opening::Unfollowed
    }
}

/// How a session ended: the end that ended it (in SIP, a BYE's sender, or
/// the sender of a failure final to the initial INVITE) and the instants of
/// its message. That end stops at its send, the other at its delivery (RFC
/// 3261 §15.1.1, §15.1.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ending {
    pub by: String,
    pub at: Instants,
}

impl Ending {
    /// When `party` knew the session ended.
    pub fn for_party(&self, party: &str) -> u64 {
        if self.by == party {
            self.at.sent_ms
        } else {
            self.at.known_ms()
        }
    }
}

/// One session: its exchanges in the order their offers were sent, and how
/// it ended.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Session {
    pub exchanges: Vec<Exchange>,
    /// `None` while it lasts.
    pub ended: Option<Ending>,
    /// Whether the trace misses the exchange that opened it, as a capture
    /// that starts after it does: no packet to or from an address only such
    /// sessions state is judged against the signalling before its first
    /// answered exchange, and none at all when it has none.
    pub opening_unseen: bool,
}

impl Session {
    /// When its media is judged against the signalling from: always for a
    /// session whose opening the trace shows, else from the send of its
    /// first answer, never when none.
    pub fn judged_from_ms(&self) -> Option<u64> {
        if !self.opening_unseen {
            return Some(0);
        }
        self.exchanges.iter().filter_map(|e| e.answer()).map(|a| a.sent_ms).min()
    }

    /// Every description of the session, offers and answers, in the order
    /// of their exchanges.
    pub fn descriptions(&self) -> impl Iterator<Item = &Description> + Clone {
        self.exchanges.iter().flat_map(|e| std::iter::once(&e.offer).chain(e.answer()))
    }
}

/// Every session of a trace.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Signalling {
    pub sessions: Vec<Session>,
}
