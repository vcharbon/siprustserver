//! The counts of one label, each an atomic, so whoever holds the row counts with no
//! lookup and no lock.

use std::sync::atomic::{AtomicU64, Ordering};

use sip_message::{Method, SipMessage, Transport};

use crate::limit::Over;
use crate::stream::{CloseReason, Insecure};

/// Every transport, in label order.
pub(super) const TRANSPORTS: [Transport; 3] = [Transport::Udp, Transport::Tcp, Transport::Tls];

/// The side that opened a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenedBy {
    Peer,
    ThisSide,
}

impl OpenedBy {
    pub const ALL: [OpenedBy; 2] = [OpenedBy::Peer, OpenedBy::ThisSide];

    /// The metric-label spelling.
    pub const fn label(self) -> &'static str {
        match self {
            OpenedBy::Peer => "in",
            OpenedBy::ThisSide => "out",
        }
    }
}

/// Which way a message goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    In,
    Out,
}

impl Direction {
    pub const ALL: [Direction; 2] = [Direction::In, Direction::Out];

    /// The metric-label spelling.
    pub const fn label(self) -> &'static str {
        match self {
            Direction::In => "in",
            Direction::Out => "out",
        }
    }
}

/// The labels of [`MessageKind`]: the methods of [`Method::NATIVE_TOKENS`], any other
/// one, then the classes of a response.
pub(super) const KINDS: [&str; 21] = [
    "INVITE",
    "ACK",
    "BYE",
    "CANCEL",
    "OPTIONS",
    "REGISTER",
    "INFO",
    "UPDATE",
    "PRACK",
    "SUBSCRIBE",
    "NOTIFY",
    "PUBLISH",
    "MESSAGE",
    "REFER",
    "other",
    "1xx",
    "2xx",
    "3xx",
    "4xx",
    "5xx",
    "6xx",
];

const OTHER: usize = Method::NATIVE_TOKENS.len();

/// What a message is counted as: the method of a request, one of those this stack
/// knows or `other`, so no peer makes a series by writing a method; the class of a
/// response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MessageKind(usize);

impl MessageKind {
    /// That of the requests `method`.
    pub fn of_method(method: &str) -> Self {
        let known = Method::NATIVE_TOKENS.iter().position(|token| *token == method);
        Self(known.unwrap_or(OTHER))
    }

    fn of_class(class: usize) -> Self {
        Self(if (1..=6).contains(&class) { OTHER.saturating_add(class) } else { OTHER })
    }

    pub fn of(message: &SipMessage) -> Self {
        match message {
            SipMessage::Request(request) => Self::of_method(request.method().as_str()),
            SipMessage::Response(response) => Self::of_class(usize::from(response.status() / 100)),
        }
    }

    /// The kind of `written`, a message this stack wrote, by its first line.
    pub fn of_written(written: &[u8]) -> Self {
        if let Some(status) = written.strip_prefix(b"SIP/2.0 ") {
            let class = status.first().and_then(|digit| char::from(*digit).to_digit(10));
            return Self::of_class(class.and_then(|c| usize::try_from(c).ok()).unwrap_or_default());
        }
        let method = written.split(|byte| *byte == b' ').next().unwrap_or_default();
        std::str::from_utf8(method).map_or(Self(OTHER), Self::of_method)
    }

    pub fn is_request(self) -> bool {
        self.0 <= OTHER
    }

    /// The metric-label spelling.
    pub fn label(self) -> &'static str {
        KINDS.get(self.0).copied().unwrap_or("other")
    }
}

/// What came of one attempt to open a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialResult {
    Opened,
    /// The address answered that nothing listens there.
    NotConnected,
    /// This side has as many open as it may ([`DialLimits`](crate::stream::DialLimits)).
    Full,
    /// Nobody answered at the address.
    Unanswered,
    /// It was not secured.
    Insecure(Insecure),
}

impl DialResult {
    pub(super) fn all() -> impl Iterator<Item = Self> {
        let refused = Insecure::ALL.into_iter().map(Self::Insecure);
        [Self::Opened, Self::NotConnected, Self::Full, Self::Unanswered].into_iter().chain(refused)
    }

    fn index(self) -> usize {
        match self {
            Self::Opened => 0,
            Self::NotConnected => 1,
            Self::Full => 2,
            Self::Unanswered => 3,
            Self::Insecure(reason) => (reason as usize).saturating_add(4),
        }
    }

    /// The metric-label spelling.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Opened => "opened",
            Self::NotConnected => "not_connected",
            Self::Full => "full",
            Self::Unanswered => "unanswered",
            Self::Insecure(reason) => reason.label(),
        }
    }
}

const WAYS: usize = 2;
type OfConnections = [[AtomicU64; OpenedBy::ALL.len()]; TRANSPORTS.len()];

/// The counts of one label.
#[derive(Debug, Default)]
pub struct Row {
    opened: OfConnections,
    closed: [OfConnections; CloseReason::ALL.len()],
    messages: [[[AtomicU64; KINDS.len()]; WAYS]; TRANSPORTS.len()],
    dialled: [AtomicU64; Insecure::ALL.len() + 4],
    unreached: AtomicU64,
    strays: AtomicU64,
    over_limit: [[AtomicU64; KINDS.len()]; Over::ALL.len()],
}

fn bump(count: Option<&AtomicU64>) {
    if let Some(count) = count {
        count.fetch_add(1, Ordering::Relaxed);
    }
}

fn read(count: Option<&AtomicU64>) -> u64 {
    count.map(|count| count.load(Ordering::Relaxed)).unwrap_or_default()
}

fn connections(counts: &OfConnections, carried: (Transport, OpenedBy)) -> Option<&AtomicU64> {
    counts.get(carried.0 as usize)?.get(carried.1 as usize)
}

impl Row {
    pub(super) fn opened(&self, carried: (Transport, OpenedBy)) {
        bump(connections(&self.opened, carried));
    }

    pub(super) fn closed(&self, carried: (Transport, OpenedBy), reason: CloseReason) {
        bump(self.closed.get(reason as usize).and_then(|counts| connections(counts, carried)));
    }

    /// Counts one message that came or went.
    pub fn message(&self, transport: Transport, way: Direction, kind: MessageKind) {
        let ways = self.messages.get(transport as usize);
        bump(ways.and_then(|ways| ways.get(way as usize)?.get(kind.0)));
    }

    pub(crate) fn dialled(&self, result: DialResult) {
        bump(self.dialled.get(result.index()));
    }

    /// Counts one message for the peer that no connection took to it.
    pub fn unreached(&self) {
        bump(Some(&self.unreached));
    }

    /// Counts one message the peer sent for a call or a transaction that is another's,
    /// and that was refused to it.
    pub fn strayed(&self) {
        bump(Some(&self.strays));
    }

    /// Counts one message past the limit set on the peer.
    pub(crate) fn limited(&self, over: Over, kind: MessageKind) {
        bump(self.over_limit.get(over as usize).and_then(|counts| counts.get(kind.0)));
    }

    pub fn over_limit(&self, over: Over, kind: MessageKind) -> u64 {
        read(self.over_limit.get(over as usize).and_then(|counts| counts.get(kind.0)))
    }

    /// The connections open now.
    pub fn open_now(&self, carried: (Transport, OpenedBy)) -> u64 {
        let closed = CloseReason::ALL.map(|reason| self.closed_for(carried, reason));
        self.opened_so_far(carried).saturating_sub(closed.iter().sum())
    }

    pub fn opened_so_far(&self, carried: (Transport, OpenedBy)) -> u64 {
        read(connections(&self.opened, carried))
    }

    pub fn closed_for(&self, carried: (Transport, OpenedBy), reason: CloseReason) -> u64 {
        read(self.closed.get(reason as usize).and_then(|counts| connections(counts, carried)))
    }

    pub fn messages(&self, transport: Transport, way: Direction, kind: MessageKind) -> u64 {
        let ways = self.messages.get(transport as usize);
        read(ways.and_then(|ways| ways.get(way as usize)?.get(kind.0)))
    }

    pub fn dials(&self, result: DialResult) -> u64 {
        read(self.dialled.get(result.index()))
    }

    pub fn strays(&self) -> u64 {
        read(Some(&self.strays))
    }

    pub fn messages_unreached(&self) -> u64 {
        read(Some(&self.unreached))
    }
}

/// Every kind a message is counted as.
pub(super) fn kinds() -> impl Iterator<Item = MessageKind> {
    (0..KINDS.len()).map(MessageKind)
}
