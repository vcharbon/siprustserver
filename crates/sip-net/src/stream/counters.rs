//! What a stream endpoint counts of its connections.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::time::Instant;

use super::door::TurnedAway;
use super::secure::Insecure;

/// Why a connection ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CloseReason {
    /// The peer closed it.
    PeerClosed,
    /// The network lost it.
    Broken,
    /// Its bytes framed no message (RFC 3261 §18.3).
    Framing,
    /// A message took longer than
    /// [`message_within`](super::StreamLimits::message_within).
    SlowMessage,
    /// It went unread longer than
    /// [`unread_within`](super::StreamLimits::unread_within): its messages were
    /// not taken.
    InboundFull,
    /// The peer read too little: past
    /// [`max_unwritten`](super::StreamLimits::max_unwritten) or
    /// [`write_within`](super::StreamLimits::write_within).
    NotReading,
    /// It carried nothing for longer than
    /// [`first_message_within`](super::StreamLimits::first_message_within) or
    /// [`idle_within`](super::StreamLimits::idle_within).
    Idle,
    /// Its peer sent more than a [`MessageLimit`](crate::limit::MessageLimit) bears.
    OverLimit,
    /// The endpoint was dropped.
    Released,
    /// Its peer is accepted no more: its certificate ended or was revoked, or
    /// the listener's settings changed.
    PeerUnfit,
    /// The peer refused this side once it took the connection for secured, as
    /// TLS 1.3 lets a server do.
    RefusedByPeer,
    /// A fault of this side ended it.
    Fault,
}

impl CloseReason {
    /// Every reason, in counter order.
    pub const ALL: [CloseReason; 12] = [
        CloseReason::PeerClosed,
        CloseReason::Broken,
        CloseReason::Framing,
        CloseReason::SlowMessage,
        CloseReason::InboundFull,
        CloseReason::NotReading,
        CloseReason::Idle,
        CloseReason::OverLimit,
        CloseReason::Released,
        CloseReason::PeerUnfit,
        CloseReason::RefusedByPeer,
        CloseReason::Fault,
    ];

    /// The metric-label spelling.
    pub const fn label(self) -> &'static str {
        match self {
            CloseReason::PeerClosed => "peer_closed",
            CloseReason::Broken => "broken",
            CloseReason::Framing => "framing",
            CloseReason::SlowMessage => "slow_message",
            CloseReason::InboundFull => "inbound_full",
            CloseReason::NotReading => "not_reading",
            CloseReason::Idle => "idle",
            CloseReason::OverLimit => "over_limit",
            CloseReason::Released => "released",
            CloseReason::PeerUnfit => "peer_unfit",
            CloseReason::RefusedByPeer => "refused_by_peer",
            CloseReason::Fault => "fault",
        }
    }
}

/// A stream endpoint's connections, read at one instant.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StreamCounters {
    /// Connections open now.
    pub open: u64,
    /// Connections peers opened, once secured where the listener secures them.
    pub accepted: u64,
    pub dialled: u64,
    /// Connections that could not be opened.
    pub dial_failures: u64,
    /// Accepts the network failed.
    pub accept_errors: u64,
    /// Keepalives answered (RFC 5626 §4.4.1).
    pub pings: u64,
    /// Messages a connection took and never wrote, their sender untold.
    pub unsent: u64,
    /// Messages that waited on a connection that never opened or that its peer
    /// refused, or found too much waiting on theirs, each told to the endpoint's unreached tap.
    pub unreached: u64,
    /// Connections not read now, because what they sent is not taken.
    pub unread: u64,
    /// The time connections went unread, in milliseconds, all added.
    pub unread_ms: u64,
    /// The connections being secured now that peers opened, and how many may be.
    pub securing: u64,
    pub max_securing: u64,
    /// The connections peers opened, those being secured included, and how many may be.
    pub inside: u64,
    pub max_inside: u64,
    /// The messages that wait to be written, all connections together.
    pub unwritten: u64,
    /// How long after 1970 the first of the certificates this side shows ends
    /// ([`Securing::own_ends_at`](super::Securing::own_ends_at)).
    pub own_ends_at: Option<Duration>,
    closed: [u64; CloseReason::ALL.len()],
    insecure: [u64; Insecure::ALL.len()],
    insecure_dialled: [u64; Insecure::ALL.len()],
    turned_away: [u64; TurnedAway::ALL.len()],
}

impl StreamCounters {
    /// How many connections ended for `reason`.
    pub fn closed(&self, reason: CloseReason) -> u64 {
        self.closed.get(reason as usize).copied().unwrap_or_default()
    }

    /// How many connections that peers opened were not secured for `reason`.
    pub fn insecure(&self, reason: Insecure) -> u64 {
        self.insecure.get(reason as usize).copied().unwrap_or_default()
    }

    /// How many connections opened to a peer were not secured for `reason`.
    pub fn insecure_dialled(&self, reason: Insecure) -> u64 {
        self.insecure_dialled.get(reason as usize).copied().unwrap_or_default()
    }

    /// How many connections that peers opened were not let in for `reason`.
    pub fn turned_away(&self, reason: TurnedAway) -> u64 {
        self.turned_away.get(reason as usize).copied().unwrap_or_default()
    }
}

/// The live counters behind [`StreamCounters`].
#[derive(Debug, Default)]
pub(super) struct Tally {
    pub accepted: AtomicU64,
    pub dialled: AtomicU64,
    pub dial_failures: AtomicU64,
    pub accept_errors: AtomicU64,
    pub pings: AtomicU64,
    pub unsent: AtomicU64,
    pub unreached: AtomicU64,
    unread: AtomicU64,
    unread_ms: AtomicU64,
    closed: [AtomicU64; CloseReason::ALL.len()],
    insecure: [AtomicU64; Insecure::ALL.len()],
    insecure_dialled: [AtomicU64; Insecure::ALL.len()],
    turned_away: [AtomicU64; TurnedAway::ALL.len()],
}

impl Tally {
    pub fn closed(&self, reason: CloseReason) {
        if let Some(count) = self.closed.get(reason as usize) {
            bump(count);
        }
    }

    pub fn insecure(&self, reason: Insecure) {
        if let Some(count) = self.insecure.get(reason as usize) {
            bump(count);
        }
    }

    pub fn insecure_dialled(&self, reason: Insecure) {
        if let Some(count) = self.insecure_dialled.get(reason as usize) {
            bump(count);
        }
    }

    pub fn turned_away(&self, reason: TurnedAway) {
        if let Some(count) = self.turned_away.get(reason as usize) {
            bump(count);
        }
    }

    /// Counts one connection unread until the value returned is dropped.
    pub fn unread(&self) -> Unread<'_> {
        bump(&self.unread);
        Unread { tally: self, since: Instant::now() }
    }

    /// What is counted here; the rest of [`StreamCounters`] is the endpoint's to tell.
    pub fn read(&self) -> StreamCounters {
        let at = |count: &AtomicU64| count.load(Ordering::Relaxed);
        let closed = self.closed.each_ref().map(at);
        let opened = at(&self.accepted).saturating_add(at(&self.dialled));
        StreamCounters {
            open: opened.saturating_sub(closed.iter().sum()),
            accepted: at(&self.accepted),
            dialled: at(&self.dialled),
            dial_failures: at(&self.dial_failures),
            accept_errors: at(&self.accept_errors),
            pings: at(&self.pings),
            unsent: at(&self.unsent),
            unreached: at(&self.unreached),
            unread: at(&self.unread),
            unread_ms: at(&self.unread_ms),
            closed,
            insecure: self.insecure.each_ref().map(at),
            insecure_dialled: self.insecure_dialled.each_ref().map(at),
            turned_away: self.turned_away.each_ref().map(at),
            ..StreamCounters::default()
        }
    }
}

/// A connection that is not read.
pub(super) struct Unread<'a> {
    tally: &'a Tally,
    since: Instant,
}

impl Drop for Unread<'_> {
    fn drop(&mut self) {
        let ms = u64::try_from(self.since.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.tally.unread_ms.fetch_add(ms, Ordering::Relaxed);
        self.tally.unread.fetch_sub(1, Ordering::Relaxed);
    }
}

pub(super) fn bump(count: &AtomicU64) {
    count.fetch_add(1, Ordering::Relaxed);
}
