//! What a stream endpoint counts of its connections.

use std::sync::atomic::{AtomicU64, Ordering};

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
    /// The endpoint's inbound queue was full: a request dropped in silence
    /// would never come again.
    InboundFull,
    /// The peer read too little: past
    /// [`max_unwritten`](super::StreamLimits::max_unwritten) or
    /// [`write_within`](super::StreamLimits::write_within).
    NotReading,
    /// The endpoint was dropped.
    Released,
}

impl CloseReason {
    /// Every reason, in counter order.
    pub const ALL: [CloseReason; 7] = [
        CloseReason::PeerClosed,
        CloseReason::Broken,
        CloseReason::Framing,
        CloseReason::SlowMessage,
        CloseReason::InboundFull,
        CloseReason::NotReading,
        CloseReason::Released,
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
            CloseReason::Released => "released",
        }
    }
}

/// A stream endpoint's connections, read at one instant.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StreamCounters {
    /// Connections open now.
    pub open: u64,
    pub accepted: u64,
    pub dialled: u64,
    /// Connections that could not be opened.
    pub dial_failures: u64,
    /// Accepts the network failed.
    pub accept_errors: u64,
    /// Keepalives answered (RFC 5626 §4.4.1).
    pub pings: u64,
    /// Messages a connection took and never wrote.
    pub unsent: u64,
    closed: [u64; CloseReason::ALL.len()],
}

impl StreamCounters {
    /// How many connections ended for `reason`.
    pub fn closed(&self, reason: CloseReason) -> u64 {
        self.closed.get(reason as usize).copied().unwrap_or_default()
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
    closed: [AtomicU64; CloseReason::ALL.len()],
}

impl Tally {
    pub fn closed(&self, reason: CloseReason) {
        if let Some(count) = self.closed.get(reason as usize) {
            bump(count);
        }
    }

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
            closed,
        }
    }
}

pub(super) fn bump(count: &AtomicU64) {
    count.fetch_add(1, Ordering::Relaxed);
}
