//! What the control channel counts, live, and its snapshot.

use std::sync::atomic::{AtomicU64, Ordering};

/// The channel's live counters.
#[derive(Debug, Default)]
pub(crate) struct Counters {
    pub(crate) retransmits: AtomicU64,
    pub(crate) foreign: AtomicU64,
    pub(crate) malformed: AtomicU64,
    pub(crate) orphans: AtomicU64,
    pub(crate) pending_full: AtomicU64,
    pub(crate) send_errors: AtomicU64,
    pub(crate) dispatch_panics: AtomicU64,
    pub(crate) channel_closed: AtomicU64,
}

/// What the control channel counted since it started.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ControlCounters {
    /// The sends of a request again, its reply not come.
    pub retransmits: u64,
    /// The datagrams from a source other than the control address.
    pub foreign: u64,
    /// The datagrams from the control address with no cookie a reply is
    /// read with.
    pub malformed: u64,
    /// The replies whose cookie no request awaits: late, repeated, or never
    /// asked.
    pub orphans: u64,
    /// The requests not sent, the pending bound reached.
    pub pending_full: u64,
    /// The sends the network refused.
    pub send_errors: u64,
    /// The datagrams whose dispatch panicked, each dropped: a defect.
    pub dispatch_panics: u64,
    /// 1 once the control endpoint closed: every request then fails at once.
    pub channel_closed: u64,
}

impl Counters {
    pub(crate) fn snapshot(&self) -> ControlCounters {
        let read = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        ControlCounters {
            retransmits: read(&self.retransmits),
            foreign: read(&self.foreign),
            malformed: read(&self.malformed),
            orphans: read(&self.orphans),
            pending_full: read(&self.pending_full),
            send_errors: read(&self.send_errors),
            dispatch_panics: read(&self.dispatch_panics),
            channel_closed: read(&self.channel_closed),
        }
    }
}
