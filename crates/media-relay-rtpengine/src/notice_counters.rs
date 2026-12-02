//! What the listener counts of the relay's callbacks, live, and its
//! snapshot: each request it answers is counted once, dropped by its reason
//! or queued, and each one queued once more by what its confirmation found.

use std::sync::atomic::{AtomicU64, Ordering};

/// The listener's live counters.
#[derive(Debug, Default)]
pub(crate) struct NoticeCounts {
    pub(crate) foreign: AtomicU64,
    pub(crate) misrouted: AtomicU64,
    pub(crate) unreadable: AtomicU64,
    pub(crate) unqueued: AtomicU64,
    pub(crate) queued: AtomicU64,
    pub(crate) confirmed: AtomicU64,
    pub(crate) held: AtomicU64,
    pub(crate) unanswered: AtomicU64,
    pub(crate) undelivered: AtomicU64,
}

/// What the listener counted since it started.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NoticeCounters {
    /// The requests from an address the settings do not list, or from an
    /// address the transport does not state: dropped.
    pub foreign: u64,
    /// The requests of another method than `POST`, or to another path:
    /// dropped.
    pub misrouted: u64,
    /// The bodies that do not read as a callback naming a session, a body
    /// over the bound among them: dropped.
    pub unreadable: u64,
    /// The callbacks dropped, the confirmation queue full.
    pub unqueued: u64,
    /// The callbacks queued for their confirmation, each counted again by
    /// what it found: confirmed, held, unanswered or undelivered, unless
    /// its confirmation's run panicked.
    pub queued: u64,
    /// The callbacks whose session the relay's `query` found gone, each
    /// delivered to the worker's notice inbox.
    pub confirmed: u64,
    /// The callbacks whose session the relay still holds: dropped, so no
    /// forged or stale callback ends a call.
    pub held: u64,
    /// The callbacks whose `query` the relay refused or did not answer:
    /// dropped.
    pub unanswered: u64,
    /// The callbacks confirmed that the worker's inbox did not take: full,
    /// or its worker gone.
    pub undelivered: u64,
}

impl NoticeCounts {
    pub(crate) fn bump(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn snapshot(&self) -> NoticeCounters {
        let read = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        NoticeCounters {
            foreign: read(&self.foreign),
            misrouted: read(&self.misrouted),
            unreadable: read(&self.unreadable),
            unqueued: read(&self.unqueued),
            queued: read(&self.queued),
            confirmed: read(&self.confirmed),
            held: read(&self.held),
            unanswered: read(&self.unanswered),
            undelivered: read(&self.undelivered),
        }
    }
}
