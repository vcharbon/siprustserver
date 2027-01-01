//! What the port counts, live, and its snapshot.

use std::sync::atomic::{AtomicU64, Ordering};

/// The port's live counters.
#[derive(Debug, Default)]
pub(crate) struct Counters {
    pub(crate) granted: AtomicU64,
    pub(crate) released: AtomicU64,
    pub(crate) refused: AtomicU64,
    pub(crate) miskeyed: AtomicU64,
    pub(crate) unaddressed: AtomicU64,
    pub(crate) warnings: AtomicU64,
    pub(crate) retransmits: AtomicU64,
    pub(crate) foreign: AtomicU64,
    pub(crate) malformed: AtomicU64,
    pub(crate) orphans: AtomicU64,
    pub(crate) unreadable: AtomicU64,
    pub(crate) pending_full: AtomicU64,
    pub(crate) send_errors: AtomicU64,
    pub(crate) lists_cut: AtomicU64,
    pub(crate) reports_unread: AtomicU64,
    pub(crate) dispatch_panics: AtomicU64,
    pub(crate) channel_closed: AtomicU64,
}

/// What the port counted since it started, and the secured sessions it holds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PortCounters {
    /// The sessions the relay granted an opening of: an opening of a session
    /// granted and not released counts no grant again, while the port
    /// remembers it (`Settings::granted_max`).
    pub granted: u64,
    /// The sessions the relay released.
    pub released: u64,
    /// The releases answered with no report, their statistics holding more
    /// values than the reader reads.
    pub reports_unread: u64,
    /// The commands the relay refused, a session it does not hold among
    /// them, and those of a secured side not sent.
    pub refused: u64,
    /// The sessions deleted as a side was described otherwise than it was
    /// granted: at another port, in another profile, under another key.
    pub miskeyed: u64,
    /// The sides whose party names no address the relay can send to.
    pub unaddressed: u64,
    /// The replies applied with a warning.
    pub warnings: u64,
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
    /// The replies of a request that do not read as its reply.
    pub unreadable: u64,
    /// The requests not sent, the pending bound reached.
    pub pending_full: u64,
    /// The sends the network refused.
    pub send_errors: u64,
    /// The lists refused as holding as many names as their limit.
    pub lists_cut: u64,
    /// The datagrams whose dispatch panicked, each dropped: a defect.
    pub dispatch_panics: u64,
    /// 1 once the control endpoint closed: the port then fails closed.
    pub channel_closed: u64,
    /// The sessions with a secured side held now, their release neither asked
    /// nor given up. At `Settings::granted_max` of them no opening with a
    /// secured side is granted.
    pub secured_held: u64,
}

impl Counters {
    pub(crate) fn bump(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn snapshot(&self) -> PortCounters {
        let read = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        PortCounters {
            granted: read(&self.granted),
            released: read(&self.released),
            refused: read(&self.refused),
            miskeyed: read(&self.miskeyed),
            unaddressed: read(&self.unaddressed),
            warnings: read(&self.warnings),
            retransmits: read(&self.retransmits),
            foreign: read(&self.foreign),
            malformed: read(&self.malformed),
            orphans: read(&self.orphans),
            unreadable: read(&self.unreadable),
            pending_full: read(&self.pending_full),
            send_errors: read(&self.send_errors),
            lists_cut: read(&self.lists_cut),
            reports_unread: read(&self.reports_unread),
            dispatch_panics: read(&self.dispatch_panics),
            channel_closed: read(&self.channel_closed),
            secured_held: 0,
        }
    }
}
