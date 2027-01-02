//! What an exchange of a secured leg settled: its keys, and where each side
//! takes its audio. Pure.

use std::net::SocketAddr;

use srtp::Suite;

use super::taken::Line;

/// A session's keys and addresses, each side's as it last stated them.
#[derive(Clone)]
pub(super) struct InForce {
    pub(super) suite: Suite,
    pub(super) own: Line,
    pub(super) far: Line,
    /// The party's description before its keys were written in it, and the draw
    /// they are of.
    pub(super) text: String,
    pub(super) draw: u64,
    /// Where each side takes its RTP. The party's is `None` in it for the
    /// unspecified address, one it may move to as to any other; the system's
    /// is the last it stated.
    pub(super) own_at: Option<SocketAddr>,
    pub(super) far_at: Option<SocketAddr>,
    /// The places of the two keys' contexts.
    pub(super) sending: usize,
    pub(super) receiving: usize,
    /// The keys the system stated so far, this one the last stated anew.
    pub(super) served: Vec<Served>,
}

/// A key the system stated: in the exchange of which request, and where it
/// took its RTP.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Served {
    pub(super) of: u64,
    pub(super) at: Option<SocketAddr>,
    pub(super) receiving: usize,
}

impl InForce {
    /// The keys the system stated up to `now`, this one's before it.
    pub(super) fn served_with(&self, now: Served) -> Vec<Served> {
        let is_known = self.served.contains(&now);
        self.served.iter().copied().chain((!is_known).then_some(now)).collect()
    }

    /// Whether the system stated the key of `now` before, other than in the
    /// same exchange from the same address.
    pub(super) fn had(&self, now: Served) -> bool {
        self.served.iter().any(|served| served.receiving == now.receiving && *served != now)
    }
}
