//! The rank of this node's routes (ADR-0084): how many times its two BGP
//! advertisements repeat the AS number, so the routers send the traffic to the
//! proxy that sees more workers, and to the first node of the list on a tie.
//!
//! With `n` nodes, the node at `index` that misses `m` workers has the rank
//! `n × m + index`. The proxies share no state: each reads its own workers
//! and measures them against the same configured total.
//!
//! The proxies read one worker's death or return up to a probe round apart.
//! [`RouteRank`] orders the changes so that a worker they all lose or find
//! never moves the traffic: a node nearer the head of the list takes a worse
//! rank later and a better one sooner. The rank is a preference: no reading
//! of it withdraws a route or stops a call.

mod advertisements;
mod writer;

use std::time::Duration;

use tokio::time::Instant;

pub use advertisements::KubeAdvertisements;
pub use writer::{spawn, Advertisements, RankSources};

/// The highest value MetalLB takes as `asPathPrepend`.
pub const MAX_RANK: u8 = 10;

/// How often an unchanged rank is written again: a write that changes nothing
/// is no event for MetalLB, and one lost to an edit of the object is repaired.
pub const REAPPLY_EVERY: Duration = Duration::from_secs(10);

/// What the routes of this node are ranked by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RankConfig {
    /// The namespace of the advertisements.
    pub namespace: String,
    /// This node's advertisements, one per face.
    pub advertisements: Vec<String>,
    pub rule: RankRule,
}

/// The rank of one node of the list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RankRule {
    /// The place of this node in the list, 0 the preferred one.
    pub index: u8,
    /// How many nodes the list names, 1..=[`MAX_RANK`].
    pub nodes: u8,
    /// The workers of the deployment, the same number for every proxy.
    pub workers: usize,
    /// The least time between the changes of two neighbours in the list.
    pub hold: Duration,
}

impl RankRule {
    /// The rank of a node that sees `serving` workers. Missing workers past
    /// what [`MAX_RANK`] can hold count as the last it can.
    pub fn rank(&self, serving: usize) -> u8 {
        let nodes = self.nodes.max(1);
        let most = MAX_RANK.saturating_sub(nodes.saturating_sub(1)) / nodes;
        let missing = u8::try_from(self.workers.saturating_sub(serving)).unwrap_or(u8::MAX);
        nodes.saturating_mul(missing.min(most)).saturating_add(self.index)
    }

    /// How long a change from `from` to `to` must hold before it is written.
    fn wait(&self, from: u8, to: u8) -> Duration {
        let steps = if to > from {
            self.nodes.saturating_sub(1).saturating_sub(self.index)
        } else {
            self.index
        };
        self.hold.saturating_mul(u32::from(steps))
    }
}

/// The rank last written and the change waiting to be.
#[derive(Debug)]
pub struct RouteRank {
    rule: RankRule,
    written: Option<(u8, Instant)>,
    /// Since when the rank reads worse (`true`) or better than the written
    /// one, without a break.
    since: Option<(bool, Instant)>,
}

impl RouteRank {
    pub fn new(rule: RankRule) -> Self {
        Self { rule, written: None, since: None }
    }

    /// The rank to write at `now` for a proxy that sees `serving` workers:
    /// the first at once, a changed one once it held for its wait, the written
    /// one again every [`REAPPLY_EVERY`].
    pub fn on_view(&mut self, now: Instant, serving: usize) -> Option<u8> {
        let wanted = self.rule.rank(serving);
        let Some((written, at)) = self.written else { return Some(wanted) };
        if wanted == written {
            self.since = None;
        } else {
            let worse = wanted > written;
            let since = match self.since {
                Some((was_worse, since)) if was_worse == worse => since,
                _ => now,
            };
            self.since = Some((worse, since));
            if now.duration_since(since) >= self.rule.wait(written, wanted) {
                return Some(wanted);
            }
        }
        (now.duration_since(at) >= REAPPLY_EVERY).then_some(written)
    }

    /// `rank` was written at `now`. Returns whether it is a change.
    pub fn written(&mut self, now: Instant, rank: u8) -> bool {
        let changed = self.written.is_none_or(|(before, _)| before != rank);
        self.written = Some((rank, now));
        if changed {
            self.since = None;
        }
        changed
    }
}

#[cfg(test)]
mod tests;
