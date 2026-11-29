//! The replicas the TTL reap discharged with their CDR because their primary,
//! still a member, is read dead here and not ready (ADR-0055 §5, ADR-0047 D8):
//! `b2bua_repl_reap_read_dead_discharged_total{kind}`.

use std::sync::atomic::AtomicU64;

use super::{catalogue, cells, B2buaMetrics};

/// What the reap discharged: the kind of the replica.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReapedReplica {
    /// A call no node ended, ended forced with its CDR.
    Ghost,
    /// A call a takeover copy here ended, discharged with the CDR it deferred.
    DeferredTerminal,
}

impl ReapedReplica {
    /// Every kind, in declaration order.
    pub const ALL: [ReapedReplica; 2] = [ReapedReplica::Ghost, ReapedReplica::DeferredTerminal];

    pub const fn label(self) -> &'static str {
        match self {
            ReapedReplica::Ghost => "ghost",
            ReapedReplica::DeferredTerminal => "deferred_terminal",
        }
    }
}

/// The discharges, indexed like [`ReapedReplica::ALL`].
#[derive(Debug, Default)]
pub(super) struct ReadDeadReaps([AtomicU64; ReapedReplica::ALL.len()]);

impl ReadDeadReaps {
    pub(super) fn render(&self, s: &mut String) {
        catalogue::worker::REPL_REAP_READ_DEAD_DISCHARGED.render(s, |series| {
            cells::get_at(&self.0, series.index(&catalogue::worker::REAPED_REPLICA))
        });
    }
}

impl B2buaMetrics {
    /// Count one replica of `kind` the reap discharged, its primary read dead
    /// and not ready.
    pub fn count_read_dead_reap(&self, kind: ReapedReplica) {
        cells::add_at(&self.inner.read_dead_reaps.0, kind as usize, 1);
    }

    /// The replicas of `kind` the reap discharged so (test/observability).
    pub fn read_dead_reaps_total(&self, kind: ReapedReplica) -> u64 {
        cells::get_at(&self.inner.read_dead_reaps.0, kind as usize)
    }
}
