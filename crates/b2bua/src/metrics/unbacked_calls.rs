//! The new calls admitted with no backup while replication is on:
//! `b2bua_repl_new_calls_unbacked_total{reason}` (ADR-0055 §3).

use std::sync::atomic::AtomicU64;

use super::{catalogue, cells, B2buaMetrics};

/// Why a new call has no backup, for its whole life.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unbacked {
    /// The backlog toward its backup was over its high-water mark.
    Backlog,
    /// The proxy named no backup: it knew no other worker.
    NoneNamed,
}

impl Unbacked {
    /// Every reason, in declaration order.
    pub const ALL: [Unbacked; 2] = [Unbacked::Backlog, Unbacked::NoneNamed];

    pub const fn label(self) -> &'static str {
        match self {
            Unbacked::Backlog => "backlog",
            Unbacked::NoneNamed => "none_named",
        }
    }
}

/// The admissions, indexed like [`Unbacked::ALL`].
#[derive(Debug, Default)]
pub(super) struct UnbackedCalls([AtomicU64; Unbacked::ALL.len()]);

impl UnbackedCalls {
    pub(super) fn render(&self, s: &mut String) {
        catalogue::worker::REPL_NEW_CALLS_UNBACKED
            .render(s, |series| cells::get_at(&self.0, series.index(&catalogue::worker::UNBACKED)));
    }
}

impl B2buaMetrics {
    /// Count one new call admitted with no backup for `reason`.
    pub fn count_new_call_unbacked(&self, reason: Unbacked) {
        cells::add_at(&self.inner.unbacked_calls.0, reason as usize, 1);
    }

    /// The new calls admitted with no backup for `reason` (test/observability).
    pub fn repl_new_calls_unbacked_total(&self, reason: Unbacked) -> u64 {
        cells::get_at(&self.inner.unbacked_calls.0, reason as usize)
    }
}
