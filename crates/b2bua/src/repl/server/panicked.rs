//! What a panic costs on the serve side (ADR-0051 §5): the entry of one call
//! read, sent or refused, which its stream goes on past; else the one connection
//! it was met on, whose peer pulls again.

use std::panic::{catch_unwind, AssertUnwindSafe};

use repl_net::frame::{Partition, Watermark};
use tokio::task::JoinError;

use super::ReplServer;

impl ReplServer {
    /// The entry of `call_ref` at `at`, due on `caller`'s flow of `partition`,
    /// could not be read. On the Backup flow the call has no backup from here on, never one
    /// that silently lacks the write (ADR-0055 §3). On the Reclaim flow its owner
    /// is told nothing: what is held of the call stays here.
    pub(super) fn lose_entry(
        &self,
        caller: &str,
        partition: Partition,
        call_ref: &str,
        at: Watermark,
    ) {
        self.count_entry_panic();
        tracing::error!(
            node = observe::node(),
            peer = %caller,
            ?partition,
            call_ref,
            "the read of a replicated entry panicked; the stream goes on past it"
        );
        if partition == Partition::Bak {
            self.contained(call_ref, || self.abandon_unless_moved(caller, call_ref, at));
        }
    }

    /// The write of `call_ref` at `at` cannot reach `backup`: the call has no
    /// backup from here on, unless its entry moved since. The later write carries
    /// the whole call, or its end, and goes in its turn.
    pub(super) fn abandon_unless_moved(&self, backup: &str, call_ref: &str, at: Watermark) {
        let now = self.changelog.position_of(backup, Partition::Bak, call_ref);
        if now.is_none_or(|now| now <= at) {
            self.source.abandon_backup(backup, call_ref);
        }
    }

    /// `peer` refused the replica of the call `call_ref`.
    pub(super) fn take_refusal(&self, peer: &str, call_ref: &str, incarnation: Option<&str>) {
        self.contained(call_ref, || self.source.backup_refused(peer, call_ref, incarnation));
    }

    fn contained(&self, call_ref: &str, work: impl FnOnce()) {
        if catch_unwind(AssertUnwindSafe(work)).is_err() {
            self.count_entry_panic();
            tracing::error!(
                node = observe::node(),
                call_ref,
                "noting that a call has no backup panicked; its stream goes on"
            );
        }
    }

    pub(super) fn count_entry_panic(&self) {
        if let Some(metrics) = &self.metrics {
            metrics.bump_repl_record_panic();
        }
    }

    /// Count the serve task that `ended` by a panic.
    pub(super) fn note_end(&self, ended: Result<(), JoinError>) {
        if ended.is_err_and(|end| end.is_panic()) {
            self.count_entry_panic();
            tracing::error!(
                node = observe::node(),
                "a replication stream's task panicked; its peer pulls again"
            );
        }
    }
}
