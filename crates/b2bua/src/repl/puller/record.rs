//! One record of a call read off the stream, applied behind a boundary of its
//! own (ADR-0051 §5): a record whose handling panics costs its own call only,
//! counted, and the stream goes on past it.
//!
//! No copy such a record left stale passes for a current one. On the Backup
//! flow the replica held on the ref goes, an earlier call's too, and the
//! primary is told, so the call has no backup for life (ADR-0055 §3); a live
//! takeover copy plays on until it is quiesced. On the Reclaim flow a call
//! of this node is held here all the same: the record is stored undecoded,
//! unless the copy held is not one it follows, and the call's own turn reads
//! it.

use std::panic::AssertUnwindSafe;
use std::sync::Arc;

use futures_util::FutureExt;
use repl_net::frame::{Op, Partition};

use super::super::incarnation::is_another_call;
use super::apply::{written, ApplyMode, ApplyOutcome};
use super::{DeleteStated, Puller};
use crate::store::{partition_of, PartitionRole, PutOpts};
use crate::turn_probe::SharedStep;

/// A `Data` frame's record.
pub(super) struct Record {
    pub(super) op: Op,
    pub(super) partition: Partition,
    pub(super) call_ref: String,
    pub(super) version: (i64, i64),
    pub(super) body_ttl_ms: i64,
    pub(super) origin_now_ms: i64,
    pub(super) indexes: Vec<String>,
    pub(super) body: Option<Arc<[u8]>>,
    pub(super) stated: DeleteStated,
    pub(super) incarnation: Option<String>,
}

impl Puller {
    /// Apply `record` under `mode` and hand what it did up to the router. One
    /// that panics is settled as the module says.
    pub(super) async fn take_record(
        &self,
        record: &Record,
        mode: ApplyMode,
        bootstrapped: bool,
    ) -> ApplyOutcome {
        let applied = AssertUnwindSafe(self.apply_record(record, mode, bootstrapped));
        if let Ok(outcome) = applied.catch_unwind().await {
            return outcome;
        }
        self.metrics.bump_repl_record_panic();
        tracing::error!(
            node = observe::node(),
            peer = %self.peer_ordinal(),
            flow = self.flow_label(),
            call_ref = record.call_ref,
            "a replicated record's handling panicked; the stream goes on past it"
        );
        let settled = std::panic::catch_unwind(AssertUnwindSafe(|| {
            if mode == ApplyMode::Forward {
                self.drop_stale_replica(record);
            } else if self.store_undecoded(record, mode) {
                self.hand_up(record, mode, ApplyOutcome::Applied, bootstrapped);
            }
        }));
        if settled.is_err() {
            tracing::error!(
                call_ref = record.call_ref,
                "nor could the call's copy here be settled"
            );
        }
        match (mode, record.op) {
            (ApplyMode::Forward, Op::Put) => ApplyOutcome::Shed,
            _ => ApplyOutcome::Refused,
        }
    }

    async fn apply_record(
        &self,
        record: &Record,
        mode: ApplyMode,
        bootstrapped: bool,
    ) -> ApplyOutcome {
        let call_ref = &record.call_ref;
        self.turn_probe.shared_step(&self.self_ordinal, SharedStep::Record(call_ref));
        let outcome = self
            .apply_to_store(
                record.op,
                record.partition,
                call_ref,
                record.version.0,
                record.version.1,
                record.body_ttl_ms,
                record.origin_now_ms,
                &record.indexes,
                record.body.clone(),
                record.stated,
                record.incarnation.clone(),
                mode,
            )
            .await;
        self.report_applied(mode, outcome, record.op, call_ref, record.version).await;
        self.hand_up(record, mode, outcome, bootstrapped);
        outcome
    }

    fn hand_up(&self, record: &Record, mode: ApplyMode, outcome: ApplyOutcome, bootstrapped: bool) {
        let write = written(record.op, &record.body, &record.incarnation);
        self.signal(mode, outcome, bootstrapped, &record.call_ref, write, record.origin_now_ms);
    }

    /// Drop the replica a primary's `record` wrote past or ended. A delete that
    /// states no answer, over a copy a takeover copy wrote (`b > 0`) of a call
    /// whose primary never published one, leaves it: the answer may have been
    /// given here (ADR-0031 D3).
    fn drop_stale_replica(&self, record: &Record) {
        let call_ref = &record.call_ref;
        if record.op == Op::Delete {
            if record.stated.discharged {
                self.store.discharged().refuse(call_ref);
            }
            let role = PartitionRole::Backup;
            let stored = self.store.current_cv(role, self.peer_ordinal(), call_ref);
            if stored.is_some_and(|(_, bgen)| bgen > 0)
                && !record.stated.answered
                && !self.store.authority_answered(call_ref)
            {
                return;
            }
            self.store.drop_replica(call_ref, self.peer_ordinal(), record.incarnation.as_deref());
        } else {
            let incarnation = record.incarnation.as_deref();
            self.store.drop_written_past(call_ref, self.peer_ordinal(), incarnation);
        }
    }

    /// Store a backup's `Put` of a call of this node with its body unread;
    /// `false`, the store untouched, for a delete and over a copy the record
    /// does not follow.
    fn store_undecoded(&self, record: &Record, mode: ApplyMode) -> bool {
        let (role, call_ref) = (PartitionRole::Primary, &record.call_ref);
        let primary = partition_of(&self.self_ordinal, call_ref).1;
        let (Op::Put, Some(body)) = (record.op, &record.body) else { return false };
        if let Some(held) = self.store.current_cv(role, &primary, call_ref) {
            let another = is_another_call(
                self.store.incarnation(call_ref).as_deref(),
                record.incarnation.as_deref(),
            );
            let follows = held.0 <= record.version.0 && held.1 <= record.version.1;
            let stands = if another { mode == ApplyMode::Reverse } else { !follows };
            if stands {
                return false;
            }
        }
        let opts = PutOpts {
            origin_now_ms: Some(record.origin_now_ms),
            incarnation: record.incarnation.clone(),
            answered: record.stated.answered,
            ..PutOpts::default()
        };
        let (gen, bgen) = record.version;
        let (body, ttl_ms) = (body.to_vec(), record.body_ttl_ms);
        self.store
            .write_put(role, &primary, call_ref, body, &record.indexes, ttl_ms, gen, bgen, &opts)
            .is_ok()
    }
}

#[cfg(test)]
mod tests;
