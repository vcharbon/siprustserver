//! Which backup a call's writes go to, and what its outbox entries wait for
//! (ADR-0055 §3): a new call is admitted with no backup, for life, while the
//! backlog toward the backup the proxy named is over its high-water mark, and
//! a call whose write cannot reach its backup has none from then on; under
//! the `applied` sync level an outbox entry waits for the backup to apply the
//! call's change-log entry, when it has a live one.

use std::sync::Arc;

use repl_net::frame::{Partition, Watermark};

use call::Call;

use crate::metrics::Unbacked;

use super::{CallState, CallTopology, PropagateDirection, PutOpts, TurnGuard};

/// What an outbox entry waits for: `peer` applying `at` on `partition`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HoldTarget {
    pub peer: String,
    pub partition: Partition,
    pub at: Watermark,
}

impl CallState {
    /// Write `call`, a turn's record of a resident call: [`update`](Self::update),
    /// then, when the call has a backup, [`flush`](Self::flush) into the change
    /// log before any effect of the turn leaves (ADR-0055 §3). `true` when the
    /// write was logged.
    pub fn write(&self, guard: &TurnGuard, call: impl Into<Arc<Call>>) -> bool {
        let call = call.into();
        self.update(guard, Arc::clone(&call));
        let backed = self.backup_of(&call.call_ref).is_some();
        if backed {
            self.flush(guard, &call);
        }
        backed
    }

    /// Admit the new call `call_ref` with the backup its `topology` names, or
    /// with none for its whole life when the backlog toward that backup is
    /// over its high-water mark, or when it names none. Called before the
    /// call's first write. `true` when the call has a backup.
    pub fn admit_backup(&self, call_ref: &str, topology: Option<&CallTopology>) -> bool {
        let Some(repl) = self.repl_store() else { return false };
        let Some(bak) = topology.map(|t| t.bak.as_str()).filter(|b| !b.is_empty()) else {
            self.metrics.count_new_call_unbacked(Unbacked::NoneNamed);
            return false;
        };
        if repl.changelog().admits_backup(bak) {
            repl.admit_backed(call_ref);
            return true;
        }
        repl.leave_unbacked(call_ref);
        self.metrics.count_new_call_unbacked(Unbacked::Backlog);
        false
    }

    /// A write of `call_ref` toward `opts`' backup cannot reach it (its body
    /// does not encode): the call has no backup from here on, never a backup
    /// silently behind it.
    pub(super) fn abandon_backup(&self, opts: &PutOpts, call_ref: &str) {
        let (Some(repl), Some(peer)) = (self.repl_store(), &opts.peer) else { return };
        if opts.direction == Some(PropagateDirection::Forward) {
            repl.abandon_backup(peer, call_ref);
        }
    }

    /// What an outbox entry of `call_ref` queued now waits for: its backup
    /// applying the call's current change-log entry. `None` when the call has
    /// no live, bootstrapped backup, or no entry toward it: the entry waits for
    /// nothing.
    pub fn hold_target(&self, call_ref: &str) -> Option<HoldTarget> {
        let repl = self.repl_store()?;
        let (_, _, opts) = self.store_target(call_ref);
        let peer = opts.peer?;
        let partition = match opts.direction {
            Some(PropagateDirection::Reverse) => Partition::Pri,
            _ => Partition::Bak,
        };
        let log = repl.changelog();
        if !log.flow_live(&peer, partition) {
            return None;
        }
        let at = log.position_of(&peer, partition, call_ref)?;
        Some(HoldTarget { peer, partition, at })
    }
}
