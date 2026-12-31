//! A transaction leaving the map, and everything of it with it: its timers, its
//! place on its call's books and its Call-ID's, the identity held for it and
//! what it owes. Each is a step of its own, taken whatever becomes of the
//! others: a panic of one goes on once all were (ADR-0051 §5).

use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::sync::atomic::Ordering::Relaxed;

use call::TxnKind;

use super::call_id_budget::counted_as;
use super::key::{ServerTxnId, ServerTxnIdentity};
use super::owner::Owner;
use super::txn::{CancelWire, Transaction, TxnRef, TxnRole};

/// What a transaction leaving the map leaves of its copy records (ADR-0063
/// §1).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Trace {
    /// Its copy records, retired to its Call-ID's entry.
    Records,
    /// Nothing: nothing answered its request, or its answer left as a
    /// stateless UAS sends it.
    Nothing,
}

/// One thing a transaction leaving the map takes with it.
type Step = fn(&mut Owner, &mut Transaction, Trace);

/// Every step, in order: the notice that its call has no transaction left is
/// the last, once its books say so.
const STEPS: [Step; 10] = [
    Owner::stop_timers,
    Owner::leave_books,
    Owner::leave_copy_records,
    Owner::leave_call_id_count,
    Owner::leave_to_tag,
    Owner::owe_what_it_held,
    Owner::release_identity,
    Owner::leave_gauges,
    Owner::leave_unattributed,
    Owner::leave_call,
];

impl Owner {
    /// Delete the transaction `id` names, its timers with it, leaving its
    /// copy records (ADR-0063 §1) and, for a server INVITE transaction, the
    /// To-tag it bound (Timer L), where no later final's is remembered. No
    /// other request's is. Whether it was there.
    pub(super) fn delete_txn(&mut self, id: TxnRef<'_>) -> bool {
        self.remove_txn(id, Trace::Records)
    }

    /// Delete the server transaction `id` names, its timers with it, leaving
    /// nothing behind: no copy record, nothing on the unattributed books, and
    /// no remembered To-tag, as one that sent nothing bound none. Its request
    /// went unanswered or was answered statelessly (RFC 3261 §8.2.7), so a
    /// copy of it is a first arrival. Whether it was there.
    pub(super) fn forsake_server(&mut self, id: ServerTxnId<'_>) -> bool {
        self.remove_txn(TxnRef::Server(id), Trace::Nothing)
    }

    fn remove_txn(&mut self, id: TxnRef<'_>, trace: Trace) -> bool {
        let removed = match id {
            TxnRef::Client(branch) => self.clients.remove(branch),
            TxnRef::Server(id) => self.servers.remove(&id as &dyn ServerTxnIdentity),
        };
        let Some(mut txn) = removed else { return false };
        let mut panicked = None;
        for step in STEPS {
            let taken = catch_unwind(AssertUnwindSafe(|| step(self, &mut txn, trace)));
            panicked = panicked.or(taken.err());
        }
        if let Some(panic) = panicked {
            resume_unwind(panic);
        }
        true
    }

    fn stop_timers(&mut self, txn: &mut Transaction, _: Trace) {
        let keys = [
            txn.retransmit_key.take(),
            txn.timeout_key.take(),
            txn.cleanup_key.take(),
            txn.cancel_retransmit_key.take(),
        ];
        keys.into_iter().for_each(|key| self.cancel_timer(key));
    }

    fn leave_books(&mut self, txn: &mut Transaction, _: Trace) {
        self.untrack_call_ref(&txn.call_ref, txn.id.as_ref());
    }

    fn leave_copy_records(&mut self, txn: &mut Transaction, trace: Trace) {
        if trace == Trace::Records {
            self.retire_copies(txn);
        }
    }

    fn leave_call_id_count(&mut self, txn: &mut Transaction, _: Trace) {
        self.budgets.of(txn.home).closed(&counted_as(&txn.call_id, txn.counted_with()));
    }

    fn leave_to_tag(&mut self, txn: &mut Transaction, _: Trace) {
        if txn.role() == TxnRole::Server && txn.kind == TxnKind::Invite {
            if let Some(tag) = txn.bound_to_tag() {
                self.keep_uas_tag((&txn.call_id, &txn.from_tag), tag, txn.home);
            }
        }
    }

    fn owe_what_it_held(&mut self, txn: &mut Transaction, _: Trace) {
        if let Some(held) = txn.unsent_cancel.take() {
            self.owe_held_cancel(*held, txn.home);
        }
    }

    fn release_identity(&mut self, txn: &mut Transaction, _: Trace) {
        if let (Some(refusals), Some(held)) = (&self.refusals, txn.held.take()) {
            refusals.release(held);
        }
    }

    /// A CANCEL that never left, moot behind a final that crossed it, or held on
    /// a branch that drew no provisional (RFC 3261 §9.1), counts dropped.
    fn leave_gauges(&mut self, txn: &mut Transaction, _: Trace) {
        self.sync_active();
        if txn.orphaned {
            self.metrics.orphaned_transactions.fetch_sub(1, Relaxed);
        }
        if txn.held_cancel.as_ref().is_some_and(|h| h.wire == CancelWire::Held) {
            self.metrics.held_cancels_dropped.fetch_add(1, Relaxed);
        }
    }

    fn leave_unattributed(&mut self, txn: &mut Transaction, _: Trace) {
        if self.unattributed.left(&txn.call_id, txn.id.as_ref()) {
            self.unattributed_settled(&txn.call_id);
        }
    }

    /// A watched call this was the last transaction of hears `CallQuiesced` once
    /// the turn is over (ADR-0014): of a 2xx INVITE at Timer L, its ACK
    /// matching no transaction. One off its call's books was accounted then.
    fn leave_call(&mut self, txn: &mut Transaction, _: Trace) {
        if let Some(call_ref) = txn.call_ref.take() {
            self.quiesce_if_last(call_ref);
        }
    }
}
