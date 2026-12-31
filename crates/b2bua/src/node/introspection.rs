//! What a test or an observer reads of a running [`B2buaCore`]: its live
//! calls and the per-call state they hold, and the surgery a failover test
//! performs on them.

use std::sync::Arc;

use super::B2buaCore;
use crate::cdr::CdrWriter;
use crate::metrics::B2buaMetrics;

impl B2buaCore {
    pub fn metrics(&self) -> &B2buaMetrics {
        &self.metrics
    }

    pub fn cdr(&self) -> &Arc<dyn CdrWriter> {
        &self.cdr
    }

    /// What the command queue of the media relay this worker was given
    /// counted so far; `None` for a worker given none.
    #[cfg(feature = "media")]
    pub fn relay_counts(&self) -> Option<crate::anchor::RelayCounts> {
        self.ctx.anchor.as_ref().map(crate::anchor::WorkerRelay::counts)
    }

    /// What the command queue of the media relay this worker was given
    /// holds now: the commands waiting and in flight, and how long the one
    /// that could be sent first has waited for a place
    /// ([`RelayBacklog`](crate::anchor::RelayBacklog)); `None` for a worker
    /// given none.
    #[cfg(feature = "media")]
    pub fn relay_backlog(&self) -> Option<crate::anchor::RelayBacklog> {
        self.ctx.anchor.as_ref().map(crate::anchor::WorkerRelay::backlog)
    }

    /// The process's one parser: what a hook on this worker's bind reads with.
    pub fn parser(&self) -> sip_message::CustomParser {
        self.ctx.config.parser()
    }

    /// The cluster key this worker holds: what a hook on its bind verifies a
    /// liveness probe's signature with.
    pub fn cluster_key(&self) -> Option<sip_ids::SigningKey> {
        self.ctx.config.cluster_key.clone()
    }

    /// The router context, for the in-crate unit tests that drive one router
    /// seam directly (`router::materialise`) over a fully wired core.
    #[cfg(test)]
    pub(crate) fn router_ctx(&self) -> &Arc<crate::router::RouterCtx> {
        &self.ctx
    }

    /// The fail-back command sender the router's receiver pairs with, for the
    /// tests that assert what an unwired node constructs.
    #[cfg(test)]
    pub(crate) fn fail_back_sender(
        &self,
    ) -> Option<&tokio::sync::mpsc::UnboundedSender<crate::router::ReplCommand>> {
        self.ctx.repl_tx.as_ref()
    }

    /// Sample the store + replication map sizes into the memory-attribution
    /// gauges (`b2bua_store_*`, `b2bua_repl_meta_*`, `b2bua_repl_changelog_*`,
    /// `b2bua_repl_serving_flows`).
    /// Called on a slow cadence by the runner so a RSS climb can be pinned to a
    /// specific map even when `active_calls` is flat. Cheap: a couple of brief
    /// locks, off the hot path.
    pub fn sample_gauges(&self) {
        self.ctx.state.sample_store_gauges();
        if let Some(repl) = &self.repl_store {
            let (meta_total, meta_backup) = repl.meta_counts();
            let (entries, peers) = repl.changelog().depth();
            let unbacked = repl.unbacked_count() as u64;
            self.metrics.set_repl_store_gauges(meta_total, meta_backup, unbacked, entries, peers);
            self.metrics.set_repl_serving_flows(repl.changelog().flow_liveness());
        }
    }

    /// The transaction layer's metrics handle (events-channel depth/capacity,
    /// per-reason drop counters, active transactions). Exposed so the host can
    /// render the txn-level backpressure signals the `B2buaMetrics` set omits —
    /// notably `event_queue_drops{reason="response"}`, the keepalive-response
    /// shedding that silently tears down established dialogs under a new-call burst.
    pub fn txn_metrics(&self) -> &sip_txn::TransactionMetrics {
        self.ctx.txn.metrics()
    }

    /// How many SIP transactions of this worker wait for a message, an INVITE
    /// for its first response, any other request for its final; none once
    /// its transaction layer stopped (test/observability).
    pub async fn unanswered_requests(&self) -> usize {
        self.ctx.txn.unanswered().await.unwrap_or(0)
    }

    /// Active call count (test/observability).
    pub fn active_calls(&self) -> usize {
        self.ctx.state.active_count()
    }

    /// How many of the calls it holds have a queue open, which the creation
    /// count counts: a call taken back has none until its first event.
    pub fn counted_calls(&self) -> usize {
        let held = self.ctx.state.live_call_refs();
        held.iter().filter(|call_ref| self.ctx.dispatcher.has_queue(call_ref)).count()
    }

    /// Whether every open queue is that of a call it holds: false while a
    /// call that ended closes its own.
    pub fn queues_are_of_held_calls(&self) -> bool {
        self.ctx.dispatcher.queue_count() == self.counted_calls()
    }

    /// [`active_calls`](Self::active_calls) and the new calls admitted and not
    /// born yet, whose callers are owed a final, as an OWNED probe: the input
    /// of [`drain_probe`](Self::drain_probe) that says the node holds nothing,
    /// handed out on its own for a caller that watches quiescence alone.
    /// Read-only.
    pub fn active_calls_probe(&self) -> Arc<dyn Fn() -> usize + Send + Sync> {
        let ctx = self.ctx.clone();
        Arc::new(move || {
            ctx.state.active_count() + usize::try_from(ctx.unborn.count()).unwrap_or(usize::MAX)
        })
    }

    /// Does this worker currently **serve** `call_ref` (hold it live in its call
    /// map, armed — i.e. it would emit the call's keepalive and answer in-dialog
    /// traffic)? A parked call is not served. The cluster-level invariant the
    /// failover tests assert is "exactly one node serves a given call".
    /// Test/observability.
    pub fn serves(&self, call_ref: &str) -> bool {
        self.ctx.state.contains(call_ref) && !self.ctx.state.is_parked(call_ref)
    }

    /// Does this worker hold `call_ref` reclaimed and parked, resident and not
    /// armed until its own endpoint reads ready (ADR-0055 §8)? Test/observability.
    pub fn parks(&self, call_ref: &str) -> bool {
        self.ctx.state.is_parked(call_ref)
    }

    /// Cancel a timer in this node's driver, the record untouched: a test's
    /// stand-in for a fire the per-call queue dropped.
    pub async fn cancel_driver_timer(&self, call_ref: &str, key: &call::TimerKey) {
        self.ctx.timers.cancel(call_ref.to_string(), key.clone()).await;
    }

    /// Post `event` to the router as a timer driver or a callout posts one: a
    /// test's stand-in for an event already in flight when it is posted.
    pub fn post_event(&self, event: b2bua_sdk::event::CallEvent) {
        let _ = self.ctx.reentry_tx.send(event);
    }

    /// The live copy of `call_ref` this worker serves, if any (introspection:
    /// what its rules read at the next event).
    pub fn live_call(&self, call_ref: &str) -> Option<call::Call> {
        self.ctx.state.peek(call_ref)
    }

    /// The store envelope of the live copy of `call_ref` (introspection: the
    /// worker pair, the version vector and the state stamp, ADR-0055 §7).
    pub fn live_topology(&self, call_ref: &str) -> Option<crate::store::CallTopology> {
        self.ctx.state.topology(call_ref)
    }

    /// Every call this worker serves, read through a probe that outlives a
    /// borrow of the core and reads `None` once the worker's state is gone
    /// (introspection: a failure dump's view of the live calls).
    pub fn live_calls_probe(&self) -> Arc<dyn Fn() -> Option<Vec<call::Call>> + Send + Sync> {
        let ctx = Arc::downgrade(&self.ctx);
        Arc::new(move || {
            let ctx = ctx.upgrade()?;
            let mut refs = ctx.state.live_call_refs();
            refs.sort();
            Some(refs.iter().filter_map(|r| ctx.state.peek(r)).collect())
        })
    }

    /// New calls admitted at ingress whose turn has not created their call
    /// yet; 0 once every admitted turn has run or been dropped.
    pub fn unborn_calls(&self) -> u64 {
        self.ctx.unborn.count()
    }

    /// Live per-call serialization-lock count (test/observability). Should track
    /// [`active_calls`](Self::active_calls); a gap is the orphan-reject lock leak.
    pub fn lock_count(&self) -> usize {
        self.ctx.state.lock_count()
    }

    /// Live last-touched ledger entries (the reaper's liveness stamps,
    /// ADR-0020 X4). Mirrors the call map by construction; a residue after
    /// teardown is a stamp leak (the harness reap oracle's 4th invariant).
    pub fn touched_count(&self) -> usize {
        self.ctx.state.touched_count()
    }

    /// Live setup-CANCEL marks (the decision-application drop guard). Cleared on
    /// every teardown path; a residue after teardown is a mark leak (the harness
    /// reap oracle's 5th invariant).
    pub fn setup_cancelled_count(&self) -> usize {
        self.ctx.state.setup_cancelled_count()
    }

    /// Every per-call index of this worker's state still holding an entry,
    /// with its size: empty once every call is reaped.
    pub fn state_residue(&self) -> Vec<(&'static str, usize)> {
        self.ctx.state.residue()
    }

    /// Live watches turns hold on their INVITE's setup-CANCEL mark while
    /// their decision runs; none outlives its turn.
    pub fn setup_cancel_watch_count(&self) -> usize {
        self.ctx.state.setup_cancel_watch_count()
    }

    /// HARNESS SURGERY: drop the live in-memory copy of `call_ref` — map, index,
    /// lock, takeover mark — with NO store mutation (the `pri:`/`bak:` replica
    /// bodies stay). Recreates, deterministically, the rebooted-primary
    /// mid-reclaim state ("body imported into `pri:{self}`, not yet
    /// materialised") that the bulk-`ReclaimAll` race only produces under
    /// timing: the failover tests use it to pin the on-demand reclaim read-path.
    /// Test/observability only — production teardown goes through the router's
    /// `release_call`. Taken under the call's lock when free, so the lock entry
    /// goes with the guard; a holder's guard takes it otherwise.
    pub fn drop_live_copy(&self, call_ref: &str) -> bool {
        let _guard = self.ctx.state.try_lock(call_ref);
        self.ctx.state.drop_local(call_ref)
    }
}
