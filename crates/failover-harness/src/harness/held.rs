//! What a worker still holds of the calls it served: per-call memory, call
//! timers, SIP transactions and replica bodies, read to assert a call's end
//! left nothing behind (R3). Each reads nothing while the worker is crashed.

use b2bua::store::PartitionRole;

use super::ReplicatedB2buaSut;

impl ReplicatedB2buaSut {
    /// Has this node **cleaned up all per-call memory** — no live calls and no
    /// per-call serialization locks left behind? The high-level "no leak" check
    /// (replaces poking `active_calls()`/`lock_count()` directly). `true` while
    /// crashed (an empty node holds nothing).
    pub fn memory_clean(&self) -> bool {
        self.active_calls() == 0 && self.lock_count() == 0
    }

    /// The call timers this node's timer driver holds armed (keepalive,
    /// no-answer, duration, …), every call's. `0` while crashed.
    pub fn call_timers(&self) -> u64 {
        self.core.as_ref().map_or(0, |c| c.metrics().timer_live())
    }

    /// The SIP transactions this node's transaction layer holds, client and
    /// server, in any state: a finished one lingers until its RFC 3261 §17
    /// wait timer (at most 64·T1) ends it. `0` while crashed.
    pub fn transactions(&self) -> usize {
        self.core.as_ref().map_or(0, |c| c.txn_metrics().active_transactions())
    }

    /// Does this node hold **any trace** of `call_ref` — live (serving) or as a
    /// replica body in either partition, an expired body included until the
    /// reap evicts it? Used to assert a terminated call left nothing behind
    /// anywhere (so a later reboot cannot resurrect it). A pure read.
    pub async fn holds_any_trace(&self, call_ref: &str) -> bool {
        if self.serves(call_ref) {
            return true;
        }
        match call::parse_call_ref(call_ref) {
            Some(p) => {
                for role in [PartitionRole::Primary, PartitionRole::Backup] {
                    if self.store.peek_body_raw(role, &p.primary, call_ref).await.is_some() {
                        return true;
                    }
                }
                false
            }
            None => false,
        }
    }
}
