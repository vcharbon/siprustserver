//! The call map and the tables derived from it, under one lock, and the three
//! writes that move them together: a call enters, is replaced, or leaves.
//!
//! The tables are read by the whole store and written here alone. A write
//! states the call it is on before it touches the first, with what it takes to
//! undo its keys, and ends the statement with its last: one still open when the
//! next write or the reconcile pass takes the lock is what a panic cut, and
//! that call alone is repaired (`repair`, ADR-0051 §7).

use std::collections::{HashMap, HashSet};
use std::ops::Deref;
use std::sync::Arc;

use call::Call;
use tokio::sync::Notify;

use super::envelopes::Envelopes;
use super::{call_lock, takeover, CallTopology};

#[cfg(test)]
mod cuts;
#[cfg(test)]
mod cuts_tests;
mod repair;

/// The call map and what is derived from it, one entry each per resident call
/// but for its keys.
#[derive(Default)]
pub(super) struct Tables {
    /// Boxed so a bucket is a pointer, not the whole record: the table's
    /// doubling step and its footprint after a drain stay small, and a call's
    /// own memory goes back to the allocator when it is removed.
    pub(super) calls: HashMap<String, Arc<Call>>,
    /// The store envelope of each resident call placed under a worker pair
    /// (ADR-0055 §7): written at every entry and every write of its call,
    /// removed with it.
    pub(super) topologies: Envelopes,
    /// SIP routing index: a [`call::index_key`] key → callRef.
    pub(super) sip_index: HashMap<String, String>,
    /// The index keys each call currently owns (for clean re-index on update).
    pub(super) indexed: HashMap<String, Vec<String>>,
    /// **Last-touched stamps** (ADR-0020 X4) — the call reaper's only liveness
    /// input: epoch-ms of the last dispatched event that reached the handler
    /// (`router::process` touches), stamped at every entry
    /// (create / materialise). Node-local, NEVER a `Call` field
    /// (touching must not dirty the call or trigger a replication flush).
    /// Membership mirrors `calls` exactly.
    pub(super) touched: HashMap<String, i64>,
    /// Resident calls that run uncounted (`CallLimiterState::runs_uncounted`):
    /// exact at the end of every write, and published as
    /// `b2bua_limiter_uncounted_calls`.
    pub(super) uncounted: u64,
}

impl Tables {
    /// Whether the resident call `call_ref` runs uncounted; an absent call
    /// runs nothing.
    fn runs_uncounted(&self, call_ref: &str) -> bool {
        self.calls.get(call_ref).is_some_and(|call| call.limiter.runs_uncounted())
    }
}

/// What a write states of itself. Its buffers outlive it, so a write allocates
/// nothing for them.
#[derive(Default)]
struct Statement {
    /// The write is under way, or was cut.
    open: bool,
    call_ref: String,
    /// Whether the call ran uncounted before the write.
    ran_uncounted: bool,
    /// The keys the call leaves: no longer in its key list, some still in the
    /// index.
    left: Vec<String>,
    /// The calls that owned a key this write points at its own.
    displaced: Vec<String>,
}

/// What a replacement does to its call's envelope.
pub(super) enum Envelope {
    Kept,
    Written(Option<CallTopology>),
}

/// What the call map's lock guards. The tables are reached through `Deref`
/// alone, so nothing writes one outside this module.
#[derive(Default)]
pub(super) struct Inner {
    tables: Tables,
    stated: Statement,
    /// The writes a panic cut and no pass has repaired yet, the last one last.
    cut: Vec<Statement>,
    /// Per-callRef serialization lock (the second FIFO layer over the
    /// dispatcher, [`call_lock`]).
    pub(super) locks: HashMap<String, Arc<call_lock::LockEntry>>,
    /// **Live acting-backup takeover copies** (ADR-0011 X11 / ADR-0014): the set
    /// of call_refs this node currently serves as a *reactive* takeover after a
    /// primary failed over to it. Membership only — the router reads it
    /// ([`is_takeover`](super::CallState::is_takeover)) to drive **self-release**:
    /// once the transaction(s) the backup served for a marked call reach a terminal
    /// state, the backup [`drop_local`](super::CallState::drop_local)s the live copy
    /// (the `bak:` replica + reverse-flushed deltas remain). No wall-clock, no
    /// watermark handshake. Local-only; never serialized/replicated. Names resident
    /// calls alone.
    pub(super) takeover: takeover::TakeoverMarks,
    /// Reclaimed calls resident here and not yet armed (`parked`): cleared on
    /// arming and as the call leaves.
    pub(super) parked: HashSet<String>,
    /// Resident calls a stuck poll holds, being discharged (ADR-0057 §6):
    /// the delete of each states the discharge. Cleared as the call leaves.
    pub(super) discharging: HashSet<String>,
    /// **Setup-CANCEL marks**: `(call_ref, INVITE CSeq)` of the initial
    /// INVITEs whose server transaction the txn layer already finalized (200
    /// to the CANCEL, 487 to the INVITE) while their turn, or its decision
    /// round trip, is still parked on the per-call FIFO — the queued
    /// `Cancelled` event cannot reach the call model until that turn ends, so
    /// the model alone cannot tell the seam the caller is gone. Keyed by CSeq
    /// so a retry waiting behind its identity's previous call keeps its own.
    /// Set at `Cancelled` ingress (router run loop) — only while that INVITE
    /// is admitted and waiting, or is the live call's own — read by that
    /// INVITE's turn
    /// (`router::process::initial_invite_turn`). Node-local, never
    /// serialized; the router's release of the call clears every mark no
    /// waiting INVITE holds ([`retain_setup_cancelled`](super::CallState::retain_setup_cancelled)).
    /// The marked CSeqs of each `callRef`; no entry is empty.
    pub(super) setup_cancelled: HashMap<String, Vec<u32>>,
    /// The initial INVITEs whose turn awaits their setup-CANCEL mark while
    /// their decision runs, by `(callRef, INVITE CSeq)`: the mark wakes it.
    /// Removed when its `SetupCancelWatch` drops, unless a later watch replaced it.
    pub(super) setup_cancel_watches: HashMap<(String, u32), Arc<Notify>>,
}

impl Deref for Inner {
    type Target = Tables;

    fn deref(&self) -> &Tables {
        &self.tables
    }
}

/// Below this many buckets a table is never shrunk: the saving is noise and a
/// small node would rehash on every removal.
const SHRINK_MIN_CAPACITY: usize = 1024;

/// Give a drained table back to the allocator: once it is under a quarter full
/// it is rehashed to twice its length. The factor-of-four gap is the hysteresis
/// that keeps a table oscillating around one size from rehashing on every removal.
pub(super) fn shrink_idle<K: Eq + std::hash::Hash, V>(map: &mut HashMap<K, V>) {
    let cap = map.capacity();
    if cap > SHRINK_MIN_CAPACITY && map.len() < cap / 4 {
        map.shrink_to(map.len() * 2);
    }
}

/// A point between two steps of a write, where a test cuts it.
pub(super) fn step() {
    #[cfg(test)]
    cuts::step();
}

impl Inner {
    /// `call` enters the live map under `keys` and `topology`, stamped
    /// `now_ms`, with no mark an earlier call on its reference left. Returns the
    /// call it replaces, for the caller to drop once the lock is released. The
    /// call itself lands last: a cut entry leaves a call that is not resident.
    pub(super) fn enter(
        &mut self,
        call: &Arc<Call>,
        keys: Vec<String>,
        topology: Option<CallTopology>,
        now_ms: i64,
    ) -> Option<Arc<Call>> {
        let call_ref = call.call_ref.as_str();
        self.state(call_ref);
        step();
        self.reindex(call_ref, keys);
        self.tables.touched.insert(call_ref.to_string(), now_ms);
        step();
        self.tables.topologies.write(call_ref, topology);
        step();
        let replaced = self.tables.calls.insert(call_ref.to_string(), call.clone());
        self.unmark(call_ref);
        step();
        self.keep_lock(call_ref);
        self.close();
        replaced
    }

    /// Put `call`, indexed under `keys`, in place of its resident copy, and
    /// `envelope` beside it. Returns the replaced copy, for the caller to drop
    /// once the lock is released; `None`, nothing written, when none is
    /// resident.
    pub(super) fn replace(
        &mut self,
        call: &Arc<Call>,
        keys: Vec<String>,
        envelope: Envelope,
    ) -> Option<Arc<Call>> {
        let call_ref = call.call_ref.as_str();
        if !self.tables.calls.contains_key(call_ref) {
            return None;
        }
        self.state(call_ref);
        step();
        if let Envelope::Written(topology) = envelope {
            self.tables.topologies.write(call_ref, topology);
            step();
        }
        self.reindex(call_ref, keys);
        let slot = self.tables.calls.get_mut(call_ref);
        let replaced = slot.map(|slot| std::mem::replace(slot, call.clone()));
        step();
        self.close();
        replaced
    }

    /// The call `call_ref` leaves the live map, with every table's entry and
    /// every mark of it. Returns it, for the caller to drop once the lock is
    /// released.
    pub(super) fn leave(&mut self, call_ref: &str) -> Option<Arc<Call>> {
        self.state(call_ref);
        step();
        let was = self.tables.calls.remove(call_ref);
        step();
        self.tables.topologies.write(call_ref, None);
        step();
        self.stated.left = self.tables.indexed.remove(call_ref).unwrap_or_default();
        step();
        self.unindex_left();
        self.tables.touched.remove(call_ref);
        step();
        self.unmark(call_ref);
        step();
        self.retire_lock(call_ref);
        step();
        self.close();
        self.shrink_idle();
        was
    }

    /// No mark names `call_ref`; whether it was a takeover copy.
    fn unmark(&mut self, call_ref: &str) -> bool {
        self.parked.remove(call_ref);
        self.discharging.remove(call_ref);
        self.takeover.remove(call_ref)
    }

    /// Move the stamp of the resident call `call_ref` up to `now_ms`; nothing
    /// for a call that is not resident.
    pub(super) fn touch(&mut self, call_ref: &str, now_ms: i64) {
        if self.tables.calls.contains_key(call_ref) {
            let stamp = self.tables.touched.entry(call_ref.to_string()).or_insert(now_ms);
            *stamp = (*stamp).max(now_ms);
        }
    }

    /// The envelope of `call_ref`, for its counters to move.
    pub(super) fn counters_mut(&mut self, call_ref: &str) -> Option<&mut CallTopology> {
        self.tables.topologies.counters_mut(call_ref)
    }

    /// Open the statement of a write on `call_ref`, the one a panic left open
    /// set aside first.
    fn state(&mut self, call_ref: &str) {
        self.set_aside();
        let ran_uncounted = self.tables.runs_uncounted(call_ref);
        let stated = &mut self.stated;
        stated.call_ref.clear();
        stated.call_ref.push_str(call_ref);
        stated.ran_uncounted = ran_uncounted;
        stated.open = true;
    }

    /// The write stated is whole.
    fn close(&mut self) {
        self.stated.open = false;
        self.tally();
        self.stated.left = Vec::new();
        self.stated.displaced.clear();
    }

    /// Keep what a cut write stated, if one was, for the pass to repair. The
    /// tally is settled now: it is the difference the next write starts from.
    fn set_aside(&mut self) {
        if self.stated.open {
            self.tally();
            self.cut.push(std::mem::take(&mut self.stated));
        }
    }

    /// Account the stated call going from what it ran as the write opened to
    /// what it runs now.
    fn tally(&mut self) {
        match (self.stated.ran_uncounted, self.tables.runs_uncounted(&self.stated.call_ref)) {
            (false, true) => self.tables.uncounted += 1,
            (true, false) => self.tables.uncounted = self.tables.uncounted.saturating_sub(1),
            _ => {}
        }
    }

    /// Point every one of `keys` at the stated call `call_ref` and make them the
    /// keys it owns, dropping any stale ones. Unchanged keys are only re-pointed
    /// where another call took them over.
    fn reindex(&mut self, call_ref: &str, keys: Vec<String>) {
        if self.tables.indexed.get(call_ref) != Some(&keys) {
            let listed = self.tables.indexed.insert(call_ref.to_string(), keys);
            self.stated.left = listed.unwrap_or_default();
            step();
            self.unindex_left();
        }
        let Tables { indexed, sip_index, .. } = &mut self.tables;
        for key in indexed.get(call_ref).into_iter().flatten() {
            if sip_index.get(key).is_some_and(|owner| owner == call_ref) {
                continue;
            }
            let owner = sip_index.insert(key.clone(), call_ref.to_string());
            self.stated.displaced.extend(owner);
            step();
        }
    }

    /// Drop the keys the stated call leaves, leaving any another call now holds.
    fn unindex_left(&mut self) {
        for key in &self.stated.left {
            if self.tables.sip_index.get(key) == Some(&self.stated.call_ref) {
                self.tables.sip_index.remove(key);
                step();
            }
        }
    }

    /// Shrink the per-call maps after a removal (see [`shrink_idle`]); the
    /// membership sets hold pointer-sized buckets and are left as they are.
    fn shrink_idle(&mut self) {
        let Tables { calls, topologies, sip_index, indexed, touched, uncounted: _ } =
            &mut self.tables;
        shrink_idle(calls);
        topologies.shrink_idle();
        shrink_idle(sip_index);
        shrink_idle(indexed);
        shrink_idle(touched);
        shrink_idle(&mut self.locks);
    }
}
