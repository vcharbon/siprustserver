//! `CallState` — the in-memory call map + per-call serialization, holding the
//! replicating [`CallStore`] when replication is wired (ADR-0010).
//!
//! Live calls are held *typed* in `calls`; the store path encodes via
//! [`MsgpackCodec`] only for flush/replication. Routing uses the in-memory
//! `sip_index`; the store's `get_index` is the fallback.

mod backed;
mod backup;
mod call_lock;
#[cfg(test)]
mod call_lock_tests;
mod call_store;
mod census;
pub mod containment;
mod discharging;
pub mod envelope;
mod envelopes;
mod faults;
mod flush;
mod flush_body;
#[cfg(test)]
mod gauges_tests;
mod index;
mod inner;
mod local_release;
mod materialise;
mod measured;
mod memory;
mod own_record;
mod parked;
mod poison;
mod reap;
mod reconcile;
mod replica_index;
mod resident;
mod resident_envelope;
mod scan;
mod setup_cancel;
#[cfg(test)]
mod setup_cancel_tests;
#[cfg(test)]
mod spiral_index_tests;
mod stored_delete;
mod takeover;
#[cfg(test)]
mod test_support;
pub use reap::ReapedBodies;
#[cfg(test)]
mod unwired_tests;

pub(crate) use backed::Backed;
pub use backup::HoldTarget;
pub use call_lock::{TriedGuard, TurnGuard};
pub use call_store::{
    partition_of, role_of, CallStore, PartitionRole, PropagateDirection, PutOpts, StoreError,
};
pub use envelope::{CallTopology, Enveloped};
pub use faults::{StoreFaultPoint, StoreFaults};
pub(crate) use index::resolve_in;
use inner::{shrink_idle, Envelope, Inner};
pub use measured::Measured;
pub(crate) use memory::InMemoryCallStore;
pub(crate) use poison::*;
pub use poison::{LOCKS, LOCK_RECOVERIES};
pub use reconcile::Reconciled;
pub use takeover::TakeoverProbe;

use std::sync::{Arc, Mutex};

use call::{call_index_keys, Call, CallModelState, MsgpackCodec};

use crate::metrics::B2buaMetrics;
use crate::repl::{ReplicatingCallStore, ReplicationPlan};

/// Stored-call TTL handed to the (HA) store; ignored by the in-memory impl.
const CALL_TTL_MS: i64 = 3_600_000;

/// Why a narrow partition read ([`CallState::peek_replica`] /
/// [`CallState::peek_reclaimable`]) returned no call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplicaMiss {
    /// This node plays the other role for the ref: a takeover read of a
    /// primary-role ref, or a reclaim read of a backup-role ref.
    WrongRole,
    /// No body in the partition (never replicated, expired, or no replicating
    /// store wired).
    Absent,
    /// A body is present but does not decode as a `Call`.
    Undecodable,
}

/// Which entry path is inserting a materialised call
/// ([`CallState::materialize_if_absent`]): only a reclaim re-establishes the
/// replica's denormalised backup, since a takeover copy is the backup itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaterialiseOrigin {
    /// An acting-backup takeover copy of a peer's call (`bak:{primary}`).
    Takeover,
    /// This node's own call re-served from `pri:{self}`.
    Reclaim,
}

/// The call store. Clone-cheap (one `Arc`); share across the stack.
#[derive(Clone)]
pub struct CallState {
    inner: Arc<Mutex<Inner>>,
    /// The replicating store, present only on a wired node. It is the one switch
    /// on the store write path: `None` and
    /// [`flush`](CallState::flush)/[`remove`](CallState::remove) touch the store
    /// not at all, whatever topology a call carries (the front proxy stamps a
    /// backup peer on every call whenever two workers are alive, and nothing
    /// reads what an unwired node would write). `Some` and a call with a backup
    /// ([`backup_of`](CallState::backup_of)) rides the write-side policy
    /// ([`ReplicationPlan`]); a call with none takes `PutOpts::default()`. Every
    /// write lands in the store and its change log within the call that makes
    /// it: none is queued, none dropped (ADR-0055 §3).
    repl: Option<Arc<ReplicatingCallStore>>,
    codec: MsgpackCodec,
    self_ordinal: String,
    metrics: B2buaMetrics,
    /// Body TTL (ms) stamped on every replicated flush (ADR-0011 X11). Default
    /// [`CALL_TTL_MS`] (1 h); the replicating runner retunes it to **1.5× the
    /// keepalive interval** so a backup `Element` no longer forward-refreshed by
    /// its primary self-evicts within minutes (the keepalive cadence is the memory
    /// bound, not `max_duration`). A healthy call is re-flushed every keepalive,
    /// well inside the window.
    replicated_ttl_ms: i64,
    /// Time source for the last-touched stamps written at the two entry sites
    /// (create / materialise) — internal so no entry path can forget to stamp
    /// (ADR-0020 X4). `b2bua_core` wires the runtime clock;
    /// the default reads the same paused/tokio time the tests advance.
    clock: sip_clock::Clock,
    /// Acting-backup takeover burst aggregation, keyed by the dead peer
    /// (ADR-0026): a 5000-call failover owes ~3 log lines per peer, never one
    /// per hydrated call. The router's `materialise` and self-release paths
    /// fold into it so a takeover and the shedding that ends it read as ONE
    /// episode.
    takeover_log: Arc<observe::WaveSet>,
}

impl CallState {
    /// An unwired call state: it writes no store until
    /// [`with_replication`](Self::with_replication) wires one.
    pub fn new(self_ordinal: impl Into<String>, metrics: B2buaMetrics) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner::default())),
            repl: None,
            codec: MsgpackCodec::new(),
            self_ordinal: self_ordinal.into(),
            metrics,
            replicated_ttl_ms: CALL_TTL_MS,
            clock: sip_clock::Clock::test_at(0),
            takeover_log: crate::lifecycle::takeover_waves(),
        }
    }

    /// Wire the runtime clock (stamps the last-touched ledger at the
    /// materialisation sites). Builder-style; the default test clock reads the
    /// same paused tokio time the harnesses advance.
    pub fn with_clock(mut self, clock: sip_clock::Clock) -> Self {
        self.clock = clock;
        self
    }

    /// Retune the replicated-body TTL (ADR-0011 X11). The replicating runner sets
    /// this to **1.5× the keepalive interval** so an orphaned backup `Element`
    /// (missed tombstone / primary gone) self-evicts within minutes rather than
    /// the 1 h backstop. Builder-style; the non-replicating path keeps `CALL_TTL_MS`.
    pub fn with_replicated_ttl_ms(mut self, ttl_ms: i64) -> Self {
        if ttl_ms > 0 {
            self.replicated_ttl_ms = ttl_ms;
        }
        self
    }

    /// Opt into replication: open the store write path into `repl`, and route
    /// the flush/remove of any call with a backup through the write-side
    /// policy. Without this call the store is never written.
    pub fn with_replication(mut self, repl: Arc<ReplicatingCallStore>) -> Self {
        self.repl = Some(repl);
        self
    }

    /// The replicating store, when replication is wired.
    pub(crate) fn repl_store(&self) -> Option<&Arc<ReplicatingCallStore>> {
        self.repl.as_ref()
    }

    /// The call map's lock ([`poison::CALL_STORE`]).
    fn locked(&self) -> std::sync::MutexGuard<'_, Inner> {
        poison::locked(&self.inner, poison::CALL_STORE)
    }

    /// Insert a freshly-created call, placed under `topology`, + index it.
    /// Returns its `callRef`.
    pub fn create(&self, call: Call, topology: Option<CallTopology>) -> String {
        let call_ref = call.call_ref.clone();
        let now_ms = self.clock.now_ms();
        let keys = call_index_keys(&call);
        let call = Arc::new(call);
        let mut inner = self.locked();
        let replaced = inner.enter(&call, keys, topology, now_ms);
        self.publish_uncounted(&inner);
        drop(inner);
        drop(replaced);
        call_ref
    }

    /// Refresh the **last-touched stamp** (ADR-0020 X4) — the call reaper's only
    /// liveness input. Called by `router::process` once per dispatched event
    /// that reached the handler (a wedged FIFO never reaches it, so its stamp
    /// freezes — exactly the staleness signal). Monotonic-max, no-op for a
    /// non-resident call (membership mirrors the live map).
    pub fn touch(&self, call_ref: &str, now_ms: i64) {
        self.locked().touch(call_ref, now_ms);
    }

    /// The current last-touched stamp, or `None` for a non-resident call — the
    /// reaper verdict confirm input (ADR-0020 X5): a verdict whose observed
    /// watermark no longer matches is stale and must be discarded.
    pub fn last_touched(&self, call_ref: &str) -> Option<i64> {
        self.locked().touched.get(call_ref).copied()
    }

    /// Whether `call_ref` is resident, read without cloning it.
    pub fn contains(&self, call_ref: &str) -> bool {
        self.locked().calls.contains_key(call_ref)
    }

    /// Sweep input (ADR-0020 X3/X4): every live call whose last-touched stamp is
    /// older than `now_ms - idle_max_ms`, paired with the observed stamp (the
    /// verdict's confirm watermark) — **excluding acting-backup takeover
    /// copies** (self-release owns those, push-based on `CallQuiesced`; the
    /// reaper sweep never selects one). `bak:` Elements are structurally absent
    /// (they live in the replica store, not in `calls`). One pass under the
    /// inner lock.
    pub fn stale_candidates(&self, now_ms: i64, idle_max_ms: i64) -> Vec<(String, i64)> {
        let inner = self.locked();
        inner
            .touched
            .iter()
            .filter(|(call_ref, stamp)| {
                now_ms - **stamp > idle_max_ms && !inner.takeover.contains(call_ref)
            })
            .map(|(call_ref, stamp)| (call_ref.clone(), *stamp))
            .collect()
    }

    /// Snapshot a call (clone) from memory, if present. The copy is made
    /// after the map lock is released.
    pub fn peek(&self, call_ref: &str) -> Option<Call> {
        self.resident(call_ref).map(Arc::unwrap_or_clone)
    }

    /// The resident call `call_ref`, shared with the map: no copy.
    pub fn resident(&self, call_ref: &str) -> Option<Arc<Call>> {
        self.locked().calls.get(call_ref).cloned()
    }

    /// Whether the resident call `call_ref` is the incarnation `incarnation`
    /// (`Call::incarnation`), read without cloning it; `None` when no call is
    /// resident.
    pub fn is_incarnation(&self, call_ref: &str, incarnation: &str) -> Option<bool> {
        self.locked().calls.get(call_ref).map(|c| c.incarnation() == incarnation)
    }

    /// The lifecycle state of the resident call `call_ref`, read without
    /// cloning it.
    pub fn model_state(&self, call_ref: &str) -> Option<CallModelState> {
        self.locked().calls.get(call_ref).map(|c| c.state)
    }

    /// The `bak:{primary}` body of `call_ref` — the acting-backup takeover
    /// source, read without inserting (the router's `materialise` module owns
    /// the decision and the insert). The `call_ref` encodes its original
    /// primary, so `partition_of` resolves the `(Backup, primary)` slot the
    /// puller imported the replica into; a primary-role ref is a
    /// [`ReplicaMiss::WrongRole`] (the backup partition is the only takeover
    /// source). Returns the decoded call with its persisted receive-time
    /// clock-skew offset (`0` when none). No state check: a `Terminated` body
    /// is returned as-is for the caller to refuse.
    pub async fn peek_replica(&self, call_ref: &str) -> Result<(Enveloped, i64), ReplicaMiss> {
        self.read_partition(PartitionRole::Backup, call_ref).await
    }

    /// Replace the in-memory call and refresh its routing index.
    ///
    /// **Version-vector bump rule (ADR-0014):** each authoritative mutation of a
    /// call increments **the local node's own** counter of that call's `(p,b)`
    /// version vector (the envelope's `CallTopology.{gen, bak_gen}`) — the
    /// central, single bump-point. Which counter depends on the role this node plays for the
    /// call (resolved by [`partition_of`]): **Primary** (the ref's encoded
    /// ordinal is ours) bumps `gen` (`p`), **acting-backup** (the ref names a
    /// crashed peer we took over) bumps `bak_gen` (`b`). Each node bumps only
    /// its own counter, so the *other* counter carried on a propagated update
    /// is, by construction, the branch point. A brand-new call enters at
    /// `(1,0)` (placed at INVITE time from the proxy's cookie). The bump is a
    /// no-op for a non-proxied call, placed under no worker pair.
    ///
    /// **Replace-only.** `update` never *inserts*: every live call enters the map
    /// through [`create`](Self::create) / [`materialize_if_absent`](Self::materialize_if_absent),
    /// both of which mark/index/arm as the entry path requires. An update racing a release
    /// (`remove`/`drop_local` evicted the call after this handler checked it out)
    /// must NOT resurrect an unmarked, unwatched, timer-less zombie copy — the
    /// X11 double-serve class. The dropped mutation is safe: the call is gone on
    /// this node by an authoritative teardown, and any later event re-enters via
    /// a fresh hydrate.
    ///
    /// A bump counts a write this node made; a quiet turn
    /// ([`crate::effects::QuietTurn`]) and a meeting with the other owner's
    /// copy go through [`update_quiet`](Self::update_quiet) and move no axis.
    ///
    /// **The state stamp (ADR-0055 §7)** is set here and nowhere else: a write
    /// that changes a compared field of the resident copy
    /// ([`call::helpers::same_state`]) stamps the vector it bumps; a write that
    /// changes only exempt fields leaves the stamp ([`containment`]). It runs
    /// outside the map lock: the caller holds the call's own.
    pub fn update(&self, call: impl Into<Arc<Call>>) {
        let call = call.into();
        if let Some(changed) = self.changes_state(&call) {
            self.update_counted(call, changed);
        }
    }

    /// Whether `call` changes a compared field of its resident copy
    /// ([`call::helpers::same_state`]); `None` when none is resident.
    fn changes_state(&self, call: &Call) -> Option<bool> {
        let resident = self.resident(&call.call_ref)?;
        Some(!call::helpers::same_state(&resident, call))
    }

    /// [`update`](Self::update), with what [`changes_state`](Self::changes_state)
    /// read of `call`.
    fn update_counted(&self, call: Arc<Call>, changed: bool) {
        let keys = call_index_keys(&call);
        let mut inner = self.locked();
        if let Some(t) = inner.counters_mut(&call.call_ref) {
            self.count_write(t, &call.call_ref, changed);
        }
        let replaced = inner.replace(&call, keys, Envelope::Kept);
        self.publish_uncounted(&inner);
        drop(inner);
        drop(replaced);
    }

    /// Replace the in-memory call for a quiet turn or a meeting: the same
    /// replace-only rule as [`update`](Self::update) with no counter moved —
    /// the `(p,b)` the resident copy carries is the last write's, either
    /// owner's, and so is what the next flush publishes.
    pub fn update_quiet(&self, call: impl Into<Arc<Call>>) {
        let call = call.into();
        let keys = call_index_keys(&call);
        let mut inner = self.locked();
        let replaced = inner.replace(&call, keys, Envelope::Kept);
        self.publish_uncounted(&inner);
        drop(inner);
        drop(replaced);
    }

    /// Replace the in-memory call with a record nobody writes, the next write
    /// carrying it: no counter moves ([`update_quiet`](Self::update_quiet))
    /// unless a compared field changed, which [`update`](Self::update) stamps.
    pub fn update_unlogged(&self, call: impl Into<Arc<Call>>) {
        let call = call.into();
        let resident = self.resident(&call.call_ref);
        match resident.is_some_and(|resident| call::helpers::same_state(&resident, &call)) {
            true => self.update_quiet(call),
            false => self.update(call),
        }
    }

    /// Publish the resident calls that run uncounted.
    fn publish_uncounted(&self, inner: &Inner) {
        self.metrics.limiter().set_uncounted_calls(inner.uncounted);
    }

    /// The backup peer for a call from its envelope's `bak`, or `None` when no
    /// replicating store is wired / the call has no topology / `bak` is empty /
    /// the call has no backup for life (ADR-0055 §3). This is the resolver the
    /// write-side policy ([`ReplicationPlan`]) needs: the proxy already signed
    /// the backup into the `w_bak` cookie and the b2bua stamped it onto
    /// `topology.bak` at INVITE time, so the b2bua never recomputes HRW — it
    /// just echoes `w_bak`.
    pub(crate) fn backup_of(&self, call_ref: &str) -> Option<String> {
        let repl = self.repl_store()?;
        let bak = {
            let inner = self.locked();
            let topology = inner.topologies.get(call_ref);
            topology.map(|t| t.bak.clone()).filter(|bak| !bak.is_empty())
        }?;
        (!repl.unbacked(call_ref)).then_some(bak)
    }

    /// Resolve the store target + propagate opts for `call_ref`, on a wired
    /// node only (the callers gate on `repl_store` first). When a backup is
    /// resolvable (non-empty `topology.bak`) this is the write-side policy
    /// ([`ReplicationPlan`]) — Forward when we own the ref, Reverse
    /// (acting-backup) when the ref names a crashed peer. Otherwise it is the
    /// local-only path: `(partition_of, PutOpts::default())`, no peer → the
    /// replicating store makes NO changelog bump.
    fn store_target(&self, call_ref: &str) -> (PartitionRole, String, PutOpts) {
        self.target_backed_by(call_ref, self.backup_of(call_ref))
    }

    /// The store target of `call_ref`, backed by `bak` or by no one.
    fn target_backed_by(
        &self,
        call_ref: &str,
        bak: Option<String>,
    ) -> (PartitionRole, String, PutOpts) {
        match bak {
            Some(bak) => {
                let plan =
                    ReplicationPlan::resolve(&self.self_ordinal, call_ref, &|_| Some(bak.clone()));
                (plan.role, plan.primary.clone(), plan.put_opts())
            }
            None => {
                let (role, primary) = partition_of(&self.self_ordinal, call_ref);
                (role, primary, PutOpts::default())
            }
        }
    }

    /// Drop a call from memory, and from the store when a replication store is
    /// wired (its txns/queue are torn down by the router's turn commit, not
    /// here). The propagated delete states whether the resident copy had
    /// answered the caller (ADR-0031 D3): the last flush, compacted into the
    /// delete, does not carry it. With no
    /// resident copy the store is left alone: the delete would name no call, and
    /// what the store holds for the ref may be another one.
    pub fn remove(&self, call_ref: &str) {
        self.write_the_delete(call_ref);
        self.drop_local(call_ref);
    }

    /// Write the delete of the resident call `guard` holds to the store, when a
    /// replication store is wired, leaving the call resident: a terminal turn
    /// logs its delete before its effects leave (ADR-0055 §3) and evicts the
    /// call after them. The delete states whether the copy had answered the
    /// caller (ADR-0031 D3) and whether the call is being discharged
    /// ([`mark_discharging`](Self::mark_discharging)), and names the call it
    /// removes, so its tombstone buries that call, not a later one born on
    /// the same ref.
    pub fn log_delete(&self, guard: &TurnGuard) {
        self.write_the_delete(guard.call_ref());
    }

    fn write_the_delete(&self, call_ref: &str) {
        let Some(repl) = self.repl.as_ref() else {
            return;
        };
        let (role, primary, mut opts) = self.store_target(call_ref);
        let (keys, answered, incarnation) = {
            let inner = self.locked();
            let Some(call) = inner.calls.get(call_ref) else {
                return;
            };
            opts.discharged = inner.discharging.contains(call_ref);
            let keys = inner.indexed.get(call_ref).cloned().unwrap_or_default();
            (keys, call::helpers::caller_answered(call), call.incarnation().to_string())
        };
        opts.incarnation = Some(incarnation);
        let _ = repl.write_delete(role, &primary, call_ref, &keys, answered, &opts);
    }

    /// **Active-reclaim reactive read-path** (ADR-0011 X11): decode a single
    /// reclaimable call from this node's `pri:{self}` partition — the flip-race
    /// straggler an acting-backup reverse-flushed *after* the bulk sweep, or the
    /// call an in-dialog request reaches before the sweep does. A backup-role
    /// ref is a [`ReplicaMiss::WrongRole`].
    ///
    /// An expired body reads as absent: it is a genuinely-dead own call (its
    /// active-replica TTL = `reboot_budget` elapsed without a refresh), so it is
    /// NOT re-served; the periodic reap evicts it. The reverse-flush reconcile
    /// path wants the opposite (see [`peek_reclaimable_raw`]).
    /// Returns the decoded call plus its persisted clock-skew offset (`0` when
    /// none) so the reclaim re-anchors its instants before re-arming its timers
    /// (ADR-0055 §9).
    ///
    /// [`peek_reclaimable_raw`]: Self::peek_reclaimable_raw
    pub async fn peek_reclaimable(&self, call_ref: &str) -> Result<(Enveloped, i64), ReplicaMiss> {
        self.read_partition(PartitionRole::Primary, call_ref).await
    }

    /// The skew offset held beside `call_ref`'s body (ADR-0055 §9), else `0`.
    pub fn held_skew_offset_ms(&self, call_ref: &str) -> i64 {
        self.repl_store().and_then(|r| r.skew_offset_ms(call_ref)).unwrap_or(0)
    }

    /// Decode a replica body this node did not store (a reverse flush the
    /// `(p,b)` gate refused), so the router can read the call it carries.
    pub fn decode_body(&self, body: &[u8]) -> Option<Enveloped> {
        crate::repl::decode_peer_body(&self.codec, &self.metrics, body)
    }

    /// Like [`peek_reclaimable`](Self::peek_reclaimable) but it reads an expired
    /// body too: a reverse-flushed *terminal* the live primary is about to meet
    /// is met whatever its TTL, so the reconcile writes its CDR.
    /// Used by the reverse-flush reconcile to classify the body; a non-terminal one
    /// is then materialised through the TTL-gated read. Returns the decoded call
    /// plus its persisted receive-time clock-skew offset (`0` when none).
    pub async fn peek_reclaimable_raw(&self, call_ref: &str) -> Option<(Enveloped, i64)> {
        let repl = self.repl_store()?;
        let (role, primary) = partition_of(&self.self_ordinal, call_ref);
        if role != PartitionRole::Primary {
            return None;
        }
        let (body, skew) = repl.body_and_skew(role, &primary, call_ref, true)?;
        Some((envelope::decode(&self.codec, &body).ok()?, skew))
    }

    /// The one narrow partition read behind [`peek_replica`](Self::peek_replica)
    /// and [`peek_reclaimable`](Self::peek_reclaimable): the TTL-gated body
    /// of `call_ref`, with the clock offset of that same write, in the partition
    /// this node holds for it, which must be `required`. Every miss is typed so
    /// the router can tell a ref this node plays the other role for from a body
    /// that is gone or unreadable.
    async fn read_partition(
        &self,
        required: PartitionRole,
        call_ref: &str,
    ) -> Result<(Enveloped, i64), ReplicaMiss> {
        let repl = self.repl_store().ok_or(ReplicaMiss::Absent)?;
        let (role, primary) = partition_of(&self.self_ordinal, call_ref);
        if role != required {
            return Err(ReplicaMiss::WrongRole);
        }
        let (body, skew) =
            repl.body_and_skew(role, &primary, call_ref, false).ok_or(ReplicaMiss::Absent)?;
        let copy = envelope::decode(&self.codec, &body).map_err(|_| ReplicaMiss::Undecodable)?;
        Ok((copy, skew))
    }

    /// Encode + write the call to the store (replication path), its change-log
    /// entry moved before this returns.
    ///
    /// A no-op, allocation-free, when no replicating store is wired. Otherwise,
    /// when the call has a backup, the put rides the write-side policy
    /// (`call_gen` = the envelope's `gen`, peer = the backup, direction
    /// Forward/Reverse) and the replicating store moves its changelog entry for
    /// that peer; with no backup it is the `PutOpts::default()` (no
    /// propagation) path.
    pub fn flush(&self, call: &Call) {
        self.flush_with_ttl(call, self.replicated_ttl_ms);
    }

    /// Like [`flush`](Self::flush) but stamps an explicit body TTL. The
    /// **deferred-terminal** flush (ADR-0055 §5) uses a SHORT grace here (not the 1 h active
    /// backstop): a `Terminating`/`Terminated` `bak:` Element a backup deferred is
    /// the backup-durable-fallback's alive-timer — if the primary never reconciles
    /// it (and forward-deletes it) within the grace, the reap discharges it. Active
    /// replicas keep the long backstop (refreshed every keepalive), so a held call's
    /// replica never expires mid-call.
    pub fn flush_with_ttl(&self, call: &Call, ttl_ms: i64) {
        // The authoritative envelope is the store's (bumped by `update`).
        let stored = self.topology(&call.call_ref);
        let _ = self.flush_at(call, ttl_ms, None, stored, None);
    }

    pub fn active_count(&self) -> usize {
        self.locked().calls.len()
    }

    /// The number of last-touched ledger entries. Mirrors `calls` by
    /// construction; a residue after teardown is a stamp leak (the harness
    /// `assert_fully_reaped` 4th invariant — ADR-0020).
    pub fn touched_count(&self) -> usize {
        self.locked().touched.len()
    }

    /// Every per-call index still holding an entry, by name, with its size
    /// (`uncounted` its count of calls): empty once every call is reaped.
    pub fn residue(&self) -> Vec<(&'static str, usize)> {
        let i = self.locked();
        [
            ("calls", i.calls.len()),
            ("topologies", i.topologies.len()),
            ("backed", i.topologies.listed()),
            ("sip_index", i.sip_index.len()),
            ("indexed", i.indexed.len()),
            ("locks", i.locks.len()),
            ("takeover", i.takeover.len()),
            ("parked", i.parked.len()),
            ("discharging", i.discharging.len()),
            ("touched", i.touched.len()),
            ("setup_cancelled", i.setup_cancelled.len()),
            ("setup_cancel_watches", i.setup_cancel_watches.len()),
            ("uncounted", usize::try_from(i.uncounted).unwrap_or(usize::MAX)),
        ]
        .into_iter()
        .filter(|(_, n)| *n > 0)
        .collect()
    }

    /// Push the store's map lengths into the memory-attribution gauges, and
    /// the census of the calls they count (`census`). `calls.len()` is the
    /// TRUE live call-map size — compare to `b2bua_active_calls` (creations -
    /// removals): a divergence is a store-side leak the counter pair can't
    /// see. The sibling maps (`sip_index`, `indexed`, `locks`, `takeover`)
    /// should track `calls`; one that grows while it stays flat names the
    /// leaking map. Sampled periodically by the runner. The lock covers the
    /// lengths and one `Arc` per call; the census walks them after it.
    pub fn sample_store_gauges(&self) {
        let (lengths, calls) = {
            let inner = self.locked();
            let lengths = [
                inner.calls.len(),
                inner.sip_index.len(),
                inner.indexed.len(),
                inner.locks.len(),
                inner.takeover.len(),
                inner.touched.len(),
            ]
            .map(|n| n as u64);
            (lengths, inner.calls.values().cloned().collect::<Vec<Arc<Call>>>())
        };
        let [calls_len, sip_index, indexed, locks, takeover, touched] = lengths;
        self.metrics.set_store_gauges(calls_len, sip_index, indexed, locks, takeover, touched);
        census::publish(&self.metrics, &calls);
    }
}
