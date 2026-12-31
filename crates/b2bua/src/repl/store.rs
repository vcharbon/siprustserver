//! [`ReplicatingCallStore`] — the HA [`CallStore`] (ADR-0011 X3/X8). It wraps an
//! [`InMemoryCallStore`] for body/index storage, owns the [`Changelog`], honours
//! the HA params the in-memory impl no-ops (`peer`/`direction`/`call_gen`/`ttl`),
//! and **atomically bumps the changelog** on every mutation.
//!
//! ## peer / direction → changelog / partition
//! The mutation's target peer comes from `opts.peer` (the node that will pull);
//! `opts.direction` picks the partition tag carried on the frame:
//! - [`Forward`](PropagateDirection::Forward) → [`Partition::Bak`]: this node is
//!   the primary, the peer backs it up.
//! - [`Reverse`](PropagateDirection::Reverse) → [`Partition::Pri`]: this node is
//!   the acting-backup, the peer is the reclaiming primary.
//!
//! `opts.peer == None` is the non-HA path: store the body, make **no** bump.
//!
//! ## TTL
//! Bodies carry an absolute `expiry_at_ms`. An expired body reads as absent to
//! every read and is evicted only by [`reap`](ReplicatingCallStore::reap),
//! which hands back what it evicted so its caller can settle what an expired
//! body still owes (a deferred terminal's limiter release) — no background
//! task, no `DelayQueue` aliasing (CLAUDE.md timer hazard).

use std::collections::HashMap;
use std::ops::Range;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;

use repl_net::frame::Partition;
use sip_clock::Clock;

use super::changelog::{BodySource, Changelog, RefMeta};
use super::discharged::DischargedIdentities;
use super::resurrection::ResurrectionTombstones;
use crate::store::{
    locked, CallStore, InMemoryCallStore, PartitionRole, PropagateDirection, PutOpts, StoreError,
    DISPLACED_BODIES, REPLICA_METADATA, REPLICA_REFUSALS, RESURRECTION_TOMBSTONES,
};
use refusals::{RefusedReplicas, Unbacked};

/// Backstop body-TTL (ms) applied to a replicated call stored with a non-positive
/// `ttl_ms`. It bounds a ghost — a replica whose `delete` was missed during a
/// disconnect and can no longer be re-delivered (the peer log was dropped, or a
/// `ResetToBootstrap` was itself lost) — to at most this lifetime, instead of
/// lingering forever. Must comfortably exceed the live dialog-refresh cadence so
/// a healthy call is refreshed (re-`put`) before the backstop bites. One hour.
pub const DEFAULT_REPLICATED_TTL_MS: i64 = 3_600_000;

/// Per-callRef side metadata kept in lockstep with the body so the drain can
/// fill a `Frame::Data` without touching the typed call map. Keyed by callRef
/// alone and rewritten by every local writer, so a `put_call` replaces only
/// the fields the write carries and carries over every other one (`backup`,
/// `authority_answered`): each of those is written by its own writer and would
/// otherwise be cleared by the next write of another. A write
/// of another call incarnation carries nothing over: those facts were about
/// the call it replaces.
#[derive(Clone, Debug)]
struct CallMeta {
    meta: RefMeta,
    /// Where the body lives in the backing keyspace (so `reap` can delete it).
    role: PartitionRole,
    primary: String,
    /// The call's **backup** ordinal (`topology.bak`), captured from the forward
    /// flush (`direction == Forward` ⇒ `opts.peer` IS the backup). Lets the
    /// **Backup**-flow bootstrap scan `pri:{self}` filtered to a given backup
    /// (ADR-0014 Option B). `None` for replicas we hold for others (`bak:` side).
    backup: Option<String>,
    /// Absolute body-expiry deadline; `None` when `ttl_ms <= 0`.
    expiry_at_ms: Option<i64>,
    /// Whether a forward flush has ever shown this Element an ANSWERED call —
    /// the authority's own view of it, taken or refused. Set by the forward
    /// apply path alone; every other write (an acting backup's own mutation
    /// among them) carries it over, so it keeps naming what the AUTHORITY
    /// published and not what this node did afterwards. Monotone, like the fact
    /// it records: an answered call never un-answers. The `Delete` guard reads
    /// it, beside the answer a `Delete` itself states — an authority that never
    /// published the answer is ending a call it does not know happened (ADR-0031
    /// D3).
    authority_answered: bool,
}

/// A [`CallStore`] that replicates mutations through an in-memory backing store
/// + a per-peer compacted [`Changelog`]. Clone-cheap (Arcs); share the handle.
#[derive(Clone)]
pub struct ReplicatingCallStore {
    inner: Arc<InMemoryCallStore>,
    changelog: Changelog,
    clock: Clock,
    /// `callRef → CallMeta`, updated atomically with the body.
    meta: Arc<Mutex<HashMap<String, CallMeta>>>,
    /// Entries of `meta` whose role is [`PartitionRole::Backup`]. Changed only
    /// under the `meta` lock, in the same step as the entry, so it never
    /// drifts from a scan of `meta`.
    backups: Arc<AtomicU64>,
    /// The replicas this node refused as a backup, and its own calls with no
    /// backup (ADR-0055 §3).
    refusals: Arc<Mutex<Refusals>>,
    /// The apply-side resurrection guard: a `Put` of a call deleted inside the
    /// tombstone window is ignored, so a late reverse-flush cannot re-create a
    /// just-discharged call (delete-wins, extended from the replica to the apply
    /// path). Pruned in [`reap`](Self::reap).
    tombstones: Arc<Mutex<ResurrectionTombstones>>,
    /// Backup bodies of calls a write of another call on their ref replaced,
    /// the latest write of each by incarnation: nobody settled them, so
    /// [`take_displaced`](Self::take_displaced) hands them to the replica reap.
    displaced: Arc<Mutex<HashMap<String, Arc<[u8]>>>>,
    /// The identities of the calls a peer discharged, refused to new INVITEs
    /// for [`DISCHARGED_WINDOW`](crate::repl::DISCHARGED_WINDOW) (ADR-0057 §6).
    discharged: DischargedIdentities,
    /// Backstop TTL applied when a call is stored with `ttl_ms <= 0`
    /// ([`DEFAULT_REPLICATED_TTL_MS`] by default; tests inject a short value).
    default_ttl_ms: i64,
}

impl ReplicatingCallStore {
    /// Build over a fresh in-memory backing store under incarnation `gen`.
    pub fn new(gen: u64, clock: Clock) -> Self {
        Self::with_changelog(Changelog::new(gen, clock.clone()), clock)
    }

    /// Build over a caller-supplied [`Changelog`] (tests inject short TTLs).
    pub fn with_changelog(changelog: Changelog, clock: Clock) -> Self {
        Self {
            inner: Arc::new(InMemoryCallStore::new()),
            changelog,
            clock,
            meta: Arc::new(Mutex::new(HashMap::new())),
            backups: Arc::new(AtomicU64::new(0)),
            refusals: Arc::default(),
            tombstones: Arc::new(Mutex::new(ResurrectionTombstones::default())),
            displaced: Arc::new(Mutex::new(HashMap::new())),
            discharged: DischargedIdentities::default(),
            default_ttl_ms: DEFAULT_REPLICATED_TTL_MS,
        }
    }

    /// The identities of the calls a peer discharged, which this node
    /// refuses to new INVITEs (ADR-0057 §6): recorded as the discharge's
    /// delete applies, read at router ingress.
    pub fn discharged(&self) -> &DischargedIdentities {
        &self.discharged
    }

    /// `(bodies, indexes, meta, tombstones)` map lengths — leak-localisation
    /// gauges. `indexes` outgrowing `bodies` is a stranded-`idx:*` leak (put_call
    /// is insert-only); `tombstones` outgrowing the 300 s delete window is a
    /// resurrection-guard prune gap.
    pub fn map_lens(&self) -> (usize, usize, usize, usize) {
        let (bodies, indexes) = self.inner.lens();
        let meta = locked(&self.meta, REPLICA_METADATA).len();
        let tomb = locked(&self.tombstones, RESURRECTION_TOMBSTONES).len();
        (bodies, indexes, meta, tomb)
    }

    /// Override the backstop TTL applied to calls stored with `ttl_ms <= 0`
    /// (tests inject a short value to exercise the missed-delete self-eviction).
    pub fn with_default_ttl_ms(mut self, default_ttl_ms: i64) -> Self {
        self.default_ttl_ms = default_ttl_ms;
        self
    }

    /// The absolute body-expiry for a call stored with `ttl_ms`, applying the
    /// backstop when `ttl_ms <= 0`. `None` only if the backstop is also disabled.
    fn expiry_for(&self, now: i64, ttl_ms: i64) -> Option<i64> {
        let effective = if ttl_ms > 0 { ttl_ms } else { self.default_ttl_ms };
        if effective > 0 {
            Some(now + effective)
        } else {
            None
        }
    }

    /// The owned changelog (the server loop subscribes/drains through this).
    pub fn changelog(&self) -> &Changelog {
        &self.changelog
    }

    /// The full `(p,b)` version vector stored for a callRef, or `None` if absent
    /// / expired. The puller reads this to drive the ADR-0014 asymmetric apply
    /// rule (a reverse-flush applies iff `p_in == p_cur && b_in > b_cur`; a
    /// forward update applies always; deletes apply unconditionally) and as the
    /// presence probe on the Delete path. The `(role, primary)` args are accepted
    /// for a uniform seam with the other store methods; the per-ref metadata is
    /// keyed by callRef alone, so they are not needed to look the version up.
    pub fn current_cv(
        &self,
        _role: PartitionRole,
        _primary: &str,
        call_ref: &str,
    ) -> Option<(i64, i64)> {
        if self.is_expired(call_ref) {
            return None;
        }
        locked(&self.meta, REPLICA_METADATA)
            .get(call_ref)
            .map(|m| (m.meta.call_gen, m.meta.call_bgen))
    }

    /// Whether this node wrote the body held for `call_ref` and no peer's
    /// write has been applied over it since: the body's skew offset is `None`
    /// exactly then ([`RefMeta::skew_offset_ms`]). `false` for a ref absent
    /// or expired.
    pub fn written_here(&self, call_ref: &str) -> bool {
        if self.is_expired(call_ref) {
            return false;
        }
        locked(&self.meta, REPLICA_METADATA)
            .get(call_ref)
            .is_some_and(|m| m.meta.skew_offset_ms.is_none())
    }

    /// This node's clock minus the clock the instants of the body held for a
    /// callRef were written on ([`RefMeta::skew_offset_ms`]), or `None` when
    /// the ref is absent or its body was written here. The router's
    /// materialisation reads it to move the call's instants into this node's
    /// frame. Pure read (one brief lock).
    pub fn skew_offset_ms(&self, call_ref: &str) -> Option<i64> {
        locked(&self.meta, REPLICA_METADATA).get(call_ref).and_then(|m| m.meta.skew_offset_ms)
    }

    /// Snapshot the LIVE callRef KEYS stored in `(role, primary)` under a BRIEF
    /// lock (ADR-0011 X4). Bootstrap uses this to copy the `bak:{primary}`
    /// keyset, drop the lock, then read each body lazily per batch — so a
    /// slow/crashing puller never holds the call-map lock across the socket.
    ///
    /// Expired-but-not-yet-reaped refs are filtered out (the body would read
    /// `None` anyway). Pure read; no body touched.
    pub fn scan_call_refs(&self, role: PartitionRole, primary: &str) -> Vec<String> {
        let now = self.clock.now_ms();
        let meta = locked(&self.meta, REPLICA_METADATA);
        meta.iter()
            .filter(|(_, m)| m.role == role && m.primary == primary)
            .filter(|(_, m)| !matches!(m.expiry_at_ms, Some(e) if now >= e))
            .map(|(k, _)| k.clone())
            .collect()
    }

    /// The primary of every `role` partition holding a live callRef, each
    /// once, read as [`scan_call_refs`](Self::scan_call_refs) reads the refs.
    pub fn scan_primaries(&self, role: PartitionRole) -> Vec<String> {
        let now = self.clock.now_ms();
        let meta = locked(&self.meta, REPLICA_METADATA);
        let primaries: std::collections::BTreeSet<&str> = meta
            .values()
            .filter(|m| m.role == role)
            .filter(|m| !matches!(m.expiry_at_ms, Some(e) if now >= e))
            .map(|m| m.primary.as_str())
            .collect();
        primaries.into_iter().map(str::to_string).collect()
    }

    /// Read a body whatever its TTL. [`get_call`](Self::get_call) reads an
    /// expired body as absent. Pure read of the backing store; no meta change.
    pub async fn peek_body_raw(
        &self,
        role: PartitionRole,
        primary: &str,
        call_ref: &str,
    ) -> Option<Arc<[u8]>> {
        self.inner.get_call(role, primary, call_ref).await.ok().flatten()
    }

    /// Body and metadata under the metadata lock, the lock every write holds,
    /// so the two are of one write. An expired body reads as absent.
    pub(crate) fn entry(
        &self,
        role: PartitionRole,
        primary: &str,
        call_ref: &str,
    ) -> Option<(Arc<[u8]>, RefMeta)> {
        let now = self.clock.now_ms();
        self.read_entry(role, primary, call_ref, Some(now), RefMeta::clone)
    }

    /// The body held for `call_ref` with the offset it is stored under
    /// ([`RefMeta::skew_offset_ms`], `0` when none), both of one write. An
    /// expired body reads as absent, but to a reader of `any_age`.
    pub(crate) fn body_and_skew(
        &self,
        role: PartitionRole,
        primary: &str,
        call_ref: &str,
        any_age: bool,
    ) -> Option<(Arc<[u8]>, i64)> {
        let now = (!any_age).then(|| self.clock.now_ms());
        let skew = |m: &RefMeta| m.skew_offset_ms.unwrap_or(0);
        self.read_entry(role, primary, call_ref, now, skew)
    }

    /// The body held for `call_ref` and what `read` takes of its metadata,
    /// under the lock every write holds; `None` when it expired by `now`.
    fn read_entry<T>(
        &self,
        role: PartitionRole,
        primary: &str,
        call_ref: &str,
        now: Option<i64>,
        read: impl FnOnce(&RefMeta) -> T,
    ) -> Option<(Arc<[u8]>, T)> {
        let meta = locked(&self.meta, REPLICA_METADATA);
        let m = meta.get(call_ref)?;
        if m.expiry_at_ms.zip(now).is_some_and(|(expiry, now)| now >= expiry) {
            return None;
        }
        Some((self.inner.body(role, primary, call_ref)?, read(&m.meta)))
    }

    /// Re-establish the denormalised `CallMeta.backup` for a `pri:{self}` call
    /// from the authoritative `topology.bak` (ADR-0014). `backup` is normally
    /// captured on the Forward flush, but the **reboot-reclaim** hydration path
    /// imports the body through the peerless `PutOpts::default()`, leaving it
    /// `None` — which makes the call invisible to the **Backup**-flow bootstrap
    /// scan ([`scan_refs_backed_by`](BodySource::scan_refs_backed_by)) until the
    /// next keepalive re-flush. The reclaim materialisation calls this the moment
    /// it re-serves the call, closing that un-backed-up window. No-op if we hold
    /// no meta entry for the ref yet. Pure metadata; no body / changelog touched.
    pub fn reestablish_backup(&self, call_ref: &str, backup: &str) {
        if let Some(m) = locked(&self.meta, REPLICA_METADATA).get_mut(call_ref) {
            m.backup = Some(backup.to_string());
        }
    }

    /// `(total, backup)` replica-metadata entry counts for the
    /// memory-attribution gauges: every callRef this node holds a replica body
    /// for, and the subset living in a **backup** partition (the resident backup
    /// bodies this node holds for its peers; a backup self-releases its *live*
    /// takeover copy on transaction completion but keeps the replica until its
    /// primary deletes it, ADR-0014). A `backup` count that climbs unbounded
    /// across failovers means deletes are not propagating / the reaper is behind.
    /// One brief lock; no body touched. Includes expired-but-not-yet-reaped
    /// entries — the reaper, not the gauge, prunes.
    pub fn meta_counts(&self) -> (u64, u64) {
        let total = locked(&self.meta, REPLICA_METADATA).len() as u64;
        (total, self.backup_held())
    }

    /// Backup replica bodies this node holds for its peers, exact, expired
    /// ones included until evicted. The puller reads it against the backup
    /// ceiling (ADR-0037).
    pub fn backup_held(&self) -> u64 {
        self.backups.load(Ordering::Relaxed)
    }

    /// Whether a `Put` of `incarnation` of `call_ref` would resurrect a call
    /// deleted or replaced inside the tombstone window, so
    /// [`put_call`](CallStore::put_call) would ignore it.
    pub fn buries(&self, call_ref: &str, incarnation: Option<&str>) -> bool {
        let now = self.clock.now_ms();
        locked(&self.tombstones, RESURRECTION_TOMBSTONES)
            .burial(call_ref, incarnation, now)
            .is_some()
    }

    /// The incarnation of every call of `primary` a delete removed here within
    /// the last `within`, and before `before_ms` when given, from the
    /// resurrection tombstones: the calls that ended inside the window, whether
    /// their release left or not. The window never reaches past a tombstone's
    /// [`RESURRECTION_TOMBSTONE_MS`](super::RESURRECTION_TOMBSTONE_MS), whatever
    /// `within`.
    pub fn deleted_within(
        &self,
        primary: &str,
        within: Duration,
        before_ms: Option<i64>,
    ) -> Vec<String> {
        let (span, now_ms) = self.removed_within(within, before_ms);
        locked(&self.tombstones, RESURRECTION_TOMBSTONES).deleted_in(primary, span, now_ms)
    }

    /// Whether [`deleted_within`](Self::deleted_within) names any call, with
    /// no `before_ms`.
    pub fn buries_deleted_within(&self, primary: &str, within: Duration) -> bool {
        let (span, now_ms) = self.removed_within(within, None);
        locked(&self.tombstones, RESURRECTION_TOMBSTONES).buries_deleted_in(primary, span, now_ms)
    }

    /// The instants of a removal within the last `within` and before
    /// `before_ms`, and now.
    fn removed_within(&self, within: Duration, before_ms: Option<i64>) -> (Range<i64>, i64) {
        let now_ms = self.clock.now_ms();
        let within_ms = i64::try_from(within.as_millis()).unwrap_or(i64::MAX);
        (now_ms.saturating_sub(within_ms)..before_ms.unwrap_or(i64::MAX), now_ms)
    }

    /// Now, on the clock the resurrection tombstones are stamped with.
    pub fn now_ms(&self) -> i64 {
        self.clock.now_ms()
    }

    /// Take the backup bodies of calls another call on their ref replaced
    /// here, each call's latest once: a deferred terminal among them is owed a
    /// settlement nobody else will make (the authority moved on to the new
    /// call without a delete this node saw), so the replica reap settles it as
    /// it settles an expired one. Calls written again after the take are
    /// handed again.
    pub fn take_displaced(&self) -> Vec<Arc<[u8]>> {
        locked(&self.displaced, DISPLACED_BODIES).drain().map(|(_, body)| body).collect()
    }

    /// The call incarnation of the body stored for a callRef, or `None` when
    /// absent / expired or stored by a write that named none.
    pub fn incarnation(&self, call_ref: &str) -> Option<String> {
        if self.is_expired(call_ref) {
            return None;
        }
        locked(&self.meta, REPLICA_METADATA).get(call_ref).and_then(|m| m.meta.incarnation.clone())
    }

    /// The index keys stored with the body held for a callRef; empty when
    /// absent.
    pub fn held_indexes(&self, call_ref: &str) -> Vec<String> {
        locked(&self.meta, REPLICA_METADATA)
            .get(call_ref)
            .map(|m| m.meta.indexes.clone())
            .unwrap_or_default()
    }

    /// Account one `meta` entry leaving role `old` for role `new` (`None` =
    /// absent). Called under the `meta` lock.
    fn account_role(&self, old: Option<PartitionRole>, new: Option<PartitionRole>) {
        let was = old == Some(PartitionRole::Backup);
        let is = new == Some(PartitionRole::Backup);
        if is && !was {
            self.backups.fetch_add(1, Ordering::Relaxed);
        } else if was && !is {
            self.backups.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// Map propagate direction → the partition tag the frame carries.
    fn partition_for(direction: Option<PropagateDirection>) -> Partition {
        match direction {
            // Acting-backup pushing reclaim data back to the primary.
            Some(PropagateDirection::Reverse) => Partition::Pri,
            // Primary → backup (the default).
            _ => Partition::Bak,
        }
    }

    /// Record that a forward flush has shown this Element the authority's own
    /// ANSWERED view of the call. Latches: the answer is durable on the body, so
    /// once the authority has published it, it has it. No-op for a ref we hold no
    /// meta for.
    pub fn note_authority_answer(&self, call_ref: &str) {
        if let Some(m) = locked(&self.meta, REPLICA_METADATA).get_mut(call_ref) {
            m.authority_answered = true;
        }
    }

    /// Has the authority ever published an answered view of `call_ref`
    /// ([`note_authority_answer`])? `false` for an Element no forward flush has
    /// carried an answer to — including one no forward flush has reached at all.
    /// The `Delete` guard protects exactly that case: a call answered on this
    /// Element by somebody else (ADR-0031 D3).
    ///
    /// [`note_authority_answer`]: Self::note_authority_answer
    pub fn authority_answered(&self, call_ref: &str) -> bool {
        locked(&self.meta, REPLICA_METADATA).get(call_ref).is_some_and(|m| m.authority_answered)
    }

    /// Is this call's body past its TTL? An expired body reads as absent until
    /// [`reap`](Self::reap) evicts it. Pure read.
    fn is_expired(&self, call_ref: &str) -> bool {
        let now = self.clock.now_ms();
        let meta = locked(&self.meta, REPLICA_METADATA);
        matches!(meta.get(call_ref), Some(m) if matches!(m.expiry_at_ms, Some(e) if now >= e))
    }

    /// The refs whose body is expired at `now_ms`.
    fn expired_snapshot(&self, now_ms: i64) -> Vec<String> {
        locked(&self.meta, REPLICA_METADATA)
            .iter()
            .filter(|(_, m)| matches!(m.expiry_at_ms, Some(e) if now_ms >= e))
            .map(|(k, _)| k.clone())
            .collect()
    }

    /// Evict each snapshotted ref whose body is **still** expired at `now_ms`,
    /// with every index key it owns (all per-call state released), and return
    /// the evicted bodies. The check, the metadata removal and the body removal
    /// are one step under the metadata lock, the lock every write holds, so a
    /// refresh that landed after the snapshot keeps its body and is not handed
    /// back.
    fn evict_snapshot(&self, expired: Vec<String>, now_ms: i64) -> Vec<Arc<[u8]>> {
        let mut evicted = Vec::with_capacity(expired.len());
        for call_ref in &expired {
            let mut meta = locked(&self.meta, REPLICA_METADATA);
            let still_expired = meta
                .get(call_ref)
                .is_some_and(|m| matches!(m.expiry_at_ms, Some(e) if now_ms >= e));
            if !still_expired {
                continue;
            }
            let Some(gone) = meta.remove(call_ref) else { continue };
            self.account_role(Some(gone.role), None);
            if let Some(body) =
                self.inner.remove_body(gone.role, &gone.primary, call_ref, &gone.meta.indexes)
            {
                evicted.push(body);
            }
        }
        evicted
    }

    /// Reap changelog tombstones/idle peers, prune stale resurrection
    /// tombstones and replica refusals, then evict every expired body and
    /// return the evicted bodies. The one eviction site of an expired body: a read never
    /// evicts, so an expired body that still owes something (a deferred
    /// terminal's limiter release) reaches the caller exactly once. The upkeep
    /// runs first, so nothing runs between the eviction and the return. Call
    /// after advancing the clock.
    #[must_use = "an evicted body may owe a release the caller must settle"]
    pub async fn reap(&self, now_ms: i64) -> Vec<Arc<[u8]>> {
        locked(&self.tombstones, RESURRECTION_TOMBSTONES).prune(now_ms);
        locked(&self.refusals, REPLICA_REFUSALS).replicas.reap(now_ms);
        self.changelog.reap(now_ms);
        let expired = self.expired_snapshot(now_ms);
        self.evict_snapshot(expired, now_ms)
    }
}

#[async_trait]
impl CallStore for ReplicatingCallStore {
    async fn get_call(
        &self,
        role: PartitionRole,
        primary: &str,
        call_ref: &str,
    ) -> Result<Option<Arc<[u8]>>, StoreError> {
        if self.is_expired(call_ref) {
            return Ok(None);
        }
        self.inner.get_call(role, primary, call_ref).await
    }

    async fn put_call(
        &self,
        role: PartitionRole,
        primary: &str,
        call_ref: &str,
        body: Vec<u8>,
        indexes: &[String],
        ttl_ms: i64,
        call_gen: i64,
        call_bgen: i64,
        opts: &PutOpts,
    ) -> Result<(), StoreError> {
        self.write_put(role, primary, call_ref, body, indexes, ttl_ms, call_gen, call_bgen, opts)
    }

    async fn delete_call(
        &self,
        role: PartitionRole,
        primary: &str,
        call_ref: &str,
        indexes: &[String],
        answered: bool,
        opts: &PutOpts,
    ) -> Result<(), StoreError> {
        self.write_delete(role, primary, call_ref, indexes, answered, opts)
    }

    /// An index entry of an expired body reads as absent, like the body.
    async fn get_index(&self, index_key: &str) -> Result<Option<String>, StoreError> {
        let call_ref = self.inner.get_index(index_key).await?;
        Ok(call_ref.filter(|call_ref| !self.is_expired(call_ref)))
    }
}

/// The changelog drains bodies through this store. Reads live bodies + per-ref
/// metadata; an expired body reads as absent.
#[async_trait]
impl BodySource for ReplicatingCallStore {
    async fn read_body(
        &self,
        role: PartitionRole,
        primary: &str,
        call_ref: &str,
    ) -> Option<Arc<[u8]>> {
        self.get_call(role, primary, call_ref).await.ok().flatten()
    }

    fn read_meta(&self, call_ref: &str) -> Option<RefMeta> {
        locked(&self.meta, REPLICA_METADATA).get(call_ref).map(|m| m.meta.clone())
    }

    async fn read_entry(
        &self,
        role: PartitionRole,
        primary: &str,
        call_ref: &str,
    ) -> Option<(Arc<[u8]>, RefMeta)> {
        self.entry(role, primary, call_ref)
    }

    fn scan_refs(&self, role: PartitionRole, primary: &str) -> Vec<String> {
        self.scan_call_refs(role, primary)
    }

    fn backup_refused(&self, backup: &str, call_ref: &str, incarnation: Option<&str>) {
        ReplicatingCallStore::backup_refused(self, backup, call_ref, incarnation);
    }

    fn abandon_backup(&self, backup: &str, call_ref: &str) {
        ReplicatingCallStore::abandon_backup(self, backup, call_ref);
    }

    /// Live `pri:{primary}` refs whose captured `backup == backup` — the
    /// **Backup**-flow bootstrap snapshot (ADR-0014 Option B). Expired-but-not-
    /// yet-reaped refs are filtered out (the body would read `None` anyway).
    fn scan_refs_backed_by(&self, primary: &str, backup: &str) -> Vec<String> {
        let now = self.clock.now_ms();
        let meta = locked(&self.meta, REPLICA_METADATA);
        meta.iter()
            .filter(|(_, m)| m.role == PartitionRole::Primary && m.primary == primary)
            .filter(|(_, m)| m.backup.as_deref() == Some(backup))
            .filter(|(_, m)| !matches!(m.expiry_at_ms, Some(e) if now >= e))
            .map(|(k, _)| k.clone())
            .collect()
    }
}

/// [`RefusedReplicas`] and [`Unbacked`], under one lock.
#[derive(Default)]
struct Refusals {
    replicas: RefusedReplicas,
    unbacked: Unbacked,
}

mod admission;
mod backing;
#[cfg(test)]
mod backup_count_tests;
#[cfg(test)]
mod dropped_replica_tests;
mod refusals;
mod write;
