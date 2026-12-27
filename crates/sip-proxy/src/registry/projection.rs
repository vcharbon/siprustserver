//! The shared worker-registry core: a [`topology::Membership`] identity/address
//! set + a proxy-only `WorkerAnnotations` overlay, composed into the
//! [`WorkerEntry`] set the LB reads:
//!
//! ```text
//!   WorkerEntry = membership.host  ⊕  annotation{ port, health, acceptance }
//! ```
//!
//! - **Identity + host** live in `topology::Membership`, shared with the b2bua
//!   replication supervisor; membership is port-agnostic (ADR-0011).
//! - **Port + health + acceptance** live in `WorkerAnnotations`, keyed by ordinal.
//!   Every worker takes the cluster-wide `default_port` unless `static`/`simulated`
//!   set a per-worker `port_override`.
//! - **Departed addresses** live in `Tombstones`, keyed by address: an address
//!   the set stopped serving still resolves as `Dead` for Timer H, so a response
//!   from a node that left the pool is recognised as such.
//! - **The endpoint places, the probe judges** (ADR-0050 §3). Only a `ready`
//!   member is placed for a new call, while one reads ready: the projection
//!   (`WorkerSet::snapshot`). Every member present and not `terminating`, and
//!   any ready one, is judged by the probe, projected or not
//!   (`WorkerSet::probed`), and its dialogs follow its health alone
//!   (`WorkerSet::resolve`): a readiness flip moves no dialog and tells no
//!   verdict. A `terminating` member that reads not ready leaves the judged
//!   set, its address tombstoned, and its calls go to their backups.
//! - **A view where no member reads ready places on the probe.** Every member
//!   present and not `terminating` is projected, and the workers that answer are
//!   `Alive` (ADR-0050 §11). The rule reads the slice and the health as they
//!   stand now: it holds no state and no timer, and a proxy started inside such a
//!   view needs no memory of an earlier one.
//! - **The projection** is cached in one [`ArcSwap`] for lock-free reads
//!   (ADR-0009 X5). It is a pure function of the two sources, recomposed from
//!   their snapshots, never from deltas.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use arc_swap::ArcSwap;
use sip_clock::Clock;
use tokio::sync::{broadcast, watch};
use topology::{Membership, Peer};

use crate::addr::ProxyAddr;

use super::tombstone::{Tombstones, DEPARTED_ADDRESS_TTL_MS};
use super::{Acceptance, WorkerEntry, WorkerHealth, WorkerId};

mod annotations;

use annotations::{standing_of, Annot, Departed, Turn, WorkerAnnotations};

fn no_member_ready(members: &[Peer]) -> bool {
    !members.iter().any(|p| p.ready)
}

/// Project the membership peer set + the annotation overlay into the worker set
/// the LB reads. Pure: same inputs → same output, no diff, no stored identity.
/// `default_port` fills in workers with no `port_override` (the production case).
/// A peer with no annotation reads as `Unknown` (not routable) and self-corrects
/// on the next recompose. Duplicate ordinals are de-duped first-wins (defensive;
/// topology snapshots are already unique).
fn project(
    peers: &[Peer],
    annots: &HashMap<WorkerId, Annot>,
    default_port: u16,
) -> Vec<WorkerEntry> {
    let mut seen = HashSet::new();
    peers
        .iter()
        .filter(|p| seen.insert(p.ordinal.clone()))
        .map(|p| {
            let a = annots.get(&p.ordinal);
            let port = a.and_then(|a| a.port_override).unwrap_or(default_port);
            WorkerEntry {
                id: p.ordinal.clone(),
                address: ProxyAddr::new(p.host.clone(), port),
                health: a.map(|a| a.health).unwrap_or(WorkerHealth::Unknown),
                acceptance: a.map(|a| a.acceptance).unwrap_or(Acceptance::Accept),
            }
        })
        .collect()
}

/// The shared registry core: the two authoritative sources (membership +
/// annotations), a lock-free projection cache, and the recompose that derives one
/// from the other. Every registry impl embeds this; they differ only in *when*
/// they call [`recompose`](WorkerSet::recompose) (a live task, a one-shot at
/// build, or an eager call after a test mutation).
pub(crate) struct WorkerSet {
    membership: Arc<dyn Membership>,
    annotations: WorkerAnnotations,
    tombstones: Tombstones,
    projection: ArcSwap<Vec<WorkerEntry>>,
    probed: ArcSwap<Vec<WorkerEntry>>,
    leaving: ArcSwap<Vec<WorkerEntry>>,
    routing_on_answers: AtomicBool,
    /// The projection was composed from an authoritative listing.
    listed: AtomicBool,
    default_port: u16,
    clock: Clock,
    /// Each worker the health view turns `Dead` (ADR-0050 §3).
    read_dead: broadcast::Sender<WorkerId>,
    /// Each worker the health view turns `Alive` from `Slow` (ADR-0069).
    read_recovered: broadcast::Sender<WorkerId>,
    /// Where the probed and the leaving workers are.
    places: watch::Sender<Arc<[SocketAddr]>>,
}

/// How many dead verdicts a slow reader of [`WorkerSet::read_dead`] may fall
/// behind before it reads a lag.
const READ_DEAD_BACKLOG: usize = 64;

impl WorkerSet {
    /// Build over `membership` with an empty annotation overlay; the projection is
    /// computed once so reads are valid immediately.
    pub(crate) fn new(membership: Arc<dyn Membership>, default_port: u16, clock: Clock) -> Self {
        #[expect(clippy::disallowed_methods, reason = "READ_DEAD_BACKLOG is non-zero")]
        let (read_dead, _) = broadcast::channel(READ_DEAD_BACKLOG);
        #[expect(clippy::disallowed_methods, reason = "READ_DEAD_BACKLOG is non-zero")]
        let (read_recovered, _) = broadcast::channel(READ_DEAD_BACKLOG);
        let set = Self {
            membership,
            annotations: WorkerAnnotations::default(),
            tombstones: Tombstones::default(),
            projection: ArcSwap::from_pointee(Vec::new()),
            probed: ArcSwap::from_pointee(Vec::new()),
            leaving: ArcSwap::from_pointee(Vec::new()),
            routing_on_answers: AtomicBool::new(false),
            listed: AtomicBool::new(false),
            default_port,
            clock,
            read_dead,
            read_recovered,
            places: watch::Sender::new(Arc::from([])),
        };
        set.recompose();
        set
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.clock.now_ms()).unwrap_or(0)
    }

    /// Recompute the projection from the authoritative membership snapshot + the
    /// annotation overlay: the **ready** members, or every member present and
    /// not `terminating` while none reads ready; and the judged set beside it.
    /// Keep the departed-address overlay in step: an address the judged set
    /// stopped serving — the member left it, or moved — is tombstoned, an
    /// address a judged worker holds is forgotten. A readiness flip changes the
    /// projection only, never a health: no flip is a dead verdict (ADR-0050
    /// §3). Idempotent; the single write path for every registry.
    pub(crate) fn recompose(&self) {
        let members = self.membership.snapshot();
        let no_ready = no_member_ready(&members);
        let now_ms = self.now_ms();
        let departed = self.annotations.sync_membership(&members, no_ready, self.default_port);
        let annots = self.annotations.snapshot();
        let judged = |p: &&Peer| standing_of(p, no_ready).is_some();
        let probed: Vec<Peer> = members.iter().filter(judged).cloned().collect();
        let routed = |p: &&Peer| standing_of(p, no_ready).is_some_and(|s| s.routed);
        let peers: Vec<Peer> = members.iter().filter(routed).cloned().collect();
        let entries = project(&peers, &annots, self.default_port);
        let probed = project(&probed, &annots, self.default_port);
        for Departed { id, address } in departed {
            tracing::info!(
                node = observe::node(),
                worker = %id,
                address = %address,
                ttl_ms = DEPARTED_ADDRESS_TTL_MS,
                "departed worker address tombstoned"
            );
            self.tombstones.insert(address, id, now_ms);
        }
        for e in &probed {
            self.tombstones.clear(&e.address);
        }
        self.tombstones.prune(now_ms);
        self.note_routing(!entries.is_empty() && no_ready);
        let leaving = self.leaving_among(&members);
        let placed = probed.iter().chain(&leaving);
        let now: Arc<[SocketAddr]> =
            placed.filter_map(|worker| worker.address.to_socket_addr()).collect();
        self.places.send_if_modified(|told| {
            let moved = *told != now;
            *told = now;
            moved
        });
        self.leaving.store(Arc::new(leaving));
        self.probed.store(Arc::new(probed));
        self.projection.store(Arc::new(entries));
    }

    /// The entry of each of `members` that stops on purpose, as it read before: the overlay
    /// keeps nothing of a worker the probe no longer judges.
    fn leaving_among(&self, members: &[Peer]) -> Vec<WorkerEntry> {
        let (left, probed) = (self.leaving.load(), self.probed.load());
        let is_leaving = |p: &&Peer| p.terminating && !p.ready;
        let entry = |p: &Peer| {
            let mut known = left.iter().chain(probed.iter());
            let same = |w: &&WorkerEntry| w.id == p.ordinal && w.address.host == p.host;
            known.find(same).cloned().unwrap_or_else(|| WorkerEntry {
                id: p.ordinal.clone(),
                address: ProxyAddr::new(p.host.clone(), self.default_port),
                health: WorkerHealth::Unknown,
                acceptance: Acceptance::Refuse,
            })
        };
        members.iter().filter(is_leaving).map(entry).collect()
    }

    /// Record whether the projection routes on the probe's answers; each turn
    /// gets its line.
    fn note_routing(&self, on_answers: bool) {
        if self.routing_on_answers.swap(on_answers, Ordering::AcqRel) == on_answers {
            return;
        }
        if on_answers {
            tracing::warn!(
                node = observe::node(),
                "no worker reads ready: routing on the workers' probe answers"
            );
        } else {
            tracing::info!(node = observe::node(), "routing on the workers' readiness again");
        }
    }

    pub(crate) fn set_health(&self, id: &str, health: WorkerHealth) {
        self.set_view(id, Some(health), None);
    }

    pub(crate) fn set_acceptance(&self, id: &str, acceptance: Acceptance) {
        self.set_view(id, None, Some(acceptance));
    }

    /// Annotate a worker's health and acceptance at once (`None` keeps that
    /// one) and recompose once: no read sees one without the other. A write
    /// that is a dead verdict is told to every [`read_dead`](Self::read_dead)
    /// reader once the projection holds it.
    pub(crate) fn set_view(
        &self,
        id: &str,
        health: Option<WorkerHealth>,
        acceptance: Option<Acceptance>,
    ) {
        let turn = self.annotations.set_view(id, health, acceptance);
        self.recompose();
        match turn {
            Turn::Dead => {
                let _ = self.read_dead.send(id.to_string());
            }
            Turn::Recovered => {
                let _ = self.read_recovered.send(id.to_string());
            }
            Turn::None => {}
        }
    }

    /// Every later turn of a worker from `Slow` to `Alive`.
    pub(crate) fn read_recovered(&self) -> broadcast::Receiver<WorkerId> {
        self.read_recovered.subscribe()
    }

    /// Every later dead verdict: a worker whose health the view turns `Dead`
    /// from `Alive` or `Slow`, or from `Unknown` while its endpoint reads ready
    /// (ADR-0050 §3). A membership departure and a readiness flip are none.
    pub(crate) fn read_dead(&self) -> broadcast::Receiver<WorkerId> {
        self.read_dead.subscribe()
    }

    /// The ordinals a verdict may stand on now, for a reader that lost track
    /// of them: every worker the probe reads `Dead`. Sorted, no duplicate.
    pub(crate) fn read_dead_now(&self) -> Vec<WorkerId> {
        let probed = self.probed.load();
        let mut now: Vec<WorkerId> = probed
            .iter()
            .filter(|w| w.health == WorkerHealth::Dead)
            .map(|w| w.id.clone())
            .collect();
        now.sort();
        now.dedup();
        now
    }

    /// Pin a per-worker `port_override` for `id` (the `static`/`simulated` per-worker
    /// port; no-op for an unknown ordinal). Does not recompose — the caller pairs it
    /// with a membership mutation + `recompose`.
    pub(crate) fn set_port_override(&self, id: &str, port: u16) {
        self.annotations.update(|recs| {
            if let Some(rec) = recs.get_mut(id) {
                rec.port_override = Some(port);
            }
        });
    }

    /// Seed an explicit annotation for `id` *before* it is added to membership, so
    /// the subsequent `recompose` preserves the intended port/health/acceptance
    /// instead of seeding a fresh `Unknown`. For the `static`/`simulated` add paths.
    pub(crate) fn preset(
        &self,
        id: &str,
        host: String,
        port: u16,
        health: WorkerHealth,
        acceptance: Acceptance,
    ) {
        self.annotations.update(|recs| {
            let (ready, routed) = recs.get(id).map_or((true, true), |r| (r.ready, r.routed));
            recs.insert(
                id.to_string(),
                Annot {
                    health,
                    acceptance,
                    host: host.clone(),
                    port_override: Some(port),
                    ready,
                    routed,
                },
            );
        });
    }

    /// Tombstone `address`, which worker `id` stopped serving outside a
    /// membership recompose (a test double's host move), as a recompose does.
    pub(crate) fn depart(&self, address: ProxyAddr, id: &str) {
        self.tombstones.insert(address, id.to_string(), self.now_ms());
    }

    pub(crate) fn snapshot(&self) -> Vec<WorkerEntry> {
        self.projection.load().as_ref().clone()
    }
    /// Every worker the probe judges: each member present and not `terminating`,
    /// and any ready one, whether the projection holds it or not.
    pub(crate) fn probed(&self) -> Vec<WorkerEntry> {
        self.probed.load().as_ref().clone()
    }
    /// [`WorkerRegistry::leaving`](super::WorkerRegistry::leaving).
    pub(crate) fn leaving(&self) -> Vec<WorkerEntry> {
        self.leaving.load().as_ref().clone()
    }
    /// [`WorkerRegistry::places`](super::WorkerRegistry::places).
    pub(crate) fn places(&self) -> watch::Receiver<Arc<[SocketAddr]>> {
        self.places.subscribe()
    }
    /// Whether the projection routes on the probe's answers: members are
    /// present and none reads ready.
    pub(crate) fn routes_on_answers(&self) -> bool {
        self.routing_on_answers.load(Ordering::Acquire)
    }
    /// The judged worker `id`, which its dialogs are routed to while its
    /// health serves them, whatever its endpoint's readiness: placed or not.
    pub(crate) fn resolve(&self, id: &str) -> Option<WorkerEntry> {
        self.probed.load().iter().find(|w| w.id == id).cloned()
    }
    /// The ordinals the set knows and does not route: members whose endpoint
    /// reads not ready, and the last ordinals of departed addresses whose
    /// tombstone is open, less every ordinal the projection holds. Sorted, no
    /// duplicate.
    pub(crate) fn away_ordinals(&self) -> Vec<WorkerId> {
        let projected = self.projection.load();
        let mut away: Vec<WorkerId> = self
            .membership
            .snapshot()
            .into_iter()
            .filter(|p| !p.ready)
            .map(|p| p.ordinal)
            .chain(self.tombstones.open_ids(self.now_ms()))
            .filter(|id| !projected.iter().any(|w| &w.id == id))
            .collect();
        away.sort();
        away.dedup();
        away
    }
    /// The worker bound at `addr`: the judged worker there, at the health the
    /// probe reads, placed or not. An address that left the judged set answers
    /// as its last ordinal with health `Dead` for [`DEPARTED_ADDRESS_TTL_MS`],
    /// so a response still coming from it is recognised as a departed worker's.
    pub(crate) fn lookup_by_address(&self, addr: &ProxyAddr) -> Option<WorkerEntry> {
        self.probed
            .load()
            .iter()
            .find(|w| &w.address == addr)
            .cloned()
            .or_else(|| self.tombstones.lookup(addr, self.now_ms()))
    }
    /// A response for `addr` was seen: a departed address's open window is
    /// re-armed to [`DEPARTED_ADDRESS_TTL_MS`] from now.
    pub(crate) fn rearm_departed(&self, addr: &ProxyAddr) {
        self.tombstones.rearm(addr, self.now_ms());
    }
    pub(crate) fn membership(&self) -> &Arc<dyn Membership> {
        &self.membership
    }
    /// Whether the projection holds the membership's first authoritative
    /// listing. The first time the membership reads synced, the projection is
    /// recomposed from it before this answers `true`, so a snapshot read
    /// after a `true` never predates the listing.
    pub(crate) fn synced(&self) -> bool {
        if self.listed.load(Ordering::Acquire) {
            return true;
        }
        if !self.membership.synced() {
            return false;
        }
        self.recompose();
        self.listed.store(true, Ordering::Release);
        true
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod slow_tests;
