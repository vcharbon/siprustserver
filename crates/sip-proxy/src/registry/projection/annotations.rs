//! The proxy-only overlay on the worker set, keyed by ordinal: each worker's
//! health and acceptance as the OPTIONS probe reads them, and its port. The
//! worker set holds membership alone, and a [`WorkerEntry`](super::WorkerEntry)
//! is the projection of both.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use arc_swap::ArcSwap;
use topology::Peer;

use crate::addr::ProxyAddr;
use crate::registry::{Acceptance, WorkerHealth, WorkerId};

/// Per-ordinal proxy annotation — everything a [`WorkerEntry`](super::WorkerEntry)
/// carries that membership does not. `host` is shadowed only to detect an address
/// move (→ a fresh, re-probed endpoint); routing always takes the host from
/// membership at projection time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Annot {
    pub(super) health: WorkerHealth,
    pub(super) acceptance: Acceptance,
    pub(super) host: String,
    /// Per-worker port. `None` → use the registry's `default_port` (the
    /// production/k8s case; every worker shares the cluster SIP port).
    pub(super) port_override: Option<u16>,
    /// Its endpoint read `ready` at the last recompose. A turn to `Dead` of a
    /// worker neither ready nor read `Alive` or `Slow` is no verdict: a
    /// booting pod.
    pub(super) ready: bool,
    /// The projection holds it: new calls may be placed on it.
    pub(super) routed: bool,
}

impl Annot {
    /// A brand-new annotation for a just-(re)joined endpoint: `Unknown`, not
    /// routable until the OPTIONS probe reads it `Alive` (ADR-0050 §8).
    pub(super) fn fresh(host: String, standing: Standing) -> Self {
        Self {
            health: WorkerHealth::Unknown,
            acceptance: Acceptance::Accept,
            host,
            port_override: None,
            ready: standing.ready,
            routed: standing.routed,
        }
    }

    fn serves_dialogs(&self) -> bool {
        matches!(self.health, WorkerHealth::Alive | WorkerHealth::Slow)
    }

    fn address(&self, default_port: u16) -> ProxyAddr {
        ProxyAddr::new(self.host.clone(), self.port_override.unwrap_or(default_port))
    }
}

/// How a health write turned a worker, for the readers of the registry's
/// verdicts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Turn {
    /// No turn a reader is told of.
    None,
    /// A dead verdict.
    Dead,
    /// `Slow` to `Alive`.
    Recovered,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct Standing {
    pub(super) ready: bool,
    pub(super) routed: bool,
}

/// The ordinals the overlay keeps a record for, with their standing: the
/// members the probe judges (ADR-0031 D1). `no_ready` names a view where no
/// member reads ready, whose members are all routed on the probe's answers.
pub(super) fn standing_of(peer: &Peer, no_ready: bool) -> Option<Standing> {
    (peer.ready || !peer.terminating)
        .then_some(Standing { ready: peer.ready, routed: peer.ready || no_ready })
}

/// An address the set stopped serving: an ordinal that left the members the
/// probe judges, or moved off a host.
pub(super) struct Departed {
    pub(super) id: WorkerId,
    pub(super) address: ProxyAddr,
}

#[derive(Default)]
pub(super) struct WorkerAnnotations {
    records: ArcSwap<HashMap<WorkerId, Annot>>,
}

impl WorkerAnnotations {
    pub(super) fn snapshot(&self) -> Arc<HashMap<WorkerId, Annot>> {
        self.records.load_full()
    }

    /// Read-modify-write of the records, off the hot path. The probe task's
    /// `set_health` and the reconcile task's `sync_membership` write
    /// concurrently, so the write is an `rcu`: a load-clone-store could publish
    /// a map cloned before the other writer's update and erase it. `rcu` re-runs
    /// `f` on contention, so `f` must be idempotent over its captures.
    pub(super) fn update(&self, f: impl Fn(&mut HashMap<WorkerId, Annot>)) {
        self.records.rcu(|cur| {
            let mut next = (**cur).clone();
            f(&mut next);
            next
        });
    }

    /// Keep the overlay in step with the view: drop every ordinal the probe no
    /// longer judges, seed a fresh record for a new one, and **reset** one whose
    /// host moved (a recreated pod must be re-probed — a stale `Dead`/`Alive` must
    /// not survive). An unchanged ordinal keeps its probe-written health and
    /// port whatever its endpoint's readiness reads: readiness moves only where
    /// new calls are placed, never whether the worker lives (ADR-0050 §3). This
    /// is the only proxy-specific lifecycle rule; it has no membership twin.
    ///
    /// Returns the addresses the set stopped serving, for the caller to
    /// tombstone: each judged ordinal that left, and the old host of one that
    /// moved. The diff is read from the map this write replaced, so of two
    /// recomposes racing over one change only one returns it, and a retried
    /// closure cannot double-log it.
    pub(super) fn sync_membership(
        &self,
        members: &[Peer],
        no_ready: bool,
        default_port: u16,
    ) -> Vec<Departed> {
        let kept: Vec<(&Peer, Standing)> =
            members.iter().filter_map(|p| Some((p, standing_of(p, no_ready)?))).collect();
        let live: HashSet<&str> = kept.iter().map(|(p, _)| p.ordinal.as_str()).collect();
        let replaced = self.records.rcu(|cur| {
            let mut recs = (**cur).clone();
            recs.retain(|id, _| live.contains(id.as_str()));
            for (p, standing) in &kept {
                match recs.get_mut(&p.ordinal) {
                    Some(rec) if rec.host == p.host => {
                        rec.ready = standing.ready;
                        rec.routed = standing.routed;
                    }
                    _ => {
                        recs.insert(p.ordinal.clone(), Annot::fresh(p.host.clone(), *standing));
                    }
                }
            }
            recs
        });
        let departed_of = |id: &WorkerId, rec: &Annot| Departed {
            id: id.clone(),
            address: rec.address(default_port),
        };
        let mut departed = Vec::new();
        for (id, rec) in replaced.iter() {
            if !live.contains(id.as_str()) {
                tracing::info!(
                    node = observe::node(),
                    worker = %id,
                    host = %rec.host,
                    "worker left the registry"
                );
                departed.push(departed_of(id, rec));
            }
        }
        for (p, standing) in &kept {
            match replaced.get(&p.ordinal) {
                Some(rec) if rec.host == p.host => {
                    if rec.routed && !standing.routed {
                        tracing::info!(
                            node = observe::node(),
                            worker = %p.ordinal,
                            host = %p.host,
                            "worker reads not ready, another reads ready: no new call is placed on it"
                        );
                    }
                }
                Some(rec) => {
                    tracing::info!(
                        node = observe::node(),
                        worker = %p.ordinal,
                        from_host = %rec.host,
                        host = %p.host,
                        "worker re-created at a new host"
                    );
                    departed.push(departed_of(&p.ordinal, rec));
                }
                None => tracing::info!(
                    node = observe::node(),
                    worker = %p.ordinal,
                    host = %p.host,
                    "worker joined the registry"
                ),
            }
        }
        departed
    }

    /// Annotate health and acceptance of new calls in one write, `None`
    /// leaving that one as it is. No-op if the worker is unknown or unchanged.
    /// A worker `Unknown` out of the routing, its endpoint not ready while
    /// another reads ready, reads `Dead` where the write says `Slow`: a pod
    /// still booting serves no dialog. In a view where no endpoint reads ready,
    /// every member is routed and reads `Slow` as written.
    ///
    /// Returns [`Turn::Dead`] for a dead verdict: the write turned the worker's
    /// health `Dead` from `Alive` or `Slow`, or from `Unknown` on an endpoint
    /// that reads ready. A worker not ready and never read serving since its
    /// join stands on no answer that could turn out wrong. Returns
    /// [`Turn::Recovered`] for a turn from `Slow` to `Alive`.
    ///
    /// A write reading a worker `Alive` while the view reads no worker alive or
    /// slow returns every other worker read `Dead` to `Unknown`: verdicts taken
    /// while the proxy reached no worker speak of its own reach, not of the
    /// workers, so a rejoining proxy routes no response or request away from
    /// a worker on them. Its probe judges each afresh.
    pub(super) fn set_view(
        &self,
        id: &str,
        health: Option<WorkerHealth>,
        acceptance: Option<Acceptance>,
    ) -> Turn {
        let snapshot = self.snapshot();
        let Some(record) = snapshot.get(id) else {
            return Turn::None;
        };
        let previous = (record.health, record.acceptance);
        let written = health.map(|h| match (record.health, h) {
            (WorkerHealth::Unknown, WorkerHealth::Slow) if !record.routed => WorkerHealth::Dead,
            _ => h,
        });
        let next = (written.unwrap_or(previous.0), acceptance.unwrap_or(previous.1));
        if next == previous {
            return Turn::None;
        }
        let blind = !snapshot.values().any(Annot::serves_dialogs);
        let forgotten: Vec<WorkerId> = if blind && next.0 == WorkerHealth::Alive {
            snapshot
                .iter()
                .filter(|(other, r)| other.as_str() != id && r.health == WorkerHealth::Dead)
                .map(|(other, _)| other.clone())
                .collect()
        } else {
            Vec::new()
        };
        for other in &forgotten {
            tracing::info!(
                node = observe::node(),
                worker = %other,
                read_alive = id,
                "dead verdict taken while no worker read alive forgotten"
            );
        }
        if next.0 != previous.0 {
            let (from, to) = (previous.0, next.0);
            tracing::info!(node = observe::node(), worker = id, ?from, ?to, "worker health flip");
        }
        if next.1 != previous.1 {
            let (from, to) = (previous.1, next.1);
            tracing::info!(
                node = observe::node(),
                worker = id,
                ?from,
                ?to,
                "worker acceptance flip"
            );
        }
        self.update(|recs| {
            if let Some(rec) = recs.get_mut(id) {
                (rec.health, rec.acceptance) = next;
            }
            for other in &forgotten {
                if let Some(rec) = recs.get_mut(other).filter(|r| r.health == WorkerHealth::Dead) {
                    rec.health = WorkerHealth::Unknown;
                }
            }
        });
        match (previous.0, next.0) {
            (WorkerHealth::Alive | WorkerHealth::Slow, WorkerHealth::Dead) => Turn::Dead,
            (WorkerHealth::Unknown, WorkerHealth::Dead) if record.ready => Turn::Dead,
            (WorkerHealth::Slow, WorkerHealth::Alive) => Turn::Recovered,
            _ => Turn::None,
        }
    }
}
