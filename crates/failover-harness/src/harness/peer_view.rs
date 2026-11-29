//! What a worker's own membership shows: the peers a test tells it of, and
//! its own endpoint, bound to its live incarnation.

use topology::{Membership, Peer};

use super::ReplicatedB2buaSut;
use crate::views::Belief;

impl ReplicatedB2buaSut {
    /// Drive a `MemberDelta::Removed` for `ordinal` into THIS node's membership —
    /// the simulation of k8s dropping a killed pod's endpoint from the survivor's
    /// view. The node's supervisor reconciles it to a Park, and the node takes
    /// over the departed peer's calls with an INVITE in flight (ADR-0047); a
    /// quiet dialog is taken over only when the proxy reroutes its traffic.
    /// A kill the peers are not told of (ADR-0031 cases 3a, 4) skips this.
    pub fn simulate_peer_removed(&self, ordinal: &str) {
        self.membership.remove(ordinal);
    }

    /// Drive a `MemberDelta::Added` for `ordinal` into THIS node's membership —
    /// the simulation of k8s re-publishing a restarted pod's endpoint. The
    /// survivor's supervisor re-spawns its puller to the peer (seeded from the
    /// retained watermark) → fresh forward replication. A statefulset restart is
    /// observed as Removed-then-Added; pair this with a prior
    /// [`simulate_peer_removed`](Self::simulate_peer_removed). Host == ordinal,
    /// matching the harness's `Peer::new(p, p)` convention.
    pub fn simulate_peer_added(&self, ordinal: &str) {
        self.membership.add(Peer::new(ordinal, ordinal));
    }

    /// Drive a `MemberDelta::Added` for `ordinal` bound to its newest
    /// incarnation into THIS node's membership: after a
    /// [`simulate_peer_removed`](Self::simulate_peer_removed), the peer returns
    /// to this node's view at the address and worker identity it left with.
    pub fn simulate_peer_returned(&self, ordinal: &str) {
        let gen = self.views.max_gen(ordinal).max(1);
        self.membership
            .add(Peer::new(ordinal, ordinal).with_identity(super::incarnation_key(ordinal, gen)));
    }

    /// Drive a `MemberDelta::Added` for `ordinal` bound to its newest
    /// incarnation, not ready, into THIS node's membership: the slice lists a
    /// recreated pod whose readiness probe has not passed yet. The node's
    /// supervisor spawns its pullers to the peer and keeps it on presence alone
    /// (ADR-0031 D1).
    pub fn simulate_peer_starting(&self, ordinal: &str) {
        let gen = self.views.max_gen(ordinal).max(1);
        let member =
            Peer::new(ordinal, ordinal).with_identity(super::incarnation_key(ordinal, gen));
        self.membership.add(Peer { ready: false, ..member });
    }

    /// List this incarnation's own endpoint under its identity, as the
    /// informer lists a restarted pod once ready, unless the orchestrator
    /// departed or withdrew the ordinal: [`readmit`](crate::FailoverHarness::readmit)
    /// lists it then. Each peer is bound to its newest incarnation, as at spawn.
    pub(super) fn list_own_endpoint(&self) {
        for peer in self.membership.snapshot().into_iter().filter(|p| p.ordinal != self.ordinal) {
            let gen = self.views.max_gen(&peer.ordinal).max(1);
            self.membership
                .add(peer.clone().with_identity(super::incarnation_key(&peer.ordinal, gen)));
        }
        let left = matches!(
            self.views.beliefs("orchestrator", &self.ordinal).last(),
            Some(Belief::Departed | Belief::Withdrawn)
        );
        if !left {
            self.membership
                .add(Peer::new(&self.ordinal, &self.ordinal).with_identity(self.incarnation_key()));
        }
    }
}
