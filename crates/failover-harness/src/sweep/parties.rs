//! The parties of a sweep cell: the caller, the callee, a second callee, the
//! transfer target and a media server, each bound on its own address, the
//! callee roles a shape shares on bob's address, and how they answer what the
//! cluster still sends once their call is over.

use std::net::SocketAddr;

use scenario_harness::absorption::GivenUp;
use scenario_harness::realcall::CallEnv;
use scenario_harness::{Agent, Inbound};

use crate::cluster::{OTHER_OUTSIDE, OUTSIDE};
use crate::FailoverHarness;

/// The caller.
pub const ALICE: &str = "127.0.0.1:5060";
/// The callee every shape's decision routes to by default.
pub const BOB: &str = "127.0.0.1:5070";
/// The second callee (a reroute's target).
pub const BOB2: &str = "127.0.0.1:5071";
/// A media server a service dials.
pub const MEDIA: &str = "127.0.0.1:5072";
/// The transfer target.
pub const CHARLIE: &str = "127.0.0.1:5090";

/// The callee role a media server answers as in a [`CallEnv`].
pub const MEDIA_ROLE: &str = "media";

/// Every party's name and address; the callee roles a shape shares on
/// bob's address are bob.
pub fn addresses() -> [(&'static str, SocketAddr); 5] {
    let at = |a: &str| a.parse().expect("a party's address");
    [
        ("alice", at(ALICE)),
        ("bob", at(BOB)),
        ("bob2", at(BOB2)),
        (MEDIA_ROLE, at(MEDIA)),
        ("charlie", at(CHARLIE)),
    ]
}

/// Charlie opens a connection to each outside address before the call, as the customers of a
/// platform that runs have: each address is known to be led where it is.
pub async fn connect_a_neighbour(fh: &FailoverHarness) {
    for outside in [OUTSIDE, OTHER_OUTSIDE] {
        let at = |a: &str| a.parse().expect("an address");
        fh.connects(at(CHARLIE), at(outside)).await;
    }
}

/// Every party's address but the caller's.
pub fn callee_side() -> Vec<SocketAddr> {
    addresses().into_iter().filter(|(name, _)| *name != "alice").map(|(_, at)| at).collect()
}

/// Every party of a cell.
pub struct Parties {
    pub alice: Agent,
    pub bob: Agent,
    pub bob2: Agent,
    pub media: Agent,
    pub charlie: Agent,
    /// The callee roles sharing bob's address, each with its agent, in
    /// declaration order.
    pub shared: Vec<(&'static str, Agent)>,
    /// The lane the shared callee roles are recorded under, when any.
    shared_lane: Option<String>,
}

impl Parties {
    /// Bind every party on `fh`'s signalling fabric. `shared` lists the
    /// callee roles that share bob's address as `(role, prefix)` pairs
    /// ([`SweepShape::shared_callees`](super::SweepShape::shared_callees)):
    /// empty, bob is bound alone; otherwise bob is the first role.
    pub async fn bind(fh: &FailoverHarness, shared: &[(&'static str, &'static str)]) -> Parties {
        let mut shared_lane = None;
        let shared = if shared.is_empty() {
            Vec::new()
        } else {
            let group = fh.callee_group(BOB, shared).await;
            shared_lane = Some(group.lane_name().to_string());
            let mut roles: Vec<&'static str> = Vec::new();
            for (role, _) in shared {
                if !roles.contains(role) {
                    roles.push(role);
                }
            }
            roles.into_iter().map(|role| (role, group.agent(role))).collect()
        };
        let bob = match shared.first() {
            Some((_, agent)) => agent.clone(),
            None => fh.agent("bob", BOB).await,
        };
        Parties {
            alice: fh.agent("alice", ALICE).await,
            bob,
            bob2: fh.agent("bob2", BOB2).await,
            media: fh.agent(MEDIA_ROLE, MEDIA).await,
            charlie: fh.agent("charlie", CHARLIE).await.transfer_target(),
            shared,
            shared_lane,
        }
    }

    /// The name every party's dialog verdicts are recorded under: each UA's,
    /// and the shared callees' lane.
    pub fn names(&self) -> Vec<String> {
        let names = self.all().map(|agent| agent.name().to_string());
        names.chain(self.shared_lane.clone()).collect()
    }

    /// The call environment of a shape run through `via`, every callee role
    /// bound.
    pub fn env(&self, via: SocketAddr, token: &str) -> CallEnv<'_> {
        let env = CallEnv::for_functional(
            &self.alice,
            &self.bob,
            Some(&self.charlie),
            via,
            "X-Sweep-Id",
            token,
        )
        .with_bob2(&self.bob2)
        .with_callee(MEDIA_ROLE, &self.media);
        self.shared.iter().fold(env, |env, (role, agent)| env.with_callee(role, agent))
    }

    fn all(&self) -> impl Iterator<Item = &Agent> {
        [&self.alice, &self.bob, &self.bob2, &self.media, &self.charlie]
            .into_iter()
            .chain(self.shared.iter().map(|(_, agent)| agent))
    }

    /// What each party gave up at 64·T1, by the party's name: a request no
    /// final answered, a final to an INVITE no ACK acknowledged.
    pub fn given_up(&self) -> Vec<(String, GivenUp)> {
        let given_up = |agent: &Agent| {
            let name = agent.name().to_string();
            agent.given_up().into_iter().map(move |g| (name.clone(), g))
        };
        self.all().flat_map(given_up).collect()
    }

    /// Send again every party's final to an INVITE due for want of its ACK
    /// once the scenario ended (RFC 3261 §13.3.1.4, §17.2.1); whether one
    /// still awaits its ACK.
    pub async fn repeat_unacked_finals(&self) -> bool {
        let mut awaiting = false;
        for agent in self.all() {
            awaiting |= agent.repeat_unacked_finals().await;
        }
        awaiting
    }

    /// Send again every party's request due for want of its answer once the
    /// scenario ended (RFC 3261 §17.1.1.2, §17.1.2.2); whether one still
    /// awaits its answer.
    pub async fn repeat_unanswered_requests(&self) -> bool {
        let mut awaiting = false;
        for agent in self.all() {
            awaiting |= agent.repeat_unanswered_requests().await;
        }
        awaiting
    }

    /// Answer every request queued at a party whose call is over, as a UA
    /// holding no dialog does: an ACK takes no answer, a request in a dialog
    /// draws `481` (RFC 3261 §12.2.2, §15.1.2), any other request `200`. A
    /// PRACK naming a reliable provisional the party sent draws `200` (RFC
    /// 3262 §3). Whether any request was answered.
    pub async fn answer_strays(&self) -> bool {
        let mut answered = false;
        for agent in self.all() {
            while let Some(inbound) = agent.take_queued_inbound().await {
                let Inbound::Request(mut txn) = inbound else {
                    continue;
                };
                let request = txn.request();
                if request.method().as_str() == "ACK" {
                    continue;
                }
                answered = true;
                let prack = request.method().as_str() == "PRACK";
                if prack && agent.prack_names_a_sent_provisional(request) {
                    txn.respond(200, "OK").await;
                } else if request.to().tag().is_some() || request.method().as_str() == "CANCEL" {
                    txn.respond(481, "Call/Transaction Does Not Exist").await;
                } else if request.method().as_str() == "INVITE" {
                    txn.respond(480, "Temporarily Unavailable").await;
                } else {
                    txn.respond(200, "OK").await;
                }
            }
        }
        answered
    }
}
