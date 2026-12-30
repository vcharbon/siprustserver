//! Binding a document's endpoints on real sockets, and reporting where they
//! landed.
//!
//! Where they landed is not always where they were asked for: an endpoint stated
//! at port `0` takes whichever port the OS has free, which is what lets N cells
//! of one batch bind at once instead of queueing on one port plan. The lane needs
//! the bound address back — the SUT is told to egress there — so the two views
//! travel together and nothing downstream reads the `0`.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use scenario_harness::{Agent, AgentBinder};
use sip_mux::{MuxNetwork, RELEASE_HOLD};

use crate::lanes::multiplexed::Turns;
use crate::{Case, Failure, NoDial};

/// A document's endpoints, bound.
#[derive(Default)]
pub struct Bound {
    /// Endpoint id → the agent playing it.
    pub agents: BTreeMap<String, Agent>,
    /// Endpoint id → the socket it ACTUALLY listens on.
    pub addrs: BTreeMap<String, SocketAddr>,
    /// The keys the cell holds on the batch's multiplexer, where it binds
    /// there: cooling for 64·T1 when the endpoints drop unreleased.
    held: Option<Held>,
}

/// A cell's keys on the batch's multiplexer, and the turns its release ends.
pub struct Held {
    net: Arc<MuxNetwork>,
    turns: Arc<Turns>,
}

impl Held {
    pub fn new(net: Arc<MuxNetwork>, turns: Arc<Turns>) -> Self {
        Held { net, turns }
    }
}

impl Bound {
    /// The socket the lane's egress directive targets, by endpoint id — the
    /// bound one, so a `0` in the run-spec never reaches the SUT's config.
    ///
    /// A document that dials nobody names no callee endpoint; where its egress
    /// goes instead is [`NoDial`]'s to say, for the reasons
    /// [`Case::egress_addr`](crate::Case) gives.
    pub fn egress_addr(
        &self,
        endpoint: &str,
        no_dial: Option<NoDial>,
    ) -> Result<SocketAddr, Failure> {
        crate::egress_target(&self.addrs, endpoint, no_dial)
    }

    /// Endpoint `id` played by `agent`, at the socket it listens on.
    pub fn insert(&mut self, id: &str, agent: Agent) {
        self.addrs.insert(id.to_string(), agent.addr());
        self.agents.insert(id.to_string(), agent);
    }

    /// The endpoints hold keys on the batch's multiplexer.
    pub fn hold(&mut self, held: Held) {
        self.held = Some(held);
    }

    /// The cell's keys released, each cooling for `hold`, then its endpoints
    /// dropped and the cells waiting on a key told. Nothing where the
    /// endpoints hold no key.
    pub fn release(&mut self, hold: Duration) {
        let Some(held) = self.held.take() else { return };
        if !hold.is_zero() {
            held.net.cool_keys(hold);
        }
        self.agents.clear();
        held.turns.passed();
    }
}

impl Drop for Bound {
    fn drop(&mut self) {
        self.release(RELEASE_HOLD);
    }
}

/// Bind every endpoint the document declares, at the address the lane resolved
/// for it.
pub async fn endpoints(binder: &AgentBinder, case: &Case) -> Bound {
    let mut bound = Bound::default();
    for endpoint in &case.document.endpoints {
        let asked = case.endpoint_addrs[&endpoint.id];
        let agent = binder.agent(endpoint.id.as_str(), &asked.to_string()).await;
        bound.insert(&endpoint.id, agent);
    }
    bound
}
