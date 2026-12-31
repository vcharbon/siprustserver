//! A media relay for the router's tests: it grants every allocation the same
//! two sides, on the relay pair [`PAIR`], and keeps every opening it was
//! asked, the name of every session it granted and of every release it was
//! handed, and every far address it was told.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use b2bua_core::anchor::owe_session;
use call::Call;

use crate::anchor::{
    AnchorCommand, AnchorGrant, AnchorPort, AnchorRefused, AnchorSideId, Answer, Open, Probe,
    Unreachable,
};
use crate::config::B2buaConfig;
use crate::decision::CallDecisionEngine;
use crate::initial_invite::build_initial_call;
use crate::limiter::{CallLimiter, NoopLimiter};
use crate::router::test_support::{invite, node_anchored, src, Node};

/// The relay pair of the test relay.
pub(crate) const PAIR: &str = "pair-a";

/// A call as the INVITE's turn creates it on a worker given a relay, before
/// the decision answers: owing its session on [`PAIR`].
pub(crate) fn born() -> Call {
    let mut call = born_with_no_relay();
    owe_session(&mut call, PAIR);
    call
}

/// A call as the INVITE's turn creates it on a worker given no relay: its
/// record carries no anchor slot.
pub(crate) fn born_with_no_relay() -> Call {
    let config = B2buaConfig { self_ordinal: "w0".into(), ..Default::default() };
    let invite = invite("w0", "w1", "anchored");
    build_initial_call(&invite, src(), &config, &mut sip_ids::TurnIds::fixed(1), 0)
}

/// A worker deciding by `decision`, tuned by `tune`, given `relay`.
pub(crate) async fn node(
    decision: Arc<dyn CallDecisionEngine>,
    tune: impl FnOnce(&mut B2buaConfig),
    relay: &Arc<Relay>,
) -> Node {
    node_on(decision, tune, relay.clone()).await
}

/// A worker deciding by `decision`, tuned by `tune`, given the relay `port`
/// drives.
pub(crate) async fn node_on(
    decision: Arc<dyn CallDecisionEngine>,
    tune: impl FnOnce(&mut B2buaConfig),
    port: Arc<dyn AnchorPort>,
) -> Node {
    let net = sip_net_testkit::SimulatedSignalingNetwork::new(1);
    let (turns, limiter) = (Default::default(), Arc::new(NoopLimiter));
    node_anchored(&net, "w0", decision, tune, Vec::new(), turns, limiter, Some(port)).await
}

/// A worker deciding by `decision`, on `limiter`, given the relay `port`
/// drives.
pub(crate) async fn node_limited(
    decision: Arc<dyn CallDecisionEngine>,
    limiter: Arc<dyn CallLimiter>,
    port: Arc<dyn AnchorPort>,
) -> Node {
    let net = sip_net_testkit::SimulatedSignalingNetwork::new(1);
    let turns = Default::default();
    node_anchored(&net, "w0", decision, |_| {}, Vec::new(), turns, limiter, Some(port)).await
}

/// The relay's address of `port` (RFC 5737).
fn at(port: u16) -> SocketAddr {
    SocketAddr::from(([203, 0, 113, 1], port))
}

/// The test relay.
#[derive(Default)]
pub(crate) struct Relay {
    opened: Mutex<Vec<Open>>,
    granted: Mutex<Vec<String>>,
    released: Mutex<Vec<String>>,
    told: Mutex<Vec<(AnchorSideId, String)>>,
}

impl Relay {
    /// Every opening asked so far, as it was asked.
    pub(crate) fn opened(&self) -> Vec<Open> {
        self.opened.lock().unwrap().clone()
    }

    /// The names of the sessions granted so far, once per allocation.
    pub(crate) fn granted(&self) -> Vec<String> {
        self.granted.lock().unwrap().clone()
    }

    /// The names of the sessions released so far, once per release.
    pub(crate) fn released(&self) -> Vec<String> {
        self.released.lock().unwrap().clone()
    }

    /// The side and the session of each far address told so far.
    pub(crate) fn told(&self) -> Vec<(AnchorSideId, String)> {
        self.told.lock().unwrap().clone()
    }
}

#[async_trait]
impl AnchorPort for Relay {
    fn pair(&self) -> &str {
        PAIR
    }

    async fn open(&self, open: &Open) -> Result<AnchorGrant, AnchorRefused> {
        self.opened.lock().unwrap().push(open.clone());
        self.granted.lock().unwrap().push(open.session.clone());
        Ok(AnchorGrant { caller: at(30000), callee: at(30002) })
    }

    async fn send(&self, command: &AnchorCommand) -> Result<Answer, Unreachable> {
        match command {
            AnchorCommand::Release(release) => {
                self.released.lock().unwrap().push(release.session.clone());
            }
            AnchorCommand::Far(far) => {
                self.told.lock().unwrap().push((far.side, far.session.clone()));
            }
            AnchorCommand::Unaddressed(_) => {}
        }
        Ok(Answer::Taken)
    }

    async fn list(&self) -> Result<BTreeSet<String>, Unreachable> {
        Ok(self.probe().await?.held)
    }

    async fn probe(&self) -> Result<Probe, Unreachable> {
        let granted: BTreeSet<String> = self.granted().into_iter().collect();
        let released: BTreeSet<String> = self.released().into_iter().collect();
        let held: BTreeSet<String> = granted.difference(&released).cloned().collect();
        let (granted, held_now) = (granted.len() as u64, held.len() as u64);
        Ok(Probe { held, granted, released: granted - held_now })
    }
}
