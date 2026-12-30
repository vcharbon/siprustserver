//! A shape of the sweep with every party on a connection to the front proxy and every leg
//! dialled over it. Its parties see what they see over
//! UDP.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use b2bua::cdr::CdrRecord;
use b2bua::decision::{
    CallDecisionEngine, CallDecisionError, CallFailureRequest, CallFailureResponse,
    CallReferRequest, CallReferResponse, CallReleaseRequest, CallReleaseResponse, CallTreatment,
    NewCallOrigin, NewCallRequest, NewCallResponse, SipDestination,
};
use b2bua::repl::SyncLevel;
use scenario_harness::actor::ActorScenario;
use scenario_harness::realcall::CallEnv;
use sip_message::Transport;
use sip_net::link::Outside;
use sip_net_testkit::{PeersByAddress, RecordedSipEntry};

use super::{baseline, parties, uncut, ServiceDeadline, SweepShape};
use crate::cluster::{ClusterRecipe, OTHER_OUTSIDE, OUTSIDE};
use crate::harness::connections::name_of as home_named_after;

/// The proxies that hold the connections of a shape's parties.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Front {
    /// One, every party at its first address.
    #[default]
    OneProxy,
    /// Two that share both addresses, each address led to one of them. An incident of a proxy
    /// befalls the first, whose address is that of this side of the call.
    TwoProxies(Lost),
}

/// The side of a call whose address leaves its proxy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lost {
    Caller,
    Callees,
}

impl Front {
    /// The address the caller calls at, and the one every other party is dialled from.
    fn addresses(self) -> (&'static str, &'static str) {
        match self {
            Self::OneProxy => (OUTSIDE, OUTSIDE),
            Self::TwoProxies(Lost::Caller) => (OUTSIDE, OTHER_OUTSIDE),
            Self::TwoProxies(Lost::Callees) => (OTHER_OUTSIDE, OUTSIDE),
        }
    }

    /// Whether the first of `entries` past the place `last` between a proxy and a party of
    /// the lost side goes to that party: whoever holds its address has to find it.
    pub(super) fn is_written_first(self, entries: &[RecordedSipEntry], last: Option<u64>) -> bool {
        let Self::TwoProxies(lost) = self else { return false };
        let is_lost = |at: SocketAddr| {
            let party = parties::addresses().into_iter().find(|(_, address)| *address == at);
            party.is_some_and(|(name, _)| (name == "alice") == (lost == Lost::Caller))
        };
        let later = entries.iter().filter(|e| Some(e.seq) > last);
        let first = later.filter(|e| is_lost(e.from) || is_lost(e.to)).min_by_key(|e| e.seq);
        first.is_some_and(|e| is_lost(e.to))
    }

    /// What it adds to the name of a shape's cells.
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::OneProxy => "",
            Self::TwoProxies(Lost::Caller) => "-caller",
            Self::TwoProxies(Lost::Callees) => "-callees",
        }
    }
}

/// Run `shape` with no incident over UDP then over `transport`, each held to every check of
/// a cell. Panics where a party, or a CDR, tells the two apart.
pub fn uncut_over(shape: &dyn SweepShape, transport: Transport) {
    let level = SyncLevel::Applied;
    let datagrams = baseline(shape, level).observed;
    let on_connections =
        baseline(&OnConnections { shape, transport, front: Front::OneProxy }, level).observed;
    let found = uncut::differences_of_a_bystander(&datagrams, &on_connections);
    let (id, transport) = (shape.id(), transport.in_via());
    assert!(found.is_empty(), "[{id} over {transport}] not as over UDP: {}", found.join("; "));
}

/// `shape`, its parties and its legs over `transport`.
pub(super) struct OnConnections<'a> {
    pub shape: &'a dyn SweepShape,
    pub transport: Transport,
    pub front: Front,
}

impl SweepShape for OnConnections<'_> {
    fn id(&self) -> &'static str {
        self.shape.id()
    }

    fn connections(&self) -> Option<Transport> {
        Some(self.transport)
    }

    fn front(&self) -> Front {
        self.front
    }

    fn recipe(&self) -> ClusterRecipe {
        let mut recipe = self.shape.recipe();
        let (decision, transport) = (recipe.decision.clone(), self.transport);
        let address = self.front.addresses().1.parse().expect("an address");
        let home = home_named_after(&Outside { transport, address });
        recipe.decision = Arc::new(move |worker| {
            Arc::new(DialsOver { transport, home: home.clone(), engine: decision(worker) })
        });
        recipe
    }

    fn scenario(&self) -> Box<dyn ActorScenario> {
        self.shape.scenario()
    }

    fn shared_callees(&self) -> Vec<(&'static str, &'static str)> {
        self.shape.shared_callees()
    }

    fn call_env(&self, env: &mut CallEnv<'_>) {
        env.via = self.front.addresses().0.parse().expect("an address");
        self.shape.call_env(env);
    }

    fn replication_delay_ms(&self) -> u64 {
        self.shape.replication_delay_ms()
    }

    fn service_deadlines(&self) -> Vec<ServiceDeadline> {
        self.shape.service_deadlines()
    }

    fn service_answers_after(&self) -> Duration {
        self.shape.service_answers_after()
    }

    fn splits_unhealed(&self) -> bool {
        self.shape.splits_unhealed()
    }

    fn check_cdr(&self, cdr: &CdrRecord) -> Result<(), String> {
        self.shape.check_cdr(cdr)
    }
}

/// What `engine` decides, every leg over `transport`, from the address `home` is named after.
struct DialsOver {
    transport: Transport,
    home: String,
    engine: Arc<dyn CallDecisionEngine>,
}

impl DialsOver {
    /// Over TLS the leg names its peer: behind the proxy a worker knows nobody by an address.
    fn dial(&self, to: &mut SipDestination) {
        to.transport = Some(self.transport.in_via().to_ascii_lowercase());
        to.home = Some(self.home.clone());
        to.peer = self.peer_at(&to.host, to.port.unwrap_or(SipDestination::DEFAULT_PORT));
    }

    fn peer_at(&self, host: &str, port: u16) -> Option<String> {
        let at = SocketAddr::new(host.parse().expect("an address"), port);
        (self.transport == Transport::Tls).then(|| PeersByAddress::name_of(at))
    }

    /// Both legs `request` has the announcement service dial.
    fn dial_announced(&self, request: &mut serde_json::Value) {
        for party in ["mrf", "dest"] {
            let port = request[format!("{party}_port")].as_u64().and_then(|p| p.try_into().ok());
            let host = request[format!("{party}_host")].as_str().expect("a host");
            let peer = self.peer_at(host, port.expect("a port"));
            request[format!("{party}_home")] = self.home.clone().into();
            request[format!("{party}_peer")] = peer.into();
        }
    }

    fn treat(&self, mut treatment: CallTreatment) -> CallTreatment {
        if let CallTreatment::Route(route) = &mut treatment {
            self.dial(&mut route.destination);
            if let Some(request) = route.service_ext.get_mut(announcement::EXT_KEY) {
                self.dial_announced(request);
            }
        }
        treatment
    }
}

#[async_trait]
impl CallDecisionEngine for DialsOver {
    async fn new_call(&self, req: NewCallRequest) -> Result<NewCallResponse, CallDecisionError> {
        self.engine.new_call(req).await.map(|decided| self.treat(decided))
    }

    async fn new_call_under(
        &self,
        origin: NewCallOrigin,
        req: NewCallRequest,
    ) -> Result<NewCallResponse, CallDecisionError> {
        self.engine.new_call_under(origin, req).await.map(|decided| self.treat(decided))
    }

    async fn call_failure(
        &self,
        req: CallFailureRequest,
    ) -> Result<CallFailureResponse, CallDecisionError> {
        self.engine.call_failure(req).await.map(|decided| self.treat(decided))
    }

    async fn call_failure_under(
        &self,
        origin: NewCallOrigin,
        invite: NewCallRequest,
        req: CallFailureRequest,
    ) -> Result<CallFailureResponse, CallDecisionError> {
        let decided = self.engine.call_failure_under(origin, invite, req).await;
        decided.map(|decided| self.treat(decided))
    }

    async fn call_refer(
        &self,
        req: CallReferRequest,
    ) -> Result<CallReferResponse, CallDecisionError> {
        let mut decided = self.engine.call_refer(req).await?;
        if let CallReferResponse::Allow { destination, .. } = &mut decided {
            self.dial(destination);
        }
        Ok(decided)
    }

    async fn call_release(
        &self,
        req: CallReleaseRequest,
    ) -> Result<CallReleaseResponse, CallDecisionError> {
        let mut decided = self.engine.call_release(req).await?;
        if let CallReleaseResponse::Route(route) = &mut decided {
            self.dial(&mut route.destination);
        }
        Ok(decided)
    }
}
