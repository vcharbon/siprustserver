//! A shape of the sweep with every party on a connection to the front proxy and every leg
//! dialled over it, but those a service dials by itself. Its parties see what they see over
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
use sip_net_testkit::PeersByAddress;

use super::{baseline, uncut, ServiceDeadline, SweepShape};
use crate::cluster::{ClusterRecipe, OUTSIDE};

/// Run `shape` with no incident over UDP then over `transport`, each held to every check of
/// a cell. Panics where a party, or a CDR, tells the two apart.
pub fn uncut_over(shape: &dyn SweepShape, transport: Transport, level: SyncLevel) {
    let datagrams = baseline(shape, level).observed;
    let on_connections = baseline(&OnConnections { shape, transport }, level).observed;
    let found = uncut::differences_of_a_bystander(&datagrams, &on_connections);
    let (id, transport) = (shape.id(), transport.in_via());
    assert!(found.is_empty(), "[{id} over {transport}] not as over UDP: {}", found.join("; "));
}

/// `shape`, its parties and its legs over `transport`.
struct OnConnections<'a> {
    shape: &'a dyn SweepShape,
    transport: Transport,
}

impl SweepShape for OnConnections<'_> {
    fn id(&self) -> &'static str {
        self.shape.id()
    }

    fn dials_by_itself(&self) -> bool {
        self.shape.dials_by_itself()
    }

    fn connections(&self) -> Option<Transport> {
        Some(self.transport)
    }

    fn recipe(&self) -> ClusterRecipe {
        let mut recipe = self.shape.recipe();
        let (decision, transport) = (recipe.decision.clone(), self.transport);
        recipe.decision =
            Arc::new(move |worker| Arc::new(DialsOver { transport, engine: decision(worker) }));
        recipe
    }

    fn scenario(&self) -> Box<dyn ActorScenario> {
        self.shape.scenario()
    }

    fn shared_callees(&self) -> Vec<(&'static str, &'static str)> {
        self.shape.shared_callees()
    }

    fn call_env(&self, env: &mut CallEnv<'_>) {
        env.via = OUTSIDE.parse().expect("an address");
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

/// What `engine` decides, every leg over `transport`.
struct DialsOver {
    transport: Transport,
    engine: Arc<dyn CallDecisionEngine>,
}

impl DialsOver {
    /// Over TLS the leg names its peer: behind the proxy a worker knows nobody by an address.
    fn dial(&self, to: &mut SipDestination) {
        to.transport = Some(self.transport.in_via().to_ascii_lowercase());
        if self.transport == Transport::Tls {
            let port = to.port.unwrap_or(SipDestination::DEFAULT_PORT);
            let at = to.host.parse().map(|ip| SocketAddr::new(ip, port)).expect("an address");
            to.peer = Some(PeersByAddress::name_of(at));
        }
    }

    fn treat(&self, mut treatment: CallTreatment) -> CallTreatment {
        if let CallTreatment::Route(route) = &mut treatment {
            self.dial(&mut route.destination);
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

/// Every shape listed, run uncut over TCP and over TLS ([`uncut_over`]).
#[macro_export]
macro_rules! over_connections {
    ( $( $name:ident => $shape:expr ),+ $(,)?) => {
        mod over_connections {
            #[allow(unused_imports)]
            use super::*;
            use $crate::sweep::{uncut_over, SyncLevel};
            $(
                mod $name {
                    use super::*;
                    #[test]
                    fn tcp() {
                        uncut_over(&$shape, $crate::Transport::Tcp, SyncLevel::Applied);
                    }
                    #[test]
                    fn tls() {
                        uncut_over(&$shape, $crate::Transport::Tls, SyncLevel::Applied);
                    }
                }
            )+
        }
    };
}
