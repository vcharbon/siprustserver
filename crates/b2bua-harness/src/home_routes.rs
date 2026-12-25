//! A decision engine that routes each call by the home its caller's INVITE
//! arrived on (ADR-0080): a plan of destinations per arrival home, each on a
//! home of the node, the first dialled at the new-call consult and each next
//! one at a failure consult.

use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use b2bua::decision::test_adapter::{default_call_refer, reject, route_to, ReferOutcome};
use b2bua::decision::{
    CallDecisionEngine, CallDecisionError, CallFailureRequest, CallFailureResponse,
    CallReferRequest, CallReferResponse, CallReleaseRequest, CallReleaseResponse, CallTreatment,
    NewCallOrigin, NewCallRequest, NewCallResponse, RouteDecision,
};

use crate::{B2buaSut, B2buaSutBuilder};

/// The leg id of a call's caller: every other leg of its record is one the
/// call dialled.
const CALLER_LEG: &str = "a";

/// The destinations a call is dialled to by the home its caller's INVITE
/// arrived on, each on the home it names; a call arriving on a home with no
/// plan is rejected 404. A REFER is refused 501 unless transfers are on.
#[derive(Clone, Debug)]
pub struct HomeRoutes {
    first: String,
    plans: Vec<(String, Vec<(SocketAddr, String)>)>,
    max_duration_ms: Option<i64>,
    transfers: bool,
    keep_ruri: bool,
}

impl HomeRoutes {
    /// No plan yet, on a node whose first home is named `first`.
    pub fn new(first: &str) -> Self {
        Self {
            first: first.to_string(),
            plans: Vec::new(),
            max_duration_ms: None,
            transfers: false,
            keep_ruri: false,
        }
    }

    /// Every route processes a REFER (RFC 3515), each transfer decided by the
    /// `X-Api-Call` instruction its REFER carries, as
    /// [`default_call_refer`] reads it.
    pub fn transfers(mut self) -> Self {
        self.transfers = true;
        self
    }

    /// Every route keeps the caller's Request-URI on the dialled leg: it
    /// names no new one.
    pub fn keeping_ruri(mut self) -> Self {
        self.keep_ruri = true;
        self
    }

    /// Every route bounds its call to `ms` from its answer. Default: the
    /// route's own default.
    pub fn max_duration_ms(mut self, ms: i64) -> Self {
        self.max_duration_ms = Some(ms);
        self
    }

    /// A call arriving on the home `arrival` is next dialled to `dest` on the
    /// home `on`: the first such line is its first route, each further one
    /// the route its failure consult gives after the one before failed.
    pub fn route(mut self, arrival: &str, dest: SocketAddr, on: &str) -> Self {
        let next = (dest, on.to_string());
        match self.plans.iter_mut().find(|(home, _)| home == arrival) {
            Some((_, plan)) => plan.push(next),
            None => self.plans.push((arrival.to_string(), vec![next])),
        }
        self
    }

    /// The `attempt`-th route of the call from `origin`, if its plan has one.
    fn route_of(&self, origin: &NewCallOrigin, attempt: usize) -> Option<RouteDecision> {
        let arrival = origin.home.as_deref().unwrap_or(&self.first);
        let (_, plan) = self.plans.iter().find(|(home, _)| home == arrival)?;
        let (dest, on) = plan.get(attempt)?;
        let mut route = route_to(&dest.ip().to_string(), dest.port());
        route.destination = route.destination.on_home(on.as_str());
        route.callback_context = Some("home-routes".into());
        if let Some(ms) = self.max_duration_ms {
            route.features.platform.max_duration_ms = ms;
        }
        if self.transfers {
            route.features.refer = Some(call::features::ReferFeature::default());
        }
        if self.keep_ruri {
            route.new_ruri = None;
        }
        Some(route)
    }
}

impl B2buaSut {
    /// Builder for a B2BUA whose first home is the one `routes` names and
    /// whose calls `routes` routes by the home they arrive on.
    pub fn route_by_home(routes: HomeRoutes) -> B2buaSutBuilder {
        let first = routes.first.clone();
        Self::builder(Arc::new(routes)).first_home(&first)
    }
}

#[async_trait]
impl CallDecisionEngine for HomeRoutes {
    async fn new_call(&self, _req: NewCallRequest) -> Result<NewCallResponse, CallDecisionError> {
        Ok(reject(404, "Not Found"))
    }

    async fn new_call_under(
        &self,
        origin: NewCallOrigin,
        _req: NewCallRequest,
    ) -> Result<NewCallResponse, CallDecisionError> {
        Ok(self.route_of(&origin, 0).map_or_else(|| reject(404, "Not Found"), CallTreatment::Route))
    }

    async fn call_failure(
        &self,
        _req: CallFailureRequest,
    ) -> Result<CallFailureResponse, CallDecisionError> {
        Ok(CallTreatment::Relay { label: None })
    }

    async fn call_failure_under(
        &self,
        origin: NewCallOrigin,
        _invite: NewCallRequest,
        req: CallFailureRequest,
    ) -> Result<CallFailureResponse, CallDecisionError> {
        let dialled = req.snapshot.legs.iter().filter(|leg| leg.leg_id != CALLER_LEG).count();
        Ok(self
            .route_of(&origin, dialled)
            .map_or(CallTreatment::Relay { label: None }, CallTreatment::Route))
    }

    async fn call_refer(
        &self,
        req: CallReferRequest,
    ) -> Result<CallReferResponse, CallDecisionError> {
        if self.transfers {
            return match default_call_refer(&req) {
                ReferOutcome::Allow(answer) => Ok(*answer),
                ReferOutcome::Error | ReferOutcome::Hang => {
                    Err(CallDecisionError::Unavailable("no transfer outcome scripted".into()))
                }
            };
        }
        Ok(CallReferResponse::Reject {
            code: 501,
            reason: Some("Not Implemented".into()),
            label: None,
        })
    }

    async fn call_release(
        &self,
        _req: CallReleaseRequest,
    ) -> Result<CallReleaseResponse, CallDecisionError> {
        Ok(CallReleaseResponse::Release {
            label: None,
            service_ext: Default::default(),
            headers: Vec::new(),
        })
    }
}
