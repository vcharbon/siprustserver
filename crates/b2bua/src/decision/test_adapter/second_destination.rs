//! A decision backend of two fixed destinations: every call goes to the
//! first, and to the second when the first fails as the backend is told to
//! fail over on. The routes are the backend's own, so the caller's INVITE
//! says nothing of them.

use call::features::FeatureActivations;
use call::LimiterEntry;

use super::{route_to, routed_ruri, CallTreatment, NewCallResponse, ScriptedDecisionEngine};

/// The destination a failed call goes to, and what fails the first one.
#[derive(Debug, Clone, PartialEq)]
pub struct SecondDestination {
    pub host: String,
    pub port: u16,
    /// The refusals of the first destination the call fails over on; it
    /// relays any other. A first destination that times out, whether it rang
    /// or answered nothing, always fails over.
    pub failover_on: Vec<u16>,
    /// How long the first destination may ring, in ms; `None` leaves it to
    /// the platform's setup deadline.
    pub no_answer_ms: Option<i64>,
    /// The same of the second destination.
    pub second_no_answer_ms: Option<i64>,
    /// What the route to either destination activates; `None` leaves what
    /// [`route_to`] states.
    pub features: Option<FeatureActivations>,
}

/// The context of a call on its second destination; on its first, the
/// Request-URI the second one is asked by.
const NONE_LEFT: &str = "";

impl ScriptedDecisionEngine {
    /// Route every call to `host:port`, then to `second` where it fails over,
    /// the user the call dialled kept, `stress` attached to each route. The
    /// second destination's own failure is relayed.
    pub fn route_all_with_second(
        host: impl Into<String>,
        port: u16,
        second: SecondDestination,
        stress: Option<LimiterEntry>,
    ) -> Self {
        let host = host.into();
        let next = (second.host.clone(), second.port, stress.clone());
        let (second_no_answer_ms, features) = (second.second_no_answer_ms, second.features.clone());
        Self::builder()
            .fallback(move |req| {
                let mut route = route_to(&host, port);
                route.new_ruri = Some(routed_ruri(req, &host, port));
                route.no_answer_ms = second.no_answer_ms;
                route.features = second.features.clone().unwrap_or(route.features);
                route.call_limiter.extend(stress.clone());
                route.callback_context = Some(routed_ruri(req, &second.host, second.port));
                NewCallResponse::Route(route)
            })
            .on_failure(move |req| {
                let relay = CallTreatment::Relay { label: None };
                let kept =
                    req.failure.status_code.is_some_and(|s| !second.failover_on.contains(&s));
                let left = req.callback_context.clone().filter(|next| next != NONE_LEFT);
                let Some(ruri) = left.filter(|_| !kept) else { return relay };
                let (host, port, stress) = &next;
                let mut route = route_to(host, *port);
                route.new_ruri = Some(ruri);
                route.no_answer_ms = second_no_answer_ms;
                route.features = features.clone().unwrap_or(route.features);
                route.call_limiter.extend(stress.clone());
                route.callback_context = Some(NONE_LEFT.into());
                CallTreatment::Route(route)
            })
            .build()
    }
}
