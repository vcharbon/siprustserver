//! The shared decoder for **route-shaped internal-event payloads** (built by
//! the router's `route_result_payload`) and the parity actions both async
//! route folds — `failover-create-leg` (`call-failure-result`) and
//! `release-reroute` (`call-release-result`) — must apply identically. One
//! parser + one parity-action builder so the folds cannot drift from each
//! other or from the initial `apply_route`. The admit a fold carries is the
//! router's to apply before any rule reads it (`crate::limiter::report`).

use call::{CallModelState, TimerKey, TimerType};

use b2bua_sdk::header_update::{payload_adds, payload_lines};
use b2bua_sdk::lifecycle::{AttemptOpening, RouteAnswer};
use b2bua_sdk::model::{Body, RuleAction, RuleContext, TimerDelay};

use crate::rules::relay::{body_making_no_offer, named_home, StatedHome, UnknownHome};
use sip_message::SipRequest;

/// Whether a decision fold has landed on a call already going away — the
/// call-scoped clause of [`call::helpers::leg_is_going_away`]. A `/call/new`
/// result (route or reject, any outcome) applied to a `Terminating`/
/// `Terminated` call is moot: the caller already holds its final, so the fold
/// drives no forward progress — no new leg toward a callee whose caller is
/// gone, no second final on the a-leg's completed transaction (RFC 3261
/// §17.2.1). The termination in progress owns the teardown; the admit a route
/// fold carries was applied to the call before the rules read it.
pub fn fold_lands_on_going_away_call(ctx: &RuleContext) -> bool {
    matches!(ctx.call.state(), CallModelState::Terminating | CallModelState::Terminated)
}

/// Parse a `call-failure-result` payload's `update_headers` object into the
/// `(name, line-or-removal)` pairs the response/leg builders consume — one pair
/// per stated line, in the stated order.
pub fn parse_header_updates(payload: &serde_json::Value) -> Vec<(String, Option<String>)> {
    payload_lines(payload.get("update_headers"))
}

/// The decoded fields of a route-shaped payload.
pub struct RouteFold {
    pub destination: (String, u16),
    /// The home `destination.home` names (ADR-0080), and the transport
    /// `destination.transport` does.
    pub home: Option<String>,
    pub transport: Option<String>,
    /// The peer `destination.peer` names (ADR-0087).
    pub peer: Option<String>,
    pub new_ruri: Option<String>,
    pub new_from: Option<String>,
    pub new_to: Option<String>,
    /// The ring deadline of the leg the fold dials.
    pub no_answer: call::Deadline,
    pub callback_context: Option<String>,
    pub header_updates: Vec<(String, Option<String>)>,
    /// The adds of the payload's `update_headers`, yielding to the INVITE as
    /// minted.
    pub header_adds: Vec<(String, Vec<String>)>,
    pub features: Option<call::features::FeatureActivations>,
    pub service_ext: call::ExtMap,
    /// `Some` (possibly empty) = the route owns the call's registry; the
    /// emitter (`callouts::route_result_payload`) always writes the list.
    /// `None` = the value does not read as a list of events, a malformed fold
    /// that leaves the registry untouched rather than clearing it.
    pub subscriptions: Option<Vec<call::ReleaseEventKind>>,
    /// `update_body` wire shape: absent = keep A's INVITE body, null = drop
    /// (`Some(vec![])`), string = substitute.
    pub body_override: Option<Vec<u8>>,
    /// `attach_parts`: the parts sent beside the session description the leg
    /// is dialled with (`BodyUpdate::AttachParts`), alone on a leg dialled with
    /// none; absent = none attached.
    pub attach_parts: Option<Vec<sip_message::MultipartPart>>,
}

/// What `payload`'s destination states of the home its leg is dialled from.
pub fn stated_home(payload: &serde_json::Value) -> StatedHome<'_> {
    let destination = payload.get("destination");
    let text = |name: &str| destination.and_then(|d| d.get(name)).and_then(|v| v.as_str());
    StatedHome { name: text("home"), transport: text("transport"), peer: text("peer") }
}

/// Parse a route-shaped payload. `None` only when the mandatory
/// `destination.host` is missing (a malformed fold).
pub fn parse_route_fold(payload: &serde_json::Value) -> Option<RouteFold> {
    let host = payload
        .get("destination")
        .and_then(|d| d.get("host"))
        .and_then(|v| v.as_str())?
        .to_string();
    // Absent ⇒ RFC 3261 §19.1.2's 5060; stated-but-no-port ⇒ no fold, so the
    // reroute never dials 5060 on a host the decision did not name. The
    // payload is this stack's own round-trip of a typed `Option<u16>`
    // (`callouts::route_payload`), so the refusal is unreachable by
    // construction — it is the reader's contract, not a live branch.
    let port =
        crate::decision::read_stated_port(payload.get("destination").and_then(|d| d.get("port")))?;
    let features: Option<call::features::FeatureActivations> =
        payload.get("features").and_then(|v| serde_json::from_value(v.clone()).ok());
    let StatedHome { name: home, transport, peer } = stated_home(payload);
    Some(RouteFold {
        destination: (host, port),
        home: home.map(str::to_string),
        transport: transport.map(str::to_string),
        peer: peer.map(str::to_string),
        new_ruri: payload.get("new_ruri").and_then(|v| v.as_str()).map(str::to_string),
        new_from: payload.get("new_from").and_then(|v| v.as_str()).map(str::to_string),
        new_to: payload.get("new_to").and_then(|v| v.as_str()).map(str::to_string),
        no_answer: crate::decision::no_answer_deadline(
            payload.get("no_answer_ms").and_then(|v| v.as_i64()),
            features.as_ref(),
        ),
        callback_context: payload
            .get("callback_context")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        header_updates: parse_header_updates(payload),
        header_adds: payload_adds(payload.get("update_headers")),
        features,
        service_ext: parse_service_ext(payload),
        subscriptions: payload
            .get("subscriptions")
            .and_then(|v| serde_json::from_value(v.clone()).ok()),
        body_override: match payload.get("update_body") {
            None => None,
            Some(serde_json::Value::Null) => Some(Vec::new()),
            Some(serde_json::Value::String(s)) => Some(s.clone().into_bytes()),
            Some(_) => None,
        },
        attach_parts: payload
            .get("attach_parts")
            .and_then(|v| serde_json::from_value(v.clone()).ok()),
    })
}

impl RouteFold {
    /// The home the fold's leg is dialled from, as its action names it. One
    /// the node does not serve is named as stated, which no home bears: the
    /// dial refuses it.
    pub fn dialled_from(&self, ctx: &RuleContext) -> Option<String> {
        let stated = StatedHome {
            name: self.home.as_deref(),
            transport: self.transport.as_deref(),
            peer: self.peer.as_deref(),
        };
        let caller = ctx.call.a_leg().home.as_deref();
        named_home(ctx.config, stated, caller).unwrap_or_else(|UnknownHome(stated)| Some(stated))
    }

    /// The attempt the fold's leg opens for `cause`: the fold's label and
    /// service slices, as its services read them, ringing the fold's deadline.
    pub fn attempt(
        &self,
        cause: call::AttemptCause,
        payload: &serde_json::Value,
    ) -> AttemptOpening {
        AttemptOpening::new(
            cause,
            RouteAnswer { label: parse_label(payload), service_ext: self.service_ext.clone() },
        )
        .ringing(self.no_answer)
    }

    /// The body of a leg dialled while A awaits her final: A's INVITE body
    /// beside the attached parts, the substitute, or `None` to relay A's body.
    pub fn leg_body(&self, ctx: &RuleContext) -> Option<Body> {
        match (&self.attach_parts, &self.body_override) {
            (Some(parts), _) => Some(
                Body::from_leg(
                    ctx.call.a_leg_invite().body.clone(),
                    ctx.call.a_leg().leg_id.clone(),
                )
                .with_parts(parts.clone()),
            ),
            (None, Some(bytes)) => Some(Body::own(bytes.clone(), None)),
            (None, None) => None,
        }
    }

    /// The body of a leg dialled once A is answered, `her_invite` being the
    /// INVITE she called with. It makes no offer of hers, whose description may
    /// be of a session she holds no longer (ADR-0074): the attached parts alone,
    /// the substitute as the route states it, or her body less its description.
    /// `None` relays her body, which makes no offer.
    pub fn body_past_her_answer(&self, her_invite: &SipRequest) -> Option<Body> {
        match (&self.attach_parts, &self.body_override) {
            (Some(parts), _) => Some(Body::own(Vec::new(), None).with_parts(parts.clone())),
            (None, Some(bytes)) => Some(Body::own(bytes.clone(), None)),
            (None, None) => body_making_no_offer(her_invite),
        }
    }
}

/// The decision's `label` on a fold payload, read by the router's fold mark
/// (`decision_log::fold_decided`): absent (or not a string) = none.
pub fn parse_label(payload: &serde_json::Value) -> Option<String> {
    payload.get("label").and_then(|v| v.as_str()).map(str::to_string)
}

/// The decision's `service_ext` on a fold payload — a reject's, a redirect's or
/// a release's, merged as a route's are; a core-reserved key is not a service
/// slice (ADR-0016).
pub fn parse_service_ext(payload: &serde_json::Value) -> call::ExtMap {
    payload
        .get("service_ext")
        .and_then(|v| v.as_object())
        .map(|m| {
            m.iter()
                .filter(|(k, _)| !crate::rules::relay::is_core_reserved_ext(k))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        })
        .unwrap_or_default()
}

/// The output-parity bookkeeping actions BOTH async route folds emit before
/// their `CreateLeg` — what the initial `apply_route` applies at route time:
/// features (incl. the GlobalDuration re-arm), service_ext merge and the
/// release-subscription registry. The limiter state is the router's, applied
/// from the fold's admit before the rules read it; the refresh cadence of a
/// counted call follows from it (`limiter::call::arm_refresh`). The
/// maximum duration is held as the initial route holds it
/// (`decision::route_fold::hold_max_duration`).
pub fn route_fold_parity_actions(fold: &RouteFold, ctx: &RuleContext) -> Vec<RuleAction> {
    let mut actions = Vec::new();
    if let Some(mut f) = fold.features.clone() {
        crate::decision::route_fold::hold_max_duration(&mut f.platform);
        // Re-arm the duration cap from the reroute's features, as the initial
        // path does at route time (ScheduleTimer id-dedups) — under the same
        // anchor: with the cap anchored at the answer, the answer this fold leads
        // to arms it (`MaxDurationAnchor`).
        if f.platform.arms_cap_at_creation(ctx.config.setup_timeout_ms) {
            actions.push(RuleAction::arm(
                TimerKey::call(TimerType::GlobalDuration),
                TimerDelay::millis(f.platform.max_duration_ms),
            ));
        }
        actions.push(RuleAction::SetFeatures { features: f });
    }
    if !fold.service_ext.is_empty() {
        actions.push(RuleAction::MergeCallExt { ext: fold.service_ext.clone() });
    }
    if let Some(events) = &fold.subscriptions {
        // The latest applied route OWNS the registry (empty clears), exactly
        // like `apply_route` on the initial path.
        actions.push(RuleAction::SetSubscriptions { events: events.clone() });
    }
    actions
}
