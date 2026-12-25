//! The initial INVITE's consult (ADR-0052 §7): the trace intake, the decision
//! round trip with the clock readings around it, and the route applied with
//! its admit, each step between two awaits a fold of
//! [`crate::initial_invite`]. Every await runs under the turn's
//! [`SetupBudget`], and a cut ends as an unavailable decision does. A setup its
//! caller CANCELed before its turn ran asks the decision engine nothing
//! ([`cancelled_setup`]); one CANCELed during the round trip keeps the decision
//! unapplied ([`Consulted::Cancelled`]).

use call::{Call, Direction};
use sip_clock::Clock;
use sip_message::SipRequest;

use crate::config::B2buaConfig;
use crate::consult_budget;
use crate::decision::apply_route::apply_route;
use crate::decision::route_fold::Routed;
use crate::decision::{DeadlineDecisionEngine, NewCallOrigin, NewCallResponse};
use crate::effects::{HandlerEffects, HandlerResult};
use crate::initial_invite::{build_request, setup_event, treatment, Initial};
use crate::limiter::LimiterWorker;
use crate::owners::Owners;
use crate::rules::{seed_services, ActionExecutor, ServiceDef};
use crate::setup_budget::SetupBudget;
use crate::trace;
use crate::turn_scope::TurnScope;

/// The initial-INVITE turn of a setup its caller CANCELed before the turn ran:
/// the call opens its trace (ADR-0026), and nothing else happens — no
/// decision request, no limiter admit, no wire effect. The `Cancelled` turn
/// queued behind it ends the call with its Cancel CDR.
pub fn cancelled_setup(
    mut call: Call,
    a_invite: &SipRequest,
    invite_wire: &[u8],
    now_ms: i64,
) -> HandlerResult {
    trace::intake::activate(&mut call, a_invite, invite_wire, now_ms);
    HandlerResult { call, effects: HandlerEffects::new() }
}

/// What the initial consult resolved.
pub enum Consulted {
    /// The decision applied and the services seeded: the turn's result.
    Applied(Box<HandlerResult>),
    /// The caller CANCELed while the consult ran (the transaction layer took
    /// its 487): the call as the decision left it, before any service's
    /// `init`, its effects never sent.
    Cancelled(Box<Call>),
}

/// Run the initial-INVITE decision + route/reject. `call` must already carry the
/// a-leg (from [`crate::initial_invite::build_initial_call_on`]), and `a_invite` is
/// its snapshot rebuilt; `invite_wire` is the datagram it arrived as, which only
/// the router holds (the call carries a header snapshot, not bytes). `now_ms` is
/// the turn's instant (the INVITE's on the initial turn): the decision and the
/// route read it, so the setup deadlines run from it. `clock` measures the
/// decision round trip, and the services seed at its reading once the route is
/// applied, so a deadline a seed arms runs from the legs it dials. `budget`
/// bounds every await of the consult and the failover chain behind it, and what
/// it took by then is charged to the call ([`consult_budget`]); a re-asked
/// call's runs from its re-ask, so the first asking's time is not charged.
/// With the `media` feature, `anchor`, when the worker is given a media
/// relay, grants a routed call its session before the route is applied, so
/// the INVITE it dials names the relay (`anchor::allocated`). `cancelled`
/// reads whether the caller CANCELed the setup; it is read once, after the
/// consult's last await. `config` is what the call's turn reads, under its
/// pin when it pins a generation; the decision is handed the pin itself and
/// the INVITE's source, both from `call`'s record ([`NewCallOrigin::of`]).
#[allow(clippy::too_many_arguments)]
pub async fn handle_initial_invite(
    mut call: Call,
    a_invite: &SipRequest,
    decision: &DeadlineDecisionEngine,
    limiter: &LimiterWorker,
    #[cfg(feature = "media")] anchor: Option<crate::anchor::Anchoring<'_>>,
    config: &B2buaConfig,
    owners: &Owners,
    turn: &mut TurnScope,
    services: &[ServiceDef],
    invite_wire: &[u8],
    clock: &Clock,
    now_ms: i64,
    budget: SetupBudget,
    cancelled: &(dyn Fn() -> bool + Sync),
) -> Consulted {
    let req = build_request(a_invite);

    // ── Trace intake (ADR-0026) ────────────────────────────────────────────
    // The admission chain runs here, once, before the decision round trip, so a
    // sampled call's story starts at its own INVITE. The consult's answer is
    // the other door (an engine force-enable, on this route or a later failover
    // one), and it backfills what it missed.
    trace::intake::activate(&mut call, a_invite, invite_wire, now_ms);
    let mut request_json = trace::intake::request_body(&call, &req);

    let sent_at_ms = clock.now_ms();
    let origin = NewCallOrigin::of(&call);
    let response = decision.new_call_within(origin, req, budget).await;
    let received_at_ms = clock.now_ms();
    if let Ok(NewCallResponse::Route(route)) = &response {
        // The route that turned the trace on arrived after its own request was
        // sent, so rebuild that request: it is derived from the a-leg INVITE, so
        // the rebuilt body IS the body that went out.
        if route.trace && trace::intake::force_enable(&mut call, invite_wire, now_ms) {
            request_json = Some(trace::intake::json_body(&build_request(a_invite)));
        }
    }
    trace::intake::record_new_call(&call, request_json, &response, sent_at_ms, received_at_ms);

    let treated = treatment(call, response, a_invite, config, now_ms);
    #[cfg(feature = "media")]
    let treated = crate::anchor::allocated(anchor, treated, a_invite, config, now_ms, budget).await;
    let (applied, routed) = match treated {
        Initial::Route { call, route } => {
            let applied = apply_route(
                *call,
                *route,
                a_invite,
                invite_wire,
                decision,
                limiter,
                config,
                owners,
                &mut turn.ids,
                clock,
                now_ms,
                budget,
            )
            .await;
            (applied, true)
        }
        Initial::Final(result) => (Routed::final_only(*result), false),
    };
    let Routed { mut result, route } = applied;
    if let Some(took) = budget.elapsed() {
        consult_budget::charge(&mut result.call, call::millis_u64(took));
    }
    if cancelled() {
        return Consulted::Cancelled(Box::new(result.call));
    }
    if !routed {
        return Consulted::Applied(Box::new(result));
    }
    // The route built the Call; now run each service's `init` (ADR-0016 X8),
    // folding any seed (cursor + data + initial actions) through the normal
    // executor. A dormant service (`init` → `None`) and the empty-service list
    // both leave the result untouched.
    let mut exec = ActionExecutor { config, owners, turn, now_ms: clock.now_ms() };
    let setup_event = setup_event(&result.call, a_invite);
    let route = route.as_ref();
    let seeded =
        seed_services(result, route, services, &mut exec, &setup_event, "a", Direction::FromA);
    Consulted::Applied(Box::new(seeded))
}
