//! A "route" decision translated into call state and the outbound b-leg
//! INVITE, in the two folds the admit between them splits it into
//! (ADR-0052 §7): [`up_to_admit`] attaches the features, seeds the service
//! slices and refuses a route the hop budget or the destination allow-list
//! rules out; once the admit is in, [`refused`] records a route the limiter
//! refused and [`admitted`] dials the b-leg it routes to.

use b2bua_sdk::lifecycle::{AttemptOpening, RouteAnswer};
use b2bua_sdk::timer_delay::MAX_DELAY_MS;
use call::features::PlatformActivations;
use call::helpers::{add_originated_b_leg, mark_decision};
use call::{
    AdmitOutcome, AdmitReport, AttemptCause, Call, Deadline, DecisionKind, TerminationCause,
    TimerKey, TimerType,
};
use sip_ids::TurnIds;
use sip_message::header::Unsupported;
use sip_message::SipRequest;

use crate::config::B2buaConfig;
use crate::decision::{header_lines, no_answer_deadline};
use crate::destination_allowlist::admits;
use crate::effects::{
    BufferedObservabilityEffect, HandlerEffects, HandlerResult, OutboundBody, OutboundSipEffect,
};
use crate::initial_invite::{refuse_extension, refuse_interval};
use crate::rules::capabilities;
use crate::rules::relay;
use crate::timer_arm::arm;

use super::schemas::{BodyUpdate, RouteDecision, SipDestination};

/// Bound on chained limiter-reject failovers, so a misconfigured loop
/// (`/call/failure` keeps returning a limited destination) can't recurse
/// forever. Shared with the router's async-failover fold, which runs the same
/// admit → re-consult chain for a failover route.
pub const MAX_LIMITER_FAILOVER: u32 = 5;

/// What a route applied up to its admit leaves.
pub enum Admitting {
    /// The call's final: the route was refused before any admit.
    Final(Box<HandlerResult>),
    /// The route stands, its limiter set still to admit.
    Admit(Box<AdmittingRoute>),
}

/// A route applied up to its admit.
pub struct AdmittingRoute {
    pub call: Call,
    pub fx: HandlerEffects,
    pub route: RouteDecision,
    /// The routing answer the attempt this route opens dials, as its
    /// services read it.
    pub answer: RouteAnswer,
    pub cause: AttemptCause,
    /// The ring deadline the route states.
    pub ring: Deadline,
    /// The chained limiter-reject failovers behind this route (0 for the
    /// initial one).
    pub depth: u32,
    /// The home the leg the route dials lives on, as its record states it
    /// (ADR-0080).
    pub home: Option<String>,
}

/// Apply `route` to `call` (which already carries the a-leg) up to its admit.
/// `depth` counts the chained limiter-reject failovers behind it. The
/// maximum call duration the route states is held to [`MAX_DELAY_MS`]
/// (`hold_max_duration`) before the call and its deadlines read it.
///
/// A destination host that is neither an IP literal nor allow-listed (a bogus
/// host from call-control, a cluster name with no live pod) is refused with a
/// `503`, To-tag, terminate effects and a Reject CDR before any b-leg state or
/// limiter hold exists: the send path would otherwise block on name
/// resolution, and a refused target never acquires a hold. A route naming a
/// home the node does not serve is refused alike (ADR-0080). The caller's leg
/// takes the session timer the route states for her side, and an INVITE asking
/// an interval under that side's floor is refused 422 (ADR-0094).
pub fn up_to_admit(
    mut call: Call,
    mut route: RouteDecision,
    a_invite: &SipRequest,
    config: &B2buaConfig,
    now_ms: i64,
    depth: u32,
) -> Admitting {
    // RFC 3261 §16.3: a request whose hop budget is spent may not be passed on,
    // and a leg this element originates IS passing it on. The decision was still
    // consulted — an INVITE at 0 is a liveness probe the backend is meant to
    // answer — so this only ever fires where the backend routed one anyway, at
    // depth 0, which is what keeps a routing loop through this element finite.
    if sip_message::hops::hops_exhausted(a_invite) {
        return Admitting::Final(Box::new(crate::initial_invite::reject_call(
            call,
            a_invite,
            483,
            Some("Too Many Hops".into()),
            None,
            &[],
            &config.minted_final_advertisement,
            now_ms,
            TerminationCause::Admission,
        )));
    }
    // RFC 3261 §8.1.1.8, §12.1.1: the caller's Contact is the a-leg dialog's
    // remote target, so a route that would establish that dialog with none is
    // refused here, after every refusal that comes first (ADR-0054 §2).
    if a_invite.contacts().is_empty() {
        return Admitting::Final(Box::new(crate::initial_invite::reject_call(
            call,
            a_invite,
            400,
            Some("Bad Request - missing Contact".into()),
            None,
            &[],
            &config.minted_final_advertisement,
            now_ms,
            TerminationCause::Admission,
        )));
    }

    hold_max_duration(&mut route.features.platform);
    // The call-lifetime latch: a failover route that does not restate the
    // withheld option tags cannot restore one — merged before its features
    // replace the standing ones (SetFeatures parity).
    let mut features = route.features.clone();
    features.latch_call_lifetime(call.features.as_deref());
    let kinds_left_out = crate::rules::kinds_held::hold(&mut features);
    call.features = Some(Box::new(features));
    call.callback_context = route.callback_context.clone();
    // Release-event subscription registry: recorded like
    // `features`, so it rides the call record. The latest applied
    // route owns the set (a limiter-reject failover recursion re-enters here
    // and overwrites with ITS route's subscriptions — decision-response
    // parity, same as `features`).
    call.subscriptions = route.subscriptions.clone();

    // The routing answer the attempt this route opens dials, as its services
    // read it.
    let answer = RouteAnswer { label: route.label.clone(), service_ext: route.service_ext.clone() };
    let cause = if depth == 0 { AttemptCause::Route } else { AttemptCause::Failover };
    let ring = no_answer_deadline(route.no_answer_ms, Some(&route.features));

    // Seed per-service ext slices (service-layer activation gate).
    call = super::apply_reject::seed_service_ext(call, std::mem::take(&mut route.service_ext));

    if let Some(floor) = crate::session_timers::latch_caller(&mut call, a_invite) {
        let advertisement = &config.minted_final_advertisement;
        let mut refused = refuse_interval(call, a_invite, floor, advertisement, now_ms);
        refused.effects.buffered.extend(kinds_left_out);
        return Admitting::Final(Box::new(refused));
    }

    let home = relay::dialled_home(config, &call, route.destination.stated_home());
    // ── Destination allow-list: reject non-IP non-allow-listed destinations early ──
    let SipDestination { host, peer, .. } = &route.destination;
    let admitted = admits(host, peer.as_deref(), &config.worker_allowed_target_suffixes);
    let Some(home) = home.ok().filter(|_| admitted) else {
        let mut refused = crate::initial_invite::reject_call(
            call,
            a_invite,
            503,
            Some("Service Unavailable".into()),
            None,
            &[],
            &config.minted_final_advertisement,
            now_ms,
            TerminationCause::Admission,
        );
        refused.effects.buffered.extend(kinds_left_out);
        return Admitting::Final(Box::new(refused));
    };
    let mut fx = HandlerEffects::new();
    fx.buffered.extend(kinds_left_out);
    Admitting::Admit(Box::new(AdmittingRoute { call, fx, route, answer, cause, ring, depth, home }))
}

/// Apply the answer to the admit of the route's whole limiter set
/// (`CallLimiterState::apply_admit`, the fail-open policy the b2bua owns): a
/// sent admit owes the call's release whatever its answer; only an admitted
/// set is counted, and the turn's refresh invariant arms its refresh
/// (`limiter::call::arm_refresh`). The refusing limiter's id when a cap
/// refused the route.
pub fn admit_outcome(call: &mut Call, report: &AdmitReport) -> Option<String> {
    call.limiter.apply_admit(report);
    match &report.outcome {
        // Counted: the turn's refresh arming keeps its lease.
        AdmitOutcome::Admitted => None,
        // Fail open: the call runs uncounted (no refresh). A supersession or
        // a release fence needs another admit or a release of the key, minted
        // this turn: both unreachable (the worker counts a fence under
        // `site="initial"`).
        AdmitOutcome::Unavailable
        | AdmitOutcome::NotSent
        | AdmitOutcome::Superseded { .. }
        | AdmitOutcome::Released => None,
        AdmitOutcome::Rejected { limiter_id, .. } => Some(limiter_id.clone()),
    }
}

/// The route the limiter refused: an attempt that dialled nothing, its call
/// and effects handed to the failover consult.
pub fn refused(route: AdmittingRoute) -> (Call, HandlerEffects) {
    let AdmittingRoute { mut call, mut fx, answer, cause, ring, .. } = route;
    crate::attempts::refuse(&mut call, &mut fx, cause, answer, ring);
    (call, fx)
}

/// What a route decision applied on the setup turn comes to: the turn's
/// result, and the route it applied, the first or the failover that stood in
/// for a refused one.
pub struct Routed {
    pub result: HandlerResult,
    /// The routing answer the setup applied, which the services seeded after
    /// it read (`RuleCall::setup_route`): the admitted route's, its dial made
    /// or deferred to a service. `None` when the call was answered its final
    /// instead.
    pub route: Option<RouteAnswer>,
}

impl Routed {
    /// The call answered its final: no route applied.
    pub fn final_only(result: HandlerResult) -> Self {
        Self { result, route: None }
    }
}

/// Dial the admitted route's b-leg under the attempt it opens, its INVITE
/// leaving at `sent_ms`, after the admission the turn waited on: the INVITE's
/// `Timestamp` and `OutboundInvite::sent_at_ms` read it. A route whose dial a
/// service defers (`defers_routing`, ADR-0016) opens none here: the
/// service's `init` creates the legs (e.g. a media leg toward an MRF, the
/// destination later), and the duration cap and the setup deadline still arm
/// under their anchors. `now_ms` is the turn's timestamp: every CDR
/// entry and the setup deadline and duration cap read it; `owners` are the
/// call's, as the shell states them.
#[allow(clippy::too_many_arguments)]
pub fn admitted(
    route: AdmittingRoute,
    a_invite: &SipRequest,
    config: &B2buaConfig,
    owners: &crate::owners::Owners,
    ids: &mut TurnIds,
    now_ms: i64,
    sent_ms: i64,
) -> Routed {
    let AdmittingRoute { mut call, mut fx, route, answer, cause, ring, depth, home } = route;
    // The route is admitted: it is what the call is handled under from here
    // on, and the leg it dials, or the service that dials for it, is stamped
    // under this mark. A route the hop budget, the destination allow-list or the
    // limiter refused was never applied and is no mark; a limiter failover's
    // route answers no failed leg.
    let kind = if depth == 0 { DecisionKind::Route } else { DecisionKind::FailoverRoute };
    let leg_id = (depth == 0).then(|| "a".to_string());
    mark_decision(&mut call, now_ms, kind, leg_id, route.label.clone());
    let advertisement = &config.minted_final_advertisement;

    if defers_routing(&answer) {
        if let Some(unsupported) = unserved_before_a_service_dials(&call, a_invite) {
            let refused = refuse_extension(call, a_invite, &unsupported, advertisement, now_ms);
            return answered_after_the_fold(fx, refused);
        }
        if route.features.platform.arms_cap_at_creation(config.setup_timeout_ms) {
            arm_global_duration(
                &mut call,
                &mut fx,
                route.features.platform.max_duration_ms,
                now_ms,
            );
        }
        arm_setup_timeout(&mut call, &mut fx, config.setup_timeout_ms, now_ms);
        return Routed { result: HandlerResult { call, effects: fx }, route: Some(answer) };
    }

    // NOTE: a DNS-name b-leg callee (e.g. a headless-StatefulSet `sipp-uas` pod
    // FQDN the UAC injects via `X-Api-Call.destination`) is NOT resolved here. The
    // B2BUA only routes the b-leg to the LB (via the outbound-proxy Route);
    // the LB resolves the Request-URI name to the pod IP and forwards it (kept off
    // the B2BUA so resolution/next-hop selection lives in one place — the proxy).
    // A per-pod name is single-A, so it resolves consistently across retransmits
    // and the call never splits across pods. The R-URI therefore carries the name
    // (set by the decision engine) straight through.
    let leg_id = call::helpers::next_b_leg_id(&call);
    let leg_id = leg_id.as_str();
    let dest = (route.destination.host.clone(), route.destination.port());
    // The decision's header statements (sets of one or more lines, removals).
    // Structural From/To/R-URI go through the typed fields below, never this
    // map (ADR-0017 X2).
    let header_updates: Vec<(String, Option<String>)> =
        route.update_headers.as_ref().map(header_lines).unwrap_or_default();
    // The body the route mints the INVITE with: the a-leg's under `Keep`, its
    // description beside the attached parts under `AttachParts`, none under
    // `Drop`, the substitute (a body of this stack's, typed by its bytes)
    // under `Replace`.
    let body_override = match &route.update_body {
        BodyUpdate::Keep => None,
        BodyUpdate::AttachParts(parts) => Some(
            b2bua_sdk::model::Body::from_leg(a_invite.body().to_vec(), call.a_leg.leg_id.clone())
                .with_parts(parts.clone()),
        ),
        BodyUpdate::Drop => Some(b2bua_sdk::model::Body::own(Vec::new(), None)),
        BodyUpdate::Replace(body) => {
            Some(b2bua_sdk::model::Body::own(body.clone().into_bytes(), None))
        }
    };
    // Whether that INVITE carries an offer: the strategy's withhold and the
    // `fake-prack` delayed-offer fallback both read it.
    let offers_sdp = relay::mints_offer(a_invite, body_override.as_ref());
    let withheld = capabilities::withheld_option_tags(&call, None, a_invite, offers_sdp);
    // A decision field that does not read has no destination behind it: refuse
    // the route rather than originate toward a fabricated address. The
    // caller gets a final (ADR-0022's guarantee holds) and the CDR names the
    // field; the malformed text itself stays off the wire. A stated line the
    // wire cannot carry whole is left off the INVITE and reported.
    let mut skipped = Vec::new();
    let (mut leg, mut effect) = match relay::build_b_leg_on(
        relay::CallMarks::of(&call, owners),
        leg_id,
        a_invite,
        dest,
        route.new_ruri.as_deref(),
        route.new_from.as_deref(),
        route.new_to.as_deref(),
        (config, home.as_deref()),
        ids,
        body_override.as_ref(),
        &header_updates,
        &capabilities::relaying_for_leg(
            &call,
            leg_id,
            capabilities::DIALLED_INVITE,
            a_invite.headers(),
        ),
        crate::rules::charging::minting_arm(&call, leg_id, None),
        &withheld,
        &capabilities::offered_option_tags(&call, None),
        None,
        call.a_leg.invite_final_sent().is_none(),
        sent_ms,
        &mut skipped,
    ) {
        Ok(built) => built,
        Err(err) => return undialled(call, a_invite, &err, fx, advertisement, now_ms),
    };
    effect.from_leg = Some(call.a_leg.leg_id.clone());
    leg.peer = route.destination.stated_home().leg_peer().map(Box::new);

    let dialled_by = match &route.update_body {
        BodyUpdate::Keep | BodyUpdate::AttachParts(_) => None,
        BodyUpdate::Drop | BodyUpdate::Replace(_) => Some(relay::Author::Stack),
    };
    let anchored =
        crate::anchor::anchor_dialled_invite(&mut call, &mut leg, dialled_by, &mut effect);
    if let Err(err) = anchored {
        return undialled(call, a_invite, &err, fx, advertisement, now_ms);
    }
    // The route's adds yield to the INVITE as minted.
    let adds = route.update_headers.as_ref().map(b2bua_sdk::header_update::header_adds);
    let added = crate::rules::stated_headers::add_to_minted(
        &mut leg,
        &mut effect,
        &adds.unwrap_or_default(),
        config,
    );
    match added {
        Ok(refused) => skipped.extend(refused),
        Err(err) => return undialled(call, a_invite, &err, fx, advertisement, now_ms),
    }
    let stamped = crate::rules::stated_headers::held_as_stamped(
        &call,
        leg_id,
        call::LegKind::Destination,
        &effect,
        config,
    );
    if let Err(err) = stamped {
        return undialled(call, a_invite, &err, fx, advertisement, now_ms);
    }
    if let Some(unsupported) = unserved_by_dialling(&call, a_invite, &effect) {
        let refused = refuse_extension(call, a_invite, &unsupported, advertisement, now_ms);
        return answered_after_the_fold(fx, refused);
    }
    fx.buffered.extend(BufferedObservabilityEffect::skipped("routed INVITE", skipped));

    // After the mint read the armed strategy's withhold: the fallback the
    // INVITE was minted under is the one the call now runs.
    disable_fake_prack_on_a_delayed_offer(&mut call, offers_sdp);

    leg.sdp_session = relay::opened(
        &effect,
        match &route.update_body {
            BodyUpdate::Keep | BodyUpdate::AttachParts(_) => relay::Author::Leg(&call.a_leg.leg_id),
            BodyUpdate::Drop | BodyUpdate::Replace(_) => relay::Author::Stack,
        },
    );
    relay::own_dialled_invite(&call, &mut leg, &mut effect);
    crate::session_timers::latch_dialled(&call, &mut leg, None);
    add_originated_b_leg(&mut call, leg, now_ms);
    fx.outbound.push(effect);
    // The leg rings for the attempt's deadline from its first 18x
    // (`ring_deadline`).
    let opening = AttemptOpening::new(cause, answer.clone()).ringing(ring);
    let attempt = crate::attempts::open(&mut call, &mut fx, opening);
    call::helpers::join_attempt(&mut call, attempt, leg_id);

    // Global-duration backstop, armed at *call creation* (not just at answer).
    //
    // A call enters `Active` the moment its a-leg is built (initial_invite), and
    // `confirm-dialog` is what arms GlobalDuration + Keepalive — so a call whose
    // b-leg INVITE never reaches a final response (lost 200, a UAS that drops the
    // INVITE under load, ring-forever) sits `Active` with NEITHER. Its only other
    // reaper is the NoAnswer ring timer, but that is armed *only* when the route
    // supplies `no_answer_ms` (the scripted endurance adapter supplies
    // `None`) and the leg rang. The result: ~0.4% of calls reach `Active` with an empty
    // `call.timers`, so no timer ever fires and they leak forever — surviving past
    // even the 1h GlobalDuration cap because it was never armed (observed:
    // ~1095 ESTABLISHED calls flat for >4h on a never-killed worker).
    //
    // Arming GlobalDuration here gives every call the absolute duration cap as a
    // backstop. `confirm-dialog` (and the promote/18x confirm paths) re-arm the
    // same `GlobalDuration` key at answer with the same `max_duration_ms`, so
    // an answered call is unaffected (the re-arm replaces the instance); a
    // stuck-in-setup call is now reaped at the cap by the existing
    // `max-duration` rule.
    //
    // Under the `Answer` anchor (`MaxDurationAnchor`) the cap bounds the
    // established call only, so it is armed at the answer alone whenever the
    // `SetupTimeout` deadline bounds the setup; with that deadline disabled the
    // creation-time backstop arms as above.
    if route.features.platform.arms_cap_at_creation(config.setup_timeout_ms) {
        arm_global_duration(&mut call, &mut fx, route.features.platform.max_duration_ms, now_ms);
    }
    arm_setup_timeout(&mut call, &mut fx, config.setup_timeout_ms, now_ms);

    Routed { result: HandlerResult { call, effects: fx }, route: Some(answer) }
}

/// The route refused for `err`, the leg it names not dialled (ADR-0022). A
/// refusal for a first-ingress bound the INVITE would pass is the stack's
/// inability to dial the route: the caller is answered the bare 503 of X3,
/// as a failover that cannot dial answers it, and the refusal is counted
/// ([`BufferedObservabilityEffect::LegNotDialled`]), as a caller's own text
/// can reach it. Any other is a decision field that does not read: the
/// caller is answered 500, the field named in the reason phrase and none of
/// its text, and the refusal is logged.
fn undialled(
    call: Call,
    a_invite: &SipRequest,
    err: &relay::UnreadableAddress,
    mut fx: HandlerEffects,
    advertisement: &sip_message::generators::CapabilitySet,
    now_ms: i64,
) -> Routed {
    use crate::initial_invite::reject_call;
    let cause = TerminationCause::Admission;
    let refused = match err.past {
        Some(past) => {
            fx.buffered.push(BufferedObservabilityEffect::LegNotDialled { past });
            reject_call(call, a_invite, 503, None, None, &[], advertisement, now_ms, cause)
        }
        None => {
            tracing::warn!(
                call_ref = %call.call_ref,
                detail = %err.detail(),
                "routing decision refused"
            );
            let phrase = Some(err.to_string());
            reject_call(call, a_invite, 500, phrase, None, &[], advertisement, now_ms, cause)
        }
    };
    answered_after_the_fold(fx, refused)
}

/// `refused`, the final the call is answered once its route is folded, with
/// `fold`, the effects the fold produced (the entries it left out of the
/// call), in front of its own.
fn answered_after_the_fold(mut fold: HandlerEffects, mut refused: HandlerResult) -> Routed {
    fold.extend(std::mem::take(&mut refused.effects));
    refused.effects = fold;
    Routed::final_only(refused)
}

/// Hold the call's maximum duration in `platform` to [`MAX_DELAY_MS`], on
/// every path that sets a call's features (the initial route, a failover or
/// reroute fold, `SetFeatures`): the `GlobalDuration` deadline it arms and
/// the per-call caps that grow with it read the held value.
pub(crate) fn hold_max_duration(platform: &mut PlatformActivations) {
    platform.max_duration_ms = platform.max_duration_ms.min(MAX_DELAY_MS);
}

/// Arm the GlobalDuration absolute-cap backstop on the call, replacing the
/// instance it held, its deadline saturating at the bounds of `i64`.
/// Factored out so the deferred-routing path arms it too.
fn arm_global_duration(
    call: &mut Call,
    fx: &mut HandlerEffects,
    max_duration_ms: i64,
    now_ms: i64,
) {
    let fire_at = now_ms.saturating_add(max_duration_ms);
    arm(call, fx, TimerKey::call(TimerType::GlobalDuration), fire_at);
}

/// Arm the call's setup deadline (`SetupTimeout`), once, under the setup's
/// scope: the initial route's turn is the one turn that runs this, whichever
/// route of its limiter-failover chain lands, so no later attempt extends the
/// caller's total wait. Cancelled at answer (`confirm-dialog` and the
/// promote/18x confirm paths); fired by the CORE `setup-timeout` rule (408 to
/// A, CANCEL pending b-legs). It lives in
/// the call record's ledger, where the transaction layer's initial-INVITE
/// bound does not. A non-positive `setup_timeout_ms` is off; the deadline
/// saturates at the bounds of `i64`.
fn arm_setup_timeout(call: &mut Call, fx: &mut HandlerEffects, setup_timeout_ms: i64, now_ms: i64) {
    if let Some(ms) = Deadline::of_millis(Some(setup_timeout_ms)).millis() {
        arm(call, fx, TimerKey::setup(TimerType::SetupTimeout), now_ms.saturating_add(ms));
    }
}

/// Whether a service slice the applied route states asks the framework to
/// defer normal destination routing (its `defer_routing` flag is `true`), so
/// the owning service's `init` creates the legs instead (ADR-0016). A slice an
/// earlier, refused route left on `call.ext` defers nothing; a core-reserved
/// key is no slice. Generic — no service is named here.
pub(crate) fn defers_routing(answer: &RouteAnswer) -> bool {
    answer.service_ext.iter().any(|(key, slice)| {
        !crate::rules::relay::is_core_reserved_ext(key)
            && slice.get("defer_routing").and_then(|d| d.as_bool()) == Some(true)
    })
}

/// The `fake-prack` delayed-offer fallback: an INVITE with no offer leaves
/// the stack nothing to acknowledge a reliable provisional's answer with, so
/// the strategy disables itself and the call falls back to plain relay — no
/// half-active state. The INVITE's `Supported` is the mint's
/// (`capabilities::withheld_option_tags` keeps `100rel` off it); nothing is
/// rewritten here. Every other strategy stands. The initial route alone
/// falls back: a leg minted later without an offer is kept unreliable by the
/// same withhold, and the mask stays up — the caller was shown one early
/// dialog and the 2xx owes it that To-tag (`relay_first_18x`).
fn disable_fake_prack_on_a_delayed_offer(call: &mut Call, offers_sdp: bool) {
    use call::features::RelayFirst18xStrategy;
    if offers_sdp
        || call::helpers::relay_first_18x_strategy(call) != Some(RelayFirst18xStrategy::FakePrack)
    {
        return;
    }
    if let Some(f) = call.features.as_mut() {
        f.relay_first_18x_to_180 = None;
    }
}

/// The option tags the caller's INVITE `a_invite` requires that `call`, its
/// route's features attached, cannot serve once `dialled`, the INVITE built
/// toward the destination, is known (RFC 3261 §8.2.2.3): those
/// [`capabilities::unserved_for_originator_in`] names, and the end-to-end
/// requirement `dialled` no longer states, whichever statement dropped it (a
/// route's `Supported`, a face's, the call's withhold). On a call that runs a
/// session timer of its own her side alone decides whether hers is served
/// ([`crate::session_timers::unserved_of_caller`]). The `Unsupported` of the
/// 420 she is answered instead of the INVITE leaving.
fn unserved_by_dialling(
    call: &Call,
    a_invite: &SipRequest,
    dialled: &OutboundSipEffect,
) -> Option<Unsupported> {
    let OutboundBody::Request(invite) = &dialled.body else { return None };
    let unserved = capabilities::unserved_for_originator_in(call.features.as_deref());
    let own = crate::session_timers::unserved_of_caller(call, a_invite, unserved.clone());
    if let Some(unsupported) = own {
        return unsupported;
    }
    sip_message::option_tags::unserved_on_relay(a_invite, &unserved, invite.headers())
}

/// The option tags the caller's INVITE `a_invite` requires that `call`, on a
/// route whose dial a service defers, cannot serve
/// ([`capabilities::unserved_before_a_service_dials_in`], and
/// [`crate::session_timers::unserved_of_caller`] of the timer): the
/// `Unsupported` of the 420 she is answered before the service dials anyone.
fn unserved_before_a_service_dials(call: &Call, a_invite: &SipRequest) -> Option<Unsupported> {
    let unserved = capabilities::unserved_before_a_service_dials_in(call.features.as_deref());
    crate::session_timers::unserved_of_caller(call, a_invite, unserved.clone())
        .unwrap_or_else(|| sip_message::option_tags::unserved(a_invite, &unserved))
}
