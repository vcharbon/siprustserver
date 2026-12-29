//! `release-reroute` — the subscribed release-event fold + the
//! **established-call reroute** treatment.
//!
//! When a subscribed internal release event fires (max-call-duration first),
//! the `max-duration` rule seeds a `ReleaseAsyncHttp`; the router consults
//! `decision.call_release` (deadline-bounded) and folds the outcome back as a
//! `call-release-result` internal event handled here:
//!
//!   - `release` → exactly today's local teardown (CDR `max_duration` +
//!     `BeginTermination`) — also the fail-safe for engine error / timeout /
//!     limiter reject on the reroute route.
//!   - `reroute` → apply the `Route`-shaped decision to the CONNECTED call:
//!     create the replacement b-leg (INVITE toward the new destination,
//!     making no offer unless the route substitutes the body, ADR-0074), on
//!     its 2xx **re-INVITE the a-leg** with the new leg's description (the
//!     bridge — same one-way-audio discipline as the REFER machine's
//!     a-realign, `refer_transfer.rs`), and on A's 2xx `Merge(a, new)` +
//!     **BYE the b-leg she is bridged to**. The new leg's 2xx makes the offer,
//!     and its ACK waits for A's 2xx and carries her answer (RFC 3725 §4.1,
//!     flow I), at most 60·T1 (`held_ack::HELD_ACK_BOUND_MS`); a 2xx answering
//!     a substitute offer is ACKed at once. The new leg is offered no `100rel`
//!     (`capabilities::withheld_option_tags`), so its description comes in its
//!     2xx; A's answer may have come in a reliable provisional, her 2xx
//!     carrying none (`held_ack`). While an INVITE is in progress on A's dialog
//!     or an UPDATE offer unanswered there, that re-INVITE waits in the slice
//!     and leaves as the last of them ends (ADR-0064 §3). The whole treatment
//!     is bounded by one overall guard timer (`release_reroute_guard_sec`),
//!     which ends the wait of a held ACK too.
//!
//! **Failure policy (documented choice):** any failure of the treatment — the
//! replacement leg rejects / never answers / answers describing no session, A
//! rejects the realign re-INVITE (a 491, or a 500 with `Retry-After`, only
//! past its retries, ADR-0075), or the guard expires — tears the WHOLE call
//! down locally (reason `release-reroute-failed`/`-timeout`). The release
//! event already declared the call over; the reroute was the alternative
//! treatment, and when it fails the call must fall back to the release default
//! rather than live past its cap (the alternative — keeping the original A↔B
//! up — would let a misbehaving announcement target extend calls
//! indefinitely). This is simpler than consulting `call_failure` per the
//! setup-failover path and is the documented divergence.
//!
//! State rides the typed `Call.reroute` slice (mirrors `Call.transfer`):
//! presence is the activation guard, so every rule here is inert on ordinary
//! calls. These are CORE rules registered BEFORE the generic core set
//! (`defaults::default_rules_with`), so within CORE they out-rank
//! `confirm-dialog` / `route-failure` by order; the explicit `overrides`
//! document the displacement. The replacement leg's provisionals are the
//! core's (`relay-provisional`): A is answered, so it absorbs them. In-dialog
//! INVITEs from either original party are 491'd while the reroute is in flight
//! (RFC 5407 §3.1 retry-later, the same treatment the transfer machine
//! applies), and a REFER this stack would process with them; a BYE from either
//! party still rides `relay-bye` and ends the call. A transfer in progress
//! ends at the replacement's 2xx unless its re-INVITE is at A, where the
//! realign waits for it (`refer_transfer::give_way_to_replacement`).

use call::{
    CdrEventType, Direction, LegState, ReleaseEventKind, ReroutePhase, RerouteState,
    TerminationCause, TimerKey, TimerType,
};

use b2bua_sdk::model::{
    Body, LegEnd, Match, MessageTransform, RuleAction, RuleContext, RuleDefinition,
    RuleHandleResult, TimerDelay, CORE_LAYER,
};

use super::drawn_description::drawn_description;
use super::{held_ack, pending_reinvite, refer_transfer, relay};

/// The `call-release-result` payload key holding the `(name, value)` header
/// lines a `release` decision states on its teardown BYEs.
pub const RELEASE_HEADERS: &str = "release_headers";

/// The header lines a `release` decision states on its teardown BYEs, in
/// order: those of the turn's `call-release-result` fold, empty on any other
/// turn.
pub(crate) fn release_headers(ctx: &RuleContext) -> Vec<(String, String)> {
    match ctx.event {
        b2bua_sdk::event::CallEvent::InternalEvent { topic, payload, .. }
            if topic == "call-release-result" =>
        {
            payload
                .get(RELEASE_HEADERS)
                .and_then(|h| serde_json::from_value(h.clone()).ok())
                .unwrap_or_default()
        }
        _ => Vec::new(),
    }
}

/// The duration cap the reroute's features arm at the replacement leg's
/// answer: under the answer anchor (`MaxDurationAnchor`), where the fold did
/// not arm it at route time.
fn cap_at_answer(ctx: &RuleContext) -> Option<TimerDelay> {
    let platform = &ctx.call.features()?.platform;
    (!platform.arms_cap_at_creation(ctx.config.setup_timeout_ms))
        .then(|| TimerDelay::millis(platform.max_duration_ms))
}

/// The reroute's overall guard.
fn guard_timer() -> TimerKey {
    TimerKey::call(TimerType::RerouteGuard)
}

fn ok(actions: Vec<RuleAction>) -> Option<RuleHandleResult> {
    Some(RuleHandleResult::new(actions))
}

fn rule(
    id: &'static str,
    overrides: &'static [&'static str],
    matcher: Match,
    handle: fn(&RuleContext) -> Option<RuleHandleResult>,
) -> RuleDefinition {
    RuleDefinition::core(id, CORE_LAYER, overrides, matcher, handle)
}

/// The event's source leg is the reroute's replacement b-leg.
fn is_new_leg(ctx: &RuleContext) -> bool {
    ctx.call.reroute_state().map(|r| r.new_leg_id.as_str()) == Some(ctx.source_leg_id)
}

/// Whether the INVITE that dialled the replacement leg, the event's source,
/// left the offer to the leg's 2xx (RFC 3264 §4). That INVITE solicits no
/// reliable provisional (`capabilities::withheld_option_tags`), so the offer
/// comes in the 2xx, never before.
fn offer_left_to_the_2xx(ctx: &RuleContext) -> bool {
    let mut legs = ctx.call.b_legs().iter();
    legs.find(|l| l.leg_id == ctx.source_leg_id)
        .is_some_and(|l| !relay::dialled_invite_carries_offer(l))
}

/// The reroute guard re-armed to end the wait of the ACK held for A's answer
/// within [`held_ack::HELD_ACK_BOUND_MS`], or where the guard already ends
/// the treatment, whichever comes first.
fn guard_bounding_held_ack(ctx: &RuleContext, st: &RerouteState) -> RuleAction {
    let guard_ms = ctx.config.release_reroute_guard_sec.saturating_mul(1000);
    let guard_left = st.started_at_ms.saturating_add(guard_ms).saturating_sub(ctx.now_ms);
    let bound = i64::try_from(held_ack::HELD_ACK_BOUND_MS).unwrap_or(i64::MAX);
    RuleAction::arm(guard_timer(), TimerDelay::millis(guard_left.min(bound)))
}

/// The a-realign re-INVITE has left toward A: the reroute realigns her and
/// none waits in the slice. Only then can a response of hers answer it.
fn a_realign_sent(ctx: &RuleContext) -> bool {
    ctx.call
        .reroute_state()
        .is_some_and(|r| r.phase == ReroutePhase::ARealigning && r.pending_a_realign.is_none())
}

/// Local teardown with the reroute-failure reason: force the call down like
/// the `release` outcome would, recording why. `BeginTermination` BYEs every
/// confirmed leg (A + old B + a confirmed new leg) and CANCELs a still-ringing
/// new leg; the `→ terminated` invariant settles obligations exactly once.
/// The call ends under the decision layer's release: the reroute it asked
/// for could not complete.
fn fail_teardown(ctx: &RuleContext, reason: &'static str) -> Vec<RuleAction> {
    vec![
        RuleAction::cancel(guard_timer()),
        RuleAction::AddCdrEvent {
            event_type: CdrEventType::Bye,
            leg_id: ctx.call.a_leg().leg_id.clone(),
            status_code: None,
            reason: Some("max_duration".into()),
        },
        RuleAction::SetReroute { state: None },
        RuleAction::BeginTermination {
            reason: Some(reason.into()),
            cause: TerminationCause::DecisionRelease,
            by_leg: None,
        },
    ]
}

/// The replacement leg gave no final: its silence recorded and the leg
/// CANCELled, the reroute fails ([`fail_teardown`]).
fn replacement_unanswered(ctx: &RuleContext) -> Option<RuleHandleResult> {
    let new_leg_id = ctx.call.reroute_state()?.new_leg_id.clone();
    let mut actions = vec![
        RuleAction::AddCdrEvent {
            event_type: CdrEventType::Timeout,
            leg_id: new_leg_id.clone(),
            status_code: None,
            reason: Some("release-reroute-failed".into()),
        },
        RuleAction::DestroyLeg { leg_id: new_leg_id, headers: vec![] },
    ];
    actions.extend(fail_teardown(ctx, "release-reroute-failed"));
    ok(actions)
}

/// What ended the call when a release consult folds `release`: the decision
/// layer's release, or a route it answered that the limiter refused — the
/// layer ended the call either way; an unanswered consult (engine error,
/// deadline) ends it under the event that raised the consult, which the fold
/// names.
fn release_fold_cause(payload: &serde_json::Value) -> TerminationCause {
    if !crate::decision_log::stack_authored(payload) {
        return TerminationCause::DecisionRelease;
    }
    let event = payload
        .get("event")
        .and_then(|v| serde_json::from_value::<ReleaseEventKind>(v.clone()).ok())
        .unwrap_or(ReleaseEventKind::MaxCallDuration);
    match event {
        ReleaseEventKind::MaxCallDuration => TerminationCause::MaxDuration,
    }
}

/// The a-realign re-INVITE toward A, offering `body`.
fn a_realign(body: Body) -> RuleAction {
    RuleAction::SendReinvite {
        leg_id: "a".to_string(),
        body: Some(body),
        add_headers: vec![],
        retry_refused: true,
    }
}

/// The re-INVITE parked in the slice leaves toward A, carrying the description
/// of the replacement leg's 2xx; `None` when none waits. It follows the action
/// taking the message that freed her dialog (ADR-0064 §3).
pub(crate) fn parked_a_realign(ctx: &RuleContext) -> Option<[RuleAction; 2]> {
    let mut st = ctx.call.reroute_state()?.clone();
    let parked = *st.pending_a_realign.take()?;
    let leaving = a_realign(pending_reinvite::offer(parked));
    Some([leaving, RuleAction::SetReroute { state: Some(st) }])
}

/// `taking`, then the re-INVITE it frees ([`parked_a_realign`]).
fn release_a_realign(ctx: &RuleContext, taking: RuleAction) -> Option<RuleHandleResult> {
    let [leaving, state] = parked_a_realign(ctx)?;
    ok(vec![taking, leaving, state])
}

/// `reroute-a-realign-on-final` — the final that leaves A's dialog free
/// ([`pending_reinvite::final_freeing_her_dialog`]): her refusal of the
/// displaced b-leg's re-INVITE, or the final to an UPDATE offer between them,
/// relayed to its sender. The parked a-realign re-INVITE leaves in that turn.
fn a_realign_on_final() -> RuleDefinition {
    rule(
        "reroute-a-realign-on-final",
        &[
            "relay-reinvite-response",
            "resolve-cancelled-reinvite-response",
            "relay-non-invite-200",
            "relay-non-invite-failure",
        ],
        Match::response().methods(&["INVITE", "UPDATE"]).filter(|ctx| {
            ctx.call.reroute_state().is_some_and(|r| r.pending_a_realign.is_some())
                && pending_reinvite::final_freeing_her_dialog(ctx).is_some()
        }),
        |ctx| release_a_realign(ctx, pending_reinvite::final_freeing_her_dialog(ctx)?),
    )
}

/// `reroute-a-realign-on-ack` — the ACK the a-realign re-INVITE waits for
/// (`reroute-b-200`): A's, or the displaced b-leg's ACK of her 2xx. The ACK
/// is relayed to its peer as `relay-ack` relays it, then the parked
/// re-INVITE leaves, carrying the description of the replacement leg's 2xx
/// (ADR-0064 §3). It matches only an ACK that frees her dialog
/// ([`pending_reinvite::ack_frees_her_dialog`]); any other ACK is
/// `relay-ack`'s, and the reroute guard bounds the wait.
fn a_realign_on_ack() -> RuleDefinition {
    rule(
        "reroute-a-realign-on-ack",
        &["relay-ack"],
        Match::request().method("ACK").taking_refusal_acks().filter(|ctx| {
            ctx.call.reroute_state().is_some_and(|r| r.pending_a_realign.is_some())
                && pending_reinvite::ack_frees_her_dialog(ctx)
        }),
        |ctx| {
            let relay = RuleAction::RelayToPeer { transform: MessageTransform::default() };
            release_a_realign(ctx, relay)
        },
    )
}

/// `reroute-b-no-answer` — the replacement leg rings past its route's ring
/// deadline: the reroute fails ([`replacement_unanswered`]). It displaces
/// `no-answer`, whose `/call/failure` consult is the setup's.
fn b_no_answer() -> RuleDefinition {
    rule(
        "reroute-b-no-answer",
        &["no-answer"],
        Match::timer().timer_type(TimerType::NoAnswer).filter(|ctx| {
            let timer_leg = ctx.timer_key().and_then(TimerKey::leg_id);
            ctx.call.reroute_state().is_some_and(|r| Some(r.new_leg_id.as_str()) == timer_leg)
        }),
        replacement_unanswered,
    )
}

/// `reroute-b-invite-timeout` — the INVITE dialling the replacement leg gave
/// up: the reroute fails as [`b_no_answer`] fails it. It displaces
/// `handle-timeout`, which would end that leg alone and leave the call past
/// its cap until the guard.
fn b_invite_timeout() -> RuleDefinition {
    rule(
        "reroute-b-invite-timeout",
        &["handle-timeout"],
        Match::timeout().method("INVITE").filter(|ctx| {
            let dialling =
                ctx.call.reroute_state().is_some_and(|r| r.phase == ReroutePhase::BLegDialing);
            dialling && is_new_leg(ctx)
        }),
        replacement_unanswered,
    )
}

/// `reroute-b-200-without-offer` — the replacement leg answered and described
/// no session, neither making the offer its INVITE left it nor answering the
/// one it carried ([`drawn_description`], RFC 3261 §13.2.1), so there is
/// nothing to offer A: the 2xx is ACKed bare, as it owes no answer, and the
/// reroute fails as on a refusal, which BYEs the leg. A is never re-INVITEd
/// offerless.
fn b_200_without_offer() -> RuleDefinition {
    rule(
        "reroute-b-200-without-offer",
        &["confirm-dialog", "relay-reinvite-response"],
        Match::response()
            .method("INVITE")
            .status_class(2)
            .direction(Direction::FromB)
            .leg_states(&[LegState::Trying, LegState::Early])
            .filter(|ctx| is_new_leg(ctx) && drawn_description(ctx).is_none()),
        |ctx| {
            let status = ctx.response()?.status();
            let new_leg = ctx.source_leg_id.to_string();
            let mut actions = vec![
                RuleAction::ConfirmDialog { leg_id: new_leg.clone() },
                RuleAction::AckLegAnswering { leg_id: new_leg.clone(), answer: None },
                RuleAction::cancel(TimerKey::leg(TimerType::NoAnswer, &new_leg)),
                RuleAction::AddCdrEvent {
                    event_type: CdrEventType::Reject,
                    leg_id: new_leg,
                    status_code: Some(i64::from(status)),
                    reason: Some("release-reroute-failed".into()),
                },
            ];
            actions.extend(fail_teardown(ctx, "release-reroute-failed"));
            ok(actions)
        },
    )
}

/// `release-result-reroute`: the release consult answered with a route, whose
/// replacement leg is dialled as the initial route's is, features and limiter
/// holds included, but makes no offer of A's (`RouteFold::body_past_her_answer`).
/// A call going away, or one a reroute is under way on, dials none. One guard
/// bounds the whole of it, so no reroute extends a call past its cap.
fn result_reroute() -> RuleDefinition {
    rule(
        "release-result-reroute",
        &[],
        Match::internal_event().topic("call-release-result").outcome("reroute"),
        |ctx| {
            if super::defaults::fold_lands_on_going_away_call(ctx) {
                return ok(vec![]);
            }
            if ctx.call.reroute_active() {
                return ok(vec![]);
            }
            let payload = match ctx.event {
                b2bua_sdk::event::CallEvent::InternalEvent { payload, .. } => payload,
                _ => return None,
            };
            let fold = super::defaults::parse_route_fold(payload)?;
            let Some(her_invite) = ctx.caller_invite() else {
                return Some(RuleHandleResult::unrecoverable());
            };
            let new_leg_id = ctx.call.next_b_leg_id();
            let mut actions = super::defaults::route_fold_parity_actions(&fold, ctx);
            let leg_body = fold.body_past_her_answer(&her_invite);
            let attempt = fold.attempt(call::AttemptCause::Reroute, payload);
            actions.push(RuleAction::CreateLeg {
                home: fold.dialled_from(ctx),
                peer: fold.peer,
                destination: fold.destination,
                new_ruri: fold.new_ruri,
                new_from: fold.new_from,
                new_to: fold.new_to,
                callback_context: fold.callback_context,
                body_override: leg_body,
                header_updates: fold.header_updates,
                header_adds: fold.header_adds,
                kind: None,
                attempt: Some(attempt),
            });
            actions.push(RuleAction::SetReroute {
                state: Some(RerouteState {
                    phase: ReroutePhase::BLegDialing,
                    new_leg_id,
                    started_at_ms: ctx.now_ms,
                    pending_a_realign: None,
                }),
            });
            actions.push(RuleAction::arm(
                guard_timer(),
                TimerDelay::secs(ctx.config.release_reroute_guard_sec),
            ));
            ok(actions)
        },
    )
}

/// The release/reroute rule set (CORE; registered before the generic core
/// rules in `defaults::default_rules_with`).
pub fn release_reroute_rules() -> Vec<RuleDefinition> {
    vec![
        // ── release consult folded: `release` (or fail-safe) → local teardown.
        // Exactly the body the unsubscribed `max-duration` rule emits, so the
        // wire behaviour with-and-without a subscription is identical when the
        // backend says Release.
        rule(
            "release-result-release",
            &[],
            Match::internal_event().topic("call-release-result").outcome("release"),
            |ctx| {
                // Fold landed on a going-away call: the termination in
                // progress owns the teardown — no duplicate CDR, no
                // BeginTermination re-arm of the safety timer.
                if super::defaults::fold_lands_on_going_away_call(ctx) {
                    return ok(vec![]);
                }
                let payload = match ctx.event {
                    b2bua_sdk::event::CallEvent::InternalEvent { payload, .. } => payload,
                    _ => return None,
                };
                let cause = release_fold_cause(payload);
                let mut actions = Vec::new();
                // A release seeds its service slices exactly as a route does.
                let service_ext = super::defaults::parse_service_ext(payload);
                if !service_ext.is_empty() {
                    actions.push(RuleAction::MergeCallExt { ext: service_ext });
                }
                actions.push(RuleAction::AddCdrEvent {
                    event_type: CdrEventType::Bye,
                    leg_id: ctx.call.a_leg().leg_id.clone(),
                    status_code: None,
                    reason: Some("max_duration".into()),
                });
                actions.push(RuleAction::BeginTermination {
                    reason: Some("max-duration".into()),
                    cause,
                    by_leg: None,
                });
                ok(actions)
            },
        ),
        result_reroute(),
        b_200_without_offer(),
        rule(
            "reroute-b-200",
            &["confirm-dialog", "relay-reinvite-response"],
            Match::response()
                .method("INVITE")
                .status_class(2)
                .direction(Direction::FromB)
                .leg_states(&[LegState::Trying, LegState::Early])
                .filter(|ctx| is_new_leg(ctx) && drawn_description(ctx).is_some()),
            |ctx| {
                let offered = drawn_description(ctx)?;
                let st = ctx.call.reroute_state()?.clone();
                let new_leg = st.new_leg_id.clone();
                let mut new_state = st;
                new_state.phase = ReroutePhase::ARealigning;
                let cap = cap_at_answer(ctx)
                    .map(|delay| RuleAction::arm(TimerKey::call(TimerType::GlobalDuration), delay));
                let held_ack_bound =
                    offer_left_to_the_2xx(ctx).then(|| guard_bounding_held_ack(ctx, &new_state));
                let mut actions: Vec<RuleAction> = cap
                    .into_iter()
                    .chain([
                        RuleAction::ConfirmDialog { leg_id: new_leg.clone() },
                        RuleAction::AckLegAnswering { leg_id: new_leg.clone(), answer: None },
                        RuleAction::cancel(TimerKey::leg(TimerType::NoAnswer, &new_leg)),
                    ])
                    .chain(held_ack_bound)
                    .chain(refer_transfer::give_way_to_replacement(ctx))
                    .collect();
                if pending_reinvite::her_dialog_is_held(ctx) {
                    let parked = pending_reinvite::park(&new_leg, offered.body, offered.headers);
                    new_state.pending_a_realign = Some(Box::new(parked));
                } else {
                    actions.push(a_realign(offered.to_body()));
                }
                actions.extend([
                    RuleAction::AddCdrEvent {
                        event_type: CdrEventType::Answer,
                        leg_id: new_leg,
                        status_code: Some(200),
                        reason: Some("release-reroute".into()),
                    },
                    RuleAction::SetReroute { state: Some(new_state) },
                ]);
                ok(actions)
            },
        ),
        a_realign_on_ack(),
        a_realign_on_final(),
        // ── replacement leg fails (3xx–6xx) → the documented fail-teardown.
        rule(
            "reroute-b-fail",
            &["route-failure"],
            Match::response().method("INVITE").direction(Direction::FromB).filter(|ctx| {
                ctx.response().map(|r| r.status() >= 300).unwrap_or(false) && is_new_leg(ctx)
            }),
            |ctx| {
                let resp = ctx.response()?;
                let new_leg = ctx.source_leg_id.to_string();
                let mut actions = vec![
                    RuleAction::AddCdrEvent {
                        event_type: CdrEventType::Reject,
                        leg_id: new_leg.clone(),
                        status_code: Some(resp.status() as i64),
                        reason: Some("release-reroute-failed".into()),
                    },
                    RuleAction::TerminateLeg {
                        leg_id: new_leg.clone(),
                        end: LegEnd::InviteRejected,
                    },
                ];
                actions.extend(fail_teardown(ctx, "release-reroute-failed"));
                ok(actions)
            },
        ),
        b_no_answer(),
        b_invite_timeout(),
        // ── A answers the realign re-INVITE → bridge complete: ACK A,
        // merge(a, new), BYE the old b-leg, clear the slice. The call
        // continues A↔new under the route's re-armed cap; a later hangup
        // rides the ordinary `relay-bye`.
        rule(
            "reroute-a-realign-200",
            &[],
            Match::response()
                .method("INVITE")
                .status_class(2)
                .direction(Direction::FromA)
                .filter(|ctx| a_realign_sent(ctx) && pending_reinvite::answers_own_reinvite(ctx)),
            |ctx| {
                let st = ctx.call.reroute_state()?.clone();
                let mut actions: Vec<RuleAction> =
                    std::iter::once(RuleAction::AckLeg { leg_id: "a".to_string(), body: None })
                        .chain(held_ack::ack_carrying_callers_answer(ctx, &st.new_leg_id))
                        .collect();
                actions.extend([
                    RuleAction::cancel(guard_timer()),
                    RuleAction::Merge { leg_a: "a".to_string(), leg_b: st.new_leg_id.clone() },
                ]);
                if let Some(old) = ctx.call.active_peer().map(|p| p.leg_b.clone()) {
                    // BYE the displaced b-leg (DestroyLeg: confirmed → BYE +
                    // `bye_sent`; its 200 resolves via `resolve-bye-response`).
                    actions.push(RuleAction::DestroyLeg { leg_id: old, headers: vec![] });
                }
                actions.push(RuleAction::AddCdrEvent {
                    event_type: CdrEventType::Answer,
                    leg_id: "a".to_string(),
                    status_code: Some(200),
                    reason: Some("release-reroute-completed".into()),
                });
                actions.push(RuleAction::SetReroute { state: None });
                ok(actions)
            },
        ),
        // ── A rejects the realign re-INVITE → the fail-teardown (the txn
        // layer already ACKed the non-2xx final).
        rule(
            "reroute-a-realign-fail",
            &[],
            Match::response().method("INVITE").direction(Direction::FromA).filter(|ctx| {
                ctx.response().map(|r| r.status() >= 300).unwrap_or(false)
                    && a_realign_sent(ctx)
                    && pending_reinvite::answers_own_reinvite(ctx)
            }),
            |ctx| {
                let resp = ctx.response()?;
                let mut actions = vec![RuleAction::AddCdrEvent {
                    event_type: CdrEventType::Reject,
                    leg_id: "a".to_string(),
                    status_code: Some(resp.status() as i64),
                    reason: Some("release-reroute-failed".into()),
                }];
                actions.extend(fail_teardown(ctx, "release-reroute-failed"));
                ok(actions)
            },
        ),
        // ── overall guard expired mid-treatment → the fail-teardown.
        rule(
            "reroute-guard-timeout",
            &[],
            Match::timer()
                .timer_type(TimerType::RerouteGuard)
                .filter(|ctx| ctx.call.reroute_active()),
            |ctx| {
                let mut actions = vec![RuleAction::AddCdrEvent {
                    event_type: CdrEventType::Timeout,
                    leg_id: ctx.call.a_leg().leg_id.clone(),
                    status_code: None,
                    reason: Some("release-reroute-timeout".into()),
                }];
                actions.extend(fail_teardown(ctx, "release-reroute-timeout"));
                ok(actions)
            },
        ),
        // ── glare: any in-dialog INVITE from either original party while the
        // reroute is in flight → 491 Request Pending (RFC 5407 §3.1 — retry
        // once the reroute settles), or the §14.2 refusal when the INVITE
        // meets glare on the dialog. A BYE is deliberately NOT intercepted —
        // it rides `relay-bye` and ends the whole call.
        rule(
            "reroute-glare-reinvite",
            &["reinvite-glare", "relay-reinvite"],
            Match::request().method("INVITE").filter(|ctx| ctx.call.reroute_active()),
            |ctx| ok(vec![super::pending_refusal::refuse_pending(ctx)]),
        ),
    ]
}
