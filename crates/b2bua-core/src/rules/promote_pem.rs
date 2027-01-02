//! `promote18xPemTo200` — SERVICE_LAYER early-media service.
//!
//! Activated by `features.relay_first_18x_to_180` strategy `promote-pem-to-200`.
//! Promotes Bob's first `183 Session Progress` holding a session description
//! (`sdp()`) and stating `P-Early-Media` (RFC 5009, whatever its value) into a
//! synthetic 200 OK toward Alice; opens a promotion window during which
//! Alice's in-dialog requests are gated; on Bob's real 200 it confirms silently
//! and, if the answering dialog's description, the 200's or the one its
//! reliable provisional gave (RFC 3262 §5, `drawn_description`), steers media
//! otherwise than the promoted one (`sdp_media_equivalent`), resyncs Alice with
//! a B2BUA-originated re-INVITE. A dialog holding none changes nothing. The per-call state lives on the typed
//! `Call.promote_pem` slice.

use call::features::{FeatureActivations, RelayFirst18xStrategy};
use call::{
    CdrEventType, Direction, LegState, PromotePemState, TerminationCause, TimeoutKind, TimerKey,
    TimerType,
};
use sip_message::draft::Entry;
use sip_message::header::HeaderName;
use sip_message::{generators, sdp_media_equivalent, SipHeader, SipResponse};

use super::capabilities::{self, Face, SentMessage};
use super::drawn_description::{drawn_description, Drawn};
use super::pending_reinvite;
use b2bua_sdk::model::{
    Body, LegEnd, Match, MessageTransform, RuleAction, RuleContext, RuleDefinition,
    RuleHandleResult, TimerDelay, SERVICE_LAYER,
};
use b2bua_sdk::provisional::shown_to_no_one;

/// The reason of the CDR's event of a promotion, which is when the caller is answered.
pub(crate) const PROMOTED: &str = "promote-pem-to-200";

fn rule(
    id: &'static str,
    overrides: &'static [&'static str],
    matcher: Match,
    handle: fn(&RuleContext) -> Option<RuleHandleResult>,
) -> RuleDefinition {
    RuleDefinition::core(id, SERVICE_LAYER, overrides, matcher, handle)
}

fn ok(actions: Vec<RuleAction>) -> Option<RuleHandleResult> {
    Some(RuleHandleResult::new(actions))
}

fn has_p_early_media(resp: &SipResponse) -> bool {
    resp.has(&HeaderName::PEarlyMedia)
}

/// RFC 3326 Reason value from a SIP status + phrase.
fn reason_header(status: u16, phrase: &str) -> String {
    let text = phrase.replace('"', "");
    let text = if text.is_empty() { "Unspecified" } else { &text };
    format!("SIP ;cause={status};text=\"{text}\"")
}

/// The PEM service owns this call.
fn promote_pem_active(ctx: &RuleContext) -> bool {
    ctx.call.relay_first_18x_strategy() == Some(RelayFirst18xStrategy::PromotePemTo200)
}

fn promoted(ctx: &RuleContext) -> bool {
    ctx.call.promote_pem_promoted()
}

/// Alice holds the promoted 200 and no callee has answered: a response, a
/// deadline or an ACK is the promoted call's. Once one has, a leg dialled
/// beside the call, a transfer target's or a replacement's, answers to what
/// dialled it.
fn callee_awaited(ctx: &RuleContext) -> bool {
    promote_pem_active(ctx) && promoted(ctx) && ctx.call.active_peer().is_none()
}

fn window_open(ctx: &RuleContext) -> bool {
    ctx.call.promote_pem_window_open()
}

/// The synthetic 200 awaits Alice's ACK: her INVITE transaction is in
/// progress until it, and no resync re-INVITE may leave (RFC 3261 §14.1). A
/// resync due while a refusal of her re-INVITE awaits her ACK instead waits
/// unsent in the core, as its retries do (§14.1 rule 2, ADR-0064 §5).
fn a_ack_awaited(ctx: &RuleContext) -> bool {
    call::helpers::carrying_dialog(ctx.call.a_leg()).and_then(call::helpers::answered_2xx).is_some()
}

/// Whether the resync waits in the promotion's state (ADR-0064 §3), `ctx`'s
/// message taken: for that ACK ([`a_ack_awaited`]), or for the final to an
/// UPDATE offer unanswered on her dialog ([`pending_reinvite::update_offer_open`]).
fn resync_waits(ctx: &RuleContext) -> bool {
    a_ack_awaited(ctx) || pending_reinvite::update_offer_open(ctx)
}

/// Whether a resync waits and nothing holds it once `ctx`'s message is taken.
fn frees_the_resync(ctx: &RuleContext) -> bool {
    let waiting = ctx.call.promote_pem_state().is_some_and(|s| s.pending_resync.is_some());
    waiting && !resync_waits(ctx)
}

/// `ctx`'s message relayed to its peer, as the core relays it, then the resync
/// that waited for it.
fn release_resync(ctx: &RuleContext) -> Option<RuleHandleResult> {
    let state = ctx.call.promote_pem_state()?.clone();
    let pending = state.pending_resync.clone()?;
    let lines = pending_reinvite::lines(&pending);
    let mut actions = vec![RuleAction::RelayToPeer { transform: MessageTransform::default() }];
    actions.extend(resync(ctx, &pending.leg_id, &pending.body, &lines, state));
    ok(actions)
}

/// promote-resync-on-a-ack — Alice's ACK of the promoted 200 releases the
/// resync ([`frees_the_resync`]); any other ACK of hers is `relay-ack`'s.
fn resync_on_a_ack() -> RuleDefinition {
    rule(
        "promote-resync-on-a-ack",
        &["relay-ack"],
        Match::request().method("ACK").direction(Direction::FromA).filter(frees_the_resync),
        release_resync,
    )
}

/// promote-resync-on-update-final — the final to the UPDATE offer open on
/// Alice's dialog releases the resync ([`frees_the_resync`]).
fn resync_on_update_final() -> RuleDefinition {
    rule(
        "promote-resync-on-update-final",
        &["relay-non-invite-200", "relay-non-invite-failure"],
        Match::response()
            .method("UPDATE")
            .filter(|ctx| ctx.answers_update_offer("a") && frees_the_resync(ctx)),
        release_resync,
    )
}

/// Whether `resp` answers the resync re-INVITE that first left under
/// `first`, or a send of it again after a refusal for now (ADR-0075): the
/// INVITE this stack last sent on Alice's dialog, numbered from `first` on,
/// or, for a non-2xx, the round that final closed there. While the resync is
/// outstanding no other INVITE leaves on her dialog (RFC 3261 §14.1). The
/// rules of a resync read the slice alone: the features a release reroute
/// states in the meantime may name no promotion.
fn answers_resync(ctx: &RuleContext, resp: &SipResponse, first: i64) -> bool {
    let cseq = i64::from(resp.cseq().seq());
    let closed =
        resp.status() >= 300 && ctx.dialog().is_some_and(|d| d.untaken_invite == Some(cseq));
    cseq >= first && (ctx.answers_last_sent_invite() || closed)
}

/// The description the resync offers Alice once `ctx`'s 200 confirmed B: his
/// dialog's, where it steers media otherwise than `promoted`, the one she was
/// answered with. `None`, she stays as she is, where it does not or his dialog
/// holds none.
fn moved_session<'a>(ctx: &'a RuleContext, promoted: &[u8]) -> Option<Drawn<'a>> {
    drawn_description(ctx).filter(|drawn| !sdp_media_equivalent(promoted, drawn.sdp))
}

/// The lines of `resp`, B's 200, that a resync offering his description reads:
/// those stating his advertisement, and those describing the body where the
/// 200 is what carried that description.
fn resync_lines(resp: &SipResponse) -> Vec<SipHeader> {
    if resp.sdp().is_some() {
        generators::body_and_advertisement_lines(resp.headers())
    } else {
        generators::advertisement_lines(resp.headers())
    }
}

/// The resync re-INVITE toward Alice offering `body`, B's final description
/// written by the peer of `b`, described and advertised by `lines` of his 200;
/// the promotion records its CSeq, the a-dialog's next.
fn resync(
    ctx: &RuleContext,
    b: &str,
    body: &[u8],
    lines: &[SipHeader],
    state: PromotePemState,
) -> Vec<RuleAction> {
    let a_leg = ctx.call.a_leg();
    let next_cseq = call::helpers::carrying_dialog(a_leg).map_or(1, call::Dialog::next_cseq);
    vec![
        RuleAction::SendReinvite {
            leg_id: a_leg.leg_id.clone(),
            body: Some(Body::from_leg(body.to_vec(), b).described_by(lines)),
            add_headers: a_facing_advert(ctx.call.features(), capabilities::REINVITE, lines),
            retry_refused: true,
        },
        RuleAction::AddCdrEvent {
            event_type: CdrEventType::Provisional,
            leg_id: "a".to_string(),
            status_code: Some(0),
            reason: Some("promote-pem-to-200:resync-reinvite".to_string()),
        },
        RuleAction::SetPromotePem {
            state: Some(PromotePemState {
                resync_reinvite_cseq: Some(next_cseq),
                pending_resync: None,
                ..state
            }),
        },
    ]
}

/// Allow + Supported + Accept header updates for messages we mint toward
/// Alice: the originator face's set (declared, else Bob's own relayed
/// advertisement, else no line) narrowed by the two claims this service must
/// never make: `100rel`, since Alice saw no reliable provisional from us, and
/// `timer`, since the synthetic 200 states no interval and the strategy
/// withholds the timer from Bob (RFC 4028 §7.2). Every mint point of the call
/// therefore advertises the same set but for that narrowing.
fn a_facing_advert(
    features: Option<&FeatureActivations>,
    sent: SentMessage<'_>,
    received: &[SipHeader],
) -> Vec<Entry> {
    capabilities::relaying_in(features, Face::Originator, sent, received)
        .without_option_tag("100rel")
        .without_option_tag("timer")
        .entries()
        .to_vec()
}

/// The `promote18xPemTo200` SERVICE_LAYER rules. Dormant unless the call
/// activates the `promote-pem-to-200` strategy; SERVICE_LAYER ranks them above
/// the CORE rules they displace, and each always consumes.
pub fn promote_pem_rules() -> Vec<RuleDefinition> {
    vec![
        // ── Rule 1: promote-183-pem (beats relay-provisional by layer) ───────
        rule(
            "promote-183-pem",
            &[],
            Match::response().method("INVITE").status_code(183).direction(Direction::FromB).filter(
                |ctx| {
                    // A promotion answers the caller: none once her INVITE
                    // transaction carries its final (RFC 3261 §17.2.1), nor
                    // from a leg with no relay peer — either 183 is absorbed.
                    if !promote_pem_active(ctx) || promoted(ctx) || shown_to_no_one(ctx) {
                        return false;
                    }
                    match ctx.response() {
                        Some(r) => r.sdp().is_some() && has_p_early_media(r),
                        None => false,
                    }
                },
            ),
            |ctx| {
                let resp = ctx.response()?;
                let leg = ctx.source_leg_id.to_string();
                let promoted_sdp = resp.sdp().unwrap_or_default();

                // 183 → 200 OK on the wire toward Alice: drop Require/RSeq and
                // the RFC 5009 early-media authorization (the promoted answer is
                // final media, not authorized early media), stamp Allow +
                // Supported, keep the SDP. RelayFirstBare180 already mints the
                // a-facing tag + fronts the callee dialog; here we relay as a 200
                // carrying the body, so we mint the tag via the relay path's
                // reliable-1xx tracking instead and pre-seed by reusing the
                // default a-dialog tag continuity.
                let transform = MessageTransform {
                    status: Some(200),
                    reason: Some("OK".to_string()),
                    drop_body: false,
                    drop_description: false,
                    remove_headers: vec![
                        HeaderName::Require,
                        HeaderName::RSeq,
                        HeaderName::PEarlyMedia,
                    ],
                    add_headers: a_facing_advert(
                        ctx.call.features(),
                        SentMessage::response(200, "INVITE", true),
                        resp.headers(),
                    ),
                };

                // The relayed 200 confirms Alice's dialog, so her ACK and
                // in-dialog flow see a confirmed UAS dialog; b is still early.
                let mut actions = vec![
                    RuleAction::RelayToPeer { transform },
                    RuleAction::AddCdrEvent {
                        event_type: CdrEventType::Provisional,
                        leg_id: leg.clone(),
                        status_code: Some(200),
                        reason: Some(PROMOTED.to_string()),
                    },
                ];
                actions.push(RuleAction::SetPromotePem {
                    state: Some(PromotePemState {
                        promoted: true,
                        promoted_sdp: promoted_sdp.to_vec(),
                        window_open: true,
                        resync_reinvite_cseq: None,
                        caller_answer: None,
                        pending_resync: None,
                    }),
                });
                ok(actions)
            },
        ),
        // ── Rule 2: suppress-post-promote-18x (beats relay-provisional) ──────
        rule(
            "suppress-post-promote-18x",
            &[],
            Match::response()
                .method("INVITE")
                .status_class(1)
                .direction(Direction::FromB)
                .filter(callee_awaited),
            |ctx| {
                let resp = ctx.response()?;
                ok(vec![RuleAction::AddCdrEvent {
                    event_type: CdrEventType::Provisional,
                    leg_id: ctx.source_leg_id.to_string(),
                    status_code: Some(resp.status() as i64),
                    reason: Some("promote-pem-to-200:suppressed".to_string()),
                }])
            },
        ),
        // ── Rule 3: confirm-after-promote (beats confirm-dialog) ─────────────
        rule(
            "confirm-after-promote",
            &[],
            Match::response()
                .method("INVITE")
                .status_class(2)
                .leg_states(&[LegState::Trying, LegState::Early])
                .direction(Direction::FromB)
                .filter(callee_awaited),
            |ctx| {
                let resp = ctx.response()?;
                let b = ctx.source_leg_id.to_string();
                let a = ctx.call.a_leg().leg_id.clone();
                let state = ctx.call.promote_pem_state().cloned().unwrap_or_default();
                let promoted_sdp = state.promoted_sdp.clone();

                // Alice already holds the synthetic 200's dialog: the
                // confirmation re-identifies nothing on her side, so the
                // winning fork needs no a-facing mapping.
                let mut actions: Vec<RuleAction> = Vec::new();

                // Confirm b, ACK b locally (no end-to-end ACK; Alice already
                // ACK'd the synthetic 200), merge a↔b. NO relay-to-peer.
                actions.push(RuleAction::ConfirmDialog { leg_id: b.clone() });
                // Bob's ACK answers his 200's offer, where it made one, with
                // the answer alice's ACK gave (RFC 3264 §4).
                actions.push(RuleAction::AckLegAnswering {
                    leg_id: b.clone(),
                    answer: state
                        .caller_answer
                        .clone()
                        .map(|answer| Body::from_leg(answer, a.clone())),
                });
                actions.push(RuleAction::Merge { leg_a: a.clone(), leg_b: b.clone() });
                for other in ctx.call.b_legs() {
                    if other.leg_id != b && other.state() != LegState::Terminated {
                        actions.push(RuleAction::DestroyLeg {
                            leg_id: other.leg_id.clone(),
                            headers: vec![],
                        });
                    }
                }
                actions.push(RuleAction::cancel(TimerKey::leg(TimerType::NoAnswer, &b)));
                actions.push(RuleAction::cancel(TimerKey::setup(TimerType::SetupTimeout)));
                actions.push(RuleAction::arm(
                    TimerKey::call(TimerType::GlobalDuration),
                    TimerDelay::millis(max_duration(ctx)),
                ));
                actions.push(RuleAction::arm(
                    TimerKey::call(TimerType::Keepalive),
                    TimerDelay::secs(keepalive_interval(ctx)),
                ));
                actions.push(RuleAction::AddCdrEvent {
                    event_type: CdrEventType::Answer,
                    leg_id: b.clone(),
                    status_code: Some(200),
                    reason: None,
                });

                let Some(offered) = moved_session(ctx, &promoted_sdp) else {
                    actions.push(RuleAction::SetPromotePem { state: None });
                    return ok(actions);
                };
                let lines = resync_lines(resp);
                if resync_waits(ctx) {
                    let pending = pending_reinvite::park(&b, offered.body, &lines);
                    let pending_resync = Some(Box::new(pending));
                    actions.push(RuleAction::SetPromotePem {
                        state: Some(PromotePemState { pending_resync, ..state }),
                    });
                    return ok(actions);
                }
                actions.extend(resync(ctx, &b, offered.body, &lines, state));
                ok(actions)
            },
        ),
        resync_on_a_ack(),
        resync_on_update_final(),
        // ── Rule 4: resync-reinvite-response (from-a INVITE response) ────────
        rule(
            "promote-resync-reinvite-response",
            &[],
            Match::response().method("INVITE").direction(Direction::FromA).filter(|ctx| {
                let expected = ctx.call.promote_pem_state().and_then(|s| s.resync_reinvite_cseq);
                match (ctx.response(), expected) {
                    (Some(r), Some(c)) => answers_resync(ctx, r, c),
                    _ => false,
                }
            }),
            |ctx| {
                let resp = ctx.response()?;
                // Provisional — keep waiting; consume with no effects.
                if resp.status() < 200 {
                    return ok(vec![]);
                }
                if resp.status() < 300 {
                    let mut actions = vec![
                        RuleAction::AckLeg { leg_id: "a".to_string(), body: None },
                        RuleAction::AddCdrEvent {
                            event_type: CdrEventType::Answer,
                            leg_id: "a".to_string(),
                            status_code: Some(resp.status() as i64),
                            reason: Some("promote-pem-to-200:resync-success".to_string()),
                        },
                        RuleAction::SetPromotePem { state: None },
                    ];
                    actions.extend(pending_reinvite::a_realign_freed_by_own_invite(ctx));
                    return ok(actions);
                }
                // 3xx-6xx — Alice and Bob disagree on SDP. BYE both with Reason.
                let reason = reason_header(resp.status(), resp.reason());
                ok(vec![
                    RuleAction::AddCdrEvent {
                        event_type: CdrEventType::Reject,
                        leg_id: "a".to_string(),
                        status_code: Some(resp.status() as i64),
                        reason: Some(format!("promote-pem-to-200:resync-failed:{reason}")),
                    },
                    RuleAction::SetPromotePem { state: None },
                    RuleAction::BeginTermination {
                        reason: Some(reason),
                        cause: TerminationCause::RemoteFinal,
                        by_leg: Some("a".to_string()),
                    },
                ])
            },
        ),
        // ── Rule 5: reject A re-INVITE/UPDATE during window → 491, or the §14.2 /
        // RFC 3311 §5.2 refusal where an offer of alice's is open ─────────────
        rule(
            "promote-reject-a-reinvite-update",
            &[],
            Match::request()
                .methods(&["INVITE", "UPDATE"])
                .direction(Direction::FromA)
                .filter(|ctx| promote_pem_active(ctx) && window_open(ctx)),
            |ctx| ok(vec![super::pending_refusal::refuse_pending(ctx)]),
        ),
        // ── Rule 6: reject A INFO/MESSAGE during window → 488 ────────────────
        rule(
            "promote-reject-a-other-indialog",
            &[],
            Match::request()
                .methods(&["INFO", "MESSAGE"])
                .direction(Direction::FromA)
                .filter(|ctx| promote_pem_active(ctx) && window_open(ctx)),
            |_ctx| {
                ok(vec![RuleAction::Respond {
                    status: 488,
                    reason: "Not Acceptable Here".to_string(),
                    body: vec![],
                    content_type: None,
                }])
            },
        ),
        // ── Rule 7: absorb A's ACK to the synthetic 200 (beats relay-ack) ────
        rule(
            "promote-absorb-a-ack",
            &[],
            Match::request().method("ACK").direction(Direction::FromA).filter(callee_awaited),
            |ctx| {
                let mut actions = vec![RuleAction::AddCdrEvent {
                    event_type: CdrEventType::Provisional,
                    leg_id: "a".to_string(),
                    status_code: Some(0),
                    reason: Some("promote-pem-to-200:ack-absorbed".to_string()),
                }];
                // Her INVITE made no offer: the description her ACK carries
                // answers the one promoted, and waits for bob's 200.
                let answered = ctx
                    .request()
                    .and_then(|ack| ack.sdp())
                    .filter(|_| ctx.caller_invite().is_some_and(|invite| invite.sdp().is_none()));
                if let (Some(answer), Some(state)) = (answered, ctx.call.promote_pem_state()) {
                    actions.push(RuleAction::SetPromotePem {
                        state: Some(PromotePemState {
                            caller_answer: Some(answer.to_vec()),
                            ..state.clone()
                        }),
                    });
                }
                ok(actions)
            },
        ),
        promote_b_no_answer(),
        promote_b_invite_timeout(),
        // ── Rule 8: B fails post-promote → BYE A with Reason ─────────────────
        rule(
            "promote-b-fails-post-promote",
            &[],
            Match::response()
                .method("INVITE")
                .direction(Direction::FromB)
                .leg_states(&[LegState::Trying, LegState::Early])
                .call_state(call::CallModelState::Active)
                .filter(|ctx| {
                    callee_awaited(ctx) && ctx.response().is_some_and(|r| r.status() >= 300)
                }),
            |ctx| {
                let resp = ctx.response()?;
                let b = ctx.source_leg_id.to_string();
                let reason = reason_header(resp.status(), resp.reason());
                ok(vec![
                    RuleAction::AddCdrEvent {
                        event_type: CdrEventType::Reject,
                        leg_id: b.clone(),
                        status_code: Some(resp.status() as i64),
                        reason: Some(format!("promote-pem-to-200:b-failed:{reason}")),
                    },
                    RuleAction::TerminateLeg { leg_id: b.clone(), end: LegEnd::InviteRejected },
                    RuleAction::SetPromotePem { state: None },
                    RuleAction::BeginTermination {
                        reason: Some(reason),
                        cause: TerminationCause::RemoteFinal,
                        by_leg: Some(b),
                    },
                ])
            },
        ),
    ]
}

/// `promote-b-no-answer` — the ring deadline of a callee whose promoted early
/// media answered Alice and who never answered himself ([`callee_unanswered`]).
/// Once a callee has answered, the fire is CORE `no-answer`'s, which does
/// nothing.
fn promote_b_no_answer() -> RuleDefinition {
    rule(
        "promote-b-no-answer",
        &["no-answer"],
        Match::timer()
            .timer_type(TimerType::NoAnswer)
            .call_state(call::CallModelState::Active)
            .filter(callee_awaited),
        |ctx| callee_unanswered(ctx, "no_answer_timeout"),
    )
}

/// `promote-b-invite-timeout` — the INVITE of that callee gave up at its
/// transaction's bound: the call ends as at his ring deadline. It displaces
/// `handle-timeout`, whose reading of a pending leg is the setup's. The
/// INVITE of a callee CANCELled earlier is `handle-timeout`'s.
fn promote_b_invite_timeout() -> RuleDefinition {
    rule(
        "promote-b-invite-timeout",
        &["handle-timeout"],
        Match::timeout()
            .method("INVITE")
            .leg_states(&[LegState::Trying, LegState::Early])
            .call_state(call::CallModelState::Active)
            .filter(callee_awaited),
        |ctx| callee_unanswered(ctx, "transaction_timeout"),
    )
}

/// The promoted callee gave no final: his silence recorded under `reason`, he
/// is CANCELled and Alice BYEd stating the 480 an unanswered caller is given,
/// as his refusal after a promotion ends the call. No failover is consulted.
fn callee_unanswered(ctx: &RuleContext, reason: &str) -> Option<RuleHandleResult> {
    let b = ctx.source_leg_id.to_string();
    ok(vec![
        RuleAction::AddCdrEvent {
            event_type: CdrEventType::Timeout,
            leg_id: b.clone(),
            status_code: None,
            reason: Some(reason.to_string()),
        },
        RuleAction::DestroyLeg { leg_id: b.clone(), headers: vec![] },
        RuleAction::SetPromotePem { state: None },
        RuleAction::BeginTermination {
            reason: Some(reason_header(480, "Temporarily Unavailable")),
            cause: TerminationCause::Timeout(TimeoutKind::NoAnswer),
            by_leg: Some(b),
        },
    ])
}

fn keepalive_interval(ctx: &RuleContext) -> i64 {
    // Operator/worker knob — see `defaults::keepalive_interval`.
    ctx.config.keepalive_interval_sec
}
fn max_duration(ctx: &RuleContext) -> i64 {
    ctx.call.features().map(|f| f.platform.max_duration_ms).unwrap_or(3_600_000)
}

#[cfg(test)]
mod tests;
