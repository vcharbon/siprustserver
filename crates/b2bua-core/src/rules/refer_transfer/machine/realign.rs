//! CRealigning / ARealigning phases (RFC 3725 §4.1, flow I): an offerless
//! re-INVITE draws C's offer in its 2xx, the a-realign re-INVITE carries that
//! offer to A, and the ACK of C's 2xx carries A's answer; A↔C merge on
//! success. Each realign step has a 200 / fail / timeout triple; failures roll
//! the whole call back (begin-termination BYEs A, B and C).

use b2bua_sdk::sm_rule;
use call::{CdrEventType, Direction, LegState, TerminationCause, TimeoutKind, TransferPhase};
use sip_message::Method;

use super::{state, Phase, TRANSFER_MACHINE};
use crate::rules::held_ack::{self, HELD_ACK_BOUND_MS};
use crate::rules::refer_transfer::ok;
use crate::rules::{pending_reinvite, relay, release_reroute, Terminal};
use b2bua_sdk::model::{
    Body, Effect, Match, MessageTransform, RuleAction, RuleContext, RuleDefinition, TimerDelay,
};
use call::TimerKey;

/// transfer-c-realign-200 — C answers the c-realign re-INVITE (200).
/// Distinguished from `transfer-c-200-initial` by `legState: confirmed`
/// (the initial INVITE answered trying/early). A copy of the 2xx to C's
/// first INVITE (RFC 3261 §13.3.1.4) answers nothing pending
/// ([`RuleContext::answers_last_sent_invite`]); it is `re-ack-earlier-2xx`'s.
/// The a-realign re-INVITE carries C's 2xx description to A. Where that 2xx
/// makes the offer (the re-INVITE carried none, RFC 3264 §4), C's ACK waits
/// for A's answer (RFC 3725 §4.1, flow I), and A's watchdog runs at most
/// [`HELD_ACK_BOUND_MS`]; otherwise C is ACKed bare now. A 2xx withholding
/// the offer is [`c_realign_200_without_offer`]'s. While an INVITE is in
/// progress on A's dialog or an UPDATE offer unanswered there
/// ([`pending_reinvite::her_dialog_is_held`]), the a-realign re-INVITE waits
/// in the transfer state and leaves as the last of them ends
/// ([`a_realign_on_ack`], [`a_realign_on_final`], or
/// [`pending_reinvite::a_realign_freed_by_own_invite`]), under A's watchdog.
///
/// [`RuleContext::answers_last_sent_invite`]: b2bua_sdk::model::RuleContext::answers_last_sent_invite
pub(super) fn c_realign_200() -> RuleDefinition {
    sm_rule! {
        id: "transfer-c-realign-200",
        machine: TRANSFER_MACHINE,
        active: [ Phase::CRealigning ],
        transitions: [ Phase::CRealigning => Phase::ARealigning ],
        effects: [
            Effect::Originate { method: Method::Ack, label: "ACK → C (c-realign answered; held for A's answer when C offers)" },
            Effect::Originate { method: Method::Invite, label: "re-INVITE → A (a-realign, C's offer; parked while an INVITE or an UPDATE offer holds A's dialog)" },
            Effect::GuardTimer { timer: call::TimerType::ReferReinviteAnswer, scope: call::TimerScopeKind::Leg, label: "cancel C / arm A re-INVITE watchdog" },
        ],
        matcher: Match::response()
            .method("INVITE")
            .status_class(2)
            .direction(Direction::FromB)
            .leg_states(&[LegState::Confirmed])
            .filter(|ctx| {
                state(ctx).and_then(|s| s.c_leg_id.as_deref()) == Some(ctx.source_leg_id)
                    && ctx.answers_last_sent_invite()
                    && !withholds_the_offer(ctx, ctx.source_leg_id)
            }),
        handle: |ctx| {
            let st = state(ctx)?.clone();
            let resp = ctx.response()?;
            let c_leg_id = st.c_leg_id.clone()?;
            let c_realign_sdp = resp.body().clone();
            let watchdog = TimerDelay::secs(ctx.config.refer_reinvite_answer_sec);
            let watchdog = if offers_to_its_ack(ctx, &c_leg_id) {
                let bound = i64::try_from(HELD_ACK_BOUND_MS).unwrap_or(i64::MAX);
                TimerDelay::millis(watchdog.as_millis().min(bound))
            } else {
                watchdog
            };

            let mut new_state = st.clone();
            new_state.phase = TransferPhase::ARealigning;

            let mut actions = vec![
                RuleAction::AckLegAnswering { leg_id: c_leg_id.clone(), answer: None },
                RuleAction::cancel(TimerKey::leg(call::TimerType::ReferReinviteAnswer, &c_leg_id)),
                RuleAction::arm(TimerKey::leg(call::TimerType::ReferReinviteAnswer, "a"), watchdog),
            ];
            if pending_reinvite::her_dialog_is_held(ctx) {
                let parked = pending_reinvite::park(&c_leg_id, &c_realign_sdp, resp.headers());
                new_state.pending_a_realign = Some(Box::new(parked));
            } else {
                let body = Body::from_leg(c_realign_sdp.to_vec(), c_leg_id.clone())
                    .described_by(resp.headers());
                actions.push(a_realign(body));
            }
            actions.push(RuleAction::SetTransfer { state: Some(new_state) });
            ok(actions)
        },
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

/// The re-INVITE parked in the transfer state leaves toward A, carrying C's
/// description; `None` when none waits. It follows the action taking the
/// message that freed her dialog (ADR-0064 §3).
pub(crate) fn parked_a_realign(ctx: &RuleContext) -> Option<[RuleAction; 2]> {
    let mut st = state(ctx)?.clone();
    let parked = *st.pending_a_realign.take()?;
    let leaving = a_realign(pending_reinvite::offer(parked));
    Some([leaving, RuleAction::SetTransfer { state: Some(st) }])
}

/// `taking`, then the re-INVITE it frees ([`parked_a_realign`]).
fn release_a_realign(
    ctx: &RuleContext,
    taking: RuleAction,
) -> Option<b2bua_sdk::model::RuleHandleResult> {
    let [leaving, state] = parked_a_realign(ctx)?;
    ok(vec![taking, leaving, state])
}

/// transfer-a-realign-on-ack — the ACK the a-realign re-INVITE waits for
/// ([`c_realign_200`]): A's, or B's ACK of her 2xx. The ACK is relayed to
/// its peer, as `relay-ack` relays it, then the parked re-INVITE leaves,
/// carrying C's description (ADR-0064 §3). It matches only an ACK that frees
/// her dialog ([`pending_reinvite::ack_frees_her_dialog`]); any other ACK is
/// `relay-ack`'s, and A's watchdog bounds the wait.
pub(super) fn a_realign_on_ack() -> RuleDefinition {
    sm_rule! {
        id: "transfer-a-realign-on-ack",
        machine: TRANSFER_MACHINE,
        active: [ Phase::ARealigning ],
        transitions: [],
        effects: [
            Effect::Relay { label: "ACK → its peer (A's to B, or B's to A)" },
            Effect::Originate { method: Method::Invite, label: "re-INVITE → A (the parked a-realign, C's offer)" },
        ],
        matcher: Match::request()
            .method("ACK")
            .taking_refusal_acks()
            .filter(|ctx| {
                state(ctx).is_some_and(|s| s.pending_a_realign.is_some())
                    && pending_reinvite::ack_frees_her_dialog(ctx)
            }),
        handle: |ctx| {
            let relay = RuleAction::RelayToPeer { transform: MessageTransform::default() };
            release_a_realign(ctx, relay)
        },
    }
}

/// transfer-a-realign-on-final — the final that leaves A's dialog free
/// ([`pending_reinvite::final_freeing_her_dialog`]): hers to B's re-INVITE, a
/// refusal relayed to him, or any final to one CANCELled when he hung up, which
/// goes to no one; or the final to an UPDATE offer between them, relayed to its
/// sender. The parked a-realign re-INVITE leaves in that turn.
pub(super) fn a_realign_on_final() -> RuleDefinition {
    sm_rule! {
        id: "transfer-a-realign-on-final",
        machine: TRANSFER_MACHINE,
        active: [ Phase::ARealigning ],
        transitions: [],
        effects: [
            Effect::Relay { label: "final → its request's sender (A's refusal of B's re-INVITE, none once he hung up; the final to an UPDATE offer)" },
            Effect::Originate { method: Method::Ack, label: "ACK → A (her 2xx to his CANCELled re-INVITE)" },
            Effect::Originate { method: Method::Invite, label: "re-INVITE → A (the parked a-realign, C's offer)" },
        ],
        matcher: Match::response().methods(&["INVITE", "UPDATE"]).filter(|ctx| {
            state(ctx).is_some_and(|s| s.pending_a_realign.is_some())
                && pending_reinvite::final_freeing_her_dialog(ctx).is_some()
        }),
        handle: |ctx| release_a_realign(ctx, pending_reinvite::final_freeing_her_dialog(ctx)?),
    }
}

/// The a-realign re-INVITE has left toward A: none waits in the transfer
/// state. Only then can a response of hers in `ARealigning`
/// answer it.
fn a_realign_sent(ctx: &RuleContext) -> bool {
    state(ctx).is_some_and(|s| s.pending_a_realign.is_none())
}

/// Whether `ctx`'s 2xx, C's to the c-realign re-INVITE on `c_leg_id`, makes
/// an offer its ACK owes the answer to: it carries a session description and
/// the re-INVITE carried none (RFC 3264 §4). That re-INVITE states no
/// `100rel` ([`crate::rules::capabilities::for_reinvite`]), so C's offer comes
/// in this 2xx, never first in a reliable provisional (RFC 3262 §3).
fn offers_to_its_ack(ctx: &RuleContext, c_leg_id: &str) -> bool {
    described(ctx) && reinvite_offerless(ctx, c_leg_id)
}

/// Whether `ctx`'s 2xx, C's to the offerless c-realign re-INVITE on
/// `c_leg_id`, carries no session description, the offer RFC 3264 §5.1 has
/// it make.
fn withholds_the_offer(ctx: &RuleContext, c_leg_id: &str) -> bool {
    !described(ctx) && reinvite_offerless(ctx, c_leg_id)
}

fn described(ctx: &RuleContext) -> bool {
    ctx.response().is_some_and(|r| r.sdp().is_some())
}

/// Whether the INVITE C's confirmed dialog on `c_leg_id` last carried made
/// no offer.
fn reinvite_offerless(ctx: &RuleContext, c_leg_id: &str) -> bool {
    ctx.call.b_legs().iter().find(|l| l.leg_id == c_leg_id).is_some_and(|l| {
        l.dialogs.confirmed().is_some_and(|d| !relay::acked_invite_carries_offer(l, d))
    })
}

/// transfer-c-realign-200-without-offer — C's 2xx to the offerless c-realign
/// re-INVITE carries no description, so nothing can be offered A: C's 2xx
/// is ACKed bare, as it owes no answer, and the transfer rolls back as a
/// rejected c-realign does (begin-termination BYEs A, B and C). A is never
/// re-INVITEd offerless.
pub(super) fn c_realign_200_without_offer() -> RuleDefinition {
    sm_rule! {
        id: "transfer-c-realign-200-without-offer",
        machine: TRANSFER_MACHINE,
        active: [ Phase::CRealigning ],
        transitions: [],
        effects: [
            Effect::Originate { method: Method::Ack, label: "ACK → C (bare, its 2xx made no offer)" },
            Effect::GuardTimer { timer: call::TimerType::ReferReinviteAnswer, scope: call::TimerScopeKind::Leg, label: "cancel the re-INVITE watchdog" },
            Effect::GuardTimer { timer: call::TimerType::ReferOverallSafety, scope: call::TimerScopeKind::Call, label: "cancel overall" },
            Effect::LifecycleCommand { label: "terminate (c-realign rollback — BYE A/B/C)" },
        ],
        matcher: Match::response()
            .method("INVITE")
            .status_class(2)
            .direction(Direction::FromB)
            .leg_states(&[LegState::Confirmed])
            .filter(|ctx| {
                state(ctx).and_then(|s| s.c_leg_id.as_deref()) == Some(ctx.source_leg_id)
                    && ctx.answers_last_sent_invite()
                    && withholds_the_offer(ctx, ctx.source_leg_id)
            }),
        handle: |ctx| {
            let c_leg_id = state(ctx)?.c_leg_id.clone()?;
            ok(vec![
                RuleAction::AckLegAnswering { leg_id: c_leg_id.clone(), answer: None },
                RuleAction::cancel(TimerKey::leg(call::TimerType::ReferReinviteAnswer, &c_leg_id)),
                RuleAction::cancel(TimerKey::call(call::TimerType::ReferOverallSafety)),
                RuleAction::AddCdrEvent {
                    event_type: CdrEventType::Reject,
                    leg_id: c_leg_id.clone(),
                    status_code: Some(200),
                    reason: Some("transfer-rollback-c-realign".to_string()),
                },
                RuleAction::BeginTermination {
                    reason: None,
                    cause: TerminationCause::RemoteFinal,
                    by_leg: Some(c_leg_id),
                },
            ])
        },
    }
}

/// transfer-c-realign-fail — C rejects the c-realign re-INVITE → rollback;
/// a refusal for now does so only past its retries (ADR-0075).
/// `legState: confirmed` distinguishes this from `transfer-c-fail-initial`.
/// begin-termination BYEs all three confirmed legs (A, B, C). The slice is
/// NOT cleared — the call termination path drops it.
pub(super) fn c_realign_fail() -> RuleDefinition {
    sm_rule! {
        id: "transfer-c-realign-fail",
        machine: TRANSFER_MACHINE,
        active: [ Phase::CRealigning ],
        transitions: [],
        effects: [
            Effect::GuardTimer { timer: call::TimerType::ReferReinviteAnswer, scope: call::TimerScopeKind::Leg, label: "cancel the re-INVITE watchdog" },
            Effect::GuardTimer { timer: call::TimerType::ReferOverallSafety, scope: call::TimerScopeKind::Call, label: "cancel overall" },
            Effect::LifecycleCommand { label: "terminate (c-realign rollback — BYE A/B/C)" },
        ],
        matcher: Match::response()
            .method("INVITE")
            .direction(Direction::FromB)
            .leg_states(&[LegState::Confirmed])
            .filter(|ctx| {
                let is_fail = ctx.response().map(|r| r.status() >= 300).unwrap_or(false);
                is_fail
                    && state(ctx).and_then(|s| s.c_leg_id.as_deref()) == Some(ctx.source_leg_id)
            }),
        handle: |ctx| {
            let st = state(ctx)?.clone();
            let resp = ctx.response()?;
            let mut actions = vec![];
            if let Some(c_leg_id) = st.c_leg_id.clone() {
                actions.push(RuleAction::cancel(TimerKey::leg(
                    call::TimerType::ReferReinviteAnswer,
                    &c_leg_id,
                )));
            }
            actions.push(RuleAction::cancel(TimerKey::call(call::TimerType::ReferOverallSafety)));
            if let Some(c_leg_id) = st.c_leg_id.clone() {
                actions.push(RuleAction::AddCdrEvent {
                    event_type: CdrEventType::Reject,
                    leg_id: c_leg_id,
                    status_code: Some(resp.status() as i64),
                    reason: Some("transfer-rollback-c-realign".to_string()),
                });
            }
            actions.push(RuleAction::BeginTermination {
                reason: None,
                cause: TerminationCause::RemoteFinal,
                by_leg: st.c_leg_id.clone(),
            });
            ok(actions)
        },
    }
}

/// transfer-c-realign-timeout — `refer_reinvite_answer` fired while
/// c-realigning (C never answered the re-INVITE) → rollback. Shares the
/// timer type with `transfer-a-realign-timeout`; the active-state gate
/// keeps them mutually exclusive.
pub(super) fn c_realign_timeout() -> RuleDefinition {
    sm_rule! {
        id: "transfer-c-realign-timeout",
        machine: TRANSFER_MACHINE,
        active: [ Phase::CRealigning ],
        transitions: [],
        effects: [
            Effect::GuardTimer { timer: call::TimerType::ReferOverallSafety, scope: call::TimerScopeKind::Call, label: "cancel overall-safety" },
            Effect::LifecycleCommand { label: "terminate (c-realign timeout rollback)" },
        ],
        matcher: Match::timer()
            .timer_type(call::TimerType::ReferReinviteAnswer),
        handle: |ctx| ok(c_realign_rollback(ctx, None)?),
    }
}

/// transfer-c-realign-txn-timeout — the c-realign re-INVITE's client
/// transaction gave up (Timer B, or the INVITE bound after a provisional)
/// → the same rollback as its watchdog. C does not carry the call before the
/// merge, so the default would end C's dialog alone; the transfer machine
/// owns that failure.
pub(super) fn c_realign_txn_timeout() -> RuleDefinition {
    sm_rule! {
        id: "transfer-c-realign-txn-timeout",
        machine: TRANSFER_MACHINE,
        active: [ Phase::CRealigning ],
        transitions: [],
        effects: [
            Effect::GuardTimer { timer: call::TimerType::ReferReinviteAnswer, scope: call::TimerScopeKind::Leg, label: "cancel the re-INVITE watchdog" },
            Effect::GuardTimer { timer: call::TimerType::ReferOverallSafety, scope: call::TimerScopeKind::Call, label: "cancel overall-safety" },
            Effect::LifecycleCommand { label: "terminate (c-realign timeout rollback)" },
        ],
        matcher: Match::timeout().filter(|ctx| {
            ctx.timeout_method() == Some("INVITE")
                && state(ctx).and_then(|s| s.c_leg_id.as_deref()) == Some(ctx.source_leg_id)
        }),
        handle: |ctx| {
            let watchdog = TimerKey::leg(call::TimerType::ReferReinviteAnswer, ctx.source_leg_id);
            ok(c_realign_rollback(ctx, Some(watchdog))?)
        },
    }
}

/// The c-realign rollback: cancel `watchdog` when it still runs and the
/// overall-safety timer, record C's timeout and end the call (A, B and C are
/// BYE'd).
fn c_realign_rollback(
    ctx: &b2bua_sdk::model::RuleContext,
    watchdog: Option<TimerKey>,
) -> Option<Vec<RuleAction>> {
    let st = state(ctx)?.clone();
    let mut actions: Vec<RuleAction> = watchdog.into_iter().map(RuleAction::cancel).collect();
    actions.push(RuleAction::cancel(TimerKey::call(call::TimerType::ReferOverallSafety)));
    if let Some(c_leg_id) = st.c_leg_id.clone() {
        actions.push(RuleAction::AddCdrEvent {
            event_type: CdrEventType::Timeout,
            leg_id: c_leg_id,
            status_code: None,
            reason: Some("transfer-rollback-c-realign".to_string()),
        });
    }
    actions.push(RuleAction::BeginTermination {
        reason: None,
        cause: TerminationCause::Timeout(TimeoutKind::NoAnswer),
        by_leg: st.c_leg_id.clone(),
    });
    Some(actions)
}

/// transfer-a-realign-200 — A answers the a-realign re-INVITE (200) →
/// merge(a, c). The transfer is complete: ACK A, cancel A's
/// `refer_reinvite_answer` + the overall-safety timer, `merge(a, cLegId)`
/// (A↔C now bridged), release the referrer B when it has not hung up (BYE;
/// a BYE of B's crossing it is `resolve-cross-bye`'s), CDR answer
/// "transfer-completed", and clear the slice. A copy of an earlier 2xx of A's
/// answers nothing pending ([`pending_reinvite::answers_own_reinvite`]): once
/// the a-realign re-INVITE has left it is `re-ack-earlier-2xx`'s; while that
/// re-INVITE still waits ([`a_realign_sent`]), the copy is of the 2xx to her
/// dialog's last INVITE, `re-ack-retransmitted-2xx`'s once its ACK left.
/// C's ACK held for A's answer leaves after A's, carrying it (RFC 3725 §4.1).
/// A release reroute's re-INVITE that waited for that answer leaves last
/// (ADR-0064 §3).
pub(super) fn a_realign_200() -> RuleDefinition {
    sm_rule! {
        id: "transfer-a-realign-200",
        machine: TRANSFER_MACHINE,
        active: [ Phase::ARealigning ],
        transitions: [ Phase::ARealigning => Terminal ],
        effects: [
            Effect::Originate { method: Method::Ack, label: "ACK → A (a-realign answered)" },
            Effect::Originate { method: Method::Ack, label: "ACK → C carrying A's answer (when held)" },
            Effect::GuardTimer { timer: call::TimerType::ReferReinviteAnswer, scope: call::TimerScopeKind::Leg, label: "cancel A re-INVITE watchdog" },
            Effect::GuardTimer { timer: call::TimerType::ReferOverallSafety, scope: call::TimerScopeKind::Call, label: "cancel overall" },
            Effect::LifecycleCommand { label: "merge A↔C (transfer complete)" },
            Effect::Originate { method: Method::Bye, label: "BYE → B (release the referrer)" },
            Effect::Originate { method: Method::Invite, label: "re-INVITE → A (a release reroute's, parked behind this one)" },
        ],
        matcher: Match::response()
            .method("INVITE")
            .status_class(2)
            .direction(Direction::FromA)
            .filter(|ctx| a_realign_sent(ctx) && pending_reinvite::answers_own_reinvite(ctx)),
        handle: |ctx| {
            let st = state(ctx)?.clone();
            let c_leg_id = st.c_leg_id.clone()?;
            let acks = std::iter::once(RuleAction::AckLeg { leg_id: "a".to_string(), body: None })
                .chain(held_ack::ack_carrying_callers_answer(ctx, &c_leg_id));
            ok(acks.chain([
                RuleAction::cancel(TimerKey::leg(call::TimerType::ReferReinviteAnswer, "a")),
                RuleAction::cancel(TimerKey::call(call::TimerType::ReferOverallSafety)),
                RuleAction::Merge {
                    leg_a: "a".to_string(),
                    leg_b: c_leg_id,
                },
                RuleAction::DestroyLeg { leg_id: st.referrer_leg_id.clone(), headers: vec![] },
                RuleAction::AddCdrEvent {
                    event_type: CdrEventType::Answer,
                    leg_id: "a".to_string(),
                    status_code: Some(200),
                    reason: Some("transfer-completed".to_string()),
                },
                RuleAction::SetTransfer { state: None },
            ])
            .chain(release_reroute::parked_a_realign(ctx).into_iter().flatten())
            .collect())
        },
    }
}

/// transfer-a-realign-fail — A rejects the a-realign re-INVITE → rollback,
/// once that re-INVITE has left ([`a_realign_sent`]) and she answers it
/// ([`pending_reinvite::answers_own_reinvite`]); a refusal for now does so
/// only past its retries (ADR-0075).
/// begin-termination BYEs all three confirmed legs (A, B, C); the slice is
/// dropped as the call terminates.
pub(super) fn a_realign_fail() -> RuleDefinition {
    sm_rule! {
        id: "transfer-a-realign-fail",
        machine: TRANSFER_MACHINE,
        active: [ Phase::ARealigning ],
        transitions: [],
        effects: [
            Effect::GuardTimer { timer: call::TimerType::ReferReinviteAnswer, scope: call::TimerScopeKind::Leg, label: "cancel A re-INVITE watchdog" },
            Effect::GuardTimer { timer: call::TimerType::ReferOverallSafety, scope: call::TimerScopeKind::Call, label: "cancel overall" },
            Effect::LifecycleCommand { label: "terminate (a-realign rollback — BYE A/B/C)" },
        ],
        matcher: Match::response()
            .method("INVITE")
            .direction(Direction::FromA)
            .filter(|ctx| {
                let is_fail = ctx.response().map(|r| r.status() >= 300).unwrap_or(false);
                is_fail && a_realign_sent(ctx) && pending_reinvite::answers_own_reinvite(ctx)
            }),
        handle: |ctx| {
            let resp = ctx.response()?;
            ok(vec![
                RuleAction::cancel(TimerKey::leg(call::TimerType::ReferReinviteAnswer, "a")),
                RuleAction::cancel(TimerKey::call(call::TimerType::ReferOverallSafety)),
                RuleAction::AddCdrEvent {
                    event_type: CdrEventType::Reject,
                    leg_id: "a".to_string(),
                    status_code: Some(resp.status() as i64),
                    reason: Some("transfer-rollback-a-realign".to_string()),
                },
                RuleAction::BeginTermination {
                    reason: None,
                    cause: TerminationCause::RemoteFinal,
                    by_leg: Some("a".to_string()),
                },
            ])
        },
    }
}

/// transfer-a-realign-timeout — `refer_reinvite_answer` fired while
/// a-realigning (A never answered) → rollback. Shares the timer type with
/// `transfer-c-realign-timeout`; the active-state gate + the fired timer's
/// leg=="a" keep them mutually exclusive.
pub(super) fn a_realign_timeout() -> RuleDefinition {
    sm_rule! {
        id: "transfer-a-realign-timeout",
        machine: TRANSFER_MACHINE,
        active: [ Phase::ARealigning ],
        transitions: [],
        effects: [
            Effect::GuardTimer { timer: call::TimerType::ReferOverallSafety, scope: call::TimerScopeKind::Call, label: "cancel overall-safety" },
            Effect::LifecycleCommand { label: "terminate (a-realign timeout rollback)" },
        ],
        matcher: Match::timer()
            .timer_type(call::TimerType::ReferReinviteAnswer)
            .filter(|ctx| {
                let timer_leg = ctx.timer_key().and_then(TimerKey::leg_id);
                timer_leg == Some("a")
            }),
        handle: |_ctx| {
            ok(vec![
                RuleAction::cancel(TimerKey::call(call::TimerType::ReferOverallSafety)),
                RuleAction::AddCdrEvent {
                    event_type: CdrEventType::Timeout,
                    leg_id: "a".to_string(),
                    status_code: None,
                    reason: Some("transfer-rollback-a-realign".to_string()),
                },
                RuleAction::BeginTermination {
                    reason: None,
                    cause: TerminationCause::Timeout(TimeoutKind::NoAnswer),
                    by_leg: Some("a".to_string()),
                },
            ])
        },
    }
}
