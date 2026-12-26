//! Cross-phase guards + the overall-safety watchdog: a second REFER (491),
//! glare re-INVITEs from C or A during realign (491), the referrer B's
//! in-dialog requests during realign (its BYE ends its leg alone, its ACK is
//! `relay-ack`'s, its PRACK `relay-prack`'s, any other 500 with
//! `Retry-After`, or its permanent final where no relay carries its method),
//! and the whole-transfer safety timeout (the transfer fails alone while C has
//! not answered, a rollback after).

use b2bua_sdk::sm_rule;
use call::{CdrEventType, Direction, TerminationCause, TimeoutKind};
use sip_message::Method;

use super::c_ringing::target_unanswered;
use super::{realign, state, Phase, TRANSFER_MACHINE};
use crate::rules::refer_transfer::ok;
use crate::rules::{pending_reinvite, Terminal};
use b2bua_sdk::model::{Effect, LegEnd, Match, RuleAction, RuleDefinition};
use call::TimerKey;

/// transfer-reject-second-refer — a second REFER while active → 491.
pub(super) fn reject_second_refer() -> RuleDefinition {
    sm_rule! {
        id: "transfer-reject-second-refer",
        machine: TRANSFER_MACHINE,
        active: [ Phase::ReferAuthorizing, Phase::CRinging, Phase::CRealigning, Phase::ARealigning ],
        transitions: [],
        effects: [
            Effect::Respond { status: 491, label: "491 → B (second REFER pending)" },
        ],
        matcher: Match::request()
            .method("REFER")
            .direction(Direction::FromB),
        handle: |_ctx| {
            ok(vec![RuleAction::Respond {
                status: 491,
                reason: "Request Pending".to_string(),
                body: vec![],
                content_type: None,
            }])
        },
    }
}

/// transfer-c-glare-reinvite — C re-INVITEs during realigning → 491.
/// Beats CORE `reinvite-glare`/`relay-reinvite` by SERVICE_LAYER.
pub(super) fn c_glare_reinvite() -> RuleDefinition {
    sm_rule! {
        id: "transfer-c-glare-reinvite",
        machine: TRANSFER_MACHINE,
        active: [ Phase::CRealigning, Phase::ARealigning ],
        transitions: [],
        effects: [
            Effect::Respond { status: 491, label: "491 → C (glare during realign)" },
        ],
        matcher: Match::request()
            .method("INVITE")
            .direction(Direction::FromB)
            .filter(|ctx| {
                state(ctx).and_then(|s| s.c_leg_id.as_deref()) == Some(ctx.source_leg_id)
            }),
        handle: |_ctx| {
            ok(vec![RuleAction::Respond {
                status: 491,
                reason: "Request Pending".to_string(),
                body: vec![],
                content_type: None,
            }])
        },
    }
}

/// transfer-a-glare-reinvite — A re-INVITEs during realigning → 491.
/// Beats CORE `relay-reinvite` by SERVICE_LAYER.
pub(super) fn a_glare_reinvite() -> RuleDefinition {
    sm_rule! {
        id: "transfer-a-glare-reinvite",
        machine: TRANSFER_MACHINE,
        active: [ Phase::CRealigning, Phase::ARealigning ],
        transitions: [],
        effects: [
            Effect::Respond { status: 491, label: "491 → A (glare during realign)" },
        ],
        matcher: Match::request()
            .method("INVITE")
            .direction(Direction::FromA),
        handle: |_ctx| {
            ok(vec![RuleAction::Respond {
                status: 491,
                reason: "Request Pending".to_string(),
                body: vec![],
                content_type: None,
            }])
        },
    }
}

/// transfer-overall-timeout-before-answer — the overall-safety watchdog fired
/// before C answered: the transfer fails as C's own silence fails it
/// ([`target_unanswered`]).
pub(super) fn overall_timeout_before_answer() -> RuleDefinition {
    sm_rule! {
        id: "transfer-overall-timeout-before-answer",
        machine: TRANSFER_MACHINE,
        active: [ Phase::ReferAuthorizing, Phase::CRinging ],
        transitions: [ Phase::ReferAuthorizing => Terminal, Phase::CRinging => Terminal ],
        effects: [
            Effect::Originate { method: Method::Notify, label: "NOTIFY terminated (408) → referrer" },
            Effect::Originate { method: Method::Cancel, label: "CANCEL → C (where it was dialled)" },
            Effect::GuardTimer { timer: call::TimerType::ReferSubscriptionExpiry, scope: call::TimerScopeKind::Call, label: "cancel subscription-expiry" },
            Effect::GuardTimer { timer: call::TimerType::ReferOverallSafety, scope: call::TimerScopeKind::Call, label: "clear overall" },
            Effect::LifecycleCommand { label: "terminate (A has no peer left)" },
        ],
        matcher: Match::timer()
            .timer_type(call::TimerType::ReferOverallSafety),
        handle: |ctx| target_unanswered(ctx, "transfer-overall-timeout"),
    }
}

/// transfer-overall-timeout — the overall-safety watchdog fired once C had
/// answered and the referrer was told so → rollback. Cancel the sub-expiry +
/// both possible `refer_reinvite_answer` ids (C's and A's), CDR timeout,
/// begin-termination.
pub(super) fn overall_timeout() -> RuleDefinition {
    sm_rule! {
        id: "transfer-overall-timeout",
        machine: TRANSFER_MACHINE,
        active: [ Phase::CRealigning, Phase::ARealigning ],
        transitions: [],
        effects: [
            Effect::GuardTimer { timer: call::TimerType::ReferSubscriptionExpiry, scope: call::TimerScopeKind::Call, label: "cancel subscription-expiry" },
            Effect::GuardTimer { timer: call::TimerType::ReferReinviteAnswer, scope: call::TimerScopeKind::Leg, label: "cancel both re-INVITE watchdogs" },
            Effect::LifecycleCommand { label: "terminate (overall-safety watchdog rollback)" },
        ],
        matcher: Match::timer()
            .timer_type(call::TimerType::ReferOverallSafety),
        handle: |ctx| {
            let st = state(ctx)?.clone();
            let mut actions = vec![RuleAction::cancel(TimerKey::call(
                call::TimerType::ReferSubscriptionExpiry,
            ))];
            if let Some(c_leg_id) = st.c_leg_id.clone() {
                actions.push(RuleAction::cancel(TimerKey::leg(
                    call::TimerType::ReferReinviteAnswer,
                    &c_leg_id,
                )));
            }
            actions.push(RuleAction::cancel(TimerKey::leg(
                call::TimerType::ReferReinviteAnswer,
                "a",
            )));
            actions.push(RuleAction::AddCdrEvent {
                event_type: CdrEventType::Timeout,
                leg_id: "a".to_string(),
                status_code: None,
                reason: Some("transfer-overall-timeout".to_string()),
            });
            actions.push(RuleAction::BeginTermination {
                reason: None,
                cause: TerminationCause::Timeout(TimeoutKind::Setup),
                by_leg: None,
            });
            ok(actions)
        },
    }
}

/// transfer-referrer-bye — referrer B's BYE during realigning. C has answered
/// and the success NOTIFY (sipfrag 200) is issued, so B is no longer a party
/// of the session (RFC 5589 §6.1): its BYE is answered 200 and ends B's leg
/// alone; the transfer goes on to merge A↔C. Where B leaves without ACKing A's
/// 2xx to its re-INVITE ([`pending_reinvite::her_2xx_unacknowledged`]), this
/// stack ACKs it (RFC 3261 §13.2.2.4). A parked a-realign re-INVITE leaves
/// where his leaving frees her dialog
/// ([`pending_reinvite::her_peer_leaving_frees_her_dialog`], ADR-0064 §3).
pub(super) fn referrer_bye_in_realign() -> RuleDefinition {
    sm_rule! {
        id: "transfer-referrer-bye",
        machine: TRANSFER_MACHINE,
        active: [ Phase::CRealigning, Phase::ARealigning ],
        transitions: [],
        effects: [
            Effect::Respond { status: 200, label: "200 → B (the referrer leaves; the transfer goes on)" },
            Effect::Originate { method: Method::Ack, label: "ACK → A (her 2xx he left un-ACKed)" },
            Effect::Originate { method: Method::Invite, label: "re-INVITE → A (the parked a-realign, once her dialog is free)" },
        ],
        matcher: Match::request()
            .method("BYE")
            .direction(Direction::FromB)
            .filter(|ctx| {
                state(ctx).map(|s| s.referrer_leg_id.as_str()) == Some(ctx.source_leg_id)
            }),
        handle: |ctx| {
            let referrer = ctx.source_leg_id.to_string();
            let mut actions = vec![
                RuleAction::Respond {
                    status: 200,
                    reason: "OK".to_string(),
                    body: vec![],
                    content_type: None,
                },
                RuleAction::TerminateLeg { leg_id: referrer.clone(), end: LegEnd::PeerByeAnswered },
                RuleAction::AddCdrEvent {
                    event_type: CdrEventType::Bye,
                    leg_id: referrer,
                    status_code: None,
                    reason: None,
                },
            ];
            if pending_reinvite::her_2xx_unacknowledged(ctx) {
                actions.push(RuleAction::AckLeg { leg_id: "a".to_string(), body: None });
            }
            if pending_reinvite::her_peer_leaving_frees_her_dialog(ctx) {
                actions.extend(realign::parked_a_realign(ctx).into_iter().flatten());
            }
            ok(actions)
        },
    }
}

/// transfer-b-in-cre-are-reject: referrer B's in-dialog request during
/// realigning → 500 with `Retry-After`, or the permanent final of a method
/// relayed in no dialog (489 to a SUBSCRIBE). Its dialog lives until the merge's
/// BYE; a 481 would end it at B (RFC 3261 §12.2.1.2). Its BYE is
/// `transfer-referrer-bye`'s, its ACK `relay-ack`'s (no response, §17.1.1.3),
/// its PRACK `relay-prack`'s (a 2xx or a 481, RFC 3262 §3).
pub(super) fn b_in_realign_reject() -> RuleDefinition {
    sm_rule! {
        id: "transfer-b-in-cre-are-reject",
        machine: TRANSFER_MACHINE,
        active: [ Phase::CRealigning, Phase::ARealigning ],
        transitions: [],
        effects: [
            Effect::Respond { status: 500, label: "500 + Retry-After → B (held off until merge)" },
        ],
        matcher: Match::request()
            .direction(Direction::FromB)
            .filter(|ctx| {
                let held_off = ctx
                    .request()
                    .is_some_and(|r| !matches!(r.method(), Method::Bye | Method::Ack | Method::Prack));
                held_off
                    && state(ctx).map(|s| s.referrer_leg_id.as_str()) == Some(ctx.source_leg_id)
            }),
        handle: |_ctx| ok(vec![RuleAction::RefuseNotNow]),
    }
}
