//! Teardown: graceful call termination, per-leg destruction, and the BYE /
//! initial-INVITE CANCEL builders; the transaction-scoped re-INVITE CANCEL is
//! [`super::reinvite_cancel`]'s. The ADR-0022 unanswered-a-leg 503 does NOT
//! live here — see `crate::rules::invariants`.

use call::helpers::{
    abandon_leg, record_dialled_invite_final, record_termination, retire_early_dialogs, Scope,
    TERMINATING_TIMEOUT_MS,
};
use call::{Call, Leg, LegKind, LegState, TerminationCause, TimerKey, TimerType};
use sip_message::generators::{self, InviteClientTransactionHandle, RelaySituation};
use sip_message::header::HeaderName;
use sip_message::{Method, SipHeader};

use crate::effects::{
    HandlerEffects, OutboundBody, OutboundSipEffect, OutboundTxnMode, Provenance,
};
use crate::rules::invariants::GLOBAL_CALL_MACHINE;
use crate::rules::relay;
use b2bua_sdk::event::CallEvent;
use b2bua_sdk::model::{LegEnd, RuleContext};

pub(super) use super::relayed_teardown::Relayed;
use super::relayed_teardown::{relayed_teardown, relayed_teardown_hops};
use super::settle::{settle, Cause, Legs};
use super::{ActionExecutor, Owed, Settle};

impl ActionExecutor<'_> {
    /// Graceful teardown. Every leg still in play is ended by what its state
    /// reads: a confirmed leg is BYEd (its dialog `Ending`), a ringing b-leg
    /// CANCELled; a caller not yet answered keeps her INVITE for the firing
    /// rule's final or the ADR-0022 unanswered-caller final. A leg that reads
    /// `Terminated` — the firing rule ended it, its CANCEL or BYE already
    /// left — is left alone. Then enter `terminating` and arm the safety
    /// timer.
    ///
    /// A terminating call makes no forward progress on its own clock: every
    /// per-leg `NoAnswer` entry and every service watchdog leaves the ledger
    /// and the driver, the ladders end, and every service machine is
    /// deactivated (its cursor removed) — so no fire reaches the terminating
    /// window and no restore of the record brings one back into it. A rule that keeps its
    /// machine through the teardown re-installs its cursor with a `SetState`
    /// after this action.
    ///
    /// A relayed INVITE still pending on any dialog is answered first (RFC 3261
    /// §15.1.2: a UAS ending a dialog still responds to its pending requests,
    /// 487 recommended), its target CANCELled, so no INVITE transaction is
    /// left open behind the BYEs — a copy of the call another owner serves is
    /// resident exactly while one is (ADR-0014). Every request a service held is answered 487 too.
    ///
    /// `source_leg_id` is intentionally *not* special-cased here: rules that
    /// consume a BYE end their source leg (`TerminateLeg`) before emitting
    /// begin-termination, so it reads `Terminated` here.
    ///
    /// `ended` is the termination record's `(cause, by_leg)`, written with
    /// this turn's clock when the call carries no record yet: the first
    /// termination names who ended the call. A tentative stated set gives way
    /// to the one it replaced before anything is sent.
    ///
    /// A BYE states, first found: the firing rule's `SIP;cause=…` value, the
    /// releasing peer's own `Reason` where the peer asked for the teardown,
    /// the lines a `release` decision folded this turn states, else the
    /// deployment's own cause for the cause the termination record names
    /// (`own_release_reason`, RFC 3326 §2: each is its sender's statement).
    /// No `Reason`, and no decided line, reaches a media leg.
    pub(super) fn begin_termination(
        &mut self,
        call: &mut Call,
        fx: &mut HandlerEffects,
        ctx: &RuleContext,
        reason: Option<&str>,
        ended: (TerminationCause, Option<String>),
    ) {
        record_termination(call, self.now_ms, ended.0, ended.1);
        crate::rules::stated_headers::withdraw_tentative(call);
        let now_ms = self.now_ms;
        settle(call, fx, Legs::Every, Cause::TerminationBegins(self), now_ms);
        // RFC 3261 §16.6: a termination the peer ASKED for restates what it
        // said — the Q.850 cause (RFC 3326 §2), the charging correlation, the
        // end-to-end data and body — on the BYE/CANCEL minted for the other leg.
        let relayed = |method: &Method, leg_id: &str| {
            relayed_teardown(ctx, RelaySituation::request(method, relay::toward_leg(leg_id)))
        };
        let hops = relayed_teardown_hops(ctx);
        // RFC 3326: the firing rule's teardown cause rides each BYE only when
        // it is a structured `SIP;cause=…` value (the `promote18xPemTo200`
        // diagnostic teardown). The CORE rules pass opaque labels
        // ("BYE"/"CANCEL"/"481"); those are not RFC 3326 values and are not
        // emitted on the wire.
        let reason_header = reason.filter(|r| r.trim_start().starts_with("SIP"));
        let ended_under = call.termination.as_ref().map(|t| t.cause);
        let decided = decided_lines(ctx, fx);
        let decided_reason = decided.iter().any(|h| HeaderName::Reason.matches(&h.name));
        // a-leg ∪ b-legs, in that order.
        let legs: Vec<(String, LegState, bool, bool)> = std::iter::once(&call.a_leg)
            .chain(call.b_legs.iter())
            .map(|l| {
                (l.leg_id.clone(), l.state(), l.invite_ringing(), l.leg_id == call.a_leg.leg_id)
            })
            .collect();
        let mut ended_leg_ringing = false;
        for (id, state, ringing, is_a) in legs {
            ended_leg_ringing |= ringing && state == LegState::Terminated;
            match state {
                LegState::Confirmed => {
                    let mut relayed = relayed(&Method::Bye, &id);
                    let media = call.b_legs.iter().find(|l| l.leg_id == id).is_some_and(is_media);
                    if !media {
                        relayed.headers.extend(decided.iter().cloned());
                    }
                    let own = own_release_reason(ctx, ended_under).filter(|_| !decided_reason);
                    let reason = reason_header.or(own);
                    self.send_bye(call, fx, &id, reason, relayed, hops);
                    super::dialog_end::end_dialogs(call, ctx, &id, LegEnd::OurByeSent);
                }
                // The caller's INVITE is answered by the firing rule, or by
                // the unanswered-caller final as the call ends (ADR-0022);
                // once it carries its final — this turn's reject, or the txn
                // layer's autonomous 487 — the requests relayed toward her
                // are answered too.
                _ if is_a => {
                    if call.a_leg.invite_final_sent().is_some() {
                        self.settle_leg_end(call, fx, &id);
                    }
                }
                // A b-leg whose INVITE still rings is CANCELled (§9.1), an
                // early dialog its peer ended aside: a 200 crossing the
                // CANCEL is reaped by `cancel-200-crossing`.
                _ if ringing => {
                    self.send_cancel(call, fx, &id, &relayed(&Method::Cancel, &id));
                    self.settle_leg_end(call, fx, &id);
                }
                // Already ended or being ended: its CANCEL or BYE left, its
                // INVITE took its final.
                _ => {}
            }
        }
        // A leg a fork's early BYE ended holds the call only for its INVITE's
        // 487: the caller is answered now, owed nothing from that CANCEL.
        if ended_leg_ringing {
            crate::rules::invariants::answer_unanswered_caller(
                call,
                fx,
                self.now_ms,
                &self.config.minted_final_advertisement,
                &mut self.turn.notes,
                None,
            );
        }
        // Nothing awaits an answer, no service makes progress and nothing is
        // repeated once the call is terminating: the call's scope retires —
        // every leg's timers, every service watchdog and every ladder (a
        // caller who CANCELled must not keep receiving rungs), so no restore of
        // the record brings one back into it.
        self.retire(call, fx, Scope::Call);
        deactivate_service_machines(call);
        call.state = call::CallModelState::Terminating;
        // A caller dialog held possibly confirmed is BYEd when its hold ends,
        // the backstop running again from that BYE.
        let held = super::possibly_confirmed::held_for(call, self.now_ms)
            .map_or(0, |h| h.saturating_add(1));
        self.schedule(
            call,
            fx,
            TimerKey::call(TimerType::TerminatingTimeout),
            TERMINATING_TIMEOUT_MS.max(held),
        );
    }

    /// End `leg_id` ([`b2bua_sdk::model::RuleAction::DestroyLeg`]): BYE a
    /// confirmed dialog, CANCEL a pending INVITE, each carrying `stated`.
    pub(super) fn destroy_leg(
        &mut self,
        call: &mut Call,
        fx: &mut HandlerEffects,
        ctx: &RuleContext,
        leg_id: &str,
        stated: &[(String, String)],
    ) {
        let stated: Vec<SipHeader> = stated
            .iter()
            .map(|(name, value)| SipHeader {
                name: name.clone().into(),
                value: value.clone().into(),
            })
            .collect();
        let stated = relay::writable_lines("the release of a leg", stated, fx);
        let leg = call::helpers::find_leg(call, leg_id);
        let state = leg.map(|l| l.state());
        let ringing = leg.is_some_and(|l| l.invite_ringing());
        match state {
            Some(LegState::Confirmed) => {
                // A release no peer asked for states the deployment's cause
                // where the rule states none (RFC 3326 §2).
                let stated_reason = stated.iter().any(|h| HeaderName::Reason.matches(&h.name));
                let own = own_release_reason(ctx, None).filter(|_| !stated_reason);
                self.send_bye(call, fx, leg_id, own, Relayed::headers(stated), None);
                super::dialog_end::end_dialogs(call, ctx, leg_id, LegEnd::OurByeSent);
            }
            // The CANCEL leaves the leg `Cancelling`: a 200 OK crossing it
            // matches `cancel-200-crossing` and is ACK+BYE'd.
            _ if ringing => {
                self.send_cancel(call, fx, leg_id, &Relayed::headers(stated));
            }
            _ => {}
        }
        // A destroyed leg's ladders die with it (RFC 3262 §3): no rung
        // re-offers a torn-down leg's answer, short of the 2xx its BYE waits
        // behind (RFC 3261 §15).
        self.retire_byed_leg(call, fx, leg_id);
        self.settle_leg_end(call, fx, leg_id);
        call::helpers::update_leg(call, leg_id, retire_early_if_ended);
    }

    /// CANCEL a ringing b-leg, which then reads `Cancelling`
    /// ([`b2bua_sdk::model::RuleAction::CancelLeg`]). The leg ends with its
    /// CANCEL: the requests relayed toward it are settled (§15.1.2), so its
    /// later finals to them are never relayed.
    pub(super) fn cancel_leg(
        &mut self,
        call: &mut Call,
        fx: &mut HandlerEffects,
        ctx: &RuleContext,
        leg_id: &str,
    ) {
        // The cancelled fork's ladders die with it (RFC 3262 §3): no rung
        // re-offers a leg being cancelled.
        self.retire(call, fx, Scope::Leg(leg_id));
        let situation = RelaySituation::request(&Method::Cancel, relay::toward_leg(leg_id));
        self.send_cancel(call, fx, leg_id, &relayed_teardown(ctx, situation));
        self.settle_leg_end(call, fx, leg_id);
    }

    /// End `leg_id` as `end` records
    /// ([`b2bua_sdk::model::RuleAction::TerminateLeg`]).
    pub(super) fn terminate_leg(
        &mut self,
        call: &mut Call,
        fx: &mut HandlerEffects,
        ctx: &RuleContext,
        leg_id: &str,
        end: LegEnd,
    ) {
        // The terminal leg's ladders die with it (RFC 3262 §3), short of the
        // 2xx a BYE of this stack waits behind (RFC 3261 §15), and the
        // requests it holds are settled by its end (§8.2.6, §15.1.2).
        if end == LegEnd::OurByeSent {
            self.retire_byed_leg(call, fx, leg_id);
        } else {
            self.retire(call, fx, Scope::Leg(leg_id));
        }
        self.settle_leg_end(call, fx, leg_id);
        match end {
            LegEnd::InviteRejected => match rejecting_final(ctx, leg_id) {
                Some((cseq, status)) => {
                    record_dialled_invite_final(call, leg_id, cseq, status, self.now_ms);
                }
                None => call::helpers::update_leg(call, leg_id, abandon_leg),
            },
            LegEnd::Abandon => call::helpers::update_leg(call, leg_id, abandon_leg),
            LegEnd::Settle => {}
            LegEnd::PeerByeAnswered
            | LegEnd::OurByeSent
            | LegEnd::OurByeAnswered
            | LegEnd::OurByeTimedOut => super::dialog_end::end_dialogs(call, ctx, leg_id, end),
        }
        call::helpers::update_leg(call, leg_id, retire_early_if_ended);
    }

    /// At `leg_id`'s end, the re-INVITE relayed toward it, or relayed from it,
    /// and still pending is answered 487 to its originator and CANCELled toward
    /// its target, once; its other records are settled as [`Cause::LegEnd`]
    /// states.
    fn settle_leg_end(&mut self, call: &mut Call, fx: &mut HandlerEffects, leg_id: &str) {
        let now_ms = self.now_ms;
        settle(call, fx, Legs::One(leg_id), Cause::LegEnd(self), now_ms);
    }

    /// CANCEL `leg_id`'s INVITE carrying `relayed` (RFC 3261 §9.1): the PRACKs
    /// its responders are owed leave first — the CANCEL does not end the
    /// INVITE transaction, and the party they were shown to will not PRACK
    /// them now (RFC 3262 §4) — then the CANCEL; the leg reads `Cancelling`
    /// until its INVITE's final, and each early dialog of that INVITE is
    /// ending. A leg holding no handle of its INVITE is recorded cancelled all
    /// the same.
    fn send_cancel(
        &mut self,
        call: &mut Call,
        fx: &mut HandlerEffects,
        leg_id: &str,
        relayed: &Relayed,
    ) {
        self.settle_owed_pracks(call, fx, Owed::Leg(leg_id), Settle::Ending);
        let media = call.b_legs.iter().find(|l| l.leg_id == leg_id).is_some_and(is_media);
        let stated = if media { without_reason(&relayed.headers) } else { relayed.headers.clone() };
        let cancel = self.cancel_to_leg(call, leg_id, &stated);
        let image = cancel.as_ref().and_then(|c| match &c.body {
            OutboundBody::Request(req) => Some(req.image().to_vec()),
            _ => None,
        });
        let from_leg = relayed.from.clone().filter(|from| from != leg_id);
        fx.outbound.extend(cancel.map(|cancel| OutboundSipEffect { from_leg, ..cancel }));
        call::helpers::record_cancel_sent(call, leg_id, image);
    }

    fn cancel_to_leg(
        &mut self,
        call: &Call,
        leg_id: &str,
        relayed: &[SipHeader],
    ) -> Option<OutboundSipEffect> {
        let leg = call.b_legs.iter().find(|l| l.leg_id == leg_id)?;
        let handle = leg.dialled_sent()?;
        let notes = &mut self.turn.notes;
        let req = crate::stored_image::request_noted(&handle.image, call, "CANCEL", notes)?;
        let cancel = generators::generate_cancel(
            &InviteClientTransactionHandle { original_invite: req },
            relayed,
        )
        .inspect_err(|e| relay::unbuilt(&call.call_ref, leg_id, "CANCEL", e))
        .ok()?;
        // RFC 3261 §9.1: the CANCEL follows the INVITE's next hop, NOT `leg.source`
        // (the callee's advertised address). When the b-leg egresses through the
        // front proxy (`Front::Proxied`), the INVITE's wire destination — cached
        // on the txn handle at send — is the proxy; sending to `leg.source` would
        // bypass it, and the CANCEL would never reach the pending server txn the
        // proxy holds. The echoed Route set (above) keeps the CANCEL's path aligned
        // with the INVITE the whole way.
        Some(OutboundSipEffect {
            body: OutboundBody::Request(cancel),
            mode: OutboundTxnMode::Raw,
            destination: (handle.destination.host.clone(), handle.destination.port),
            label: format!("CANCEL → {leg_id}"),
            leg_id: Some(leg_id.to_string()),
            provenance: Provenance::Authored,
            from_leg: None,
        })
    }
}

/// The deployment's own `Reason` for a teardown in this turn, the call having
/// ended under `ended_under`: the `own_release_reason_by_cause` entry naming
/// that cause, else `own_release_reason`. `None` where a peer asked for it
/// (its BYE or CANCEL is the turn's event), whose own `Reason` is the one
/// relayed.
pub(super) fn own_release_reason<'a>(
    ctx: &RuleContext<'a>,
    ended_under: Option<TerminationCause>,
) -> Option<&'a str> {
    let asked_by_peer = matches!(ctx.event, CallEvent::Cancelled { .. })
        || ctx.request().is_some_and(|r| r.method() == Method::Bye);
    if asked_by_peer {
        return None;
    }
    let config = ctx.config;
    ended_under
        .and_then(|cause| config.own_release_reason_by_cause.iter().find(|(c, _)| *c == cause))
        .map(|(_, reason)| reason.as_str())
        .or(config.own_release_reason.as_deref())
}

/// The writable header lines the turn's `release` decision states on each
/// BYE of its teardown (`release_reroute::release_headers`); none on any other
/// turn. A media leg takes none of them.
fn decided_lines(ctx: &RuleContext, fx: &mut HandlerEffects) -> Vec<SipHeader> {
    let lines: Vec<SipHeader> = crate::rules::release_reroute::release_headers(ctx)
        .into_iter()
        .map(|(name, value)| SipHeader { name: name.into(), value: value.into() })
        .collect();
    if lines.is_empty() {
        return lines;
    }
    relay::writable_lines("a release decision's teardown", lines, fx)
}

/// A media leg is the dialling service's resource, not a party a release
/// cause informs: no `Reason` reaches it, relayed or the stack's own.
pub(super) fn is_media(leg: &call::Leg) -> bool {
    call::helpers::leg_kind(leg) == LegKind::Media
}

pub(super) fn without_reason(headers: &[SipHeader]) -> Vec<SipHeader> {
    headers.iter().filter(|h| !HeaderName::Reason.matches(&h.name)).cloned().collect()
}

/// Remove every service machine's cursor: a terminating call is the core
/// teardown's alone, so no machine-bound rule is a candidate on it. The
/// `global-call` projection stays — it is the lifecycle itself, re-projected
/// by `invariants::finalize`, which also restores the engine's `relayFirst18x`
/// projection from its authoritative slice; the `transfer` one stays off.
fn deactivate_service_machines(call: &mut Call) {
    call.sm_cursors.retain(|machine, _| *machine == GLOBAL_CALL_MACHINE);
}

/// Hard-terminate every leg and the call
/// ([`b2bua_sdk::model::RuleAction::TerminateCall`]): each leg is abandoned
/// ([`abandon_leg`]). No wire traffic — the firing rule owns any final/BYE
/// already sent. Writes the termination record under `cause`
/// and `by_leg` when the call carries none yet.
pub(super) fn terminate_all(
    call: &mut Call,
    now_ms: i64,
    cause: TerminationCause,
    by_leg: Option<String>,
) {
    record_termination(call, now_ms, cause, by_leg);
    for leg in std::iter::once(&mut call.a_leg).chain(call.b_legs.iter_mut()) {
        abandon_leg(leg);
        retire_early_if_ended(leg);
    }
    call.state = call::CallModelState::Terminated;
}

/// The non-2xx final the turn's event carries to `leg_id`'s INVITE, as
/// `(CSeq number, status)`.
fn rejecting_final(ctx: &RuleContext, leg_id: &str) -> Option<(i64, u16)> {
    ctx.response()
        .filter(|r| ctx.source_leg_id == leg_id && r.cseq().method() == Method::Invite)
        .filter(|r| r.status() >= 300)
        .map(|r| (i64::from(r.cseq().seq()), r.status()))
}

/// A leg that reads `Terminated` lets go of the early dialogs its INVITE left
/// open: each retires with its open relays (RFC 3261 §12.1.2); a dialog whose
/// CANCEL is in flight still ends on the INVITE's final.
fn retire_early_if_ended(leg: &mut Leg) {
    if leg.state() == LegState::Terminated {
        retire_early_dialogs(leg);
    }
}
