//! The [`RuleAction`] → handler dispatch table. Simple state mutations apply
//! inline via the `call`-crate lens helpers; anything that builds SIP or spans
//! several steps delegates to its action-family module (relay / originate /
//! respond / dialog_track / teardown).

use call::helpers::RelayPeer;
use call::Call;
use std::ops::ControlFlow;

use crate::effects::{BufferedObservabilityEffect, HandlerEffects};
use crate::rules::relay;
use b2bua_sdk::model::{Body, MessageTransform, RuleAction, RuleContext};
use sip_message::SipHeader;

use super::select::resolve_peer;
use super::settle::{settle, Cause, Legs};
use super::teardown::terminate_all;
use super::unrelayed::Unrelayed;
use super::ActionExecutor;

impl ActionExecutor<'_> {
    /// Apply one action; `Break` ends the rule's list (a `CreateLeg` whose
    /// leg is refused, a `Respond` whose 2xx is refused 420,
    /// [`Self::refuses_own_success`]).
    pub(super) fn step(
        &mut self,
        action: &RuleAction,
        ctx: &RuleContext,
        call: &mut Call,
        fx: &mut HandlerEffects,
    ) -> ControlFlow<()> {
        if matches!(action, RuleAction::CreateLeg { .. }) {
            return self.create_leg_of(action, ctx, call, fx);
        }
        if let RuleAction::Respond { status, .. } = action {
            if self.refuses_own_success(call, fx, ctx, *status) {
                return ControlFlow::Break(());
            }
        }
        self.apply(action, ctx, call, fx);
        ControlFlow::Continue(())
    }

    /// Dial the leg a `CreateLeg` states; `Break` when the leg is refused.
    /// Any other action does nothing.
    fn create_leg_of(
        &mut self,
        action: &RuleAction,
        ctx: &RuleContext,
        call: &mut Call,
        fx: &mut HandlerEffects,
    ) -> ControlFlow<()> {
        let RuleAction::CreateLeg {
            home,
            peer,
            destination,
            new_ruri,
            new_from,
            new_to,
            callback_context,
            body_override,
            header_updates,
            header_adds,
            kind,
            attempt,
        } = action
        else {
            return ControlFlow::Continue(());
        };
        self.create_leg(
            call,
            fx,
            ctx,
            (home.as_deref(), peer.as_deref(), destination),
            new_ruri.as_deref(),
            new_from.as_deref(),
            new_to.as_deref(),
            callback_context.as_deref(),
            body_override.as_ref(),
            header_updates,
            header_adds,
            *kind,
            attempt.as_ref(),
        )
    }

    pub(super) fn apply(
        &mut self,
        action: &RuleAction,
        ctx: &RuleContext,
        call: &mut Call,
        fx: &mut HandlerEffects,
    ) {
        match action {
            // A leg the stepping refuses ends the list only when stepped.
            RuleAction::CreateLeg { .. } => {
                let _ = self.create_leg_of(action, ctx, call, fx);
            }
            RuleAction::RelayToPeer { transform } => match resolve_peer(call, ctx) {
                RelayPeer::Leg { leg_id, dialog } => {
                    self.relay_to(call, fx, ctx, &leg_id, transform, dialog);
                }
                RelayPeer::NoLeg => self.refuse_unrelayed(call, fx, ctx, Unrelayed::NotNow),
                RelayPeer::Unadopted => {
                    self.refuse_unrelayed(call, fx, ctx, Unrelayed::ServiceOwned);
                }
            },
            RuleAction::RelayToLeg { leg_id, transform } => {
                let carrying = call::helpers::find_leg(call, leg_id)
                    .and_then(|l| l.dialogs.carrying())
                    .map(call::Dialog::id);
                self.relay_to(call, fx, ctx, leg_id, transform, carrying);
            }
            RuleAction::Respond { status, reason, body, content_type } => {
                self.respond(call, fx, ctx, *status, reason, body, content_type.as_deref(), vec![]);
            }
            RuleAction::HoldRequest => self.hold_request(call, fx, ctx),
            RuleAction::AnswerHeld { leg_id, cseq, status, reason, body, content_type } => {
                let content_type = content_type.as_deref();
                self.answer_held(call, fx, leg_id, *cseq, *status, reason, body, content_type);
            }
            RuleAction::RefuseGlare { refusal } => {
                self.refuse_glare(call, fx, ctx, *refusal);
            }
            RuleAction::RefuseNotNow => self.refuse_unrelayed(call, fx, ctx, Unrelayed::NotNow),
            RuleAction::AckLeg { leg_id, body } => self.ack_authored(call, fx, leg_id, body),
            RuleAction::AckLegAnswering { leg_id, answer } => {
                self.ack_answering(call, fx, ctx, leg_id, answer)
            }
            RuleAction::EndOnEvidence { leg_id } => self.end_on_evidence(call, fx, ctx, leg_id),
            RuleAction::ReleaseStraggler2xx { leg_id } => {
                self.release_straggler(call, fx, ctx, leg_id);
            }
            RuleAction::ReAckEarlier { leg_id } => {
                super::ack_leg::re_ack_earlier(call, fx, ctx, leg_id)
            }
            RuleAction::ConfirmDialog { leg_id } => {
                self.confirm(call, fx, ctx, leg_id);
            }
            RuleAction::DestroyLeg { leg_id, headers } => {
                self.destroy_leg(call, fx, ctx, leg_id, headers);
            }
            RuleAction::CancelLeg { leg_id } => {
                self.cancel_leg(call, fx, ctx, leg_id);
            }
            RuleAction::CancelPendingReinvite { leg_id, outbound_cseq } => {
                self.cancel_pending_reinvite(call, fx, leg_id, *outbound_cseq);
            }
            RuleAction::RejectPendingReinvite { leg_id, outbound_cseq, status, reason } => {
                let relay = (leg_id.as_str(), *outbound_cseq);
                self.reject_pending_reinvite(call, fx, relay, (*status, reason), None);
            }
            RuleAction::ResolveCancelledReinvite { leg_id, outbound_cseq } => {
                self.resolve_cancelled_reinvite(call, fx, ctx, leg_id, *outbound_cseq);
            }
            RuleAction::AnswerRelayOriginator { status, reason } => {
                self.answer_relay_originator(call, fx, ctx, *status, reason);
            }
            RuleAction::RefuseUnreached => self.refuse_unreached(call, fx, ctx),
            RuleAction::TerminateCall { cause, by_leg } => {
                let now_ms = self.now_ms;
                settle(call, fx, Legs::Every, Cause::LegEnd(self), now_ms);
                self.release_held(call, fx);
                terminate_all(call, self.now_ms, *cause, by_leg.clone());
            }
            RuleAction::BeginTermination { reason, cause, by_leg } => {
                self.begin_termination(call, fx, ctx, reason.as_deref(), (*cause, by_leg.clone()));
            }
            RuleAction::TerminateLeg { leg_id, end } => {
                self.terminate_leg(call, fx, ctx, leg_id, *end);
            }
            RuleAction::ReportStatedTextSkipped { detail } => {
                fx.buffered.push(BufferedObservabilityEffect::StatedTextSkipped {
                    detail: detail.clone(),
                });
            }
            RuleAction::Merge { .. }
            | RuleAction::Split { .. }
            | RuleAction::ScheduleTimer { .. }
            | RuleAction::ScheduleGlareWait { .. }
            | RuleAction::SnoozeTimer(_)
            | RuleAction::CancelTimer { .. }
            | RuleAction::CancelAllTimers
            | RuleAction::AddCdrEvent { .. }
            | RuleAction::MarkDecision { .. }
            | RuleAction::DeactivateRule { .. }
            | RuleAction::SetState { .. }
            | RuleAction::ClearState { .. }
            | RuleAction::SetPolicyUpdateBody { .. }
            | RuleAction::SetPromotePem { .. }
            | RuleAction::ReferAsyncHttp { .. }
            | RuleAction::ServiceHttpRequest { .. }
            | RuleAction::SetTransfer { .. }
            | RuleAction::FailureAsyncHttp { .. }
            | RuleAction::ReleaseAsyncHttp { .. }
            | RuleAction::ReplaceAdmissionSet { .. }
            | RuleAction::SetSubscriptions { .. }
            | RuleAction::SetReroute { .. }
            | RuleAction::SetFeatures { .. }
            | RuleAction::SetStatedHeaders { .. }
            | RuleAction::MergeCallExt { .. } => self.write_record(action, call, fx),
            RuleAction::SendRequestToLeg { .. }
            | RuleAction::SendProvisionalToLeg { .. }
            | RuleAction::SendReinvite { .. }
            | RuleAction::SendNotify { .. } => self.send_authored(action, call, fx),
            RuleAction::RefreshSession { leg_id } => self.refresh_session(call, fx, leg_id),
            RuleAction::TrackEarlyDialog { leg_id, b_tag } => {
                self.ensure_b_early_dialog(call, ctx, leg_id, b_tag);
            }
            RuleAction::CacheSdpOnLegDialog { leg_id, b_tag, body } => {
                // The suppressed fork's dialog registration: the cache
                // is keyed strictly on `(leg, b_tag)` — a fallback write would
                // overwrite a different fork's cached answer.
                self.ensure_b_early_dialog(call, ctx, leg_id, b_tag);
                call::helpers::cache_sdp_on_leg_dialog(call, leg_id, b_tag, body.clone());
            }
            RuleAction::RelayFirstBare180 { leg_id, b_tag } => {
                self.relay_first_bare_180(call, fx, ctx, leg_id, b_tag);
            }
            RuleAction::RelayFailureToALeg { status, reason } => {
                self.relay_failure_to_a_leg(call, fx, ctx, *status, reason);
            }
            RuleAction::RespondToALeg { status, reason, header_updates, contacts } => {
                let authored = super::authored_final::AuthoredFinal {
                    status: *status,
                    reason,
                    header_updates,
                    contacts,
                };
                self.respond_to_a_leg(call, fx, ctx, authored);
            }
            RuleAction::AnswerALegNewDialog {
                status,
                reason,
                body,
                to_tag,
                header_updates,
                relayed,
            } => {
                let (bytes, content_type, author, descriptors) = parts(body);
                let to_tag = relay::writable_tag("final to the caller", to_tag.as_deref(), fx);
                self.answer_a_leg_new_dialog(
                    call,
                    fx,
                    *status,
                    reason,
                    bytes,
                    content_type,
                    descriptors,
                    to_tag,
                    header_updates,
                    relayed,
                    author,
                );
            }
        }
    }

    /// Send the message of a rule's own that `action` states, one of the sends
    /// [`Self::apply`] hands here; any other action is `apply`'s own.
    fn send_authored(&mut self, action: &RuleAction, call: &mut Call, fx: &mut HandlerEffects) {
        match action {
            RuleAction::SendRequestToLeg { leg_id, method, body, headers } => {
                let (bytes, content_type, author, descriptors) = parts(body);
                self.send_request_to_leg(
                    call,
                    fx,
                    leg_id,
                    method,
                    bytes,
                    content_type,
                    headers,
                    descriptors,
                    author,
                );
            }
            RuleAction::SendProvisionalToLeg {
                leg_id,
                status,
                reason,
                body,
                to_tag,
                p_early_media,
            } => {
                let (bytes, content_type, author, descriptors) = parts(body);
                let to_tag =
                    relay::writable_tag("provisional to the caller", to_tag.as_deref(), fx);
                self.send_provisional_to_leg(
                    call,
                    fx,
                    leg_id,
                    *status,
                    reason,
                    bytes,
                    content_type,
                    descriptors,
                    to_tag,
                    p_early_media.as_deref(),
                    author,
                );
            }
            RuleAction::SendReinvite { leg_id, body, add_headers, retry_refused } => {
                let (bytes, content_type, author, descriptors) = parts(body);
                let retries = if *retry_refused { super::reinvite_retry::RETRIES } else { 0 };
                self.send_reinvite(
                    call,
                    fx,
                    leg_id,
                    bytes,
                    content_type,
                    descriptors,
                    add_headers,
                    author,
                    retries,
                );
            }
            RuleAction::SendNotify { leg_id, event, subscription_state, content_type, body } => {
                self.send_notify(
                    call,
                    fx,
                    leg_id,
                    event,
                    subscription_state,
                    content_type.as_deref(),
                    body,
                );
            }
            _ => {}
        }
    }

    /// Relay the current event to `target_leg` (response → regenerate on the
    /// a-leg; ACK → ack the target leg; other in-dialog request → regenerate on
    /// `target_dialog`, the dialog of the target leg it rides).
    pub(super) fn relay_to(
        &mut self,
        call: &mut Call,
        fx: &mut HandlerEffects,
        ctx: &RuleContext,
        target_leg: &str,
        transform: &MessageTransform,
        target_dialog: Option<call::DialogId>,
    ) {
        if let Some(resp) = ctx.response() {
            self.relay_response(call, fx, ctx, target_leg, transform, resp);
            return;
        }
        if let Some(req) = ctx.request() {
            self.relay_request(call, fx, ctx, target_leg, req, target_dialog);
        }
    }
}

/// A rule action's body as the executor sends it: bytes (empty for none), the
/// stated media type, its author, and the lines describing it.
pub(super) fn parts(body: &Option<Body>) -> (&[u8], Option<&str>, relay::Author<'_>, &[SipHeader]) {
    match body {
        Some(b) => {
            (&b.bytes, b.content_type.as_deref(), relay::Author::from(&b.author), &b.descriptors)
        }
        None => (&[], None, relay::Author::Stack, &[]),
    }
}
