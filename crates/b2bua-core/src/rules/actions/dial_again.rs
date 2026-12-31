//! The INVITE that dialled a leg refused 422 for its session interval (RFC
//! 4028 §7.3, ADR-0094 §10): it leaves once more on that leg, the same request
//! under the next CSeq and a new branch, asking the floor the 422 states, which
//! the landing pass writes on it ([`crate::session_timers::send`]). It becomes
//! the INVITE that dialled the leg, its [`InviteExchange::retry_of`] naming the
//! first; no rule reads that 422, so nothing tells a failure.
//!
//! A 422 to the second INVITE, one stating no floor above what the first asked,
//! and one after a provisional opened a dialog of the leg are answers the rules
//! read. A later response to the first INVITE is read by none until a 2xx
//! established the leg.
//!
//! [`InviteExchange::retry_of`]: call::InviteExchange::retry_of

use b2bua_sdk::event::CallEvent;
use call::helpers::{leg_is_going_away, update_leg, Resolved};
use call::{Call, Leg, OutboundInvite, RequestRecord, TxnKind};
use sip_message::header::{CSeq, Via};
use sip_message::{Method, SipMessage, SipRequest, SipResponse};

use crate::effects::{
    HandlerEffects, OutboundBody, OutboundSipEffect, OutboundTxnMode, Provenance,
};
use crate::rules::relay;
use crate::session_timers::asks_more;

use super::request_record::sent_request;
use super::select::leg_at;
use super::ActionExecutor;

impl ActionExecutor<'_> {
    /// Take `event`, a refusal on `leg_id` of an INVITE of this stack's that
    /// leaves again: a re-INVITE refused for now
    /// ([`Self::hold_refused_reinvite`]), or the leg's dialling one refused for
    /// its session interval (module doc). Whether it was one, or a copy of one:
    /// the rules then read nothing of `event`.
    pub(crate) fn hold_refused_invite(
        &mut self,
        call: &mut Call,
        fx: &mut HandlerEffects,
        event: &CallEvent,
        leg_id: &str,
        resolved: &Resolved,
    ) -> bool {
        self.hold_refused_reinvite(call, fx, event, leg_id, resolved)
            || self.dial_again(call, fx, event, leg_id)
    }

    fn dial_again(
        &mut self,
        call: &mut Call,
        fx: &mut HandlerEffects,
        event: &CallEvent,
        leg_id: &str,
    ) -> bool {
        let Some(resp) = invite_response(event) else { return false };
        let Some(leg) = leg_at(call, leg_id) else { return false };
        let Some(dialled) = leg.dialled_invite() else { return false };
        if answers_replaced(leg, dialled, resp) {
            return true;
        }
        if leg_is_going_away(call.state, leg) || !leaves_again(leg, dialled, resp) {
            return false;
        }
        let Some((request, again)) = self.dialled_anew(call, leg, dialled) else { return false };
        let Some(sent) = again.sent.as_ref() else { return false };
        let destination = (sent.destination.host.clone(), sent.destination.port);
        update_leg(call, leg_id, |leg| leg.invite = Some(again));
        fx.send_as_left(OutboundSipEffect {
            body: OutboundBody::Request(request),
            mode: OutboundTxnMode::NewClient(TxnKind::Invite),
            destination,
            label: format!("INVITE again → {leg_id}"),
            leg_id: Some(leg_id.to_string()),
            provenance: Provenance::Authored,
            from_leg: None,
        });
        true
    }

    /// `dialled`, the INVITE that dialled `leg`, under the next CSeq and a new
    /// branch, with the record of it leaving where the first did; `None` where
    /// the first's image does not read or the edit does not freeze.
    fn dialled_anew(
        &mut self,
        call: &Call,
        leg: &Leg,
        dialled: &RequestRecord,
    ) -> Option<(SipRequest, RequestRecord)> {
        let sent = dialled.sent.as_ref()?;
        let our_tag = leg.outbound_invite()?.our_tag.clone();
        let notes = &mut self.turn.notes;
        let image = crate::stored_image::request_noted(&sent.image, call, "INVITE again", notes)?;
        let cseq = dialled.outbound_cseq.saturating_add(1);
        let uri = image.request_uri().text().into_owned();
        let offer = image.sdp().is_some();
        let facts = relay::RequestFacts { method: "INVITE", uri: &uri, route: "", offer };
        let homed = (self.config, leg.home.as_deref());
        let branch = self.turn.ids.new_branch();
        let via = relay::dialling_via_on(homed, self.marks(call), &leg.leg_id, facts, branch);
        let request = image
            .thaw()
            .set(CSeq::new(relay::wire_cseq(cseq), Method::Invite))
            .update_top::<Via>(|_| via)
            .ok()?
            .freeze()
            .ok()?;
        let destination = (sent.destination.host.clone(), sent.destination.port);
        let facts = OutboundInvite::new(our_tag, self.now_ms);
        let mut again =
            RequestRecord::dialled(cseq, Some(sent_request(&request, &destination)), facts);
        again.deadline_ms = Some(self.config.invite_bound_ends_at(self.now_ms));
        again.relayed_by = self.owners.this.clone();
        if let Some(exchange) = again.invite.as_mut() {
            exchange.retry_of = Some(dialled.outbound_cseq);
        }
        Some((request, again))
    }
}

/// `event`'s response when it answers an INVITE.
fn invite_response(event: &CallEvent) -> Option<&SipResponse> {
    let CallEvent::Sip { message, .. } = event else { return None };
    let SipMessage::Response(resp) = message.as_ref() else { return None };
    (resp.cseq().method() == Method::Invite).then_some(resp)
}

/// Whether `resp` answers the INVITE that `dialled` replaced on `leg`, no 2xx
/// having established the leg.
fn answers_replaced(leg: &Leg, dialled: &RequestRecord, resp: &SipResponse) -> bool {
    let number = i64::from(resp.cseq().seq());
    let replaced = dialled.first_cseq()..dialled.outbound_cseq;
    replaced.contains(&number) && leg.dialogs.established().is_none()
}

/// Whether `resp` refuses the interval of `dialled`, the first INVITE of
/// `leg`, which no provisional opened a dialog of.
fn leaves_again(leg: &Leg, dialled: &RequestRecord, resp: &SipResponse) -> bool {
    dialled.first_cseq() == dialled.outbound_cseq
        && dialled.outbound_cseq == i64::from(resp.cseq().seq())
        && leg.dialogs.is_empty()
        && asks_more(leg, resp)
}
