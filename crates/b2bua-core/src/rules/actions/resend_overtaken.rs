//! This stack's own in-dialog request refused 500 behind a later request of
//! its dialog (ADR-0073). A receiver refuses 500 a request whose CSeq falls
//! behind one it already took (RFC 3261 §12.2.2), so where a request numbered
//! above it left on the dialog before its final came, the 500 says it was
//! never processed: it leaves once more, the same request as a new client
//! transaction under the dialog's next CSeq (§12.2.1.1), and no rule reads the
//! 500. A 500 to that resend, any other final, a 500 with no later request
//! sent, and a 500 to a request a later own one of its method and usage left
//! after are the request's answer: sent again, that one would land after the
//! later one.
//!
//! Only a request that carries no session state is sent again: INFO, MESSAGE,
//! NOTIFY, and an OPTIONS other than the keepalive probe, whose answer of any
//! kind is what it asked for. A BYE ends its dialog, a PRACK acknowledges its
//! provisional under RFC 3262's own rules, an UPDATE is an offer.

use call::helpers::{
    add_record, bump_our_cseq, close_record, leg_is_going_away, update_dialog, RecordHolder,
    Resolved,
};
use call::{Call, DialogId, RequestRecord, TxnKind};
use sip_message::generators;
use sip_message::header::{CSeq, Via};
use sip_message::{Method, SipMessage, SipRequest};

use crate::effects::{HandlerEffects, OutboundBody, OutboundSipEffect, OutboundTxnMode};
use crate::rules::relay;
use b2bua_sdk::event::CallEvent;

use super::originate::own_provenance;
use super::request_record::sent_request;
use super::select::leg_at;
use super::ActionExecutor;

/// The methods an own request refused out of order is sent again under.
const RESENT: [&str; 4] = ["INFO", "MESSAGE", "NOTIFY", "OPTIONS"];

impl ActionExecutor<'_> {
    /// Send again the own request `event`'s final refused out of order on
    /// `leg_id` (module doc): its record is replaced by the resend's, marked
    /// [`RequestRecord::resend_barred`], and taken off `resolved`; the resend
    /// is the request as it left, not handed the rewrite point again
    /// ([`HandlerEffects::send_as_left`]). Whether it was sent again: the
    /// rules then read nothing of `event`.
    pub(crate) fn resend_overtaken(
        &mut self,
        call: &mut Call,
        fx: &mut HandlerEffects,
        event: &CallEvent,
        leg_id: &str,
        resolved: &mut Resolved,
    ) -> bool {
        let Some((RecordHolder::Dialog(id), record)) = resolved.record.as_deref() else {
            return false;
        };
        if !refused_500(event) || !overtaken(call, leg_id, id, record) {
            return false;
        }
        let Some((request, destination)) = self.resend(call, leg_id, id, record) else {
            return false;
        };
        let (id, record) = (id.clone(), record.clone());
        let resent = RequestRecord {
            outbound_cseq: i64::from(request.cseq().seq()),
            sent: Some(sent_request(&request, &destination)),
            deadline_ms: Some(self.now_ms.saturating_add(RequestRecord::TIMER_F_MS)),
            relayed_by: self.owners.this.clone(),
            resend_barred: true,
            ..record.clone()
        };
        let cseq = resent.outbound_cseq;
        close_record(call, leg_id, &RecordHolder::Dialog(id.clone()), record.outbound_cseq);
        bump_our_cseq(call, leg_id, &id);
        add_record(call, leg_id, &id, resent);
        if record.method == "NOTIFY" {
            self.notify_resent(call, fx, leg_id, &id, record.outbound_cseq, cseq);
        }
        fx.send_as_left(OutboundSipEffect {
            body: OutboundBody::Request(request),
            mode: OutboundTxnMode::NewClient(TxnKind::NonInvite),
            destination,
            label: format!("{} again → {leg_id}", record.method),
            leg_id: Some(leg_id.to_string()),
            provenance: own_provenance(&record.method),
            from_leg: None,
        });
        resolved.record = None;
        true
    }

    /// `record`'s request as the record holds it (as it left, the rewrite
    /// point's edits included, unless it was kept unsent), under the next
    /// CSeq of `leg_id`'s dialog `id` and a Via of a new branch stamped as
    /// that leg's are (an INVITE's stating its route and whether it offers,
    /// as [`Self::send_reinvite`]'s), with the destination it left toward. A
    /// target refresh settled since it left moves its Request-URI to the
    /// dialog's as it stands, and its destination with it (RFC 3261
    /// §12.2.1.1); `None` where its image does not read or the edit does not
    /// freeze.
    pub(super) fn resend(
        &mut self,
        call: &Call,
        leg_id: &str,
        id: &DialogId,
        record: &RequestRecord,
    ) -> Option<(SipRequest, (String, u16))> {
        let sent = record.sent.as_ref()?;
        let notes = &mut self.turn.notes;
        let image = crate::stored_image::request_noted(&sent.image, call, "resend", notes)?;
        let leg = leg_at(call, leg_id)?;
        let on = leg.dialogs.by_tags(&id.our_tag, &id.peer_tag)?;
        let cseq = CSeq::new(relay::wire_cseq(on.next_cseq()), image.method().clone());
        let dialog = relay::to_gen_dialog(leg, on);
        let target = generators::in_dialog_request_uri(&dialog.remote_target, &dialog.route_set);
        let retargeted = target.text() != image.request_uri().text();
        let invite = record.is_invite();
        let route = if invite {
            relay::route_past_front(self.config, &dialog.route_set)
        } else {
            String::new()
        };
        let offer = invite && !image.body().is_empty();
        let facts = relay::RequestFacts {
            method: &record.method,
            uri: &dialog.remote_target,
            route: &route,
            offer,
        };
        let branch = self.turn.ids.new_branch();
        let homed = (self.config, relay::leg_home(call, leg_id));
        let via = relay::leg_via_on(homed, self.marks(call), leg_id, Some(facts), branch);
        let draft = image.thaw().set(cseq).update_top::<Via>(|_| via).ok()?;
        if !retargeted {
            let destination = (sent.destination.host.clone(), sent.destination.port);
            return Some((draft.freeze().ok()?, destination));
        }
        let to_target = relay::target_dest(&dialog.remote_target);
        let destination = relay::leg_egress_dest(self.config, leg_id, &dialog.route_set, to_target);
        Some((draft.with_uri(target).freeze().ok()?, destination))
    }
}

/// `later`, this stack's own request, leaves on `leg_id`'s dialog `id`: the
/// own requests of its method and usage still awaiting their final there,
/// numbered below it, are [`RequestRecord::resend_barred`]. A method no
/// refusal sends again ([`RESENT`]) bars nothing.
pub(super) fn bar_earlier(call: &mut Call, leg_id: &str, id: &DialogId, later: &RequestRecord) {
    if !RESENT.contains(&later.method.as_str()) {
        return;
    }
    let earlier = |r: &RequestRecord| {
        r.is_own()
            && r.method == later.method
            && r.usage == later.usage
            && r.outbound_cseq < later.outbound_cseq
    };
    update_dialog(call, leg_id, id, |d| {
        for r in d.requests.iter_mut().filter(|r| earlier(r)) {
            r.resend_barred = true;
        }
    });
}

/// Whether `record`, kept on `leg_id`'s dialog `id`, is an own request of a
/// [`RESENT`] method, neither the keepalive probe nor barred from a resend,
/// on a leg not going away, that a request numbered above it on that dialog
/// left after.
fn overtaken(call: &Call, leg_id: &str, id: &DialogId, record: &RequestRecord) -> bool {
    let resendable = record.is_own()
        && RESENT.contains(&record.method.as_str())
        && !record.is_keepalive()
        && !record.resend_barred;
    let Some(leg) = leg_at(call, leg_id).filter(|_| resendable) else { return false };
    !leg_is_going_away(call.state, leg)
        && leg
            .dialogs
            .by_tags(&id.our_tag, &id.peer_tag)
            .is_some_and(|d| d.our_cseq > record.outbound_cseq)
}

/// Whether `event` is a 500 final to a non-INVITE request.
fn refused_500(event: &CallEvent) -> bool {
    let CallEvent::Sip { message, .. } = event else { return false };
    let SipMessage::Response(resp) = message.as_ref() else { return false };
    resp.status() == 500 && resp.cseq().method() != Method::Invite
}
