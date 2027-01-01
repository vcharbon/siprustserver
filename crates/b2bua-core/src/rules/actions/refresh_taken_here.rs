//! A refresh relayed to a party no connection opens to, taken here in that
//! party's place (ADR-0094 §11): an offer that changes nothing is answered 200
//! with the description its sender holds, which refreshes the sender's session
//! alone (RFC 4028 §7.4). The 2xx states the timer as the turn lands.

use call::helpers::{find_leg, RecordHolder};
use call::{Call, DialogId, RequestRecord};
use sip_message::generators;

use crate::effects::HandlerEffects;
use crate::rules::{capabilities, relay};

use super::request_record::send_answer;
use super::snapshot_answer::{snapshot_response_opts, via_response_target};
use super::ActionExecutor;

/// A refresh to take here: the dialog its sender sent it on, and the
/// description the sender holds there, as it answers it.
pub(super) struct Taken {
    dialog: DialogId,
    held: Vec<u8>,
}

impl ActionExecutor<'_> {
    /// What answers `record`, relayed from `originator` to the dialog of
    /// `target` that `holder` names, where it only refreshes the session this
    /// stack runs a timer on with its sender: an INVITE or UPDATE whose offer
    /// changes nothing. `None` where anything of it is for the target to
    /// answer. Read before the offer is undone.
    pub(super) fn refresh_to_take(
        &mut self,
        call: &Call,
        originator: &str,
        (target, holder): (&str, &RecordHolder),
        record: &RequestRecord,
    ) -> Option<Taken> {
        let timer = find_leg(call, originator)?.session_timer.as_deref()?;
        let refreshes = matches!(record.method.as_str(), "INVITE" | "UPDATE");
        if !refreshes
            || timer.running.is_none()
            || !crate::anchor::offer_moves_nothing(call, originator)
        {
            return None;
        }
        let dialog = record.source_dialog.as_deref()?.clone();
        let notes = &mut self.turn.notes;
        let held = relay::held_by_peer(call, originator, &dialog, notes)?;
        let far = (target, holder.id());
        let taken = relay::changes_nothing(call, far, record, &held, notes);
        taken.then(|| Taken { dialog, held: crate::anchor::answering(call, originator, held) })
    }

    /// Answer `record` on `originator` with `taken`, under this face's Contact
    /// and, on a re-INVITE, the capabilities the call declares for it. That 2xx
    /// is repeated until its ACK (RFC 3261 §13.3.1.4), which goes no further:
    /// nothing of the exchange reached the target.
    pub(super) fn take_refresh(
        &mut self,
        call: &mut Call,
        fx: &mut HandlerEffects,
        originator: &str,
        record: &RequestRecord,
        taken: Taken,
    ) {
        let Taken { dialog, held } = taken;
        let policy = self.config.sdp_form.as_ref();
        let body = relay::answered_again(call, (originator, &dialog), record, held, policy);
        let mut stated = Vec::new();
        if record.is_invite() {
            let sent = capabilities::SentMessage::response(200, "INVITE", false);
            let caps = capabilities::for_leg(call, originator, sent);
            relay::stamp_advertisement(&mut stated, &[], &caps);
        }
        let contact = relay::leg_contact(call, originator);
        let sdp = Some(relay::sdp());
        let opts = snapshot_response_opts(record, &record.method, body, sdp, stated, contact);
        let mut answer = generators::generate_relayed_response(200, "OK", &opts);
        let dest = record.source_vias.first().and_then(|via| via_response_target(via));
        if let (true, Ok(answer), Some(dest)) = (record.is_invite(), answer.as_mut(), dest) {
            self.retain_reinvite_2xx(call, fx, answer, dest, originator);
        }
        send_answer(call, fx, originator, record, answer);
    }
}
