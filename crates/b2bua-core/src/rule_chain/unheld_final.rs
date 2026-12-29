//! A non-2xx final to an INVITE that answered none of this node's client
//! transactions: its transaction layer sent no hop-by-hop ACK (RFC 3261
//! §17.1.1.3). Another owner sent the INVITE, a leg's dialling one whose
//! responses reach this node as the call's primary (ADR-0055 §8); or this node
//! did, a re-INVITE, and holds no transaction of it any more: it restarted
//! after the record took the final and before the ACK left, or every hold of the
//! INVITE is over. When the rules sent no ACK for it and the record retains none that
//! answers its copies (ADR-0057 §10), it is ACKed from its verified
//! via-extension (ADR-0055 §12, [`crate::unheld_response`]), a re-INVITE's on
//! the route set of its dialog, which the INVITE left with, as an unheld
//! answer the shell's book bounds (ADR-0063 §2); one whose extension does not
//! verify draws nothing, nor does one to this node's own dialling INVITE: a
//! restart rebuilds that transaction from the record, and the extension does not
//! state where the INVITE went.

use call::{Dialog, Leg};
use sip_ids::TurnIds;
use sip_message::{Method, SipMessage, SipResponse};

use crate::config::B2buaConfig;
use crate::effects::{HandlerEffects, OutboundBody};
use b2bua_sdk::event::CallEvent;

/// Push onto `effects`' unheld answers the ACK `event` draws: a non-2xx final
/// to an INVITE that no ACK of the turn answers already, `answered_here`
/// false. `answered_here` is true when a client transaction of this node
/// matched the final, or the record counted it as a copy of a final whose
/// ACK it retains: that ACK, re-sent on the copy's ladder, alone answers it.
/// `leg` is the final's leg.
pub(super) fn ack_unheld_final(
    config: &B2buaConfig,
    event: &CallEvent,
    answered_here: bool,
    leg: Option<&Leg>,
    effects: &mut HandlerEffects,
    ids: &mut TurnIds,
    now_ms: i64,
) {
    let CallEvent::Sip { message, src, home, .. } = event else { return };
    let SipMessage::Response(resp) = message.as_ref() else { return };
    if answered_here || resp.status() < 300 || resp.cseq().method() != Method::Invite {
        return;
    }
    let to_the_dial = leg.and_then(Leg::dialled_cseq) == Some(i64::from(resp.cseq().seq()));
    if to_the_dial && config.home_stated_by(resp.top_via()).is_some() {
        return;
    }
    let unheld_acks = effects.unheld.iter().map(|a| &a.ack);
    if effects.outbound.iter().chain(unheld_acks).any(|e| acks(&e.body, resp)) {
        return;
    }
    if let Some(sent_on) = leg.and_then(|leg| Some((leg, reinvited_dialog(leg, resp)?))) {
        effects.unheld.extend(crate::unheld_response::ack_on_dialog(config, sent_on, resp));
        return;
    }
    let from = (src.ip().to_string(), src.port());
    let arrived_on = (config, config.home_name(*home));
    effects.unheld.extend(crate::unheld_response::answer_unheld_response_on(
        arrived_on, resp, from, ids, now_ms,
    ));
}

/// The dialog of `leg` whose re-INVITE `resp` answers: the one its tags name,
/// at a number past the INVITE that dialled the leg. That INVITE left before
/// any dialog, on no route set of one (RFC 3261 §12.1.2, §12.2.1.1).
fn reinvited_dialog<'a>(leg: &'a Leg, resp: &SipResponse) -> Option<&'a Dialog> {
    let number = i64::from(resp.cseq().seq());
    if leg.dialled_cseq().is_some_and(|dial| number <= dial) {
        return None;
    }
    leg.dialogs.by_tags(resp.from().tag()?, resp.to().tag()?)
}

/// Whether `body` is an ACK of `resp`'s transaction: its Call-ID and CSeq.
fn acks(body: &OutboundBody, resp: &SipResponse) -> bool {
    let OutboundBody::Request(req) = body else { return false };
    *req.method() == Method::Ack
        && req.call_id().as_str() == resp.call_id().as_str()
        && req.cseq().seq() == resp.cseq().seq()
}

#[cfg(test)]
#[path = "unheld_final_tests.rs"]
mod tests;
