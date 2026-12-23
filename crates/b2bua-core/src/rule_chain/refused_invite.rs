//! The peer's INVITE this stack refused, while its server transaction awaits
//! the ACK (RFC 3261 §17.2.1): no INVITE of this stack's leaves on that
//! dialog until the ACK arrives or Timer H ends the wait (§14.1 rule 2). A
//! turn's refusal is noted as it leaves ([`note_sent`]); the peer's ACK naming
//! it confirms it before the rules read that ACK ([`confirm`]), and a turn
//! past Timer H drops it.

use call::helpers::{confirm_refused_invite, expire_refused_invites, note_refused_invite};
use call::{Call, DialogId};
use sip_message::{Method, SipMessage};
use sip_retransmit::timers::TIMER_H;

use crate::effects::{HandlerResult, OutboundBody, OutboundSipEffect, OutboundTxnMode};
use b2bua_sdk::event::CallEvent;

/// Note every final of 300 or more the turn's `result` sends to an INVITE of
/// a leg's peer on a dialog a 2xx established, ended since by a BYE or not,
/// its ACK awaited until Timer H from `now_ms`. The router sends a final so noted awaiting that ACK.
pub fn note_sent(result: &mut HandlerResult, now_ms: i64) {
    let timer_h_at_ms = now_ms.saturating_add(i64::try_from(TIMER_H).unwrap_or(i64::MAX));
    let call = &mut result.call;
    for (leg_id, id, cseq) in result.effects.outbound.iter().filter_map(refusal) {
        note_refused_invite(call, &leg_id, &id, cseq, timer_h_at_ms);
    }
}

/// The leg, dialog and CSeq of the peer's INVITE `effect` refuses, if it is
/// a final of 300 or more to one, sent through its server transaction.
fn refusal(effect: &OutboundSipEffect) -> Option<(String, DialogId, i64)> {
    let OutboundBody::Response(resp) = &effect.body else { return None };
    let refuses_invite = resp.status() >= 300 && *resp.cseq().method() == Method::Invite;
    if !refuses_invite || !matches!(effect.mode, OutboundTxnMode::ServerResponse) {
        return None;
    }
    let id = DialogId {
        our_tag: resp.to().tag()?.to_string(),
        peer_tag: resp.from().tag()?.to_string(),
    };
    Some((effect.leg_id.clone()?, id, i64::from(resp.cseq().seq())))
}

/// Before the rules read `event` from `source_leg_id` at `now_ms`: a refusal
/// whose wait Timer H ended is dropped, and the peer's ACK naming a refusal
/// still awaited confirms it, so the rules read her dialog free of it. Answers
/// whether that ACK did: its turn is a write, a node taking the call over
/// having that fact from the record alone. The end of Timer H is no write:
/// every node reads it off its clock.
pub fn confirm(call: &mut Call, event: &CallEvent, source_leg_id: &str, now_ms: i64) -> bool {
    expire_refused_invites(call, now_ms);
    let CallEvent::Sip { message, .. } = event else { return false };
    let SipMessage::Request(ack) = message.as_ref() else { return false };
    if *ack.method() != Method::Ack {
        return false;
    }
    let (Some(our_tag), Some(peer_tag)) = (ack.to().tag(), ack.from().tag()) else { return false };
    let id = DialogId { our_tag: our_tag.to_string(), peer_tag: peer_tag.to_string() };
    confirm_refused_invite(call, source_leg_id, &id, i64::from(ack.cseq().seq()))
}
