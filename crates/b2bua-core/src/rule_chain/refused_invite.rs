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
/// a leg's peer on a confirmed dialog, its ACK awaited until Timer H from
/// `now_ms`, and send it so that its transaction hands that ACK up.
pub fn note_sent(result: &mut HandlerResult, now_ms: i64) {
    let ack_by_ms = now_ms.saturating_add(i64::try_from(TIMER_H).unwrap_or(i64::MAX));
    let call = &mut result.call;
    for effect in &mut result.effects.outbound {
        let Some((leg_id, id, cseq)) = refusal(effect) else { continue };
        if note_refused_invite(call, &leg_id, &id, cseq, ack_by_ms) {
            effect.mode = OutboundTxnMode::ServerRefusalAwaitingAck;
        }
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
/// still awaited confirms it, so the rules read her dialog free of it.
pub fn confirm(call: &mut Call, event: &CallEvent, source_leg_id: &str, now_ms: i64) {
    expire_refused_invites(call, now_ms);
    let CallEvent::Sip { message, .. } = event else { return };
    let SipMessage::Request(ack) = message.as_ref() else { return };
    if *ack.method() != Method::Ack {
        return;
    }
    let (Some(our_tag), Some(peer_tag)) = (ack.to().tag(), ack.from().tag()) else { return };
    let id = DialogId { our_tag: our_tag.to_string(), peer_tag: peer_tag.to_string() };
    confirm_refused_invite(call, source_leg_id, &id, i64::from(ack.cseq().seq()));
}
