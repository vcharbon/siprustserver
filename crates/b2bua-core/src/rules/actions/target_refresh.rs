//! Target refreshes (RFC 3261 §12.2.1.2, §12.2.2): a re-INVITE or an UPDATE
//! (RFC 3311 §5.1), on a confirmed or an early dialog, moves the remote target
//! of the dialog it rides, the Request-URI of every later request this stack
//! sends there (§12.2.1.1).
//!
//! - A refresh the peer sends moves the target to the request's Contact once
//!   this stack sends it a reliable provisional or a 2xx, never on an error
//!   final (RFC 6141 §4.6): noted as it is received ([`note_received`]),
//!   settled by the responses the turn sends as it lands ([`settle_answered`]),
//!   whichever path answered it.
//! - A refresh this stack sends, relayed or its own, moves the target to the
//!   Contact of the first reliable provisional or 2xx it takes (RFC 6141
//!   §4.7), before the rules read that response ([`take_answer`]), so the ACK
//!   the 2xx draws already names it.
//!
//! A message with no Contact moves nothing, and the route set never moves.

use call::helpers::{find_leg, update_dialog, Resolved};
use call::{Call, DialogId};
use sip_message::{Method, SipRequest, SipResponse};

use crate::effects::{HandlerResult, OutboundBody, OutboundTxnMode};
use crate::rules::relay;

use super::dialog_track::contact_uri;

/// Note `req`, received on `leg_id`'s dialog `dialog` as the dialog gate
/// resolved it, when it is a target refresh naming a Contact: the response
/// this stack sends to it settles it ([`settle_answered`]).
pub(crate) fn note_received(
    call: &mut Call,
    leg_id: &str,
    req: &SipRequest,
    dialog: Option<&DialogId>,
) {
    let refresh = match req.method() {
        Method::Update => true,
        Method::Invite => req.to().tag().is_some(),
        _ => false,
    };
    let (true, Some(id), Some(uri)) = (refresh, dialog, contact_uri(req.contacts())) else {
        return;
    };
    let cseq = i64::from(req.cseq().seq());
    update_dialog(call, leg_id, id, |d| d.note_refresh(cseq, req.method().as_str(), uri));
}

/// Move the remote target of `leg_id`'s dialog `resolved` names to the
/// Contact of `resp`, the first copy of a reliable provisional or a 2xx to a
/// target refresh this stack sent there: an UPDATE, or an INVITE other than
/// the one that dialled the leg, whose own responses set the target as they
/// create and confirm its dialogs (§12.1.2). The caller passes no repeat.
pub(crate) fn take_answer(call: &mut Call, leg_id: &str, resp: &SipResponse, resolved: &Resolved) {
    let Some(id) = resolved.dialog.as_ref() else { return };
    if !(moves_target(resp) && answers_sent_refresh(call, leg_id, id, resp, resolved)) {
        return;
    }
    let Some(uri) = contact_uri(resp.contacts()) else { return };
    update_dialog(call, leg_id, id, |d| d.take_target(uri));
}

/// Whether `resp`, on `leg_id`'s dialog `id`, answers a target refresh this
/// stack sent there: the UPDATE whose record the dialog gate resolved, or the
/// re-INVITE the dialog last sent, the INVITE that dialled the leg aside.
pub(crate) fn answers_sent_refresh(
    call: &Call,
    leg_id: &str,
    id: &DialogId,
    resp: &SipResponse,
    resolved: &Resolved,
) -> bool {
    let cseq = i64::from(resp.cseq().seq());
    match resp.cseq().method() {
        Method::Update => resolved.record.as_deref().is_some_and(|(_, r)| r.is_sent()),
        Method::Invite => find_leg(call, leg_id).is_some_and(|leg| {
            let last =
                leg.dialogs.by_tags(&id.our_tag, &id.peer_tag).and_then(|d| d.sent_invite.as_ref());
            let reinvite = last.is_some_and(|r| r.is_sent() && r.outbound_cseq == cseq);
            reinvite && leg.dialled_cseq() != Some(cseq)
        }),
        _ => false,
    }
}

/// `result` with every target refresh its responses answer settled on the
/// dialog it rides: a reliable provisional or a 2xx moves the target to the
/// refresh's Contact, an error final drops the refresh, any other provisional
/// leaves it pending.
pub(crate) fn settle_answered(mut result: HandlerResult) -> HandlerResult {
    let call = &mut result.call;
    for eff in &result.effects.outbound {
        let (OutboundTxnMode::ServerResponse, OutboundBody::Response(resp), Some(leg_id)) =
            (&eff.mode, &eff.body, eff.leg_id.as_deref())
        else {
            continue;
        };
        let method = resp.cseq().method();
        if !matches!(method, Method::Invite | Method::Update) {
            continue;
        }
        let moves = moves_target(resp);
        if !moves && resp.status() < 300 {
            continue;
        }
        let (Some(ours), Some(peers)) = (resp.to().tag(), resp.from().tag()) else { continue };
        let id = DialogId { our_tag: ours.to_string(), peer_tag: peers.to_string() };
        let cseq = i64::from(resp.cseq().seq());
        update_dialog(call, leg_id, &id, |d| d.settle_refresh(cseq, method.as_str(), moves));
    }
    result
}

/// Whether `resp` is a response that makes a target refresh take effect: a
/// 2xx, or a reliable provisional (RFC 6141 §4.6, §4.7).
fn moves_target(resp: &SipResponse) -> bool {
    (200..300).contains(&resp.status())
        || ((101..200).contains(&resp.status()) && relay::reliable_rseq(resp).is_some())
}
