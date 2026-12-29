//! The ACK-for-2xx on a b-leg dialog (RFC 3261 §13.2.2.4): composing it from
//! dialog state, and the branch-stable re-ACKs for a retransmitted 2xx, echoing
//! the CSeq of the INVITE the ACK acknowledges.
//!
//! The ACK a relayed INVITE's 2xx owes is the acknowledging peer's own ACK,
//! relayed: §13.2.2.4 gives one ACK per 2xx received, so the body and the
//! end-to-end headers that peer put on it travel with it and a repeated 2xx
//! re-passes that same datagram. Only an INVITE this stack originated is ACKed
//! on its own account, with nothing of a peer's. A non-2xx
//! final's hop-by-hop ACK (§17.1.1.3) is the transaction layer's, whichever node
//! sent the INVITE (a call restored from its record seeds that transaction),
//! except for a round the record never held, which no
//! transaction can be rebuilt for: that ACK is built from the dialog here.

use call::{Dialog, Leg, LegState};
use sip_ids::TurnIds;
use sip_message::generators;
use sip_message::generators::GenerateAckFor2xxOpts;
use sip_message::header::MediaType;
use sip_message::SipHeader;

use crate::config::B2buaConfig;
use crate::effects::{OutboundBody, OutboundSipEffect, OutboundTxnMode, Provenance};

use super::dialog::{target_dest, to_gen_dialog};
use super::egress::apply_b_leg_egress;
use super::identity::{leg_via_on, CallMarks};

/// Build an ACK-for-2xx on a b-leg dialog (toward bob), sent raw, at `acked`,
/// the number of the INVITE it acknowledges, when the caller states it, else
/// at the number the dialog's INVITE record holds. `body` carries
/// the inbound ACK's payload through (the delayed-offer re-INVITE answer rides
/// the ACK, RFC 3264 §4); pass empty for a bodyless ACK. `extra_headers` are
/// the relayed ACK's end-to-end lines, already filtered for this leg; empty for
/// an ACK this stack composes on its own account.
///
/// Returns the effect **and the Via branch it used**, so the caller can retain
/// the branch on the dialog's INVITE record ([`call::helpers::retain_ack_branch`]) for a
/// §13.2.2.4 re-ACK of a retransmitted 2xx. `provenance` says whose ACK it
/// is: the peer's relayed, or one this stack composes on its own account.
#[allow(clippy::too_many_arguments)]
pub fn ack_b_leg(
    marks: CallMarks,
    leg: &Leg,
    config: &B2buaConfig,
    ids: &mut TurnIds,
    acked: Option<u32>,
    body: Vec<u8>,
    content_type: Option<MediaType>,
    extra_headers: Vec<SipHeader>,
    provenance: Provenance,
) -> Option<(OutboundSipEffect, String)> {
    // A leg with no 2xx in hand cannot be ACKed — the ACK would acknowledge a
    // final response that does not exist: refuse rather than mint a branch
    // toward a provisional Contact.
    if !matches!(leg.state(), LegState::Confirmed | LegState::Terminated) {
        return None;
    }
    let dialog = leg.dialogs.established()?;
    let gen_dialog = to_gen_dialog(leg, dialog);
    // RFC 3261 §13.2.2.4: the ACK for a 2xx is a UAC-core retransmit target. The
    // answerer re-sends its 2xx end-to-end until ACKed (up to its Timer H ≈ 32 s),
    // so a retransmitted 2xx MUST be re-ACKed reusing the SAME Via branch — a
    // fresh branch would mint a *new* client transaction and never quiesce the
    // answerer's INVITE server txn, leaking / late-timing-out the confirmed call
    // when the first ACK is lost. Reuse the branch this INVITE's 2xx drew, else
    // mint one here. The branch belongs to the dialog's INVITE record, which the
    // next INVITE sent on the dialog replaces, so a `Some(_)` here always
    // belongs to the CSeq echoed just below.
    let branch = call::helpers::sent_exchange(dialog)
        .and_then(|x| x.ack_branch.as_deref())
        .map_or_else(|| ids.new_branch(), str::to_string);
    // The ACK reuses the CSeq of the INVITE it acknowledges — not the dialog's
    // running `our_cseq`, which an intervening early PRACK/UPDATE (or a later
    // in-dialog request) has advanced past the INVITE. Recover it from the
    // INVITE's record.
    let ack_cseq = acked
        .or_else(|| acked_invite_cseq(leg, dialog))
        .unwrap_or_else(|| super::wire_cseq(dialog.our_cseq));
    let opts = GenerateAckFor2xxOpts {
        via: Some(leg_via_on(
            (config, leg.home.as_deref()),
            marks,
            &leg.leg_id,
            None,
            branch.clone(),
        )),
        cseq: Some(ack_cseq),
        body,
        content_type,
        extra_headers,
        ..Default::default()
    };
    let ack = generators::generate_ack_for_2xx(None, &gen_dialog, &opts)
        .inspect_err(|e| super::unbuilt(marks.call_ref, &leg.leg_id, "ACK", e))
        .ok()?;
    let dest = target_dest(&dialog.remote_target);
    let (ack, dest) = apply_b_leg_egress(config, &leg.leg_id, &gen_dialog.route_set, ack, dest);
    Some((
        OutboundSipEffect {
            body: OutboundBody::Request(ack),
            mode: OutboundTxnMode::Raw,
            destination: dest,
            label: format!("ACK → {}", leg.leg_id),
            leg_id: Some(leg.leg_id.clone()),
            provenance,
            from_leg: None,
        },
        branch,
    ))
}

/// The CSeq sequence number of the INVITE whose 2xx `leg`'s `dialog`
/// acknowledges (RFC 3261 §13.2.2.4): the INVITE last sent on it (initial or
/// re-INVITE), read off its image — or, for a round the record never held (no
/// image), the ACK this stack sent for its 2xx.
pub(crate) fn acked_invite_cseq(leg: &Leg, dialog: &Dialog) -> Option<u32> {
    match call::helpers::sent_invite_image(leg, dialog) {
        Some(_) => acked_invite(leg, dialog).map(|r| r.cseq().seq()),
        None => parse_request(call::helpers::sent_exchange(dialog)?.emitted_ack.as_ref()?.wire().0)
            .map(|r| r.cseq().seq()),
    }
}

/// The hop-by-hop ACK of a non-2xx final `resp` to an INVITE this stack sent on
/// `leg`'s established dialog in a round the record never held (RFC 3261
/// §17.1.1.3), sent raw where the INVITE went: the dialog's first hop.
pub fn ack_lost_non_2xx(
    call_ref: &str,
    leg: &Leg,
    config: &B2buaConfig,
    resp: &sip_message::SipResponse,
) -> Option<OutboundSipEffect> {
    let dialog = leg.dialogs.established()?;
    let gen_dialog = to_gen_dialog(leg, dialog);
    let ack = generators::generate_ack_for_non_2xx_in_dialog(&gen_dialog, resp)
        .inspect_err(|e| super::unbuilt(call_ref, &leg.leg_id, "ACK", e))
        .ok()?;
    let dest = target_dest(&dialog.remote_target);
    let (ack, dest) = apply_b_leg_egress(config, &leg.leg_id, &gen_dialog.route_set, ack, dest);
    Some(OutboundSipEffect {
        body: OutboundBody::Request(ack),
        mode: OutboundTxnMode::HopAck,
        destination: dest,
        label: format!("ACK (non-2xx) → {}", leg.leg_id),
        leg_id: Some(leg.leg_id.clone()),
        provenance: Provenance::Authored,
        from_leg: None,
    })
}

/// `true` when the INVITE last sent on `leg`'s `dialog` carried the offer, so
/// the ACK for its 2xx owes no answer body (RFC 3264 §4) and this stack can
/// compose it from the dialog alone. A delayed-offer INVITE answers this
/// `false`, a body framing no session description included (RFC 5621 §3.1):
/// its ACK carries the answer, which only the acknowledging peer's own ACK
/// supplies.
pub(crate) fn acked_invite_carries_offer(leg: &Leg, dialog: &Dialog) -> bool {
    acked_invite(leg, dialog).is_some_and(|r| r.sdp().is_some())
}

/// `true` when the INVITE that dialled `leg` carried the offer, or the leg
/// keeps no image of it; a delayed-offer INVITE answers this `false`, a body
/// framing no session description included (RFC 5621 §3.1): the 2xx that
/// it draws makes the offer (RFC 3264 §4).
pub(crate) fn dialled_invite_carries_offer(leg: &Leg) -> bool {
    leg.dialled_sent().and_then(|s| parse_request(&s.image)).is_none_or(|r| r.sdp().is_some())
}

/// The INVITE last sent on `leg`'s `dialog`, re-parsed from its record's
/// image.
pub(crate) fn acked_invite(leg: &Leg, dialog: &Dialog) -> Option<sip_message::SipRequest> {
    parse_request(&call::helpers::sent_invite_image(leg, dialog)?.image)
}

/// A request re-parsed from the bytes a record keeps it as.
pub(super) fn parse_request(bytes: &[u8]) -> Option<sip_message::SipRequest> {
    crate::stored_image::request(bytes)
}
