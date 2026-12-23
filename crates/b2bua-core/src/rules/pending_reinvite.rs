//! A re-INVITE toward the originator that waits in a service's state for the
//! end of an INVITE in progress on her dialog (RFC 3261 §14.1, ADR-0064 §3):
//! when it waits, which message releases it, what it keeps of the message
//! whose description it offers, and what answers it once it has left.

use b2bua_sdk::model::{Body, MessageTransform, RuleAction, RuleContext};
use call::helpers::InviteInProgress;
use call::PendingResync;
use sip_message::{SipHeader, SipStr};

use super::{refer_transfer, release_reroute};

/// Whether an INVITE is in progress on A's dialog, so no other re-INVITE of
/// this stack's may leave there (RFC 3261 §14.1): hers or her peer's relayed
/// to her, with no final yet or its 2xx not ACKed; hers refused, that refusal
/// not ACKed (rule 2); or this stack's own, waiting to be sent again after a
/// refusal for now included.
pub(crate) fn her_dialog_is_held(ctx: &RuleContext) -> bool {
    ctx.call.refusal_unacknowledged("a").is_some() || ctx.call.invite_in_progress("a").is_some()
}

/// The a-realign re-INVITE of a transfer or a release reroute parked behind
/// this stack's own INVITE on A's dialog, leaving in the turn that ACKs her
/// 2xx to it. Empty where none waits, or where a refusal of her re-INVITE
/// still awaits her ACK, which releases it (`*-a-realign-on-ack`).
pub(crate) fn a_realign_freed_by_own_invite(ctx: &RuleContext) -> Vec<RuleAction> {
    if ctx.call.refusal_unacknowledged("a").is_some() {
        return vec![];
    }
    refer_transfer::parked_a_realign(ctx)
        .or_else(|| release_reroute::parked_a_realign(ctx))
        .map_or_else(Vec::new, Vec::from)
}

/// Whether A's 2xx to the INVITE relayed to her has drawn no ACK: her peer's,
/// or, once he leaves without it, this stack's own (RFC 3261 §13.2.2.4).
pub(crate) fn her_2xx_unacknowledged(ctx: &RuleContext) -> bool {
    let taken = ctx.call.invite_in_progress("a");
    matches!(taken, Some(InviteInProgress::TakenUnacknowledged { .. })) && relayed_to_her(ctx)
}

/// Whether the last INVITE sent on A's dialog is one relayed to her.
fn relayed_to_her(ctx: &RuleContext) -> bool {
    call::helpers::carrying_dialog(ctx.call.a_leg())
        .and_then(|d| d.sent_invite.as_ref())
        .is_some_and(call::RequestRecord::is_relay)
}

/// How this stack takes `ctx`'s final where it frees A's dialog of the INVITE
/// relayed to her ([`her_dialog_is_held`]): her refusal is relayed to its
/// sender, as `relay-reinvite-response` relays it; her final to one CANCELled
/// because its sender left goes to no one, as
/// `resolve-cancelled-reinvite-response` takes it. `None` for any other
/// response, her 2xx to a relay not CANCELled among them: its ACK is awaited.
pub(crate) fn final_freeing_her_dialog(ctx: &RuleContext) -> Option<RuleAction> {
    let status = ctx.response()?.status();
    let relay =
        ctx.relayed_pending().filter(|r| ctx.source_leg_id == "a" && r.method == "INVITE")?;
    if ctx.call.refusal_unacknowledged("a").is_some() {
        return None;
    }
    if relay.cancelled {
        let outbound_cseq = relay.outbound_cseq;
        return (status >= 200).then(|| RuleAction::ResolveCancelledReinvite {
            leg_id: "a".to_string(),
            outbound_cseq,
        });
    }
    (status >= 300 && ctx.call.invite_in_progress("a").is_none())
        .then(|| RuleAction::RelayToPeer { transform: MessageTransform::default() })
}

/// Whether `ctx`'s final, A's, answers this stack's own re-INVITE on her
/// dialog, the last INVITE sent there: a 2xx to it, or the refusal that closed
/// it before the rules read it. Her final to an INVITE relayed to her, or a
/// copy of an earlier one, answers none.
pub(crate) fn answers_own_reinvite(ctx: &RuleContext) -> bool {
    let (Some(resp), Some(dialog)) = (ctx.response(), ctx.dialog()) else { return false };
    if ctx.relayed_pending().is_some() {
        return false;
    }
    if resp.status() < 300 {
        let own = dialog.sent_invite.as_ref().is_some_and(call::RequestRecord::is_own);
        return own && ctx.answers_last_sent_invite();
    }
    dialog.untaken_invite == Some(i64::from(resp.cseq().seq()))
        && ctx.call.invite_in_progress("a").is_none()
}

/// Whether `ctx`'s ACK frees A's dialog of the ACK it awaits
/// ([`her_dialog_is_held`]) once relayed to its peer: her own, which before
/// any rule ran discharged the 2xx this stack sent her or confirmed its
/// refusal of her re-INVITE; or her peer's, owed on her dialog
/// ([`call::helpers::relayed_ack_owed`]) and discharged by its relay to her
/// this turn.
pub(crate) fn ack_frees_her_dialog(ctx: &RuleContext) -> bool {
    let in_progress = ctx.call.invite_in_progress("a");
    if ctx.source_leg_id == "a" {
        return in_progress.is_none() && ctx.call.refusal_unacknowledged("a").is_none();
    }
    let from_her_peer = ctx.call.active_peer().is_some_and(|p| p.leg_b == ctx.source_leg_id);
    let owed = ctx.request().is_some_and(|r| {
        call::helpers::relayed_ack_owed(ctx.call.a_leg(), i64::from(r.cseq().seq()))
    });
    from_her_peer
        && matches!(in_progress, Some(InviteInProgress::TakenUnacknowledged { .. }))
        && owed
        && ctx.call.refusal_unacknowledged("a").is_none()
}

/// The re-INVITE offering `body`, written by the peer of `leg_id`, with the
/// lines of `headers` that describe it or state its sender's advertisement.
pub(crate) fn park(leg_id: &str, body: &[u8], headers: &[SipHeader]) -> PendingResync {
    let lines = sip_message::generators::body_and_advertisement_lines(headers)
        .into_iter()
        .map(|h| call::SipHeader { name: h.name.to_string(), value: h.value.to_string() })
        .collect();
    PendingResync { leg_id: leg_id.to_string(), body: body.to_vec(), lines }
}

/// The offer of the re-INVITE [`park`] kept.
pub(crate) fn offer(pending: PendingResync) -> Body {
    let lines = lines(&pending);
    Body::from_leg(pending.body, pending.leg_id).described_by(&lines)
}

/// The lines `pending` kept, as header lines of the message they came from.
pub(crate) fn lines(pending: &PendingResync) -> Vec<SipHeader> {
    pending
        .lines
        .iter()
        .map(|l| SipHeader { name: SipStr::owned(&l.name), value: SipStr::owned(&l.value) })
        .collect()
}

#[cfg(test)]
mod tests;
