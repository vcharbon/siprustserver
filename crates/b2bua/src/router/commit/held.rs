//! What the transaction layer holds for a turn until the turn's outbox entry
//! releases it: the ACK of a non-2xx final the turn took, and the 200 to a
//! CANCEL with the 487 to its INVITE.

use std::sync::Arc;

use b2bua_sdk::event::CallEvent;
use call::Call;
use sip_message::{Method, SipMessage, SipRequest};
use sip_txn::{CancelledInvite, HomeId};

use crate::router::sender::name_kept;
use crate::router::RouterCtx;

/// The CANCEL of the INVITE named by its Call-ID, From-tag and CSeq number,
/// whose answers the layer holds on the home that INVITE's transaction lives
/// on, the authenticated peer that cancelled it, or its trust zone, if either is known,
/// and whether that INVITE
/// is a re-INVITE.
pub struct HeldCancel {
    pub call_id: String,
    pub from_tag: String,
    pub cseq: u32,
    pub in_dialog: bool,
    pub home: HomeId,
    pub peer: Option<Arc<str>>,
}

impl HeldCancel {
    /// The CANCEL of `invite`, the caller's initial INVITE, which arrived on
    /// `home` from the authenticated `peer`, if any.
    pub fn of(invite: &SipRequest, (home, peer): (HomeId, Option<Arc<str>>)) -> Self {
        Self {
            call_id: invite.call_id().as_str().to_string(),
            from_tag: invite.from().tag().unwrap_or_default().to_string(),
            cseq: invite.cseq().seq(),
            in_dialog: false,
            home,
            peer,
        }
    }

    /// Let the layer send the 200 to the CANCEL and the 487 to its INVITE,
    /// as `call`, the record the turn landed, has it: a re-INVITE whose
    /// CANCEL the turn relayed toward its target stays open for the target's
    /// final ([`call::helpers::holds_relayed_cancel`], ADR-0065).
    pub async fn release(&self, ctx: &RouterCtx, call: &Call) {
        let relayed = self.in_dialog
            && call::helpers::holds_relayed_cancel(call, &self.call_id, i64::from(self.cseq));
        let invite = if relayed { CancelledInvite::Keep } else { CancelledInvite::End };
        self.release_as(ctx, invite).await;
    }

    async fn release_as(&self, ctx: &RouterCtx, invite: CancelledInvite) {
        let (call_id, from_tag, cseq) = (&self.call_id, &self.from_tag, self.cseq);
        let (home, peer) = (self.home, self.peer.clone());
        let _ = ctx.txn.release_cancel_from(call_id, from_tag, cseq, invite, home, peer).await;
    }
}

/// What the layer holds for the turn `trigger` starts: the branch of the
/// client INVITE whose non-2xx final it is, and the CANCEL it reports.
pub fn of(trigger: &CallEvent) -> (Option<String>, Option<HeldCancel>) {
    let ack = match trigger {
        CallEvent::Sip { message, .. } => held_ack_branch(message),
        _ => None,
    };
    (ack, held_cancel_answers(trigger))
}

/// The branch of the client INVITE transaction whose non-2xx final `trigger`
/// is: the layer holds its ACK until the turn's entry releases it.
fn held_ack_branch(trigger: &SipMessage) -> Option<String> {
    let SipMessage::Response(resp) = trigger else { return None };
    if *resp.cseq().method() != Method::Invite || resp.status() < 300 {
        return None;
    }
    resp.top_via().branch().filter(|b| !b.is_empty()).map(str::to_string)
}

/// The CANCEL `trigger` reports: the layer holds the 200 to it and the 487
/// to the INVITE until the turn's entry releases them.
fn held_cancel_answers(trigger: &CallEvent) -> Option<HeldCancel> {
    let CallEvent::Cancelled { call_id, from_tag, invite_cseq, in_dialog, home, .. } = trigger
    else {
        return None;
    };
    let (call_id, from_tag, home) = (call_id.clone(), from_tag.clone(), HomeId::new(*home));
    Some(HeldCancel {
        call_id,
        from_tag,
        cseq: (*invite_cseq)?,
        in_dialog: *in_dialog,
        home,
        peer: name_kept(trigger).cloned(),
    })
}

/// Release what the layer holds for `event`'s turn when no turn's outbox
/// entry took it: no write records it, so nothing is waited for, and a
/// cancelled INVITE ends with the layer's 487.
pub async fn release_untaken(ctx: &RouterCtx, event: &CallEvent) {
    let ack = match event {
        CallEvent::Sip { message, .. } => held_ack_branch(message),
        _ => None,
    };
    if let Some(branch) = ack {
        let _ = ctx.txn.release_ack(&branch).await;
    }
    if let Some(held) = held_cancel_answers(event) {
        held.release_as(ctx, CancelledInvite::End).await;
    }
}
