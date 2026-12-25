//! The ACK a 2xx to this stack's own INVITE is owed from the turn it arrives:
//! a 2xx to the INVITE this stack last sent on its own account on a confirmed
//! dialog awaits this stack's ACK (RFC 3261 §13.2.2.4), owing the answer to
//! its offer where that INVITE carried none, before any action of the turn
//! runs. An action that ACKs it discharges that; one that ends the dialog,
//! and any later end by the peer's BYE or this stack's, ACKs it first.

use b2bua_sdk::model::RuleContext;
use call::{Call, DialogState, RequestOrigin};
use sip_message::Method;

use crate::rules::relay;

use super::ActionExecutor;

impl ActionExecutor<'_> {
    /// Arm the ACK of the turn's 2xx ahead of its actions: a 2xx on the
    /// source leg's dialog, confirmed and no BYE of this side under way, to
    /// the INVITE this stack last sent there on its own account
    /// ([`relay::owe_ack_of_untaken_2xx`]).
    pub(super) fn owe_ack_of_own_2xx(&self, call: &mut Call, ctx: &RuleContext) {
        let Some(resp) = ctx.response() else { return };
        if !(200..300).contains(&resp.status()) || resp.cseq().method() != Method::Invite {
            return;
        }
        let source = ctx.source_leg_id;
        let tags = (resp.from().tag(), resp.to().tag());
        let own = call::helpers::find_leg(call, source)
            .and_then(|leg| leg.dialogs.confirmed())
            .filter(|d| d.state == DialogState::Confirmed)
            .filter(|d| tags == (Some(d.our_tag.as_str()), Some(d.peer_tag.as_str())))
            .and_then(|d| d.sent_invite.as_ref())
            .is_some_and(|r| r.origin == RequestOrigin::Own);
        if own {
            relay::owe_ack_of_untaken_2xx(call, source, resp);
        }
    }
}
