//! The ACK a held 2xx is owed: a 2xx to the INVITE this stack last sent on
//! its own account on a confirmed dialog, which the turn's actions neither ACK
//! nor arm, awaits this stack's ACK all the same (RFC 3261 §13.2.2.4), owing
//! the answer to its offer where that INVITE carried none. The dialog's end,
//! by the peer's BYE or by this stack's, then leaves behind that ACK.

use b2bua_sdk::model::RuleContext;
use call::{Call, RequestOrigin};
use sip_message::Method;

use crate::rules::relay;

use super::ActionExecutor;

impl ActionExecutor<'_> {
    /// Arm the ACK of the turn's 2xx where the actions left it untaken: a
    /// 2xx on the source leg's confirmed dialog to the INVITE this stack last
    /// sent there on its own account ([`relay::owe_ack_of_untaken_2xx`]).
    pub(super) fn owe_ack_of_held_own_2xx(&self, call: &mut Call, ctx: &RuleContext) {
        let Some(resp) = ctx.response() else { return };
        if !(200..300).contains(&resp.status()) || resp.cseq().method() != Method::Invite {
            return;
        }
        let source = ctx.source_leg_id;
        let tags = (resp.from().tag(), resp.to().tag());
        let own = call::helpers::find_leg(call, source)
            .and_then(|leg| leg.dialogs.confirmed())
            .filter(|d| tags == (Some(d.our_tag.as_str()), Some(d.peer_tag.as_str())))
            .and_then(|d| d.sent_invite.as_ref())
            .is_some_and(|r| r.origin == RequestOrigin::Own);
        if own {
            relay::owe_ack_of_untaken_2xx(call, source, resp);
        }
    }
}
