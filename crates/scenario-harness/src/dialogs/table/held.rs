//! The heap bytes a [`DialogTable`] holds, an estimate ([`crate::held`]):
//! its invites, its dialogs with the requests and answers each keeps, and
//! the dialog IDs it refused. The facts it reads ([`LossVantage`],
//! [`AheadOfFinal`]) are shared with their source and not counted.
//!
//! [`LossVantage`]: super::LossVantage
//! [`AheadOfFinal`]: super::AheadOfFinal

use super::{Dialog, DialogId, DialogTable, Invite, InviteKey};
use crate::held::HeldBytes;

impl HeldBytes for DialogTable {
    fn held_bytes(&self) -> usize {
        let DialogTable { backwards: _, invites, dialogs, refused, losses: _, ahead_of_final: _ } =
            self;
        invites.held_bytes() + dialogs.held_bytes() + refused.held_bytes()
    }
}

impl HeldBytes for DialogId {
    fn held_bytes(&self) -> usize {
        let DialogId { call_id, local, remote } = self;
        call_id.held_bytes() + local.held_bytes() + remote.held_bytes()
    }
}

impl HeldBytes for InviteKey {
    fn held_bytes(&self) -> usize {
        let InviteKey { call_id, caller_tag, role: _ } = self;
        call_id.held_bytes() + caller_tag.held_bytes()
    }
}

impl HeldBytes for Invite {
    fn held_bytes(&self) -> usize {
        let Invite { cseq: _, answered_at_us: _, received_vias: _ } = self;
        0
    }
}

impl HeldBytes for Dialog {
    fn held_bytes(&self) -> usize {
        let Dialog {
            state: _,
            invite,
            remote_cseq: _,
            pending_bye: _,
            end: _,
            stamps,
            subscriptions: _,
            unsubscribed,
            received,
            answered,
            sent_live,
            final_unseen: _,
        } = self;
        invite.held_bytes()
            + stamps.held_bytes()
            + unsubscribed.held_bytes()
            + received.held_bytes()
            + answered.held_bytes()
            + sent_live.held_bytes()
    }
}
