//! The Mortal state of RFC 5407 §2: a UA that sent a BYE on a dialog, until
//! that BYE's final, refuses the requests crossing it.

use sip_message::SipRequest;

use super::{tag_of, DialogId, DialogState, DialogTable};

impl DialogTable {
    /// Whether the received `request` rides a dialog the UA sent a BYE on
    /// that has not ended yet.
    pub fn mortal(&self, request: &SipRequest) -> bool {
        let Some(local) = tag_of(request.to().tag()) else { return false };
        let id = DialogId {
            call_id: request.call_id().to_string(),
            local,
            remote: tag_of(request.from().tag()).unwrap_or_default(),
        };
        self.dialogs.get(&id).is_some_and(|d| {
            d.pending_bye.is_some()
                && matches!(d.state, DialogState::Early | DialogState::Confirmed)
        })
    }
}
