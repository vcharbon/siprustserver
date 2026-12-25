//! The subscriptions a UA holds as their subscriber: which request opens one,
//! which NOTIFY ends one, and which NOTIFY it took naming none, the one RFC
//! 6665 §4.1.3 has it answer 481.

use sip_message::{header, SipRequest};

use super::{tag_of, DialogId, DialogTable};
use crate::agent::top_via_branch;

/// Whether a REFER or SUBSCRIBE opens a subscription: a REFER stating
/// `Refer-Sub: false` asks for none (RFC 4488 §4).
pub(super) fn opens_subscription(request: &SipRequest) -> bool {
    request.method().as_str() != "REFER"
        || !request
            .header::<header::ReferSub>()
            .and_then(Result::ok)
            .is_some_and(|refer_sub| refer_sub.is("false"))
}

/// Whether a NOTIFY ends its subscription (`Subscription-State: terminated`,
/// RFC 6665 §4.1.3).
pub(super) fn notify_terminates(request: &SipRequest) -> bool {
    request
        .header::<header::SubscriptionState>()
        .and_then(Result::ok)
        .is_some_and(|state| state.is("terminated"))
}

impl DialogTable {
    /// Whether the received NOTIFY `request` arrived on a dialog of this table
    /// carrying no subscription the UA opened there and had not seen
    /// terminated. A request on a dialog the table does not know is not one.
    pub fn notify_unsubscribed(&self, request: &SipRequest) -> bool {
        let Some(local) = tag_of(request.to().tag()) else { return false };
        let id = DialogId {
            call_id: request.call_id().to_string(),
            local,
            remote: tag_of(request.from().tag()).unwrap_or_default(),
        };
        let txn = (request.cseq().seq(), top_via_branch(request).unwrap_or_default());
        request.method().as_str() == "NOTIFY"
            && self.dialogs.get(&id).is_some_and(|d| d.unsubscribed.contains(&txn))
    }
}
