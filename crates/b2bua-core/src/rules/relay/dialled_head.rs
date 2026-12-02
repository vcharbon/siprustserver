//! The head of the INVITE the B2BUA dials, held to the bound on the lines of
//! a head its next hop reads that new request under at first ingress
//! (ADR-0001): an INVITE past it, which the next hop would refuse, dials no
//! leg.

use sip_message::write_check;
use sip_message::{FirstIngressBound, SipRequest};

use super::UnreadableAddress;

/// `invite`, as it leaves the stack, held to `bound`
/// ([`write_check::new_request_head`]); past it the leg is not dialled,
/// refused under the field `invite` with none of its text.
pub(super) fn held_to_first_ingress(
    invite: &SipRequest,
    bound: &FirstIngressBound,
) -> Result<(), UnreadableAddress> {
    write_check::new_request_head(invite, bound).map_err(|refusal| UnreadableAddress {
        field: "invite",
        value: String::new(),
        reason: refusal.reason,
    })
}
