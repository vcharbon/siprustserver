//! The head of the INVITE the B2BUA dials, held to the bound on the lines of
//! a head its next hop reads that new request under at first ingress
//! (ADR-0001): an INVITE past it, which the next hop would refuse, dials no
//! leg. Behind the front proxy the next hop is the proxy, which reads what
//! a worker sends with room, and no head bound applies.

use sip_message::write_check;
use sip_message::{FirstIngressBound, SipRequest};

use super::{PastBound, UnreadableAddress};
use crate::config::B2buaConfig;

/// The bound on the lines of the head of a new request the B2BUA sends
/// under `config`: the next hop's first-ingress bound where it sends
/// direct, none behind the front proxy.
pub(crate) fn head_bound(config: &B2buaConfig) -> Option<&FirstIngressBound> {
    match config.front.outbound_proxy() {
        Some(_) => None,
        None => Some(&config.parser_limits.first_ingress),
    }
}

/// `invite`, as it leaves the stack, held to `bound`
/// ([`write_check::new_request_head`]); past it the leg is not dialled,
/// refused under the field `invite` for [`PastBound::HeadLines`] with none
/// of its text.
pub(crate) fn held_to_first_ingress(
    invite: &SipRequest,
    bound: Option<&FirstIngressBound>,
) -> Result<(), UnreadableAddress> {
    let Some(bound) = bound else { return Ok(()) };
    write_check::new_request_head(invite, bound).map_err(|refusal| {
        UnreadableAddress::past_bound("invite", PastBound::HeadLines, refusal.reason)
    })
}
