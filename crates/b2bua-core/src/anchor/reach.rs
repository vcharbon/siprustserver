//! Whether the relay can reach the party of an offer: the relay sends a
//! side's media from that side's own address, so it reaches only a party of
//! the same address family.

use call::Call;
use sip_message::{anchored_stream, StreamAddress};

use super::{anchor_of, AnchorSideId, CallAnchor};

/// Whether `sdp`, the caller's offer of an anchored `call`, states its
/// anchored stream at an IP literal of another family than the address the
/// relay granted the caller side: the relay cannot send to her, and the
/// offer is refused (488, RFC 3261 §21.4.26). A call carrying no grant, an
/// offer stating no anchored stream, a hold and a domain are no such offer.
pub fn offer_out_of_reach(call: &Call, sdp: &[u8]) -> bool {
    anchor_of(call).is_some_and(|anchor| out_of_reach(&anchor, AnchorSideId::Caller, sdp))
}

/// Whether `sdp`, an offer of the party `side` faces, states its anchored
/// stream at an IP literal of another family than `side`'s own address. An
/// offer stating no anchored stream, a hold and a domain are no such offer.
pub(super) fn out_of_reach(anchor: &CallAnchor, side: AnchorSideId, sdp: &[u8]) -> bool {
    let local = anchor.side(side).local;
    match anchored_stream(sdp).and_then(|s| s.address) {
        Some(StreamAddress::At { rtp, .. }) => rtp.is_ipv4() != local.is_ipv4(),
        _ => false,
    }
}
