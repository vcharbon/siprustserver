use call::Direction;

use super::authors_side;
use crate::anchor::reach::out_of_reach;
use crate::anchor::tests::addr;
use crate::anchor::{AnchorSideId, CallAnchor};

/// An offer at an RFC 3849 address.
const AT_V6: &[u8] = b"v=0\r\no=- 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP6 2001:db8::10\r\n\
                       t=0 0\r\nm=audio 49170 RTP/AVP 0\r\n";
/// An offer at an RFC 5737 address.
const AT_V4: &[u8] = b"v=0\r\no=- 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\n\
                       t=0 0\r\nm=audio 49170 RTP/AVP 0\r\n";

/// A grant whose caller side has an IPv4 address and callee side an IPv6
/// one.
fn mixed() -> CallAnchor {
    CallAnchor::granted(addr("203.0.113.1:30000"), addr("[2001:db8::1]:30002"))
}

#[test]
fn an_offer_is_judged_against_the_side_facing_its_author() {
    let anchor = mixed();
    let callers = authors_side(Direction::FromA);
    let callees = authors_side(Direction::FromB);
    assert_eq!((callers, callees), (AnchorSideId::Caller, AnchorSideId::Callee));
    assert!(out_of_reach(&anchor, callers, AT_V6), "the caller at IPv6, her side IPv4");
    assert!(!out_of_reach(&anchor, callers, AT_V4));
    assert!(out_of_reach(&anchor, callees, AT_V4), "the callee at IPv4, his side IPv6");
    assert!(!out_of_reach(&anchor, callees, AT_V6));
}
