use b2bua_sdk::event::CallEvent;
use call::Call;
use sip_message::parser::custom::CustomParser;
use sip_message::{SipMessage, SipParser};

use super::offers_a_foreign_family;
use crate::anchor::tests::addr;
use crate::anchor::{grant_session, owe_session, CallAnchor};
use crate::config::B2buaConfig;
use crate::rule_fixture::context;
use crate::test_call::{invite, src};

/// An offer at an RFC 3849 address.
const AT_V6: &str = "v=0\r\no=- 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP6 2001:db8::10\r\n\
                     t=0 0\r\nm=audio 49170 RTP/AVP 0\r\n";
/// An offer at an RFC 5737 address.
const AT_V4: &str = "v=0\r\no=- 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\n\
                     t=0 0\r\nm=audio 49170 RTP/AVP 0\r\n";

/// The callee's leg of the test call.
const CALLEE_LEG: &str = "b-1";

/// A call granted a caller side at an IPv4 address and a callee side at an
/// IPv6 one.
fn mixed() -> Call {
    let config = B2buaConfig::default();
    let mut ids = sip_ids::TurnIds::fixed(1);
    let mut call =
        crate::initial_invite::build_initial_call(&invite("foreign"), src(), &config, &mut ids, 0);
    let granted = CallAnchor::granted(addr("203.0.113.1:30000"), addr("[2001:db8::1]:30002"));
    owe_session(&mut call, "pair-a");
    grant_session(&mut call, "pair-a", &granted);
    call
}

/// A re-INVITE inside the dialog offering `sdp`.
#[expect(clippy::unwrap_used, clippy::panic, reason = "test support: a fixed request parses")]
fn reinvite(sdp: &str) -> SipMessage {
    let raw = format!(
        "INVITE sip:bob@192.0.2.20 SIP/2.0\r\n\
         Via: SIP/2.0/UDP 10.0.0.9:5060;branch=z9hG4bK-foreign-2\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:alice@example.com>;tag=alicetag\r\n\
         To: <sip:bob@example.com>;tag=bobtag\r\n\
         Call-ID: foreign@10.0.0.9\r\n\
         CSeq: 2 INVITE\r\n\
         Contact: <sip:alice@10.0.0.9:5060>\r\n\
         Content-Type: application/sdp\r\n\
         Content-Length: {}\r\n\r\n{sdp}",
        sdp.len()
    );
    #[expect(clippy::disallowed_methods, reason = "test support: a fixture the test built")]
    let read = CustomParser::built().parse(raw.as_bytes());
    match read.unwrap() {
        message @ SipMessage::Request(_) => message,
        SipMessage::Response(_) => panic!("expected a request"),
    }
}

/// The rule judges an in-dialog offer against the relay side facing the
/// leg it arrives on: an IPv6 offer from the caller, whose side is IPv4,
/// and an IPv4 offer from the callee, whose side is IPv6, are refused; each
/// party's offer of its own side's family is not.
#[test]
fn the_rule_judges_an_offer_against_the_side_facing_the_leg_it_arrives_on() {
    let call = mixed();
    let config = B2buaConfig::default();
    let refused = |leg: &str, sdp: &str| {
        let event = CallEvent::sip(reinvite(sdp), src());
        offers_a_foreign_family(&context(&call, &event, leg, &config))
    };
    let caller_leg = call.a_leg.leg_id.clone();
    assert!(refused(&caller_leg, AT_V6), "the caller at IPv6, her side IPv4");
    assert!(!refused(&caller_leg, AT_V4), "the caller at IPv4");
    assert!(refused(CALLEE_LEG, AT_V4), "the callee at IPv4, his side IPv6");
    assert!(!refused(CALLEE_LEG, AT_V6), "the callee at IPv6");
}
