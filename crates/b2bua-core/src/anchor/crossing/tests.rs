//! A dialled INVITE whose anchored description cannot be stated.

use call::TxnKind;
use sip_message::parser::custom::hydrate_request;
use sip_message::{SipHeader, SipRequest};

use super::super::tests::anchored;
use super::anchor_dialled_invite;
use crate::effects::{OutboundBody, OutboundSipEffect, OutboundTxnMode, Provenance};
use crate::rules::relay::Author;

/// An INVITE offering an audio stream, without its Max-Forwards where not
/// `complete`.
fn offering(complete: bool) -> SipRequest {
    let sdp = "v=0\r\no=alice 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\n\
               m=audio 49170 RTP/AVP 0\r\n";
    let line = |(name, value): (&str, &str)| SipHeader { name: name.into(), value: value.into() };
    let lines = [
        ("Via", "SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK-1"),
        ("From", "<sip:15550101@example.com>;tag=a"),
        ("To", "<sip:15550100@example.com>"),
        ("Call-ID", "crossing@192.0.2.1"),
        ("CSeq", "1 INVITE"),
        ("Contact", "<sip:15550101@192.0.2.1>"),
        ("Content-Type", "application/sdp"),
        ("Max-Forwards", "70"),
    ];
    let kept = lines.into_iter().filter(|(name, _)| complete || *name != "Max-Forwards");
    let headers = kept.map(line).collect();
    hydrate_request("INVITE", "sip:15550100@example.com", headers, sdp.as_bytes()).unwrap()
}

/// An INVITE that does not freeze with the moved description in it (here
/// for want of its Max-Forwards, RFC 3261 §8.1.1) is refused, and one that
/// does leaves with the relay's address.
#[test]
fn an_invite_the_moved_description_cannot_be_stated_in_is_refused() {
    for states in [true, false] {
        let mut call = anchored();
        let caller = call.a_leg.leg_id.clone();
        let mut leg = call.a_leg.clone();
        leg.leg_id = "b-1".into();
        let mut effect = OutboundSipEffect {
            body: OutboundBody::Request(offering(states)),
            mode: OutboundTxnMode::NewClient(TxnKind::Invite),
            destination: ("192.0.2.20".into(), 5060),
            label: String::new(),
            leg_id: Some("b-1".into()),
            provenance: Provenance::Authored,
            from_leg: None,
        };
        let author = Some(Author::Leg(&caller));
        let dialled = anchor_dialled_invite(&mut call, &mut leg, author, &mut effect);
        assert_eq!(dialled.is_ok(), states, "{dialled:?}");
        let OutboundBody::Request(req) = &effect.body else { panic!("a request") };
        let body = String::from_utf8_lossy(req.body());
        assert_eq!(body.contains("c=IN IP4 203.0.113.1\r\n"), states, "{body}");
    }
}
