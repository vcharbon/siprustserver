//! When an offer that reached nobody changes nothing.

use std::sync::Arc;

use call::{HostPort, LegState, PeerDescribed, RequestRecord, SentDescription, SentRequest};

use super::changes_nothing;
use crate::config::B2buaConfig;
use crate::initial_invite::build_initial_call;
use crate::test_call::{invite, src};
use crate::turn_notes::TurnNotes;

fn two_streams(origin: &str, ports: [u16; 2]) -> String {
    let [first, second] = ports;
    format!(
        "v=0\r\no={origin}\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\n\
         m=audio {first} RTP/AVP 0\r\nm=audio {second} RTP/AVP 0\r\n"
    )
}

fn reinvite(offer: &str) -> SentRequest {
    let image = format!(
        "INVITE sip:bob@192.0.2.2 SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.100;branch=z9hG4bK-r\r\n\
         From: <sip:a@192.0.2.100>;tag=a\r\nTo: <sip:b@192.0.2.2>;tag=b\r\nCall-ID: c\r\n\
         CSeq: 2 INVITE\r\nMax-Forwards: 70\r\nContact: <sip:b2bua@192.0.2.100>\r\n\
         Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{offer}",
        offer.len()
    );
    SentRequest {
        branch: "z9hG4bK-r".into(),
        image: image.into_bytes(),
        destination: HostPort { host: "192.0.2.2".into(), port: 5060 },
    }
}

/// An offer that describes the media its peer holds changes nothing where its
/// streams left in their places. Where they left in another order, what its
/// sender holds does not answer it in hers (RFC 3264 §6).
#[test]
fn an_offer_whose_streams_left_in_another_order_is_no_plain_refresh() {
    let config = B2buaConfig { self_ordinal: "w0".into(), ..Default::default() };
    let mut call =
        build_initial_call(&invite("order"), src(), &config, &mut sip_ids::TurnIds::fixed(1), 0);
    call::testkit::stage_leg(&mut call.a_leg, LegState::Confirmed);
    let offer = two_streams("alice 1 1 IN IP4 192.0.2.1", [10000, 10002]);
    let held = two_streams("bob 2 1 IN IP4 192.0.2.1", [20000, 20002]);
    call.a_leg.sdp_session.held_description = Some(Arc::new(SentDescription {
        bytes: offer.clone().into_bytes(),
        author: None,
        displaced: None,
    }));
    let dialog = call.a_leg.dialogs.confirmed().expect("a confirmed dialog").id();
    for (order, expected) in [([0, 1], true), ([1, 0], false)] {
        let asked = RequestRecord {
            sent: Some(reinvite(&offer)),
            offer_crossed: Some(Box::new(PeerDescribed {
                origin: "alice 1 1 IN IP4 192.0.2.1".into(),
                media: vec!["audio 10000 RTP/AVP 0".into(), "audio 10002 RTP/AVP 0".into()],
                order: order.map(Some).to_vec(),
            })),
            ..RequestRecord::relayed("INVITE", 2, 2)
        };
        let to = (call.a_leg.leg_id.as_str(), &dialog);
        let mut notes = TurnNotes::default();
        let nothing = changes_nothing(&call, to, &asked, held.as_bytes(), &mut notes);
        assert_eq!(nothing, expected, "streams left at {order:?}");
    }
}
