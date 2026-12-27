//! A transaction rebuilt from a record lives where its leg does, with that leg's peer.

use call::testkit::dialled_leg;
use call::LegPeer;
use sip_message::parser::custom::CustomParser;
use sip_message::{SipMessage, SipParser, SipRequest, Transport};

use super::*;
use crate::config::Home;

/// A node of two homes, the second's peers over TLS.
fn two_homes() -> B2buaConfig {
    let home = |name: &str, port, transport| Home {
        name: name.into(),
        ip: "192.0.2.10".parse().expect("an address"),
        port,
        transport,
        contact_host: None,
        contact_port: None,
    };
    B2buaConfig {
        sip_local_ip: "192.0.2.10".into(),
        sip_local_port: 5060,
        homes: vec![home("udp", 5060, Transport::Udp), home("tls", 5061, Transport::Tls)],
        ..Default::default()
    }
}

/// A caller over UDP, and two callees over TLS whose legs have one Call-ID.
fn call() -> Call {
    let mut call = crate::router::test_support::answered("w0", "w1", "placed");
    for (id, name) in [("b-1", "box7"), ("b-2", "box8")] {
        let mut leg = dialled_leg(id, &format!("tag-{id}"));
        leg.call_id = "shared".into();
        leg.home = Some("tls".into());
        let last_at = "198.51.100.7:49152".parse().ok();
        leg.peer = Some(Box::new(LegPeer { name: name.into(), last_at }));
        call::helpers::add_b_leg(&mut call, leg);
    }
    call
}

/// A BYE of `call_id` tagged `from` and `to`, its Via naming `marks`.
fn bye(call_id: &str, (from, to): (&str, &str), marks: &str) -> SipRequest {
    let raw = format!(
        "BYE sip:carol@203.0.113.3 SIP/2.0\r\nVia: SIP/2.0/TLS 192.0.2.10;branch=z9hG4bK-p{marks}\
         \r\nMax-Forwards: 70\r\nFrom: <sip:svc@192.0.2.10>;tag={from}\r\n\
         To: <sip:carol@203.0.113.3>;tag={to}\r\nCall-ID: {call_id}\r\nCSeq: 2 BYE\r\n\
         Content-Length: 0\r\n\r\n"
    );
    let Ok(SipMessage::Request(request)) = CustomParser::new().parse(raw.as_bytes()) else {
        unreachable!("a fixed BYE parses")
    };
    request
}

fn sent(request: SipRequest) -> TxnSeed {
    TxnSeed::ClientNonInvite { request, dest: ([203, 0, 113, 3], 5061).into(), bound_ms: 1 }
}

fn received(request: SipRequest, leg_id: Option<&str>) -> TxnSeed {
    TxnSeed::ServerNonInvite { request, leg_id: leg_id.map(str::to_string) }
}

/// The home and the peer `txn` is given.
fn place(call: &Call, txn: TxnSeed) -> Option<(HomeId, Option<String>)> {
    let placed = placed(&two_homes(), call, txn)?;
    Some((placed.home, placed.peer.map(|peer| peer.name.to_string())))
}

#[test]
fn a_transaction_is_placed_by_the_leg_it_names_else_by_its_dialog() {
    let call = call();
    let on_tls = |name: &str| Some((HomeId::new(1), Some(name.to_string())));
    assert_eq!(place(&call, sent(bye("shared", ("x", "y"), ";lg=b-2"))), on_tls("box8"));
    assert_eq!(place(&call, received(bye("shared", ("x", "y"), ""), Some("b-1"))), on_tls("box7"));
    assert_eq!(place(&call, sent(bye("shared", ("tag-b-2", "y"), ""))), on_tls("box8"));
    assert_eq!(place(&call, received(bye("shared", ("x", "tag-b-1"), ""), None)), on_tls("box7"));
    let caller = call.a_leg.call_id.clone();
    let of_the_caller = received(bye(&caller, ("x", "y"), ""), None);
    assert_eq!(place(&call, of_the_caller), Some((HomeId::FIRST, None)));
}

/// Nothing is sent where it is not known whom to: no peer gets another's message.
#[test]
fn a_transaction_of_no_leg_or_of_no_home_here_is_not_rebuilt() {
    let mut call = call();
    assert_eq!(place(&call, sent(bye("shared", ("x", "y"), ""))), None, "either leg's");
    assert_eq!(place(&call, sent(bye("other", ("x", "y"), ""))), None);
    let one = B2buaConfig::default();
    let alone = placed(&one, &call, sent(bye("other", ("x", "y"), ""))).expect("the one home");
    assert_eq!((alone.home, alone.peer), (HomeId::FIRST, None));
    call.b_legs[0].home = Some("gone".into());
    assert_eq!(place(&call, sent(bye("shared", ("x", "y"), ";lg=b-1"))), None);
    call.b_legs[1].peer = Some(Box::new(LegPeer::named("no name")));
    assert_eq!(place(&call, sent(bye("shared", ("x", "y"), ";lg=b-2"))), None);
}
