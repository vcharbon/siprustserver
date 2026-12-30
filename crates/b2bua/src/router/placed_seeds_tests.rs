//! A transaction rebuilt from a record lives where its leg does, with that leg's peer.

use call::testkit::dialled_leg;
use call::{Dialog, DialogState, LegPeer};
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
        realm: None,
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

/// RFC 3261 §12.2.1.1: the BYE of a late 2xx to the INVITE that dialled the leg is numbered
/// above the requests sent on each fork's dialog, one with none left to the INVITE's own
/// number, whether another fork refused the INVITE or not; that INVITE not cancelled, no cause is stated. No other transaction draws one.
#[tokio::test(start_paused = true)]
async fn the_dialling_invites_seed_states_the_numbers_its_dialogs_spent() {
    let tune = |config: &mut B2buaConfig| config.own_release_reason = Some("SIP;cause=200".into());
    let node = crate::router::test_support::node_with("w0", tune).await;
    let mut call = call();
    let leg = &mut call.b_legs[0];
    let image = invite("tag-b-1", "z9hG4bK-dialled").image().to_vec();
    let branch = "z9hG4bK-dialled".to_string();
    let destination = call::HostPort { host: "203.0.113.3".into(), port: 5061 };
    call::testkit::dial_with(leg, call::SentRequest { branch, image, destination });
    for (fork, our_cseq) in [("rang", 1), ("informed", 3), ("pracked", 2)] {
        leg.dialogs.insert(Dialog::new("tag-b-1", fork, DialogState::Early, our_cseq));
    }
    let dest = ([203, 0, 113, 3], 5061).into();
    let given_up = |invite| TxnSeed::ClientGivenUp {
        invite,
        dest,
        cancel: None,
        bound_ms: 1,
        takes_2xx: true,
    };
    let refused = |invite| TxnSeed::ClientRejected { invite, dest, bound_ms: 1 };
    let bye_of = |txn: TxnSeed| seeded_bye(node.core.router_ctx(), &call, &txn);
    for seed in [&given_up as &dyn Fn(SipRequest) -> TxnSeed, &refused] {
        let bye = bye_of(seed(invite("tag-b-1", "z9hG4bK-dialled")));
        assert_eq!(bye.spent, [("informed".to_string(), 3), ("pracked".to_string(), 2)]);
        assert!(bye.lines.is_empty(), "{:?}", bye.lines);
        assert!(bye_of(seed(invite("tag-b-1", "z9hG4bK-another"))).spent.is_empty());
    }
}

/// This stack's INVITE of `b-1`, tagged `from`, on `branch`.
fn invite(from: &str, branch: &str) -> SipRequest {
    let raw = format!(
        "INVITE sip:carol@203.0.113.3 SIP/2.0\r\nVia: SIP/2.0/TLS 192.0.2.10;branch={branch};lg=b-1\
         \r\nMax-Forwards: 70\r\nFrom: <sip:svc@192.0.2.10>;tag={from}\r\n\
         To: <sip:carol@203.0.113.3>\r\nCall-ID: shared\r\nCSeq: 1 INVITE\r\n\
         Contact: <sip:svc@192.0.2.10>\r\nContent-Length: 0\r\n\r\n"
    );
    let Ok(SipMessage::Request(request)) = CustomParser::new().parse(raw.as_bytes()) else {
        unreachable!("a fixed INVITE parses")
    };
    request
}
