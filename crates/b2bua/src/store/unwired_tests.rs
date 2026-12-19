//! The version vector and state stamp a write leaves on a call placed under
//! the front proxy's stickiness cookie, on a call state with no replication
//! store wired.

use std::net::SocketAddr;

use call::Call;
use sip_message::parser::custom::CustomParser;
use sip_message::{SipMessage, SipParser, SipRequest};

use super::CallState;
use crate::config::B2buaConfig;
use crate::initial_invite::build_initial_call;
use crate::metrics::B2buaMetrics;

/// An INVITE carrying the proxy's stickiness cookie (`w_pri`/`w_bak`) as URI
/// params on its Record-Route, the shape a worker behind the front proxy sees.
fn invite_with_cookie(pri: &str, bak: &str) -> SipRequest {
    let raw = format!(
        "INVITE sip:bob@example.com SIP/2.0\r\n\
         Via: SIP/2.0/UDP 10.0.0.9:5060;branch=z9hG4bK-unwired\r\n\
         Record-Route: <sip:10.0.0.1:5060;v=3;w_pri={pri};w_bak={bak};e=0;kid=k1;sig=abc;lr>\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:alice@example.com>;tag=alicetag\r\n\
         To: <sip:bob@example.com>\r\n\
         Call-ID: call-unwired@10.0.0.9\r\n\
         CSeq: 1 INVITE\r\n\
         Contact: <sip:alice@10.0.0.9:5060>\r\n\
         Content-Length: 0\r\n\r\n"
    );
    match CustomParser::new().parse(raw.as_bytes()).unwrap() {
        SipMessage::Request(r) => r,
        _ => panic!("expected a request"),
    }
}

fn cookie_call() -> Call {
    let config = B2buaConfig { self_ordinal: "w0".into(), ..Default::default() };
    let src = SocketAddr::from(([10, 0, 0, 9], 5060));
    build_initial_call(
        &invite_with_cookie("w0", "w1"),
        src,
        &config,
        &mut sip_ids::TurnIds::fixed(1),
        0,
    )
}

/// The state stamp is set where the vector is bumped (ADR-0055 §7): a write
/// that changes only exempt fields moves the vector and leaves the stamp; a
/// write that changes a compared field stamps the vector it bumps.
#[test]
fn a_write_stamps_the_vector_only_when_it_changes_a_compared_field() {
    let state = CallState::new("w0", B2buaMetrics::new());
    let call = cookie_call();
    let call_ref = state.create_placed(call.clone());
    let versions = || {
        let t = state.topology(&call_ref).expect("a proxied call");
        (t.vector(), t.stamp())
    };
    let start = versions();

    let mut exempt = state.peek(&call_ref).expect("resident");
    exempt.message_count = Some(7);
    exempt.timer_generation += 3;
    state.update(exempt);
    let (vector, stamp) = versions();
    assert_eq!(vector, (start.0 .0 + 1, start.0 .1), "the write is counted");
    assert_eq!(stamp, start.1, "an exempt-only write leaves the stamp");

    let mut compared = state.peek(&call_ref).expect("resident");
    compared.callback_context = Some("a compared field".into());
    state.update(compared);
    let (vector, stamp) = versions();
    assert_eq!(stamp, vector, "a compared write stamps the vector it bumps");
    assert_eq!(vector, (start.0 .0 + 2, start.0 .1));
}
