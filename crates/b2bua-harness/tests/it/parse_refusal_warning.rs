//! The 400 a worker answers to a request its parser refuses names the worker
//! as its warn-agent (RFC 3261 §20.43): the host it advertises and the port
//! it listens on, never the address the datagram left from alone.

use b2bua_harness::{B2buaScene, B2buaSut};
use sip_message::HeaderName;

/// An `Expires` that is no delta-seconds (RFC 3261 §20.19): the INVITE is
/// refused at parse.
#[tokio::test(start_paused = true)]
async fn the_workers_parse_refusal_names_its_advertised_identity() {
    let s = B2buaScene::with_b2bua("parse-refusal-warning", |bob_port| {
        B2buaSut::route_all_to("127.0.0.1", bob_port)
            .tune(|c| c.sip_local_ip = "192.0.2.99".to_string())
    })
    .await;
    let mut call =
        s.alice.invite(&s.bob).with_header("Expires", "soon").through(s.b2bua.addr).send().await;
    let refused = call.expect(400).await;
    let warning: Vec<String> =
        refused.raw_text(HeaderName::Warning).map(|v| v.as_str().to_string()).collect();
    let agent = format!("399 192.0.2.99:{} ", s.b2bua.addr.port());
    assert!(
        warning.len() == 1 && warning[0].starts_with(&agent),
        "one Warning naming {agent}: {warning:?}"
    );
    s.finish().await;
}
