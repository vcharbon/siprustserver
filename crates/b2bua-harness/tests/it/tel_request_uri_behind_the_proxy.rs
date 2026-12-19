//! A decision that states no new Request-URI keeps the caller's. Behind the
//! front proxy the b-leg INVITE is routed on that Request-URI, and a `tel` URI
//! (RFC 3966) names a subscriber, no host: the proxy answers it 416
//! Unsupported URI Scheme (RFC 3261 §16.3 item 2) rather than resolve the
//! number as a host name, and the caller gets that final.
//!
//!   alice ─▶ LB ─▶ b2bua ─▶ LB ✗ 416

use std::sync::Arc;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{NewCallResponse, ScriptedDecisionEngine};
use b2bua_harness::{settle_until, B2buaScene, B2buaSut};
use call::CdrEventType;
use scenario_harness::callflow::OFFER_SDP;

use crate::common;

const LB_PORT: u16 = 5100;
/// The number alice dials, a fictitious one.
const DIALLED: &str = "tel:+15555550100";

#[tokio::test(start_paused = true)]
async fn a_kept_tel_request_uri_is_refused_416_by_the_front_proxy() {
    let s = B2buaScene::with_b2bua("tel-request-uri-behind-the-proxy", |bob_port| {
        let engine = ScriptedDecisionEngine::builder()
            .fallback(move |_| {
                let mut route = route_to("127.0.0.1", bob_port);
                route.new_ruri = None;
                NewCallResponse::Route(route)
            })
            .build();
        B2buaSut::builder(Arc::new(engine)).behind_proxy("127.0.0.1", LB_PORT)
    })
    .await;
    let lb =
        common::spawn_lb_proxy(&s.h, &format!("127.0.0.1:{LB_PORT}"), "b2bua", s.b2bua.addr).await;

    let mut call =
        s.alice.invite(&s.bob).ruri(DIALLED).with_sdp(OFFER_SDP).through(lb.addr()).send().await;
    let resp = call.expect(416).await;
    assert_eq!(resp.reason(), "Unsupported URI Scheme");
    assert_eq!(s.bob.drain().await, 0, "nothing reaches bob");
    assert_eq!(lb.metrics.reject_count("unsupported_uri_scheme"), 1, "the proxy's own 416");

    settle_until(|| s.b2bua.cdr_records().len() == 1 && s.b2bua.is_reaped()).await;
    let cdr = &s.b2bua.cdr_records()[0];
    let kinds: Vec<_> = cdr.events.iter().map(|e| e.event_type).collect();
    assert!(!kinds.contains(&CdrEventType::Answer), "the call is never answered: {kinds:?}");
    assert!(
        cdr.events.iter().any(|e| e.status_code == Some(416)),
        "the CDR records the 416: {:?}",
        cdr.events
    );
    s.finish().await;
}
