//! A decision's stated headers name only what the call engine may restate on a
//! message it already built. A header bound to the transaction, a negotiation or
//! the body is never restated, a capability advertisement only at the mint.

use std::sync::Arc;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{HeaderUpdate, NewCallResponse, ScriptedDecisionEngine};
use b2bua_harness::{B2buaScene, B2buaSut};
use call::features::StatedHeaders;
use sip_message::header::HeaderName;

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";

/// The model defect a statement left out is counted under.
const DEFECT: &str = "stated-text-fits-its-position";

/// Each bound header or advertisement and the value a decision states for it.
const STATED: &[(&str, &str)] = &[
    ("Allow", "zz-allow"),
    ("Content-Disposition", "zz-disposition"),
    ("Event", "zz-event"),
    ("Require", "zz-require"),
    ("Session-Expires", "4242"),
    ("Supported", "zz-supported"),
];

/// They ride no message, and one report for the call names them, whatever
/// scopes state them and however many messages the call sends.
#[tokio::test(start_paused = true)]
async fn bound_headers_and_advertisements_are_never_stamped() {
    let mut stated = StatedHeaders::default();
    for (name, value) in STATED {
        stated.every_message.insert(name.to_string(), HeaderUpdate::line(*value));
        stated.launched_invite.insert(name.to_string(), HeaderUpdate::Add(vec![value.to_string()]));
        stated.originator_finals.insert(name.to_string(), HeaderUpdate::line(*value));
    }
    let mut s = B2buaScene::with_b2bua("stated-headers-refused", |bob_port| {
        let engine = ScriptedDecisionEngine::builder()
            .fallback(move |_| {
                let mut route = route_to("127.0.0.1", bob_port);
                route.features.stated_headers = Some(stated.clone());
                NewCallResponse::Route(route)
            })
            .build();
        B2buaSut::builder(Arc::new(engine))
    })
    .await;
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    s.bob.receive("ACK").await;
    s.hangup(&mut dialog).await;

    let defects = s.b2bua.take_model_violations();
    let counted = s.b2bua.metrics().model_defects_total(DEFECT);
    let b2bua = s.b2bua.addr;
    let report = s.finish().await;
    let sent: Vec<String> = report
        .entries()
        .iter()
        .filter(|e| e.from == b2bua)
        .map(|e| String::from_utf8_lossy(&e.raw).to_string())
        .collect();
    assert!(sent.len() > 5, "the call sent its messages: {sent:?}");
    for text in &sent {
        for (_, value) in STATED {
            assert!(!text.contains(value), "{value} reached the wire: {text}");
        }
    }
    assert_eq!((counted, defects.len()), (1, 1), "one report for the call");
    let reported = defects[0].lines().next().unwrap_or_default();
    for (name, _) in STATED {
        assert!(reported.contains(name), "the report names {name}: {reported}");
    }
}

/// An advertisement a route adds to the finals rides no final a peer answers
/// with, one that carries none included: it is left out of the call, and one
/// report names it.
#[tokio::test(start_paused = true)]
async fn an_advertisement_a_route_adds_to_the_finals_is_reported() {
    let mut stated = StatedHeaders::default();
    let accept = HeaderUpdate::Add(vec!["text/plain".to_string()]);
    stated.originator_finals.insert("Accept".to_string(), accept);
    let mut s = B2buaScene::with_b2bua("stated-finals-advertisement", |bob_port| {
        let engine = ScriptedDecisionEngine::builder()
            .fallback(move |_| {
                let mut route = route_to("127.0.0.1", bob_port);
                route.features.stated_headers = Some(stated.clone());
                NewCallResponse::Route(route)
            })
            .build();
        B2buaSut::builder(Arc::new(engine))
    })
    .await;
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER).through(s.b2bua.addr).send().await;
    s.bob.receive("INVITE").await.respond(200, "OK").with_sdp(ANSWER).await;
    let answer = call.expect(200).await;
    let mut dialog = call.ack().await;
    s.bob.receive("ACK").await;
    s.hangup(&mut dialog).await;
    let defects = s.b2bua.take_model_violations();
    let _report = s.finish().await;

    assert_eq!(answer.raw(HeaderName::Accept).count(), 0);
    assert_eq!(defects.len(), 1, "{defects:?}");
    let reported = defects[0].lines().next().unwrap_or_default();
    assert!(reported.contains("Accept"), "the report names it: {reported}");
}
