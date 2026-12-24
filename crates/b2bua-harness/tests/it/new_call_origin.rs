//! The new-call consult is handed the address the caller's INVITE arrived
//! from, as the transport observed it: never the host its Via's sent-by
//! names (RFC 3261 §18.2.1).
//!
//!   alice ──▶ b2bua (w0) ──▶ bob

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use b2bua::decision::{
    CallDecisionEngine, CallDecisionError, CallFailureRequest, CallFailureResponse,
    CallReferRequest, CallReferResponse, NewCallOrigin, NewCallRequest, NewCallResponse,
    ScriptedDecisionEngine,
};
use b2bua_harness::{B2buaScene, B2buaSut};

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";

/// The host alice's Via names in place of her own.
const ELSEWHERE: &str = "192.0.2.77";

/// A decision engine that routes every call to bob and keeps, for each
/// new-call consult, the origin it was handed and its request's top Via.
struct Recording {
    inner: ScriptedDecisionEngine,
    consults: Mutex<Vec<(NewCallOrigin, Option<String>)>>,
}

#[async_trait]
impl CallDecisionEngine for Recording {
    async fn new_call(&self, req: NewCallRequest) -> Result<NewCallResponse, CallDecisionError> {
        self.inner.new_call(req).await
    }

    async fn new_call_under(
        &self,
        origin: NewCallOrigin,
        req: NewCallRequest,
    ) -> Result<NewCallResponse, CallDecisionError> {
        self.consults.lock().unwrap().push((origin, req.via.first().cloned()));
        self.inner.new_call(req).await
    }

    async fn call_failure(
        &self,
        req: CallFailureRequest,
    ) -> Result<CallFailureResponse, CallDecisionError> {
        self.inner.call_failure(req).await
    }

    async fn call_refer(
        &self,
        req: CallReferRequest,
    ) -> Result<CallReferResponse, CallDecisionError> {
        self.inner.call_refer(req).await
    }
}

/// The INVITE's head with its top Via's sent-by host replaced by
/// [`ELSEWHERE`], its port kept, so the response still reaches alice through
/// the `received` the B2BUA stamps (RFC 3261 §18.2.2).
fn via_naming_another_host(head: &str) -> String {
    let line = head.lines().find(|l| l.starts_with("Via:")).expect("a Via line");
    let sent_by = line.split_whitespace().nth(2).expect("a sent-by");
    let (host, _port) = sent_by.split_once(':').expect("a sent-by with a port");
    let rewritten = line.replacen(&format!(" {host}:"), &format!(" {ELSEWHERE}:"), 1);
    head.replacen(line, &rewritten, 1)
}

/// alice's INVITE, whose Via names another host, reaches the decision as
/// her socket's address; the call is answered and released.
#[tokio::test(start_paused = true)]
async fn the_consult_is_handed_the_packets_source_not_the_vias_host() {
    let engine = Arc::new(Mutex::new(None));
    let kept = engine.clone();
    let s = B2buaScene::with_b2bua("new-call-origin-source", move |bob| {
        let inner = ScriptedDecisionEngine::route_all_to("127.0.0.1", bob);
        let recording = Arc::new(Recording { inner, consults: Mutex::new(Vec::new()) });
        *kept.lock().unwrap() = Some(recording.clone());
        B2buaSut::builder(recording)
    })
    .await;
    let mut call = s
        .alice
        .invite(&s.bob)
        .with_sdp(OFFER)
        .through(s.b2bua.addr)
        .wire_edit(via_naming_another_host)
        .send()
        .await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(OFFER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    s.bob.receive("ACK").await;
    s.hangup(&mut dialog).await;

    let recording = engine.lock().unwrap().take().expect("the SUT was built");
    let consults = recording.consults.lock().unwrap().clone();
    let [(origin, via)] = consults.as_slice() else { panic!("one consult: {consults:?}") };
    let via = via.as_deref().unwrap_or_default();
    assert!(via.contains(&format!(" {ELSEWHERE}:")), "the Via names another host: {via}");
    let expected = NewCallOrigin {
        generation: None,
        source: Some(s.alice.addr()),
        home: None,
        peer: origin.peer.clone(),
    };
    assert_eq!(*origin, expected, "handed alice's socket");
    let _report = s.finish().await;
}
