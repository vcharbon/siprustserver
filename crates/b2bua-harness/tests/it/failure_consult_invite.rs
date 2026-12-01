//! Every failure consult is handed the caller's INVITE as received and the
//! origin the new-call consult was handed, so an engine decides the next
//! attempt on what the caller sent, as it decided the first.
//!
//! - The consults of a chain of peer failures, bob's 503 then carol's 486,
//!   are each handed it, and dave's answer completes the call.
//! - The consult the limiter's refusal of the initial route raises, on the
//!   call's own turn, is handed it.
//! - The re-consult a limiter's refusal of a failover route raises, inside
//!   the failure consult's chain, is handed it.
//!
//!   alice ──▶ b2bua (w0) ──▶ bob ✗ ──▶ carol ✗ ──▶ dave

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{
    CallDecisionEngine, CallDecisionError, CallFailureRequest, CallFailureResponse,
    CallReferRequest, CallReferResponse, CallTreatment, NewCallOrigin, NewCallRequest,
    NewCallResponse, RouteDecision, ScriptedDecisionEngine,
};
use b2bua_harness::limiter::doubles::{admit_all, refuse_on};
use b2bua_harness::{B2buaScene, B2buaSut};
use call::LimiterEntry;
use scenario_harness::{Agent, ClientInvite};

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
const ANSWER: &str = "v=0\r\no=callee 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";

/// The second attempt's callee.
const CAROL_PORT: u16 = 5071;

/// The third attempt's callee.
const DAVE_PORT: u16 = 5072;

/// The header alice sends, which no element on the path writes.
const CALLER_HEADER: (&str, &str) = ("X-Example", "sent-by-the-caller");

/// The limiter entry the limiter refuses.
const CLOSED: &str = "closed";

/// One consult, as the engine was handed it.
#[derive(Debug, Clone)]
enum Consult {
    /// The new-call consult: its origin and request.
    New(NewCallOrigin, NewCallRequest),
    /// A failure consult: the origin and the INVITE it was handed, `None`
    /// where it was asked without them, and the failure's origin.
    Failure(Option<(NewCallOrigin, NewCallRequest)>, String),
}

/// A decision engine that answers as `inner` does and keeps every consult
/// it is handed.
struct Recording {
    inner: ScriptedDecisionEngine,
    consults: Mutex<Vec<Consult>>,
}

impl Recording {
    fn keep(&self, consult: Consult) {
        self.consults.lock().unwrap().push(consult);
    }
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
        self.keep(Consult::New(origin, req.clone()));
        self.inner.new_call(req).await
    }

    async fn call_failure(
        &self,
        req: CallFailureRequest,
    ) -> Result<CallFailureResponse, CallDecisionError> {
        self.keep(Consult::Failure(None, req.failure.origin.clone()));
        self.inner.call_failure(req).await
    }

    async fn call_failure_under(
        &self,
        origin: NewCallOrigin,
        invite: NewCallRequest,
        req: CallFailureRequest,
    ) -> Result<CallFailureResponse, CallDecisionError> {
        self.keep(Consult::Failure(Some((origin, invite)), req.failure.origin.clone()));
        self.inner.call_failure(req).await
    }

    async fn call_refer(
        &self,
        req: CallReferRequest,
    ) -> Result<CallReferResponse, CallDecisionError> {
        self.inner.call_refer(req).await
    }
}

/// A route to `port` on 127.0.0.1, under the callback context `context`,
/// admitted against the refused limiter entry when `closed`.
fn route(port: u16, context: Option<&str>, closed: bool) -> RouteDecision {
    let mut route = route_to("127.0.0.1", port);
    route.callback_context = context.map(str::to_owned);
    if closed {
        route.call_limiter = vec![LimiterEntry { id: CLOSED.into(), limit: 1 }];
    }
    route
}

/// The scene whose engine routes the new call by `first` and each failure
/// by `next`; behind a limiter that refuses [`CLOSED`] and admits every
/// other entry when `closing`, else behind the harness's own limiter, whose
/// engine wraps this one. The engine is kept for the test to read.
async fn scene(
    name: &str,
    first: impl Fn(u16) -> RouteDecision + Send + Sync + 'static,
    next: impl Fn(&CallFailureRequest) -> CallTreatment + Send + Sync + 'static,
    closing: bool,
) -> (B2buaScene, Arc<Recording>) {
    let kept = Arc::new(Mutex::new(None));
    let slot = kept.clone();
    let s = B2buaScene::with_b2bua(name, move |bob| {
        let inner = ScriptedDecisionEngine::builder()
            .fallback(move |_| NewCallResponse::Route(first(bob)))
            .on_failure(next)
            .build();
        let recording = Arc::new(Recording { inner, consults: Mutex::new(Vec::new()) });
        *slot.lock().unwrap() = Some(recording.clone());
        let builder = B2buaSut::builder(recording);
        match closing {
            true => builder.limiter(refuse_on(CLOSED, admit_all())),
            false => builder,
        }
    })
    .await;
    let recording = kept.lock().unwrap().take().expect("the SUT was built");
    (s, recording)
}

/// alice's INVITE toward bob through the B2BUA, with an offer and
/// [`CALLER_HEADER`].
async fn invite(s: &B2buaScene) -> ClientInvite {
    let (name, value) = CALLER_HEADER;
    s.alice
        .invite(&s.bob)
        .with_sdp(OFFER)
        .with_header(name, value)
        .through(s.b2bua.addr)
        .send()
        .await
}

/// `callee` refuses the INVITE it receives with `status`.
async fn refuses(callee: &Agent, status: u16, reason: &str) {
    callee.receive("INVITE").await.respond(status, reason).await;
    callee.receive("ACK").await;
}

/// `callee` answers alice's `call`, and alice hangs up.
async fn answers_then_alice_hangs_up(call: &mut ClientInvite, callee: &Agent) {
    let mut uas = callee.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    callee.receive("ACK").await;
    let mut bye = dialog.bye().await;
    callee.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
}

/// The failure consults `recording` kept, each the failure's origin and
/// what it was handed, after one new-call consult whose origin and request
/// each of them must be handed whole.
#[track_caller]
fn assert_each_failure_handed_the_callers_invite(
    recording: &Recording,
    alice: std::net::SocketAddr,
    origins: &[&str],
) {
    let consults = recording.consults.lock().unwrap().clone();
    let Some((Consult::New(new_origin, new_request), failures)) = consults.split_first() else {
        panic!("the new-call consult first: {consults:?}")
    };
    assert_eq!(new_origin.source, Some(alice), "the new-call consult is handed alice's socket");
    let (name, value) = CALLER_HEADER;
    assert_eq!(new_request.sip_header(name), Some(value), "alice's header");
    let seen: Vec<&str> = failures
        .iter()
        .map(|consult| match consult {
            Consult::Failure(_, origin) => origin.as_str(),
            Consult::New(..) => "a second new-call consult",
        })
        .collect();
    assert_eq!(seen, origins, "the failure consults, in order");
    for consult in failures {
        let Consult::Failure(handed, origin) = consult else { continue };
        let Some((origin_handed, invite)) = handed else {
            panic!("the {origin} failure consult was handed no INVITE")
        };
        assert_eq!(origin_handed, new_origin, "the {origin} consult's origin");
        assert_eq!(invite.ruri, new_request.ruri, "the {origin} consult's Request-URI");
        assert_eq!(invite.sip_header(name), Some(value), "the {origin} consult's {name}");
        assert_eq!(
            serde_json::to_value(invite).unwrap(),
            serde_json::to_value(new_request).unwrap(),
            "the {origin} consult is handed the INVITE the new-call consult read, whole"
        );
    }
}

/// bob refuses 503 and carol 486; dave answers. Both failure consults are
/// handed alice's INVITE, through the engine the harness's own limiter
/// wraps.
#[tokio::test(start_paused = true)]
async fn each_consult_of_a_chain_of_peer_failures_is_handed_the_callers_invite() {
    let (s, recording) = scene(
        "failure-consult-invite-peers",
        |bob| route(bob, Some("first"), false),
        |req| match req.callback_context.as_deref() {
            Some("first") => CallTreatment::Route(route(CAROL_PORT, Some("second"), false)),
            _ => CallTreatment::Route(route(DAVE_PORT, None, false)),
        },
        false,
    )
    .await;
    let carol = s.h.agent("carol", &format!("127.0.0.1:{CAROL_PORT}")).await;
    let dave = s.h.agent("dave", &format!("127.0.0.1:{DAVE_PORT}")).await;

    let mut call = invite(&s).await;
    refuses(&s.bob, 503, "Service Unavailable").await;
    refuses(&carol, 486, "Busy Here").await;
    answers_then_alice_hangs_up(&mut call, &dave).await;

    let alice = s.alice.addr();
    let _report = s.finish().await;
    assert_each_failure_handed_the_callers_invite(&recording, alice, &["external", "external"]);
}

/// The limiter refuses the route to bob before it dials; the consult that
/// refusal raises routes to carol, who answers. It is handed alice's INVITE.
#[tokio::test(start_paused = true)]
async fn the_consult_of_a_limiter_refused_initial_route_is_handed_the_callers_invite() {
    let (s, recording) = scene(
        "failure-consult-invite-limiter-initial",
        |bob| route(bob, Some("first"), true),
        |_| CallTreatment::Route(route(CAROL_PORT, None, false)),
        true,
    )
    .await;
    let carol = s.h.agent("carol", &format!("127.0.0.1:{CAROL_PORT}")).await;

    let mut call = invite(&s).await;
    answers_then_alice_hangs_up(&mut call, &carol).await;

    let alice = s.alice.addr();
    let _report = s.finish().await;
    assert_each_failure_handed_the_callers_invite(&recording, alice, &["call_limiter"]);
}

/// bob refuses 503; the failover route to carol is refused by the limiter
/// before it dials, and the re-consult routes to dave, who answers. Both
/// consults are handed alice's INVITE.
#[tokio::test(start_paused = true)]
async fn the_re_consult_of_a_limiter_refused_failover_route_is_handed_the_callers_invite() {
    let (s, recording) = scene(
        "failure-consult-invite-limiter-failover",
        |bob| route(bob, Some("first"), false),
        |req| match req.failure.origin.as_str() {
            "call_limiter" => CallTreatment::Route(route(DAVE_PORT, None, false)),
            _ => CallTreatment::Route(route(CAROL_PORT, Some("second"), true)),
        },
        true,
    )
    .await;
    let dave = s.h.agent("dave", &format!("127.0.0.1:{DAVE_PORT}")).await;

    let mut call = invite(&s).await;
    refuses(&s.bob, 503, "Service Unavailable").await;
    answers_then_alice_hangs_up(&mut call, &dave).await;

    let alice = s.alice.addr();
    let _report = s.finish().await;
    assert_each_failure_handed_the_callers_invite(&recording, alice, &["external", "call_limiter"]);
}
