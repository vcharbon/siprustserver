//! A blind transfer that fails before its target C answered, the referrer B's
//! leg released meanwhile by a service. The transferee A has no peer left, so
//! the failed transfer ends the call: C's INVITE is CANCELled where it rang
//! (RFC 3261 §9.1) and A is BYEd. A is never left up alone.
//!
//! ```text
//!   C rings and never answers    the transfer's overall timeout
//!   C sends nothing at all       the first-response deadline of C's INVITE
//!   C refuses                    its final
//!   the consult refuses          its answer
//!   the consult names no target  its answer, a URI no reader accepts
//!   the consult stays open       the subscription's expiry
//! ```

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use b2bua::decision::{
    CallDecisionEngine, CallDecisionError, CallFailureRequest, CallFailureResponse,
    CallReferRequest, CallReferResponse, CallReleaseRequest, CallReleaseResponse, NewCallRequest,
    NewCallResponse, ScriptedDecisionEngine,
};
use b2bua_harness::{settle_until, B2buaSut};
use scenario_harness::{Agent, Dialog, Harness};
use sip_message::generators::InDialogMethod;

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\n";

/// The transfer's overall timeout, short of the subscription's expiry (60 s).
const OVERALL: Duration = Duration::from_secs(10);
/// When the stack gives up on an INVITE that draws no response at all.
const FIRST_RESPONSE: Duration = Duration::from_secs(5);
/// Past every hop of what a deadline sends, short of its first repeat at T1.
const SETTLED: Duration = Duration::from_millis(100);
/// How late the consult answers where B leaves first.
const CONSULTED: Duration = Duration::from_secs(1);
/// The subscription's expiry where the consult stays open, short of the
/// decision deadline.
const EXPIRY: Duration = Duration::from_secs(2);

/// Routes with the REFER feature on; each `/call/refer` consult answers what
/// the REFER's `X-Api-Call` asks for, this much late.
struct LateRefer(ScriptedDecisionEngine, Duration);

#[async_trait]
impl CallDecisionEngine for LateRefer {
    async fn new_call(&self, req: NewCallRequest) -> Result<NewCallResponse, CallDecisionError> {
        self.0.new_call(req).await
    }
    async fn call_failure(
        &self,
        req: CallFailureRequest,
    ) -> Result<CallFailureResponse, CallDecisionError> {
        self.0.call_failure(req).await
    }
    async fn call_refer(
        &self,
        req: CallReferRequest,
    ) -> Result<CallReferResponse, CallDecisionError> {
        tokio::time::sleep(self.1).await;
        self.0.call_refer(req).await
    }
    async fn call_release(
        &self,
        req: CallReleaseRequest,
    ) -> Result<CallReleaseResponse, CallDecisionError> {
        self.0.call_release(req).await
    }
}

/// What B's REFER asks of the consult, and when it answers.
struct Asked {
    /// The `refer_key` of the `X-Api-Call` line, and its members beside C's
    /// destination.
    key: &'static str,
    late: Duration,
    /// The transfer's overall timeout.
    overall: Duration,
    /// The subscription's expiry.
    expiry: Duration,
}

impl Asked {
    /// C is dialled at once.
    fn allowed(overall: Duration) -> Asked {
        let expiry = Duration::from_secs(60);
        Asked { key: r#""refer-allow-c""#, late: Duration::ZERO, overall, expiry }
    }

    /// The consult answers `key` once B is gone.
    fn answered_late(key: &'static str) -> Asked {
        Asked { key, late: CONSULTED, ..Asked::allowed(Duration::from_secs(120)) }
    }
}

/// A service that, on the caller's MESSAGE, releases the callee's leg and
/// keeps the caller's.
mod releasing {
    use b2bua::rules::{
        Match, RuleAction, RuleCall, RuleContext, RuleDefinition, RuleHandleResult, ServiceDef,
        ServiceSeed, SERVICE_LAYER,
    };
    use call::Direction;

    fn release(ctx: &RuleContext) -> Option<RuleHandleResult> {
        let callee = ctx.call.active_peer()?.leg_b.clone();
        Some(RuleHandleResult::new(vec![
            RuleAction::Respond {
                status: 200,
                reason: "OK".into(),
                body: vec![],
                content_type: None,
            },
            RuleAction::DestroyLeg { leg_id: callee, headers: vec![] },
        ]))
    }

    fn rules() -> Vec<RuleDefinition> {
        vec![RuleDefinition {
            id: "release-the-callee",
            layer: SERVICE_LAYER,
            overrides: &[],
            matcher: Match::request().method("MESSAGE").direction(Direction::FromA),
            handle: release,
            machine: None,
            active_states: &[],
            transitions: &[],
            effects: &[],
            teardown: false,
        }]
    }

    fn init(_call: &RuleCall) -> Option<ServiceSeed> {
        None
    }

    pub fn service() -> ServiceDef {
        ServiceDef { id: "releasing", init, rules }
    }
}

/// The parties once the consult is asked, or C dialled, and B's leg released.
struct Released {
    h: Harness,
    b2bua: B2buaSut,
    alice: Agent,
    charlie: Agent,
    _alice_dialog: Dialog,
    call_ref: String,
}

impl Released {
    /// A calls B, B REFERs A to C as `asked` says, and the service releases B.
    async fn until_the_referrer_is_gone(name: &str, asked: Asked) -> Released {
        let h = Harness::with_transit_delay(name, 1);
        let alice = h.agent_auto("alice").await;
        let bob = h.agent_auto("bob").await;
        let charlie = h.agent_auto("charlie").await.transfer_target();
        let b = bob.addr();
        let routes = ScriptedDecisionEngine::route_all_with_refer(&b.ip().to_string(), b.port());
        let (overall, expiry) = (asked.overall, asked.expiry);
        let b2bua = B2buaSut::builder(Arc::new(LateRefer(routes, asked.late)))
            .services(vec![releasing::service()])
            .tune(move |c| {
                c.keepalive_interval_sec = 3_600;
                c.refer_overall_safety_sec = overall.as_secs() as i64;
                c.refer_subscription_expiry_sec = expiry.as_secs() as i64;
            })
            .start(&h, "b2bua", &h.next_addr().to_string())
            .await;

        let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
        let mut uas = bob.receive("INVITE").await;
        uas.respond(200, "OK").with_sdp(ANSWER).await;
        call.expect(200).await;
        let mut alice_dialog = call.ack().await;
        bob.receive("ACK").await;
        let mut bob_dialog = uas.dialog();
        let call_ref = call::derive_call_ref("w0", &call.call_id(), alice_dialog.local_tag());

        let c = charlie.addr();
        let x_api_call = format!(
            r#"{{"refer_key":{},"destination":{{"host":"{}","port":{}}}}}"#,
            asked.key,
            c.ip(),
            c.port()
        );
        let mut refer = bob_dialog
            .send_request(InDialogMethod::Refer)
            .with_header("Refer-To", &format!("<sip:charlie@{c}>"))
            .with_header("X-Api-Call", &x_api_call)
            .send()
            .await;
        refer.expect(202).await;
        bob.receive("NOTIFY").await.respond(200, "OK").await;

        let mut message = alice_dialog.send_request(InDialogMethod::Message).send().await;
        message.expect(200).await;
        bob.receive("BYE").await.respond(200, "OK").await;
        Released { h, b2bua, alice, charlie, _alice_dialog: alice_dialog, call_ref }
    }

    /// The transfer failed: A is BYEd and the call is over.
    async fn the_call_ends(self) {
        let bye = self.alice.try_receive_tolerating("BYE", &[]).await;
        let left = self.b2bua.live_call(&self.call_ref).map(|c| c.state);
        let mut bye = bye.unwrap_or_else(|| panic!("A is left up with no peer, the call {left:?}"));
        bye.respond(200, "OK").await;
        settle_until(|| self.b2bua.is_reaped()).await;
        self.b2bua.assert_fully_reaped();
        let _ = self.h.finish().await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_target_ringing_past_the_overall_timeout_ends_the_call_of_a_transferee_with_no_peer() {
    let name = "refer-overall-timeout-referrer-gone";
    let t = Released::until_the_referrer_is_gone(name, Asked::allowed(OVERALL)).await;
    let mut ringing = t.charlie.receive("INVITE").await;
    ringing.respond(180, "Ringing").await;
    t.h.advance(OVERALL + SETTLED).await;
    t.charlie.receive("CANCEL").await.respond(200, "OK").await;
    ringing.respond(487, "Request Terminated").await;
    t.charlie.receive("ACK").await;
    t.the_call_ends().await;
}

#[tokio::test(start_paused = true)]
async fn a_silent_target_ends_the_call_of_a_transferee_with_no_peer() {
    let name = "refer-target-silent-referrer-gone";
    let asked = Asked::allowed(Duration::from_secs(120));
    let t = Released::until_the_referrer_is_gone(name, asked).await;
    t.charlie.receive("INVITE").await;
    t.h.advance(FIRST_RESPONSE + SETTLED).await;
    t.charlie.drain().await;
    t.the_call_ends().await;
}

#[tokio::test(start_paused = true)]
async fn a_refusing_target_ends_the_call_of_a_transferee_with_no_peer() {
    let name = "refer-target-refuses-referrer-gone";
    let asked = Asked::allowed(Duration::from_secs(120));
    let t = Released::until_the_referrer_is_gone(name, asked).await;
    t.charlie.receive("INVITE").await.respond(486, "Busy Here").await;
    t.charlie.receive("ACK").await;
    t.h.advance(SETTLED).await;
    t.the_call_ends().await;
}

#[tokio::test(start_paused = true)]
async fn a_refused_consult_ends_the_call_of_a_transferee_with_no_peer() {
    let name = "refer-consult-refuses-referrer-gone";
    let asked = Asked::answered_late(r#""refer-reject-403""#);
    let t = Released::until_the_referrer_is_gone(name, asked).await;
    t.h.advance(CONSULTED + SETTLED).await;
    t.the_call_ends().await;
}

#[tokio::test(start_paused = true)]
async fn an_unreadable_target_ends_the_call_of_a_transferee_with_no_peer() {
    let name = "refer-target-unreadable-referrer-gone";
    let asked = Asked::answered_late(r#""refer-allow-c","new_refer_to":"not a uri""#);
    let t = Released::until_the_referrer_is_gone(name, asked).await;
    t.h.advance(CONSULTED + SETTLED).await;
    t.the_call_ends().await;
}

#[tokio::test(start_paused = true)]
async fn an_open_consult_ends_the_call_of_a_transferee_with_no_peer_at_the_expiry() {
    let name = "refer-consult-open-referrer-gone";
    let asked = Asked { expiry: EXPIRY, ..Asked::answered_late(r#""refer-http-timeout""#) };
    let t = Released::until_the_referrer_is_gone(name, asked).await;
    t.h.advance(EXPIRY + SETTLED).await;
    t.the_call_ends().await;
}
