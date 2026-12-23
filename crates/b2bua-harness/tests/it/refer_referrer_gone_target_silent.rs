//! A blind transfer whose target C gives no final answer, the referrer B's leg
//! released meanwhile by a service. The transferee A has no peer left, so the
//! failed transfer ends the call: C's INVITE is CANCELled where it rang (RFC
//! 3261 §9.1) and A is BYEd. A is never left up alone.
//!
//! ```text
//!   C rings and never answers   the transfer's overall timeout
//!   C sends nothing at all      the first-response deadline of C's INVITE
//! ```

use std::time::Duration;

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

/// The parties once C is dialled and B's leg released.
struct Released {
    h: Harness,
    b2bua: B2buaSut,
    alice: Agent,
    charlie: Agent,
    _alice_dialog: Dialog,
    call_ref: String,
}

impl Released {
    /// A calls B through a stack whose transfers last at most `overall`, B
    /// REFERs A to C, C's INVITE leaves, and the service releases B.
    async fn until_the_referrer_is_gone(name: &str, overall: Duration) -> Released {
        let h = Harness::with_transit_delay(name, 1);
        let alice = h.agent_auto("alice").await;
        let bob = h.agent_auto("bob").await;
        let charlie = h.agent_auto("charlie").await.transfer_target();
        let b2bua = B2buaSut::route_all_with_refer(&bob.addr().ip().to_string(), bob.addr().port())
            .services(vec![releasing::service()])
            .tune(move |c| {
                c.keepalive_interval_sec = 3_600;
                c.refer_overall_safety_sec = overall.as_secs() as i64;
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
            r#"{{"refer_key":"refer-allow-c","destination":{{"host":"{}","port":{}}}}}"#,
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
    let t = Released::until_the_referrer_is_gone(name, OVERALL).await;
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
    let t = Released::until_the_referrer_is_gone(name, Duration::from_secs(120)).await;
    t.charlie.receive("INVITE").await;
    t.h.advance(FIRST_RESPONSE + SETTLED).await;
    t.charlie.drain().await;
    t.the_call_ends().await;
}
