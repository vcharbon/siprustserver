//! A blind transfer whose target C gives no final answer. The transferee A and
//! the referrer B still have their session, so the transfer alone fails: B's
//! subscription ends in a NOTIFY stating 408 (RFC 3515 §2.4.5), C's INVITE is
//! CANCELled where it rang (RFC 3261 §9.1), and A and B talk on until one of
//! them hangs up.
//!
//! ```text
//!   the authorization hangs     the transfer's overall timeout
//!   C rings and never answers   the transfer's overall timeout
//!   C sends nothing at all      the first-response deadline of C's INVITE
//! ```

use std::time::Duration;

use b2bua_harness::{settle_until, B2buaSut};
use scenario_harness::{Agent, Dialog, Harness, ServerTxn};
use sip_message::generators::InDialogMethod;
use sip_message::header::SubscriptionState;

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\n";

/// The transfer's overall timeout, short of the subscription's expiry (60 s).
const OVERALL: Duration = Duration::from_secs(10);
/// When the stack gives up on an INVITE that draws no response at all.
const FIRST_RESPONSE: Duration = Duration::from_secs(5);
/// Past every hop of what a deadline sends, short of its first repeat at T1.
const SETTLED: Duration = Duration::from_millis(100);

/// The parties once B's REFER is accepted and B was told `100 Trying`.
struct Referred {
    h: Harness,
    b2bua: B2buaSut,
    bob: Agent,
    charlie: Agent,
    alice_dialog: Dialog,
    call_ref: String,
}

impl Referred {
    /// A calls B through the stack, whose transfers last at most `overall`; B
    /// REFERs A to C, the decision backend taking the REFER as `refer_key`
    /// scripts it.
    async fn until_accepted(name: &str, overall: Duration, refer_key: &str) -> Referred {
        let h = Harness::with_transit_delay(name, 1);
        let alice = h.agent_auto("alice").await;
        let bob = h.agent_auto("bob").await;
        let charlie = h.agent_auto("charlie").await.transfer_target();
        let b2bua = B2buaSut::route_all_with_refer(&bob.addr().ip().to_string(), bob.addr().port())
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
        let alice_dialog = call.ack().await;
        bob.receive("ACK").await;
        let mut bob_dialog = uas.dialog();
        let call_ref = call::derive_call_ref("w0", &call.call_id(), alice_dialog.local_tag());

        let c = charlie.addr();
        let x_api_call = format!(
            r#"{{"refer_key":"{refer_key}","destination":{{"host":"{}","port":{}}}}}"#,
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
        Referred { h, b2bua, bob, charlie, alice_dialog, call_ref }
    }

    /// The transfer failed and nothing else did: B's subscription ends
    /// stating 408, the call is up with no transfer in progress, and A's BYE
    /// reaches B.
    async fn the_session_stands(mut self) {
        let live = self.b2bua.live_call(&self.call_ref).expect("the call is live");
        assert_eq!(
            (live.state, live.transfer.is_some()),
            (call::CallModelState::Active, false),
            "the transfer ends, the call between A and B goes on",
        );
        let mut last = self.bob.receive("NOTIFY").await;
        let state = last.request().header::<SubscriptionState>();
        let state = state.expect("a Subscription-State").expect("readable Subscription-State");
        assert!(state.is("terminated"), "B's subscription ends, got {:?}", state.token());
        let sipfrag = String::from_utf8_lossy(last.request().body()).into_owned();
        assert!(sipfrag.starts_with("SIP/2.0 408"), "B hears the transfer failed: {sipfrag:?}");
        last.respond(200, "OK").await;

        let mut bye = self.alice_dialog.bye().await;
        self.bob.receive("BYE").await.respond(200, "OK").await;
        bye.expect(200).await;
        settle_until(|| self.b2bua.is_reaped()).await;
        self.b2bua.assert_fully_reaped();
        let _ = self.h.finish().await;
    }
}

/// C, CANCELled, ends the INVITE it was ringing on.
async fn the_target_is_cancelled(charlie: &Agent, ringing: &mut ServerTxn) {
    charlie.receive("CANCEL").await.respond(200, "OK").await;
    ringing.respond(487, "Request Terminated").await;
    charlie.receive("ACK").await;
}

/// The authorization never comes: the overall timeout fails the transfer
/// before C is dialled.
#[tokio::test(start_paused = true)]
async fn a_hung_authorization_fails_the_transfer_at_its_overall_timeout() {
    let name = "refer-overall-timeout-authorizing";
    let t = Referred::until_accepted(name, OVERALL, "refer-http-timeout").await;
    t.h.advance(OVERALL + SETTLED).await;
    t.the_session_stands().await;
}

/// C rings past the overall timeout: it is CANCELled and the transfer fails.
#[tokio::test(start_paused = true)]
async fn a_target_ringing_past_the_overall_timeout_is_cancelled_and_the_transfer_fails() {
    let name = "refer-overall-timeout-ringing";
    let t = Referred::until_accepted(name, OVERALL, "refer-allow-c").await;
    let mut ringing = t.charlie.receive("INVITE").await;
    ringing.respond(180, "Ringing").await;
    t.h.advance(OVERALL + SETTLED).await;
    let live = t.b2bua.live_call(&t.call_ref).map(|c| c.state);
    assert_eq!(live, Some(call::CallModelState::Active), "the call between A and B goes on");
    the_target_is_cancelled(&t.charlie, &mut ringing).await;
    t.the_session_stands().await;
}

/// C sends nothing at all: the first-response deadline of its INVITE fails the
/// transfer, long before the overall timeout.
#[tokio::test(start_paused = true)]
async fn a_silent_target_fails_the_transfer_at_the_first_response_deadline() {
    let name = "refer-target-silent";
    let t = Referred::until_accepted(name, Duration::from_secs(120), "refer-allow-c").await;
    t.charlie.receive("INVITE").await;
    t.h.advance(FIRST_RESPONSE + SETTLED).await;
    t.charlie.drain().await;
    t.the_session_stands().await;
}
