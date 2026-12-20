//! The Subscription-State a REFER's implicit subscription states toward the
//! referrer (RFC 3515 §2.4.4, RFC 6665 §4.2.2).
//!
//! - The first NOTIFY states `active` with the `expires` the stack arms for the
//!   subscription, whatever that duration is configured to.
//! - A target that never answers ends the subscription `terminated` with
//!   `reason=noresource` (RFC 3515 §2.4.7) and a `408` sipfrag.

use std::time::Duration;

use b2bua_harness::{settle_until, B2buaSut};
use scenario_harness::agent::{Dialog, ServerTxn};
use scenario_harness::{Agent, Harness};
use sip_message::generators::InDialogMethod;
use sip_message::header::{Event, ParamValue, SubscriptionState};

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";

/// A subscription duration other than the configuration's default.
const EXPIRY_SEC: i64 = 135;

/// The transfer target's ring deadline.
const RING_MS: u64 = 5_000;

/// The received refer NOTIFY's Subscription-State: its state token and its
/// `expires` and `reason` parameters.
fn subscription_state(txn: &ServerTxn) -> (String, Option<String>, Option<String>) {
    let req = txn.request();
    assert_eq!(req.method(), "NOTIFY", "expected a NOTIFY");
    let event = req.header::<Event>().expect("NOTIFY carries an Event").expect("readable Event");
    assert!(event.is("refer"), "NOTIFY Event: refer, got {:?}", event.token());
    let state = req
        .header::<SubscriptionState>()
        .expect("NOTIFY carries a Subscription-State")
        .expect("readable Subscription-State");
    let param = |name| state.param(name).and_then(ParamValue::as_str).map(str::to_string);
    (state.token().to_ascii_lowercase(), param("expires"), param("reason"))
}

/// Alice calls bob through `b2bua` and both confirm the dialog.
async fn confirmed_call(alice: &Agent, bob: &Agent, b2bua: &B2buaSut) -> (Dialog, Dialog) {
    let mut call = alice.invite(bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut bob_uas = bob.receive("INVITE").await;
    bob_uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let alice_dialog = call.ack().await;
    bob.receive("ACK").await;
    (alice_dialog, bob_uas.dialog())
}

/// The first NOTIFY of the implicit subscription states the duration the stack
/// armed, here a configured one other than the default.
#[tokio::test(start_paused = true)]
async fn the_first_notify_states_the_armed_subscription_duration() {
    let h = Harness::new("refer-first-notify-expires");
    let alice = h.agent_auto("alice").await;
    let bob = h.agent_auto("bob").await;
    let b2bua = B2buaSut::route_all_with_refer("127.0.0.1", bob.addr().port())
        .tune(|c| c.refer_subscription_expiry_sec = EXPIRY_SEC)
        .start(&h, "b2bua", &h.next_addr().to_string())
        .await;
    let (mut alice_dialog, mut bob_dialog) = confirmed_call(&alice, &bob, &b2bua).await;

    let mut refer = bob_dialog
        .send_request(InDialogMethod::Refer)
        .with_header("Refer-To", "<sip:charlie@example.com>")
        .with_header("X-Api-Call", r#"{"refer_key":"refer-reject-403"}"#)
        .send()
        .await;
    refer.expect(202).await;

    let mut first = bob.receive("NOTIFY").await;
    assert_eq!(
        subscription_state(&first),
        ("active".to_string(), Some(EXPIRY_SEC.to_string()), None),
        "the first NOTIFY states the armed duration"
    );
    first.respond(200, "OK").await;
    bob.receive("NOTIFY").await.respond(200, "OK").await;

    let mut alice_bye = alice_dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    alice_bye.expect(200).await;

    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
}

/// The transfer target rings past its deadline: the referrer's subscription
/// ends `terminated;reason=noresource` with a `408` sipfrag.
#[tokio::test(start_paused = true)]
async fn a_target_that_never_answers_ends_the_subscription_noresource() {
    let h = Harness::new("refer-no-answer-noresource");
    let alice = h.agent_auto("alice").await;
    let bob = h.agent_auto("bob").await;
    let charlie = h.agent_auto("charlie").await.transfer_target();
    let b2bua = B2buaSut::route_all_with_refer("127.0.0.1", bob.addr().port())
        .start(&h, "b2bua", &h.next_addr().to_string())
        .await;
    let (mut alice_dialog, mut bob_dialog) = confirmed_call(&alice, &bob, &b2bua).await;

    let allow = format!(
        r#"{{"refer_key":"refer-allow-c","destination":{{"host":"127.0.0.1","port":{}}},"no_answer_ms":{RING_MS}}}"#,
        charlie.addr().port()
    );
    let mut refer = bob_dialog
        .send_request(InDialogMethod::Refer)
        .with_header("Refer-To", &format!("<sip:charlie@{}>", charlie.addr()))
        .with_header("X-Api-Call", &allow)
        .send()
        .await;
    refer.expect(202).await;
    bob.receive("NOTIFY").await.respond(200, "OK").await;

    let mut charlie_uas = charlie.receive("INVITE").await;
    charlie_uas.respond(180, "Ringing").await;
    h.advance(Duration::from_millis(RING_MS + 1_000)).await;

    let mut last = bob.receive("NOTIFY").await;
    assert_eq!(
        subscription_state(&last),
        ("terminated".to_string(), None, Some("noresource".to_string())),
        "a target that never answered ends the subscription noresource"
    );
    let body = String::from_utf8_lossy(last.request().body()).into_owned();
    assert!(body.starts_with("SIP/2.0 408 "), "the sipfrag states the 408, got {body:?}");
    last.respond(200, "OK").await;

    charlie.receive("CANCEL").await.respond(200, "OK").await;
    charlie_uas.respond(487, "Request Terminated").await;
    charlie.receive("ACK").await;

    let mut alice_bye = alice_dialog.bye().await;
    bob.receive_tolerating("BYE", &["NOTIFY"]).await.respond(200, "OK").await;
    alice_bye.expect(200).await;

    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
}
