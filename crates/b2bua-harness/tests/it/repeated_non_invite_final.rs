//! A callee whose answer is slow on the wire answers a request twice: the
//! B2BUA sends the request again on Timer E, and the callee's server
//! transaction answers the copy too (RFC 3261 §17.2.2). The B2BUA's client
//! transaction takes the first final and absorbs the second (§17.1.2.2), so
//! the second costs the call no turn and no message, and opens no turn for a
//! call that is over.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use b2bua_harness::{B2buaScene, B2buaSut, BOB_PORT};
use scenario_harness::{Harness, SIMULATED_TRANSIT_DELAY_MS};
use sip_message::generators::InDialogMethod;
use sip_message::sniff;
use sip_net_testkit::SendDelay;

/// How long the wire holds the first final: past the B2BUA's copy at T1.
const FIRST_FINAL_HELD: Duration = Duration::from_millis(700);
/// Past the arrival of the held final.
const LANDED: Duration = Duration::from_secs(1);

/// A scene whose fabric holds bob's first 200 to `method`.
async fn slow_first_answer(name: &str, method: &'static str) -> B2buaScene {
    let held = AtomicBool::new(false);
    let delay: SendDelay = Arc::new(move |src: SocketAddr, _, raw: &[u8]| {
        let answer = src.port() == BOB_PORT
            && sniff::resp_status(raw) == Some(200)
            && sniff::cseq_method_token(raw).as_deref() == Some(method);
        (answer && !held.swap(true, Ordering::SeqCst)).then_some(FIRST_FINAL_HELD)
    });
    let h = Harness::with_transit_delay_and_send_delay(name, SIMULATED_TRANSIT_DELAY_MS, delay);
    let route = |bob_port| {
        B2buaSut::route_all_to("127.0.0.1", bob_port).tune(|c| c.keepalive_interval_sec = 3_600)
    };
    B2buaScene::on_harness(h, route).await
}

/// The first final lands.
async fn the_first_answer_lands(s: &B2buaScene) {
    s.h.advance(LANDED).await;
}

/// Bob answers the copy of his request, and that answer lands.
async fn the_second_answer_lands(s: &B2buaScene) {
    s.bob.drain_tu().await;
    s.h.advance(LANDED).await;
}

/// How many 200s to `method` went from `from` to `to`.
fn answers(s: &B2buaScene, from: SocketAddr, to: SocketAddr, method: &str) -> usize {
    let is_one = |raw: &[u8]| {
        sniff::resp_status(raw) == Some(200)
            && sniff::cseq_method_token(raw).as_deref() == Some(method)
    };
    s.h.wire_entries().iter().filter(|e| e.from == from && e.to == to && is_one(&e.raw)).count()
}

/// The call counts one message for bob's two 200s to one INFO, and the caller
/// gets one.
#[tokio::test(start_paused = true)]
async fn a_repeated_final_costs_a_live_call_nothing() {
    b2bua_harness::one_worker("the transaction that absorbs the second final is the process's");
    let s = slow_first_answer("repeated-final-live", "INFO").await;
    let mut dialog = s.establish().await;
    let call_ref = call::derive_call_ref("w0", dialog.call_id(), dialog.local_tag());
    let counted = || {
        let call = s.b2bua.live_call(&call_ref).expect("the call is live");
        (call.message_count.expect("counted"), call.event_count.expect("counted"))
    };
    let before = counted();

    let mut info = dialog.request(InDialogMethod::Info, None).await;
    s.bob.receive("INFO").await.respond(200, "OK").await;
    info.expect(200).await;
    the_first_answer_lands(&s).await;
    the_second_answer_lands(&s).await;

    let (bob, b2bua, alice) = (s.bob.addr(), s.b2bua.addr, s.alice.addr());
    assert_eq!(answers(&s, bob, b2bua, "INFO"), 2, "bob answered both copies");
    assert_eq!(answers(&s, b2bua, alice, "INFO"), 1, "alice sent one INFO");
    assert_eq!(counted(), (before.0 + 2, before.1 + 2), "the INFO and one final");

    s.hangup(&mut dialog).await;
    s.finish().await;
}

/// Bob's second 200 to the BYE lands after the call is gone: it opens no turn
/// and is no unroutable message.
#[tokio::test(start_paused = true)]
async fn a_repeated_final_past_the_call_opens_no_turn() {
    let s = slow_first_answer("repeated-final-ended", "BYE").await;
    let mut dialog = s.establish().await;

    s.hangup(&mut dialog).await;
    the_first_answer_lands(&s).await;
    assert_eq!(s.b2bua.active_calls(), 0, "the call is gone");
    let turns = s.b2bua.metrics().creations_total();
    the_second_answer_lands(&s).await;

    assert_eq!(answers(&s, s.bob.addr(), s.b2bua.addr, "BYE"), 2, "bob answered both copies");
    assert_eq!(s.b2bua.metrics().creations_total(), turns, "no queue opened for the ended call");
    assert_eq!(s.b2bua.metrics().unroutable_dropped_total(), 0);
    s.finish().await;
}
