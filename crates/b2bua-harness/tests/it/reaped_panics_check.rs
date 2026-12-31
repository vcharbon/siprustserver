//! The reaped check covers what panicked of every worker of a run and was
//! contained: of an incarnation a restart replaced, of the worker's backup and
//! of its limiter senders, unless the test declares it.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use b2bua::metrics::LimiterTask;
use b2bua_harness::{replayed, B2buaScene, B2buaSut, ANSWER_SDP, OFFER_SDP};
use scenario_harness::{Harness, SIMULATED_TRANSIT_DELAY_MS};
use sip_net_testkit::{Fate, SendFate};

/// The first 180 sent to the caller panics the turn of the transaction layer
/// that sends it.
fn first_ringing_panics() -> SendFate {
    let sent = AtomicBool::new(false);
    Arc::new(move |_src, dst, raw| {
        let to_alice = dst.port() == b2bua_harness::ALICE_PORT;
        let panics = to_alice && raw.starts_with(b"SIP/2.0 180");
        assert!(!panics || sent.swap(true, Ordering::SeqCst), "probe: the send of a 180");
        Fate::Deliver
    })
}

/// A call whose 180 panics as it leaves for alice, then answered and hung up
/// on incarnations of the worker started since.
async fn a_call_restarted_past_a_panic(name: &str) -> B2buaScene {
    replayed("restarts");
    let h = Harness::with_transit_delay_and_send_fate(
        name,
        SIMULATED_TRANSIT_DELAY_MS,
        first_ringing_panics(),
    );
    let s =
        B2buaScene::on_harness(h, |bob_port| B2buaSut::route_all_to("127.0.0.1", bob_port)).await;
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER_SDP).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    s.h.advance(std::time::Duration::from_secs(1)).await;
    uas.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    s.bob.receive("ACK").await;
    s.hangup(&mut dialog).await;
    assert_eq!(s.b2bua.txn_metrics().turn_panics(), 0, "the live incarnation met none");
    s
}

#[tokio::test(start_paused = true)]
#[should_panic(expected = "handler defect: 1 turn(s) of the SUT panicked")]
async fn a_panic_of_an_incarnation_replaced_since_fails_the_reaped_check() {
    let s = a_call_restarted_past_a_panic("reaped-panic-replaced").await;
    let _ = s.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_declared_panic_of_a_replaced_incarnation_passes_the_reaped_check() {
    let s = a_call_restarted_past_a_panic("reaped-panic-declared").await;
    s.b2bua.expect_handler_panics();
    let _ = s.finish().await;
}

/// One call on a worker that has a backup, hung up and reaped.
async fn a_backed_call(name: &str) -> B2buaScene {
    replayed("backed");
    let s = B2buaScene::new(name).await;
    let mut dialog = s.establish().await;
    s.hangup(&mut dialog).await;
    s
}

#[tokio::test(start_paused = true)]
#[should_panic(expected = "handler defect: 1 turn(s) of the SUT panicked")]
async fn a_record_that_panics_the_backup_fails_the_reaped_check() {
    let s = a_backed_call("reaped-record-backup").await;
    s.b2bua.backup_metrics().expect("the worker has a backup").bump_repl_record_panic();
    let _ = s.finish().await;
}

#[tokio::test(start_paused = true)]
#[should_panic(expected = "handler defect: 1 turn(s) of the SUT panicked")]
async fn an_entry_that_panics_the_worker_fails_the_reaped_check() {
    let s = a_backed_call("reaped-record-worker").await;
    s.b2bua.metrics().bump_repl_record_panic();
    let _ = s.finish().await;
}

#[tokio::test(start_paused = true)]
#[should_panic(expected = "handler defect: 1 turn(s) of the SUT panicked")]
async fn a_limiter_sender_that_panics_fails_the_reaped_check() {
    let s = a_backed_call("reaped-limiter-sender").await;
    s.b2bua.metrics().limiter().count_task_restart(LimiterTask::RefreshSender);
    let _ = s.finish().await;
}
