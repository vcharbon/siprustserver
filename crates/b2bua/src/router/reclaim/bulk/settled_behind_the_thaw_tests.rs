//! An undecided call the arming pass has to end while its backup's catch-up is
//! unanswered (ADR-0045 item 12): its ending waits on a turn of its own, the
//! router loop serves meanwhile and reads the backup's answer, which ends the
//! wait before the catch-up's bound.

use std::sync::atomic::Ordering;

use tokio::time::Instant;

use super::deferred_copy_tests::{cancel, Scene};
use crate::repl::ThawBounds;
use crate::router::ReplCommand;

const OPTIONS: &str = "OPTIONS sip:127.0.0.2:5080 SIP/2.0\r\n\
     Via: SIP/2.0/UDP 10.0.0.9:5060;branch=z9hG4bK-probe\r\n\
     Max-Forwards: 70\r\n\
     From: <sip:probe@example.com>;tag=probe\r\n\
     To: <sip:127.0.0.2>\r\n\
     Call-ID: probe@10.0.0.9\r\n\
     CSeq: 1 OPTIONS\r\n\
     Content-Length: 0\r\n\r\n";

/// The caller CANCELed the setup, and its primary died before it ended the
/// call. A repeat of her CANCEL behind the wait ends nothing twice.
#[tokio::test(start_paused = true)]
async fn a_cancelled_call_armed_behind_a_catch_up_ends_without_holding_the_loop() {
    let mut s = Scene::probed(Default::default()).await;
    s.call.setup_cancelled = true;
    s.record_arrives().await;
    let ctx = s.n.core.router_ctx().clone();
    let fence = ctx.thaw.clone().expect("a replicating node");
    let r = s.call.call_ref.clone();
    let asked = fence.stream_opening("w1");
    let bound = Instant::now() + ThawBounds::default().catch_up;

    s.reclaim().await;
    assert!(ctx.state.contains(&r) && !ctx.state.is_parked(&r), "the call is armed");
    assert!(fence.holds(&r), "its backup's catch-up holds it");
    s.send(OPTIONS.as_bytes()).await;
    let answers = s.finals().await;
    assert_eq!(answers.len(), 1, "the loop answers meanwhile: {answers:?}");
    assert!(answers[0].contains("CSeq: 1 OPTIONS"), "{answers:?}");
    s.send(&cancel()).await;
    assert!(s.n.cdr.snapshot().is_empty(), "the ending waits for the backup");

    let sender = s.n.core.fail_back_sender().expect("a wired node");
    sender.send(ReplCommand::CaughtUp { peer: "w1".into(), asked }).unwrap();
    sip_clock::testkit::settle().await;
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(Instant::now() < bound, "the backup's answer ends the wait, not its bound");
    assert!(!ctx.state.contains(&r), "the call ended");
    assert_eq!(s.asked.load(Ordering::SeqCst), 0, "no decision is asked");
    s.cancel_cdr();
    s.no_new_call(1).await;
    assert!(!ctx.dispatcher.has_queue(&r), "no queue is left behind");
}
