//! An undecided call the arming pass has to end while its backup's catch-up is
//! unanswered (ADR-0045 item 12): its ending waits on a turn of its own, the
//! router loop serves meanwhile and reads the backup's answer, which ends the
//! wait before the catch-up's bound.

use std::sync::atomic::Ordering;
use std::time::Duration;

use tokio::time::Instant;

use super::deferred_copy_tests::{cancel, Scene};
use crate::repl::ThawBounds;
use crate::router::ReplCommand;

pub(super) const OPTIONS: &str = "OPTIONS sip:127.0.0.2:5080 SIP/2.0\r\n\
     Via: SIP/2.0/UDP 10.0.0.9:5060;branch=z9hG4bK-probe\r\n\
     Max-Forwards: 70\r\n\
     From: <sip:probe@example.com>;tag=probe\r\n\
     To: <sip:127.0.0.2>\r\n\
     Call-ID: probe@10.0.0.9\r\n\
     CSeq: 1 OPTIONS\r\n\
     Content-Length: 0\r\n\r\n";

/// A node whose store holds the record of a call its caller CANCELed, its
/// primary dead before it ended the call, and whose backup `w1` owes it the
/// catch-up `asked`.
struct Thawed {
    s: Scene,
    asked: u64,
    bound: Instant,
}

impl Thawed {
    /// The endpoint reads not ready when `closed`.
    async fn new(closed: bool) -> Self {
        let mut s = match closed {
            true => Scene::probed_closed(Default::default()).await,
            false => Scene::probed(Default::default()).await,
        };
        s.call.setup_cancelled = true;
        s.record_arrives().await;
        let fence = s.n.core.router_ctx().thaw.clone().expect("a replicating node");
        let asked = fence.stream_opening("w1");
        let bound = Instant::now() + ThawBounds::default().catch_up;
        s.reclaim().await;
        assert!(fence.holds(&s.call.call_ref), "its backup's catch-up holds the call");
        Self { s, asked, bound }
    }

    fn armed(&self) -> bool {
        let state = &self.s.n.core.router_ctx().state;
        let r = &self.s.call.call_ref;
        state.contains(r) && !state.is_parked(r)
    }

    /// The backup answers before the catch-up's bound, and the call ends at
    /// once under her cancel.
    async fn ends_as_the_backup_answers(&self) {
        let s = &self.s;
        assert!(s.n.cdr.snapshot().is_empty(), "the ending waits for the backup");
        let sender = s.n.core.fail_back_sender().expect("a wired node");
        sender.send(ReplCommand::CaughtUp { peer: "w1".into(), asked: self.asked }).unwrap();
        sip_clock::testkit::settle().await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(Instant::now() < self.bound, "the answer ends the wait, not its bound");
        assert!(!s.n.core.router_ctx().state.contains(&s.call.call_ref), "the call ended");
        assert_eq!(s.asked.load(Ordering::SeqCst), 0, "no decision is asked");
        s.cancel_cdr();
    }

    /// One CDR, and nothing of the call is left.
    async fn nothing_left(&self) {
        self.s.no_new_call(1).await;
        let ctx = self.s.n.core.router_ctx();
        assert!(!ctx.dispatcher.has_queue(&self.s.call.call_ref), "no queue is left behind");
    }
}

/// The loop answers a probe while the ending waits. A repeat of her CANCEL
/// after it ends nothing twice.
#[tokio::test(start_paused = true)]
async fn a_cancelled_call_armed_behind_a_catch_up_ends_without_holding_the_loop() {
    let t = Thawed::new(false).await;
    assert!(t.armed(), "the call is armed");
    t.s.send(OPTIONS.as_bytes()).await;
    let answers = t.s.finals().await;
    assert_eq!(answers.len(), 1, "the loop answers meanwhile: {answers:?}");
    assert!(answers[0].contains("CSeq: 1 OPTIONS"), "{answers:?}");
    t.ends_as_the_backup_answers().await;
    t.s.send(&cancel()).await;
    t.nothing_left().await;
}

/// Her CANCEL, repeated while the call is parked, waits ahead of the ending:
/// the call ends once.
#[tokio::test(start_paused = true)]
async fn a_cancel_ahead_of_the_ending_ends_the_call_once() {
    let t = Thawed::new(true).await;
    t.s.send(&cancel()).await;
    let _ = t.s.finals().await;
    assert!(!t.armed(), "the call is parked");
    t.s.open();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(t.armed(), "the call is armed behind her CANCEL");
    t.ends_as_the_backup_answers().await;
    let finals = t.s.finals().await;
    assert!(finals.iter().all(|f| !f.starts_with("SIP/2.0 503")), "no 503: {finals:?}");
    t.nothing_left().await;
}
