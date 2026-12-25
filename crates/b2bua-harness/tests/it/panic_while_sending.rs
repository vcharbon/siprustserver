//! A panic in what a turn does past its rules: a message it sends, its CDR
//! (ADR-0020 X6). The rest of the turn leaves all the same, the call ends with
//! its CDR, and everything it holds is released.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use b2bua::cdr::{CdrRecord, CdrWriter};
use b2bua::turn_probe::{Hold, TurnMark, TurnProbe};
use b2bua::TurnProbes;
use b2bua_harness::{settle_until, B2buaScene, B2buaSut};
use scenario_harness::callflow::OFFER_SDP;

/// Panics once armed, on the next message a turn sends.
#[derive(Default)]
struct NextSendPanics(AtomicBool);

impl TurnProbe for NextSendPanics {
    fn reached(&self, _: &TurnMark<'_>) -> Option<Hold> {
        None
    }

    fn send_step(&self, _node: &str, _call_ref: &str) -> Option<Hold> {
        assert!(!self.0.swap(false, Ordering::SeqCst), "probe: panic on a send");
        None
    }
}

/// alice hangs up, and the 200 to her BYE panics as it leaves: bob is sent his
/// BYE all the same, and the call ends released with one CDR. alice's repeat
/// of her BYE names no call any more.
#[tokio::test(start_paused = true)]
async fn the_messages_behind_a_panicked_one_leave() {
    let probe = Arc::new(NextSendPanics::default());
    let probes = TurnProbes::new(probe.clone());
    let s = B2buaScene::with_b2bua("panic-on-a-send", |bob_port| {
        B2buaSut::route_all_to("127.0.0.1", bob_port).turn_probe(probes)
    })
    .await;
    s.b2bua.expect_handler_panics();
    let mut dialog = s.establish().await;
    probe.0.store(true, Ordering::SeqCst);
    let mut bye = dialog.bye().await;
    s.bob.receive("BYE").await.respond(200, "OK").await;
    settle_until(|| s.b2bua.is_reaped()).await;
    s.h.advance(Duration::from_millis(500)).await;
    assert!(s.alice.repeat_unanswered_requests().await, "alice's BYE went unanswered");
    bye.expect(481).await;
    assert_eq!(s.b2bua.cdr_records().len(), 1, "one CDR");
    assert_eq!(s.b2bua.metrics().handler_panics_total(), 1, "the panic is counted once");
    s.b2bua.assert_fully_reaped();
    let _ = s.finish().await;
}

/// Hands each record to `inner`, once its first write panicked.
struct FirstWritePanics {
    inner: Arc<dyn CdrWriter>,
    panicked: AtomicBool,
}

#[async_trait]
impl CdrWriter for FirstWritePanics {
    async fn write(&self, call: &call::Call, terminated_at: i64) {
        assert!(self.panicked.swap(true, Ordering::SeqCst), "probe: panic on a CDR write");
        self.inner.write(call, terminated_at).await;
    }
    async fn read_all(&self) -> Vec<CdrRecord> {
        self.inner.read_all().await
    }
    async fn close(&self, deadline: tokio::time::Instant) {
        self.inner.close(deadline).await;
    }
}

/// A scene whose worker's first CDR write panics.
async fn first_cdr_write_panics(name: &str) -> B2buaScene {
    let s = B2buaScene::with_b2bua(name, |bob_port| {
        B2buaSut::route_all_to("127.0.0.1", bob_port).cdr_behind(Box::new(|inner| {
            Arc::new(FirstWritePanics { inner, panicked: AtomicBool::new(false) })
        }))
    })
    .await;
    s.b2bua.expect_handler_panics();
    s
}

/// One write panicked, and the call left its CDR and nothing held.
async fn assert_one_cdr_and_released(s: &B2buaScene) {
    settle_until(|| s.b2bua.is_reaped()).await;
    assert_eq!(s.b2bua.metrics().handler_panics_total(), 1, "one CDR write panicked");
    assert_eq!(s.b2bua.cdr_records().len(), 1, "the call's CDR is written");
    s.b2bua.assert_fully_reaped();
}

/// The turn on bob's answer to the BYE ends the call, and its CDR write
/// panics: the CDR is written by what ends the call after it.
#[tokio::test(start_paused = true)]
async fn a_cdr_write_that_panics_once_loses_no_cdr() {
    let s = first_cdr_write_panics("panic-on-the-cdr").await;
    let mut dialog = s.establish().await;
    s.hangup(&mut dialog).await;
    assert_one_cdr_and_released(&s).await;
    let _ = s.finish().await;
}

/// The same on the turn that ends the call with bob's refusal, whose final
/// alice is owed: she is sent a final.
#[tokio::test(start_paused = true)]
async fn a_cdr_write_that_panics_ahead_of_a_final_loses_neither() {
    let s = first_cdr_write_panics("panic-on-the-cdr-ahead-of-the-final").await;
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER_SDP).through(s.b2bua.addr).send().await;
    s.bob.receive("INVITE").await.respond(486, "Busy Here").await;
    call.try_expect_final(503).await.expect("alice is answered");
    assert_one_cdr_and_released(&s).await;
    let _ = s.finish().await;
}
