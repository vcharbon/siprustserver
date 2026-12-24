//! What a panic in a turn's sends or in its CDR write brings the call (ADR-0020
//! X6): a live call's parties are told at once by the first verdict, however
//! many of the turn's messages panicked; a call no verdict can end is released
//! by the third from its record, and none follows. What the call held is
//! released, and its identity serves the next call.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use b2bua::cdr::{CdrRecord, CdrWriter};
use b2bua::turn_probe::{Hold, TurnMark, TurnProbe};
use b2bua::TurnProbes;
use b2bua_harness::{settle_until, B2buaScene, B2buaSut};
use scenario_harness::callflow::{ANSWER_SDP, OFFER_SDP};
use scenario_harness::{ClientInvite, ServerTxn};
use sip_message::generators::InDialogMethod;
use tokio::time::Instant;

use crate::common::failover_scene::{assert_bare_503, ANSWERED_WITHIN};

/// Panics on as many of what it hears of as it holds, the messages turns send
/// and the riders apart.
#[derive(Default)]
struct Panics {
    sends: AtomicUsize,
    riders: AtomicUsize,
}

/// Panic when `left` holds one, taken from it.
fn panic_from(left: &AtomicUsize, what: &str) {
    let taken = left.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1));
    assert!(taken.is_err(), "probe: panic on {what}");
}

impl TurnProbe for Panics {
    fn reached(&self, _: &TurnMark<'_>) -> Option<Hold> {
        None
    }

    fn send_step(&self, _: &str, _: &str) -> Option<Hold> {
        panic_from(&self.sends, "a send");
        None
    }

    fn rider_step(&self, _: &str, _: &str) -> Option<Hold> {
        panic_from(&self.riders, "a rider");
        None
    }
}

async fn probed(name: &str) -> (B2buaScene, Arc<Panics>) {
    let probe = Arc::new(Panics::default());
    let probes = TurnProbes::new(probe.clone());
    let s = B2buaScene::with_b2bua(name, |bob_port| {
        B2buaSut::route_all_to("127.0.0.1", bob_port).turn_probe(probes)
    })
    .await;
    s.b2bua.expect_handler_panics();
    (s, probe)
}

async fn alice_calls(s: &B2buaScene) -> ClientInvite {
    s.alice.invite(&s.bob).with_sdp(OFFER_SDP).through(s.b2bua.addr).send().await
}

/// The call left with `cdrs` CDRs after `panics` counted panics and as many
/// `verdicts`, and nothing of it is held.
async fn assert_released(s: &B2buaScene, panics: u64, verdicts: u64, cdrs: usize) {
    settle_until(|| s.b2bua.is_reaped()).await;
    s.b2bua.assert_fully_reaped();
    let m = s.b2bua.metrics();
    let counted =
        (m.handler_panics_total(), m.reaper_verdicts_total(), s.b2bua.cdr_records().len());
    assert_eq!(counted, (panics, verdicts, cdrs), "(panics, verdicts, CDRs)");
}

/// alice hangs up and neither message of that turn leaves: one panic, one
/// strike, whose verdict ends the call at once.
#[tokio::test(start_paused = true)]
async fn an_entry_whose_every_message_panics_strikes_once() {
    let (s, probe) = probed("panic-on-every-send").await;
    let mut dialog = s.establish().await;
    probe.sends.store(2, Ordering::SeqCst);
    let mut bye = dialog.bye().await;
    assert_released(&s, 1, 1, 1).await;
    assert_eq!(s.b2bua.metrics().reaper_discharged_total(), 0, "the first verdict ended the call");
    s.h.advance(Duration::from_millis(500)).await;
    assert!(s.alice.repeat_unanswered_requests().await, "alice's BYE went unanswered");
    bye.expect(481).await;
}

/// Nothing the call sends leaves from alice's INFO on: the verdict's BYEs
/// panic too, which is the second strike, and the discharge, which sends
/// nothing, ends the call. Her repeated INFO names no call.
#[tokio::test(start_paused = true)]
async fn a_verdict_whose_own_messages_panic_is_the_second_strike() {
    let (s, probe) = probed("panic-on-every-send-of-the-call").await;
    let mut dialog = s.establish().await;
    probe.sends.store(usize::MAX, Ordering::SeqCst);
    let mut info = dialog.request(InDialogMethod::Info, None).await;
    assert_released(&s, 2, 2, 1).await;
    assert_eq!(s.b2bua.metrics().reaper_discharged_total(), 1, "the second verdict ended the call");
    s.h.advance(Duration::from_millis(500)).await;
    assert!(s.alice.repeat_unanswered_requests().await, "alice's INFO went unanswered");
    info.expect(481).await;
}

/// bob is CANCELled at once, and alice, whose INVITE has no final, is answered
/// the bare 503 once his ended.
async fn assert_setup_cancelled(s: &B2buaScene, mut call: ClientInvite, mut uas: ServerTxn) {
    let mut cancel = s.bob.try_receive("CANCEL").await.expect("bob is CANCELled");
    cancel.respond(200, "OK").await;
    let ended = Instant::now();
    uas.respond(487, "Request Terminated").await;
    let (resp, _) = call.try_expect_final(503).await.expect("alice is answered 503");
    assert_bare_503(&resp);
    assert!(ended.elapsed() <= ANSWERED_WITHIN, "at once: {:?}", ended.elapsed());
    assert_released(s, 1, 1, 1).await;
}

/// bob's 180 panics as it is relayed: the setup ends.
#[tokio::test(start_paused = true)]
async fn a_panicked_provisional_ends_the_setup() {
    let (s, probe) = probed("panic-on-a-provisional").await;
    let call = alice_calls(&s).await;
    let mut uas = s.bob.receive("INVITE").await;
    probe.sends.store(1, Ordering::SeqCst);
    uas.respond(180, "Ringing").await;
    assert_setup_cancelled(&s, call, uas).await;
    let _ = s.finish().await;
}

/// The caller's 100 panics behind the write that created the call: the setup
/// ends as for any panicked turn.
#[tokio::test(start_paused = true)]
async fn a_panicked_rider_strikes_the_call() {
    let (s, probe) = probed("panic-on-a-rider").await;
    probe.riders.store(1, Ordering::SeqCst);
    let call = alice_calls(&s).await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(100, "Trying").await;
    assert_setup_cancelled(&s, call, uas).await;
    let _ = s.finish().await;
}

/// alice's INVITE with `cseq` on one Call-ID and From tag, whose calls share
/// one callRef.
async fn alice_offers(s: &B2buaScene, cseq: u32) -> ClientInvite {
    let invite = s.alice.invite(&s.bob).identity("again@127.0.0.1", "alice-again").cseq(cseq);
    invite.with_sdp(OFFER_SDP).through(s.b2bua.addr).send().await
}

/// bob refuses, and the final that ends the call panics as it leaves: alice
/// is sent it again, the turn that ended the call releases it, and no verdict
/// is left to meet the next call of the same identity.
#[tokio::test(start_paused = true)]
async fn a_panic_at_the_end_of_a_call_leaves_the_next_of_its_identity_alone() {
    let (s, probe) = probed("panic-then-the-same-identity").await;
    let mut refused = alice_offers(&s, 1).await;
    let mut uas = s.bob.receive("INVITE").await;
    probe.sends.store(1, Ordering::SeqCst);
    uas.respond(486, "Busy Here").await;
    refused.expect(486).await;
    let mut call = alice_offers(&s, 2).await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    s.bob.receive("ACK").await;
    s.h.advance(Duration::from_secs(5)).await;
    assert_eq!(s.b2bua.active_calls(), 1, "the second call goes on");
    s.hangup(&mut dialog).await;
    assert_released(&s, 1, 0, 2).await;
    let _ = s.finish().await;
}

/// A call's strikes end with it: a panic in the next call of its identity is
/// that call's first, whose verdict tears it down on the wire.
#[tokio::test(start_paused = true)]
async fn a_strike_ends_with_its_call() {
    let (s, probe) = probed("strike-then-the-same-identity").await;
    for cseq in 1..=2 {
        let mut call = alice_offers(&s, cseq).await;
        let mut uas = s.bob.receive("INVITE").await;
        probe.sends.store(1, Ordering::SeqCst);
        uas.respond(180, "Ringing").await;
        s.bob.receive("CANCEL").await.respond(200, "OK").await;
        uas.respond(487, "Request Terminated").await;
        call.try_expect_final(503).await.expect("alice is answered 503");
        let calls = u64::from(cseq);
        assert_released(&s, calls, calls, cseq as usize).await;
    }
    assert_eq!(s.b2bua.metrics().reaper_discharged_total(), 0, "each verdict was a first");
    let _ = s.finish().await;
}

/// bob answers and his 200 panics as it is relayed: alice is sent it by its
/// ladder (RFC 3261 §13.3.1.4), and both are hung up on.
#[tokio::test(start_paused = true)]
async fn a_panicked_answer_ends_the_answered_call() {
    let (s, probe) = probed("panic-on-the-answer").await;
    let mut call = alice_calls(&s).await;
    let mut uas = s.bob.receive("INVITE").await;
    probe.sends.store(1, Ordering::SeqCst);
    uas.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    s.bob.receive("ACK").await;
    s.bob.receive("BYE").await.respond(200, "OK").await;
    call.expect(200).await;
    let _dialog = call.ack().await;
    s.alice.receive("BYE").await.respond(200, "OK").await;
    assert_released(&s, 1, 1, 1).await;
    let _ = s.finish().await;
}

/// Takes no record: every write panics.
struct EveryWritePanics;

#[async_trait]
impl CdrWriter for EveryWritePanics {
    async fn write(&self, _: &call::Call, _: i64) {
        panic!("probe: panic on a CDR write");
    }
    async fn read_all(&self) -> Vec<CdrRecord> {
        Vec::new()
    }
    async fn close(&self, _: tokio::time::Instant) {}
}

async fn no_cdr_can_be_written(name: &str) -> B2buaScene {
    let s = B2buaScene::with_b2bua(name, |bob_port| {
        B2buaSut::route_all_to("127.0.0.1", bob_port)
            .cdr_behind(Box::new(|_| Arc::new(EveryWritePanics)))
    })
    .await;
    s.b2bua.expect_handler_panics();
    s
}

/// The turn that ends the call, its first verdict and its second all panic on
/// the CDR: the third releases the call, its own CDR step panicking too, and
/// the next call is served as the first was.
#[tokio::test(start_paused = true)]
async fn a_call_whose_every_ending_panics_is_released_by_the_third_verdict() {
    let s = no_cdr_can_be_written("panic-on-every-ending").await;
    for calls in 1..=2 {
        let mut dialog = s.establish().await;
        s.hangup(&mut dialog).await;
        assert_released(&s, 4 * calls, 3 * calls, 0).await;
    }
    let _ = s.finish().await;
}

/// The same for a call whose caller has no final: the third verdict answers
/// her INVITE the bare 503, at once.
#[tokio::test(start_paused = true)]
async fn the_third_verdict_answers_an_unanswered_caller() {
    let s = no_cdr_can_be_written("panic-on-every-ending-unanswered").await;
    let mut call = alice_calls(&s).await;
    let mut uas = s.bob.receive("INVITE").await;
    let refused = Instant::now();
    uas.respond(486, "Busy Here").await;
    let (resp, _) = call.try_expect_final(503).await.expect("alice is answered 503");
    assert_bare_503(&resp);
    assert!(refused.elapsed() <= ANSWERED_WITHIN, "at once: {:?}", refused.elapsed());
    assert_released(&s, 4, 3, 0).await;
    let _ = s.finish().await;
}

/// The SUT ends a call whose send panicked as any other, so the calls-reaped
/// check is what fails a test that did not mean it.
#[tokio::test(start_paused = true)]
#[should_panic(expected = "handler defect: 1 turn(s) of the SUT panicked")]
async fn an_undeclared_panic_fails_the_reaped_check() {
    let probe = Arc::new(Panics::default());
    let probes = TurnProbes::new(probe.clone());
    let s = B2buaScene::with_b2bua("panic-undeclared", |bob_port| {
        B2buaSut::route_all_to("127.0.0.1", bob_port).turn_probe(probes)
    })
    .await;
    let call = alice_calls(&s).await;
    let mut uas = s.bob.receive("INVITE").await;
    probe.sends.store(1, Ordering::SeqCst);
    uas.respond(180, "Ringing").await;
    assert_setup_cancelled(&s, call, uas).await;
}
