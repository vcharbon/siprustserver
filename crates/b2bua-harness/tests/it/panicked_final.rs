//! A panic in the entry that carries the final of a caller's initial INVITE,
//! on a call still ending as the entry leaves (ADR-0020 X6): she is sent that
//! final at once, and once only, whichever step of the entry panicked, and the
//! steps behind that one run. So is she when the turn panicked behind the write
//! that states that final, ahead of its entry.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{NewCallResponse, ScriptedDecisionEngine};
use b2bua::turn_probe::{EntryStep, Hold, TurnMark, TurnPoint, TurnProbe};
use b2bua::TurnProbes;
use b2bua_harness::{settle_until, B2buaScene, B2buaSut};
use scenario_harness::callflow::OFFER_SDP;
use scenario_harness::{ClientInvite, RunReport, ServerTxn, SIMULATED_TRANSIT_DELAY_MS};
use sip_message::parser::custom::CustomParser;
use sip_message::{Method, SipMessage, SipParser};
use tokio::time::Instant;

/// A message to the worker and its answer back, neither held anywhere.
const ROUND_TRIP: Duration = Duration::from_millis(2 * SIMULATED_TRANSIT_DELAY_MS);

/// The longest the transaction layer holds the ACK of a refusal, or the answers
/// to a CANCEL, for its turn.
const HELD_BOUND: Duration = Duration::from_millis(200);

/// How long a setup lasts, or bob rings, before it is given up.
const GIVEN_UP: Duration = Duration::from_secs(5);

/// Panics once, on the nth message turns send from now on, on the next `step`
/// of an entry, or behind the next write.
#[derive(Default)]
struct PanicsOnce {
    message: AtomicUsize,
    write: AtomicBool,
    step: Mutex<Option<EntryStep>>,
}

impl TurnProbe for PanicsOnce {
    fn reached(&self, mark: &TurnMark<'_>) -> Option<Hold> {
        let panics = mark.point == TurnPoint::Logged && self.write.swap(false, Ordering::SeqCst);
        assert!(!panics, "probe: panic behind a write");
        None
    }

    fn send_step(&self, _: &str, _: &str) -> Option<Hold> {
        let left =
            self.message.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1));
        assert!(left != Ok(1), "probe: panic on a send");
        None
    }

    fn entry_step(&self, _: &str, _: &str, step: EntryStep) {
        let armed = self.step.lock().unwrap().take_if(|armed| *armed == step);
        assert!(armed.is_none(), "probe: panic on {step:?}");
    }
}

/// How a call nobody answers is given up.
#[derive(Clone, Copy, Debug)]
enum GivenUp {
    /// By the setup deadline, alice answered 408.
    Setup,
    /// By the ring deadline of bob's leg, alice answered 480.
    NoAnswer,
}

/// A worker giving a call up as `how` states, reporting to the probe.
async fn scene(name: &str, how: GivenUp) -> (B2buaScene, Arc<PanicsOnce>) {
    let probe = Arc::new(PanicsOnce::default());
    let probes = TurnProbes::new(probe.clone());
    let s = B2buaScene::with_b2bua(name, |bob_port| {
        let given_up = GIVEN_UP.as_millis() as i64;
        let ring = matches!(how, GivenUp::NoAnswer).then_some(given_up);
        let decision = ScriptedDecisionEngine::builder().fallback(move |_| {
            let mut route = route_to("127.0.0.1", bob_port);
            route.no_answer_ms = ring;
            NewCallResponse::Route(route)
        });
        B2buaSut::builder(Arc::new(decision.build())).turn_probe(probes).tune(move |c| {
            if matches!(how, GivenUp::Setup) {
                c.setup_timeout_ms = given_up;
            }
        })
    })
    .await;
    s.b2bua.expect_handler_panics();
    (s, probe)
}

/// alice's call rings at bob.
async fn ringing(s: &B2buaScene) -> (ClientInvite, ServerTxn) {
    let invite = s.alice.invite(&s.bob).with_sdp(OFFER_SDP);
    let mut call = invite.through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    (call, uas)
}

/// The call is released with its CDR, one panic counted and `verdicts` sent.
async fn assert_released(s: &B2buaScene, verdicts: u64) {
    settle_until(|| s.b2bua.is_reaped()).await;
    s.b2bua.assert_fully_reaped();
    let m = s.b2bua.metrics();
    let counted =
        (m.handler_panics_total(), m.reaper_verdicts_total(), s.b2bua.cdr_records().len());
    assert_eq!(counted, (1, verdicts, 1), "(panics, verdicts, CDRs)");
}

/// The finals of an INVITE delivered to `party`, in order.
fn finals_to(report: &RunReport, party: SocketAddr) -> Vec<u16> {
    let entries = report.entries();
    let heard = entries.iter().filter(|e| e.to == party);
    heard
        .filter_map(|e| match CustomParser::new().parse(&e.raw) {
            Ok(SipMessage::Response(r))
                if r.status() >= 200 && *r.cseq().method() == Method::Invite =>
            {
                Some(r.status())
            }
            _ => None,
        })
        .collect()
}

/// The call is given up, and the final to alice, the `nth` message of that
/// turn, panics as it leaves: bob is CANCELled, and she is sent it all the
/// same, with his CANCEL, once.
#[tokio::test(start_paused = true)]
async fn a_panicked_rejection_still_reaches_the_caller() {
    for (how, nth, status) in [(GivenUp::Setup, 1, 408), (GivenUp::NoAnswer, 2, 480)] {
        let (s, probe) = scene(&format!("panicked-{status}"), how).await;
        let (mut call, mut uas) = ringing(&s).await;
        probe.message.store(nth, Ordering::SeqCst);
        s.h.advance(GIVEN_UP - ROUND_TRIP).await;
        let mut cancel = s.bob.receive("CANCEL").await;
        let given_up = Instant::now();
        let answered = call.try_expect_final(status).await;
        answered.unwrap_or_else(|e| panic!("alice has no {status}: {e}"));
        assert_eq!(given_up.elapsed(), Duration::ZERO, "{how:?}: with the CANCEL");
        cancel.respond(200, "OK").await;
        uas.respond(487, "Request Terminated").await;
        uas.expect_ack().await;
        assert_released(&s, 1).await;
        let alice = s.alice.addr();
        assert_eq!(finals_to(&s.finish().await, alice), [status], "one final");
    }
}

/// The turn that gives the call up panics behind its write, nothing of it
/// left: alice is sent the final the record states at once, and once. bob,
/// never CANCELled, ends his own INVITE.
#[tokio::test(start_paused = true)]
async fn a_rejection_whose_turn_panicked_behind_its_write_reaches_the_caller() {
    for (how, status) in [(GivenUp::Setup, 408), (GivenUp::NoAnswer, 480)] {
        let (s, probe) = scene(&format!("panicked-behind-the-{status}"), how).await;
        let (mut call, mut uas) = ringing(&s).await;
        probe.write.store(true, Ordering::SeqCst);
        s.h.advance(GIVEN_UP).await;
        let given_up = Instant::now();
        let answered = call.try_expect_final(status).await;
        answered.unwrap_or_else(|e| panic!("alice has no {status}: {e}"));
        assert!(given_up.elapsed() <= ROUND_TRIP, "answered after {:?}", given_up.elapsed());
        assert_released(&s, 1).await;
        uas.respond(480, "Temporarily Unavailable").await;
        uas.expect_ack().await;
        let alice = s.alice.addr();
        assert_eq!(finals_to(&s.finish().await, alice), [status], "one final");
    }
}

/// The 408 to alice leaves and the CANCEL behind it panics: she is not sent
/// it twice. bob, never CANCELled, ends his own INVITE.
#[tokio::test(start_paused = true)]
async fn a_rejection_that_left_is_not_sent_twice() {
    let (s, probe) = scene("panicked-behind-the-408", GivenUp::Setup).await;
    let (mut call, mut uas) = ringing(&s).await;
    probe.message.store(2, Ordering::SeqCst);
    s.h.advance(GIVEN_UP).await;
    call.try_expect_final(408).await.expect("alice is answered 408");
    assert_released(&s, 1).await;
    uas.respond(480, "Temporarily Unavailable").await;
    uas.expect_ack().await;
    let alice = s.alice.addr();
    assert_eq!(finals_to(&s.finish().await, alice), [408], "one final");
}

/// alice CANCELs, and the step that releases her answers panics: both leave
/// at the layer's bound, ahead of her first repeat, and bob is CANCELled by
/// that turn.
#[tokio::test(start_paused = true)]
async fn a_panic_on_the_answers_to_a_cancel_loses_no_message() {
    let (s, probe) = scene("panicked-cancel-step", GivenUp::Setup).await;
    let (mut call, mut uas) = ringing(&s).await;
    *probe.step.lock().unwrap() = Some(EntryStep::Cancel);
    let cancelled = Instant::now();
    let mut cancel = call.cancel().await;
    cancel.expect(200).await;
    call.expect(487).await;
    assert_eq!(cancelled.elapsed(), ROUND_TRIP + HELD_BOUND, "answered at the bound");
    s.bob.receive("CANCEL").await.respond(200, "OK").await;
    uas.respond(487, "Request Terminated").await;
    uas.expect_ack().await;
    assert_released(&s, 1).await;
    let alice = s.alice.addr();
    assert_eq!(finals_to(&s.finish().await, alice), [487], "one final");
}

/// bob refuses, and the step that releases the ACK of his final panics: it
/// leaves at the layer's bound, ahead of his first repeat, and the turn that
/// ends the call sends alice the final, with no verdict.
#[tokio::test(start_paused = true)]
async fn a_panic_on_the_ack_of_a_refusal_loses_no_message() {
    let (s, probe) = scene("panicked-ack-step", GivenUp::Setup).await;
    let (mut call, mut uas) = ringing(&s).await;
    *probe.step.lock().unwrap() = Some(EntryStep::Ack);
    let refused = Instant::now();
    uas.respond(486, "Busy Here").await;
    uas.expect_ack().await;
    assert_eq!(refused.elapsed(), ROUND_TRIP + HELD_BOUND, "ACKed at the bound");
    call.expect(486).await;
    assert_released(&s, 0).await;
    let alice = s.alice.addr();
    assert_eq!(finals_to(&s.finish().await, alice), [486], "one final");
}
