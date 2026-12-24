//! A turn that panics on an event the transaction layer already acted on:
//! the turn's result is gone, what the layer did stands (ADR-0020 X6,
//! ADR-0057 §4). It ACKed the callee's non-2xx final (RFC 3261 §17.1.1.3),
//! holds unsent the CANCEL of a dead hop (§9.1), answered a CANCELled INVITE
//! 487 (§9.2), took a 2xx the call owes its ACK (§13.2.2.4). The verdict's
//! teardown starts from there: where nothing more is coming from the callee,
//! the caller, who holds a 100 Trying, is answered the bare 503 at once
//! (§16.7, ADR-0022). The failover target is never dialled, and the call
//! writes one CDR naming the panic and releases every limiter hold.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use b2bua::rules::{
    Match, RuleAction, RuleCall, RuleContext, RuleDefinition, RuleHandleResult, ServiceDef,
    ServiceSeed, SERVICE_LAYER,
};
use b2bua_harness::{settle_until, B2buaScene, B2buaSut};
use b2bua_sdk::model::Body;
use call::Direction;
use scenario_harness::callflow::{ANSWER_SDP, OFFER_SDP};
use scenario_harness::{ClientInvite, ServerTxn};
use sip_message::generators::InDialogMethod;
use sip_message::SipResponse;
use tokio::time::Instant;

use crate::common::failover_scene::{
    assert_bare_503, retained_rejection_status, FailoverScene, ANSWERED_WITHIN,
    FIRST_RESPONSE_DEADLINE, HOP, NO_ANSWER, PAST_THE_TEARDOWN,
};

/// Timer F of a non-INVITE client transaction, 64·T1 (RFC 3261 §17.1.2.2).
const TIMER_F: Duration = Duration::from_secs(32);

fn no_init(_: &RuleCall) -> Option<ServiceSeed> {
    None
}

fn panics(_: &RuleContext) -> Option<RuleHandleResult> {
    panic!("probe: handler panic");
}

fn rule_on(matcher: Match, handle: fn(&RuleContext) -> Option<RuleHandleResult>) -> RuleDefinition {
    RuleDefinition::core("probe-panic", SERVICE_LAYER, &[], matcher, handle)
}

/// A service whose one rule outranks the core's and panics on what `rules`
/// matches.
fn panicking(rules: fn() -> Vec<RuleDefinition>) -> Vec<ServiceDef> {
    vec![ServiceDef { id: "probe-panic", init: no_init, rules }]
}

fn on_a_486() -> Vec<RuleDefinition> {
    vec![rule_on(Match::response().method("INVITE").status_code(486), panics)]
}

fn on_a_timeout() -> Vec<RuleDefinition> {
    vec![rule_on(Match::timeout(), panics)]
}

fn on_a_bye_answer() -> Vec<RuleDefinition> {
    vec![rule_on(Match::response().method("BYE"), panics)]
}

fn on_an_ack() -> Vec<RuleDefinition> {
    vec![rule_on(Match::request().method("ACK").direction(Direction::FromA), panics)]
}

fn on_a_cancelled() -> Vec<RuleDefinition> {
    vec![rule_on(Match::cancelled(), panics)]
}

/// The call is reaped with one CDR naming the panic, one turn panicked, and
/// no discharge forced the call terminal.
async fn assert_ended_by_the_panic(s: &B2buaScene) {
    s.b2bua.expect_handler_panics();
    settle_until(|| s.b2bua.is_reaped()).await;
    let cdrs = s.b2bua.cdr_records();
    assert_eq!(cdrs.len(), 1, "one CDR: {cdrs:?}");
    let reasons: Vec<_> = cdrs[0].events.iter().filter_map(|e| e.reason.as_deref()).collect();
    assert!(reasons.contains(&"handler-panic"), "the CDR names the panic: {reasons:?}");
    let m = s.b2bua.metrics();
    assert_eq!(m.handler_panics_total(), 1, "one turn panicked");
    assert_eq!(m.reaper_discharged_total(), 0, "the verdict's teardown ended the call");
}

/// The turn of what ended bob's INVITE at `ended` panicked. alice's `call` is
/// answered the bare 503 within [`ANSWERED_WITHIN`]; carol is never dialled,
/// however long the scene runs on; bob draws nothing more, a CANCEL least of
/// all (RFC 3261 §9.1).
async fn assert_answered_at_once(f: FailoverScene, mut call: ClientInvite, ended: Instant) {
    let answered = call.try_expect_final(503).await;
    let waited = ended.elapsed();
    f.s.h.advance(PAST_THE_TEARDOWN).await;
    let carol_dialled = f.carol.try_receive_tolerating("INVITE", &[]).await.is_some();
    let bob_drew = f.bob_drew().await;
    let late = f.finals_queued_to_alice().await;
    let facts = format!(
        "alice's final {:?} after {waited:?}, then {late:?}; carol dialled: {carol_dialled}; \
         bob drew: {bob_drew:?}; consults: {}; panics: {}; CDRs: {}",
        answered.as_ref().map(|(r, _)| r.status()),
        f.consults(),
        f.s.b2bua.metrics().handler_panics_total(),
        f.s.b2bua.cdr_records().len(),
    );
    let (resp, _) = answered.unwrap_or_else(|e| panic!("alice is answered 503 ({e}): {facts}"));
    assert_bare_503(&resp);
    assert!(waited <= ANSWERED_WITHIN, "alice's 503 is at once: {facts}");
    assert!(!carol_dialled, "carol is never dialled: {facts}");
    assert_eq!(bob_drew, None, "bob's INVITE is over: {facts}");
    assert_eq!(f.consults(), 0, "the failure is never consulted: {facts}");
    assert_ended_by_the_panic(&f.s).await;
    let _ = f.s.finish().await;
}

/// bob refuses alice's call 486 and is ACKed; the turn of his 486 panics.
#[tokio::test(start_paused = true)]
async fn a_panic_on_a_refusal_answers_the_caller_a_bare_503() {
    let f = FailoverScene::serving("panic-refusal", |_| {}, panicking(on_a_486)).await;
    let (call, mut uas) = f.dial().await;
    let refused = Instant::now();
    uas.respond(486, "Busy Here").await;
    f.s.bob.receive("ACK").await;
    assert_answered_at_once(f, call, refused).await;
}

/// The same after bob rang, his leg early and its no-answer timer armed when
/// the turn panics.
#[tokio::test(start_paused = true)]
async fn a_panic_on_a_refusal_after_ringing_cancels_nothing() {
    let f = FailoverScene::ringing_out("panic-refusal-ringing", |_| {}, panicking(on_a_486)).await;
    let (mut call, mut uas) = f.dial().await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    let refused = Instant::now();
    uas.respond(486, "Busy Here").await;
    f.s.bob.receive("ACK").await;
    assert_answered_at_once(f, call, refused).await;
}

/// bob answers nothing, not even a 100, and the turn of the first-response
/// deadline's timeout (ADR-0044) panics: the teardown's CANCEL waits unsent
/// for a provisional that never comes (RFC 3261 §9.1).
#[tokio::test(start_paused = true)]
async fn a_panic_on_a_dead_hop_answers_the_caller_a_bare_503() {
    let f = FailoverScene::serving("panic-dead-hop", |_| {}, panicking(on_a_timeout)).await;
    let (call, _dead) = f.dial().await;
    let deadline = Instant::now() + FIRST_RESPONSE_DEADLINE;
    f.s.h.advance(FIRST_RESPONSE_DEADLINE).await;
    assert_answered_at_once(f, call, deadline).await;
}

/// bob rings past his no-answer time and is CANCELled; his 200 crosses the
/// CANCEL, so he is ACKed and BYEd (RFC 3261 §9.1, §15), and carol is dialled
/// and rings: alice's call, bob's BYE and carol's INVITE.
async fn bob_byed_and_carol_ringing(f: &FailoverScene) -> (ClientInvite, ServerTxn, ServerTxn) {
    let (mut call, mut uas) = f.dial().await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    f.s.h.advance(NO_ANSWER - HOP / 2).await;
    uas.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    let mut bob_cancel = f.s.bob.receive("CANCEL").await;
    bob_cancel.respond(200, "OK").await;
    f.s.bob.receive("ACK").await;
    let bob_bye = f.s.bob.receive("BYE").await;
    let mut at_carol = f.carol.receive("INVITE").await;
    at_carol.respond(180, "Ringing").await;
    call.expect(180).await;
    (call, bob_bye, at_carol)
}

/// The turn of what ended bob's BYE panicked: his dialog is over, the
/// teardown waits for carol alone, and alice is answered the bare 503 as soon
/// as carol's CANCELled INVITE ends.
async fn assert_waits_for_carol_alone(
    f: FailoverScene,
    mut call: ClientInvite,
    mut at_carol: ServerTxn,
) {
    let mut carol_cancel = f.carol.receive("CANCEL").await;
    carol_cancel.respond(200, "OK").await;
    let ended = Instant::now();
    at_carol.respond(487, "Request Terminated").await;
    f.carol.receive("ACK").await;
    let (resp, _) = call.try_expect_final(503).await.expect("alice is answered 503");
    assert_bare_503(&resp);
    let waited = ended.elapsed();
    assert!(waited <= ANSWERED_WITHIN, "alice's 503 follows carol's 487 at once: {waited:?}");
    assert_ended_by_the_panic(&f.s).await;
    let _ = f.s.finish().await;
}

/// The turn of bob's 200 to his BYE panics.
#[tokio::test(start_paused = true)]
async fn a_panic_on_a_bye_s_answer_leaves_nothing_to_wait_for_on_that_leg() {
    let f =
        FailoverScene::ringing_out("panic-bye-answer", |_| {}, panicking(on_a_bye_answer)).await;
    let (call, mut bob_bye, at_carol) = bob_byed_and_carol_ringing(&f).await;
    bob_bye.respond(200, "OK").await;
    assert_waits_for_carol_alone(f, call, at_carol).await;
}

/// bob, whose silence is the test's target, never answers his BYE, and the
/// turn of its timeout at Timer F (RFC 3261 §17.1.2.2) panics.
#[tokio::test(start_paused = true)]
async fn a_panic_on_a_bye_s_timeout_leaves_nothing_to_wait_for_on_that_leg() {
    let f = FailoverScene::ringing_out("panic-bye-timeout", |_| {}, panicking(on_a_timeout)).await;
    let (call, _unanswered, at_carol) = bob_byed_and_carol_ringing(&f).await;
    f.s.h.advance(TIMER_F).await;
    let _repeats = f.s.bob.drain().await;
    assert_waits_for_carol_alone(f, call, at_carol).await;
}

/// alice CANCELs her ringing INVITE and the turn of her CANCEL panics. The
/// layer answered her CANCEL 200 and her INVITE 487 (RFC 3261 §9.2): that 487
/// is her INVITE's one final (§17.2.1), the call retains it as her INVITE's
/// rejection, the one a takeover re-arms, and the CDR states no 503 to her.
/// bob, still ringing, is CANCELled.
#[tokio::test(start_paused = true)]
async fn a_panic_on_the_caller_s_cancel_keeps_her_487() {
    let f = FailoverScene::serving("panic-cancel", |_| {}, panicking(on_a_cancelled)).await;
    f.s.b2bua.expect_handler_panics();
    let (mut call, mut uas) = f.dial().await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    let mut cancel = call.cancel().await;
    f.s.h.advance(HOP + HOP / 10).await;
    let retained = f.live_call().map(|c| retained_rejection_status(&c.a_leg));
    let mut bob_cancel = f.s.bob.try_receive("CANCEL").await.expect("bob is CANCELled");
    bob_cancel.respond(200, "OK").await;
    uas.respond(487, "Request Terminated").await;
    f.s.bob.receive("ACK").await;
    let cancel_answered = cancel.try_expect(200).await;
    let answered = call.try_expect_final(487).await;
    f.s.h.advance(PAST_THE_TEARDOWN).await;
    settle_until(|| f.s.b2bua.is_reaped()).await;
    let cdrs = f.s.b2bua.cdr_records();
    let to_alice: Vec<_> = cdrs
        .iter()
        .flat_map(|r| r.events.iter())
        .filter(|e| e.leg_id == "a")
        .filter_map(|e| e.status_code)
        .collect();
    let facts = format!(
        "the rejection the call retains for alice {retained:?}; alice's final {:?}; her CANCEL's \
         {:?}; the CDR's statuses to alice {to_alice:?}",
        answered.as_ref().map(|(r, _)| r.status()),
        cancel_answered.as_ref().map(SipResponse::status),
    );
    cancel_answered.unwrap_or_else(|e| panic!("alice's CANCEL is answered 200 ({e}): {facts}"));
    answered.unwrap_or_else(|e| panic!("alice's INVITE is answered 487 ({e}): {facts}"));
    assert_eq!(retained, Some(Some(487)), "the call retains alice's 487: {facts}");
    assert!(!to_alice.contains(&503), "the CDR states no 503 to alice: {facts}");
    assert_ended_by_the_panic(&f.s).await;
    let _ = f.s.finish().await;
}

/// Set once the re-INVITE's 2xx panicked its turn: the copies of that 2xx
/// run theirs.
static REINVITE_2XX_PANICKED: AtomicBool = AtomicBool::new(false);

fn panics_on_the_first_reinvite_2xx(ctx: &RuleContext) -> Option<RuleHandleResult> {
    let answers_a_reinvite = ctx.response().is_some_and(|r| r.cseq().seq() > 1);
    if answers_a_reinvite && !REINVITE_2XX_PANICKED.swap(true, Ordering::SeqCst) {
        panic!("probe: handler panic on a re-INVITE's 2xx");
    }
    None
}

/// The caller's MESSAGE is answered 200, and the callee re-INVITEd with her
/// description on this stack's own account.
fn reinvites_the_callee(ctx: &RuleContext) -> Option<RuleHandleResult> {
    let leg_id = ctx.call.b_legs().first()?.leg_id.clone();
    Some(RuleHandleResult::new(vec![
        RuleAction::Respond { status: 200, reason: "OK".into(), body: vec![], content_type: None },
        RuleAction::SendRequestToLeg {
            leg_id,
            method: "INVITE".into(),
            body: Some(Body::from_leg(OFFER_SDP.as_bytes().to_vec(), "a")),
            headers: vec![],
        },
    ]))
}

fn on_the_own_reinvite_s_2xx() -> Vec<RuleDefinition> {
    let message = Match::request().method("MESSAGE").direction(Direction::FromA);
    let answers = Match::response().method("INVITE").status_class(2);
    vec![
        RuleDefinition::core("probe-reinvite", SERVICE_LAYER, &[], message, reinvites_the_callee),
        rule_on(answers, panics_on_the_first_reinvite_2xx),
    ]
}

/// The turn of bob's 200 to a re-INVITE this stack sent on its own account
/// panics: no other party awaits that answer, and bob's dialog is ended by a
/// BYE that follows the ACK of his 200 (RFC 3261 §13.2.2.4, §15), with no
/// copy of the 200 needed.
#[tokio::test(start_paused = true)]
async fn a_panic_on_the_2xx_to_an_own_reinvite_acks_it_ahead_of_the_bye() {
    let s = B2buaScene::with_b2bua("panic-own-reinvite-2xx", |bob_port| {
        B2buaSut::route_all_to("127.0.0.1", bob_port).services(panicking(on_the_own_reinvite_s_2xx))
    })
    .await;
    let mut dialog = s.establish().await;
    let mut message = dialog.send_request(InDialogMethod::Message).send().await;
    message.expect(200).await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER_SDP).await;

    let ack = s.bob.try_receive("ACK").await.expect("bob's 200 is ACKed ahead of the BYE");
    assert_eq!(ack.request().cseq().seq(), uas.request().cseq().seq());
    s.bob.try_receive("BYE").await.expect("bob is sent a BYE").respond(200, "OK").await;
    s.alice.try_receive("BYE").await.expect("alice is sent a BYE").respond(200, "OK").await;
    assert_ended_by_the_panic(&s).await;
    let _ = s.finish().await;
}

fn panics_at_init(_: &RuleCall) -> Option<ServiceSeed> {
    panic!("probe: panic of a service's init");
}

/// The turn of alice's INVITE panics once her route is admitted by the
/// limiter, before bob is dialled: she is answered the bare 503 at once, and
/// the admit is released with the call.
#[tokio::test(start_paused = true)]
async fn a_panic_on_the_initial_invite_rejects_it_and_releases_its_admit() {
    let s = B2buaScene::with_b2bua("panic-initial-invite", |bob_port| {
        let panics = ServiceDef { id: "probe-panic", init: panics_at_init, rules: Vec::new };
        B2buaSut::route_all_to("127.0.0.1", bob_port).services(vec![panics])
    })
    .await;
    let sent = Instant::now();
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER_SDP).through(s.b2bua.addr).send().await;
    let (resp, _) = call.try_expect_final(503).await.expect("alice is answered 503");
    assert_bare_503(&resp);
    let waited = sent.elapsed();
    assert!(waited <= ANSWERED_WITHIN, "alice's 503 is at once: {waited:?}");
    s.h.advance(HOP).await;
    assert_ended_by_the_panic(&s).await;
    s.b2bua.assert_fully_reaped();
    let _ = s.finish().await;
}

/// bob hangs up before alice ACKed her 200, and the turn of her ACK panics on
/// the ending call: the call is released at once, with its CDR.
#[tokio::test(start_paused = true)]
async fn a_panic_on_an_ending_call_releases_it_at_once() {
    let s = B2buaScene::with_b2bua("panic-ending-call", |bob_port| {
        B2buaSut::route_all_to("127.0.0.1", bob_port).services(panicking(on_an_ack))
    })
    .await;
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER_SDP).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    call.expect(200).await;
    let mut bob_dialog = uas.dialog();
    let mut bob_bye = bob_dialog.bye().await;
    s.bob.receive("ACK").await;
    bob_bye.expect(200).await;
    let _dialog = call.ack().await;
    s.h.advance(HOP * 2).await;
    assert!(s.b2bua.is_reaped(), "the call is released as its turn fails");
    assert_ended_by_the_panic(&s).await;
    s.b2bua.assert_fully_reaped();
    let _ = s.finish().await;
}
