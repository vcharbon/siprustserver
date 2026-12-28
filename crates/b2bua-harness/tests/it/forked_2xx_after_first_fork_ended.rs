//! **A second fork's 2xx after the first fork's BYE was answered** (RFC 3261
//! §13.2.2.4, RFC 6026 §7.2). A forking proxy rings two phones; the first
//! answers and its dialog is BYEd, by a crossed CANCEL, a hangup or a
//! failover; the second answers next. Whether the call still lives, is ending
//! or ends on the very final that precedes that 2xx, the 2xx draws one ACK on
//! its own dialog and one BYE, a repeat of it the same ACK and nothing else,
//! and nothing of it reaches the caller.
//!
//! In the scenes where the call ends on the BYE's 200, the callee sends that
//! 200 and the second fork's 2xx back to back and both arrive in one instant
//! of the paused clock: the transaction layer reads the 2xx while the call
//! still holds the INVITE, and the call is released before a turn takes it.
//! Their verdict depends on that order; a 2xx arriving after the release is
//! `two_xx_after_release`'s.

use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{CallTreatment, NewCallResponse, ScriptedDecisionEngine};
use b2bua_harness::{settle_until, B2buaSut};
use scenario_harness::{Agent, ClientInvite, Harness, ServerTxn, WaiverScope};
use sip_message::SipRequest;

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
const FIRST_SDP: &str = "v=0\r\no=bob 1 1 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";
const SECOND_SDP: &str = "v=0\r\no=bob 2 1 IN IP4 192.0.2.21\r\ns=-\r\nc=IN IP4 192.0.2.21\r\nt=0 0\r\nm=audio 20002 RTP/AVP 0\r\n";
const TARGET_SDP: &str = "v=0\r\no=carol 1 1 IN IP4 192.0.2.30\r\ns=-\r\nc=IN IP4 192.0.2.30\r\nt=0 0\r\nm=audio 30000 RTP/AVP 0\r\n";

/// The fork that answers first.
const FIRST: &str = "bobfork1";
/// The fork that answers once the first one's BYE is answered.
const SECOND: &str = "bobfork2";

/// The interval of a 2xx's first repeat (RFC 3261 §13.3.1.4).
const T1: Duration = Duration::from_millis(500);

/// Past a round trip on the harness's 1 ms hops, well inside T1.
const PAST_A_ROUND_TRIP: Duration = Duration::from_millis(50);

/// How long the first destination rings before the no-answer CANCEL.
const NO_ANSWER: Duration = Duration::from_secs(30);

/// The call's duration cap.
const CAP: Duration = Duration::from_secs(5);

/// alice's call ringing on bob's forks.
struct Ringing {
    h: Harness,
    alice: Agent,
    bob: Agent,
    b2bua: B2buaSut,
    call: ClientInvite,
    uas: ServerTxn,
}

/// alice, offering `offer`, calls bob through a SUT routing by `decision`;
/// each fork of `ringing` rings.
async fn rung(
    name: &str,
    offer: Option<&str>,
    ringing: &[&str],
    decision: impl FnOnce(u16) -> ScriptedDecisionEngine,
) -> Ringing {
    let h = Harness::with_transit_delay(name, 1);
    let alice = h.agent_auto("alice").await;
    let bob = h.agent_auto("bob").await;
    let b2bua = B2buaSut::builder(Arc::new(decision(bob.addr().port())))
        .tune(|c| {
            c.setup_timeout_ms = 300_000;
            c.keepalive_interval_sec = 3_600;
        })
        .start(&h, "b2bua", &h.next_addr().to_string())
        .await;
    let invite = alice.invite(&bob).through(b2bua.addr);
    let invite = match offer {
        Some(sdp) => invite.with_sdp(sdp),
        None => invite,
    };
    let mut call = invite.send().await;
    let mut uas = bob.receive("INVITE").await;
    for fork in ringing {
        uas.respond(180, "Ringing").with_to_tag(fork).await;
        call.expect(180).await;
    }
    Ringing { h, alice, bob, b2bua, call, uas }
}

/// Routes every call to bob, capped at `cap` where there is one.
fn to_bob(cap: Option<Duration>) -> impl FnOnce(u16) -> ScriptedDecisionEngine {
    move |bob| {
        ScriptedDecisionEngine::builder()
            .fallback(move |_| {
                let mut route = route_to("127.0.0.1", bob);
                if let Some(cap) = cap {
                    route.features.platform.max_duration_ms = cap.as_millis() as i64;
                }
                NewCallResponse::Route(route)
            })
            .build()
    }
}

/// Both forks answer an INVITE bob took a CANCEL for (RFC 3261 §9.2).
fn answers_cross_the_cancel(h: &Harness) {
    h.waive(
        WaiverScope::rule(
            "no-200-after-cancel",
            "each fork answers 200 after the CANCEL (RFC 3261 §9.2): the crossing under test",
        )
        .on_party("bob"),
    );
}

/// The first fork's 2xx crosses the CANCEL: it is ACKed and its dialog BYEd,
/// and bob answers the BYE.
async fn the_first_fork_answers_and_is_released(bob: &Agent, uas: &mut ServerTxn) {
    uas.respond(200, "OK").with_to_tag(FIRST).with_sdp(FIRST_SDP).await;
    let ack = bob.receive("ACK").await;
    assert_eq!(ack.request().to().tag(), Some(FIRST), "the first fork is ACKed");
    let mut bye = bob.receive("BYE").await;
    assert_eq!(bye.request().to().tag(), Some(FIRST), "and BYEd");
    bye.respond(200, "OK").await;
}

/// The second fork answers: its 2xx draws an ACK and a BYE on its own dialog,
/// and its repeat T1 later the same ACK and nothing else. Returns the ACK.
async fn the_second_fork_is_acked_and_byed_once(
    h: &Harness,
    bob: &Agent,
    uas: &mut ServerTxn,
) -> SipRequest {
    uas.respond(200, "OK").with_to_tag(SECOND).with_sdp(SECOND_SDP).await;
    let ack = bob.try_receive("ACK").await.expect("the second fork's 2xx is ACKed");
    assert_eq!(ack.request().to().tag(), Some(SECOND), "the ACK names the second fork");
    let mut bye = bob.try_receive("BYE").await.expect("the second fork's dialog is BYEd");
    assert_eq!(bye.request().to().tag(), Some(SECOND), "the BYE ends the second fork");
    bye.respond(200, "OK").await;

    h.advance(T1).await;
    uas.respond(200, "OK").with_to_tag(SECOND).with_sdp(SECOND_SDP).await;
    let again = bob.try_receive("ACK").await.expect("the repeat is ACKed");
    assert_eq!(again.request().image(), ack.request().image(), "with the same ACK");
    h.advance(PAST_A_ROUND_TRIP).await;
    assert!(bob.take_queued().await.is_none(), "and draws nothing else");
    ack.request().clone()
}

/// Nothing more reached alice, one CDR is written and nothing is left.
async fn ended_clean(h: Harness, alice: &Agent, b2bua: &B2buaSut) {
    assert_eq!(alice.drain().await, 0, "nothing of the second fork reaches alice");
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    assert_eq!(b2bua.cdr_records().len(), 1, "one CDR for the one call");
    let _report = h.finish().await;
}

/// alice CANCELs; the first fork's 2xx crosses the CANCEL, and the 200 to its
/// BYE ends the call as the second fork's 2xx arrives. Returns the second
/// fork's ACK.
async fn both_forks_cross_the_cancel(
    name: &str,
    offer: Option<&str>,
    ringing: &[&str],
) -> SipRequest {
    let Ringing { h, alice, bob, b2bua, mut call, mut uas } =
        rung(name, offer, ringing, to_bob(None)).await;
    answers_cross_the_cancel(&h);
    let mut cancel = call.cancel().await;
    cancel.expect(200).await;
    call.expect(487).await;
    bob.receive("CANCEL").await.respond(200, "OK").await;

    the_first_fork_answers_and_is_released(&bob, &mut uas).await;
    let ack = the_second_fork_is_acked_and_byed_once(&h, &bob, &mut uas).await;
    ended_clean(h, &alice, &b2bua).await;
    ack
}

#[tokio::test(start_paused = true)]
async fn a_ringing_forks_2xx_as_a_cancelled_call_ends_is_acked_and_byed() {
    let ack =
        both_forks_cross_the_cancel("fork-2xx-cancel-rung", Some(OFFER), &[FIRST, SECOND]).await;
    assert!(ack.body().is_empty(), "the INVITE carried the offer: the ACK carries no session");
}

/// The second fork is first heard by its 2xx.
#[tokio::test(start_paused = true)]
async fn an_unheard_forks_2xx_as_a_cancelled_call_ends_is_acked_and_byed() {
    both_forks_cross_the_cancel("fork-2xx-cancel-unheard", Some(OFFER), &[FIRST]).await;
}

/// The INVITE carried no offer: the second fork's 2xx makes one, which its ACK
/// answers rejecting every stream (RFC 3264 §6).
#[tokio::test(start_paused = true)]
async fn a_forks_offer_as_a_cancelled_call_ends_is_answered_rejecting_every_stream() {
    let ack = both_forks_cross_the_cancel("fork-2xx-cancel-delayed", None, &[FIRST, SECOND]).await;
    let answer = String::from_utf8_lossy(ack.body()).into_owned();
    let streams: Vec<&str> = answer.lines().filter(|l| l.starts_with("m=")).collect();
    assert_eq!(streams, ["m=audio 0 RTP/AVP 0"], "the one stream offered is rejected: {answer}");
}

/// alice hangs up on the first fork, and the 200 to its BYE ends the call as
/// the second fork's 2xx arrives.
#[tokio::test(start_paused = true)]
async fn a_forks_2xx_as_a_hung_up_call_ends_is_acked_and_byed() {
    b2bua_harness::one_worker("a 2xx past the call's end is taken by the process that ended it");
    let Ringing { h, alice, bob, b2bua, mut call, mut uas } =
        rung("fork-2xx-hangup", Some(OFFER), &[FIRST, SECOND], to_bob(None)).await;
    uas.respond(200, "OK").with_to_tag(FIRST).with_sdp(FIRST_SDP).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;

    let mut hangup = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    the_second_fork_is_acked_and_byed_once(&h, &bob, &mut uas).await;
    hangup.expect(200).await;
    ended_clean(h, &alice, &b2bua).await;
}

/// The duration cap ends the call: bob answers his BYE, alice not yet hers.
/// The call still held releases the second fork itself, and ends once alice
/// answers.
#[tokio::test(start_paused = true)]
async fn a_forks_2xx_while_the_callers_bye_is_pending_is_acked_and_byed() {
    let Ringing { h, alice, bob, b2bua, mut call, mut uas } =
        rung("fork-2xx-caller-bye-pending", Some(OFFER), &[FIRST, SECOND], to_bob(Some(CAP))).await;
    uas.respond(200, "OK").with_to_tag(FIRST).with_sdp(FIRST_SDP).await;
    call.expect(200).await;
    let _dialog = call.ack().await;
    bob.receive("ACK").await;

    h.advance(CAP).await;
    let mut to_alice = alice.receive("BYE").await;
    bob.receive("BYE").await.respond(200, "OK").await;
    h.advance(PAST_A_ROUND_TRIP).await;
    assert!(!b2bua.is_reaped(), "alice's BYE is unanswered: the call is held");

    uas.respond(200, "OK").with_to_tag(SECOND).with_sdp(SECOND_SDP).await;
    let ack = bob.receive("ACK").await;
    assert_eq!(ack.request().to().tag(), Some(SECOND), "the ACK names the second fork");
    let mut bye = bob.receive("BYE").await;
    assert_eq!(bye.request().to().tag(), Some(SECOND), "the BYE ends the second fork");
    bye.respond(200, "OK").await;
    to_alice.respond(200, "OK").await;
    h.advance(PAST_A_ROUND_TRIP).await;
    ended_clean(h, &alice, &b2bua).await;
}

/// bob does not answer in time: his leg is CANCELled and carol dialled. The
/// first fork's 2xx crosses that CANCEL and its BYE is answered, then the
/// second fork answers while alice hears carol ring: it is ACKed and BYEd, and
/// alice's call goes on to carol's answer.
#[tokio::test(start_paused = true)]
async fn a_forks_2xx_on_a_leg_the_call_failed_over_from_is_acked_and_byed() {
    const CAROL_PORT: u16 = 5474;
    let failing_over = |bob| {
        ScriptedDecisionEngine::builder()
            .fallback(move |_| {
                let mut route = route_to("127.0.0.1", bob);
                route.no_answer_ms = Some(NO_ANSWER.as_millis() as i64);
                route.callback_context = Some("no-answer".into());
                NewCallResponse::Route(route)
            })
            .on_failure(|_| CallTreatment::Route(route_to("127.0.0.1", CAROL_PORT)))
            .build()
    };
    let Ringing { h, alice, bob, b2bua, mut call, mut uas } =
        rung("fork-2xx-failed-over", Some(OFFER), &[FIRST, SECOND], failing_over).await;
    answers_cross_the_cancel(&h);
    let carol = h.agent("carol", &format!("127.0.0.1:{CAROL_PORT}")).await;
    h.advance(NO_ANSWER).await;
    bob.receive("CANCEL").await.respond(200, "OK").await;
    let mut target = carol.receive("INVITE").await;
    target.respond(180, "Ringing").await;
    call.expect(180).await;

    the_first_fork_answers_and_is_released(&bob, &mut uas).await;
    the_second_fork_is_acked_and_byed_once(&h, &bob, &mut uas).await;
    assert_eq!(alice.drain().await, 0, "nothing of bob's forks reaches alice");

    target.respond(200, "OK").with_sdp(TARGET_SDP).await;
    let answer = call.expect(200).await;
    assert_eq!(answer.body(), TARGET_SDP.as_bytes(), "carol's answer is alice's");
    let mut dialog = call.ack().await;
    carol.receive("ACK").await;
    let mut hangup = dialog.bye().await;
    carol.receive("BYE").await.respond(200, "OK").await;
    hangup.expect(200).await;
    ended_clean(h, &alice, &b2bua).await;
}
