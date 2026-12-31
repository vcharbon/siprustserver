//! The refresh of a party without UPDATE: a re-INVITE offering the description
//! it holds, byte for byte (ADR-0094).

use std::time::Duration;

use b2bua_harness::{settle_until, B2buaScene};
use call::{RefreshedBy, TerminationCause, TimeoutKind, TimerType};
use scenario_harness::agent::Inbound;
use scenario_harness::callflow::{ANSWER_SDP, OFFER_SDP};
use scenario_harness::Agent;
use sip_message::generators::InDialogMethod;
use sip_message::header::HeaderName;

use super::timed::{asks, due_in, every, hung_up_on, runs, scene, up, Lines, Up, RELAY_WINDOW};

const HALF: Duration = Duration::from_secs(300);
pub(super) const WITHOUT_UPDATE: (&str, &str) = ("Allow", "INVITE, ACK, CANCEL, BYE");
/// alice's session on hold (RFC 3264 §8.4).
const ON_HOLD: &str = "v=0\r\no=alice 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\na=sendonly\r\n";

/// The stack's refresh of `party`: a re-INVITE offering `held` and nothing
/// else, answered `answer`, ACKed here, and unread by the other party.
async fn refreshed(s: &B2buaScene, (party, other): (&Agent, &Agent), held: &[u8], answer: &str) {
    let mut refresh = party.receive("INVITE").await;
    let offered = refresh.request().sdp().map(String::from_utf8_lossy);
    assert_eq!(offered, Some(String::from_utf8_lossy(held)));
    assert_eq!(asks(refresh.request(), HeaderName::SessionExpires), ["600;refresher=uac"]);
    refresh
        .respond(200, "OK")
        .with_sdp(answer)
        .with_header(WITHOUT_UPDATE.0, WITHOUT_UPDATE.1)
        .await;
    party.receive("ACK").await;
    s.h.advance(RELAY_WINDOW).await;
    let read = (other.take_queued().await, party.take_queued().await);
    assert!(matches!(read, (None, None)), "one leg's, and once: {read:?}");
}

/// bob, his `Allow` without UPDATE, is offered what alice's INVITE stated; then
/// what her hold stated; then, once he has refused another session she offered,
/// the hold again under the version after that one's (RFC 3264 §8). Her next
/// offer still reaches him.
#[tokio::test(start_paused = true)]
async fn no_update_in_allow_refreshes_by_reinvite() {
    let s = scene("own-timer-by-reinvite", None, every(600)).await;
    let mut call = up(&s, &[], &[WITHOUT_UPDATE]).await;
    let both = (&s.bob, &s.alice);
    let first = call.at_bob.sdp().expect("the dialled offer").to_vec();
    s.h.advance(HALF).await;
    refreshed(&s, both, &first, ANSWER_SDP).await;
    assert_eq!(runs(&s, "b-1"), Some((600, RefreshedBy::Us)));
    assert_eq!(due_in(&s, "b-1", &TimerType::SessionExpiry), Some(568));

    let hold = call.alice.send_request(InDialogMethod::Invite).with_sdp(ON_HOLD);
    let mut hold = hold.send().await;
    let mut taken = s.bob.receive("INVITE").await;
    let held = taken.request().sdp().expect("the hold").to_vec();
    assert_ne!(held, first);
    let held_answer = ANSWER_SDP.replace("bob 1 1", "bob 1 2") + "a=recvonly\r\n";
    taken
        .respond(200, "OK")
        .with_sdp(&held_answer)
        .with_header(WITHOUT_UPDATE.0, WITHOUT_UPDATE.1)
        .await;
    hold.expect(200).await;
    call.alice.ack(None).await;
    s.bob.receive("ACK").await;
    s.h.advance(HALF).await;
    refreshed(&s, both, &held, &held_answer).await;

    let resumes = OFFER_SDP.replace("alice 1 1", "alice 1 3");
    let mut resume =
        call.alice.send_request(InDialogMethod::Invite).with_sdp(&resumes).send().await;
    s.bob.receive("INVITE").await.respond(488, "Not Acceptable Here").await;
    s.bob.receive("ACK").await;
    resume.expect(488).await;
    s.h.advance(HALF).await;
    let raised = String::from_utf8_lossy(&held).replace("alice 1 2", "alice 1 4");
    assert_ne!(raised.as_bytes(), held, "past the version he refused");
    for _ in 0..2 {
        refreshed(&s, both, raised.as_bytes(), &held_answer).await;
        s.h.advance(HALF).await;
    }
    refreshed(&s, both, raised.as_bytes(), &held_answer).await;

    let resumes = OFFER_SDP.replace("alice 1 1", "alice 1 4");
    let mut resume =
        call.alice.send_request(InDialogMethod::Invite).with_sdp(&resumes).send().await;
    let resumed = ANSWER_SDP.replace("bob 1 1", "bob 1 3");
    s.bob.receive("INVITE").await.respond(200, "OK").with_sdp(&resumed).await;
    resume.expect(200).await;
    call.alice.ack(None).await;
    s.bob.receive("ACK").await;
    s.hangup(&mut call.alice).await;
    let _report = s.finish().await;
}

/// alice, whose INVITE lists no UPDATE, is offered the answer she holds, and a
/// description she changes in hers reaches nobody.
#[tokio::test(start_paused = true)]
async fn a_caller_without_update_is_offered_the_answer_she_holds() {
    let s = scene("own-timer-by-reinvite-caller", every(600), None).await;
    let mut call = up(&s, &[WITHOUT_UPDATE], &[]).await;
    let held = call.at_alice.sdp().expect("her answer").to_vec();
    s.h.advance(HALF).await;
    refreshed(&s, (&s.alice, &s.bob), &held, OFFER_SDP).await;
    s.h.advance(HALF).await;
    refreshed(&s, (&s.alice, &s.bob), &held, ON_HOLD).await;
    assert_eq!(runs(&s, "a"), Some((600, RefreshedBy::Us)));

    let resumes = OFFER_SDP.replace("alice 1 1", "alice 1 3");
    let mut hers = call.alice.send_request(InDialogMethod::Invite).with_sdp(&resumes).send().await;
    s.bob.receive("INVITE").await.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    hers.expect(200).await;
    call.alice.ack(None).await;
    s.bob.receive("ACK").await;
    s.hangup(&mut call.alice).await;
    let _report = s.finish().await;
}

/// Every re-INVITE is refused `status` stating `lines`: `sent` leave, never two
/// in a second, and the call ends at the expiry it had.
async fn refused_for_ever(
    name: &str,
    (status, reason): (u16, &str),
    lines: Lines<'_>,
    sent: usize,
) {
    let s = scene(name, None, every(600)).await;
    up(&s, &[], &[WITHOUT_UPDATE]).await;
    s.h.advance(Duration::from_secs(299)).await;
    let mut read = 0;
    for second in 299..567 {
        s.h.advance(Duration::from_secs(1)).await;
        if let Some(Inbound::Request(mut refresh)) = s.bob.take_queued_inbound().await {
            assert_eq!(refresh.request().sdp(), Some(OFFER_SDP.as_bytes()));
            let refusal = refresh.respond(status, reason);
            lines.iter().fold(refusal, |r, (n, v)| r.with_header(n, v)).await;
            read += 1;
        }
        assert!(s.bob.take_queued().await.is_none(), "two within a second at {second}");
        assert!(s.alice.take_queued().await.is_none(), "the call stands until its expiry");
    }
    assert_eq!(read, sent);
    s.h.advance(Duration::from_secs(1)).await;
    assert_eq!(hung_up_on(&s).await, TerminationCause::Timeout(TimeoutKind::SessionExpired));
    let _report = s.finish().await;
}

#[tokio::test(start_paused = true)]
async fn refused_reinvites_are_bounded() {
    refused_for_ever("own-timer-reinvite-491", (491, "Request Pending"), &[], 16).await;
    refused_for_ever("own-timer-reinvite-488", (488, "Not Acceptable Here"), &[], 4).await;
}

/// bob, without UPDATE, his refresh leaving at half the interval.
async fn we_reinvite_bob(name: &str) -> (B2buaScene, Up) {
    let s = scene(name, None, every(600)).await;
    let call = up(&s, &[], &[WITHOUT_UPDATE]).await;
    s.h.advance(HALF).await;
    (s, call)
}

/// bob rings the refresh, which alice does not hear of, and never answers it:
/// no other leaves over it, and the call ends at its expiry.
#[tokio::test(start_paused = true)]
async fn a_refresh_that_rings_for_good_ends_at_the_expiry() {
    let (s, _call) = we_reinvite_bob("own-timer-reinvite-rings").await;
    let mut refresh = s.bob.receive("INVITE").await;
    refresh.respond(180, "Ringing").await;
    s.h.advance(Duration::from_secs(267)).await;
    let read = (s.alice.take_queued().await, s.bob.take_queued().await);
    assert!(matches!(read, (None, None)), "one refresh, his alone: {read:?}");
    s.h.advance(Duration::from_secs(1)).await;
    s.alice.receive("BYE").await.respond(200, "OK").await;
    let mut bye = s.bob.receive("BYE").await;
    refresh.respond(487, "Request Terminated").await;
    s.bob.receive("ACK").await;
    bye.respond(200, "OK").await;
    settle_until(|| s.b2bua.cdr_records().len() == 1).await;
    let cause = s.b2bua.cdr_records()[0].termination.as_ref().map(|t| t.cause);
    assert_eq!(cause, Some(TerminationCause::Timeout(TimeoutKind::SessionExpired)));
    let _report = s.finish().await;
}

/// bob answers the refresh past its Timer B, when nothing awaits it: the next
/// leaves a step after that timer, and he takes it.
#[tokio::test(start_paused = true)]
async fn a_silent_reinvite_is_sent_again() {
    let (s, mut call) = we_reinvite_bob("own-timer-reinvite-silent").await;
    let mut lost = s.bob.receive("INVITE").await;
    s.h.advance(Duration::from_secs(33)).await;
    assert!(s.alice.take_queued().await.is_none(), "no BYE at Timer B");
    s.bob.drain_tu().await;
    lost.respond(487, "Request Terminated").await;
    s.bob.receive("ACK").await;
    s.h.advance(Duration::from_secs(9) + RELAY_WINDOW).await;
    let next = s.bob.take_queued_inbound().await;
    let Some(Inbound::Request(mut again)) = next else { panic!("a step after Timer B") };
    assert!(again.request().cseq().seq() > lost.request().cseq().seq());
    again.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    s.bob.receive("ACK").await;
    s.h.advance(RELAY_WINDOW).await;
    assert_eq!(due_in(&s, "b-1", &TimerType::SessionExpiry), Some(568));
    s.hangup(&mut call.alice).await;
    let _report = s.finish().await;
}

/// The refresh answered that the dialog is gone, or that he timed out, ends
/// the call at once.
#[tokio::test(start_paused = true)]
async fn a_reinvite_answered_481_or_408_ends_the_call() {
    for (name, status, reason) in [
        ("own-timer-reinvite-481", 481, "Call/Transaction Does Not Exist"),
        ("own-timer-reinvite-408", 408, "Request Timeout"),
    ] {
        let (s, _call) = we_reinvite_bob(name).await;
        s.bob.receive("INVITE").await.respond(status, reason).await;
        s.bob.receive("ACK").await;
        assert_eq!(hung_up_on(&s).await, TerminationCause::RemoteFinal);
        let _report = s.finish().await;
    }
}

/// alice hangs up as the refresh is out, and bob's 2xx to it crosses the BYE:
/// it is ACKed all the same.
#[tokio::test(start_paused = true)]
async fn a_2xx_to_a_refresh_crossing_the_end_is_acked() {
    let (s, mut call) = we_reinvite_bob("own-timer-reinvite-crosses-bye").await;
    let mut refresh = s.bob.receive("INVITE").await;
    let mut hers = call.alice.bye().await;
    refresh.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    let mut bye = s.bob.receive("BYE").await;
    s.bob.receive("ACK").await;
    bye.respond(200, "OK").await;
    hers.expect(200).await;
    let _report = s.finish().await;
}
