//! The refresh of a party without UPDATE: a re-INVITE offering the description
//! it holds, byte for byte, whatever left on the dialog since (ADR-0094).

use std::time::Duration;

use b2bua_harness::B2buaScene;
use call::{RefreshedBy, TerminationCause, TimeoutKind, TimerType};
use scenario_harness::agent::Inbound;
use scenario_harness::callflow::{ANSWER_SDP, OFFER_SDP};
use scenario_harness::Agent;
use sip_message::generators::InDialogMethod;
use sip_message::header::HeaderName;

use super::timed::{asks, due_in, every, hung_up_on, runs, scene, up, Lines, RELAY_WINDOW};

const HALF: Duration = Duration::from_secs(300);
const WITHOUT_UPDATE: (&str, &str) = ("Allow", "INVITE, ACK, CANCEL, BYE");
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
/// what her hold stated; then that again once she has offered another session
/// he refused.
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
    refreshed(&s, both, &held, &held_answer).await;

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

    let mut hers = call.alice.send_request(InDialogMethod::Invite).with_sdp(OFFER_SDP).send().await;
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
