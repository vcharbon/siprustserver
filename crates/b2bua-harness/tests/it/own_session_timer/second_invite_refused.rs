//! The 422s to a dialled INVITE that no second one follows, and what the first
//! still says once a second left (ADR-0094).

use std::sync::atomic::Ordering;
use std::time::Duration;

use b2bua_harness::{settle_until, B2buaScene};
use call::RefreshedBy;
use scenario_harness::callflow::ANSWER_SDP;
use scenario_harness::{Agent, ClientInvite, WaiverScope};
use sip_message::header::HeaderName;
use sip_message::SipMessage;

use super::second_invite::{dialling, refused_at, TOO_SMALL};
use super::timed::{asks, invite, runs, RELAY_WINDOW};

const CAROL_PORT: u16 = 5675;

async fn carol(s: &B2buaScene) -> Agent {
    s.h.agent("carol", &format!("127.0.0.1:{CAROL_PORT}")).await
}

/// bob is sent nothing more, and carol, the decision asked once, is dialled:
/// her own 422 draws her a second INVITE, which sets alice's `call` up.
async fn failed_over(s: B2buaScene, carol: Agent, mut call: ClientInvite) {
    let mut to_carol = carol.receive("INVITE").await;
    assert_eq!(asks(to_carol.request(), HeaderName::SessionExpires), ["600"]);
    assert!(s.bob.take_queued().await.is_none(), "bob is dialled no more");
    to_carol.respond(422, TOO_SMALL).with_header("Min-SE", "601").await;
    carol.receive("ACK").await;
    let mut again = carol.receive("INVITE").await;
    assert_eq!(asks(again.request(), HeaderName::SessionExpires), ["601"]);
    again.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    call.expect(200).await;
    let mut alice = call.ack().await;
    carol.receive("ACK").await;
    assert_eq!(runs(&s, "b-2"), Some((601, RefreshedBy::Us)));
    let mut bye = alice.bye().await;
    carol.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    let _report = s.finish().await;
}

/// A 422 to the second INVITE is the failure, and so is a first one that states
/// no floor, or none above the interval asked.
#[tokio::test(start_paused = true)]
async fn a_422_that_helps_nobody_is_the_failure() {
    let (s, consulted) = dialling("own-timer-422-twice", CAROL_PORT).await;
    let to = carol(&s).await;
    let (call, _first) = refused_at(&s, "1200").await;
    let mut second = s.bob.receive("INVITE").await;
    second.respond(422, TOO_SMALL).with_header("Min-SE", "1800").await;
    s.bob.receive("ACK").await;
    failed_over(s, to, call).await;
    assert_eq!(consulted.load(Ordering::Relaxed), 1);

    for floor in [None, Some("90"), Some("600")] {
        let (s, consulted) = dialling("own-timer-422-useless", CAROL_PORT).await;
        if floor.is_none() {
            let why = "bob's 422 states no floor: that is the input";
            let rule = WaiverScope::rule("session-expires-at-least-min-se", why);
            s.h.waive(rule.on_party("bob"));
        }
        let to = carol(&s).await;
        let call = invite(&s, &[]).send().await;
        let mut first = s.bob.receive("INVITE").await;
        let refusal = first.respond(422, TOO_SMALL);
        floor.iter().fold(refusal, |r, floor| r.with_header("Min-SE", floor)).await;
        s.bob.receive("ACK").await;
        failed_over(s, to, call).await;
        assert_eq!(consulted.load(Ordering::Relaxed), 1, "{floor:?}");
    }
}

/// bob rang under a dialog before he refused: the dialog ends with his INVITE.
#[tokio::test(start_paused = true)]
async fn a_422_past_an_early_dialog_is_the_failure() {
    let (s, consulted) = dialling("own-timer-422-early", CAROL_PORT).await;
    let to = carol(&s).await;
    let mut call = invite(&s, &[]).send().await;
    let mut first = s.bob.receive("INVITE").await;
    first.respond(180, "Ringing").await;
    call.expect(180).await;
    first.respond(422, TOO_SMALL).with_header("Min-SE", "1200").await;
    s.bob.receive("ACK").await;
    failed_over(s, to, call).await;
    assert_eq!(consulted.load(Ordering::Relaxed), 1);
}

/// alice hung up before bob refused, the CANCEL on its way to him or held for
/// want of a provisional (RFC 3261 §9.1): he is not dialled again.
#[tokio::test(start_paused = true)]
async fn a_cancelled_invite_refused_422_is_not_sent_again() {
    for (name, tries) in [("own-timer-422-cancelled", true), ("own-timer-422-cancel-held", false)] {
        let (s, consulted) = dialling(name, 9).await;
        let mut call = invite(&s, &[]).send().await;
        let mut first = s.bob.receive("INVITE").await;
        if tries {
            first.respond(100, "Trying").await;
        }
        s.h.advance(RELAY_WINDOW).await;
        call.cancel().await.expect(200).await;
        call.expect(487).await;
        if tries {
            s.bob.receive("CANCEL").await.respond(200, "OK").await;
        }
        first.respond(422, TOO_SMALL).with_header("Min-SE", "1200").await;
        s.bob.receive("ACK").await;
        s.h.advance(RELAY_WINDOW).await;
        assert!(s.bob.take_queued().await.is_none(), "{name}");
        assert_eq!(consulted.load(Ordering::Relaxed), 0);
        let _report = s.finish().await;
    }
}

/// Nothing answers the second INVITE, not even a 100: its dead hop is the
/// failure, on its own clock.
#[tokio::test(start_paused = true)]
async fn a_second_invite_nothing_answers_is_the_failure() {
    let (s, consulted) = dialling("own-timer-second-invite-silent", CAROL_PORT).await;
    let to = carol(&s).await;
    let (call, _first) = refused_at(&s, "1200").await;
    s.h.advance(Duration::from_secs(4)).await;
    assert_eq!(consulted.load(Ordering::Relaxed), 0);
    s.h.advance(Duration::from_secs(2)).await;
    settle_until(|| consulted.load(Ordering::Relaxed) == 1).await;
    s.bob.drain_tu().await;
    failed_over(s, to, call).await;
}

/// A 200 of bob's under the tag of his 422, which it follows: his server
/// transaction sends no second final, so it leaves as a datagram.
fn late_200(s: &B2buaScene) -> String {
    let (bob, at) = (s.bob.addr(), s.b2bua.addr);
    let sent = s.h.wire_entries().into_iter().find(|e| e.from == bob && e.to == at);
    let refusal = String::from_utf8_lossy(&sent.expect("bob's 422").raw).to_string();
    let named = ["Via:", "From:", "To:", "Call-ID:", "CSeq:"];
    let of_the_422 = |line: &&str| named.iter().any(|name| line.starts_with(name));
    let lines: Vec<&str> = refusal.split("\r\n").filter(of_the_422).collect();
    format!(
        "SIP/2.0 200 OK\r\n{}\r\nContact: <sip:bob@{bob}>\r\n\
         Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{ANSWER_SDP}",
        lines.join("\r\n"),
        ANSWER_SDP.len(),
    )
}

/// bob answers the INVITE he refused, the second one out: nobody reads it, and
/// his answer to the second sets the call up. Its copy then draws the ACK and
/// the BYE of a dialog the call has no use for (RFC 3261 §13.2.2.4).
#[tokio::test(start_paused = true)]
async fn a_200_to_the_refused_invite_does_not_answer_the_call() {
    let (s, _consulted) = dialling("own-timer-422-then-200", 9).await;
    let why = "bob answers 200 the INVITE he refused 422: that is the input";
    for rule in ["single-final-per-server-txn", "dialog-ended"] {
        s.h.waive(WaiverScope::rule(rule, why).on_party("bob"));
    }
    let (mut call, _first) = refused_at(&s, "1200").await;
    let late = late_200(&s);
    let mut second = s.bob.receive("INVITE").await;
    s.bob.try_send_datagram(late.as_bytes(), s.b2bua.addr).await.expect("the 200 leaves");
    s.h.advance(RELAY_WINDOW).await;
    assert!(s.bob.take_queued().await.is_none(), "no ACK");
    let read = (s.alice.take_queued().await, s.alice.take_queued().await);
    let trying = |m: &SipMessage| matches!(m, SipMessage::Response(r) if r.status() == 100);
    assert!(read.0.as_ref().is_some_and(trying) && read.1.is_none(), "{read:?}");

    second.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    call.expect(200).await;
    let mut alice = call.ack().await;
    assert_eq!(s.bob.receive("ACK").await.request().cseq().seq(), 2);
    s.bob.try_send_datagram(late.as_bytes(), s.b2bua.addr).await.expect("the 200 leaves");
    assert_eq!(s.bob.receive("ACK").await.request().cseq().seq(), 1);
    s.bob.receive("BYE").await.respond(200, "OK").await;
    assert_eq!(runs(&s, "b-1"), Some((1200, RefreshedBy::Us)));
    s.hangup(&mut alice).await;
    let _report = s.finish().await;
}
