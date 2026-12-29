//! A callee that has sent no more than a 100: whoever else learned the identifiers of the
//! leg answers it in nobody's place, and does not become the party it is with.

use super::*;

/// The leg to bob as the INVITE he received names it.
struct HisLeg {
    target: String,
    from: String,
    to: String,
    call_id: String,
    cseq: u32,
}

impl HisLeg {
    fn of(ringing: &scenario_harness::ServerTxn) -> Self {
        let invite = ringing.request();
        let stated = |name: HeaderName| invite.raw_text(name).next().expect("stated").to_string();
        let contact = stated(HeaderName::Contact);
        Self {
            target: contact.trim_start_matches('<').split('>').next().unwrap().to_string(),
            from: stated(HeaderName::From),
            to: stated(HeaderName::To),
            call_id: invite.call_id().as_str().to_string(),
            cseq: invite.cseq().seq(),
        }
    }

    /// The 200 to his INVITE, on a branch nobody sent.
    fn answered_by_mallory(&self) -> String {
        let Self { from, to, call_id, cseq, .. } = self;
        format!(
            "SIP/2.0 200 OK\r\nVia: SIP/2.0/TCP {NODE};branch=z9hG4bK-invented\r\n\
             From: {from}\r\nTo: {to};tag=mallory\r\nCall-ID: {call_id}\r\n\
             CSeq: {cseq} INVITE\r\nContact: <sip:m@192.0.2.7>\r\n\
             Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{ANSWER_SDP}",
            ANSWER_SDP.len()
        )
    }

    fn asked_by_mallory(&self) -> String {
        let Self { target, from, to, call_id, .. } = self;
        format!(
            "INFO {target} SIP/2.0\r\nVia: SIP/2.0/TCP 192.0.2.7:5060;branch=z9hG4bK-m\r\n\
             Max-Forwards: 70\r\nFrom: {to};tag=mallory\r\nTo: {from}\r\nCall-ID: {call_id}\r\n\
             CSeq: 7 INFO\r\nContent-Length: 0\r\n\r\n"
        )
    }
}

/// Alice calls bob, who sends a 100 alone.
async fn dialled(s: &mut Scene) -> (HisLeg, scenario_harness::ServerTxn) {
    s.alice.send(invite("up", SOMEONE, "1")).await;
    let mut ringing = s.bob.receive("INVITE").await;
    ringing.respond(100, "Trying").await;
    s.h.advance(Duration::from_millis(200)).await;
    (HisLeg::of(&ringing), ringing)
}

/// Bob answers, and alice hangs up: the leg is still his.
async fn he_answers_and_she_hangs_up(s: &mut Scene, mut ringing: scenario_harness::ServerTxn) {
    ringing.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    let ok = s.alice.answered(200, "INVITE").await;
    let (target, to) = target_and_to(&ok);
    let hers = Names { target, to };
    s.alice.send(hers.sent("ACK", 1, "2")).await;
    s.bob.receive("ACK").await;
    s.hangs_up(&hers).await;
}

#[tokio::test(start_paused = true)]
async fn nobody_else_answers_for_a_callee_that_has_not_answered() {
    for told in EITHER_WAY {
        let mut s = Scene::told(told, "known-peers-answers-for-him").await;
        s.mallory_breaks(&["response-echoes-request-via", "unacked-2xx-not-cleared"]);
        let why = "a 200 of who was never asked makes no dialog";
        let unacknowledged = WaiverScope::rule("no-ack-to-dialog-creating-2xx", why);
        s.h.waive(unacknowledged.on_party("b2bua"));
        let (his, ringing) = dialled(&mut s).await;
        s.mallory.write(&his.answered_by_mallory()).await;
        assert_eq!(s.mallory.heard().await, Vec::<String>::new(), "{told:?}: not even an ACK");
        assert_eq!(s.alice.heard().await, Vec::<String>::new(), "{told:?}");
        let found = u64::from(told == Told::ByZone);
        assert_eq!(s.of_others(), (0, found), "{told:?}");
        he_answers_and_she_hangs_up(&mut s, ringing).await;
        s.finish().await;
    }
}

#[tokio::test(start_paused = true)]
async fn nobody_else_takes_the_leg_of_a_callee_that_has_not_answered() {
    for told in EITHER_WAY {
        let mut s = Scene::told(told, "known-peers-takes-his-leg").await;
        let (his, ringing) = dialled(&mut s).await;
        s.mallory.write(&his.asked_by_mallory()).await;
        s.mallory.answered(481, "INFO").await;
        assert_eq!(s.of_others(), (1, 0), "{told:?}");
        he_answers_and_she_hangs_up(&mut s, ringing).await;
        s.finish().await;
    }
}
