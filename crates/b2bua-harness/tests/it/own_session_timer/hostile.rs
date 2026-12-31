//! Values of the timer meant to break it: a floor of 136 years, and a 2xx whose
//! `Session-Expires` ingress refuses.

use call::{RefreshedBy, TimerType};
use scenario_harness::callflow::{ANSWER_SDP, OFFER_SDP};
use scenario_harness::WaiverScope;
use sip_message::generators::InDialogMethod;
use sip_message::header::HeaderName;

use super::timed::{
    asks, due_in, every, invite, reinvite, runs, scene, states, up, HE_REFRESHES, RELAY_WINDOW,
    SHE_REFRESHES,
};

const FOREVER: &str = "4294967295";

/// alice's INVITE and bob's 422 each state the longest floor a header holds:
/// each leg runs it from then on, its deadlines within the engine's longest
/// delay, and the other leg reads nothing of it.
#[tokio::test(start_paused = true)]
async fn the_longest_floor_binds_its_own_leg_alone() {
    let s = scene("own-timer-longest-floor", every(600), every(600)).await;
    let longest = b2bua_sdk::timer_delay::MAX_DELAY_MS / 1000;
    let mut call = up(&s, &[("Supported", "timer"), ("Min-SE", FOREVER)], HE_REFRESHES).await;
    assert_eq!(asks(&call.at_bob, HeaderName::SessionExpires), ["600"]);
    assert_eq!(
        states(&call.at_alice, HeaderName::SessionExpires),
        [format!("{FOREVER};refresher=uas")]
    );
    assert_eq!(runs(&s, "a"), Some((u32::MAX, RefreshedBy::Us)));
    assert_eq!(due_in(&s, "a", &TimerType::SessionExpiry), Some(longest));
    assert_eq!(runs(&s, "b-1"), Some((600, RefreshedBy::Peer)));

    let request = call.alice.send_request(InDialogMethod::Invite).with_sdp(OFFER_SDP);
    let mut refresh = request.send().await;
    let mut taken = s.bob.receive("INVITE").await;
    taken.respond(422, "Session Interval Too Small").with_header("Min-SE", FOREVER).await;
    s.bob.receive("ACK").await;
    refresh.expect(500).await;
    let answered = [("Require", "timer"), ("Session-Expires", "4294967295;refresher=uas")];
    let (at_bob, _) = reinvite(&mut call.alice, &s.bob, &[], &answered).await;
    assert_eq!(asks(&at_bob, HeaderName::MinSe), [FOREVER]);
    assert_eq!(runs(&s, "b-1"), Some((u32::MAX, RefreshedBy::Peer)));
    assert_eq!(due_in(&s, "b-1", &TimerType::SessionExpiry), Some(longest));

    s.hangup(&mut call.alice).await;
    let _report = s.finish().await;
}

/// bob's 200 whose `Session-Expires` is no 32-bit number, or is there twice, is
/// refused with the message: no session starts on it, and the 200 he sends as
/// it should be starts one.
#[tokio::test(start_paused = true)]
async fn a_2xx_whose_interval_does_not_read_is_no_answer() {
    let refused = ["abc", "99999999999", "600\r\nSession-Expires: 900"];
    let s = scene("own-timer-unreadable-2xx", None, every(600)).await;
    let why = "bob answers three times with a 200 no reader accepts, which the stack neither \
               takes nor ACKs: that is the input";
    for rule in ["rung-byte-identical", "unacked-2xx-not-cleared"] {
        s.h.waive(WaiverScope::rule(rule, why).on_party("bob"));
    }
    let mut call = invite(&s, SHE_REFRESHES).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    let copied = |name: HeaderName| uas.request().raw(name).next().expect("a line").to_string();
    let (via, from, to) =
        (copied(HeaderName::Via), copied(HeaderName::From), copied(HeaderName::To));
    let (call_id, cseq) = (copied(HeaderName::CallId), copied(HeaderName::CSeq));
    for value in refused {
        let wire = format!(
            "SIP/2.0 200 OK\r\nVia: {via}\r\nFrom: {from}\r\nTo: {to};tag=bob-unread\r\n\
             Call-ID: {call_id}\r\nCSeq: {cseq}\r\nContact: <sip:bob@{}>\r\n\
             Session-Expires: {value}\r\nContent-Type: application/sdp\r\n\
             Content-Length: {}\r\n\r\n{ANSWER_SDP}",
            s.bob.addr(),
            ANSWER_SDP.len(),
        );
        s.bob.try_send_datagram(wire.as_bytes(), s.b2bua.addr).await.expect("the 200 leaves");
    }
    s.h.advance(RELAY_WINDOW).await;
    assert_eq!(runs(&s, "b-1"), None);

    let ok = uas.respond(200, "OK").with_sdp(ANSWER_SDP);
    HE_REFRESHES.iter().fold(ok, |r, (name, value)| r.with_header(name, value)).await;
    call.expect(200).await;
    let mut alice = call.ack().await;
    s.bob.receive("ACK").await;
    assert_eq!(runs(&s, "b-1"), Some((600, RefreshedBy::Peer)));
    s.hangup(&mut alice).await;
    let _report = s.finish().await;
}
