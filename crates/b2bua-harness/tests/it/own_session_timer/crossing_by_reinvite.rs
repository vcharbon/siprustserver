//! The stack's refresh by re-INVITE crossing the peer's own re-INVITE.

use std::time::Duration;

use call::{RefreshedBy, TimerType};
use scenario_harness::callflow::{ANSWER_SDP, OFFER_SDP};
use sip_message::generators::InDialogMethod;

use super::timed::{due_in, every, runs, scene, up, RELAY_WINDOW};

const HALF: Duration = Duration::from_secs(300);
/// Past the longest wait before the stack's retry (RFC 3261 §14.1).
const RETRIED: Duration = Duration::from_secs(4);
const WITHOUT_UPDATE: (&str, &str) = ("Allow", "INVITE, ACK, CANCEL, BYE");

/// Each refuses the other's 491 (RFC 3261 §14.2). The stack's retry refreshes
/// the session; bob's, whose 2xx states `asked` back, then does, and the next
/// refresh, where it is still the stack's, is due from that 2xx.
async fn crosses(name: &str, asked: &str, refresher: RefreshedBy) {
    let s = scene(name, None, every(600)).await;
    let mut call = up(&s, &[], &[WITHOUT_UPDATE]).await;
    s.h.advance(HALF).await;
    let mut ours = s.bob.receive("INVITE").await;
    let mut his = call.bob.send_request(InDialogMethod::Invite).with_sdp(ANSWER_SDP).send().await;
    his.expect(491).await;
    ours.respond(491, "Request Pending").await;
    s.bob.receive("ACK").await;
    s.h.advance(RETRIED).await;
    let mut again = s.bob.receive("INVITE").await;
    again.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    s.bob.receive("ACK").await;
    assert_eq!(runs(&s, "b-1"), Some((600, RefreshedBy::Us)));

    let his = call.bob.send_request(InDialogMethod::Invite).with_sdp(ANSWER_SDP);
    let his = his.with_header("Supported", "timer").with_header("Session-Expires", asked);
    let mut his = his.with_header(WITHOUT_UPDATE.0, WITHOUT_UPDATE.1).send().await;
    s.alice.receive("INVITE").await.respond(200, "OK").with_sdp(OFFER_SDP).await;
    his.expect(200).await;
    call.bob.ack(None).await;
    s.alice.receive("ACK").await;
    s.h.advance(RELAY_WINDOW).await;
    assert_eq!(runs(&s, "b-1"), Some((600, refresher)));
    let ours = refresher == RefreshedBy::Us;
    assert_eq!(due_in(&s, "b-1", &TimerType::SessionRefresh).is_some(), ours);
    s.h.advance(Duration::from_secs(298)).await;
    assert!(s.bob.take_queued().await.is_none(), "his 2xx refreshed the session");
    s.h.advance(Duration::from_secs(2)).await;
    if ours {
        s.bob.receive("INVITE").await.respond(200, "OK").with_sdp(ANSWER_SDP).await;
        s.bob.receive("ACK").await;
    }
    assert!(s.bob.take_queued().await.is_none(), "one refresher");
    s.hangup(&mut call.alice).await;
    let _report = s.finish().await;
}

#[tokio::test(start_paused = true)]
async fn our_refresh_by_reinvite_crosses_the_peers_reinvite() {
    crosses("own-timer-reinvites-cross-ours", "600;refresher=uas", RefreshedBy::Us).await;
    crosses("own-timer-reinvites-cross-his", "600;refresher=uac", RefreshedBy::Peer).await;
}
