//! The stack's refresh beside another exchange on the same dialog: it waits
//! for one open, and one that crosses it leaves one session with one refresher.

use std::time::Duration;

use call::{RefreshedBy, TimerType};
use scenario_harness::callflow::{ANSWER_SDP, OFFER_SDP};
use sip_message::generators::InDialogMethod;
use sip_message::header::HeaderName;

use super::timed::{asks, due_in, runs, we_refresh_bob, RELAY_WINDOW};

const HALF: Duration = Duration::from_secs(300);
const STEP: Duration = Duration::from_secs(10);

/// alice's re-INVITE rings at bob as his refresh is due: no UPDATE leaves
/// before his final, whose 2xx is the refresh.
#[tokio::test(start_paused = true)]
async fn a_refresh_due_during_an_exchange_is_that_exchanges_2xx() {
    let (s, mut call) = we_refresh_bob("own-timer-refresh-waits").await;
    s.h.advance(Duration::from_secs(290)).await;
    let mut hers = call.alice.send_request(InDialogMethod::Invite).with_sdp(OFFER_SDP).send().await;
    let mut taken = s.bob.receive("INVITE").await;
    taken.respond(180, "Ringing").await;
    s.h.advance(Duration::from_secs(25)).await;
    let early = s.bob.take_queued().await;
    assert!(early.is_none(), "the dialog is hers: {early:?}");
    assert_eq!(due_in(&s, "b-1", &TimerType::SessionRefresh), Some(5));

    taken.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    hers.expect(180).await;
    hers.expect(200).await;
    call.alice.ack(None).await;
    s.bob.receive("ACK").await;
    s.h.advance(Duration::from_secs(290)).await;
    let early = s.bob.take_queued().await;
    assert!(early.is_none(), "his 2xx refreshed it: {early:?}");
    s.h.advance(STEP).await;
    s.bob.receive("UPDATE").await.respond(200, "OK").await;
    s.hangup(&mut call.alice).await;
    let _report = s.finish().await;
}

/// The same re-INVITE refused: the refresh that waited leaves within a step.
#[tokio::test(start_paused = true)]
async fn a_refresh_due_during_an_exchange_waits() {
    let (s, mut call) = we_refresh_bob("own-timer-refresh-waited").await;
    s.h.advance(Duration::from_secs(290)).await;
    let mut hers = call.alice.send_request(InDialogMethod::Invite).with_sdp(OFFER_SDP).send().await;
    let mut taken = s.bob.receive("INVITE").await;
    taken.respond(180, "Ringing").await;
    s.h.advance(Duration::from_secs(25)).await;
    let early = s.bob.take_queued().await;
    assert!(early.is_none(), "the dialog is hers: {early:?}");
    taken.respond(486, "Busy Here").await;
    s.bob.receive("ACK").await;
    hers.expect(180).await;
    hers.expect(486).await;
    s.h.advance(STEP).await;
    s.bob.receive("UPDATE").await.respond(200, "OK").await;
    s.h.advance(RELAY_WINDOW).await;
    assert!(s.bob.take_queued().await.is_none(), "one refresh leaves");
    assert_eq!(due_in(&s, "b-1", &TimerType::SessionExpiry), Some(568));
    s.hangup(&mut call.alice).await;
    let _report = s.finish().await;
}

/// bob's re-INVITE crosses the stack's UPDATE, which he refuses 491. Its 2xx,
/// stating `asked` back, is the refresh: his refusal asks for no other, and
/// the next one, where it is still the stack's, is due from that 2xx.
async fn crosses(name: &str, asked: &str, refresher: RefreshedBy) {
    let (s, mut call) = we_refresh_bob(name).await;
    s.h.advance(HALF).await;
    let mut ours = s.bob.receive("UPDATE").await;
    let his = call.bob.send_request(InDialogMethod::Invite).with_sdp(ANSWER_SDP);
    let his = his.with_header("Supported", "timer").with_header("Session-Expires", asked);
    let mut his = his.send().await;
    let mut at_alice = s.alice.receive("INVITE").await;
    at_alice.respond(200, "OK").with_sdp(OFFER_SDP).await;
    his.expect(200).await;
    call.bob.ack(None).await;
    s.alice.receive("ACK").await;
    ours.respond(491, "Request Pending").await;
    s.h.advance(RELAY_WINDOW).await;

    assert_eq!(runs(&s, "b-1"), Some((600, refresher)));
    s.h.advance(Duration::from_secs(298)).await;
    let early = s.bob.take_queued().await;
    assert!(early.is_none(), "his 2xx refreshed the session: {early:?}");
    s.h.advance(Duration::from_secs(2)).await;
    if refresher == RefreshedBy::Us {
        s.bob.receive("UPDATE").await.respond(200, "OK").await;
        s.h.advance(RELAY_WINDOW).await;
    }
    let more = s.bob.take_queued().await;
    assert!(more.is_none(), "one refresher: {more:?}");
    s.hangup(&mut call.alice).await;
    let _report = s.finish().await;
}

#[tokio::test(start_paused = true)]
async fn our_refresh_crosses_the_peers_reinvite() {
    crosses("own-timer-crossed-ours", "600;refresher=uas", RefreshedBy::Us).await;
    crosses("own-timer-crossed-his", "600;refresher=uac", RefreshedBy::Peer).await;
}

/// bob's own UPDATE crosses the stack's: each is answered 200, no party
/// refuses the other's, and the last 2xx says who refreshes.
#[tokio::test(start_paused = true)]
async fn two_refreshes_cross() {
    let (s, mut call) = we_refresh_bob("own-timer-crossed-updates").await;
    s.h.advance(HALF).await;
    let mut ours = s.bob.receive("UPDATE").await;
    let his = call.bob.send_request(InDialogMethod::Update).with_header("Supported", "timer");
    let mut his = his.with_header("Session-Expires", "600;refresher=uac").send().await;
    let ok = his.expect(200).await;
    assert_eq!(ok.raw(HeaderName::SessionExpires).collect::<Vec<_>>(), ["600;refresher=uac"]);
    assert_eq!(due_in(&s, "b-1", &TimerType::SessionRefresh), None);
    assert_eq!(asks(ours.request(), HeaderName::SessionExpires), ["600;refresher=uac"]);
    ours.respond(200, "OK").with_header("Session-Expires", "600;refresher=uac").await;
    s.h.advance(RELAY_WINDOW).await;
    assert_eq!(runs(&s, "b-1"), Some((600, RefreshedBy::Us)));
    assert_eq!(due_in(&s, "b-1", &TimerType::SessionRefresh), Some(300));
    assert!(s.alice.take_queued().await.is_none(), "neither is hers to read");
    s.hangup(&mut call.alice).await;
    let _report = s.finish().await;
}
