//! What the stack sends on account of a session timer of its own (RFC 4028,
//! ADR-0094) offers a description that names the relay already, the one the peer
//! holds or the one it refused for its interval alone: the relay is told nothing
//! of it, and the media goes where it went.

use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{NewCallResponse, ScriptedDecisionEngine};
use b2bua_harness::B2buaSut;
use call::features::{SessionTimer, SessionTimers};
use media_harness::ClipName;

use crate::hold::reoffer;
use crate::scene::{Anchored, ALICE_MEDIA, ANSWER, BOB_MEDIA, OFFER};

const EVERY: SessionTimer = SessionTimer { interval_sec: 90, min_se_sec: 90 };
const WITHOUT_UPDATE: &str = "INVITE, ACK, CANCEL, BYE";

/// A call each side of which runs [`EVERY`].
async fn timed(name: &str) -> Anchored {
    Anchored::with(name, 4, |bob| {
        let decide = move |_: &_| {
            let mut route = route_to("127.0.0.1", bob);
            let timers = SessionTimers { caller: Some(EVERY), callee: Some(EVERY) };
            route.features.session_timers = Some(timers);
            NewCallResponse::Route(route)
        };
        B2buaSut::builder(Arc::new(ScriptedDecisionEngine::builder().fallback(decide).build()))
            .tune(|c| c.keepalive_interval_sec = 3600)
    })
    .await
}

#[tokio::test(start_paused = true)]
async fn a_refresh_by_reinvite_tells_the_relay_nothing() {
    let anchored = timed("anchored-refresh").await;
    let s = &anchored.scene;
    let alice = anchored.player("alice-media", ALICE_MEDIA).await;
    let bob = anchored.player("bob-media", BOB_MEDIA).await;
    let invite = s.alice.invite(&s.bob).with_sdp(OFFER).with_header("Allow", WITHOUT_UPDATE);
    let mut call = invite.through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    let to_bob = uas.request().sdp().expect("the offer he holds").to_vec();
    uas.respond(200, "OK").with_sdp(ANSWER).with_header("Allow", WITHOUT_UPDATE).await;
    let to_alice = call.expect(200).await.sdp().expect("the answer she holds").to_vec();
    let mut dialog = call.ack().await;
    s.bob.receive("ACK").await;
    let heard = (Some(ClipName::Bob), Some(ClipName::Alice));
    assert_eq!(anchored.exchange(&alice, &bob).await, heard);
    let told = anchored.commands();

    s.h.advance(Duration::from_secs(43)).await;
    for (party, held, answer) in [(&s.alice, &to_alice, OFFER), (&s.bob, &to_bob, ANSWER)] {
        let mut refresh = party.receive("INVITE").await;
        assert_eq!(refresh.request().sdp(), Some(held.as_slice()));
        refresh.respond(200, "OK").with_sdp(answer).with_header("Allow", WITHOUT_UPDATE).await;
        party.receive("ACK").await;
    }
    assert_eq!(anchored.commands(), told, "the relay is told nothing of a refresh");
    assert_eq!(anchored.exchange(&alice, &bob).await, heard);
    let next = OFFER.replace(" 2890844526 IN", " 2890844527 IN") + "a=sendrecv\r\n";
    let answered = ANSWER.replace(" 2808844564 IN", " 2808844565 IN") + "a=sendrecv\r\n";
    reoffer(&anchored, &mut dialog, &next, &answered).await;
    assert_eq!(anchored.exchange(&alice, &bob).await, heard);
    alice.stop().await;
    bob.stop().await;
    s.hangup(&mut dialog).await;
    anchored.finish().await;
}

/// bob refuses the interval of the INVITE that dials him: the one sent again
/// offers the same relay address, and his answer to it sets the media up.
#[tokio::test(start_paused = true)]
async fn an_invite_sent_again_after_a_422_tells_the_relay_nothing() {
    let anchored = timed("anchored-dialled-again").await;
    let s = &anchored.scene;
    let alice = anchored.player("alice-media", ALICE_MEDIA).await;
    let bob = anchored.player("bob-media", BOB_MEDIA).await;
    let invite = s.alice.invite(&s.bob).with_sdp(OFFER);
    let mut call = invite.through(s.b2bua.addr).send().await;
    let mut first = s.bob.receive("INVITE").await;
    let told = anchored.commands();
    let refusal = first.respond(422, "Session Interval Too Small");
    refusal.with_header("Min-SE", "1200").await;
    s.bob.receive("ACK").await;
    let mut second = s.bob.receive("INVITE").await;
    assert_eq!(second.request().sdp(), first.request().sdp());
    assert_eq!(anchored.commands(), told, "the relay is told nothing of the second INVITE");
    second.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    s.bob.receive("ACK").await;
    let heard = (Some(ClipName::Bob), Some(ClipName::Alice));
    assert_eq!(anchored.exchange(&alice, &bob).await, heard);
    alice.stop().await;
    bob.stop().await;
    s.hangup(&mut dialog).await;
    anchored.finish().await;
}
