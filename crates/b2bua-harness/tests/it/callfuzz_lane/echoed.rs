//! A party repeating itself past the B2BUA's default message cap, on the
//! lane's scene: a call with an echo party runs to its caller's BYE, a call
//! without one ends on the cap.

use std::time::Duration;

use b2bua::config::B2buaConfig;
use b2bua_harness::B2buaScene;
use scenario_harness::callflow::{hangup, ANSWER_SDP, OFFER_SDP};
use scenario_harness::echo::ECHO_PACES;
use scenario_harness::{Agent, Dialog, Harness, ServerTxn, StepError};

/// The re-INVITEs bob answers: with the first INVITE's, as many 200s as the
/// B2BUA still acknowledges copies of on one dialog.
const REOFFERS: usize = call::EARLIER_ACKS_PER_DIALOG;

/// One hop's delay, short against bob's pace: his copies of one 200 come
/// little more than that pace apart.
const TRANSIT_MS: u64 = 10;

/// The time bob's echoes run: inside the first keepalive interval (30 s) and
/// the 64·T1 the B2BUA answers his copies for.
const ECHOING: Duration = Duration::from_secs(28);

/// How often bob reads his socket: above a round trip.
const READ_EVERY: Duration = Duration::from_millis(50);

/// The next `method` request `bob` receives, past the ACKs his repeats draw.
async fn next_request(bob: &Agent, method: &str) -> ServerTxn {
    loop {
        match bob.try_receive(method).await {
            Ok(request) => return request,
            Err(StepError::WrongMethod { got, .. }) if got == "ACK" => {}
            Err(other) => panic!("bob awaits a {method}: {other:?}"),
        }
    }
}

/// Bob takes what reaches him over `span`, or until the message cap ends the
/// call: its BYE stays queued.
async fn bob_reads_for(scene: &B2buaScene, span: Duration) {
    for _ in 0..span.as_millis() / READ_EVERY.as_millis() {
        scene.h.advance(READ_EVERY).await;
        if scene.b2bua.metrics().message_cap_terminated_total() > 0 {
            return;
        }
        scene.bob.drain().await;
    }
}

/// The call `name` on the lane's scene for `echoes`, bob echoing his 200s at
/// the slower pace over [`ECHOING`]: his repeats alone pass the default cap
/// within one keepalive interval.
async fn call_bob_echoes_on(name: &str, echoes: bool) -> (B2buaScene, Dialog) {
    let net = Harness::with_transit_delay(name, TRANSIT_MS);
    net.echo_party("bob", ECHO_PACES[1]);
    let (scene, _charlie) = super::scene_on(&super::Family::Cell.draw(0), net, echoes).await;
    let mut dialog = scene.establish().await;
    for _ in 0..REOFFERS {
        let mut reinvite = dialog.reinvite(Some(OFFER_SDP)).await;
        next_request(&scene.bob, "INVITE").await.respond(200, "OK").with_sdp(ANSWER_SDP).await;
        reinvite.expect(200).await;
        dialog.ack(None).await;
    }
    bob_reads_for(&scene, ECHOING).await;
    (scene, dialog)
}

/// On a call with an echo party, bob's repeats pass the default cap, no
/// message of his reaches `ECHO_CAP`, and alice's BYE ends the call.
#[tokio::test(start_paused = true)]
async fn an_echo_party_s_repeats_do_not_end_a_long_call() {
    let (scene, mut dialog) = call_bob_echoes_on("callfuzz-echo-past-the-message-cap", true).await;
    let (_, tally) = scene.h.end_echoes().pop().expect("bob is an echo party");
    bob_reads_for(&scene, READ_EVERY).await;
    assert!(u64::from(tally.echoes) > B2buaConfig::default().max_messages_per_call, "{tally:?}");
    assert_eq!(tally.overrun, None);
    assert_eq!(scene.b2bua.metrics().message_cap_terminated_total(), 0);

    hangup(&mut dialog, &scene.bob).await;
    scene.finish().await;
}

/// On a call the lane drew no echo party for, the same repeats meet the
/// default cap: the B2BUA ends the call with a BYE to each party.
#[tokio::test(start_paused = true)]
async fn the_default_message_cap_ends_a_call_drawn_without_an_echo_party() {
    b2bua_harness::one_worker("a call's messages are counted by the process");
    let (scene, _dialog) = call_bob_echoes_on("callfuzz-default-message-cap", false).await;
    assert_eq!(scene.b2bua.metrics().message_cap_terminated_total(), 1);
    scene.h.end_echoes();

    scene.alice.receive("BYE").await.respond(200, "OK").await;
    next_request(&scene.bob, "BYE").await.respond(200, "OK").await;
    scene.finish().await;
}
