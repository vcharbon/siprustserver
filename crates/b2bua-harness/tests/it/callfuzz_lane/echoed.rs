//! A call whose echo party repeats itself past the B2BUA's default message
//! cap, on the lane's scene, runs to its caller's BYE.

use std::time::Duration;

use b2bua::config::B2buaConfig;
use b2bua_harness::B2buaScene;
use scenario_harness::callflow::{hangup, ANSWER_SDP, OFFER_SDP};
use scenario_harness::echo::ECHO_PACES;
use scenario_harness::{Agent, Harness, ServerTxn, StepError};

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

/// The next INVITE `bob` receives, past the ACKs his repeats draw.
async fn next_invite(bob: &Agent) -> ServerTxn {
    loop {
        match bob.try_receive("INVITE").await {
            Ok(invite) => return invite,
            Err(StepError::WrongMethod { got, .. }) if got == "ACK" => {}
            Err(other) => panic!("bob awaits an INVITE: {other:?}"),
        }
    }
}

/// Bob takes what reaches him over `span`.
async fn bob_reads_for(scene: &B2buaScene, span: Duration) {
    for _ in 0..span.as_millis() / READ_EVERY.as_millis() {
        scene.h.advance(READ_EVERY).await;
        scene.bob.drain().await;
    }
}

/// Bob echoes his 200s at the slower pace until his repeats alone are past the
/// cap of a call without an echo party, all within one keepalive interval; no
/// message of his reaches `ECHO_CAP`, and alice's BYE ends the call.
#[tokio::test(start_paused = true)]
async fn an_echo_party_s_repeats_do_not_end_a_long_call() {
    let net = Harness::with_transit_delay("callfuzz-echo-past-the-message-cap", TRANSIT_MS);
    net.echo_party("bob", ECHO_PACES[1]);
    let (scene, _charlie) = super::scene_on(net, true).await;
    let mut dialog = scene.establish().await;
    for _ in 0..REOFFERS {
        let mut reinvite = dialog.reinvite(Some(OFFER_SDP)).await;
        next_invite(&scene.bob).await.respond(200, "OK").with_sdp(ANSWER_SDP).await;
        reinvite.expect(200).await;
        dialog.ack(None).await;
    }
    bob_reads_for(&scene, ECHOING).await;
    let (_, tally) = scene.h.end_echoes().pop().expect("bob is an echo party");
    bob_reads_for(&scene, READ_EVERY).await;
    assert!(u64::from(tally.echoes) > B2buaConfig::default().max_messages_per_call, "{tally:?}");
    assert_eq!(tally.overrun, None);
    assert_eq!(scene.b2bua.metrics().message_cap_terminated_total(), 0);

    hangup(&mut dialog, &scene.bob).await;
    scene.finish().await;
}
