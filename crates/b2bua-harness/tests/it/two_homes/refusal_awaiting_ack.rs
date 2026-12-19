//! A refusal awaiting its ACK on the second home (RFC 3261 §14.1 rule 2,
//! §17.2.1). bob, on the south home, re-INVITEs while the node holds an
//! offer toward him, alice's re-INVITE relayed: the node refuses his 491. A
//! service then asks a re-INVITE of its own toward bob, which waits unsent
//! while that 491 awaits his ACK (ADR-0075). A copy of that ACK dave, on the
//! north network, sends the north home while the ACK is in flight releases
//! nothing; the ACK arrives on the south home and the re-INVITE leaves after
//! it, once, its Via on the south home; bob refuses it 488, its answer.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use scenario_harness::Harness;
use sip_message::generators::InDialogMethod;
use sip_message::sniff;

use super::wrong_home::{routes, waive_writing};
use super::{via_at, TwoHomes, ANSWER_SDP, HOME_SOUTH, OFFER_SDP};

/// alice's offer in her re-INVITE: her session's next version.
const ALICE_REOFFER: &str =
    "v=0\r\no=alice 1 2 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=audio 10002 RTP/AVP 0\r\n";
/// bob's offer in the re-INVITE the node refuses, his session's next
/// version.
const BOB_REOFFER: &str =
    "v=0\r\no=bob 1 2 IN IP4 198.51.100.1\r\ns=-\r\nc=IN IP4 198.51.100.1\r\nt=0 0\r\nm=audio 20004 RTP/AVP 0\r\n";
/// bob's answer to alice's re-offer, sent after it.
const BOB_REANSWER: &str =
    "v=0\r\no=bob 1 3 IN IP4 198.51.100.1\r\ns=-\r\nc=IN IP4 198.51.100.1\r\nt=0 0\r\nm=audio 20002 RTP/AVP 0\r\n";

/// How long the fabric holds bob's ACKs.
const ACK_HELD: Duration = Duration::from_millis(1_500);

/// How long after the service's ask bob is checked for its re-INVITE:
/// before [`ACK_HELD`] ends.
const CHECKED: Duration = Duration::from_millis(500);

/// A service that answers alice's MESSAGE itself and asks a re-INVITE of its
/// own toward the callee, one that takes retries.
mod resync {
    use b2bua::rules::{
        Match, RuleAction, RuleCall, RuleContext, RuleDefinition, RuleHandleResult, ServiceDef,
        ServiceSeed, SERVICE_LAYER,
    };
    use call::Direction;

    fn send(ctx: &RuleContext) -> Option<RuleHandleResult> {
        let callee = ctx.call.b_legs().first()?.leg_id.clone();
        Some(RuleHandleResult::new(vec![
            RuleAction::Respond {
                status: 200,
                reason: "OK".into(),
                body: vec![],
                content_type: None,
            },
            RuleAction::SendReinvite {
                leg_id: callee,
                body: None,
                add_headers: vec![],
                retry_refused: true,
            },
        ]))
    }

    fn rules() -> Vec<RuleDefinition> {
        vec![RuleDefinition {
            id: "resync-send",
            layer: SERVICE_LAYER,
            overrides: &[],
            matcher: Match::request().method("MESSAGE").direction(Direction::FromA),
            handle: send,
            machine: None,
            active_states: &[],
            transitions: &[],
            effects: &[],
            teardown: false,
        }]
    }

    fn init(_call: &RuleCall) -> Option<ServiceSeed> {
        None
    }

    pub fn service_def() -> ServiceDef {
        ServiceDef { id: "resync", init, rules }
    }
}

/// A fabric that holds every ACK `bob` sends [`ACK_HELD`].
fn bobs_acks_held(bob: SocketAddr) -> sip_net_testkit::SendDelay {
    Arc::new(move |src, _dst, datagram| {
        (src == bob && datagram.starts_with(b"ACK ")).then_some(ACK_HELD)
    })
}

#[tokio::test(start_paused = true)]
async fn a_refusal_awaiting_its_ack_on_the_second_home_holds_the_nodes_reinvite_until_it() {
    let bob_at: SocketAddr = "198.51.100.1:5060".parse().unwrap();
    let h = Harness::with_transit_delay_and_send_delay(
        "two-homes-refusal-awaiting-ack",
        1,
        bobs_acks_held(bob_at),
    );
    let run = TwoHomes::start_on(h, routes, |sut| {
        sut.services(vec![resync::service_def()]).tune(|c| c.keepalive_interval_sec = 3_600)
    })
    .await;
    let (alice, bob) = (&run.alice, &run.bob);
    let mut call = alice.invite(bob).with_sdp(OFFER_SDP).through(run.sut.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    call.expect(200).await;
    let mut alices = call.ack().await;
    bob.receive("ACK").await;
    let mut bobs = uas.dialog();

    let mut alice_reinvite = alices.reinvite(Some(ALICE_REOFFER)).await;
    let mut relayed = bob.receive("INVITE").await;
    let mut refused = bobs.reinvite(Some(BOB_REOFFER)).await;
    refused.expect(491).await;
    relayed.respond(200, "OK").with_sdp(BOB_REANSWER).await;
    alice_reinvite.expect(200).await;
    alices.ack(None).await;
    bob.receive("ACK").await;

    alices.request(InDialogMethod::Message, None).await.expect(200).await;
    let acks: Vec<Vec<u8>> = run
        .h
        .wire_entries()
        .into_iter()
        .filter(|e| e.from == bob.addr() && sniff::req_method(&e.raw).as_deref() == Some("ACK"))
        .map(|e| e.raw)
        .collect();
    let [ack_of_491] = acks.as_slice() else { panic!("bob's ACK to the 491 is in flight") };
    waive_writing(&run, "dave");
    run.dave.try_send_datagram(ack_of_491, run.sut.addr).await.expect("the copy leaves");
    run.h.advance(CHECKED).await;
    assert!(
        bob.try_receive_tolerating("INVITE", &[]).await.is_none(),
        "no re-INVITE of the node's reaches bob while his ACK is in flight, its copy on the \
         north home taken for nothing",
    );
    assert!(run.dave.take_queued().await.is_none(), "the copy on the north home draws nothing");

    let mut resync = bob.receive("INVITE").await;
    assert_eq!(via_at(resync.request().top_via()), HOME_SOUTH, "it leaves the south home");
    resync.respond(488, "Not Acceptable Here").await;
    bob.receive("ACK").await;
    run.h.advance(ACK_HELD * 2).await;
    assert!(
        bob.take_queued().await.is_none(),
        "one re-INVITE: the repeats of bob's ACK to the 491's repeats send nothing more",
    );
    assert!(alice.take_queued().await.is_none(), "nor anything toward alice");

    let mut bye = alices.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    run.finish().await;
}
