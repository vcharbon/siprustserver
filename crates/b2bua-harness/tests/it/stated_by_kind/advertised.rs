//! Advertisements by message kind on the wire: a kind's halves stand on the
//! message it names at each point the stack mints an advertisement, the
//! face's own halves beside them; every other message keeps the face's set or
//! the relayed one. Each scene gives the face, the kind and the peer values
//! that differ, so a mint point reading the wrong kind changes the wire.

use std::time::Duration;

use b2bua::decision::RouteDecision;
use call::features::{
    AdvertiseCapabilitiesFeature, AdvertisedCapabilities, KindAdvertisement, RelayFirst18xStrategy,
    RelayFirst18xTo180Feature,
};
use call::message_kind::{Face, MessageKind, RequestKind, Statuses};
use scenario_harness::Inbound;

use super::{
    answers_to_the_dialog_creating_invite, nth, scene, scene_with, sent, tokens, Sent,
    ALICE_REANSWER, ALICE_REOFFER, ANSWER, BOB_REANSWER, BOB_REOFFER, OFFER,
};
use crate::common::fork_answer as fork;

/// The originator face's `Supported`, the 2xx kind's, the re-INVITE 2xx
/// kind's and the re-INVITE kind's.
const FACE: &str = "path";
const ANSWERED: &str = "replaces";
const REANSWERED: &str = "histinfo";
const REOFFERED: &str = "norefersub";
/// What the callee advertises on its own messages.
const PEER: &str = "gruu";

fn supported(supported: &str) -> AdvertisedCapabilities {
    AdvertisedCapabilities { allow: None, supported: tokens(&[supported]), accept: None }
}

/// The originator face declares `Supported: path`; the 2xx to her INVITE
/// declares `Supported: replaces` and `Accept: application/sdp`, the 2xx to
/// her re-INVITE `Supported: histinfo`.
fn advertising_on_the_answer(route: &mut RouteDecision) {
    route.features.advertise_capabilities = Some(AdvertiseCapabilitiesFeature {
        toward_originator: Some(supported(FACE)),
        toward_originated: None,
        by_kind: vec![
            KindAdvertisement {
                kind: answers_to_the_dialog_creating_invite(Statuses::Class(2)),
                toward: Face::Originator,
                set: AdvertisedCapabilities {
                    allow: None,
                    supported: tokens(&[ANSWERED]),
                    accept: tokens(&["application/sdp"]),
                },
            },
            KindAdvertisement {
                kind: MessageKind::Response {
                    to: RequestKind::ReInvite,
                    statuses: Statuses::Class(2),
                },
                toward: Face::Originator,
                set: supported(REANSWERED),
            },
        ],
    });
}

/// The advertising scene's call: the callee rings and answers advertising its
/// own `Supported` and `Accept`, answers the caller's re-INVITE the same way,
/// then re-INVITEs the caller. Returns what the SUT sent the caller.
async fn advertised_call(name: &str) -> Vec<Sent> {
    let s = scene(name, advertising_on_the_answer).await;
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(180, "Ringing").with_header("Supported", PEER).await;
    call.expect(180).await;
    uas.respond(200, "OK")
        .with_header("Supported", PEER)
        .with_header("Accept", "text/plain")
        .with_sdp(ANSWER)
        .await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    s.bob.receive("ACK").await;

    let mut reinvite = alice_dialog.reinvite(Some(ALICE_REOFFER)).await;
    s.bob
        .receive("INVITE")
        .await
        .respond(200, "OK")
        .with_header("Supported", PEER)
        .with_header("Accept", "text/plain")
        .with_sdp(BOB_REANSWER)
        .await;
    reinvite.expect(200).await;
    alice_dialog.ack(None).await;
    s.bob.receive("ACK").await;

    let mut bob_dialog = uas.dialog();
    let mut reverse = bob_dialog.reinvite(Some(BOB_REOFFER)).await;
    s.alice.receive("INVITE").await.respond(200, "OK").with_sdp(ALICE_REANSWER).await;
    reverse.expect(200).await;
    bob_dialog.ack(None).await;
    s.alice.receive("ACK").await;
    s.hangup(&mut alice_dialog).await;

    let (b2bua, alice) = (s.b2bua.addr, s.alice.addr());
    let report = s.finish().await;
    sent(&report, b2bua, alice)
}

/// The 200 to the originator's INVITE advertises its kind's `Supported`, the
/// 200 to her re-INVITE its own kind's; the 180 relays the callee's own,
/// which no declaration reaches; the callee's re-INVITE toward her takes the
/// face's.
#[tokio::test(start_paused = true)]
async fn a_supported_declared_for_each_2xx_rides_its_200_and_the_180_keeps_the_relayed_one() {
    let to_alice = advertised_call("advertised-by-kind-supported").await;
    let supported = |start: &str, n: usize| nth(&to_alice, start, "INVITE", n).lines("Supported");
    assert_eq!(supported("SIP/2.0 200 ", 0), [ANSWERED]);
    assert_eq!(supported("SIP/2.0 180 ", 0), [PEER]);
    assert_eq!(supported("SIP/2.0 200 ", 1), [REANSWERED], "the 200 to her re-INVITE");
    assert_eq!(supported("INVITE ", 0), [FACE]);
}

/// The 200 to the originator's INVITE advertises the kind's `Accept` in place
/// of the callee's; the 200 to her re-INVITE relays the callee's; the
/// re-INVITE toward her, which no kind names, states none.
#[tokio::test(start_paused = true)]
async fn an_accept_declared_for_the_2xx_rides_the_200() {
    let to_alice = advertised_call("advertised-by-kind-accept").await;
    assert_eq!(nth(&to_alice, "SIP/2.0 200 ", "INVITE", 0).lines("Accept"), ["application/sdp"]);
    assert_eq!(nth(&to_alice, "SIP/2.0 200 ", "INVITE", 1).lines("Accept"), ["text/plain"]);
    assert!(nth(&to_alice, "INVITE ", "INVITE", 0).lines("Accept").is_empty());
}

/// The face's, the 2xx kind's and the re-INVITE kind's `Supported` toward the
/// originator.
fn advertising_on_the_answer_and_the_reoffer(route: &mut RouteDecision) {
    route.features.advertise_capabilities = Some(AdvertiseCapabilitiesFeature {
        toward_originator: Some(supported(FACE)),
        toward_originated: None,
        by_kind: vec![
            KindAdvertisement {
                kind: answers_to_the_dialog_creating_invite(Statuses::Class(2)),
                toward: Face::Originator,
                set: supported(ANSWERED),
            },
            KindAdvertisement {
                kind: MessageKind::Request(RequestKind::ReInvite),
                toward: Face::Originator,
                set: supported(REOFFERED),
            },
        ],
    });
}

/// [`advertising_on_the_answer_and_the_reoffer`] on a call armed with the
/// early-media promotion.
fn promoting_early_media(route: &mut RouteDecision) {
    advertising_on_the_answer_and_the_reoffer(route);
    route.features.relay_first_18x_to_180 = Some(RelayFirst18xTo180Feature {
        strategy: RelayFirst18xStrategy::PromotePemTo200,
        messages: Default::default(),
    });
}

const EARLY_AT_A: &str = "v=0\r\no=bob 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";
const FINAL_AT_B: &str = "v=0\r\no=bob 1 2 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 198.51.100.7\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";

/// Under the early-media promotion the 200 minted from the callee's 183
/// advertises the 2xx kind's `Supported`, and the re-INVITE that resyncs the
/// caller to the callee's moved media the re-INVITE kind's, each in place of
/// the face's and of the callee's own.
#[tokio::test(start_paused = true)]
async fn the_promoted_200_and_its_resync_take_their_kinds() {
    let s = scene("advertised-by-kind-promoted", promoting_early_media).await;
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(183, "Session Progress")
        .with_header("P-Early-Media", "sendrecv")
        .with_header("Supported", PEER)
        .with_sdp(EARLY_AT_A)
        .await;
    let promoted = call.expect(200).await;
    assert_eq!(promoted.sdp(), Some(EARLY_AT_A.as_bytes()), "the promoted 200 answers alice");
    let mut dialog = call.ack().await;
    uas.respond(200, "OK").with_header("Supported", PEER).with_sdp(FINAL_AT_B).await;
    s.bob.receive("ACK").await;
    s.h.advance(Duration::from_secs(1)).await;
    let Some(Inbound::Request(mut resync)) = s.alice.take_queued_inbound().await else {
        panic!("the callee's moved media resyncs the caller by a re-INVITE");
    };
    resync.respond(200, "OK").with_sdp(OFFER).await;
    s.alice.receive("ACK").await;
    s.hangup(&mut dialog).await;

    let (b2bua, alice) = (s.b2bua.addr, s.alice.addr());
    let report = s.finish().await;
    let to_alice = sent(&report, b2bua, alice);
    assert_eq!(nth(&to_alice, "SIP/2.0 200 ", "INVITE", 0).lines("Supported"), [ANSWERED]);
    assert_eq!(nth(&to_alice, "INVITE ", "INVITE", 0).lines("Supported"), [REOFFERED]);
}

/// The 200 a service mints under a fresh To-tag to confirm the callee's fork
/// (`AnswerALegNewDialog`) advertises the 2xx kind's `Supported` in place of
/// the face's and of the callee's own.
#[tokio::test(start_paused = true)]
async fn the_fork_confirming_200_takes_the_2xx_kind() {
    let s = scene_with(
        "advertised-by-kind-fork",
        advertising_on_the_answer_and_the_reoffer,
        vec![fork::service_def()],
    )
    .await;
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(183, "Session Progress").with_sdp(ANSWER).await;
    let early = call.expect(183).await;
    uas.respond(200, "OK").with_header("Supported", PEER).with_sdp(BOB_REANSWER).await;
    let ok = call.expect(200).await;
    assert_ne!(ok.to().tag(), early.to().tag(), "the answer confirms a dialog of its own");
    let mut dialog = call.ack().await;
    s.bob.receive("ACK").await;
    s.hangup(&mut dialog).await;

    let (b2bua, alice) = (s.b2bua.addr, s.alice.addr());
    let report = s.finish().await;
    let to_alice = sent(&report, b2bua, alice);
    assert_eq!(
        nth(&to_alice, "SIP/2.0 183 ", "INVITE", 0).lines("Supported"),
        Vec::<String>::new()
    );
    assert_eq!(nth(&to_alice, "SIP/2.0 200 ", "INVITE", 0).lines("Supported"), [ANSWERED]);
}
