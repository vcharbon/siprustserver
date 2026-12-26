//! The answer this stack composes in the ACK of a 2xx that made an offer
//! continues the session it stated on that dialog (RFC 3264 §8, RFC 4566
//! §5.2): the same `o=` line, one version up, though a BYE already ended the
//! dialog.
//!
//! The re-INVITE makes no offer. The call reaches its longest duration, so the
//! stack refuses the re-INVITE to its originator and BYEs both parties. The
//! target answers the BYE, then its 2xx to the re-INVITE arrives, overtaken,
//! while the originator still owes the answer to her own BYE: the ACK rejects
//! every stream of the offer (RFC 3261 §13.2.2.4, RFC 3264 §6).

use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{NewCallResponse, ScriptedDecisionEngine};
use b2bua_harness::{B2buaScene, B2buaSut};
use call::features::MaxDurationAnchor;
use scenario_harness::{Agent, Dialog};

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";
const ALICE_REOFFER: &str = "v=0\r\no=alice 1 2 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10002 RTP/AVP 0\r\n";
const BOB_REOFFER: &str = "v=0\r\no=bob 1 2 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20002 RTP/AVP 0\r\n";

/// The longest duration of the call, from its answer.
const CAP: Duration = Duration::from_secs(20);
/// Every message in flight has arrived.
const SETTLED: Duration = Duration::from_millis(400);

/// The call up, and both parties' dialogs.
async fn established(name: &str) -> (B2buaScene, Dialog, Dialog) {
    let s = B2buaScene::with_b2bua(name, |bob_port| {
        let capped = move |_: &_| {
            let mut route = route_to("127.0.0.1", bob_port);
            route.features.platform.max_duration_ms = CAP.as_millis() as i64;
            route.features.platform.max_duration_anchor = MaxDurationAnchor::Answer;
            NewCallResponse::Route(route)
        };
        B2buaSut::builder(Arc::new(ScriptedDecisionEngine::builder().fallback(capped).build()))
    })
    .await;
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let alice_dialog = call.ack().await;
    s.bob.receive("ACK").await;
    (s, alice_dialog, uas.dialog())
}

/// `sender` re-INVITEs `target` with no offer, the call reaches its longest
/// duration, and `target`'s 2xx making `offer` follows its answer to the BYE:
/// the stack's ACK rejects that offer under `origin`.
async fn overtaken_offer_is_rejected_under(
    s: B2buaScene,
    (mut dialog, sender): (Dialog, Agent),
    (target, offer): (Agent, &str),
    origin: &str,
) {
    let mut round = dialog.reinvite(None).await;
    let mut at_target = target.receive("INVITE").await;
    assert!(at_target.request().body().is_empty(), "the re-INVITE makes no offer");

    s.h.advance(CAP + SETTLED).await;
    round.expect(487).await;
    let mut senders_bye = sender.receive("BYE").await;
    target.receive("BYE").await.respond(200, "OK").await;
    s.h.advance(SETTLED).await;
    assert_eq!(s.b2bua.active_calls(), 1, "the call waits for the other BYE's answer");

    at_target.respond(200, "OK").with_sdp(offer).await;
    let ack = target.receive("ACK").await;
    assert_eq!(ack.request().cseq().seq(), at_target.request().cseq().seq());
    let answer = String::from_utf8_lossy(ack.request().body()).into_owned();
    assert!(answer.contains("m=audio 0 "), "the offer is rejected: {answer:?}");
    assert!(answer.contains(origin), "the answer continues `{origin}`: {answer:?}");

    senders_bye.respond(200, "OK").await;
    s.h.advance(SETTLED).await;
    s.alice.drain().await;
    s.bob.drain().await;
    let _report = s.finish().await;
}

#[tokio::test(start_paused = true)]
async fn the_callee_s_overtaken_offer_is_rejected_in_the_caller_s_session() {
    let (s, alice_dialog, _bob) = established("overtaken-offer-callee").await;
    let (alice, bob) = (s.alice.clone(), s.bob.clone());
    let sender = (alice_dialog, alice);
    overtaken_offer_is_rejected_under(s, sender, (bob, BOB_REOFFER), "o=alice 1 2 ").await;
}

#[tokio::test(start_paused = true)]
async fn the_caller_s_overtaken_offer_is_rejected_in_the_callee_s_session() {
    let (s, _alice, bob_dialog) = established("overtaken-offer-caller").await;
    let (alice, bob) = (s.alice.clone(), s.bob.clone());
    let sender = (bob_dialog, bob);
    overtaken_offer_is_rejected_under(s, sender, (alice, ALICE_REOFFER), "o=bob 1 2 ").await;
}
