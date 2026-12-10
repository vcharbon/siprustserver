//! An offer this stack sent on a dialog, relayed or its own, that its peer has
//! not answered holds that dialog (RFC 3264 §4): the peer's UPDATE offer there
//! draws 491 (RFC 3311 §5.2) and its re-INVITE draws 491 as glare, and
//! neither is relayed, so the far party never holds two offers at once. A
//! bodiless UPDATE opens no offer and is relayed; an offer a reliable
//! provisional answered is closed (RFC 3311 §5.1).
//!
//! Each crossing is compliant at its sender: the second offer leaves before
//! the first reaches it, or after its sender answered an offer whose answer
//! the network holds back.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use b2bua_harness::{stated_by_response, B2buaScene, B2buaSut};
use scenario_harness::{Dialog, Harness, RunReport, SIMULATED_TRANSIT_DELAY_MS};
use sip_message::generators::InDialogMethod;
use sip_message::sniff;
use sip_net_testkit::SendDelay;

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";
/// Each party's next descriptions of its session (RFC 3264 §8).
const ALICE_2: &str = "v=0\r\no=alice 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10002 RTP/AVP 0\r\n";
const ALICE_3: &str = "v=0\r\no=alice 1 3 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10003 RTP/AVP 0\r\n";
const BOB_2: &str = "v=0\r\no=bob 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20002 RTP/AVP 0\r\n";
const BOB_3: &str = "v=0\r\no=bob 1 3 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20003 RTP/AVP 0\r\n";

/// How long after the first offer leaves the crossing one does: inside one
/// hop, so it leaves before the first reaches its sender, and the 491 to it
/// arrives apart from the relayed first offer.
const CROSSING_AFTER: Duration = Duration::from_millis(SIMULATED_TRANSIT_DELAY_MS / 2);

/// alice → b2bua → bob answered: alice's dialog and bob's.
async fn answered(s: &B2buaScene) -> (Dialog, Dialog) {
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let alice_dialog = call.ack().await;
    s.bob.receive("ACK").await;
    (alice_dialog, uas.dialog())
}

/// alice hangs up.
async fn hang_up(s: &B2buaScene, alice_dialog: &mut Dialog) {
    let mut bye = alice_dialog.bye().await;
    s.bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
}

/// The `method` requests the stack sent to `to`.
fn sent_to(report: &RunReport, from: SocketAddr, to: SocketAddr, method: &str) -> usize {
    let start = format!("{method} ");
    report
        .entries()
        .iter()
        .filter(|e| e.from == from && e.to == to && e.raw.starts_with(start.as_bytes()))
        .count()
}

/// The fabric holds bob's first 2xx to an UPDATE back 200 ms: it reaches the
/// stack after a request bob sends once he answered.
fn hold_bobs_first_update_answer() -> SendDelay {
    let first = AtomicBool::new(false);
    Arc::new(move |src: SocketAddr, _dst, raw: &[u8]| {
        let id = sniff::identity(raw);
        (src.port() == b2bua_harness::BOB_PORT
            && id.status.is_some_and(|s| (200..300).contains(&s))
            && id.cseq_method == Some("UPDATE")
            && !first.swap(true, Ordering::SeqCst))
        .then_some(Duration::from_millis(200))
    })
}

/// alice's UPDATE offer is relayed to bob, who answers it; the network holds
/// his 200 back and bob offers in an UPDATE of his own. The stack's relayed
/// offer to bob is still unanswered on its side: 491, never relayed to alice.
/// Bob's 200 then reaches alice.
#[tokio::test(start_paused = true)]
async fn an_update_offer_while_the_answer_to_a_relayed_update_is_held_draws_491() {
    let h = Harness::with_transit_delay_and_send_delay(
        "update-offer-across-a-held-update-answer",
        SIMULATED_TRANSIT_DELAY_MS,
        hold_bobs_first_update_answer(),
    );
    let s = B2buaScene::on_harness(h, |bob| B2buaSut::route_all_to("127.0.0.1", bob)).await;
    let (mut alice_dialog, mut bob_dialog) = answered(&s).await;

    let mut alice_update = alice_dialog.request(InDialogMethod::Update, Some(ALICE_2)).await;
    s.bob.receive("UPDATE").await.respond(200, "OK").with_sdp(BOB_2).await;
    let mut bob_update = bob_dialog.request(InDialogMethod::Update, Some(BOB_3)).await;
    let refused = bob_update.expect(491).await;
    assert_eq!(stated_by_response(&refused, "Retry-After"), None);
    alice_update.expect(200).await;
    hang_up(&s, &mut alice_dialog).await;

    let (b2bua, alice) = (s.b2bua.addr, s.alice.addr());
    let report = s.finish().await;
    assert_eq!(sent_to(&report, b2bua, alice, "UPDATE"), 0, "bob's offer never reaches alice");
}

/// alice and bob offer in UPDATEs at once: alice's reaches the stack first and
/// is relayed to bob; bob's then draws 491 and is never relayed, and bob
/// refuses alice's 491 (RFC 3311 §5.2), which reaches her.
#[tokio::test(start_paused = true)]
async fn crossing_update_offers_draw_491_and_the_second_is_never_relayed() {
    let s = B2buaScene::new("update-offers-crossing").await;
    let (mut alice_dialog, mut bob_dialog) = answered(&s).await;

    let mut alice_update = alice_dialog.request(InDialogMethod::Update, Some(ALICE_2)).await;
    s.h.advance(CROSSING_AFTER).await;
    let mut bob_update = bob_dialog.request(InDialogMethod::Update, Some(BOB_2)).await;
    s.bob.receive("UPDATE").await.respond(491, "Request Pending").await;
    bob_update.expect(491).await;
    alice_update.expect(491).await;
    hang_up(&s, &mut alice_dialog).await;

    let (b2bua, alice) = (s.b2bua.addr, s.alice.addr());
    let report = s.finish().await;
    assert_eq!(sent_to(&report, b2bua, alice, "UPDATE"), 0, "bob's offer never reaches alice");
}

/// alice's re-INVITE offer is relayed to bob, whose UPDATE offer crosses it:
/// 491, never relayed. Bob then answers the re-INVITE.
#[tokio::test(start_paused = true)]
async fn an_update_offer_crossing_a_relayed_reinvite_offer_draws_491() {
    let s = B2buaScene::new("update-offer-across-a-relayed-reinvite").await;
    let (mut alice_dialog, mut bob_dialog) = answered(&s).await;

    let mut reinvite = alice_dialog.reinvite(Some(ALICE_2)).await;
    s.h.advance(CROSSING_AFTER).await;
    let mut bob_update = bob_dialog.request(InDialogMethod::Update, Some(BOB_2)).await;
    let mut bob_uas = s.bob.receive("INVITE").await;
    bob_update.expect(491).await;
    bob_uas.respond(200, "OK").with_sdp(BOB_3).await;
    let answered = reinvite.expect(200).await;
    alice_dialog.ack_for(answered.cseq().seq(), None).await;
    s.bob.receive("ACK").await;
    hang_up(&s, &mut alice_dialog).await;

    let (b2bua, alice) = (s.b2bua.addr, s.alice.addr());
    let report = s.finish().await;
    assert_eq!(sent_to(&report, b2bua, alice, "UPDATE"), 0, "bob's offer never reaches alice");
}

/// alice's UPDATE offer is relayed to bob, whose re-INVITE offer crosses it:
/// 491 as glare, never relayed. Bob then answers the UPDATE.
#[tokio::test(start_paused = true)]
async fn a_reinvite_offer_crossing_a_relayed_update_offer_draws_491() {
    let s = B2buaScene::new("reinvite-offer-across-a-relayed-update").await;
    let (mut alice_dialog, mut bob_dialog) = answered(&s).await;

    let mut alice_update = alice_dialog.request(InDialogMethod::Update, Some(ALICE_2)).await;
    s.h.advance(CROSSING_AFTER).await;
    let mut reinvite = bob_dialog.reinvite(Some(BOB_2)).await;
    let mut bob_uas = s.bob.receive("UPDATE").await;
    let refused = reinvite.expect(491).await;
    assert_eq!(stated_by_response(&refused, "Retry-After"), None);
    bob_uas.respond(200, "OK").with_sdp(BOB_3).await;
    alice_update.expect(200).await;
    hang_up(&s, &mut alice_dialog).await;

    let (b2bua, alice) = (s.b2bua.addr, s.alice.addr());
    let report = s.finish().await;
    assert_eq!(sent_to(&report, b2bua, alice, "INVITE"), 0, "bob's offer never reaches alice");
}

/// When an own offer leaves, after the call reaches the stack.
const RENEGOTIATE_SEC: u64 = 4;

/// The pieces the own-offer services share.
mod own {
    use b2bua::rules::{RuleAction, RuleContext, ServiceSeed, StateLabel, TimerDelay};
    use b2bua_sdk::model::Body;
    use call::{TimerKey, TimerType};

    /// The service seeded in `armed`, its `timer` firing
    /// [`RENEGOTIATE_SEC`](super::RENEGOTIATE_SEC) after the call starts.
    pub fn arm(armed: StateLabel, timer: TimerType) -> Option<ServiceSeed> {
        let delay = TimerDelay::secs(super::RENEGOTIATE_SEC as i64);
        Some(
            ServiceSeed::new(armed)
                .with_actions(vec![RuleAction::arm(TimerKey::call(timer), delay)]),
        )
    }

    /// The callee's next description, offered to the caller.
    pub fn offer(ctx: &RuleContext) -> Option<Body> {
        let b = ctx.call.b_legs().first()?.leg_id.clone();
        Some(Body::from_leg(super::BOB_2.as_bytes().to_vec(), b))
    }
}

/// When the service's timer fires, a re-INVITE of this stack's own toward
/// the caller offers the callee's next description; the caller's 2xx is ACKed.
mod own_reinvite {
    use b2bua::rules::{
        Effect, Match, RuleAction, RuleCall, RuleContext, RuleDefinition, RuleHandleResult,
        Terminal,
    };
    use b2bua::{define_service, sm_rule};
    use call::{Direction, TimerType};
    use sip_message::Method;

    const RENEGOTIATE: TimerType = TimerType::service(OWN_OFFER, "renegotiate");

    define_service! {
        id: "own-offer",
        machine: OWN_OFFER,
        states: OwnOfferState { Armed, Offering },
        init: |_call: &RuleCall| super::own::arm(OwnOfferState::Armed.label(), RENEGOTIATE),
        rules: [ fire(), answered() ],
    }

    fn fire() -> RuleDefinition {
        sm_rule! {
            id: "own-offer-fire",
            machine: OWN_OFFER,
            active: [ OwnOfferState::Armed ],
            transitions: [ OwnOfferState::Armed => OwnOfferState::Offering ],
            effects: [ Effect::Originate { method: Method::Invite, label: "re-INVITE → caller" } ],
            matcher: Match::timer().timer_type(RENEGOTIATE),
            handle: |ctx: &RuleContext| {
                Some(RuleHandleResult::new(vec![
                    RuleAction::SendReinvite {
                        leg_id: "a".into(),
                        body: Some(super::own::offer(ctx)?),
                        add_headers: vec![],
                        retry_refused: false,
                    },
                    RuleAction::SetState { machine: OWN_OFFER, to: OwnOfferState::Offering.label() },
                ]))
            },
        }
    }

    fn answered() -> RuleDefinition {
        sm_rule! {
            id: "own-offer-answered",
            machine: OWN_OFFER,
            active: [ OwnOfferState::Offering ],
            transitions: [ OwnOfferState::Offering => Terminal ],
            effects: [ Effect::Originate { method: Method::Ack, label: "ACK → caller" } ],
            matcher: Match::response().method("INVITE").status_class(2).direction(Direction::FromA),
            handle: |_ctx: &RuleContext| {
                Some(RuleHandleResult::new(vec![
                    RuleAction::AckLeg { leg_id: "a".into(), body: None },
                    RuleAction::ClearState { machine: OWN_OFFER },
                ]))
            },
        }
    }
}

/// When the service's timer fires, an UPDATE of this stack's own toward the
/// caller offers the callee's next description.
mod own_update {
    use b2bua::rules::{
        Effect, Match, RuleAction, RuleCall, RuleContext, RuleDefinition, RuleHandleResult,
        Terminal,
    };
    use b2bua::{define_service, sm_rule};
    use call::TimerType;
    use sip_message::Method;

    const RENEGOTIATE: TimerType = TimerType::service(OWN_UPDATE, "renegotiate");

    define_service! {
        id: "own-update",
        machine: OWN_UPDATE,
        states: OwnUpdateState { Armed },
        init: |_call: &RuleCall| super::own::arm(OwnUpdateState::Armed.label(), RENEGOTIATE),
        rules: [ fire() ],
    }

    fn fire() -> RuleDefinition {
        sm_rule! {
            id: "own-update-fire",
            machine: OWN_UPDATE,
            active: [ OwnUpdateState::Armed ],
            transitions: [ OwnUpdateState::Armed => Terminal ],
            effects: [ Effect::Originate { method: Method::Update, label: "UPDATE → caller" } ],
            matcher: Match::timer().timer_type(RENEGOTIATE),
            handle: |ctx: &RuleContext| {
                Some(RuleHandleResult::new(vec![
                    RuleAction::SendRequestToLeg {
                        leg_id: "a".into(),
                        method: "UPDATE".into(),
                        body: Some(super::own::offer(ctx)?),
                        headers: vec![],
                    },
                    RuleAction::ClearState { machine: OWN_UPDATE },
                ]))
            },
        }
    }
}

/// Fails unless the first `hers` request `party` sent the stack left before
/// the first `ours` request the stack sent her reached her: the two crossed,
/// and she offered holding no offer of the stack's.
fn assert_crossed(
    report: &RunReport,
    party: SocketAddr,
    stack: SocketAddr,
    hers: &str,
    ours: &str,
) {
    let first = |from, to, method: &str| {
        let start = format!("{method} ");
        report
            .entries()
            .iter()
            .find(|e| e.from == from && e.to == to && e.raw.starts_with(start.as_bytes()))
            .cloned()
            .unwrap_or_else(|| panic!("a {method} from {from} to {to}"))
    };
    let sent = first(party, stack, hers).sent_ms;
    let reached = first(stack, party, ours).received_ms.expect("the stack's offer reached her");
    assert!(
        sent < reached,
        "her {hers} left at {sent} ms, after our {ours} reached her at {reached} ms"
    );
}

/// An own offer of this stack's, in `ours` (a re-INVITE or an UPDATE), leaves
/// toward alice, and her UPDATE offer crosses it: 491, never relayed to bob.
/// She then answers the stack's offer.
async fn update_offer_crossing_an_own_offer(
    name: &str,
    service: b2bua::rules::ServiceDef,
    ours: &str,
) {
    let s = B2buaScene::with_b2bua(name, |bob| {
        B2buaSut::route_all_to("127.0.0.1", bob).services(vec![service])
    })
    .await;
    let hop = Duration::from_millis(SIMULATED_TRANSIT_DELAY_MS);
    let call_reaches_the_stack = tokio::time::Instant::now() + hop;
    let (mut alice_dialog, _bob_dialog) = answered(&s).await;

    let offer_leaves = call_reaches_the_stack + Duration::from_secs(RENEGOTIATE_SEC);
    s.h.advance(offer_leaves + CROSSING_AFTER - tokio::time::Instant::now()).await;
    let mut alice_update = alice_dialog.request(InDialogMethod::Update, Some(ALICE_2)).await;
    let mut alice_uas = s.alice.receive(ours).await;
    alice_update.expect(491).await;
    alice_uas.respond(200, "OK").with_sdp(ALICE_3).await;
    if ours == "INVITE" {
        s.alice.receive("ACK").await;
    }
    hang_up(&s, &mut alice_dialog).await;

    let (b2bua, alice, bob) = (s.b2bua.addr, s.alice.addr(), s.bob.addr());
    let report = s.finish().await;
    assert_crossed(&report, alice, b2bua, "UPDATE", ours);
    assert_eq!(sent_to(&report, b2bua, bob, "UPDATE"), 0, "alice's offer never reaches bob");
}

#[tokio::test(start_paused = true)]
async fn an_update_offer_crossing_an_own_reinvite_offer_draws_491() {
    let service = own_reinvite::service_def();
    update_offer_crossing_an_own_offer("update-offer-across-an-own-reinvite", service, "INVITE")
        .await;
}

#[tokio::test(start_paused = true)]
async fn an_update_offer_crossing_an_own_update_offer_draws_491() {
    let service = own_update::service_def();
    update_offer_crossing_an_own_offer("update-offer-across-an-own-update", service, "UPDATE")
        .await;
}

/// alice's UPDATE offer is relayed to bob, and bob sends a bodiless UPDATE
/// before answering it: no offer, so it is relayed to alice.
#[tokio::test(start_paused = true)]
async fn a_bodiless_update_across_a_relayed_update_offer_is_relayed() {
    let s = B2buaScene::new("bodiless-update-across-a-relayed-update").await;
    let (mut alice_dialog, mut bob_dialog) = answered(&s).await;

    let mut alice_update = alice_dialog.request(InDialogMethod::Update, Some(ALICE_2)).await;
    let mut bob_uas = s.bob.receive("UPDATE").await;
    let mut bob_update = bob_dialog.request(InDialogMethod::Update, None).await;
    s.alice.receive("UPDATE").await.respond(200, "OK").await;
    bob_update.expect(200).await;
    bob_uas.respond(200, "OK").with_sdp(BOB_2).await;
    alice_update.expect(200).await;
    hang_up(&s, &mut alice_dialog).await;
    s.finish().await;
}

/// bob's re-INVITE offer is relayed to alice, who answers it in a reliable
/// 183 that bob PRACKs (RFC 3311 §5.1): her UPDATE offer then is relayed.
#[tokio::test(start_paused = true)]
async fn an_update_offer_after_a_reliable_answer_to_the_relayed_reinvite_is_relayed() {
    let s = B2buaScene::new("update-offer-after-answering-a-relayed-reinvite").await;
    let (mut alice_dialog, mut bob_dialog) = answered(&s).await;

    let mut reinvite = bob_dialog
        .send_request(InDialogMethod::Invite)
        .with_header("Supported", "100rel")
        .with_sdp(BOB_2)
        .send()
        .await;
    let cseq = reinvite.sent_invite().expect("the re-INVITE bob just sent").cseq().seq();
    let mut alice_uas = s.alice.receive("INVITE").await;
    alice_uas.respond(183, "Session Progress").reliable(1).with_sdp(ALICE_2).await;
    let early = reinvite.expect(183).await;
    let rseq = stated_by_response(&early, "RSeq").expect("a reliable 183");
    let mut prack = bob_dialog
        .send_request(InDialogMethod::Prack)
        .with_rack(&format!("{rseq} {cseq} INVITE"))
        .send()
        .await;
    s.alice.receive("PRACK").await.respond(200, "OK").await;
    prack.expect(200).await;

    let mut alice_update = alice_dialog.request(InDialogMethod::Update, Some(ALICE_3)).await;
    s.bob.receive("UPDATE").await.respond(200, "OK").with_sdp(BOB_3).await;
    alice_update.expect(200).await;

    alice_uas.respond(200, "OK").await;
    reinvite.expect(200).await;
    bob_dialog.ack_for(cseq, None).await;
    s.alice.receive("ACK").await;
    hang_up(&s, &mut alice_dialog).await;
    s.finish().await;
}
