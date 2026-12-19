//! An UPDATE offer that crosses this stack's offer in a 2xx, its ACK still in
//! flight (RFC 3311 §5.2, RFC 3264 §4).
//!
//! An offerless INVITE hands the offer to its recipient: the 2xx carries it and
//! the ACK the answer. The stack relays the answerer's 2xx offer to the
//! INVITE's sender, so until her ACK arrives it holds an offer of its own on her
//! dialog and the answerer's offer unanswered on the other. The sender answers
//! in her ACK and then offers in an UPDATE, compliant at her send, and the
//! fabric delivers the UPDATE first: the stack refuses it 491 and relays
//! nothing, since relaying would put a second offer on the answerer's dialog
//! before the answer to its own. Once the ACK arrives, her retried UPDATE is
//! relayed and answered.
//!
//! ```text
//!   …_of_the_calls_2xx_offer_…            the call's offerless INVITE, her ACK held
//!   the_callees_…_of_a_reinvite_2xx_offer_…  his offerless re-INVITE, his ACK held
//!   the_callers_…_of_a_reinvite_2xx_offer_…  her offerless re-INVITE, her ACK held
//!   …_of_a_2xx_answer_is_relayed          her INVITE offers: no offer is open
//!   …_of_the_stacks_own_2xx_offer_…       a service offers bob: the 2xx offers her
//!   the_callees_update_before_the_ack_…   bob offers again over his 2xx offer: 500
//! ```

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{BodyUpdate, NewCallResponse, ScriptedDecisionEngine};
use b2bua_harness::{settle_until, stated_by_response, B2buaSut, B2buaSutBuilder};
use call::{CdrEventType, TerminationCause};
use scenario_harness::{Agent, Dialog, Harness, RunReport, WaiverScope};
use sip_message::generators::InDialogMethod;
use sip_net_testkit::SendDelay;

use crate::common::held_acks::{acks_held, reinvite_acks_held};

/// The offer a routing answer puts on the INVITE to bob in place of the
/// caller's body.
const SERVICE_OFFER: &str = "v=0\r\no=svc 7 7 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 40000 RTP/AVP 0\r\n";

const ALICE_FIRST: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
const ALICE_SECOND: &str = "v=0\r\no=alice 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10002 RTP/AVP 0\r\n";
const ALICE_THIRD: &str = "v=0\r\no=alice 1 3 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10004 RTP/AVP 0\r\n";
const ALICE_FOURTH: &str = "v=0\r\no=alice 1 4 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10006 RTP/AVP 0\r\n";
const BOB_FIRST: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";
const BOB_SECOND: &str = "v=0\r\no=bob 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20002 RTP/AVP 0\r\n";
const BOB_THIRD: &str = "v=0\r\no=bob 1 3 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20004 RTP/AVP 0\r\n";
const BOB_FOURTH: &str = "v=0\r\no=bob 1 4 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20006 RTP/AVP 0\r\n";

/// How long the fabric holds the ACK that answers the 2xx offer: past the
/// UPDATE's round trip on the harness's 1 ms hops, inside T1, so the stack
/// repeats no 2xx meanwhile (RFC 3261 §13.3.1.4).
const ACK_HELD: Duration = Duration::from_millis(100);

/// Past the UPDATE's relay and its refusal on 1 ms hops, inside [`ACK_HELD`].
const PAST_THE_UPDATE: Duration = Duration::from_millis(20);

/// The descriptions of the UPDATE exchange the sender opens across her held
/// ACK: the offer refused 491, the next version she retries with, and the far
/// party's answer to that.
struct Renegotiation {
    refused: &'static str,
    retried: &'static str,
    answer: &'static str,
}

/// The parties of one call through the stack, over a fabric that holds the
/// ACKs `held` names.
struct Scene {
    h: Harness,
    b2bua: B2buaSut,
    alice: Agent,
    bob: Agent,
}

impl Scene {
    /// Alice on `port`, bob on the next, the stack on the one after, routing
    /// every call to bob.
    async fn new(
        name: &str,
        port: u16,
        held: impl FnOnce(SocketAddr, SocketAddr) -> SendDelay,
    ) -> Self {
        Self::with_sut(name, port, held, |bob| B2buaSut::route_all_to("127.0.0.1", bob)).await
    }

    /// [`Scene::new`] with the stack `sut` builds for bob's port.
    async fn with_sut(
        name: &str,
        port: u16,
        held: impl FnOnce(SocketAddr, SocketAddr) -> SendDelay,
        sut: impl FnOnce(u16) -> B2buaSutBuilder,
    ) -> Self {
        let alice_addr: SocketAddr = format!("127.0.0.1:{port}").parse().expect("an address");
        let bob_addr: SocketAddr = format!("127.0.0.1:{}", port + 1).parse().expect("an address");
        let h = Harness::with_transit_delay_and_send_delay(name, 1, held(alice_addr, bob_addr));
        let alice = h.agent("alice", &alice_addr.to_string()).await;
        let bob = h.agent("bob", &bob_addr.to_string()).await;
        let b2bua = sut(port + 1).start(&h, "b2bua", &format!("127.0.0.1:{}", port + 2)).await;
        Scene { h, b2bua, alice, bob }
    }

    /// Alice INVITEs bob with `offer`, bob answers 200 with `answer` and alice
    /// ACKs it, the fabric holding none of these ACKs: the dialogs of alice
    /// and of bob.
    async fn set_up(&self, offer: &str, answer: &str) -> (Dialog, Dialog) {
        let mut call =
            self.alice.invite(&self.bob).with_sdp(offer).through(self.b2bua.addr).send().await;
        let mut uas = self.bob.receive("INVITE").await;
        uas.respond(200, "OK").with_sdp(answer).await;
        call.expect(200).await;
        let alice_dialog = call.ack().await;
        self.bob.receive("ACK").await;
        (alice_dialog, uas.dialog())
    }

    /// Alice's BYE ends the call, the call reaps fully and its one record
    /// shows it answered and ended by her BYE: the wire report.
    async fn end(self, mut alice_dialog: Dialog) -> (RunReport, SocketAddr) {
        let mut bye = alice_dialog.bye().await;
        self.bob.receive("BYE").await.respond(200, "OK").await;
        bye.expect(200).await;
        settle_until(|| self.b2bua.is_reaped()).await;
        self.alice.drain().await;
        self.bob.drain().await;
        self.b2bua.assert_fully_reaped();
        let cdrs = self.b2bua.cdr_records();
        assert_eq!(cdrs.len(), 1, "one call record");
        let answered = cdrs[0].events.iter().any(|e| e.event_type == CdrEventType::Answer);
        assert!(answered, "the record shows the call answered: {:?}", cdrs[0].events);
        let ended = cdrs[0].termination.as_ref().map(|t| (t.cause, t.by_leg.as_deref()));
        assert_eq!(ended, Some((TerminationCause::RemoteBye, Some("a"))), "alice's BYE ended it");
        let sut = self.b2bua.addr;
        (self.h.finish().await, sut)
    }
}

/// The routing answer that sends every call to bob on `port` with
/// [`SERVICE_OFFER`] in place of the caller's body.
fn replacing_engine(port: u16) -> Arc<ScriptedDecisionEngine> {
    Arc::new(
        ScriptedDecisionEngine::builder()
            .fallback(move |_req| {
                let mut r = route_to("127.0.0.1", port);
                r.update_body = BodyUpdate::Replace(SERVICE_OFFER.to_string());
                NewCallResponse::Route(r)
            })
            .build(),
    )
}

/// Nothing reaches `far` past the UPDATE's relay: the refused offer is never
/// relayed.
async fn hears_nothing(h: &Harness, far: &Agent) {
    h.advance(PAST_THE_UPDATE).await;
    let heard = far.take_queued().await.map(|m| m.cseq().method().as_str().to_string());
    assert_eq!(heard, None, "a refused offer reaches no other party (RFC 3264 §4)");
}

/// `sender` has ACKed a 2xx offer and the fabric holds her ACK. Her UPDATE
/// offer `refused` reaches the stack first: 491, and nothing reaches `far`.
/// The ACK then reaches `far`, and her UPDATE retried with `retried` is
/// relayed to `far`, which answers it 200 with `answer`. The body of the ACK
/// `far` received.
async fn update_across_the_held_ack(
    h: &Harness,
    sender: &mut Dialog,
    far: &Agent,
    sdp: &Renegotiation,
) -> Vec<u8> {
    let mut refused = sender.request(InDialogMethod::Update, Some(sdp.refused)).await;
    hears_nothing(h, far).await;
    refused.expect(491).await;

    let ack = far.receive("ACK").await;
    let mut retried = sender.request(InDialogMethod::Update, Some(sdp.retried)).await;
    let mut relayed = far.receive("UPDATE").await;
    assert!(!relayed.request().body().is_empty(), "the retried UPDATE carries its offer");
    relayed.respond(200, "OK").with_sdp(sdp.answer).await;
    retried.expect(200).await;
    ack.request().body().to_vec()
}

/// What the stack sent `far`, as the start lines of its ACKs and UPDATEs in
/// wire order.
fn acks_and_updates_to(report: &RunReport, sut: SocketAddr, far: SocketAddr) -> Vec<String> {
    report
        .entries()
        .iter()
        .filter(|e| e.from == sut && e.to == far && e.reemit.is_none())
        .filter(|e| e.raw.starts_with(b"ACK ") || e.raw.starts_with(b"UPDATE "))
        .map(|e| {
            sip_message::sniff::first_line(&e.raw).split(' ').next().unwrap_or_default().to_string()
        })
        .collect()
}

/// The call's own offerless INVITE: bob offers in his 200, alice answers in
/// her ACK, which the fabric holds, and offers in an UPDATE that arrives
/// first. The stack answers her UPDATE 491 and relays nothing to bob; after
/// her ACK, her retried UPDATE is relayed and answered.
#[tokio::test(start_paused = true)]
async fn the_callers_update_across_her_held_ack_of_the_calls_2xx_offer_is_refused_491() {
    let s = Scene::new("b2bua-update-across-initial-2xx-offer", 6781, |alice, _| {
        acks_held(alice, &[ACK_HELD])
    })
    .await;

    let mut call = s.alice.invite(&s.bob).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    assert!(uas.request().body().is_empty(), "the offerless INVITE reaches bob offerless");
    uas.respond(200, "OK").with_sdp(BOB_FIRST).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack_with(Some(ALICE_FIRST)).await;

    let sdp = Renegotiation { refused: ALICE_SECOND, retried: ALICE_THIRD, answer: BOB_SECOND };
    let ack = update_across_the_held_ack(&s.h, &mut alice_dialog, &s.bob, &sdp).await;
    assert!(!ack.is_empty(), "the held ACK carries the answer to bob's 2xx offer");

    let bob_addr = s.bob.addr();
    let (report, sut) = s.end(alice_dialog).await;
    assert_eq!(
        acks_and_updates_to(&report, sut, bob_addr),
        ["ACK", "UPDATE"],
        "bob gets the answer to his offer before any new offer, and the refused UPDATE never"
    );
}

/// The call's offerless INVITE reaches bob with a service's offer in its
/// place, which bob's 200 answers: the 200 the stack relays alice carries a
/// description, the stack's offer on her face, which her held ACK answers.
/// Her UPDATE offer arriving first draws 491 and reaches bob never (RFC 3311
/// §5.2); after her ACK, her retried UPDATE is relayed and answered.
#[tokio::test(start_paused = true)]
async fn the_callers_update_across_her_held_ack_of_the_stacks_own_2xx_offer_is_refused_491() {
    let s = Scene::with_sut(
        "b2bua-update-across-own-2xx-offer",
        6793,
        |alice, _| acks_held(alice, &[ACK_HELD]),
        |bob| B2buaSut::builder(replacing_engine(bob)),
    )
    .await;

    let mut call = s.alice.invite(&s.bob).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    assert_eq!(uas.request().body(), SERVICE_OFFER.as_bytes(), "bob is offered the service's");
    uas.respond(200, "OK").with_sdp(BOB_FIRST).await;
    let answered = call.expect(200).await;
    assert!(!answered.body().is_empty(), "the 200 offers alice a description");
    let mut alice_dialog = call.ack_with(Some(ALICE_FIRST)).await;

    let sdp = Renegotiation { refused: ALICE_SECOND, retried: ALICE_THIRD, answer: BOB_SECOND };
    let ack = update_across_the_held_ack(&s.h, &mut alice_dialog, &s.bob, &sdp).await;
    assert!(ack.is_empty(), "bob's 200 answered the service's offer: his ACK carries none");

    let bob_addr = s.bob.addr();
    let (report, sut) = s.end(alice_dialog).await;
    assert_eq!(
        acks_and_updates_to(&report, sut, bob_addr),
        ["ACK", "UPDATE"],
        "the refused UPDATE never reaches bob"
    );
}

/// The call's offerless INVITE: bob offers in his 200 and, before any ACK
/// reaches him, offers again in an UPDATE, the non-compliance this test
/// targets (RFC 3264 §4). The stack holds his first offer unanswered: 500
/// with a Retry-After (RFC 3311 §5.2), and alice, whose ACK of the stack's
/// 2xx offer is held, receives no second offer.
#[tokio::test(start_paused = true)]
async fn the_callees_update_before_the_ack_of_his_2xx_offer_is_refused_500() {
    let s = Scene::new("b2bua-update-over-own-2xx-offer", 6796, |alice, _| {
        acks_held(alice, &[ACK_HELD])
    })
    .await;
    s.h.waive(
        WaiverScope::rule(
            "no-new-offer-while-offer-pending",
            "bob offers in an UPDATE while his 2xx offer is unanswered: the peer behaviour \
             this test refuses",
        )
        .on_party("bob")
        .conditional(),
    );

    let mut call = s.alice.invite(&s.bob).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(BOB_FIRST).await;
    call.expect(200).await;
    let alice_dialog = call.ack_with(Some(ALICE_FIRST)).await;
    let mut bob_dialog = uas.dialog();

    let mut update = bob_dialog.request(InDialogMethod::Update, Some(BOB_SECOND)).await;
    hears_nothing(&s.h, &s.alice).await;
    let refused = update.expect(500).await;
    assert!(
        stated_by_response(&refused, "Retry-After").is_some(),
        "the 500 carries a Retry-After (RFC 3311 §5.2)"
    );
    let ack = s.bob.receive("ACK").await;
    assert!(!ack.request().body().is_empty(), "the held ACK carries the answer to bob's offer");

    let alice_addr = s.alice.addr();
    let (report, sut) = s.end(alice_dialog).await;
    assert_eq!(
        acks_and_updates_to(&report, sut, alice_addr),
        Vec::<String>::new(),
        "alice receives no second offer"
    );
}

/// The callee's offerless re-INVITE: alice offers in her 200, relayed to bob,
/// who answers in his ACK, which the fabric holds, and offers in an UPDATE
/// that arrives first. The stack answers his UPDATE 491 and relays nothing to
/// alice; after his ACK, his retried UPDATE is relayed and answered.
#[tokio::test(start_paused = true)]
async fn the_callees_update_across_his_held_ack_of_a_reinvite_2xx_offer_is_refused_491() {
    let s = Scene::new("b2bua-update-across-callee-reinvite-2xx-offer", 6784, |_, bob| {
        acks_held(bob, &[ACK_HELD])
    })
    .await;
    let (alice_dialog, mut bob_dialog) = s.set_up(ALICE_FIRST, BOB_FIRST).await;

    let mut reinvite = bob_dialog.request(InDialogMethod::Invite, None).await;
    let mut alice_uas = s.alice.receive("INVITE").await;
    assert!(
        alice_uas.request().body().is_empty(),
        "the offerless re-INVITE reaches alice offerless"
    );
    alice_uas.respond(200, "OK").with_sdp(ALICE_SECOND).await;
    reinvite.expect(200).await;
    bob_dialog.ack(Some(BOB_SECOND)).await;

    let sdp = Renegotiation { refused: BOB_THIRD, retried: BOB_FOURTH, answer: ALICE_THIRD };
    let ack = update_across_the_held_ack(&s.h, &mut bob_dialog, &s.alice, &sdp).await;
    assert!(!ack.is_empty(), "the held ACK carries the answer to alice's 2xx offer");

    let alice_addr = s.alice.addr();
    let (report, sut) = s.end(alice_dialog).await;
    assert_eq!(
        acks_and_updates_to(&report, sut, alice_addr),
        ["ACK", "UPDATE"],
        "alice gets the answer to her offer before any new offer, and the refused UPDATE never"
    );
}

/// The caller's offerless re-INVITE: bob offers in his 200, relayed to alice,
/// who answers in her ACK, which the fabric holds, and offers in an UPDATE
/// that arrives first. The stack answers her UPDATE 491 and relays nothing to
/// bob; after her ACK, her retried UPDATE is relayed and answered.
#[tokio::test(start_paused = true)]
async fn the_callers_update_across_her_held_ack_of_a_reinvite_2xx_offer_is_refused_491() {
    let s = Scene::new("b2bua-update-across-caller-reinvite-2xx-offer", 6787, |alice, _| {
        reinvite_acks_held(alice, &[ACK_HELD])
    })
    .await;
    let (mut alice_dialog, _bob_dialog) = s.set_up(ALICE_FIRST, BOB_FIRST).await;

    let mut reinvite = alice_dialog.request(InDialogMethod::Invite, None).await;
    let reinvite_cseq = reinvite.sent_invite().expect("alice's re-INVITE").cseq().seq();
    let mut bob_uas = s.bob.receive("INVITE").await;
    assert!(bob_uas.request().body().is_empty(), "the offerless re-INVITE reaches bob offerless");
    bob_uas.respond(200, "OK").with_sdp(BOB_SECOND).await;
    reinvite.expect(200).await;
    alice_dialog.ack_for(reinvite_cseq, Some(ALICE_SECOND)).await;

    let sdp = Renegotiation { refused: ALICE_THIRD, retried: ALICE_FOURTH, answer: BOB_THIRD };
    let ack = update_across_the_held_ack(&s.h, &mut alice_dialog, &s.bob, &sdp).await;
    assert!(!ack.is_empty(), "the held ACK carries the answer to bob's 2xx offer");

    let bob_addr = s.bob.addr();
    let (report, sut) = s.end(alice_dialog).await;
    assert_eq!(
        acks_and_updates_to(&report, sut, bob_addr)[1..],
        ["ACK", "UPDATE"],
        "after the call's ACK, bob gets the answer to his offer before any new offer, and the \
         refused UPDATE never"
    );
}

/// The call's INVITE offers and bob's 200 answers: the held ACK owes no
/// answer, so no offer is open across it. Alice's UPDATE offer, arriving
/// ahead of her ACK, is relayed to bob and answered.
#[tokio::test(start_paused = true)]
async fn the_callers_update_across_her_held_ack_of_a_2xx_answer_is_relayed() {
    let s = Scene::new("b2bua-update-across-2xx-answer", 6790, |alice, _| {
        acks_held(alice, &[ACK_HELD])
    })
    .await;

    let invite = s.alice.invite(&s.bob).with_sdp(ALICE_FIRST).through(s.b2bua.addr);
    let mut call = invite.send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(BOB_FIRST).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;

    let mut update = alice_dialog.request(InDialogMethod::Update, Some(ALICE_SECOND)).await;
    let mut relayed = s.bob.receive("UPDATE").await;
    relayed.respond(200, "OK").with_sdp(BOB_SECOND).await;
    update.expect(200).await;
    s.bob.receive("ACK").await;

    let bob_addr = s.bob.addr();
    let (report, sut) = s.end(alice_dialog).await;
    assert_eq!(
        acks_and_updates_to(&report, sut, bob_addr),
        ["UPDATE", "ACK"],
        "an offer across a 2xx answer awaiting its ACK is relayed at once"
    );
}
