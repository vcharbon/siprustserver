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
//! ```

use std::net::SocketAddr;
use std::time::Duration;

use b2bua_harness::{settle_until, B2buaSut};
use scenario_harness::{Agent, Dialog, Harness, RunReport};
use sip_message::generators::InDialogMethod;
use sip_net_testkit::SendDelay;

use crate::common::held_acks::{acks_held, reinvite_acks_held};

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
    async fn new(
        name: &str,
        port: u16,
        held: impl FnOnce(SocketAddr, SocketAddr) -> SendDelay,
    ) -> Self {
        let alice_addr: SocketAddr = format!("127.0.0.1:{port}").parse().expect("an address");
        let bob_addr: SocketAddr = format!("127.0.0.1:{}", port + 1).parse().expect("an address");
        let h = Harness::with_transit_delay_and_send_delay(name, 1, held(alice_addr, bob_addr));
        let alice = h.agent("alice", &alice_addr.to_string()).await;
        let bob = h.agent("bob", &bob_addr.to_string()).await;
        let b2bua = B2buaSut::route_all_to("127.0.0.1", port + 1)
            .start(&h, "b2bua", &format!("127.0.0.1:{}", port + 2))
            .await;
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

    /// Alice's BYE ends the call, and the call reaps fully: the wire report.
    async fn end(self, mut alice_dialog: Dialog) -> (RunReport, SocketAddr) {
        let mut bye = alice_dialog.bye().await;
        self.bob.receive("BYE").await.respond(200, "OK").await;
        bye.expect(200).await;
        settle_until(|| self.b2bua.is_reaped()).await;
        self.alice.drain().await;
        self.bob.drain().await;
        self.b2bua.assert_fully_reaped();
        let sut = self.b2bua.addr;
        (self.h.finish().await, sut)
    }
}

/// `sender` has ACKed a 2xx offer and the fabric holds her ACK. Her UPDATE
/// offer `refused` reaches the stack first: 491, and nothing reaches `far`.
/// The ACK then reaches `far`, and her UPDATE retried with `retried` is
/// relayed to `far`, which answers it 200 with `answer`.
async fn update_across_the_held_ack(
    h: &Harness,
    sender: &mut Dialog,
    far: &Agent,
    sdp: &Renegotiation,
) {
    let mut refused = sender.request(InDialogMethod::Update, Some(sdp.refused)).await;
    h.advance(PAST_THE_UPDATE).await;
    let heard = far.take_queued().await.map(|m| m.cseq().method().as_str().to_string());
    assert_eq!(
        heard, None,
        "the stack relays no offer toward a party whose 2xx offer awaits its answer (RFC 3264 §4)"
    );
    refused.expect(491).await;

    let ack = far.receive("ACK").await;
    assert!(!ack.request().body().is_empty(), "the held ACK carries the answer to the 2xx offer");
    let mut retried = sender.request(InDialogMethod::Update, Some(sdp.retried)).await;
    let mut relayed = far.receive("UPDATE").await;
    assert!(!relayed.request().body().is_empty(), "the retried UPDATE carries its offer");
    relayed.respond(200, "OK").with_sdp(sdp.answer).await;
    retried.expect(200).await;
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
    update_across_the_held_ack(&s.h, &mut alice_dialog, &s.bob, &sdp).await;

    let bob_addr = s.bob.addr();
    let (report, sut) = s.end(alice_dialog).await;
    assert_eq!(
        acks_and_updates_to(&report, sut, bob_addr),
        ["ACK", "UPDATE"],
        "bob gets the answer to his offer before any new offer, and the refused UPDATE never"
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
    update_across_the_held_ack(&s.h, &mut bob_dialog, &s.alice, &sdp).await;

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
    update_across_the_held_ack(&s.h, &mut alice_dialog, &s.bob, &sdp).await;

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
