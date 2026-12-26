//! A blind transfer whose realign comes due while an UPDATE offer relayed
//! between the transferee A and the referrer B has no final (RFC 3311 §5.2).
//!
//! One of them offers in an UPDATE, the other holds its final, B REFERs A to C
//! and C answers. That offer is open on A's dialog, and no other may leave
//! there until it is answered (RFC 3264 §4): the re-INVITE to A, which carries
//! C's offer, waits. It leaves
//!
//! ```text
//!   the final to the UPDATE, 2xx or not       in the turn that relays it
//!   B hung up, her UPDATE at him              in that turn, once she is
//!                                             answered 487
//!   B hung up, his UPDATE at her              in the turn that takes her final
//!   B's ACK of her 200 is awaited as well     in the turn of the later of the two
//! ```
//!
//! and the transfer completes, A holding C's description.

use std::net::SocketAddr;
use std::time::Duration;

use b2bua_harness::{settle_until, B2buaSut};
use scenario_harness::{Agent, Dialog, Harness, InDialogTxn, ServerTxn};
use sip_message::generators::InDialogMethod;

use crate::common::sdp::apart_from_origin;
use crate::common::transfer::transferee_answers;

const ALICE_OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\n";
const BOB_ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\n";
/// A's and B's descriptions in the first exchange after the call is set up.
const ALICE_SECOND: &str = "v=0\r\no=alice 1 2 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10002 RTP/AVP 8\r\n";
const BOB_SECOND: &str = "v=0\r\no=bob 1 2 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20002 RTP/AVP 8\r\n";
/// Their descriptions in the exchange after that one.
const ALICE_THIRD: &str = "v=0\r\no=alice 1 3 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10004 RTP/AVP 8\r\n";
const BOB_THIRD: &str = "v=0\r\no=bob 1 3 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20004 RTP/AVP 8\r\n";
const ALICE_FOURTH: &str = "v=0\r\no=alice 1 4 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10006 RTP/AVP 8\r\n";
const CHARLIE_ANSWER: &str = "v=0\r\no=charlie 9 8 IN IP4 192.0.2.30\r\ns=-\r\nc=IN IP4 192.0.2.30\r\nt=0 0\r\nm=audio 30000 RTP/AVP 8\r\n";
/// C's offer in the 2xx to the offerless re-INVITE.
const CHARLIE_OFFER: &str = "v=0\r\no=charlie 9 9 IN IP4 192.0.2.30\r\ns=-\r\nc=IN IP4 192.0.2.30\r\nt=0 0\r\nm=audio 30002 RTP/AVP 8\r\n";

/// Past every round trip of the transfer on the harness's 1 ms hops, short of
/// the first repeat of an UPDATE or of a 2xx (T1).
const SETTLED: Duration = Duration::from_millis(50);

/// Who offers in the UPDATE left without a final.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Offerer {
    Transferee,
    Referrer,
}

/// The A-B call.
struct Call {
    h: Harness,
    b2bua: B2buaSut,
    alice: Agent,
    bob: Agent,
    charlie: Agent,
    alice_dialog: Dialog,
    bob_dialog: Dialog,
}

/// The call once C has offered, an UPDATE offer between A and B holding no
/// final.
struct Held {
    call: Call,
    /// The UPDATE at its sender.
    asked: InDialogTxn,
    /// The UPDATE at the party it was relayed to.
    held: ServerTxn,
}

impl Call {
    async fn new(name: &str) -> Call {
        let h = Harness::with_transit_delay(name, 1);
        let alice = h.agent_auto("alice").await;
        let bob = h.agent_auto("bob").await;
        let charlie = h.agent_auto("charlie").await.transfer_target();
        let b2bua = B2buaSut::route_all_with_refer(&bob.addr().ip().to_string(), bob.addr().port())
            .tune(|c| c.keepalive_interval_sec = 3_600)
            .start(&h, "b2bua", &h.next_addr().to_string())
            .await;
        let mut call = alice.invite(&bob).with_sdp(ALICE_OFFER).through(b2bua.addr).send().await;
        let mut uas = bob.receive("INVITE").await;
        uas.respond(200, "OK").with_sdp(BOB_ANSWER).await;
        call.expect(200).await;
        let alice_dialog = call.ack().await;
        bob.receive("ACK").await;
        let bob_dialog = uas.dialog();
        Call { h, b2bua, alice, bob, charlie, alice_dialog, bob_dialog }
    }

    /// `offerer` offers `sdp` in an UPDATE, which reaches the other party.
    async fn offers_in_update(&mut self, offerer: Offerer, sdp: &str) -> (InDialogTxn, ServerTxn) {
        let (dialog, peer) = match offerer {
            Offerer::Transferee => (&mut self.alice_dialog, &self.bob),
            Offerer::Referrer => (&mut self.bob_dialog, &self.alice),
        };
        let asked = dialog.request(InDialogMethod::Update, Some(sdp)).await;
        (asked, peer.receive("UPDATE").await)
    }

    /// B REFERs A to C, which answers, then offers in its 200 to the offerless
    /// re-INVITE. Nothing leaves toward A.
    async fn c_offers(&mut self) {
        let c = self.charlie.addr();
        let x_api_call = format!(
            r#"{{"refer_key":"refer-allow-c","destination":{{"host":"{}","port":{}}}}}"#,
            c.ip(),
            c.port()
        );
        let mut refer = self
            .bob_dialog
            .send_request(InDialogMethod::Refer)
            .with_header("Refer-To", &format!("<sip:charlie@{c}>"))
            .with_header("X-Api-Call", &x_api_call)
            .send()
            .await;
        refer.expect(202).await;
        self.bob.receive("NOTIFY").await.respond(200, "OK").await;
        let mut dialled = self.charlie.receive("INVITE").await;
        dialled.respond(200, "OK").with_sdp(CHARLIE_ANSWER).await;
        self.charlie.receive("ACK").await;
        self.bob.receive("NOTIFY").await.respond(200, "OK").await;
        let mut to_c = self.charlie.receive("INVITE").await;
        let invites = self.invites_to_alice().len();
        to_c.respond(200, "OK").with_sdp(CHARLIE_OFFER).await;
        self.still_waits(invites, "the final to the UPDATE offer").await;
    }

    /// `invites` INVITEs left toward A, no more, while `awaited` is due.
    async fn still_waits(&self, invites: usize, awaited: &str) {
        self.h.advance(SETTLED).await;
        let left = self.invites_to_alice().len();
        assert_eq!(left, invites, "the re-INVITE carrying C's offer waits for {awaited}");
    }

    /// When each INVITE the stack sent A left, no copy counted.
    fn invites_to_alice(&self) -> Vec<u64> {
        let (stack, alice) = (self.b2bua.addr, self.alice.addr());
        let wire = self.h.wire_entries();
        let sent = wire.iter().filter(|e| e.from == stack && e.to == alice && e.reemit.is_none());
        sent.filter(|e| e.raw.starts_with(b"INVITE ")).map(|e| e.sent_ms).collect()
    }

    /// The re-INVITE to A left as the stack took the last message of `from`
    /// whose start line begins `start`.
    async fn realign_leaves_on(&self, from: SocketAddr, start: &str) {
        self.h.advance(SETTLED).await;
        let wire = self.h.wire_entries();
        let last = wire.iter().rfind(|e| e.from == from && e.raw.starts_with(start.as_bytes()));
        let taken = last.and_then(|e| e.received_ms);
        assert!(taken.is_some(), "the stack took {start:?}");
        assert_eq!(self.invites_to_alice().pop(), taken, "in the turn that took {start:?}");
    }

    /// The re-INVITE carrying C's offer reaches A, who gives `answer`: the
    /// transfer completes, B is BYEd where `bob_is_here`, and A's BYE ends the
    /// call on C.
    async fn completes(mut self, answer: &str, bob_is_here: bool) {
        let mut realign = self.alice.receive("INVITE").await;
        assert_eq!(
            apart_from_origin(&String::from_utf8_lossy(realign.request().body())),
            apart_from_origin(CHARLIE_OFFER),
            "the re-INVITE to A carries C's offer",
        );
        transferee_answers(&mut realign, &self.alice, &self.charlie, answer).await;
        if bob_is_here {
            self.bob.receive("BYE").await.respond(200, "OK").await;
        }
        let mut bye = self.alice_dialog.bye().await;
        self.charlie.receive("BYE").await.respond(200, "OK").await;
        bye.expect(200).await;

        assert!(self.b2bua.take_model_violations().is_empty(), "no re-INVITE was refused");
        settle_until(|| self.b2bua.is_reaped()).await;
        self.b2bua.assert_fully_reaped();
        let records = self.b2bua.cdr_records();
        let reasons = records.iter().flat_map(|r| &r.events).filter_map(|e| e.reason.as_deref());
        assert_eq!(reasons.filter(|r| *r == "transfer-completed").count(), 1);
        let _ = self.h.finish().await;
    }
}

impl Held {
    async fn new(name: &str, offerer: Offerer) -> Held {
        let mut call = Call::new(name).await;
        let sdp = match offerer {
            Offerer::Transferee => ALICE_SECOND,
            Offerer::Referrer => BOB_SECOND,
        };
        let (asked, held) = call.offers_in_update(offerer, sdp).await;
        call.c_offers().await;
        Held { call, asked, held }
    }

    /// B hangs up.
    async fn bob_leaves(&mut self) {
        let mut bye = self.call.bob_dialog.bye().await;
        bye.expect(200).await;
    }
}

/// B answers A's UPDATE offer: his 200 is relayed to her, and the re-INVITE
/// leaves behind it.
#[tokio::test(start_paused = true)]
async fn the_realign_leaves_with_the_answer_to_the_transferees_update() {
    let mut t = Held::new("refer-realign-awaits-his-update-200", Offerer::Transferee).await;
    t.held.respond(200, "OK").with_sdp(BOB_SECOND).await;
    t.asked.expect(200).await;
    t.call.realign_leaves_on(t.call.bob.addr(), "SIP/2.0 200 ").await;
    t.call.completes(ALICE_THIRD, true).await;
}

/// A refuses B's UPDATE offer: her 488 is relayed to him, and the re-INVITE
/// leaves with it.
#[tokio::test(start_paused = true)]
async fn the_realign_leaves_with_the_refusal_of_the_referrers_update() {
    let mut t = Held::new("refer-realign-awaits-her-update-488", Offerer::Referrer).await;
    t.held.respond(488, "Not Acceptable Here").await;
    t.asked.expect(488).await;
    t.call.realign_leaves_on(t.call.alice.addr(), "SIP/2.0 488 ").await;
    t.call.completes(ALICE_SECOND, true).await;
}

/// B hangs up with A's UPDATE offer unanswered: it draws her a 487, and the
/// re-INVITE leaves behind it. His own late 487 reaches no one.
#[tokio::test(start_paused = true)]
async fn the_referrers_bye_answers_the_transferees_update_and_releases_the_realign() {
    let mut t = Held::new("refer-realign-his-bye-ends-her-update", Offerer::Transferee).await;
    t.bob_leaves().await;
    t.asked.expect(487).await;
    t.held.respond(487, "Request Terminated").await;
    t.call.realign_leaves_on(t.call.bob.addr(), "BYE ").await;
    t.call.completes(ALICE_SECOND, false).await;
}

/// B hangs up with his own UPDATE offer at A: his BYE answers nothing on her
/// dialog, and the re-INVITE leaves as she answers.
#[tokio::test(start_paused = true)]
async fn the_referrers_bye_leaves_his_update_at_the_transferee_and_her_answer_releases_the_realign()
{
    let mut t = Held::new("refer-realign-his-bye-leaves-his-update", Offerer::Referrer).await;
    t.bob_leaves().await;
    t.call.still_waits(0, "her final to his UPDATE offer").await;
    t.held.respond(200, "OK").with_sdp(ALICE_SECOND).await;
    t.call.realign_leaves_on(t.call.alice.addr(), "SIP/2.0 200 ").await;
    t.call.completes(ALICE_THIRD, false).await;
}

/// A answered B's re-INVITE and he has not ACKed her 200 yet when she offers in
/// an UPDATE; C then offers.
async fn unacked_and_offered(name: &str) -> (Held, InDialogTxn) {
    let mut call = Call::new(name).await;
    let mut his = call.bob_dialog.request(InDialogMethod::Invite, Some(BOB_SECOND)).await;
    call.alice.receive("INVITE").await.respond(200, "OK").with_sdp(ALICE_SECOND).await;
    his.expect(200).await;
    let (asked, held) = call.offers_in_update(Offerer::Transferee, ALICE_THIRD).await;
    call.c_offers().await;
    (Held { call, asked, held }, his)
}

/// B ACKs the 200 to `his` re-INVITE, and A receives that ACK.
async fn bob_acks(t: &mut Held, his: &InDialogTxn) {
    let cseq = his.sent_invite().expect("his re-INVITE").cseq().seq();
    t.call.bob_dialog.ack_for(cseq, None).await;
    t.call.alice.receive("ACK").await;
}

/// The ACK comes first: her offer still open holds the re-INVITE until B's
/// answer to it.
#[tokio::test(start_paused = true)]
async fn the_ack_releases_no_realign_while_the_transferees_update_is_open() {
    let (mut t, his) = unacked_and_offered("refer-realign-ack-then-update-final").await;
    bob_acks(&mut t, &his).await;
    t.call.still_waits(1, "the final to her UPDATE offer").await;
    t.held.respond(200, "OK").with_sdp(BOB_THIRD).await;
    t.asked.expect(200).await;
    t.call.realign_leaves_on(t.call.bob.addr(), "SIP/2.0 200 ").await;
    t.call.completes(ALICE_FOURTH, true).await;
}

/// The answer to her offer comes first: her 200 still un-ACKed holds the
/// re-INVITE until B's ACK is relayed to her.
#[tokio::test(start_paused = true)]
async fn the_update_final_releases_no_realign_while_the_ack_of_her_200_is_due() {
    let (mut t, his) = unacked_and_offered("refer-realign-update-final-then-ack").await;
    t.held.respond(200, "OK").with_sdp(BOB_THIRD).await;
    t.asked.expect(200).await;
    t.call.still_waits(1, "B's ACK of her 200").await;
    bob_acks(&mut t, &his).await;
    t.call.realign_leaves_on(t.call.bob.addr(), "ACK ").await;
    t.call.completes(ALICE_FOURTH, true).await;
}
