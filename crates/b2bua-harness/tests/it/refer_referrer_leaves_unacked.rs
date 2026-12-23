//! The referrer B of a blind transfer hangs up without ACKing the transferee
//! A's 200 to his re-INVITE. B re-INVITEs A, takes her 200 and never ACKs it,
//! REFERs her to C, and C answers. The stack is the UAC of the INVITE it
//! relayed to her: B gone, it ACKs her 200 itself (RFC 3261 §13.2.2.4), bare
//! where she answered his offer, rejecting every stream where she offered (RFC
//! 3264 §6). Her dialog is then free (§14.1), the re-INVITE carrying C's offer
//! leaves and the transfer completes.
//!
//! ```text
//!   B's BYE before C offers    the ACK in that turn, the re-INVITE at C's offer
//!   B's BYE after C offered    the ACK, then the re-INVITE, in that turn
//! ```
//!
//! B's silence is the subject: `no-ack-to-reinvite-2xx` is waived on him alone.

use std::time::Duration;

use b2bua_harness::{settle_until, B2buaSut};
use scenario_harness::{Agent, Dialog, Harness, InDialogTxn, ServerTxn, WaiverScope};
use sip_message::generators::InDialogMethod;

use crate::common::sdp::apart_from_origin;
use crate::common::transfer::transferee_answers;

const ALICE_OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\n";
const BOB_ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\n";
/// A's description in her 200 to B's re-INVITE: her answer or her offer.
const ALICE_SECOND: &str = "v=0\r\no=alice 1 2 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10002 RTP/AVP 8\r\n";
const BOB_SECOND: &str = "v=0\r\no=bob 1 2 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20002 RTP/AVP 8\r\n";
const CHARLIE_ANSWER: &str = "v=0\r\no=charlie 9 8 IN IP4 192.0.2.30\r\ns=-\r\nc=IN IP4 192.0.2.30\r\nt=0 0\r\nm=audio 30000 RTP/AVP 8\r\n";
/// C's offer in the 2xx to the offerless re-INVITE.
const CHARLIE_OFFER: &str = "v=0\r\no=charlie 9 9 IN IP4 192.0.2.30\r\ns=-\r\nc=IN IP4 192.0.2.30\r\nt=0 0\r\nm=audio 30002 RTP/AVP 8\r\n";
/// A's answer to [`CHARLIE_OFFER`].
const ALICE_REALIGNED: &str = "v=0\r\no=alice 1 3 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10004 RTP/AVP 8\r\n";

/// Past every round trip of the transfer on the harness's 1 ms hops, short of
/// the first repeat of A's 200.
const SETTLED: Duration = Duration::from_millis(50);

/// Who carries the offer of B's re-INVITE round.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Offer {
    InReinvite,
    InHer200,
}

/// The parties once C answered the INVITE that dials it and holds the
/// offerless re-INVITE, A's 200 to B's re-INVITE un-ACKed.
struct Unacked {
    h: Harness,
    b2bua: B2buaSut,
    alice: Agent,
    charlie: Agent,
    alice_dialog: Dialog,
    bob_dialog: Dialog,
    to_c: ServerTxn,
    /// B's re-INVITE transaction, kept so its 200 stays his.
    _his: InDialogTxn,
    offer: Offer,
}

impl Unacked {
    async fn until_c_answered(name: &str, offer: Offer) -> Unacked {
        let h = Harness::with_transit_delay(name, 1);
        h.waive(
            WaiverScope::rule(
                "no-ack-to-reinvite-2xx",
                "bob hangs up without ACKing the 2xx to his re-INVITE: the stack's ACK of alice's 200 is under test",
            )
            .on_party("bob"),
        );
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
        let mut bob_dialog = uas.dialog();

        let reoffer = (offer == Offer::InReinvite).then_some(BOB_SECOND);
        let mut his = bob_dialog.request(InDialogMethod::Invite, reoffer).await;
        alice.receive("INVITE").await.respond(200, "OK").with_sdp(ALICE_SECOND).await;
        his.expect(200).await;

        let c = charlie.addr();
        let x_api_call = format!(
            r#"{{"refer_key":"refer-allow-c","destination":{{"host":"{}","port":{}}}}}"#,
            c.ip(),
            c.port()
        );
        let mut refer = bob_dialog
            .send_request(InDialogMethod::Refer)
            .with_header("Refer-To", &format!("<sip:charlie@{c}>"))
            .with_header("X-Api-Call", &x_api_call)
            .send()
            .await;
        refer.expect(202).await;
        bob.receive("NOTIFY").await.respond(200, "OK").await;
        let mut charlie_uas = charlie.receive("INVITE").await;
        charlie_uas.respond(200, "OK").with_sdp(CHARLIE_ANSWER).await;
        charlie.receive("ACK").await;
        bob.receive("NOTIFY").await.respond(200, "OK").await;
        let to_c = charlie.receive("INVITE").await;
        Unacked { h, b2bua, alice, charlie, alice_dialog, bob_dialog, to_c, _his: his, offer }
    }

    /// C offers in its 200 to the offerless re-INVITE.
    async fn c_offers(&mut self) {
        self.to_c.respond(200, "OK").with_sdp(CHARLIE_OFFER).await;
        self.h.advance(SETTLED).await;
    }

    /// B hangs up: A takes the stack's ACK of her 200.
    async fn bob_hangs_up(&mut self) {
        let mut bye = self.bob_dialog.bye().await;
        bye.expect(200).await;
        self.h.advance(SETTLED).await;
        let ack = self.alice.try_receive_tolerating("ACK", &[]).await;
        let ack = ack.expect("B gone, the stack ACKs A's 200 to his re-INVITE");
        let body = String::from_utf8_lossy(ack.request().body()).into_owned();
        match self.offer {
            Offer::InReinvite => assert_eq!(body, "", "her 200 answered his offer"),
            Offer::InHer200 => {
                assert!(body.contains("m=audio 0 "), "her offer is rejected, got {body:?}");
            }
        }
    }

    /// The re-INVITE carrying C's offer reaches A, she answers, and A and C
    /// talk until she hangs up.
    async fn completes(mut self) {
        let realign = self.alice.try_receive_tolerating("INVITE", &[]).await;
        let mut realign = realign.expect("the re-INVITE carrying C's offer leaves");
        assert_eq!(
            apart_from_origin(&String::from_utf8_lossy(realign.request().body())),
            apart_from_origin(CHARLIE_OFFER),
            "it carries C's offer",
        );
        transferee_answers(&mut realign, &self.alice, &self.charlie, ALICE_REALIGNED).await;
        let mut bye = self.alice_dialog.bye().await;
        self.charlie.receive("BYE").await.respond(200, "OK").await;
        bye.expect(200).await;
        settle_until(|| self.b2bua.is_reaped()).await;
        self.b2bua.assert_fully_reaped();
        let _ = self.h.finish().await;
    }
}

/// B hangs up before C offered.
#[tokio::test(start_paused = true)]
async fn the_referrers_bye_before_the_target_offers_frees_the_transferees_dialog() {
    let name = "refer-referrer-leaves-unacked-before-the-offer";
    let mut t = Unacked::until_c_answered(name, Offer::InReinvite).await;
    t.bob_hangs_up().await;
    t.c_offers().await;
    t.completes().await;
}

/// B hangs up while the re-INVITE carrying C's offer waits for his ACK.
#[tokio::test(start_paused = true)]
async fn the_referrers_bye_releases_the_waiting_realign() {
    let name = "refer-referrer-leaves-unacked-after-the-offer";
    let mut t = Unacked::until_c_answered(name, Offer::InReinvite).await;
    t.c_offers().await;
    t.bob_hangs_up().await;
    t.completes().await;
}

/// The same where A's 200 made the offer of B's round.
#[tokio::test(start_paused = true)]
async fn the_referrers_bye_rejects_the_offer_of_the_transferees_200_and_releases_the_realign() {
    let name = "refer-referrer-leaves-her-offer-unanswered";
    let mut t = Unacked::until_c_answered(name, Offer::InHer200).await;
    t.c_offers().await;
    t.bob_hangs_up().await;
    t.completes().await;
}
