//! A blind transfer whose realign comes due while a re-INVITE relayed between
//! the transferee A and the referrer B has no final (RFC 3261 §14.1).
//!
//! One of them re-INVITEs, the other holds its final, B REFERs A to C and C
//! answers. That INVITE is in progress on A's dialog and on B's, never on
//! C's: the offerless re-INVITE to C leaves at once, and the one to A, which
//! carries C's offer, waits for the end of the INVITE on her dialog. It leaves
//!
//! ```text
//!   her final >= 300 to B's re-INVITE     in the turn that relays it to B
//!   her 200 to B's re-INVITE              once B's ACK is relayed to her
//!   B hung up: her final to his           in the turn that takes it, relayed
//!   CANCELled re-INVITE                   to no one
//!   B's final to her own re-INVITE        on her ACK of it
//! ```
//!
//! and the transfer completes. The answer she gives B's re-INVITE completes
//! no transfer.

use std::net::SocketAddr;
use std::time::Duration;

use b2bua_harness::{settle_until, B2buaSut};
use call::CdrEventType;
use scenario_harness::{Agent, Dialog, Harness, InDialogTxn, ServerTxn};
use sip_message::generators::InDialogMethod;

use crate::common::sdp::apart_from_origin;
use crate::common::transfer::transferee_answers;

const ALICE_OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\n";
const BOB_ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\n";
/// A's description in the held re-INVITE round: her offer or her answer.
const ALICE_SECOND: &str = "v=0\r\no=alice 1 2 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10002 RTP/AVP 8\r\n";
/// B's description in the held re-INVITE round: his offer or his answer.
const BOB_SECOND: &str = "v=0\r\no=bob 1 2 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20002 RTP/AVP 8\r\n";
const CHARLIE_ANSWER: &str = "v=0\r\no=charlie 9 8 IN IP4 192.0.2.30\r\ns=-\r\nc=IN IP4 192.0.2.30\r\nt=0 0\r\nm=audio 30000 RTP/AVP 8\r\n";
/// C's offer in the 2xx to the offerless re-INVITE.
const CHARLIE_OFFER: &str = "v=0\r\no=charlie 9 9 IN IP4 192.0.2.30\r\ns=-\r\nc=IN IP4 192.0.2.30\r\nt=0 0\r\nm=audio 30002 RTP/AVP 8\r\n";
/// A's answer to [`CHARLIE_OFFER`] once she stated [`ALICE_SECOND`]; where she
/// refused B's offer instead, that is her answer.
const ALICE_REALIGNED: &str = "v=0\r\no=alice 1 3 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10004 RTP/AVP 8\r\n";

/// Past every round trip of the transfer on the harness's 1 ms hops.
const SETTLED: Duration = Duration::from_millis(50);

/// Who sent the re-INVITE left without a final before the REFER.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Asker {
    Transferee,
    Referrer,
}

/// The parties once C has answered the INVITE that dials it and B was told
/// the transfer succeeded, a re-INVITE between A and B holding no final.
struct Held {
    h: Harness,
    b2bua: B2buaSut,
    alice: Agent,
    bob: Agent,
    charlie: Agent,
    alice_dialog: Dialog,
    bob_dialog: Dialog,
    /// The held re-INVITE at its sender.
    asked: InDialogTxn,
    /// The held re-INVITE at the party it was relayed to.
    held: ServerTxn,
}

impl Held {
    /// A INVITEs B and the call is set up. `asker` re-INVITEs, the other
    /// party receives it and sends no final. B REFERs A to C and C answers.
    async fn until_c_answered(name: &str, asker: Asker) -> Held {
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
        let mut alice_dialog = call.ack().await;
        bob.receive("ACK").await;
        let mut bob_dialog = uas.dialog();

        let (asked, held) = match asker {
            Asker::Transferee => {
                let asked = alice_dialog.request(InDialogMethod::Invite, Some(ALICE_SECOND)).await;
                (asked, bob.receive("INVITE").await)
            }
            Asker::Referrer => {
                let asked = bob_dialog.request(InDialogMethod::Invite, Some(BOB_SECOND)).await;
                (asked, alice.receive("INVITE").await)
            }
        };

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
        Held { h, b2bua, alice, bob, charlie, alice_dialog, bob_dialog, asked, held }
    }

    /// C receives the offerless re-INVITE and offers in its 200. The re-INVITE
    /// to A does not leave: the held one is in progress on her dialog.
    async fn c_offers(&mut self) {
        self.h.advance(SETTLED).await;
        let to_c = self.charlie.try_receive_tolerating("INVITE", &[]).await;
        let mut to_c = to_c.expect("the offerless re-INVITE reaches C, whose dialog holds none");
        assert!(to_c.request().body().is_empty(), "it carries no offer");
        let invites = self.invites_to_alice();
        to_c.respond(200, "OK").with_sdp(CHARLIE_OFFER).await;
        self.h.advance(SETTLED).await;
        assert_eq!(
            (self.refused(), self.invites_to_alice()),
            (vec![], invites),
            "the re-INVITE to A waits while an INVITE is in progress on her dialog",
        );
    }

    /// The re-INVITEs of the stack's own an INVITE in progress refused so far.
    fn refused(&mut self) -> Vec<String> {
        let violations = self.b2bua.take_model_violations();
        violations.iter().filter_map(|v| v.lines().next()).map(str::to_string).collect()
    }

    /// How many INVITEs the stack sent A, no copy counted.
    fn invites_to_alice(&self) -> usize {
        self.sent_ms(self.b2bua.addr, self.alice.addr(), "INVITE ").len()
    }

    /// B ACKs the 200 to his re-INVITE.
    async fn bob_acks(&mut self) {
        let cseq = self.asked.sent_invite().expect("his re-INVITE").cseq().seq();
        self.bob_dialog.ack_for(cseq, None).await;
    }

    /// When each datagram `from` sent `to` left whose start line begins
    /// `start`, no copy counted.
    fn sent_ms(&self, from: SocketAddr, to: SocketAddr, start: &str) -> Vec<u64> {
        self.h
            .wire_entries()
            .iter()
            .filter(|e| e.from == from && e.to == to && e.reemit.is_none())
            .filter(|e| e.raw.starts_with(start.as_bytes()))
            .map(|e| e.sent_ms)
            .collect()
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

        assert_eq!(self.refused(), Vec::<String>::new(), "no re-INVITE of the stack's was refused");
        settle_until(|| self.b2bua.is_reaped()).await;
        self.b2bua.assert_fully_reaped();
        let events = cdr_events(&self.b2bua);
        assert!(
            events.iter().any(|(_, r)| r.as_deref() == Some("transfer-completed")),
            "the transfer completes: {events:?}"
        );
        let _ = self.h.finish().await;
    }
}

/// The call's CDR events, as `(type, reason)` in the order written.
fn cdr_events(b2bua: &B2buaSut) -> Vec<(CdrEventType, Option<String>)> {
    let records = b2bua.cdr_records();
    records.iter().flat_map(|r| &r.events).map(|e| (e.event_type, e.reason.clone())).collect()
}

/// A answers B's re-INVITE 200: it is relayed to him, his ACK is relayed to
/// her, and the re-INVITE carrying C's offer leaves then.
#[tokio::test(start_paused = true)]
async fn the_transferees_200_goes_to_the_referrer_then_the_realign_leaves() {
    let name = "refer-realign-awaits-her-200";
    let mut t = Held::until_c_answered(name, Asker::Referrer).await;
    t.c_offers().await;
    t.held.respond(200, "OK").with_sdp(ALICE_SECOND).await;
    t.asked.expect(200).await;
    t.bob_acks().await;
    t.alice.receive("ACK").await;
    t.completes(ALICE_REALIGNED, true).await;
}

/// A refuses B's re-INVITE: her refusal is relayed to him and the re-INVITE
/// carrying C's offer leaves in that turn.
#[tokio::test(start_paused = true)]
async fn the_transferees_refusal_goes_to_the_referrer_and_the_realign_leaves_with_it() {
    let name = "refer-realign-awaits-her-488";
    let mut t = Held::until_c_answered(name, Asker::Referrer).await;
    t.c_offers().await;
    t.held.respond(488, "Not Acceptable Here").await;
    t.alice.receive("ACK").await;
    t.asked.expect(488).await;
    t.h.advance(SETTLED).await;
    let relayed = t.sent_ms(t.b2bua.addr, t.bob.addr(), "SIP/2.0 488 ");
    let realign = t.sent_ms(t.b2bua.addr, t.alice.addr(), "INVITE ").pop();
    assert_eq!(realign.as_ref(), relayed.last(), "one turn relays the 488 and sends the re-INVITE");
    t.completes(ALICE_SECOND, true).await;
}

/// B hangs up while A holds the final to his re-INVITE: it draws the stack's
/// 487, and the one relayed to her is the stack's to end.
async fn the_referrer_hangs_up(t: &mut Held) {
    let mut bye = t.bob_dialog.bye().await;
    bye.expect(200).await;
    t.asked.expect(487).await;
}

/// [`the_referrer_hangs_up`] once she sent a 100: she takes the CANCEL (RFC
/// 3261 §9.1), and her 487 releases the re-INVITE carrying C's offer.
#[tokio::test(start_paused = true)]
async fn her_487_to_the_cancelled_reinvite_releases_the_realign() {
    let name = "refer-realign-awaits-her-487";
    let mut t = Held::until_c_answered(name, Asker::Referrer).await;
    t.held.respond(100, "Trying").await;
    t.c_offers().await;
    the_referrer_hangs_up(&mut t).await;
    t.alice.receive("CANCEL").await.respond(200, "OK").await;
    t.held.respond(487, "Request Terminated").await;
    t.alice.receive("ACK").await;
    t.completes(ALICE_SECOND, false).await;
}

/// [`the_referrer_hangs_up`] with no response of hers yet, so no CANCEL may
/// leave: her 200 is ACKed by the stack (RFC 3261 §13.2.2.4) and releases the
/// re-INVITE carrying C's offer.
#[tokio::test(start_paused = true)]
async fn her_200_after_he_hung_up_releases_the_realign() {
    let name = "refer-realign-awaits-her-late-200";
    let mut t = Held::until_c_answered(name, Asker::Referrer).await;
    t.c_offers().await;
    the_referrer_hangs_up(&mut t).await;
    t.held.respond(200, "OK").with_sdp(ALICE_SECOND).await;
    t.alice.receive("ACK").await;
    t.completes(ALICE_REALIGNED, false).await;
}

/// B gives A's own re-INVITE its final after C answered: it is relayed to her,
/// and the re-INVITE carrying C's offer leaves on her ACK.
async fn the_referrer_answers_late(name: &str, status: u16) {
    let mut t = Held::until_c_answered(name, Asker::Transferee).await;
    t.c_offers().await;
    if status == 200 {
        t.held.respond(200, "OK").with_sdp(BOB_SECOND).await;
        t.asked.expect(200).await;
        t.alice_dialog.ack(None).await;
    } else {
        t.held.respond(status, "Not Acceptable Here").await;
        t.asked.expect(status).await;
    }
    t.bob.receive("ACK").await;
    t.completes(ALICE_REALIGNED, true).await;
}

/// [`the_referrer_answers_late`] with a 200.
#[tokio::test(start_paused = true)]
async fn the_realign_waits_for_the_answer_to_the_transferees_own_reinvite() {
    the_referrer_answers_late("refer-realign-awaits-his-200", 200).await;
}

/// [`the_referrer_answers_late`] with a refusal.
#[tokio::test(start_paused = true)]
async fn the_realign_waits_for_the_refusal_of_the_transferees_own_reinvite() {
    the_referrer_answers_late("refer-realign-awaits-his-488", 488).await;
}
