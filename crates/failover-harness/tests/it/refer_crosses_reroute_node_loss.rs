//! **A node lost while a blind transfer of A, B's peer, to C crosses the
//! reroute of A to D** that the call's maximum duration asks for. Where the
//! two stand is in the call's record: the survivor ends the crossing as the
//! node would have. A holds one peer at the end, D, whose answer ends the
//! transfer that has not joined C to A.
//!
//! ```text
//!   when D answers                      C                  B hears
//!   the transfer's consult is open      never dialled      487
//!   C rings                             CANCELled          487
//!   C holds the offerless re-INVITE     BYEd               200, already
//!   C's offer waits for A's dialog      BYEd               200, already
//!   C's offer is at A                   joined, then BYEd  200, already
//!   C is joined to A                    BYEd               200, already
//! ```
//!
//! Each row runs with the node lost at each instant of [`Lost`].
//!
//! Beyond the failover sweep: two exchanges of the stack's own on one call.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::{default_call_refer, route_to};
use b2bua::decision::{
    CallDecisionEngine, CallReleaseResponse, NewCallResponse, ReleaseOutcome, RouteDecision,
    ScriptedDecisionEngine,
};
use call::features::ReferFeature;
use call::ReleaseEventKind;
use failover_harness::{FailoverHarness, ProxySut, ReplicatedB2buaSut};
use scenario_harness::callflow::hangup;
use scenario_harness::{Agent, Dialog, ServerTxn};
use sip_message::generators::InDialogMethod;
use sip_message::parser::custom::CustomParser;
use sip_message::{SipMessage, SipParser};

use crate::ack_sent_again_within_64t1::{
    drain_tu_past_acks_sent_again, receive_past_acks_sent_again,
};
use crate::departure_support::{bring_up_deciding, call_id_placed_on, kill_announced};
use crate::inflight_resend::{reboot_and_reclaim, settle_to_one_cdr};
use crate::sdp::apart_from_origin;
use crate::transfer::{target_released, transferee_answers};

const ALICE_OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\n";
const BOB_ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\n";
/// B's offer in a re-INVITE of his own.
const BOB_SECOND: &str = "v=0\r\no=bob 1 2 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20002 RTP/AVP 8\r\n";
const CHARLIE_ANSWER: &str = "v=0\r\no=charlie 9 8 IN IP4 192.0.2.30\r\ns=-\r\nc=IN IP4 192.0.2.30\r\nt=0 0\r\nm=audio 30000 RTP/AVP 8\r\n";
/// C's offer in the 2xx to the offerless re-INVITE.
const CHARLIE_OFFER: &str = "v=0\r\no=charlie 9 9 IN IP4 192.0.2.30\r\ns=-\r\nc=IN IP4 192.0.2.30\r\nt=0 0\r\nm=audio 30002 RTP/AVP 8\r\n";
/// D's offer in its 2xx to the replacement INVITE, which makes none.
const DAVE_OFFER: &str = "v=0\r\no=dave 7 7 IN IP4 192.0.2.40\r\ns=-\r\nc=IN IP4 192.0.2.40\r\nt=0 0\r\nm=audio 40000 RTP/AVP 8\r\n";
/// A's first answer to a re-INVITE.
const ALICE_SECOND: &str = "v=0\r\no=alice 1 2 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10002 RTP/AVP 8\r\n";
/// A's answer to a re-INVITE after [`ALICE_SECOND`].
const ALICE_THIRD: &str = "v=0\r\no=alice 1 3 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10004 RTP/AVP 8\r\n";

const ALICE: &str = "127.0.0.1:5060";
const BOB: &str = "127.0.0.1:5070";
const CHARLIE: &str = "127.0.0.1:5071";
const DAVE: &str = "127.0.0.1:5072";

/// The maximum duration of the A-B call: past every step of the transfer and
/// a takeover, short of A's answer bound.
const CAP: Duration = Duration::from_secs(5);
/// Past every round trip of one step.
const SETTLED: Duration = Duration::from_millis(200);

/// The instant the node serving the call is lost.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Lost {
    /// The transfer stands where the row says, the maximum duration to come.
    BeforeTheReroute,
    WhileDaveRings,
    /// D's 200 has ended the transfer, or waits for it; its ACK waits for A's
    /// answer.
    AfterDaveAnswers,
}

/// The parties of the A-B call, which `b1` serves.
struct Crossing {
    lost: Lost,
    fh: FailoverHarness,
    proxy: ProxySut,
    b1: ReplicatedB2buaSut,
    b2: ReplicatedB2buaSut,
    call_ref: String,
    alice: Agent,
    bob: Agent,
    charlie: Agent,
    dave: Agent,
    alice_dialog: Dialog,
    bob_dialog: Dialog,
}

fn to(addr: &str) -> RouteDecision {
    let (host, port) = addr.split_once(':').unwrap();
    let mut route = route_to(host, port.parse().unwrap());
    route.features.refer = Some(ReferFeature::default());
    route
}

/// B at first, D once the maximum duration is reached, C as a REFER asks.
fn decision() -> Arc<dyn CallDecisionEngine> {
    let engine = ScriptedDecisionEngine::builder()
        .fallback(|_req| {
            let mut route = to(BOB);
            route.features.platform.max_duration_ms = CAP.as_millis() as i64;
            route.callback_context = Some("ctx-release".into());
            route.subscriptions = vec![ReleaseEventKind::MaxCallDuration];
            NewCallResponse::Route(route)
        })
        .on_refer(default_call_refer)
        .on_release(|_req| ReleaseOutcome::Respond(CallReleaseResponse::Route(to(DAVE))));
    Arc::new(engine.build())
}

impl Crossing {
    async fn call(row: &str, lost: Lost) -> Crossing {
        let name = format!("refer-crosses-reroute-{row}-{lost:?}");
        let mut fh = FailoverHarness::new(&name, &["b1", "b2"]);
        let alice = fh.agent("alice", ALICE).await;
        let bob = fh.agent("bob", BOB).await;
        let charlie = fh.agent("charlie", CHARLIE).await.transfer_target();
        let dave = fh.agent("dave", DAVE).await;
        let (proxy, b1, b2) = bring_up_deciding(&mut fh, decision()).await;

        let invite = alice.invite(&bob).with_sdp(ALICE_OFFER);
        let placed = invite.identity(call_id_placed_on("b1", row), "alice-tag");
        let mut call = placed.through(proxy.addr()).send().await;
        let mut uas = bob.receive("INVITE").await;
        uas.respond(200, "OK").with_sdp(BOB_ANSWER).await;
        call.expect(200).await;
        let alice_dialog = call.ack().await;
        bob.receive("ACK").await;
        let bob_dialog = uas.dialog();
        fh.advance(SETTLED).await;
        let call_ref = b2.scan_one_backed_up("b1").await.expect("the call replicated");
        Crossing {
            lost,
            fh,
            proxy,
            b1,
            b2,
            call_ref,
            alice,
            bob,
            charlie,
            dave,
            alice_dialog,
            bob_dialog,
        }
    }

    /// The node is lost here if this is the cell's instant: the survivor takes
    /// the call over.
    async fn reaches(&mut self, instant: Lost) {
        if self.lost != instant {
            return;
        }
        self.fh.advance(SETTLED).await;
        kill_announced(&mut self.fh, &mut self.b1, &self.b2, "b1", &self.proxy).await;
        assert!(self.b2.serves(&self.call_ref), "the survivor serves the call");
    }

    /// B REFERs A to C, the consult answering as `refer_key` asks, and his
    /// subscription opens.
    async fn transfer_opens(&mut self, refer_key: &str) {
        let (host, port) = CHARLIE.split_once(':').unwrap();
        let x_api_call = format!(
            r#"{{"refer_key":"{refer_key}","destination":{{"host":"{host}","port":{port}}}}}"#
        );
        let mut refer = self
            .bob_dialog
            .send_request(InDialogMethod::Refer)
            .with_header("Refer-To", &format!("<sip:charlie@{CHARLIE}>"))
            .with_header("X-Api-Call", &x_api_call)
            .send()
            .await;
        refer.expect(202).await;
        self.bob.receive("NOTIFY").await.respond(200, "OK").await;
    }

    /// B hears `status`, the transfer's end.
    async fn referrer_told(&self, status: &str) {
        let mut told = self.bob.receive("NOTIFY").await;
        let body = String::from_utf8_lossy(told.request().body()).into_owned();
        assert!(body.starts_with(&format!("SIP/2.0 {status}")), "B hears {status}: {body:?}");
        told.respond(200, "OK").await;
    }

    /// B REFERs A to C, C answers and holds the offerless re-INVITE.
    async fn target_answers(&mut self) -> ServerTxn {
        self.transfer_opens("refer-allow-c").await;
        self.charlie.receive("INVITE").await.respond(200, "OK").with_sdp(CHARLIE_ANSWER).await;
        self.charlie.receive("ACK").await;
        self.referrer_told("200").await;
        self.charlie.receive("INVITE").await
    }

    /// The maximum duration is reached and D, dialled, rings then answers.
    async fn replacement_answers(&mut self) {
        let dialled = self.replacement_rings().await;
        self.replacement_accepts(dialled).await;
    }

    /// The maximum duration is reached and D, dialled, rings.
    async fn replacement_rings(&mut self) -> ServerTxn {
        self.reaches(Lost::BeforeTheReroute).await;
        let mut dialled = None;
        let (fh, dave) = (&self.fh, &self.dave);
        fh.pump_until(SETTLED, CAP, async || {
            dialled = dave.try_receive_tolerating("INVITE", &[]).await;
            dialled.is_some()
        })
        .await;
        let mut dialled = dialled.expect("D is dialled at the maximum duration");
        dialled.respond(180, "Ringing").await;
        dialled
    }

    /// D, `dialled` and ringing, answers.
    async fn replacement_accepts(&mut self, mut dialled: ServerTxn) {
        self.reaches(Lost::WhileDaveRings).await;
        dialled.respond(200, "OK").with_sdp(DAVE_OFFER).await;
        self.reaches(Lost::AfterDaveAnswers).await;
    }

    /// The re-INVITE carrying D's offer has reached A, the `nth` INVITE sent
    /// her, a copy the survivor sent again not counted.
    async fn realign(&self, nth: usize) -> ServerTxn {
        let realign = self.alice.receive("INVITE").await;
        assert_eq!(offered(&realign), apart_from_origin(DAVE_OFFER), "D's offer");
        assert_eq!(self.invites_to_alice(), nth, "INVITEs to A");
        realign
    }

    /// How many INVITE transactions reached A.
    fn invites_to_alice(&self) -> usize {
        let parser = CustomParser::new();
        let entries = self.fh.sip_entries();
        let at_alice = entries.iter().filter(|e| e.to == self.alice.addr());
        let branches: BTreeSet<_> = at_alice
            .filter_map(|e| match parser.parse(&e.raw) {
                Ok(SipMessage::Request(r)) if r.method() == "INVITE" => {
                    r.top_via().branch().map(str::to_string)
                }
                _ => None,
            })
            .collect();
        branches.len()
    }

    /// A answers the re-INVITE carrying D's offer, the `nth` INVITE sent her:
    /// the ACK of D's 2xx carries her answer, `displaced` is released, A and D talk past every bound of the transfer
    /// until she hangs up, and the call leaves one CDR.
    /// The survivor may send A the ACK of the round before again, ahead of hers.
    async fn goes_on_with_dave(mut self, nth: usize, answer: &str, displaced: &Agent) {
        let mut realign = self.realign(nth).await;
        realign.respond(200, "OK").with_sdp(answer).await;
        let round = realign.request().cseq().seq();
        while self.alice.receive_absorbing("ACK", &["INVITE"]).await.request().cseq().seq() != round
        {
        }
        let ack = self.dave.receive("ACK").await;
        let answered = String::from_utf8_lossy(ack.request().body()).into_owned();
        assert_eq!(apart_from_origin(&answered), apart_from_origin(answer), "D is told her answer");
        let bye = receive_past_acks_sent_again(&self.fh, displaced, "BYE");
        bye.await.respond(200, "OK").await;
        self.fh.advance(Duration::from_secs(200)).await;
        let parties = [&self.alice, &self.bob, &self.charlie, &self.dave];
        for party in parties {
            let heard = drain_tu_past_acks_sent_again(&self.fh, party).await;
            assert_eq!(heard, 0, "{} hears nothing more", party.name());
        }
        assert_eq!(self.invites_to_alice(), nth, "no other INVITE reached A");
        let before_her_bye = self.fh.sip_entries().len();
        hangup(&mut self.alice_dialog, &self.dave).await;
        self.fh.advance(Duration::from_secs(60)).await;
        let released = [self.bob.addr(), self.charlie.addr()];
        let entries = self.fh.sip_entries();
        let mut since = entries[before_her_bye..].iter();
        let stray = since.find(|e| released.contains(&e.to));
        let stray = stray.map(|e| String::from_utf8_lossy(&e.raw));
        assert_eq!(stray, None, "nothing reaches B or C once they are released");
        reboot_and_reclaim(&mut self.fh, &mut self.b1, &self.b2, "b1", &self.proxy).await;
        let nodes = [&self.b1, &self.b2];
        settle_to_one_cdr(&self.fh, &parties, &nodes, &self.call_ref).await;
        self.fh.tear_down().await;
    }
}

fn offered(invite: &ServerTxn) -> String {
    apart_from_origin(&String::from_utf8_lossy(invite.request().body()))
}

async fn consult_open(lost: Lost) {
    let mut t = Crossing::call("consult-open", lost).await;
    t.transfer_opens("refer-http-timeout").await;
    t.replacement_answers().await;
    t.referrer_told("487").await;
    let bob = t.bob.clone();
    t.goes_on_with_dave(1, ALICE_SECOND, &bob).await;
}

async fn target_rings(lost: Lost) {
    let mut t = Crossing::call("target-rings", lost).await;
    t.transfer_opens("refer-allow-c").await;
    let mut ringing = t.charlie.receive("INVITE").await;
    ringing.respond(180, "Ringing").await;
    t.replacement_answers().await;
    t.referrer_told("487").await;
    t.charlie.receive("CANCEL").await.respond(200, "OK").await;
    ringing.respond(487, "Request Terminated").await;
    t.charlie.receive("ACK").await;
    let bob = t.bob.clone();
    t.goes_on_with_dave(1, ALICE_SECOND, &bob).await;
}

async fn target_asked(lost: Lost) {
    let mut t = Crossing::call("target-asked", lost).await;
    let mut to_c = t.target_answers().await;
    to_c.respond(100, "Trying").await;
    t.replacement_answers().await;
    t.charlie.receive("BYE").await.respond(200, "OK").await;
    to_c.respond(487, "Request Terminated").await;
    receive_past_acks_sent_again(&t.fh, &t.charlie, "ACK").await;
    let bob = t.bob.clone();
    t.goes_on_with_dave(1, ALICE_SECOND, &bob).await;
}

/// B's own re-INVITE holds A's dialog: C's offer waits for it when D answers,
/// and D's offer alone leaves once she refused it.
async fn target_offer_waits(lost: Lost) {
    let mut t = Crossing::call("target-offer-waits", lost).await;
    let mut asked = t.bob_dialog.request(InDialogMethod::Invite, Some(BOB_SECOND)).await;
    let mut held = t.alice.receive("INVITE").await;
    held.respond(100, "Trying").await;
    let mut to_c = t.target_answers().await;
    to_c.respond(200, "OK").with_sdp(CHARLIE_OFFER).await;
    t.replacement_answers().await;
    target_released(&t.charlie).await;
    held.respond(488, "Not Acceptable Here").await;
    t.alice.receive("ACK").await;
    asked.expect(488).await;
    let bob = t.bob.clone();
    t.goes_on_with_dave(2, ALICE_SECOND, &bob).await;
}

/// D's offer waits for A's answer to C's (RFC 3261 §14.1): the transfer
/// completes, then the reroute displaces C.
async fn target_offer_at_the_transferee(lost: Lost) {
    let mut t = Crossing::call("target-offer-open", lost).await;
    let mut to_c = t.target_answers().await;
    to_c.respond(200, "OK").with_sdp(CHARLIE_OFFER).await;
    let mut transfer = t.alice.receive("INVITE").await;
    assert_eq!(offered(&transfer), apart_from_origin(CHARLIE_OFFER), "C's offer");
    transfer.respond(100, "Trying").await;
    t.replacement_answers().await;
    transferee_answers(&mut transfer, &t.alice, &t.charlie, ALICE_SECOND).await;
    t.bob.receive("BYE").await.respond(200, "OK").await;
    let charlie = t.charlie.clone();
    t.goes_on_with_dave(2, ALICE_THIRD, &charlie).await;
}

/// The transfer completes while D rings, then the reroute displaces C.
async fn target_joined(lost: Lost) {
    let mut t = Crossing::call("target-joined", lost).await;
    let mut to_c = t.target_answers().await;
    to_c.respond(200, "OK").with_sdp(CHARLIE_OFFER).await;
    let mut transfer = t.alice.receive("INVITE").await;
    transfer.respond(100, "Trying").await;
    let dialled = t.replacement_rings().await;
    transferee_answers(&mut transfer, &t.alice, &t.charlie, ALICE_SECOND).await;
    t.bob.receive("BYE").await.respond(200, "OK").await;
    t.replacement_accepts(dialled).await;
    let charlie = t.charlie.clone();
    t.goes_on_with_dave(2, ALICE_THIRD, &charlie).await;
}

/// Each row's cells, one test per instant of [`Lost`].
macro_rules! cells {
    ($($row:ident),* $(,)?) => {$(
        mod $row {
            use super::Lost;

            #[tokio::test(start_paused = true)]
            async fn lost_before_the_reroute() {
                super::$row(Lost::BeforeTheReroute).await;
            }

            #[tokio::test(start_paused = true)]
            async fn lost_while_dave_rings() {
                super::$row(Lost::WhileDaveRings).await;
            }

            #[tokio::test(start_paused = true)]
            async fn lost_after_dave_answers() {
                super::$row(Lost::AfterDaveAnswers).await;
            }
        }
    )*};
}

cells!(
    consult_open,
    target_rings,
    target_asked,
    target_offer_waits,
    target_offer_at_the_transferee,
    target_joined
);
