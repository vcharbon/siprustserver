//! A blind transfer of A, B's peer, to C crossing the reroute of A to D that
//! the call's maximum duration asks for. A holds one peer at the end: D, whose
//! answer ends the transfer that has not joined C to A.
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
//! Where C's offer is at A, D's waits for her answer to it (RFC 3261 §14.1).
//! A REFER received while the reroute goes on is refused 491.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::{default_call_refer, route_to};
use b2bua::decision::{
    CallReleaseResponse, NewCallResponse, ReleaseOutcome, ScriptedDecisionEngine,
};
use b2bua_harness::{hangup, settle_until, B2buaSut};
use call::features::ReferFeature;
use call::ReleaseEventKind;
use scenario_harness::{Agent, Dialog, Harness, InDialogTxn, ServerTxn};
use sip_message::generators::InDialogMethod;

use crate::common::sdp::apart_from_origin;
use crate::common::transfer::{target_released, transferee_answers};

const ALICE_OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\n";
const BOB_ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\n";
/// B's offer in a re-INVITE of his own.
const BOB_SECOND: &str = "v=0\r\no=bob 1 2 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20002 RTP/AVP 8\r\n";
const CHARLIE_ANSWER: &str = "v=0\r\no=charlie 9 8 IN IP4 192.0.2.30\r\ns=-\r\nc=IN IP4 192.0.2.30\r\nt=0 0\r\nm=audio 30000 RTP/AVP 8\r\n";
/// C's offer in the 2xx to the offerless re-INVITE.
const CHARLIE_OFFER: &str = "v=0\r\no=charlie 9 9 IN IP4 192.0.2.30\r\ns=-\r\nc=IN IP4 192.0.2.30\r\nt=0 0\r\nm=audio 30002 RTP/AVP 8\r\n";
/// D's answer to the replacement INVITE, which carries A's offer.
const DAVE_ANSWER: &str = "v=0\r\no=dave 7 7 IN IP4 192.0.2.40\r\ns=-\r\nc=IN IP4 192.0.2.40\r\nt=0 0\r\nm=audio 40000 RTP/AVP 8\r\n";
/// A's first answer to a re-INVITE.
const ALICE_SECOND: &str = "v=0\r\no=alice 1 2 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10002 RTP/AVP 8\r\n";
/// A's answer to a re-INVITE after [`ALICE_SECOND`].
const ALICE_THIRD: &str = "v=0\r\no=alice 1 3 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10004 RTP/AVP 8\r\n";

/// The maximum duration of the A-B call.
const CAP: Duration = Duration::from_secs(5);
/// How long before [`CAP`] B REFERs: past every round trip of the transfer on
/// the harness's 1 ms hops.
const LEAD: Duration = Duration::from_millis(300);
/// The longest A's answer to C's offer is waited for: 60·T1.
const ANSWER_BOUND: Duration = Duration::from_secs(30);
/// The harness's transit delay.
const HOP: Duration = Duration::from_millis(1);
/// Past every round trip of one step, short of the first repeat at T1.
const SETTLED: Duration = Duration::from_millis(50);

/// The parties of the A-B call, [`LEAD`] before its maximum duration.
struct Capped {
    h: Harness,
    b2bua: B2buaSut,
    alice: Agent,
    bob: Agent,
    charlie: Agent,
    dave: Agent,
    alice_dialog: Dialog,
    bob_dialog: Dialog,
}

impl Capped {
    async fn call(name: &str) -> Capped {
        let h = Harness::with_transit_delay(name, 1);
        let alice = h.agent_auto("alice").await;
        let bob = h.agent_auto("bob").await;
        let charlie = h.agent_auto("charlie").await.transfer_target();
        let dave = h.agent_auto("dave").await;
        let (b, d) = (bob.addr(), dave.addr());
        let decision = ScriptedDecisionEngine::builder()
            .fallback(move |_req| {
                let mut r = route_to(&b.ip().to_string(), b.port());
                r.features.refer = Some(ReferFeature::default());
                r.features.platform.max_duration_ms = CAP.as_millis() as i64;
                r.callback_context = Some("ctx-release".into());
                r.subscriptions = vec![ReleaseEventKind::MaxCallDuration];
                NewCallResponse::Route(r)
            })
            .on_refer(default_call_refer)
            .on_release(move |_req| {
                let mut to_d = route_to(&d.ip().to_string(), d.port());
                to_d.features.refer = Some(ReferFeature::default());
                ReleaseOutcome::Respond(CallReleaseResponse::Route(to_d))
            })
            .build();
        let b2bua = B2buaSut::builder(Arc::new(decision))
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
        h.advance(CAP - LEAD).await;
        Capped { h, b2bua, alice, bob, charlie, dave, alice_dialog, bob_dialog }
    }

    /// B REFERs A to C, the consult answering as `refer_key` asks.
    async fn refers(&mut self, refer_key: &str) -> InDialogTxn {
        refer(&mut self.bob_dialog, &self.charlie, refer_key).await
    }

    /// B's REFER is accepted and its subscription opens.
    async fn transfer_opens(&mut self, refer_key: &str) {
        self.refers(refer_key).await.expect(202).await;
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

    /// B REFERs A to C and C's offer reaches A.
    async fn target_offers(&mut self) -> ServerTxn {
        let mut to_c = self.target_answers().await;
        to_c.respond(200, "OK").with_sdp(CHARLIE_OFFER).await;
        let realign = self.alice.receive("INVITE").await;
        assert_eq!(offered(&realign), apart_from_origin(CHARLIE_OFFER), "C's offer");
        realign
    }

    /// The cap fires and D, dialled, answers.
    async fn replacement_answers(&self) -> Dialog {
        let mut dialled = self.replacement_rings().await;
        dialled.respond(200, "OK").with_sdp(DAVE_ANSWER).await;
        self.dave.receive("ACK").await;
        self.h.advance(SETTLED).await;
        dialled.dialog()
    }

    /// The cap fires and D is dialled.
    async fn replacement_rings(&self) -> ServerTxn {
        self.h.advance(LEAD).await;
        self.dave.receive("INVITE").await
    }

    /// The re-INVITE carrying D's answer has reached A, the `nth` INVITE the
    /// stack sent her.
    async fn realign(&self, nth: usize) -> ServerTxn {
        self.h.advance(SETTLED).await;
        let realign = self.alice.try_receive_tolerating("INVITE", &[]).await;
        let realign = realign.expect("the re-INVITE carrying D's answer leaves");
        assert_eq!(offered(&realign), apart_from_origin(DAVE_ANSWER), "D's answer");
        assert_eq!(self.invites_to_alice(), nth, "INVITEs to A");
        realign
    }

    /// A answers `realign`: `displaced` is released.
    async fn joined_to_dave(&self, mut realign: ServerTxn, answer: &str, displaced: &Agent) {
        realign.respond(200, "OK").with_sdp(answer).await;
        self.alice.receive("ACK").await;
        self.h.advance(SETTLED).await;
        let bye = displaced.try_receive_tolerating("BYE", &[]).await;
        bye.expect("A's peer until then is released").respond(200, "OK").await;
    }

    /// A answers `realign`: `displaced` is released, A and D talk until she
    /// hangs up.
    async fn goes_on_with_dave(self, realign: ServerTxn, answer: &str, displaced: &Agent) {
        self.joined_to_dave(realign, answer, displaced).await;
        self.h.advance(Duration::from_secs(200)).await;
        for party in [&self.alice, &self.dave] {
            let bye = party.try_receive_tolerating("BYE", &[]).await;
            assert!(bye.is_none(), "A and D keep their session past every bound of the transfer");
        }
        let dave = self.dave.clone();
        self.she_hangs_up_on(&dave).await;
    }

    /// A's BYE ends the call on `peer`.
    async fn she_hangs_up_on(mut self, peer: &Agent) {
        hangup(&mut self.alice_dialog, peer).await;
        assert_eq!(self.b2bua.take_model_violations(), Vec::<String>::new(), "nothing refused");
        settle_until(|| self.b2bua.is_reaped()).await;
        self.b2bua.assert_fully_reaped();
        let _ = self.h.finish().await;
    }

    /// How many INVITEs the stack sent A, no copy counted.
    fn invites_to_alice(&self) -> usize {
        let (stack, alice): (SocketAddr, SocketAddr) = (self.b2bua.addr, self.alice.addr());
        let wire = self.h.wire_entries();
        wire.iter()
            .filter(|e| e.from == stack && e.to == alice && e.reemit.is_none())
            .filter(|e| e.raw.starts_with(b"INVITE "))
            .count()
    }
}

/// The sender on `referrer` REFERs A to `target`.
async fn refer(referrer: &mut Dialog, target: &Agent, refer_key: &str) -> InDialogTxn {
    let c = target.addr();
    let x_api_call = format!(
        r#"{{"refer_key":"{refer_key}","destination":{{"host":"{}","port":{}}}}}"#,
        c.ip(),
        c.port()
    );
    referrer
        .send_request(InDialogMethod::Refer)
        .with_header("Refer-To", &format!("<sip:charlie@{c}>"))
        .with_header("X-Api-Call", &x_api_call)
        .send()
        .await
}

fn offered(invite: &ServerTxn) -> String {
    apart_from_origin(&String::from_utf8_lossy(invite.request().body()))
}

#[tokio::test(start_paused = true)]
async fn a_replacement_answering_while_the_consult_is_open_ends_the_transfer() {
    let mut t = Capped::call("refer-consult-open-crosses-reroute").await;
    t.transfer_opens("refer-http-timeout").await;
    t.replacement_answers().await;
    t.referrer_told("487").await;
    let (realign, bob) = (t.realign(1).await, t.bob.clone());
    t.goes_on_with_dave(realign, ALICE_SECOND, &bob).await;
}

#[tokio::test(start_paused = true)]
async fn a_replacement_answering_while_the_target_rings_ends_the_transfer() {
    let mut t = Capped::call("refer-target-rings-crosses-reroute").await;
    t.transfer_opens("refer-allow-c").await;
    let mut ringing = t.charlie.receive("INVITE").await;
    ringing.respond(180, "Ringing").await;
    t.replacement_answers().await;
    t.referrer_told("487").await;
    t.charlie.receive("CANCEL").await.respond(200, "OK").await;
    ringing.respond(487, "Request Terminated").await;
    t.charlie.receive("ACK").await;
    let (realign, bob) = (t.realign(1).await, t.bob.clone());
    t.goes_on_with_dave(realign, ALICE_SECOND, &bob).await;
}

/// C's 200 crosses the CANCEL (RFC 3261 §9.1): it joins no one to A.
#[tokio::test(start_paused = true)]
async fn a_target_answering_across_its_cancel_is_released() {
    let mut t = Capped::call("refer-target-answers-across-cancel").await;
    t.transfer_opens("refer-allow-c").await;
    let mut ringing = t.charlie.receive("INVITE").await;
    ringing.respond(180, "Ringing").await;
    t.replacement_rings().await.respond(200, "OK").with_sdp(DAVE_ANSWER).await;
    t.h.advance(HOP).await;
    ringing.respond(200, "OK").with_sdp(CHARLIE_ANSWER).await;
    t.dave.receive("ACK").await;
    t.referrer_told("487").await;
    t.charlie.receive("CANCEL").await.respond(200, "OK").await;
    t.charlie.receive("ACK").await;
    t.charlie.receive("BYE").await.respond(200, "OK").await;
    let (realign, bob) = (t.realign(1).await, t.bob.clone());
    t.goes_on_with_dave(realign, ALICE_SECOND, &bob).await;
}

#[tokio::test(start_paused = true)]
async fn a_replacement_answering_before_the_target_offers_releases_the_target() {
    let mut t = Capped::call("refer-target-asked-crosses-reroute").await;
    let mut to_c = t.target_answers().await;
    to_c.respond(100, "Trying").await;
    t.replacement_answers().await;
    let bye = t.charlie.try_receive_tolerating("BYE", &[]).await;
    bye.expect("C, not joined to A, is released").respond(200, "OK").await;
    to_c.respond(487, "Request Terminated").await;
    t.charlie.receive("ACK").await;
    let (realign, bob) = (t.realign(1).await, t.bob.clone());
    t.goes_on_with_dave(realign, ALICE_SECOND, &bob).await;
}

/// B's own re-INVITE holds A's dialog: C's offer waits for it when D answers,
/// and D's answer alone leaves once she refused it.
#[tokio::test(start_paused = true)]
async fn a_replacement_answering_while_the_targets_offer_waits_releases_the_target() {
    let mut t = Capped::call("refer-target-offer-waits-crosses-reroute").await;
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
    let (realign, bob) = (t.realign(2).await, t.bob.clone());
    t.goes_on_with_dave(realign, ALICE_SECOND, &bob).await;
}

/// The bound on A's answer in the transfer the reroute ended is none of the
/// transfer D asks for next, whose C holds the offerless re-INVITE past it.
#[tokio::test(start_paused = true)]
async fn the_bound_of_an_ended_transfer_ends_no_later_one() {
    let mut t = Capped::call("refer-bound-outlived-by-later-transfer").await;
    let mut asked = t.bob_dialog.request(InDialogMethod::Invite, Some(BOB_SECOND)).await;
    let mut held = t.alice.receive("INVITE").await;
    held.respond(100, "Trying").await;
    let mut to_c = t.target_answers().await;
    to_c.respond(200, "OK").with_sdp(CHARLIE_OFFER).await;
    let mut dave_dialog = t.replacement_answers().await;
    target_released(&t.charlie).await;
    held.respond(488, "Not Acceptable Here").await;
    t.alice.receive("ACK").await;
    asked.expect(488).await;
    let realign = t.realign(2).await;
    t.joined_to_dave(realign, ALICE_SECOND, &t.bob).await;

    refer(&mut dave_dialog, &t.charlie, "refer-allow-c").await.expect(202).await;
    t.dave.receive("NOTIFY").await.respond(200, "OK").await;
    let mut dialling_c = t.charlie.receive("INVITE").await;
    dialling_c.respond(180, "Ringing").await;
    t.h.advance(ANSWER_BOUND - LEAD - 6 * SETTLED).await;
    dialling_c.respond(200, "OK").with_sdp(CHARLIE_ANSWER).await;
    t.charlie.receive("ACK").await;
    t.dave.receive("NOTIFY").await.respond(200, "OK").await;
    let mut to_c = t.charlie.receive("INVITE").await;
    to_c.respond(100, "Trying").await;
    t.h.advance(LEAD + 6 * SETTLED).await;
    to_c.respond(200, "OK").with_sdp(CHARLIE_OFFER).await;
    t.h.advance(SETTLED).await;
    let transfer = t.alice.try_receive_tolerating("INVITE", &[]).await;
    let mut transfer = transfer.expect("the later transfer goes on");
    transferee_answers(&mut transfer, &t.alice, &t.charlie, ALICE_THIRD).await;
    t.dave.receive("BYE").await.respond(200, "OK").await;
    let charlie = t.charlie.clone();
    t.she_hangs_up_on(&charlie).await;
}

/// The transfer completes, then the reroute displaces C.
#[tokio::test(start_paused = true)]
async fn a_replacement_answering_while_the_targets_offer_is_at_the_transferee_waits_for_her() {
    let mut t = Capped::call("refer-target-offer-open-crosses-reroute").await;
    let mut transfer = t.target_offers().await;
    transfer.respond(100, "Trying").await;
    t.replacement_answers().await;
    assert_eq!(t.invites_to_alice(), 1, "D's answer waits for hers to C");
    transferee_answers(&mut transfer, &t.alice, &t.charlie, ALICE_SECOND).await;
    t.bob.receive("BYE").await.respond(200, "OK").await;
    let (realign, charlie) = (t.realign(2).await, t.charlie.clone());
    t.goes_on_with_dave(realign, ALICE_THIRD, &charlie).await;
}

#[tokio::test(start_paused = true)]
async fn a_replacement_answering_after_the_transfer_completed_displaces_the_target() {
    let mut t = Capped::call("refer-completes-during-reroute").await;
    let mut transfer = t.target_offers().await;
    transfer.respond(100, "Trying").await;
    let mut dialling_d = t.replacement_rings().await;
    dialling_d.respond(180, "Ringing").await;
    transferee_answers(&mut transfer, &t.alice, &t.charlie, ALICE_SECOND).await;
    t.bob.receive("BYE").await.respond(200, "OK").await;
    dialling_d.respond(200, "OK").with_sdp(DAVE_ANSWER).await;
    t.dave.receive("ACK").await;
    let (realign, charlie) = (t.realign(2).await, t.charlie.clone());
    t.goes_on_with_dave(realign, ALICE_THIRD, &charlie).await;
}

#[tokio::test(start_paused = true)]
async fn a_refer_received_during_the_reroute_is_refused() {
    let mut t = Capped::call("refer-during-reroute").await;
    t.replacement_answers().await;
    let realign = t.realign(1).await;
    t.refers("refer-allow-c").await.expect(491).await;
    let bob = t.bob.clone();
    t.goes_on_with_dave(realign, ALICE_SECOND, &bob).await;
}
