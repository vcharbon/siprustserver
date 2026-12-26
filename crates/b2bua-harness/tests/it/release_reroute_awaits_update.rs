//! A release reroute whose realign comes due while an UPDATE offer relayed
//! between the caller A and the displaced callee B has no final (RFC 3311
//! §5.2).
//!
//! One of them offers in an UPDATE shortly before the call's maximum duration,
//! the other holds its final, the cap fires and the replacement C answers.
//! That offer is open on A's dialog, and no other may leave there until it is
//! answered (RFC 3264 §4): the re-INVITE carrying C's offer waits. It leaves
//! in the turn that relays the final, or, where A's ACK of a refused re-INVITE
//! is awaited as well (RFC 3261 §14.1), in the turn of the later of the two.
//! The call goes on between A and C, A holding C's description.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{
    CallReleaseResponse, NewCallResponse, ReleaseOutcome, RouteDecision, ScriptedDecisionEngine,
};
use b2bua_harness::{settle_until, B2buaSut};
use call::ReleaseEventKind;
use scenario_harness::{Agent, Dialog, Harness, InDialogTxn, ServerTxn};
use sip_message::generators::InDialogMethod;

use crate::common::sdp::apart_from_origin;
use crate::common::transfer::transferee_answers;

const ALICE_OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\n";
const BOB_ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\n";
/// A's and B's descriptions in the UPDATE exchange.
const ALICE_SECOND: &str = "v=0\r\no=alice 1 2 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10002 RTP/AVP 8\r\n";
const BOB_SECOND: &str = "v=0\r\no=bob 1 2 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20002 RTP/AVP 8\r\n";
/// C's offer in its 2xx to the replacement INVITE, which makes none.
const CAROL_OFFER: &str = "v=0\r\no=carol 7 7 IN IP4 192.0.2.30\r\ns=-\r\nc=IN IP4 192.0.2.30\r\nt=0 0\r\nm=audio 30000 RTP/AVP 8\r\n";
/// A's answer to [`CAROL_OFFER`] after [`ALICE_SECOND`].
const ALICE_THIRD: &str = "v=0\r\no=alice 1 3 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10004 RTP/AVP 8\r\n";

/// The maximum duration of the A-B call.
const CAP: Duration = Duration::from_secs(60);
/// How long before [`CAP`] the UPDATE leaves.
const LEAD: Duration = Duration::from_millis(100);
/// Past every round trip of the reroute on the harness's 1 ms hops, short of
/// the first repeat of an UPDATE, of a refusal or of a 2xx (T1).
const SETTLED: Duration = Duration::from_millis(50);

/// The A-B call, [`LEAD`] before its cap.
struct Call {
    h: Harness,
    b2bua: B2buaSut,
    alice: Agent,
    bob: Agent,
    carol: Agent,
    alice_dialog: Dialog,
    bob_dialog: Dialog,
}

/// The A-B route: [`CAP`], its expiry subscribed to the release consult.
fn capped(bob: SocketAddr) -> RouteDecision {
    let mut r = route_to(&bob.ip().to_string(), bob.port());
    r.features.platform.max_duration_ms = CAP.as_millis() as i64;
    r.callback_context = Some("ctx-release".into());
    r.subscriptions = vec![ReleaseEventKind::MaxCallDuration];
    r
}

impl Call {
    async fn new(name: &str) -> Call {
        let h = Harness::with_transit_delay(name, 1);
        let alice = h.agent_auto("alice").await;
        let bob = h.agent_auto("bob").await;
        let carol = h.agent_auto("carol").await;
        let (b, c) = (bob.addr(), carol.addr());
        let decision = ScriptedDecisionEngine::builder()
            .fallback(move |_req| NewCallResponse::Route(capped(b)))
            .on_release(move |_req| {
                let to_c = route_to(&c.ip().to_string(), c.port());
                ReleaseOutcome::Respond(CallReleaseResponse::Route(to_c))
            })
            .build();
        let b2bua = B2buaSut::builder(Arc::new(decision))
            .tune(|c| {
                c.keepalive_interval_sec = 3_600;
                c.reaper_enabled = false;
            })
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
        Call { h, b2bua, alice, bob, carol, alice_dialog, bob_dialog }
    }

    /// A offers in an UPDATE, which reaches B.
    async fn alice_offers(&mut self) -> (InDialogTxn, ServerTxn) {
        let asked = self.alice_dialog.request(InDialogMethod::Update, Some(ALICE_SECOND)).await;
        (asked, self.bob.receive("UPDATE").await)
    }

    /// B offers in an UPDATE, which reaches A.
    async fn bob_offers(&mut self) -> (InDialogTxn, ServerTxn) {
        let asked = self.bob_dialog.request(InDialogMethod::Update, Some(BOB_SECOND)).await;
        (asked, self.alice.receive("UPDATE").await)
    }

    /// The cap fires and C answers the replacement INVITE with its offer.
    /// Nothing leaves toward A.
    async fn c_offers(&self) {
        let mut dialled = self.carol.receive("INVITE").await;
        dialled.respond(200, "OK").with_sdp(CAROL_OFFER).await;
        self.still_waits("the final to the UPDATE offer").await;
    }

    /// No INVITE left toward A while `awaited` is due.
    async fn still_waits(&self, awaited: &str) {
        self.h.advance(SETTLED).await;
        let left = self.invites_to_alice();
        assert!(left.is_empty(), "the re-INVITE carrying C's offer waits for {awaited}: {left:?}");
    }

    /// When each INVITE the stack sent A left, no copy counted.
    fn invites_to_alice(&self) -> Vec<u64> {
        let (stack, alice) = (self.b2bua.addr, self.alice.addr());
        let wire = self.h.wire_entries();
        let sent = wire.iter().filter(|e| e.from == stack && e.to == alice && e.reemit.is_none());
        sent.filter(|e| e.raw.starts_with(b"INVITE ")).map(|e| e.sent_ms).collect()
    }

    /// The re-INVITE to A left as the stack took the last message of `from`
    /// whose start line begins `start`; it reaches her, she gives `answer`, and
    /// the ACK of C's 2xx carries it. B is BYEd, the reroute completes, and A's
    /// BYE ends the call on C.
    async fn completes_on(mut self, from: SocketAddr, start: &str, answer: &str) {
        self.h.advance(SETTLED).await;
        let wire = self.h.wire_entries();
        let last = wire.iter().rfind(|e| e.from == from && e.raw.starts_with(start.as_bytes()));
        let taken = last.and_then(|e| e.received_ms);
        assert!(taken.is_some(), "the stack took {start:?}");
        assert_eq!(self.invites_to_alice().pop(), taken, "in the turn that took {start:?}");

        let mut realign = self.alice.receive("INVITE").await;
        assert_eq!(
            apart_from_origin(&String::from_utf8_lossy(realign.request().body())),
            apart_from_origin(CAROL_OFFER),
            "the re-INVITE to A carries C's offer",
        );
        transferee_answers(&mut realign, &self.alice, &self.carol, answer).await;
        self.bob.receive("BYE").await.respond(200, "OK").await;
        let mut bye = self.alice_dialog.bye().await;
        self.carol.receive("BYE").await.respond(200, "OK").await;
        bye.expect(200).await;

        assert!(self.b2bua.take_model_violations().is_empty(), "no re-INVITE was refused");
        settle_until(|| self.b2bua.is_reaped()).await;
        self.b2bua.assert_fully_reaped();
        let records = self.b2bua.cdr_records();
        let reasons = records.iter().flat_map(|r| &r.events).filter_map(|e| e.reason.as_deref());
        assert_eq!(reasons.filter(|r| *r == "release-reroute-completed").count(), 1);
        let _ = self.h.finish().await;
    }
}

/// B refuses A's UPDATE offer: his 488 is relayed to her, and the re-INVITE
/// leaves behind it.
#[tokio::test(start_paused = true)]
async fn the_realign_leaves_with_the_refusal_of_the_callers_update() {
    let mut t = Call::new("reroute-realign-awaits-his-update-488").await;
    let (mut asked, mut held) = t.alice_offers().await;
    t.c_offers().await;
    held.respond(488, "Not Acceptable Here").await;
    asked.expect(488).await;
    let bob = t.bob.addr();
    t.completes_on(bob, "SIP/2.0 488 ", ALICE_SECOND).await;
}

/// A answers B's UPDATE offer: her 200 is relayed to him, and the re-INVITE
/// leaves with it.
#[tokio::test(start_paused = true)]
async fn the_realign_leaves_with_the_answer_to_the_callees_update() {
    let mut t = Call::new("reroute-realign-awaits-her-update-200").await;
    let (mut asked, mut held) = t.bob_offers().await;
    t.c_offers().await;
    held.respond(200, "OK").with_sdp(ALICE_SECOND).await;
    asked.expect(200).await;
    let alice = t.alice.addr();
    t.completes_on(alice, "SIP/2.0 200 ", ALICE_THIRD).await;
}

/// A's re-INVITE crosses B's UPDATE offer and is refused 491; her ACK of that
/// refusal comes before her final to his offer, which alone releases the
/// re-INVITE.
#[tokio::test(start_paused = true)]
async fn the_ack_of_a_refusal_releases_no_realign_while_the_callees_update_is_open() {
    let mut t = Call::new("reroute-realign-ack-then-update-final").await;
    let (mut asked, mut held) = t.bob_offers().await;
    let mut hers = t.alice_dialog.request(InDialogMethod::Invite, Some(ALICE_SECOND)).await;
    t.c_offers().await;
    hers.expect(491).await;
    t.still_waits("her final to his UPDATE offer").await;
    held.respond(491, "Request Pending").await;
    asked.expect(491).await;
    let alice = t.alice.addr();
    t.completes_on(alice, "SIP/2.0 491 ", ALICE_SECOND).await;
}

/// The same with her final to his offer first: her ACK of the refusal alone
/// releases the re-INVITE.
#[tokio::test(start_paused = true)]
async fn the_update_final_releases_no_realign_while_the_ack_of_a_refusal_is_due() {
    let mut t = Call::new("reroute-realign-update-final-then-ack").await;
    let (mut asked, mut held) = t.bob_offers().await;
    let mut hers = t.alice_dialog.request(InDialogMethod::Invite, Some(ALICE_SECOND)).await;
    t.c_offers().await;
    held.respond(491, "Request Pending").await;
    asked.expect(491).await;
    t.still_waits("her ACK of the refusal").await;
    hers.expect(491).await;
    let alice = t.alice.addr();
    t.completes_on(alice, "ACK ", ALICE_SECOND).await;
}
