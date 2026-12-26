//! A release reroute whose realign comes due while a re-INVITE relayed
//! between the caller A and the displaced callee B has no final (RFC 3261
//! §14.1).
//!
//! One of them re-INVITEs shortly before the call's maximum duration, the
//! other holds its final, the cap fires and the replacement C answers. The
//! re-INVITE carrying C's offer waits for the end of the INVITE in progress
//! on A's dialog. It leaves
//!
//! ```text
//!   her final >= 300 to B's re-INVITE     in the turn that relays it to B
//!   her 200 to B's re-INVITE              once B's ACK is relayed to her
//!   B's final to her own re-INVITE        on her ACK of it
//! ```
//!
//! and the call goes on between A and C. The answer she gives B's re-INVITE
//! completes no reroute, and her refusal of it ends no call. Where B gives no
//! final, the re-INVITE never leaves: the ACK of C's 2xx waits no longer than
//! where A has it and does not answer, and the reroute ends.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::route_to;
use b2bua::decision::{
    CallReleaseResponse, NewCallResponse, ReleaseOutcome, ScriptedDecisionEngine,
};
use b2bua_harness::{settle_until, B2buaSut};
use call::{CdrEventType, ReleaseEventKind};
use scenario_harness::{Agent, Dialog, Harness, InDialogTxn, ServerTxn};
use sip_message::generators::InDialogMethod;

use crate::common::sdp::apart_from_origin;
use crate::common::transfer::{target_released, transferee_answers};

const ALICE_OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\n";
const BOB_ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\n";
/// A's description in the held re-INVITE round: her offer or her answer.
const ALICE_SECOND: &str = "v=0\r\no=alice 1 2 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10002 RTP/AVP 8\r\n";
/// B's description in the held re-INVITE round: his offer or his answer.
const BOB_SECOND: &str = "v=0\r\no=bob 1 2 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20002 RTP/AVP 8\r\n";
/// C's offer in its 2xx to the replacement INVITE, which makes none.
const CAROL_OFFER: &str = "v=0\r\no=carol 7 7 IN IP4 192.0.2.30\r\ns=-\r\nc=IN IP4 192.0.2.30\r\nt=0 0\r\nm=audio 30000 RTP/AVP 8\r\n";
/// A's answer to the re-INVITE carrying [`CAROL_OFFER`] once she stated
/// [`ALICE_SECOND`]; where she refused B's offer instead, that is her answer.
const ALICE_REALIGNED: &str = "v=0\r\no=alice 1 3 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10004 RTP/AVP 8\r\n";

/// The maximum duration of the A-B call.
const CAP: Duration = Duration::from_secs(60);
/// How long before [`CAP`] the held re-INVITE leaves.
const LEAD: Duration = Duration::from_millis(100);
/// Past every round trip of the reroute on the harness's 1 ms hops.
const SETTLED: Duration = Duration::from_millis(50);
/// The longest the ACK of C's offering 2xx waits for A's answer: 60·T1, inside
/// C's 64·T1 give-up on that 2xx (RFC 3261 §13.3.1.4), whatever the reroute
/// guard is configured to.
const HOLD_BOUND: Duration = Duration::from_secs(30);

/// Who sent the re-INVITE left without a final before the cap.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Asker {
    Caller,
    Callee,
}

/// The parties once C has answered the replacement INVITE, a re-INVITE
/// between A and B holding no final.
struct Held {
    h: Harness,
    b2bua: B2buaSut,
    alice: Agent,
    bob: Agent,
    carol: Agent,
    alice_dialog: Dialog,
    bob_dialog: Dialog,
    /// The held re-INVITE at its sender.
    asked: InDialogTxn,
    /// The held re-INVITE at the party it was relayed to.
    held: ServerTxn,
}

/// The A-B route: [`CAP`], its expiry subscribed to the release consult.
fn capped(bob: SocketAddr) -> b2bua::decision::RouteDecision {
    let mut r = route_to(&bob.ip().to_string(), bob.port());
    r.features.platform.max_duration_ms = CAP.as_millis() as i64;
    r.callback_context = Some("ctx-release".into());
    r.subscriptions = vec![ReleaseEventKind::MaxCallDuration];
    r
}

impl Held {
    /// A INVITEs B and the call is set up. [`LEAD`] before the cap `asker`
    /// re-INVITEs, the other party receives it and sends no final. The cap
    /// fires and the replacement C answers.
    async fn until_c_answered(name: &str, asker: Asker) -> Held {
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
        let mut alice_dialog = call.ack().await;
        bob.receive("ACK").await;
        let mut bob_dialog = uas.dialog();

        h.advance(CAP - LEAD).await;
        let (asked, held) = match asker {
            Asker::Caller => {
                let asked = alice_dialog.request(InDialogMethod::Invite, Some(ALICE_SECOND)).await;
                (asked, bob.receive("INVITE").await)
            }
            Asker::Callee => {
                let asked = bob_dialog.request(InDialogMethod::Invite, Some(BOB_SECOND)).await;
                (asked, alice.receive("INVITE").await)
            }
        };
        let mut carol_uas = carol.receive("INVITE").await;
        carol_uas.respond(200, "OK").with_sdp(CAROL_OFFER).await;
        let mut held = Held { h, b2bua, alice, bob, carol, alice_dialog, bob_dialog, asked, held };
        held.realign_waits(asker).await;
        held
    }

    /// The re-INVITE to A does not leave: the held one is in progress on her
    /// dialog.
    async fn realign_waits(&mut self, asker: Asker) {
        self.h.advance(SETTLED).await;
        let relayed = usize::from(asker == Asker::Callee);
        assert_eq!(
            (self.refused(), self.sent_ms(self.alice.addr(), "INVITE ").len()),
            (vec![], relayed),
            "the re-INVITE to A waits while an INVITE is in progress on her dialog",
        );
    }

    /// The re-INVITEs of the stack's own an INVITE in progress refused so far.
    fn refused(&mut self) -> Vec<String> {
        let violations = self.b2bua.take_model_violations();
        violations.iter().filter_map(|v| v.lines().next()).map(str::to_string).collect()
    }

    /// B ACKs the 200 to his re-INVITE.
    async fn bob_acks(&mut self) {
        let cseq = self.asked.sent_invite().expect("his re-INVITE").cseq().seq();
        self.bob_dialog.ack_for(cseq, None).await;
    }

    /// When each datagram the stack sent `to` left whose start line begins
    /// `start`, no copy counted.
    fn sent_ms(&self, to: SocketAddr, start: &str) -> Vec<u64> {
        self.h
            .wire_entries()
            .iter()
            .filter(|e| e.from == self.b2bua.addr && e.to == to && e.reemit.is_none())
            .filter(|e| e.raw.starts_with(start.as_bytes()))
            .map(|e| e.sent_ms)
            .collect()
    }

    /// When the stack received the first datagram `from` sent it whose start
    /// line begins `start`.
    fn first_received_ms(&self, from: SocketAddr, start: &str) -> u64 {
        let wire = self.h.wire_entries();
        let first = wire
            .iter()
            .find(|e| e.from == from && e.raw.starts_with(start.as_bytes()))
            .expect("one was sent");
        first.received_ms.expect("it reached the stack")
    }

    /// The re-INVITE carrying C's offer reaches A, who gives `answer`, which
    /// the ACK of C's 2xx carries: B is BYEd, the reroute completes, and A's
    /// BYE ends the call on C.
    async fn completes(mut self, answer: &str) {
        let mut realign = self.alice.receive("INVITE").await;
        assert_eq!(
            apart_from_origin(&String::from_utf8_lossy(realign.request().body())),
            apart_from_origin(CAROL_OFFER),
            "the re-INVITE to A carries C's offer",
        );
        assert!(self.sent_ms(self.bob.addr(), "BYE ").is_empty(), "B keeps the call until then");
        transferee_answers(&mut realign, &self.alice, &self.carol, answer).await;
        self.bob.receive("BYE").await.respond(200, "OK").await;
        let mut bye = self.alice_dialog.bye().await;
        self.carol.receive("BYE").await.respond(200, "OK").await;
        bye.expect(200).await;

        assert_eq!(self.refused(), Vec::<String>::new(), "no re-INVITE of the stack's was refused");
        settle_until(|| self.b2bua.is_reaped()).await;
        self.b2bua.assert_fully_reaped();
        let events = cdr_events(&self.b2bua);
        assert!(
            events.iter().any(|(_, r)| r.as_deref() == Some("release-reroute-completed")),
            "the reroute completes: {events:?}"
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
async fn the_callers_200_goes_to_the_displaced_callee_then_the_realign_leaves() {
    let mut t = Held::until_c_answered("reroute-realign-awaits-her-200", Asker::Callee).await;
    t.held.respond(200, "OK").with_sdp(ALICE_SECOND).await;
    t.asked.expect(200).await;
    t.bob_acks().await;
    t.alice.receive("ACK").await;
    t.completes(ALICE_REALIGNED).await;
}

/// A refuses B's re-INVITE: her refusal is relayed to him, ends no call, and
/// the re-INVITE carrying C's offer leaves in that turn.
#[tokio::test(start_paused = true)]
async fn the_callers_refusal_goes_to_the_displaced_callee_and_the_realign_leaves_with_it() {
    let mut t = Held::until_c_answered("reroute-realign-awaits-her-488", Asker::Callee).await;
    t.held.respond(488, "Not Acceptable Here").await;
    t.alice.receive("ACK").await;
    t.asked.expect(488).await;
    t.h.advance(SETTLED).await;
    let relayed = t.sent_ms(t.bob.addr(), "SIP/2.0 488 ");
    let realign = t.sent_ms(t.alice.addr(), "INVITE ").pop();
    assert_eq!(realign.as_ref(), relayed.last(), "one turn relays the 488 and sends the re-INVITE");
    t.completes(ALICE_SECOND).await;
}

/// B gives A's own re-INVITE its final after C answered: it is relayed to her,
/// and the re-INVITE carrying C's offer leaves on her ACK.
async fn the_displaced_callee_answers_late(name: &str, status: u16) {
    let mut t = Held::until_c_answered(name, Asker::Caller).await;
    if status == 200 {
        t.held.respond(200, "OK").with_sdp(BOB_SECOND).await;
        t.asked.expect(200).await;
        t.alice_dialog.ack(None).await;
    } else {
        t.held.respond(status, "Not Acceptable Here").await;
        t.asked.expect(status).await;
    }
    t.bob.receive("ACK").await;
    t.completes(ALICE_REALIGNED).await;
}

/// [`the_displaced_callee_answers_late`] with a 200.
#[tokio::test(start_paused = true)]
async fn the_realign_waits_for_the_answer_to_the_callers_own_reinvite() {
    the_displaced_callee_answers_late("reroute-realign-awaits-his-200", 200).await;
}

/// [`the_displaced_callee_answers_late`] with a refusal.
#[tokio::test(start_paused = true)]
async fn the_realign_waits_for_the_refusal_of_the_callers_own_reinvite() {
    the_displaced_callee_answers_late("reroute-realign-awaits-his-488", 488).await;
}

/// B, ringing, gives A's own re-INVITE no final under the stack's default
/// reroute guard: [`HOLD_BOUND`] after C's 2xx its ACK leaves, rejecting the
/// offer A was never sent, and the call ends on every party.
#[tokio::test(start_paused = true)]
async fn an_offer_that_never_reaches_the_caller_is_rejected_inside_the_bound() {
    let mut t = Held::until_c_answered("reroute-realign-awaits-no-final", Asker::Caller).await;
    t.held.respond(180, "Ringing").await;
    t.asked.expect(180).await;
    t.h.advance(HOLD_BOUND - 2 * SETTLED).await;
    assert!(t.sent_ms(t.carol.addr(), "ACK ").is_empty(), "C's ACK still waits");
    t.h.advance(2 * SETTLED).await;
    target_released(&t.carol).await;
    let answered = t.first_received_ms(t.carol.addr(), "SIP/2.0 200 ");
    let held = t.sent_ms(t.carol.addr(), "ACK ")[0] - answered;
    assert_eq!(held, HOLD_BOUND.as_millis() as u64, "how long C's ACK waited");
    assert!(t.sent_ms(t.alice.addr(), "INVITE ").is_empty(), "A was never re-INVITEd");

    t.asked.expect(487).await;
    t.alice.receive("BYE").await.respond(200, "OK").await;
    t.bob.receive("CANCEL").await.respond(200, "OK").await;
    t.held.respond(487, "Request Terminated").await;
    t.bob.receive("BYE").await.respond(200, "OK").await;
    t.bob.receive("ACK").await;
    settle_until(|| t.b2bua.is_reaped()).await;
    t.b2bua.assert_fully_reaped();
    let events = cdr_events(&t.b2bua);
    assert!(
        events.iter().any(|(_, r)| r.as_deref() == Some("release-reroute-timeout")),
        "the reroute ends on its bound: {events:?}"
    );
    let _ = t.h.finish().await;
}
