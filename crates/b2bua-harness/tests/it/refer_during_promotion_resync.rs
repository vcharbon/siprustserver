//! A blind transfer asked while the stack's own resync re-INVITE holds the
//! transferee A's dialog (RFC 3261 §14.1). B's early media was promoted to A's
//! 200, B's real 200 steers media elsewhere, so the stack re-INVITEs A; B
//! REFERs her to C before that round ends.
//!
//! C is no callee of A's: its answer, its refusal and its provisionals are the
//! transfer's, never the promotion's. The re-INVITE carrying C's offer to A
//! waits for the resync, whatever its step when C offers:
//!
//! ```text
//!   the resync itself waits for A's ACK of the promoted 200
//!   A holds the resync with no final
//!   A refused the resync for now, and it waits to be sent again
//! ```
//!
//! It leaves once her 200 to the resync is ACKed, and the transfer completes.
//! Where a refusal of a re-INVITE of hers awaits her ACK by then, it leaves at
//! that refusal's Timer H (RFC 3261 §17.2.1).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::test_adapter::{default_call_refer, route_to_with_18x};
use b2bua::decision::{NewCallResponse, ScriptedDecisionEngine};
use b2bua_harness::{settle_until, B2buaSut};
use call::features::{ReferFeature, RelayFirst18xStrategy};
use scenario_harness::{Agent, ClientInvite, Dialog, Harness, ServerTxn, WaiverScope};
use sip_message::generators::InDialogMethod;

use crate::common::reinvite_retry::{retry_after, retry_of};
use crate::common::sdp::apart_from_origin;
use crate::common::transfer::transferee_answers;

const ALICE_OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10000 RTP/AVP 8\r\n";
/// B's early-media answer in his 183, promoted to A's 200.
const BOB_EARLY: &str = "v=0\r\no=bob 1 1 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20000 RTP/AVP 8\r\n";
/// B's answer in his 200, steering media elsewhere: the resync offers it A.
const BOB_FINAL: &str = "v=0\r\no=bob 1 2 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20002 RTP/AVP 8\r\n";
/// A's answer to the resync.
const ALICE_RESYNCED: &str = "v=0\r\no=alice 1 2 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10002 RTP/AVP 8\r\n";
const CHARLIE_ANSWER: &str = "v=0\r\no=charlie 9 8 IN IP4 192.0.2.30\r\ns=-\r\nc=IN IP4 192.0.2.30\r\nt=0 0\r\nm=audio 30000 RTP/AVP 8\r\n";
/// C's offer in the 2xx to the offerless re-INVITE.
const CHARLIE_OFFER: &str = "v=0\r\no=charlie 9 9 IN IP4 192.0.2.30\r\ns=-\r\nc=IN IP4 192.0.2.30\r\nt=0 0\r\nm=audio 30002 RTP/AVP 8\r\n";
/// A's answer to [`CHARLIE_OFFER`].
const ALICE_REALIGNED: &str = "v=0\r\no=alice 1 3 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10004 RTP/AVP 8\r\n";

/// Past every round trip of the transfer on the harness's 1 ms hops, short of
/// the first repeat of a 2xx (T1).
const SETTLED: Duration = Duration::from_millis(50);
/// How long C rings where A never ACKs a refusal: C's offer, whose ACK waits
/// 30 s for her answer, outlives that refusal's Timer H.
const RINGING: Duration = Duration::from_secs(10);
/// Timer H of a refusal (64·T1, RFC 3261 §17.2.1).
const TIMER_H: Duration = Duration::from_secs(32);
/// Between the refusal's last repeat (31.5 s) and its Timer H, past the round
/// trips of C's offer.
const SHORT_OF_TIMER_H: Duration = Duration::from_millis(300);
/// The wait A's 500 to the resync asks for.
const RETRY_AFTER_SEC: u32 = 5;

/// The parties once B's 200 confirmed the promoted call and C holds the INVITE
/// that dials it.
struct Referred {
    h: Harness,
    b2bua: B2buaSut,
    alice: Agent,
    bob: Agent,
    charlie: Agent,
    /// A's INVITE, answered by the promoted 200.
    call: ClientInvite,
    /// Her dialog, once she ACKed that 200.
    alice_dialog: Option<Dialog>,
    dialling_c: ServerTxn,
}

/// A calls B, his 183 is promoted to her 200, which she ACKs where
/// `she_acks`. His 200 steers media elsewhere, and he REFERs her to C.
async fn until_c_is_dialled(name: &str, she_acks: bool) -> Referred {
    let h = Harness::with_transit_delay(name, 1);
    let alice = h.agent_auto("alice").await;
    let bob = h.agent_auto("bob").await;
    let charlie = h.agent_auto("charlie").await.transfer_target();
    let b = bob.addr();
    let decision = ScriptedDecisionEngine::builder()
        .fallback(move |_req| {
            let strategy = RelayFirst18xStrategy::PromotePemTo200;
            let mut r = route_to_with_18x(&b.ip().to_string(), b.port(), strategy);
            r.features.refer = Some(ReferFeature::default());
            NewCallResponse::Route(r)
        })
        .on_refer(default_call_refer)
        .build();
    let b2bua = B2buaSut::builder(Arc::new(decision))
        .tune(|c| c.keepalive_interval_sec = 3_600)
        .start(&h, "b2bua", &h.next_addr().to_string())
        .await;

    let mut call = alice.invite(&bob).with_sdp(ALICE_OFFER).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(183, "Session Progress")
        .with_header("P-Early-Media", "sendrecv")
        .with_sdp(BOB_EARLY)
        .await;
    call.expect(200).await;
    let mut alice_dialog = None;
    if she_acks {
        alice_dialog = Some(call.ack().await);
    }
    uas.respond(200, "OK").with_sdp(BOB_FINAL).await;
    bob.receive("ACK").await;
    let mut bob_dialog = uas.dialog();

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
    let dialling_c = charlie.receive("INVITE").await;
    Referred { h, b2bua, alice, bob, charlie, call, alice_dialog, dialling_c }
}

impl Referred {
    /// C answers: B is told the transfer succeeded, C offers in its 200 to the
    /// offerless re-INVITE, and nothing leaves toward A.
    async fn c_offers(&mut self) {
        self.dialling_c.respond(200, "OK").with_sdp(CHARLIE_ANSWER).await;
        self.charlie.receive("ACK").await;
        self.h.advance(SETTLED).await;
        let told = self.bob.try_receive_tolerating("NOTIFY", &[]).await;
        let mut told = told.expect("C's answer is the transfer's: B hears it succeeded");
        assert!(told.request().body().starts_with(b"SIP/2.0 200"), "with C's 200");
        told.respond(200, "OK").await;
        let mut to_c = self.charlie.receive("INVITE").await;
        let invites = self.invites_to_alice();
        to_c.respond(200, "OK").with_sdp(CHARLIE_OFFER).await;
        self.h.advance(SETTLED).await;
        assert_eq!(
            (self.refused(), self.invites_to_alice()),
            (vec![], invites),
            "the re-INVITE carrying C's offer waits for the resync",
        );
    }

    /// The re-INVITEs of the stack's own an INVITE in progress refused so far.
    fn refused(&mut self) -> Vec<String> {
        let violations = self.b2bua.take_model_violations();
        violations.iter().filter_map(|v| v.lines().next()).map(str::to_string).collect()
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

    /// A receives the resync offering B's final description.
    async fn resync(&self) -> ServerTxn {
        let resync = self.alice.receive("INVITE").await;
        assert_eq!(
            apart_from_origin(&String::from_utf8_lossy(resync.request().body())),
            apart_from_origin(BOB_FINAL),
            "the resync offers B's final description",
        );
        resync
    }

    /// A answers `resync` and the stack ACKs her.
    async fn she_is_resynced(&self, resync: &mut ServerTxn) {
        resync.respond(200, "OK").with_sdp(ALICE_RESYNCED).await;
        self.alice.receive("ACK").await;
    }

    /// The re-INVITE carrying C's offer reaches A, she answers it, B is
    /// released, and A and C talk until she hangs up.
    async fn completes(self) {
        self.h.advance(SETTLED).await;
        let realign = self.alice.try_receive_tolerating("INVITE", &[]).await;
        let mut realign = realign.expect("the re-INVITE carrying C's offer leaves");
        assert_eq!(
            apart_from_origin(&String::from_utf8_lossy(realign.request().body())),
            apart_from_origin(CHARLIE_OFFER),
            "it carries C's offer",
        );
        transferee_answers(&mut realign, &self.alice, &self.charlie, ALICE_REALIGNED).await;
        self.bob.receive("BYE").await.respond(200, "OK").await;
        let charlie = self.charlie.clone();
        self.she_hangs_up_on(&charlie).await;
    }

    /// A's BYE ends the call on `peer`.
    async fn she_hangs_up_on(mut self, peer: &Agent) {
        let mut bye = self.alice_dialog.take().expect("she ACKed her 200").bye().await;
        peer.receive("BYE").await.respond(200, "OK").await;
        bye.expect(200).await;
        assert_eq!(self.refused(), Vec::<String>::new(), "no re-INVITE of the stack's was refused");
        settle_until(|| self.b2bua.is_reaped()).await;
        self.b2bua.assert_fully_reaped();
        let _ = self.h.finish().await;
    }
}

/// C offers while A holds the resync with no final.
#[tokio::test(start_paused = true)]
async fn the_realign_waits_for_the_answer_to_the_resync() {
    let mut t = until_c_is_dialled("refer-realign-awaits-resync-answer", true).await;
    let mut resync = t.resync().await;
    t.c_offers().await;
    t.she_is_resynced(&mut resync).await;
    t.completes().await;
}

/// C offers while the resync she refused for now waits to be sent again.
#[tokio::test(start_paused = true)]
async fn the_realign_waits_for_the_resync_refused_for_now() {
    let mut t = until_c_is_dialled("refer-realign-awaits-resync-retry", true).await;
    let mut refused = t.resync().await;
    retry_after(&mut refused, &t.alice, RETRY_AFTER_SEC).await;
    t.c_offers().await;
    t.h.advance(Duration::from_secs(RETRY_AFTER_SEC.into())).await;
    let mut resync = retry_of(&refused, &t.alice).await;
    t.she_is_resynced(&mut resync).await;
    t.completes().await;
}

/// C offers while her ACK of the promoted 200 is still to come: that ACK sends
/// the resync, and her answer to it the re-INVITE carrying C's offer.
#[tokio::test(start_paused = true)]
async fn the_realign_leaves_after_the_resync_her_ack_releases() {
    let mut t = until_c_is_dialled("refer-realign-awaits-resync-send", false).await;
    t.c_offers().await;
    t.alice_dialog = Some(t.call.ack().await);
    let mut resync = t.resync().await;
    t.she_is_resynced(&mut resync).await;
    t.completes().await;
}

/// A's own re-INVITE crosses the resync and is refused 491, which she never
/// ACKs. She answers the resync after C offered.
#[tokio::test(start_paused = true)]
async fn the_realign_leaves_at_timer_h_of_a_refusal_she_never_acks() {
    let mut t = until_c_is_dialled("refer-realign-awaits-refusal-timer-h", true).await;
    let never_acks = "alice never ACKs the refusal of her crossing re-INVITE: the wait under test";
    t.h.waive(
        WaiverScope::rule("unacked-invite-non-2xx-final", never_acks).on_party(t.alice.name()),
    );
    let mut resync = t.resync().await;
    resync.respond(100, "Trying").await;
    let mut dialog = t.alice_dialog.take().expect("she ACKed her 200");
    let _never_acked = dialog.request(InDialogMethod::Invite, Some(ALICE_RESYNCED)).await;
    t.alice_dialog = Some(dialog);
    t.dialling_c.respond(180, "Ringing").await;
    t.h.advance(RINGING).await;
    t.c_offers().await;
    resync.respond(200, "OK").with_sdp(ALICE_RESYNCED).await;
    t.h.advance(TIMER_H - RINGING - SHORT_OF_TIMER_H).await;
    assert_eq!((t.refused(), t.invites_to_alice()), (vec![], 1), "it waits for her ACK");
    t.alice.drain().await;
    t.h.advance(SHORT_OF_TIMER_H).await;
    t.completes().await;
}

/// C rings then refuses while A holds the resync: the transfer alone fails, B
/// hears C's final, and A and B talk on.
#[tokio::test(start_paused = true)]
async fn the_targets_refusal_during_the_resync_fails_the_transfer_alone() {
    let mut t = until_c_is_dialled("refer-target-refuses-during-resync", true).await;
    let mut resync = t.resync().await;
    t.dialling_c.respond(180, "Ringing").await;
    t.dialling_c.respond(603, "Decline").await;
    t.charlie.receive("ACK").await;
    t.h.advance(SETTLED).await;
    let told = t.bob.try_receive_tolerating("NOTIFY", &[]).await;
    let mut told = told.expect("C's refusal is the transfer's: B hears it failed");
    assert!(told.request().body().starts_with(b"SIP/2.0 603"), "with C's 603");
    told.respond(200, "OK").await;
    t.she_is_resynced(&mut resync).await;
    let bob = t.bob.clone();
    t.she_hangs_up_on(&bob).await;
}
