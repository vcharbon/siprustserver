//! The stack ACKs the 2xx its relayed re-INVITE took (RFC 3261 §13.2.2.4)
//! when the call ends before the far party's ACK of that 2xx came: bob
//! re-INVITEs alice, she answers 200, bob never ACKs. Whoever ends the call,
//! whenever it ends, and at the ACK give-up (§13.3.1.4), alice takes the
//! stack's ACK of her 200 before the call's end reaches her: bare where her
//! 200 answered bob's offer, answering her offer with every stream rejected
//! (RFC 3264 §6) where bob's re-INVITE made none.
//!
//! ```text
//!   offer in bob's re-INVITE | offer in alice's 200
//!   × alice BYEs inside T1             ACK, then 200 to her BYE
//!   × alice repeats her 200 at T1,
//!     then BYEs after it               ACK, then 200 to her BYE
//!   × bob BYEs inside T1               ACK, then the stack's BYE
//!   × nobody ends it: the give-up      ACK, then the stack's BYE
//! ```
//!
//! bob's silence is the subject: `no-ack-to-reinvite-2xx` is waived on him
//! alone, never on the stack.

use std::time::Duration;

use b2bua_harness::{B2buaScene, B2buaSut};
use scenario_harness::{ClientReinvite, Dialog, Inbound, ServerTxn, WaiverScope};

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";
/// Bob's re-offer: his session one version up, another port.
const BOB_REOFFER: &str = "v=0\r\no=bob 1 2 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20002 RTP/AVP 0\r\n";
/// Alice's answer to [`BOB_REOFFER`], her session one version up.
const ALICE_REANSWER: &str = "v=0\r\no=alice 1 2 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10002 RTP/AVP 0\r\n";
/// Alice's offer in her 200 to bob's offerless re-INVITE, her session one
/// version up.
const ALICE_REOFFER: &str = "v=0\r\no=alice 1 2 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10002 RTP/AVP 0\r\n";

/// The stack's give-up on the far party's ACK, kept short so the paused
/// clock reaches it in a few steps.
const ACK_TIMEOUT_SEC: i64 = 6;
/// T1 (RFC 3261 §17.1.1.1): the first interval of alice's 2xx ladder.
const T1: Duration = Duration::from_millis(500);
/// Bob takes alice's 200 two 100 ms hops after she sent it; a party ending
/// the call "inside T1" does so 300 ms after her 200, the stack's own first
/// rung toward bob falling at 600 ms.
const INSIDE_T1: Duration = Duration::from_millis(100);
/// From bob's 200 to alice's repeat of her 200 at T1.
const TO_HER_REPEAT: Duration = Duration::from_millis(300);
/// From alice's repeat to her BYE: 700 ms after her first 200, past the
/// stack's first rung toward bob and short of the next.
const AFTER_T1: Duration = Duration::from_millis(200);
/// Past the last hop of an exchange.
const SETTLED: Duration = Duration::from_millis(100);

/// Who carries the offer of bob's re-INVITE round.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Offer {
    /// Bob's re-INVITE offers; alice's 200 answers, and its ACK owes nothing.
    InReinvite,
    /// Bob's re-INVITE offers nothing; alice's 200 offers, and its ACK owes
    /// the answer (RFC 3264 §4).
    InHer2xx,
}

/// How the call ends while bob's ACK has not come.
#[derive(Clone, Copy, PartialEq, Eq)]
enum End {
    /// Alice BYEs inside her 2xx's first interval.
    CallerByeInsideT1,
    /// Alice repeats her 200 at T1, then BYEs.
    CallerByeAfterT1,
    /// Bob BYEs inside alice's 2xx's first interval.
    CalleeBye,
    /// Nobody: the stack gives up on bob's ACK and ends the call.
    GiveUp,
}

/// The call with bob's re-INVITE answered by alice and his ACK withheld.
struct Unacked {
    s: B2buaScene,
    alice_dialog: Dialog,
    bob_dialog: Dialog,
    at_alice: ServerTxn,
    /// Bob's re-INVITE transaction, kept so its 200 stays his.
    _his: ClientReinvite,
}

/// Alice calls bob through the stack; bob re-INVITEs her, offering as `offer`
/// says; she answers 200 and it reaches bob, who never ACKs it.
async fn unacked(name: &str, offer: Offer) -> Unacked {
    let s = B2buaScene::with_b2bua(name, |bob_port| {
        B2buaSut::route_all_to("127.0.0.1", bob_port).tune(|c| c.ack_timeout_sec = ACK_TIMEOUT_SEC)
    })
    .await;
    s.h.waive(
        WaiverScope::rule(
            "no-ack-to-reinvite-2xx",
            "bob never ACKs the 2xx to his re-INVITE: the stack's ACK of alice's 200 is under test",
        )
        .on_party("bob"),
    );
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let alice_dialog = call.ack().await;
    s.bob.receive("ACK").await;
    let mut bob_dialog = uas.dialog();

    let reoffer = (offer == Offer::InReinvite).then_some(BOB_REOFFER);
    let mut his = bob_dialog.reinvite(reoffer).await;
    let mut at_alice = s.alice.receive("INVITE").await;
    let hers = match offer {
        Offer::InReinvite => ALICE_REANSWER,
        Offer::InHer2xx => ALICE_REOFFER,
    };
    at_alice.respond(200, "OK").with_sdp(hers).await;
    his.expect(200).await;
    Unacked { s, alice_dialog, bob_dialog, at_alice, _his: his }
}

/// The next message alice reads is the stack's ACK of her 200 to the
/// re-INVITE numbered `cseq`: bare where her 200 answered, carrying her offer
/// answered with every stream rejected where her 200 offered.
async fn assert_her_200_acked(alice: &scenario_harness::Agent, cseq: u32, offer: Offer) {
    let ack = match alice.recv_any().await.expect("alice reads the next message") {
        Inbound::Request(r) if r.request().method().as_str() == "ACK" => r,
        Inbound::Request(r) => {
            panic!("alice took a {} before the stack's ACK of her 200", r.request().method())
        }
        Inbound::Response(r) => panic!(
            "alice took a {} to her {} before the stack's ACK of her 200",
            r.status(),
            r.cseq().method()
        ),
    };
    assert_eq!(ack.request().cseq().seq(), cseq, "the ACK names her 200's re-INVITE");
    let body = String::from_utf8_lossy(ack.request().body()).into_owned();
    match offer {
        Offer::InReinvite => assert_eq!(body, "", "her 200 answered bob's offer: a bare ACK"),
        Offer::InHer2xx => assert!(
            body.contains("m=audio 0 "),
            "her 200 offered: the ACK answers it with every stream rejected, got {body:?}"
        ),
    }
}

/// Run `end` on the call [`unacked`] leaves, and check alice takes the
/// stack's ACK of her 200 before the call's end reaches her; the call then
/// ends clean.
async fn ends_with_her_200_acked(name: &str, offer: Offer, end: End) {
    let Unacked { s, mut alice_dialog, mut bob_dialog, mut at_alice, _his } =
        unacked(name, offer).await;
    let cseq = at_alice.request().cseq().seq();
    match end {
        End::CallerByeInsideT1 | End::CallerByeAfterT1 => {
            if end == End::CallerByeAfterT1 {
                s.h.advance(TO_HER_REPEAT).await;
                let hers = if offer == Offer::InReinvite { ALICE_REANSWER } else { ALICE_REOFFER };
                at_alice.respond(200, "OK").with_sdp(hers).await;
                s.h.advance(AFTER_T1).await;
            } else {
                s.h.advance(INSIDE_T1).await;
            }
            let mut bye = alice_dialog.bye().await;
            assert_her_200_acked(&s.alice, cseq, offer).await;
            bye.expect(200).await;
            s.bob.drain().await;
            s.bob.receive("BYE").await.respond(200, "OK").await;
        }
        End::CalleeBye => {
            s.h.advance(INSIDE_T1).await;
            let mut bye = bob_dialog.bye().await;
            assert_her_200_acked(&s.alice, cseq, offer).await;
            s.alice.receive("BYE").await.respond(200, "OK").await;
            bye.expect(200).await;
        }
        End::GiveUp => {
            s.h.advance(Duration::from_secs(ACK_TIMEOUT_SEC as u64)).await;
            s.h.advance(SETTLED).await;
            assert_her_200_acked(&s.alice, cseq, offer).await;
            s.alice.receive("BYE").await.respond(200, "OK").await;
            s.bob.drain().await;
            s.bob.receive("BYE").await.respond(200, "OK").await;
        }
    }
    s.h.advance(T1).await;
    s.alice.drain().await;
    s.bob.drain().await;
    let _report = s.finish().await;
}

#[tokio::test(start_paused = true)]
async fn callers_bye_inside_t1_after_her_answering_200_draws_a_bare_ack_first() {
    ends_with_her_200_acked(
        "reinvite-2xx-acked-caller-bye-inside-t1-answer",
        Offer::InReinvite,
        End::CallerByeInsideT1,
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn callers_bye_inside_t1_after_her_offering_200_draws_a_rejecting_ack_first() {
    ends_with_her_200_acked(
        "reinvite-2xx-acked-caller-bye-inside-t1-offer",
        Offer::InHer2xx,
        End::CallerByeInsideT1,
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn callers_bye_after_t1_after_her_answering_200_draws_a_bare_ack_first() {
    ends_with_her_200_acked(
        "reinvite-2xx-acked-caller-bye-after-t1-answer",
        Offer::InReinvite,
        End::CallerByeAfterT1,
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn callers_bye_after_t1_after_her_offering_200_draws_a_rejecting_ack_first() {
    ends_with_her_200_acked(
        "reinvite-2xx-acked-caller-bye-after-t1-offer",
        Offer::InHer2xx,
        End::CallerByeAfterT1,
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn callees_bye_after_her_answering_200_draws_a_bare_ack_before_her_bye() {
    ends_with_her_200_acked(
        "reinvite-2xx-acked-callee-bye-answer",
        Offer::InReinvite,
        End::CalleeBye,
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn callees_bye_after_her_offering_200_draws_a_rejecting_ack_before_her_bye() {
    ends_with_her_200_acked("reinvite-2xx-acked-callee-bye-offer", Offer::InHer2xx, End::CalleeBye)
        .await;
}

#[tokio::test(start_paused = true)]
async fn the_give_up_after_her_answering_200_acks_it_bare_before_her_bye() {
    ends_with_her_200_acked("reinvite-2xx-acked-give-up-answer", Offer::InReinvite, End::GiveUp)
        .await;
}

#[tokio::test(start_paused = true)]
async fn the_give_up_after_her_offering_200_acks_it_rejecting_before_her_bye() {
    ends_with_her_200_acked("reinvite-2xx-acked-give-up-offer", Offer::InHer2xx, End::GiveUp).await;
}
