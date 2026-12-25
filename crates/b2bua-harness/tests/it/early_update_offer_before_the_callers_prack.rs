//! A callee's UPDATE offer in an early dialog is relayed to the caller only
//! once her face meets RFC 3311 §5.1: the answer to her INVITE offer reached
//! her in a reliable provisional, and this stack took her PRACK for it. Until
//! then, relayed, the offer would reach her from a callee that has not taken
//! that PRACK, which §5.1 forbids: the stack refuses it with 500 and a
//! `Retry-After` (§5.2), and never relays it.
//!
//! ```text
//!   alice                b2bua                 bob
//!     INVITE (offer) →     INVITE (offer) →
//!                      ←   183 (rel, answer)
//!     ← 183 (rel, answer)
//!                      ←   UPDATE (offer)
//!                          500 + Retry-After → [nothing relayed]
//!     PRACK →              PRACK →
//!                      ←   200 (PRACK)
//!     ← 200 (PRACK)
//!                      ←   UPDATE (offer)
//!     ← UPDATE (offer)
//!     200 (answer) →       200 (answer) →
//! ```

use b2bua_harness::{settle_until, B2buaSut};
use scenario_harness::{Harness, Party, WaiverScope};
use sip_message::generators::InDialogMethod;
use sip_message::header::HeaderName;

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n";
/// Bob's hold re-offer: his own session, the next version (RFC 3264 §8).
const BOB_REOFFER: &str = "v=0\r\no=bob 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendonly\r\n";
/// Alice's answer to the hold: her session, the next version.
const ALICE_REANSWER: &str = "v=0\r\no=alice 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=recvonly\r\n";

/// Bob answers reliably and offers in an UPDATE before alice's PRACK has
/// passed: 500 with `Retry-After`, and alice sees no UPDATE. Once her PRACK
/// has passed, his offer is relayed and answered end to end.
#[tokio::test(start_paused = true)]
async fn a_callee_offer_before_the_callers_prack_draws_500_and_is_not_relayed() {
    let h = Harness::new("b2bua-early-update-offer-before-prack");
    h.waive(
        WaiverScope::rule(
            "early-update-offer-after-reliable-answer",
            "bob deliberately offers in an early UPDATE before the PRACK of his reliable answer",
        )
        .on_party("bob"),
    );
    let alice = h.agent("alice", "127.0.0.1:7395").await;
    let bob = h.agent("bob", "127.0.0.1:7396").await;
    let b2bua =
        B2buaSut::route_all_to("127.0.0.1", 7396).start(&h, "b2bua", "127.0.0.1:7397").await;

    let mut call = alice
        .invite(&bob)
        .with_sdp(OFFER)
        .with_header("Supported", "100rel")
        .through(b2bua.addr)
        .send()
        .await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(183, "Session Progress").reliable(1).with_sdp(ANSWER).await;
    let progress = call.expect(183).await;
    let a_tag = progress.to().tag().expect("the caller's early dialog").to_string();
    let rseq = progress.raw(HeaderName::RSeq).next().expect("a reliable 183").trim().to_string();

    let mut early = uas.dialog();
    let mut early_offer = early.request(InDialogMethod::Update, Some(BOB_REOFFER)).await;
    let refused = early_offer.expect(500).await;
    assert!(refused.raw(HeaderName::RetryAfter).next().is_some(), "the 500 states Retry-After");
    assert!(
        alice.try_receive_tolerating("UPDATE", &["183"]).await.is_none(),
        "the offer is not relayed to the caller"
    );

    let mut prack = call
        .send_request(InDialogMethod::Prack)
        .with_to_tag(&a_tag)
        .with_rack(&format!("{rseq} {} INVITE", Party::Caller.first_cseq()))
        .send()
        .await;
    bob.receive("PRACK").await.respond(200, "OK").await;
    prack.expect(200).await;

    let mut offer = early.request(InDialogMethod::Update, Some(BOB_REOFFER)).await;
    alice.receive("UPDATE").await.respond(200, "OK").with_sdp(ALICE_REANSWER).await;
    offer.expect(200).await;

    uas.respond(200, "OK").await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;

    settle_until(|| b2bua.is_reaped()).await;
    alice.drain().await;
    bob.drain().await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
}
