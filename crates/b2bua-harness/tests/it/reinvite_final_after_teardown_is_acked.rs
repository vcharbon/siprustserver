//! RFC 3261 §17.1.1.3 — the INVITE client transaction owes an ACK to every
//! non-2xx final it draws, and that obligation lives in the transaction layer,
//! not in the dialog: it survives the dialog's teardown. The shape that exposes
//! it is a relayed re-INVITE still pending (the callee has sent only a 100)
//! when the call is released. The callee owes that INVITE a 487 — for the
//! CANCEL the B2BUA sends it (§9.2) and for the BYE it takes (§15.1.2) — and
//! sends it only after the BYE is answered, so the 487 reaches the B2BUA on a
//! call it has already reaped.
//!
//! The cost of getting it wrong is observable: §17.2.1 keeps the callee's
//! INVITE server transaction in *Completed*, repeating the 487 on Timer G,
//! until the ACK arrives or Timer H (64·T1, ~32 s) fires.
//!
//! The transaction outlives the call by exactly its own timers (RFC 3261
//! §17.1.1.2, RFC 6026 §7.2): Timer D after a non-2xx, Timer M after a 2xx,
//! Timer B and its 64·T1 hold with nothing ever taken — then it is purged
//! with the rest.
//!
//! ```text
//!   the_487_to_a_relayed_reinvite_after_the_bye_is_acked
//!       alice re-INVITE → relayed to bob → bob 100 → alice BYE → the SUT
//!       CANCELs the relayed re-INVITE and relays the BYE → bob 200(CANCEL),
//!       200(BYE), the call is reaped → bob 487(re-INVITE) → the SUT's ACK on
//!       the 487's branch
//!   a_2xx_…                the 2xx crossing the CANCEL, ACKed on a fresh branch
//!   an_offer_in_a_2xx_…    the re-INVITE carried no offer, so the 2xx crossing
//!                          the BYE makes it and its ACK answers rejecting every
//!                          stream (RFC 3264 §6)
//!   an_offer_…_reaped      the same 2xx on the reaped call: the orphan's ACK
//!                          answers it in the session stated on the dialog
//!   a_late_487_…_timer_d   each Timer G repeat re-draws the hop ACK; purged
//!                          at Timer D, nothing left
//!   a_late_2xx_…_timer_m   each repeat of the 2xx re-draws the same ACK;
//!                          purged at Timer M
//!   …_purged_after_timer_b the re-INVITE draws nothing: Timer A repeats it to
//!                          Timer B, it is held 64·T1 more for the final its
//!                          CANCEL may provoke, then purged, no ACK ever sent
//! ```

use std::net::SocketAddr;
use std::time::Duration;

use b2bua_harness::{settle_until, B2buaSut};
use scenario_harness::{Harness, RunReport, ServerTxn};
use sip_txn::timers::{T1, TIMER_B, TIMER_D, TIMER_M};

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";
const REOFFER: &str = "v=0\r\no=alice 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 30000 RTP/AVP 0\r\n";

/// alice re-INVITEs; the relayed re-INVITE sits at bob on a 100 when alice
/// hangs up. The CANCEL and the BYE both reach bob, he answers them 200, the
/// call is reaped, and only then does bob answer the pending re-INVITE 487.
/// The SUT's INVITE client transaction toward bob must still ACK that final on
/// its own branch (§17.1.1.3), whatever became of the call it was relayed for.
#[tokio::test(start_paused = true)]
async fn the_487_to_a_relayed_reinvite_after_the_bye_is_acked() {
    let h = Harness::new("b2bua-reinvite-final-after-teardown");
    let alice = h.agent("alice", "127.0.0.1:5067").await;
    let bob = h.agent("bob", "127.0.0.1:5077").await;
    let b2bua =
        B2buaSut::route_all_to("127.0.0.1", 5077).start(&h, "b2bua", "127.0.0.1:5087").await;

    // ── call setup ───────────────────────────────────────────────────────────
    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    bob.receive("ACK").await;
    assert_eq!(b2bua.active_calls(), 1, "call established");

    // ── alice re-INVITEs; bob acknowledges the relayed copy with a 100 only ──
    let mut reinv = alice_dialog.reinvite(Some(REOFFER)).await;
    let mut bob_reinv = bob.receive("INVITE").await;
    assert_eq!(bob_reinv.request().body(), REOFFER.as_bytes(), "alice's re-offer reached bob");
    bob_reinv.respond(100, "Trying").await;

    // ── alice hangs up on the pending renegotiation. The SUT CANCELs the
    //    relayed re-INVITE (§9.1: it has a provisional) and relays the BYE. ─────
    let mut alice_bye = alice_dialog.bye().await;
    alice_bye.expect(200).await;
    // §15.1.2 on the a-leg: the SUT holds alice's INVITE pending when her BYE
    // lands, so it answers that INVITE 487 itself.
    reinv.expect(487).await;
    bob.receive("CANCEL").await.respond(200, "OK").await;
    let mut bob_bye = bob.receive("BYE").await;
    bob_bye.respond(200, "OK").await;
    settle_until(|| b2bua.is_reaped()).await;

    // ── the call is gone when bob's own 487 (§9.2, §15.1.2) arrives ──────────
    bob_reinv.respond(487, "Request Terminated").await;
    // §17.1.1.3: the client transaction, not the dialog, owes this ACK.
    bob_reinv.expect_ack().await;

    alice.drain().await;
    bob.drain().await;
    b2bua.assert_fully_reaped();
    let _report = h.finish().await;
}

const REANSWER: &str = "v=0\r\no=bob 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 30001 RTP/AVP 0\r\n";

/// The 2xx sibling: bob's 200 to the relayed re-INVITE crosses the SUT's
/// CANCEL on the wire and lands on a reaped call. §9.1 — a UAC whose CANCEL
/// is beaten by a 2xx still ACKs it — and §13.2.2.4 own that ACK whatever the
/// dialog's fate; without it bob ladders the 200 to 64·T1 (§13.3.1.4). The
/// round is closed (offer in the re-INVITE, answer in the 200), so the ACK is
/// bare and composable by the SUT alone.
///
/// The crossing is genuine: bob sends his first provisional only with his BYE
/// 200, so the CANCEL — held for that provisional (RFC 3261 §9.1) — leaves the SUT
/// as the call is reaped and reaches bob one transit after he has already
/// answered 200 (§9.2 lets a UAS that has answered ignore the CANCEL's
/// intent and answer the CANCEL itself 200).
#[tokio::test(start_paused = true)]
async fn a_2xx_to_a_relayed_reinvite_after_the_bye_is_acked() {
    let h = Harness::new("b2bua-reinvite-2xx-after-teardown");
    let alice = h.agent("alice", "127.0.0.1:5068").await;
    let bob = h.agent("bob", "127.0.0.1:5078").await;
    let b2bua =
        B2buaSut::route_all_to("127.0.0.1", 5078).start(&h, "b2bua", "127.0.0.1:5088").await;

    // ── call setup ───────────────────────────────────────────────────────────
    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    bob.receive("ACK").await;
    assert_eq!(b2bua.active_calls(), 1, "call established");

    // ── alice re-INVITEs; bob sits on the relayed copy without a provisional ─
    let mut reinv = alice_dialog.reinvite(Some(REOFFER)).await;
    let mut bob_reinv = bob.receive("INVITE").await;

    // ── alice hangs up; the SUT relays the BYE and holds the CANCEL for the
    //    relayed re-INVITE's first provisional (§9.1) ──────────────────────────
    let mut alice_bye = alice_dialog.bye().await;
    alice_bye.expect(200).await;
    reinv.expect(487).await;
    let mut bob_bye = bob.receive("BYE").await;
    // bob's 100 and his BYE 200 leave together: the 100 releases the CANCEL,
    // the 200 releases the call, both one transit later at the SUT.
    bob_reinv.respond(100, "Trying").await;
    bob_bye.respond(200, "OK").await;
    settle_until(|| b2bua.active_calls() == 0).await;

    // ── bob's 200 leaves before the CANCEL reaches him and lands on a reaped
    //    call: the SUT owes it an ACK all the same ────────────────────────────
    bob_reinv.respond(200, "OK").with_sdp(REANSWER).await;
    bob.receive("CANCEL").await.respond(200, "OK").await;
    let ack = bob.receive("ACK").await;
    assert_eq!(
        ack.request().cseq().seq(),
        bob_reinv.request().cseq().seq(),
        "§13.2.2.4: the ACK echoes the re-INVITE's CSeq",
    );
    assert!(ack.request().body().is_empty(), "the round is closed, so the ACK is bare");

    alice.drain().await;
    bob.drain().await;
    b2bua_harness::settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _report = h.finish().await;
}

const BOB_REOFFER: &str = "v=0\r\no=bob 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 30002 RTP/AVP 0\r\n";

/// The ACK `bob` takes for `bob_reinv`'s 2xx: it echoes the re-INVITE's CSeq
/// (§13.2.2.4) and answers the offer that 2xx made with every stream rejected
/// (RFC 3261 §13.2.2.4: the ACK MUST carry the answer; RFC 3264 §6: port 0),
/// returned.
async fn expect_rejecting_ack(bob: &scenario_harness::Agent, bob_reinv: &ServerTxn) -> String {
    let ack = bob.receive("ACK").await;
    assert_eq!(
        ack.request().cseq().seq(),
        bob_reinv.request().cseq().seq(),
        "§13.2.2.4: the ACK echoes the re-INVITE's CSeq",
    );
    let answer = String::from_utf8_lossy(ack.request().body()).to_string();
    assert!(
        answer.contains("m=audio 0 "),
        "the re-INVITE carried no offer, so the ACK answers bob's with every stream \
         rejected: {answer:?}"
    );
    answer
}

/// The delayed-offer sibling, the call still up: alice's re-INVITE carries no
/// offer, and bob holds the 200 that makes his until alice's BYE has reached
/// the SUT. That 200 crosses the BYE the SUT relays and lands before bob
/// answers it. The SUT has 487'd alice's re-INVITE and holds the CANCEL of its
/// relayed copy for a provisional (§9.1); no answer can come from alice, yet
/// the ACK must carry one (§13.2.2.4).
#[tokio::test(start_paused = true)]
async fn an_offer_in_a_2xx_crossing_the_bye_is_answered_rejecting_in_its_ack() {
    let h = Harness::new("b2bua-reinvite-offer-2xx-crossing-bye");
    let alice = h.agent("alice", "127.0.0.1:5065").await;
    let bob = h.agent("bob", "127.0.0.1:5075").await;
    let b2bua =
        B2buaSut::route_all_to("127.0.0.1", 5075).start(&h, "b2bua", "127.0.0.1:5085").await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    bob.receive("ACK").await;

    let mut reinv = alice_dialog.reinvite(None).await;
    let mut bob_reinv = bob.receive("INVITE").await;
    assert!(
        bob_reinv.request().body().is_empty(),
        "the offerless re-INVITE reached bob as it came"
    );

    let mut alice_bye = alice_dialog.bye().await;
    alice_bye.expect(200).await;
    reinv.expect(487).await;
    let mut bob_bye = bob.receive("BYE").await;
    assert_eq!(b2bua.active_calls(), 1, "the call waits on bob's BYE 200");

    bob_reinv.respond(200, "OK").with_sdp(BOB_REOFFER).await;
    expect_rejecting_ack(&bob, &bob_reinv).await;
    bob_bye.respond(200, "OK").await;

    settle_until(|| b2bua.is_reaped()).await;
    alice.drain().await;
    bob.drain().await;
    b2bua.assert_fully_reaped();
    let _report = h.finish().await;
}

/// The same 200, crossing the held CANCEL, landing once the call is reaped: the orphaned client
/// transaction composes the ACK the released call no longer can (ADR-0034),
/// and answers the offer the same way, in the session the SUT stated on the
/// dialog: alice's origin, one version up (RFC 3264 §8, RFC 4566 §5.2).
#[tokio::test(start_paused = true)]
async fn an_offer_in_a_2xx_after_the_call_is_reaped_is_answered_rejecting_in_its_ack() {
    let h = Harness::new("b2bua-reinvite-offer-2xx-after-teardown");
    let alice = h.agent("alice", "127.0.0.1:5063").await;
    let bob = h.agent("bob", "127.0.0.1:5073").await;
    let b2bua =
        B2buaSut::route_all_to("127.0.0.1", 5073).start(&h, "b2bua", "127.0.0.1:5083").await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    bob.receive("ACK").await;

    let mut reinv = alice_dialog.reinvite(None).await;
    let mut bob_reinv = bob.receive("INVITE").await;
    let mut alice_bye = alice_dialog.bye().await;
    alice_bye.expect(200).await;
    reinv.expect(487).await;
    let mut bob_bye = bob.receive("BYE").await;
    bob_reinv.respond(100, "Trying").await;
    bob_bye.respond(200, "OK").await;
    settle_until(|| b2bua.calls_reaped()).await;

    bob_reinv.respond(200, "OK").with_sdp(BOB_REOFFER).await;
    bob.receive("CANCEL").await.respond(200, "OK").await;
    let answer = expect_rejecting_ack(&bob, &bob_reinv).await;
    assert!(
        answer.contains("o=alice 1 2 IN IP4 127.0.0.1\r\n"),
        "the answer continues the session the SUT stated to bob, one version up: {answer:?}"
    );

    alice.drain().await;
    bob.drain().await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _report = h.finish().await;
}

/// The same crossing when bob made his offer in a reliable 183 and alice's
/// PRACK answered it end to end (RFC 3262 §5): the round is closed, so his 200
/// repeating that description makes no offer, and its ACK carries no body
/// (RFC 3264 §4: a second answer would be an offer nobody asked for). bob's
/// 200 leaves half a transit after alice's BYE: it reaches the SUT after her
/// BYE, and leaves bob before the SUT's CANCEL and BYE reach him.
#[tokio::test(start_paused = true)]
async fn a_2xx_after_a_prack_answered_offer_crossing_the_bye_is_acked_bare() {
    let h = Harness::new("b2bua-reinvite-prack-answered-2xx-crossing-bye");
    let alice = h.agent("alice", "127.0.0.1:5062").await;
    let bob = h.agent("bob", "127.0.0.1:5072").await;
    let b2bua = B2buaSut::route_all_to("127.0.0.1", 5072)
        .tune(|c| c.keepalive_interval_sec = 600)
        .start(&h, "b2bua", "127.0.0.1:5082")
        .await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    bob.receive("ACK").await;

    let mut reinv = alice_dialog
        .send_request(sip_message::generators::InDialogMethod::Invite)
        .with_header("Allow", "INVITE, ACK, CANCEL, BYE, OPTIONS, UPDATE, INFO, PRACK")
        .with_header("Supported", "100rel")
        .send_cancellable()
        .await;
    let mut bob_reinv = bob.receive("INVITE").await;
    bob_reinv.respond(183, "Session Progress").reliable(4711).with_sdp(BOB_REOFFER).await;
    let p183 = reinv.expect(183).await;
    let rseq = b2bua_harness::stated_by_response(&p183, "RSeq").expect("a reliable 183");
    let mut prack = alice_dialog
        .send_request(sip_message::generators::InDialogMethod::Prack)
        .with_rack(&format!("{} {} INVITE", rseq.trim(), p183.cseq().seq()))
        .with_sdp(REOFFER)
        .send()
        .await;
    bob.receive("PRACK").await.respond(200, "OK").await;
    prack.expect(200).await;

    let mut alice_bye = alice_dialog.bye().await;
    h.advance(Duration::from_millis(50)).await;
    bob_reinv.respond(200, "OK").with_sdp(BOB_REOFFER).await;
    alice_bye.expect(200).await;
    reinv.expect(487).await;
    let mut bob_bye = bob.receive_absorbing("BYE", &["CANCEL"]).await;
    let ack = bob.receive_absorbing("ACK", &["CANCEL"]).await;
    assert_eq!(ack.request().cseq().seq(), bob_reinv.request().cseq().seq());
    assert!(ack.request().body().is_empty(), "the PRACK closed the round: a bare ACK");
    bob_bye.respond(200, "OK").await;

    settle_until(|| b2bua.is_reaped()).await;
    alice.drain().await;
    bob.drain().await;
    b2bua.assert_fully_reaped();
    let _report = h.finish().await;
}

/// Every ACK the SUT put on `callee`'s socket, in wire order.
fn acks_to(report: &RunReport, sut: SocketAddr, callee: SocketAddr) -> Vec<Vec<u8>> {
    report
        .entries()
        .iter()
        .filter(|e| e.from == sut && e.to == callee && e.raw.starts_with(b"ACK "))
        .map(|e| e.raw.clone())
        .collect()
}

/// The 487 comes late and bob's Timer G repeats it: each repeat re-draws the
/// hop ACK (§17.1.1.2 Completed). The orphaned transaction is held for Timer
/// D from the first 487 — the earliest moment the SUT may forget it — and the
/// layer is empty afterwards: no transaction, no timer, no call.
#[tokio::test(start_paused = true)]
async fn a_late_487_is_re_acked_on_each_repeat_and_purged_at_timer_d() {
    b2bua_harness::one_worker("it reads the transactions a process holds past the call");
    let h = Harness::new("b2bua-reinvite-487-timer-d");
    let alice = h.agent("alice", "127.0.0.1:5069").await;
    let bob = h.agent("bob", "127.0.0.1:5079").await;
    let b2bua =
        B2buaSut::route_all_to("127.0.0.1", 5079).start(&h, "b2bua", "127.0.0.1:5089").await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    bob.receive("ACK").await;

    let mut reinv = alice_dialog.reinvite(Some(REOFFER)).await;
    let mut bob_reinv = bob.receive("INVITE").await;
    bob_reinv.respond(100, "Trying").await;
    let mut alice_bye = alice_dialog.bye().await;
    alice_bye.expect(200).await;
    reinv.expect(487).await;
    bob.receive("CANCEL").await.respond(200, "OK").await;
    let mut bob_bye = bob.receive("BYE").await;
    bob_bye.respond(200, "OK").await;
    settle_until(|| b2bua.active_calls() == 0).await;
    assert_eq!(
        b2bua.txn_metrics().orphaned_transactions(),
        2,
        "the pending relayed re-INVITE is orphaned, not cut short, beside the initial \
         INVITE held Accepted to its Timer M"
    );

    // ── the 487 arrives well after the call is gone ──────────────────────────
    h.advance(Duration::from_millis(2_000)).await;
    bob_reinv.respond(487, "Request Terminated").await;
    bob_reinv.expect_ack().await;
    let first_ack_at = tokio::time::Instant::now();

    // ── bob's Timer G repeat (the first ACK "was lost") draws the hop ACK again
    h.advance(Duration::from_millis(T1)).await;
    bob_reinv.respond(487, "Request Terminated").await;
    bob_reinv.expect_ack().await;
    assert_eq!(
        b2bua.txn_metrics().orphaned_transactions(),
        2,
        "the orphaned re-INVITE client transaction is held in Completed for Timer D, the \
         initial INVITE's in Accepted to its Timer M"
    );

    // ── Timer D, from the first 487: the orphan is purged, and with it the
    //    last transaction state the call left behind ─────────────────────────
    let elapsed = first_ack_at.elapsed();
    h.advance(Duration::from_millis(TIMER_D + 100) - elapsed).await;
    assert_eq!(b2bua.txn_metrics().orphaned_transactions(), 0, "the orphan is gone at Timer D");
    assert_eq!(b2bua.txn_metrics().active_transactions(), 0, "no transaction survives Timer D");
    assert_eq!(b2bua.txn_metrics().timer_queue_len(), 0, "no timer survives the purge");

    // ── a 487 after the purge matches nothing and draws nothing ──────────────
    bob.drain().await;
    bob_reinv.respond(487, "Request Terminated").await;
    h.advance(Duration::from_millis(500)).await;
    assert_eq!(bob.drain().await, 0, "a final after Timer D draws nothing at all");
    alice.drain().await;
    b2bua_harness::settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let report = h.finish().await;
    let acks = acks_to(&report, b2bua.addr, bob.addr());
    assert_eq!(acks.len(), 3, "the dialog's ACK, then one hop ACK per 487 taken inside Timer D");
    assert_eq!(acks[1], acks[2], "§17.1.1.3: the same hop ACK, on the INVITE's branch, each time");
}

/// The crossing 2xx, repeated: bob re-sends his 200 (§13.3.1.4) and each
/// repeat re-draws the very same ACK (§13.2.2.4). The orphaned transaction is
/// held in Accepted for Timer M from the first 2xx (RFC 6026 §7.2) and is
/// purged with its ACK when it fires.
#[tokio::test(start_paused = true)]
async fn a_late_2xx_is_re_acked_on_each_repeat_and_purged_at_timer_m() {
    b2bua_harness::one_worker("it reads the transactions a process holds past the call");
    let h = Harness::new("b2bua-reinvite-2xx-timer-m");
    let alice = h.agent("alice", "127.0.0.1:5066").await;
    let bob = h.agent("bob", "127.0.0.1:5076").await;
    let b2bua =
        B2buaSut::route_all_to("127.0.0.1", 5076).start(&h, "b2bua", "127.0.0.1:5086").await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    bob.receive("ACK").await;

    let mut reinv = alice_dialog.reinvite(Some(REOFFER)).await;
    let mut bob_reinv = bob.receive("INVITE").await;
    let mut alice_bye = alice_dialog.bye().await;
    alice_bye.expect(200).await;
    reinv.expect(487).await;
    let mut bob_bye = bob.receive("BYE").await;
    bob_reinv.respond(100, "Trying").await;
    bob_bye.respond(200, "OK").await;
    settle_until(|| b2bua.active_calls() == 0).await;

    // ── the 200 crosses the CANCEL and lands on the reaped call ──────────────
    bob_reinv.respond(200, "OK").with_sdp(REANSWER).await;
    bob.receive("CANCEL").await.respond(200, "OK").await;
    let ack = bob.receive("ACK").await;
    let first_ack_at = tokio::time::Instant::now();
    let reinvite_branch = bob_reinv.request().top_via().branch().unwrap().to_string();
    assert_ne!(
        ack.request().top_via().branch().unwrap(),
        reinvite_branch,
        "§17.1.1.3: a 2xx ACK is its own transaction, so it carries a fresh branch",
    );

    // ── bob repeats the 200: the same ACK, re-passed ─────────────────────────
    h.advance(Duration::from_millis(T1)).await;
    bob_reinv.respond(200, "OK").with_sdp(REANSWER).await;
    bob.receive("ACK").await;
    assert_eq!(
        b2bua.txn_metrics().orphaned_transactions(),
        2,
        "the orphaned re-INVITE client transaction is held in Accepted for Timer M, as is \
         the initial INVITE's from its own 2xx"
    );

    // ── Timer M, from the first 2xx: purged ──────────────────────────────────
    let elapsed = first_ack_at.elapsed();
    h.advance(Duration::from_millis(TIMER_M + 100) - elapsed).await;
    assert_eq!(b2bua.txn_metrics().orphaned_transactions(), 0, "the orphan is gone at Timer M");
    assert_eq!(b2bua.txn_metrics().active_transactions(), 0, "no transaction survives Timer M");
    assert_eq!(b2bua.txn_metrics().timer_queue_len(), 0, "no timer survives the purge");
    alice.drain().await;
    bob.drain().await;
    b2bua_harness::settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let report = h.finish().await;
    let acks = acks_to(&report, b2bua.addr, bob.addr());
    assert_eq!(acks.len(), 3, "the dialog's ACK, then one ACK per 2xx taken inside Timer M");
    assert_eq!(acks[1], acks[2], "§13.2.2.4: the same ACK datagram re-passed on the repeat");
}

/// Nothing ever comes back for the relayed re-INVITE: bob answers the BYE and
/// is deaf to everything else. The orphaned transaction keeps its Timer A
/// ladder (§17.1.1.2 Calling — the request may not have arrived), gives up at
/// Timer B (64·T1 from the INVITE), is held 64·T1 more for the final its
/// CANCEL may still provoke (§9.1), and is purged having ACKed nothing.
#[tokio::test(start_paused = true)]
async fn a_relayed_reinvite_that_draws_nothing_is_purged_after_timer_b() {
    b2bua_harness::one_worker("it reads the transactions a process holds past the call");
    let h = Harness::new("b2bua-reinvite-timer-b");
    let alice = h.agent("alice", "127.0.0.1:5064").await;
    let bob = h.agent("bob", "127.0.0.1:5074").await;
    let b2bua =
        B2buaSut::route_all_to("127.0.0.1", 5074).start(&h, "b2bua", "127.0.0.1:5084").await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    bob.receive("ACK").await;

    let mut reinv = alice_dialog.reinvite(Some(REOFFER)).await;
    let bob_reinv = bob.receive("INVITE").await;
    let relayed_at = tokio::time::Instant::now();
    let mut alice_bye = alice_dialog.bye().await;
    alice_bye.expect(200).await;
    reinv.expect(487).await;
    let mut bob_bye = bob.receive("BYE").await;
    bob_bye.respond(200, "OK").await;
    settle_until(|| b2bua.active_calls() == 0).await;
    assert_eq!(
        b2bua.txn_metrics().orphaned_transactions(),
        2,
        "the orphan is still resident, beside the initial INVITE held Accepted to its Timer M"
    );

    // ── Timer B, from the relayed INVITE, gives the orphan up; its 64·T1 hold
    //    purges it having ACKed nothing. The BYE's own Timer J ends first ─────
    let elapsed = relayed_at.elapsed();
    h.advance(Duration::from_millis(TIMER_B + 100) - elapsed).await;
    assert_eq!(b2bua.txn_metrics().orphaned_transactions(), 1, "held past Timer B");
    h.advance(Duration::from_millis(TIMER_B + 2 * T1)).await;
    assert_eq!(b2bua.txn_metrics().orphaned_transactions(), 0, "the orphan is gone");
    assert_eq!(b2bua.txn_metrics().active_transactions(), 0, "no transaction survives");
    assert_eq!(b2bua.txn_metrics().timer_queue_len(), 0, "no timer survives the purge");
    drop(bob_reinv);
    alice.drain().await;
    bob.drain().await;
    b2bua_harness::settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let report = h.finish().await;
    let acks = acks_to(&report, b2bua.addr, bob.addr());
    assert_eq!(acks.len(), 1, "only the dialog's own ACK ever crossed to bob");
}
