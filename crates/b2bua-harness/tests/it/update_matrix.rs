//! Full-coverage matrix for RFC 3311 UPDATE across every dialog state the
//! B2BUA must relay it in — the gap-hunt behind "UPDATE must work in all cases,
//! established and early, PRACKed or not, with or without SDP, including
//! forking". The happy 2xx-relay paths for a *PRACKed* early UPDATE and a
//! confirmed UPDATE (both WITH SDP) are already pinned by
//! `prack_update_forking.rs`; this file fills the untested cells:
//!
//!   • established UPDATE **without** SDP (session-timer-style refresh), A→B and B→A
//!   • early **not-PRACKed** UPDATE relayed A→B (with and without SDP)
//!   • early **not-PRACKed** UPDATE B→A (callee adjusts early media, RFC 3311 §5.1)
//!   • early **PRACKed** UPDATE without SDP, A→B
//!   • early UPDATE on a **non-first fork** without SDP
//!   • early UPDATE **B→A from a non-first fork** (source-dialog correlation)
//!
//! Everything routes the CORE transparent path (`route_all_to`), so the relay,
//! per-dialog CSeq (RFC 3261 §12.2.1.1) and response-correlation (§8.1.3.3) are
//! exercised end-to-end and hard-gated by the harness RFC audit at `finish()`.

use b2bua_harness::{settle_until, B2buaScene, B2buaSut};
use call::features::RelayFirst18xStrategy;
use scenario_harness::{Harness, Party, WaiverScope};
use sip_message::generators::InDialogMethod;
use sip_message::header::{HeaderName, RSeq};
use sip_message::types::SipResponse;

fn rseq_of(resp: &SipResponse) -> u32 {
    resp.header::<RSeq>().expect("an RSeq").expect("readable RSeq").value()
}

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n";
const REOFFER_HOLD: &str = "v=0\r\no=alice 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendonly\r\n";
const REANSWER_HELD: &str = "v=0\r\no=bob 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=recvonly\r\n";
/// Bob's own hold re-offer, then his session back to the plan `ANSWER` stated:
/// each the next version of his session (RFC 3264 §8).
const BOB_REOFFER_HOLD: &str = "v=0\r\no=bob 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendonly\r\n";
const BOB_ANSWER_V3: &str = "v=0\r\no=bob 1 3 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n";

// ── Established dialog: UPDATE WITHOUT SDP (session refresh) ──────────────────

/// Confirmed dialog, alice → UPDATE with **no body** (RFC 4028-style session
/// refresh). The bodyless UPDATE must relay to bob verbatim and its 200 come
/// back — the "UPDATE without SDP" cell the SDP-carrying tests never touch.
#[tokio::test(start_paused = true)]
async fn established_update_no_sdp_a_to_b() {
    let s = B2buaScene::new("upd-established-nosdp-a2b").await;
    let mut dialog = s.establish().await;

    let mut update = dialog.request(InDialogMethod::Update, None).await;
    let mut at_bob = s.bob.receive("UPDATE").await;
    assert!(at_bob.request().body().is_empty(), "bodyless UPDATE relayed with no body");
    at_bob.respond(200, "OK").await;
    update.expect(200).await;

    s.hangup(&mut dialog).await;
    let _ = s.finish().await;
}

/// Same, callee-initiated: bob → UPDATE with no body on the established dialog.
#[tokio::test(start_paused = true)]
async fn established_update_no_sdp_b_to_a() {
    let h = Harness::new("upd-established-nosdp-b2a");
    let alice = h.agent("alice", "127.0.0.1:5060").await;
    let bob = h.agent("bob", "127.0.0.1:5070").await;
    let b2bua =
        B2buaSut::route_all_to("127.0.0.1", 5070).start(&h, "b2bua", "127.0.0.1:5080").await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    bob.receive("ACK").await;
    let mut bob_dialog = uas.dialog();

    let mut update = bob_dialog.request(InDialogMethod::Update, None).await;
    let mut at_alice = alice.receive("UPDATE").await;
    assert!(at_alice.request().body().is_empty(), "bodyless UPDATE relayed to alice");
    at_alice.respond(200, "OK").await;
    update.expect(200).await;

    let mut bye = alice_dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
}

// ── Early dialog, NOT PRACKed (plain 180): UPDATE relayed A→B ─────────────────

/// Plain 180 (unreliable) → early dialog. Alice sends an early-dialog UPDATE
/// (RFC 3311 §5.1), no PRACK ever happened. Without a body it relays to bob.
/// With an offer it meets her own INVITE offer, which nothing answered: RFC
/// 3311 §5.2's 500 with a Retry-After, and bob never sees it.
async fn early_not_pracked_a_to_b(
    name: &str,
    alice_port: &str,
    bob_port_n: u16,
    b2bua_port: &str,
    with_sdp: bool,
) {
    let h = Harness::new(name);
    if with_sdp {
        h.waive(
            WaiverScope::rule(
                "no-new-offer-while-offer-pending",
                "alice deliberately offers in an UPDATE while her INVITE offer is unanswered",
            )
            .on_party("alice")
            .conditional(),
        );
        h.waive(
            WaiverScope::rule(
                "early-update-offer-after-reliable-answer",
                "alice deliberately offers in an early UPDATE after an unreliable 180 (RFC 3311 §5.1)",
            )
            .on_party("alice"),
        );
    }
    let alice = h.agent("alice", alice_port).await;
    let bob = h.agent("bob", &format!("127.0.0.1:{bob_port_n}")).await;
    let b2bua =
        B2buaSut::route_all_to("127.0.0.1", bob_port_n).start(&h, "b2bua", b2bua_port).await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    // Unreliable 180 with a To-tag: establishes the early dialog + a-facing tag,
    // no 100rel, no PRACK.
    uas.respond(180, "Ringing").await;
    let ringing = call.expect(180).await;
    let atag = ringing.to().tag().expect("a-facing early tag on the 180").to_string();

    // Alice UPDATEs the early dialog (not PRACKed).
    let mut ub = call.send_request(InDialogMethod::Update).with_to_tag(&atag);
    if with_sdp {
        ub = ub.with_sdp(REOFFER_HOLD);
    }
    let mut update = ub.send().await;
    if with_sdp {
        let refused = update.expect(500).await;
        assert!(
            refused.raw(HeaderName::RetryAfter).next().is_some(),
            "the 500 carries a Retry-After"
        );
    } else {
        let mut at_bob = bob.receive("UPDATE").await;
        assert!(at_bob.request().body().is_empty(), "body presence relayed faithfully");
        at_bob.respond(200, "OK").await;
        update.expect(200).await;
    }

    // Answer (reusing the 180's To-tag → the early dialog is confirmed) + teardown.
    // The 180 carried no body, so the INVITE's offer is answered here (§13.2.1).
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
}

#[tokio::test(start_paused = true)]
async fn early_not_pracked_update_a_to_b_with_sdp() {
    early_not_pracked_a_to_b(
        "upd-early-nopr-a2b-sdp",
        "127.0.0.1:5061",
        5071,
        "127.0.0.1:5081",
        true,
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn early_not_pracked_update_a_to_b_no_sdp() {
    early_not_pracked_a_to_b(
        "upd-early-nopr-a2b-nosdp",
        "127.0.0.1:5062",
        5072,
        "127.0.0.1:5082",
        false,
    )
    .await;
}

// ── Early dialog, NOT PRACKed: UPDATE B→A (callee early-media adjust) ─────────

/// Callee adjusts early media before answering: bob sends an UPDATE offer on
/// the **early** dialog, but he answered the stack's INVITE offer only in an
/// unreliable 180, so that offer is still open on his face (RFC 3311 §5.1,
/// §5.2): 491, and alice never sees it.
#[tokio::test(start_paused = true)]
async fn early_not_pracked_update_offer_b_to_a_is_refused_491() {
    let h = Harness::new("upd-early-nopr-b2a");
    h.waive(
        WaiverScope::rule(
            "no-new-offer-while-offer-pending",
            "bob deliberately offers in an UPDATE after answering only unreliably",
        )
        .on_party("bob")
        .conditional(),
    );
    h.waive(
        WaiverScope::rule(
            "early-update-offer-after-reliable-answer",
            "bob deliberately offers in an early UPDATE after answering only unreliably",
        )
        .on_party("bob"),
    );
    let alice = h.agent("alice", "127.0.0.1:5063").await;
    let bob = h.agent("bob", "127.0.0.1:5073").await;
    let b2bua =
        B2buaSut::route_all_to("127.0.0.1", 5073).start(&h, "b2bua", "127.0.0.1:5083").await;
    let alice_addr: std::net::SocketAddr = "127.0.0.1:5063".parse().unwrap();

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(180, "Ringing").with_sdp(ANSWER).await; // early media + auto To-tag
    call.expect(180).await;

    // bob's early dialog (local_tag = the auto-minted 180 To-tag).
    let mut bob_dialog = uas.dialog();
    let mut update = bob_dialog.request(InDialogMethod::Update, Some(BOB_REOFFER_HOLD)).await;
    let refused = update.expect(491).await;
    assert!(refused.raw(HeaderName::RetryAfter).next().is_none(), "a 491 with no Retry-After");

    // answer + teardown
    uas.respond(200, "OK").with_sdp(BOB_ANSWER_V3).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let report = h.finish().await;
    let to_alice = report
        .entries()
        .iter()
        .filter(|e| e.from == b2bua.addr && e.to == alice_addr && e.raw.starts_with(b"UPDATE "))
        .count();
    assert_eq!(to_alice, 0, "the refused offer never crossed the bridge");
}

// ── Early dialog, PRACKed: UPDATE WITHOUT SDP, A→B ───────────────────────────

/// Reliable 183 + PRACK, then an early-dialog UPDATE with **no body**. Pins the
/// "PRACKed early dialog, bodyless UPDATE" cell.
#[tokio::test(start_paused = true)]
async fn early_pracked_update_no_sdp_a_to_b() {
    let h = Harness::new("upd-early-pracked-nosdp-a2b");
    let alice = h.agent("alice", "127.0.0.1:5064").await;
    let bob = h.agent("bob", "127.0.0.1:5074").await;
    let b2bua =
        B2buaSut::route_all_to("127.0.0.1", 5074).start(&h, "b2bua", "127.0.0.1:5084").await;

    let mut call = alice
        .invite(&bob)
        .with_sdp(OFFER)
        .with_header("Supported", "100rel")
        .through(b2bua.addr)
        .send()
        .await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(183, "Session Progress").reliable(1).with_sdp(ANSWER).await;
    let p183 = call.expect(183).await;
    let atag = p183.to().tag().expect("a-facing tag").to_string();

    // PRACK the reliable 183.
    let mut prack = call
        .send_request(InDialogMethod::Prack)
        .with_to_tag(&atag)
        .with_rack(&format!("{} {} INVITE", rseq_of(&p183), Party::Caller.first_cseq()))
        .send()
        .await;
    bob.receive("PRACK").await.respond(200, "OK").await;
    prack.expect(200).await;

    // Bodyless early UPDATE.
    let mut update = call.send_request(InDialogMethod::Update).with_to_tag(&atag).send().await;
    let mut at_bob = bob.receive("UPDATE").await;
    assert!(at_bob.request().body().is_empty(), "bodyless early UPDATE relayed");
    at_bob.respond(200, "OK").await;
    update.expect(200).await;

    uas.respond(200, "OK").await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
}

// ── Forking: early UPDATE (no SDP) on a non-first fork, A→B ───────────────────

/// Two early dialogs (plain, unreliable 180s on distinct callee tags — a proxy
/// fork); alice UPDATEs the **second** fork with no body. The bodyless UPDATE
/// must ride fork 2's own dialog + CSeq.
#[tokio::test]
async fn early_update_forking_no_sdp_second_fork() {
    let h = Harness::with_transit_delay("upd-fork-nosdp-f2", 1);
    let alice = h.agent("alice", "127.0.0.1:5065").await;
    let bob = h.agent("bob", "127.0.0.1:5075").await;
    let b2bua =
        B2buaSut::route_all_to("127.0.0.1", 5075).start(&h, "b2bua", "127.0.0.1:5085").await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;

    uas.respond(180, "Ringing").with_to_tag("bf1").await;
    let p1 = call.expect(180).await;
    let f1 = p1.to().tag().expect("fork1 a-tag").to_string();

    uas.respond(180, "Ringing").with_to_tag("bf2").await;
    let p2 = call.expect(180).await;
    let f2 = p2.to().tag().expect("fork2 a-tag").to_string();
    assert_ne!(f1, f2);

    // Bodyless UPDATE on fork 2.
    let mut update = call.send_request(InDialogMethod::Update).with_to_tag(&f2).send().await;
    let mut at_bob = bob.receive("UPDATE").await;
    assert_eq!(at_bob.request().to().tag(), Some("bf2"), "UPDATE rode fork 2");
    assert!(at_bob.request().body().is_empty());
    at_bob.respond(200, "OK").await;
    update.expect(200).await;

    // Answer on fork 2 with the SDP answer, teardown.
    uas.respond(200, "OK").with_to_tag("bf2").with_sdp(ANSWER).await;
    let ok = call.expect(200).await;
    assert_eq!(ok.to().tag(), Some(f2.as_str()));
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
}

// ── Forking: early UPDATE B→A from a non-first fork ───────────────────────────

/// A downstream fork (fork 2) sends an early-dialog UPDATE toward the caller.
/// The B2BUA must correlate it to fork 2's source dialog (its own remote-CSeq
/// bookkeeping and pending-relay snapshot), not fork 1's — the
/// source-dialog-by-From-tag case. Fork 1 gets an explicit tag; fork 2 uses the
/// harness's auto-minted (sticky) tag so `uas.dialog()` originates on fork 2.
/// Fork 2 answers alice's offer in a reliable 183 she PRACKs, so its UPDATE
/// offer is the legal RFC 3311 §5.1 case.
#[tokio::test]
async fn early_update_forking_b_to_a_second_fork() {
    let h = Harness::with_transit_delay("upd-fork-b2a-f2", 1);
    let alice = h.agent("alice", "127.0.0.1:5066").await;
    let bob = h.agent("bob", "127.0.0.1:5076").await;
    let b2bua =
        B2buaSut::route_all_to("127.0.0.1", 5076).start(&h, "b2bua", "127.0.0.1:5086").await;

    let mut call = alice
        .invite(&bob)
        .with_sdp(OFFER)
        .with_header("Supported", "100rel")
        .through(b2bua.addr)
        .send()
        .await;
    let mut uas = bob.receive("INVITE").await;

    // Fork 1: explicit tag (does NOT become the ServerTxn's sticky tag).
    uas.respond(180, "Ringing").with_to_tag("bf1").await;
    call.expect(180).await;
    // Fork 2: auto-minted tag → becomes the sticky tag `uas.dialog()` adopts.
    uas.respond(183, "Session Progress").reliable(1).with_sdp(ANSWER).await;
    let early = call.expect(183).await;
    let f2_atag = early.to().tag().expect("fork 2's a-facing tag").to_string();
    let mut prack = call
        .send_request(InDialogMethod::Prack)
        .with_to_tag(&f2_atag)
        .with_rack(&format!("{} {} INVITE", rseq_of(&early), Party::Caller.first_cseq()))
        .send()
        .await;
    bob.receive("PRACK").await.respond(200, "OK").await;
    prack.expect(200).await;

    // bob originates the UPDATE on fork 2's early dialog toward the caller.
    let mut fork2 = uas.dialog();
    let mut update = fork2.request(InDialogMethod::Update, Some(BOB_REOFFER_HOLD)).await;
    let mut at_alice = alice.receive("UPDATE").await;
    assert!(
        String::from_utf8_lossy(at_alice.request().body()).contains("a=sendonly"),
        "fork-2 callee UPDATE relayed to alice",
    );
    let held = OFFER.replace("o=alice 1 1", "o=alice 1 2") + "a=recvonly\r\n";
    at_alice.respond(200, "OK").with_sdp(&held).await;
    update.expect(200).await;

    // Answer on fork 2 (its sticky tag) with the SDP answer, teardown.
    uas.respond(200, "OK").with_sdp(BOB_ANSWER_V3).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
}

// ── Worst case: PRACKed forking + SDP UPDATE + bodyless UPDATE interleaved ───

/// The nastiest cell in one call: two reliable early dialogs (proxy fork), each
/// PRACKed (RFC 3262), then an **SDP** re-offer UPDATE on fork 2 *and* a
/// **bodyless** refresh UPDATE on fork 1 — interleaved across distinct forks,
/// each riding its own dialog + CSeq space (RFC 3261 §12.2.1.1) — before the
/// call is answered on the (non-first) fork that carried the SDP UPDATE. Proves
/// PRACK, SDP-carrying UPDATE, bodyless UPDATE and forking all compose, and that
/// the media re-negotiated on the winning fork survives into the confirmed
/// dialog. Everything is hard-gated by the RFC audit at `finish()`.
#[tokio::test]
async fn prack_forking_sdp_and_bodyless_updates_worst_case() {
    let h = Harness::with_transit_delay("upd-worst-prack-fork-mixed", 1);
    let alice = h.agent("alice", "127.0.0.1:5767").await;
    let bob = h.agent("bob", "127.0.0.1:5777").await;
    let b2bua =
        B2buaSut::route_all_to("127.0.0.1", 5777).start(&h, "b2bua", "127.0.0.1:5787").await;

    let mut call = alice
        .invite(&bob)
        .with_sdp(OFFER)
        .with_header("Supported", "100rel")
        .through(b2bua.addr)
        .send()
        .await;
    let mut uas = bob.receive("INVITE").await;

    // Fork 1: reliable 183 → PRACK fork 1.
    uas.respond(183, "Session Progress").with_to_tag("bf1").reliable(1).with_sdp(ANSWER).await;
    let p1 = call.expect(183).await;
    let f1 = p1.to().tag().expect("fork1 a-tag").to_string();
    let mut prack1 = call
        .send_request(InDialogMethod::Prack)
        .with_to_tag(&f1)
        .with_rack(&format!("{} {} INVITE", rseq_of(&p1), Party::Caller.first_cseq()))
        .send()
        .await;
    bob.receive("PRACK").await.respond(200, "OK").await;
    prack1.expect(200).await;

    // Fork 2: reliable 183 → PRACK fork 2 (its own CSeq space).
    uas.respond(183, "Session Progress").with_to_tag("bf2").reliable(1).with_sdp(ANSWER).await;
    let p2 = call.expect(183).await;
    let f2 = p2.to().tag().expect("fork2 a-tag").to_string();
    assert_ne!(f1, f2);
    let mut prack2 = call
        .send_request(InDialogMethod::Prack)
        .with_to_tag(&f2)
        .with_rack(&format!("{} {} INVITE", rseq_of(&p2), Party::Caller.first_cseq()))
        .send()
        .await;
    let mut prack2_at_bob = bob.receive("PRACK").await;
    assert_eq!(prack2_at_bob.request().to().tag(), Some("bf2"), "fork2 PRACK targets fork2");
    prack2_at_bob.respond(200, "OK").await;
    prack2.expect(200).await;

    // ── SDP re-offer UPDATE on fork 2 (hold) ──
    let mut u2 = call
        .send_request(InDialogMethod::Update)
        .with_to_tag(&f2)
        .with_sdp(REOFFER_HOLD)
        .send()
        .await;
    let mut u2_at_bob = bob.receive("UPDATE").await;
    assert_eq!(u2_at_bob.request().to().tag(), Some("bf2"), "SDP UPDATE rode fork 2");
    assert!(
        String::from_utf8_lossy(u2_at_bob.request().body()).contains("a=sendonly"),
        "hold re-offer relayed to bob"
    );
    u2_at_bob.respond(200, "OK").with_sdp(REANSWER_HELD).await;
    let u2_ok = u2.expect(200).await;
    assert!(
        String::from_utf8_lossy(u2_ok.body()).contains("a=recvonly"),
        "held answer relayed back to alice"
    );

    // ── Bodyless refresh UPDATE on fork 1 (distinct fork, distinct CSeq) ──
    let mut u1 = call.send_request(InDialogMethod::Update).with_to_tag(&f1).send().await;
    let mut u1_at_bob = bob.receive("UPDATE").await;
    assert_eq!(u1_at_bob.request().to().tag(), Some("bf1"), "bodyless UPDATE rode fork 1");
    assert!(u1_at_bob.request().body().is_empty(), "bodyless UPDATE relayed with no body");
    u1_at_bob.respond(200, "OK").await;
    u1.expect(200).await;

    // ── Answer on fork 2 (the non-first fork that carried the SDP UPDATE) ──
    uas.respond(200, "OK").with_to_tag("bf2").with_sdp(REANSWER_HELD).await;
    let ok = call.expect(200).await;
    assert_eq!(ok.to().tag(), Some(f2.as_str()), "confirmed dialog is the winning fork 2");
    let mut dialog = call.ack().await;
    let ack_at_bob = bob.receive("ACK").await;
    assert_eq!(ack_at_bob.request().to().tag(), Some("bf2"), "ACK rides fork 2");

    // ── A confirmed in-dialog UPDATE still works after the fork collapse ──
    let mut cu = dialog.request(InDialogMethod::Update, Some(REOFFER_HOLD)).await;
    bob.receive("UPDATE").await.respond(200, "OK").with_sdp(REANSWER_HELD).await;
    cu.expect(200).await;

    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
}

// ── fake-prack (18x masking): a-leg early UPDATE ─────────────────────────────

/// Under `fake-prack`, alice saw only a bare 180 for the callee's reliable
/// answer, so her INVITE offer is unanswered on her face: an early a-leg
/// UPDATE carrying an offer draws RFC 3311 §5.2's 500 with a Retry-After,
/// never a bodyless local 200 nor a relay. (Bodyless refresh stays local; see
/// `fake_prack_early_bodyless_update_answered_locally`.)
#[tokio::test]
async fn fake_prack_early_update_with_offer_is_refused_500() {
    let h = Harness::with_transit_delay("upd-fakeprack-a-offer", 1);
    h.waive(
        WaiverScope::rule(
            "no-new-offer-while-offer-pending",
            "alice deliberately offers in an UPDATE while her INVITE offer is unanswered",
        )
        .on_party("alice")
        .conditional(),
    );
    h.waive(
        WaiverScope::rule(
            "early-update-offer-after-reliable-answer",
            "alice deliberately offers in an early UPDATE before any reliable answer",
        )
        .on_party("alice"),
    );
    let alice = h.agent("alice", "127.0.0.1:5761").await;
    let bob = h.agent("bob", "127.0.0.1:5771").await;
    let b2bua =
        B2buaSut::route_all_to_with_18x("127.0.0.1", 5771, RelayFirst18xStrategy::FakePrack)
            .start(&h, "b2bua", "127.0.0.1:5781")
            .await;

    let mut call = alice
        .invite(&bob)
        .with_sdp(OFFER)
        .with_header("Supported", "100rel")
        .through(b2bua.addr)
        .send()
        .await;
    let mut uas = bob.receive("INVITE").await;
    // Reliable 183 → the B2BUA downgrades it to a bare 180 for alice and PRACKs bob.
    uas.respond(183, "Session Progress").reliable(1).with_sdp(ANSWER).await;
    let bare180 = call.expect(180).await;
    let atag = bare180.to().tag().expect("a tag on bare 180").to_string();
    bob.receive("PRACK").await.respond(200, "OK").await;

    // Alice sends an early UPDATE carrying a NEW offer.
    let mut update = call
        .send_request(InDialogMethod::Update)
        .with_to_tag(&atag)
        .with_sdp(REOFFER_HOLD)
        .send()
        .await;
    let refused = update.expect(500).await;
    assert!(refused.raw(HeaderName::RetryAfter).next().is_some(), "the 500 carries a Retry-After");

    uas.respond(200, "OK").await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
}

/// Under `fake-prack`, an early a-leg **bodyless** UPDATE (session refresh, no
/// offer) is still answered 200 locally — bob is not woken, and alice's 200 has
/// no body. Pins that the offer-relay fix left the refresh short-circuit intact.
#[tokio::test]
async fn fake_prack_early_bodyless_update_answered_locally() {
    let h = Harness::with_transit_delay("upd-fakeprack-a-bodyless", 1);
    let alice = h.agent("alice", "127.0.0.1:5762").await;
    let bob = h.agent("bob", "127.0.0.1:5772").await;
    let b2bua =
        B2buaSut::route_all_to_with_18x("127.0.0.1", 5772, RelayFirst18xStrategy::FakePrack)
            .start(&h, "b2bua", "127.0.0.1:5782")
            .await;

    let mut call = alice
        .invite(&bob)
        .with_sdp(OFFER)
        .with_header("Supported", "100rel")
        .through(b2bua.addr)
        .send()
        .await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(183, "Session Progress").reliable(1).with_sdp(ANSWER).await;
    let bare180 = call.expect(180).await;
    let atag = bare180.to().tag().expect("a tag on bare 180").to_string();
    bob.receive("PRACK").await.respond(200, "OK").await;

    // Bodyless refresh UPDATE → answered locally, no body.
    let mut update = call.send_request(InDialogMethod::Update).with_to_tag(&atag).send().await;
    let resp = update.expect(200).await;
    assert!(resp.body().is_empty(), "local 200 to a bodyless refresh UPDATE carries no body");

    // The call proceeds normally (bob was never woken by the refresh).
    uas.respond(200, "OK").await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
}

// ── fake-prack (18x masking): b-leg UPDATE on the CONFIRMED dialog ───────────

/// Under `fake-prack`, once the call is answered the 18x mask is spent: alice
/// holds bob's SDP (injected into the 200) and the two ends negotiate directly.
/// A **bodyless** b-leg UPDATE on the confirmed dialog is therefore an ordinary
/// in-dialog request and must relay to alice verbatim — the fake-prack local
/// answer belongs to the early window only (RFC 3311 §5.1 is what it serves).
#[tokio::test]
async fn fake_prack_confirmed_bodyless_update_from_b_relays_to_alice() {
    let h = Harness::with_transit_delay("upd-fakeprack-b-confirmed-nosdp", 1);
    let alice = h.agent("alice", "127.0.0.1:5763").await;
    let bob = h.agent("bob", "127.0.0.1:5773").await;
    let b2bua =
        B2buaSut::route_all_to_with_18x("127.0.0.1", 5773, RelayFirst18xStrategy::FakePrack)
            .start(&h, "b2bua", "127.0.0.1:5783")
            .await;

    let mut call = alice
        .invite(&bob)
        .with_sdp(OFFER)
        .with_header("Supported", "100rel")
        .through(b2bua.addr)
        .send()
        .await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(183, "Session Progress").reliable(1).with_sdp(ANSWER).await;
    call.expect(180).await;
    bob.receive("PRACK").await.respond(200, "OK").await;

    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    bob.receive("ACK").await;
    let mut bob_dialog = uas.dialog();

    // Confirmed dialog: bob's bodyless refresh must reach alice, not be absorbed.
    let mut update = bob_dialog.request(InDialogMethod::Update, None).await;
    let mut at_alice = alice.receive("UPDATE").await;
    assert!(at_alice.request().body().is_empty(), "bodyless UPDATE relayed to alice with no body");
    at_alice.respond(200, "OK").await;
    let resp = update.expect(200).await;
    assert!(resp.body().is_empty(), "alice's bodyless 200 relayed back to bob");

    let mut bye = alice_dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
}

/// Same window, SDP arm: a b-leg UPDATE carrying a re-offer on the confirmed
/// dialog must relay to alice and bring back HER answer. Answering it locally
/// with a built body (the early-window behaviour) would leave alice's
/// media view stale while bob believes the session was renegotiated.
#[tokio::test]
async fn fake_prack_confirmed_update_with_offer_from_b_relays_to_alice() {
    let h = Harness::with_transit_delay("upd-fakeprack-b-confirmed-sdp", 1);
    let alice = h.agent("alice", "127.0.0.1:5764").await;
    let bob = h.agent("bob", "127.0.0.1:5774").await;
    let b2bua =
        B2buaSut::route_all_to_with_18x("127.0.0.1", 5774, RelayFirst18xStrategy::FakePrack)
            .start(&h, "b2bua", "127.0.0.1:5784")
            .await;

    let mut call = alice
        .invite(&bob)
        .with_sdp(OFFER)
        .with_header("Supported", "100rel")
        .through(b2bua.addr)
        .send()
        .await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(183, "Session Progress").reliable(1).with_sdp(ANSWER).await;
    call.expect(180).await;
    bob.receive("PRACK").await.respond(200, "OK").await;

    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut alice_dialog = call.ack().await;
    bob.receive("ACK").await;
    let mut bob_dialog = uas.dialog();

    let mut update = bob_dialog.request(InDialogMethod::Update, Some(REANSWER_HELD)).await;
    let mut at_alice = alice.receive("UPDATE").await;
    assert!(
        String::from_utf8_lossy(at_alice.request().body()).contains("a=recvonly"),
        "bob's re-offer relayed to alice",
    );
    at_alice.respond(200, "OK").with_sdp(REOFFER_HOLD).await;
    let resp = update.expect(200).await;
    assert!(
        String::from_utf8_lossy(resp.body()).contains("a=sendonly"),
        "alice's own answer relayed back to bob (not a locally built one)",
    );

    let mut bye = alice_dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let _ = h.finish().await;
}
