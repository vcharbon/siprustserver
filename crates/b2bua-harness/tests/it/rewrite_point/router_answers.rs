//! The answers the router gives with the call's record in hand where no turn
//! lands pass the point too: the `200` to a peer's BYE on a call whose
//! generation the node no longer holds, the `500` to the request in hand of a
//! turn past a per-call cap, the `200` to a BYE a capped call refuses to
//! run, and the `482` and `500` to an INVITE on a resident call's identity.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use b2bua::config::GenerationValues;
use b2bua::config_generation::ConfigGenerationId;
use b2bua::generation_source::ConfigGenerationSource;
use b2bua::rewrite::{Edit, Outbound, Rewrite, Start};
use b2bua::store::{StoreFaultPoint, StoreFaults};
use b2bua_harness::{settle_until, B2buaScene, B2buaSut};
use scenario_harness::callflow::{ANSWER_SDP, OFFER_SDP};
use scenario_harness::dialogs::DIALOG_ENDED;
use scenario_harness::{Inbound, Party, WaiverScope};
use sip_message::datagram::MAX_UDP_PAYLOAD;
use sip_message::generators::InDialogMethod;
use sip_message::header::HeaderName;
use sip_message::SipResponse;

use super::{assert_marked, marking, scene, sent, MARK};
use crate::common::unrun::{establish_keeping_answer, DialogIds, RouteFirstThenHang};

fn mark_on(resp: &SipResponse) -> Vec<String> {
    resp.raw(HeaderName::from(MARK)).map(str::to_string).collect()
}

/// A source whose current generation, and the ones it holds, the test sets.
struct Retiring {
    held: Mutex<(u64, Vec<u64>)>,
}

impl ConfigGenerationSource for Retiring {
    fn current(&self) -> ConfigGenerationId {
        ConfigGenerationId(self.held.lock().unwrap().0)
    }

    fn values(&self, generation: ConfigGenerationId) -> Option<Arc<GenerationValues>> {
        let held = self.held.lock().unwrap().1.contains(&generation.0);
        held.then(|| Arc::new(GenerationValues::default()))
    }
}

/// The caller hangs up a call whose generation the node no longer holds,
/// retired as a call of the next one was created: the router ends it off the
/// turn (ADR-0076) and answers her BYE itself.
#[tokio::test(start_paused = true)]
async fn the_answer_to_a_bye_on_a_call_of_a_generation_not_held_passes_the_point() {
    let source = Arc::new(Retiring { held: Mutex::new((1, vec![1])) });
    let given = source.clone();
    let s = B2buaScene::with_b2bua("rewrite-point-generation-not-held", move |bob| {
        B2buaSut::route_all_to("127.0.0.1", bob)
            .generations(given)
            .tune(|c| c.outbound_rewrite = Some(marking))
    })
    .await;
    let mut under_one = s.establish().await;
    *source.held.lock().unwrap() = (2, vec![2]);
    let mut under_two = s.establish().await;
    let mut bye = under_one.bye().await;
    s.bob.receive("BYE").await.respond(200, "OK").await;
    let answer = bye.expect(200).await;
    assert_eq!(mark_on(&answer), ["200 BYE; authored; from=none; originator"]);
    s.hangup(&mut under_two).await;
    s.finish().await;
}

/// The caller's INFO would hold a request record past the requests' cap
/// (ADR-0057 §4): the router answers it `500` from the record it had, and the
/// verdict's teardown BYEs both legs on the stack's own account.
#[tokio::test(start_paused = true)]
async fn the_500_to_the_request_of_a_turn_past_a_cap_passes_the_point() {
    let s = B2buaScene::with_b2bua("rewrite-point-cap-trip", |bob| {
        B2buaSut::route_all_to("127.0.0.1", bob).tune(|c| {
            c.caps.requests = 0;
            c.outbound_rewrite = Some(marking);
        })
    })
    .await;
    let mut dialog = s.establish().await;
    let mut info = dialog.request(InDialogMethod::Info, None).await;
    let refused = info.expect(500).await;
    assert_eq!(mark_on(&refused), ["500 INFO; authored; from=none; originator"]);
    s.alice.receive("BYE").await.respond(200, "OK").await;
    s.bob.receive("BYE").await.respond(200, "OK").await;
    settle_until(|| s.b2bua.is_reaped()).await;
    let (b2bua, alice, bob) = (s.b2bua.addr, s.alice.addr(), s.bob.addr());
    let report = s.finish().await;
    let own = |face: &str| format!("BYE; authored; from=none; {face}");
    assert_marked(&sent(&report, b2bua, alice), "BYE ", " BYE", &own("originator"));
    assert_marked(&sent(&report, b2bua, bob), "BYE ", " BYE", &own("originated"));
}

/// The size a `500` is swelled to: past the largest UDP payload over IPv4,
/// within the one over IPv6.
const BETWEEN_THE_FAMILIES: usize = MAX_UDP_PAYLOAD + 10;

/// One `X-Swell` line's value, at most.
const SWELL_LINE: usize = 1000;

/// What `out`'s message measures as it is written: its start line, its head
/// lines and the blank line closing them; the stack's `500` has no body.
fn written(out: &Outbound<'_>) -> usize {
    let start = match out.start {
        Start::Response { status, reason } => format!("SIP/2.0 {status} {reason}").len(),
        Start::Request { method, request_uri } => format!("{method} {request_uri} SIP/2.0").len(),
    };
    let head: usize =
        out.lines.iter().map(|h| h.name.as_str().len() + h.value.as_str().len() + 4).sum();
    start + 2 + head + 2
}

/// `X-Swell` lines bringing every `500` to [`BETWEEN_THE_FAMILIES`] bytes.
fn swelling_the_500(out: &Outbound<'_>) -> Rewrite {
    if out.sent.status != Some(500) {
        return Rewrite::default();
    }
    let per_line = |value: usize| "X-Swell: ".len() + value + 2;
    let mut left = BETWEEN_THE_FAMILIES - written(out);
    let mut lines = Vec::new();
    while left > per_line(SWELL_LINE) {
        lines.push("x".repeat(SWELL_LINE));
        left -= per_line(SWELL_LINE);
    }
    lines.push("x".repeat(left - per_line(0)));
    Rewrite { edits: vec![Edit::set("X-Swell", lines)], notes: Vec::new() }
}

/// The caller's INFO, its top Via naming an IPv6 sent-by (RFC 3849) while
/// it arrives from her IPv4 address, trips the requests' cap: the router's
/// `500` goes where its server transaction sends it, her source address
/// (RFC 3261 §18.2.2), and is held to the UDP payload toward it. Swelled
/// past it, though within the IPv6 one, it leaves as built.
#[tokio::test(start_paused = true)]
async fn a_router_answer_is_held_to_the_datagram_toward_where_it_is_sent() {
    let s = B2buaScene::with_b2bua("rewrite-point-answer-datagram", |bob| {
        B2buaSut::route_all_to("127.0.0.1", bob).tune(|c| {
            c.caps.requests = 0;
            c.outbound_rewrite = Some(swelling_the_500);
        })
    })
    .await;
    let (dialog, answer) = establish_keeping_answer(&s.alice, &s.bob, s.b2bua.addr).await;
    let info = DialogIds::of(&answer).info(&s.alice, dialog.local_cseq() + 1, "swell");
    let ipv4 = format!("Via: SIP/2.0/UDP {};", s.alice.addr());
    let ipv6 = format!("Via: SIP/2.0/UDP [2001:db8::1]:{};", s.alice.addr().port());
    let info = String::from_utf8(info).expect("text").replacen(&ipv4, &ipv6, 1);
    s.alice.try_send_datagram(info.as_bytes(), s.b2bua.addr).await.expect("the INFO leaves");
    match s.alice.recv_any().await.expect("an answer to her INFO") {
        Inbound::Response(r) => assert_eq!(r.status(), 500, "her INFO is answered"),
        Inbound::Request(r) => panic!("a {} before the answer to her INFO", r.request().method()),
    }
    s.alice.receive("BYE").await.respond(200, "OK").await;
    s.bob.receive("BYE").await.respond(200, "OK").await;
    settle_until(|| s.b2bua.is_reaped()).await;
    let (b2bua, alice) = (s.b2bua.addr, s.alice.addr());
    let report = s.finish().await;
    let refusals: Vec<Vec<u8>> = report
        .entries()
        .iter()
        .filter(|e| e.from == b2bua && e.to == alice && e.raw.starts_with(b"SIP/2.0 500 "))
        .map(|e| e.raw.clone())
        .collect();
    assert_eq!(refusals.len(), 1, "one 500 reaches her");
    let text = String::from_utf8_lossy(&refusals[0]);
    assert!(!text.contains("X-Swell"), "it leaves as built, {} bytes", refusals[0].len());
}

/// The callee hangs up a call past its lifetime cap, whose turns no longer
/// run: the router answers his BYE `200` where it refuses it (RFC 3261
/// §15.1.2), from the record resident on the node.
#[tokio::test(start_paused = true)]
async fn the_answer_to_a_bye_a_capped_call_refuses_passes_the_point() {
    let s = B2buaScene::with_b2bua("rewrite-point-capped-bye", |bob_port| {
        B2buaSut::builder(Arc::new(RouteFirstThenHang::to("127.0.0.1", bob_port))).tune(|c| {
            c.event_dispatch_concurrency = 1;
            c.per_call_queue_depth = 1;
            c.max_messages_per_call_lifetime = 20;
            c.reaper_sweep_interval_sec = 3600;
            c.outbound_rewrite = Some(marking);
        })
    })
    .await;
    s.h.waive(
        WaiverScope::rule(
            DIALOG_ENDED,
            "a capped call answers the BYE where it is refused, so the call never learns it; the \
             queued INFO and the cap's teardown reach bob's ended dialog, and his 481 ends them",
        )
        .on_party("bob"),
    );
    let carol = s.h.agent("carol", "127.0.0.1:5062").await;
    let mut call = s.alice.invite(&s.bob).with_sdp(OFFER_SDP).through(s.b2bua.addr).send().await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    let answer = call.expect(200).await;
    let dialog = call.ack().await;
    s.bob.receive("ACK").await;
    let ids = DialogIds::of(&answer);
    let mut b_dialog = uas.dialog();

    let mut parked = carol.invite(&s.bob).with_sdp(OFFER_SDP).through(s.b2bua.addr).send().await;
    s.h.advance(Duration::from_millis(300)).await;
    let base = dialog.local_cseq();
    for cseq in base + 1..=base + 30 {
        let info = ids.info(&s.alice, cseq, &format!("flood-{cseq}"));
        s.alice.try_send_datagram(&info, s.b2bua.addr).await.expect("the INFO leaves");
    }
    s.h.advance(Duration::from_millis(300)).await;
    assert_eq!(s.b2bua.metrics().message_cap_lifetime_crossed_total(), 1, "the cap is crossed");

    let mut bye = b_dialog.bye().await;
    let refused = bye.try_expect(200).await.expect("bob's BYE is answered where it is refused");
    assert_eq!(mark_on(&refused), ["200 BYE; authored; from=none; originated"]);
    s.h.advance(Duration::from_millis(300)).await;
    while s.alice.take_queued().await.is_some() {}

    parked.expect(503).await;
    s.bob.receive("INFO").await.respond(481, "Call/Transaction Does Not Exist").await;
    s.bob.receive("BYE").await.respond(481, "Call/Transaction Does Not Exist").await;
    s.alice.receive("BYE").await.respond(200, "OK").await;
    settle_until(|| s.b2bua.is_reaped()).await;
    s.b2bua.assert_fully_reaped();
    let _ = s.finish().await;
}

/// The caller's identity, reused by the requests under test.
const CALL_ID: &str = "rewrite-identity@127.0.0.1";
const FROM_TAG: &str = "rewrite-identity-from-tag";

/// Waive, on the caller, the rules her reuse of a live call's identity
/// breaks, `rules`: the request under test.
fn waive_reused_identity(s: &B2buaScene, rules: &[&'static str], why: &'static str) {
    for rule in rules {
        s.h.waive(WaiverScope::rule(*rule, why).on_party("alice"));
    }
}

/// An INVITE on the identity of a call resident here is answered by the
/// router from the call's record: a copy of its INVITE on another branch (a
/// request a forking hop merged back, RFC 3261 §8.2.2.2) its `482`, a new
/// CSeq the `500` that tells her to retry (§14.2). Both pass the point.
#[tokio::test(start_paused = true)]
async fn the_answers_to_an_invite_on_a_resident_calls_identity_pass_the_point() {
    let s = scene("rewrite-point-identity-in-use", marking).await;
    let why = "alice reuses her live call's identity, the request under test";
    waive_reused_identity(&s, &["in-dialog-to-tag", "cseq-in-dialog-order"], why);
    let mut call = s
        .alice
        .invite(&s.bob)
        .identity(CALL_ID, FROM_TAG)
        .with_sdp(OFFER_SDP)
        .through(s.b2bua.addr)
        .send()
        .await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    let mut copy = s
        .alice
        .invite(&s.bob)
        .identity(CALL_ID, FROM_TAG)
        .with_sdp(OFFER_SDP)
        .through(s.b2bua.addr)
        .send()
        .await;
    let merged = copy.try_expect(482).await.expect("the merged copy is answered 482");
    assert_eq!(mark_on(&merged), ["482 INVITE creating; authored; from=none; originator"]);

    uas.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    s.bob.receive("ACK").await;
    let mut second = s
        .alice
        .invite(&s.bob)
        .identity(CALL_ID, FROM_TAG)
        .cseq(Party::Caller.first_cseq() + 19)
        .with_sdp(OFFER_SDP)
        .through(s.b2bua.addr)
        .send()
        .await;
    let refusal = second.try_expect(500).await.expect("the new request is answered 500");
    assert_eq!(mark_on(&refusal), ["500 INVITE; authored; from=none; originator"]);
    s.hangup(&mut dialog).await;
    settle_until(|| s.b2bua.is_reaped()).await;
    let _ = s.finish().await;
}

/// The call store faults on the turn of a copy of a ringing call's INVITE:
/// the router answers the copy the fault's `500` with the call resident,
/// and the answer passes the point; the call goes on to its `200`.
#[tokio::test(start_paused = true)]
async fn the_store_faults_500_to_a_copy_on_a_resident_calls_identity_passes_the_point() {
    let faults = StoreFaults::default();
    let s = B2buaScene::with_b2bua("rewrite-point-store-fault-on-copy", |bob| {
        B2buaSut::route_all_to("127.0.0.1", bob)
            .with_store_faults(faults.clone())
            .tune(|c| c.outbound_rewrite = Some(marking))
    })
    .await;
    let why = "alice's INVITE resent on a new branch, the request under test";
    waive_reused_identity(&s, &["cseq-in-dialog-order"], why);
    let mut call = s
        .alice
        .invite(&s.bob)
        .identity(CALL_ID, FROM_TAG)
        .with_sdp(OFFER_SDP)
        .through(s.b2bua.addr)
        .send()
        .await;
    let mut uas = s.bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    faults.arm(StoreFaultPoint::LiveInitialInvite);
    let mut copy = s
        .alice
        .invite(&s.bob)
        .identity(CALL_ID, FROM_TAG)
        .with_sdp(OFFER_SDP)
        .through(s.b2bua.addr)
        .send()
        .await;
    let fault = copy.try_expect(500).await.expect("the copy is answered the store fault's 500");
    faults.disarm_all();
    assert_eq!(mark_on(&fault), ["500 INVITE creating; authored; from=none; originator"]);

    uas.respond(200, "OK").with_sdp(ANSWER_SDP).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    s.bob.receive("ACK").await;
    s.hangup(&mut dialog).await;
    settle_until(|| s.b2bua.is_reaped()).await;
    let _ = s.finish().await;
}
