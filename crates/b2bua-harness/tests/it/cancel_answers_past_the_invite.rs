//! The answers to a CANCEL once the INVITE it names has its final (RFC 3261
//! §9.2, §17.2.2, §8.2.6.2). A copy of a CANCEL this stack answered 200, sent
//! by a caller that lost each 200, draws that 200 again until 64·T1 after the
//! CANCEL's first arrival, past the INVITE's Timer I included, and never a
//! 481. A CANCEL on a branch no INVITE holds, naming a To-tag this stack never
//! bound, draws a 481 under its own To. Each call ends whole: one CDR, fully
//! reaped, the RFC validator on.
//!
//! Each step reads after a settled advance of a few transits: the verdicts
//! depend on no in-order draining of the paused runtime.

use std::net::SocketAddr;
use std::time::Duration;

use b2bua_harness::{settle_until, B2buaSut};
use scenario_harness::{Agent, Harness, WaiverScope};
use sip_message::parser::custom::CustomParser;
use sip_message::{SipMessage, SipParser, SipRequest};

const OFFER: &str = "v=0\r\no=alice 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10000 RTP/AVP 0\r\n";
const ANSWER: &str = "v=0\r\no=bob 1 1 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";
const REOFFER: &str = "v=0\r\no=alice 1 2 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\nm=audio 10002 RTP/AVP 0\r\n";
const REANSWER: &str = "v=0\r\no=bob 1 2 IN IP4 192.0.2.20\r\ns=-\r\nc=IN IP4 192.0.2.20\r\nt=0 0\r\nm=audio 20002 RTP/AVP 0\r\n";

/// 64·T1 (RFC 3261 §17.1.2.2): Timer F of the caller's CANCEL, the window its
/// copies are answered in.
const WINDOW: Duration = Duration::from_millis(64 * 500);
/// The gap between two copies of the CANCEL: more than T1, clear of Timer I
/// (5 s after the ACK) and of the 64·T1 instant.
const GAP: Duration = Duration::from_millis(2_000);
/// The copies sent inside the window, the last one 30 s after the CANCEL.
const COPIES: u32 = 15;

/// The requests `from` sent `to` on the recorded wire, of `method`.
fn sent(h: &Harness, from: SocketAddr, to: SocketAddr, method: &str) -> Vec<SipRequest> {
    h.wire_entries()
        .into_iter()
        .filter(|e| e.from == from && e.to == to)
        .filter_map(|e| match CustomParser::new().parse(&e.raw) {
            Ok(SipMessage::Request(r)) if r.method().as_str() == method => Some(r),
            _ => None,
        })
        .collect()
}

/// The status and To-tag of each CANCEL answer `b2bua` sent `alice` on the
/// recorded wire past entry `mark`: the wire, not her queue, so an answer her
/// stack absorbs is counted too.
fn cancel_answers(
    h: &Harness,
    alice: &Agent,
    b2bua: SocketAddr,
    mark: usize,
) -> Vec<(u16, Option<String>)> {
    h.wire_entries()
        .into_iter()
        .skip(mark)
        .filter(|e| e.from == b2bua && e.to == alice.addr())
        .filter_map(|e| match CustomParser::new().parse(&e.raw) {
            Ok(SipMessage::Response(r)) if r.cseq().method().as_str() == "CANCEL" => {
                Some((r.status(), r.to().tag().map(str::to_string)))
            }
            _ => None,
        })
        .collect()
}

/// The CANCEL of `invite` (§9.1) on its own top-Via `branch`, its To naming
/// `to_tag`: Request-URI, Call-ID, From and CSeq number as the INVITE's, no
/// body.
fn stray_cancel_of(invite: &SipRequest, branch: &str, to_tag: &str) -> Vec<u8> {
    let text = String::from_utf8_lossy(invite.image()).to_string();
    let head = text.split("\r\n\r\n").next().unwrap_or_default();
    let old_branch = invite.top_via().branch().unwrap_or_default().to_string();
    let old_tag = invite.to().tag().unwrap_or_default().to_string();
    let mut lines = Vec::new();
    for (i, line) in head.split("\r\n").enumerate() {
        let (name, value) = line.split_once(':').unwrap_or((line, ""));
        match name.trim().to_ascii_lowercase().as_str() {
            _ if i == 0 => lines.push(line.replacen("INVITE ", "CANCEL ", 1)),
            "cseq" => lines.push(format!("{name}:{}", value.replace("INVITE", "CANCEL"))),
            "via" | "v" => lines.push(line.replacen(&old_branch, branch, 1)),
            "to" | "t" => {
                lines.push(line.replacen(&format!("tag={old_tag}"), &format!("tag={to_tag}"), 1))
            }
            "content-type" | "c" | "content-length" | "l" | "contact" | "m" => {}
            _ => lines.push(line.to_string()),
        }
    }
    lines.push("Content-Length: 0".into());
    format!("{}\r\n\r\n", lines.join("\r\n")).into_bytes()
}

/// The caller CANCELs a ringing call: this stack answers 200 and 487, the
/// callee's leg is cancelled, and the call ends. The caller, its every 200
/// lost, re-sends the CANCEL 2 s apart until 30 s after it, past the INVITE's
/// Timer I: each copy draws the same 200 under the 487's tag. A copy 33 s
/// after the CANCEL, past 64·T1, draws nothing.
#[tokio::test(start_paused = true)]
async fn a_cancel_re_sent_past_timer_i_draws_its_200_until_64_t1() {
    let h = Harness::with_transit_delay("b2bua-cancel-copies-past-timer-i", 1);
    let alice = h.agent_auto("alice").await;
    let bob = h.agent_auto("bob").await;
    let at = h.next_addr().to_string();
    let b2bua =
        B2buaSut::route_all_to("127.0.0.1", bob.addr().port()).start(&h, "b2bua", &at).await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(180, "Ringing").await;
    call.expect(180).await;
    let mark = h.wire_entries().len();
    let mut cxl = call.cancel().await;
    cxl.expect(200).await;
    let terminated = call.expect(487).await;
    let tag = terminated.to().tag().map(str::to_string);
    bob.receive("CANCEL").await.respond(200, "OK").await;
    uas.respond(487, "Request Terminated").await;
    bob.receive("ACK").await;

    let [cancel] = sent(&h, alice.addr(), b2bua.addr, "CANCEL").try_into().expect("one CANCEL");
    for _ in 0..COPIES {
        h.advance(GAP).await;
        alice.try_send_datagram(cancel.image(), b2bua.addr).await.expect("the copy leaves");
    }
    h.advance(Duration::from_millis(20)).await;
    alice.drain().await;
    let inside = cancel_answers(&h, &alice, b2bua.addr, mark);

    h.advance(WINDOW + Duration::from_secs(1) - GAP * COPIES).await;
    alice.try_send_datagram(cancel.image(), b2bua.addr).await.expect("the late copy leaves");
    h.advance(Duration::from_millis(20)).await;
    alice.drain().await;
    let all = cancel_answers(&h, &alice, b2bua.addr, mark);
    let live = b2bua.txn_metrics().active_transactions();

    let ok = vec![(200, tag.clone()); 1 + COPIES as usize];
    assert_eq!(inside, ok, "the CANCEL and each copy inside 64·T1 draw the same 200");
    assert_eq!(all, ok, "the copy past 64·T1 draws nothing");
    assert_eq!(live, 0, "no copy opened a transaction");

    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    let cdrs = b2bua.cdr_records();
    assert_eq!(cdrs.len(), 1, "one CDR");
    let kinds: Vec<call::CdrEventType> = cdrs[0].events.iter().map(|e| e.event_type).collect();
    assert!(kinds.contains(&call::CdrEventType::Cancel), "a cancelled call: {kinds:?}");
    let _ = h.finish().await;
}

/// The caller's re-INVITE is answered and ACKed; inside Timer L of that final,
/// the caller sends a CANCEL on a branch of its own naming a To-tag this stack
/// never bound. It matches no INVITE, so it draws 481 (§9.2) under its own To
/// (§8.2.6.2), not the dialog's tag, and the call goes on to its BYE.
#[tokio::test(start_paused = true)]
async fn a_stray_cancel_naming_an_unknown_tag_draws_481_under_its_own_to() {
    let h = Harness::with_transit_delay("b2bua-stray-cancel-own-to", 1);
    for (rule, why) in [
        ("cancel-via-branch", "alice's CANCEL takes a branch no INVITE took (RFC 3261 §9.1)"),
        ("mid-dialog-tags", "alice's CANCEL names a To-tag the dialog never bound (§12.2.1.1)"),
    ] {
        h.waive(WaiverScope::rule(rule, why).on_party("alice"));
    }
    let alice = h.agent_auto("alice").await;
    let bob = h.agent_auto("bob").await;
    let at = h.next_addr().to_string();
    let b2bua =
        B2buaSut::route_all_to("127.0.0.1", bob.addr().port()).start(&h, "b2bua", &at).await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(b2bua.addr).send().await;
    let mut uas = bob.receive("INVITE").await;
    uas.respond(200, "OK").with_sdp(ANSWER).await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;

    let mut reinvite = dialog.reinvite(Some(REOFFER)).await;
    let reinvite_cseq = dialog.local_cseq();
    bob.receive("INVITE").await.respond(200, "OK").with_sdp(REANSWER).await;
    reinvite.expect(200).await;
    dialog.ack_for(reinvite_cseq, None).await;
    bob.receive("ACK").await;

    let invites = sent(&h, alice.addr(), b2bua.addr, "INVITE");
    let reinvite = invites.last().expect("the re-INVITE");
    assert!(reinvite.to().tag().is_some(), "the re-INVITE names the dialog");
    let stray = stray_cancel_of(reinvite, "z9hG4bK-stray-cancel-555", "never-bound");
    let mark = h.wire_entries().len();
    alice.try_send_datagram(&stray, b2bua.addr).await.expect("the CANCEL leaves");
    h.advance(Duration::from_millis(20)).await;
    alice.drain().await;
    assert_eq!(
        cancel_answers(&h, &alice, b2bua.addr, mark),
        [(481, Some("never-bound".to_string()))],
        "481 under the CANCEL's own To"
    );
    assert_eq!(b2bua.txn_metrics().to_tag_coerced(), 0, "no answer was re-rendered");

    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    settle_until(|| b2bua.is_reaped()).await;
    b2bua.assert_fully_reaped();
    assert_eq!(b2bua.cdr_records().len(), 1, "one CDR");
    let _ = h.finish().await;
}
