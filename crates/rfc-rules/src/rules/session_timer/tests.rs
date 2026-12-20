//! The floor under the session interval, read off each message's own rows,
//! and the response a back-to-back UA passes on.

use std::collections::BTreeMap;

use crate::verdict::{Decision, Evidence, Finding};
use crate::wire::{Kind, Msg, Observation, WireView};

use super::super::Obligation;
use super::*;

const ALICE: &str = "127.0.0.1:5060";
const B2BUA: &str = "127.0.0.1:5080";
const BOB: &str = "127.0.0.1:5070";

/// A message from `src` to `dst` on `call` with `start` as its start line,
/// CSeq 1 INVITE on branch `z9hG4bK-1`, stating `rows`.
fn msg(at_us: u64, (src, dst): (&str, &str), call: &str, kind: Kind, rows: &str) -> Msg {
    let start = match &kind {
        Kind::Request { method } => format!("{method} sip:bob@h SIP/2.0"),
        Kind::Response { status } => format!("SIP/2.0 {status} Reason"),
    };
    let head = format!(
        "{start}\r\n\
         Via: SIP/2.0/UDP {src};branch=z9hG4bK-1\r\n\
         From: <sip:alice@h>;tag=at\r\n\
         To: <sip:bob@h>\r\n\
         Call-ID: {call}\r\n\
         CSeq: 1 INVITE\r\n\
         {rows}Content-Length: 0\r\n\r\n"
    );
    Msg {
        refused: false,
        at_us,
        src: src.to_string(),
        dst: dst.to_string(),
        hop: 0,
        repeat: false,
        kind,
        call_id: call.to_string(),
        cseq: 1,
        cseq_method: "INVITE".to_string(),
        via_branch: Some("z9hG4bK-1".to_string()),
        from_tag: Some("at".to_string()),
        to_tag: None,
        head: Some(head.into_bytes()),
        body: Some(Vec::new()),
    }
}

fn invite(at_us: u64, ends: (&str, &str), call: &str, rows: &str) -> Msg {
    msg(at_us, ends, call, Kind::Request { method: "INVITE".to_string() }, rows)
}

fn answer(at_us: u64, ends: (&str, &str), call: &str, status: u16, rows: &str) -> Msg {
    msg(at_us, ends, call, Kind::Response { status }, rows)
}

fn run(msgs: &[Msg]) -> Vec<Finding> {
    let mut endpoint_last_us: BTreeMap<String, u64> = BTreeMap::new();
    for m in msgs {
        for ep in [&m.src, &m.dst] {
            let last = endpoint_last_us.entry(ep.clone()).or_default();
            *last = (*last).max(m.at_us);
        }
    }
    let last_us = msgs.iter().map(|m| m.at_us).max().unwrap_or(0);
    let obs = Observation { last_us, endpoint_last_us, closed: true, ..Observation::default() };
    SessionExpiresAtLeastMinSe.eval(&WireView { msgs, obs: &obs })
}

fn violated(findings: &[Finding]) -> Vec<&Finding> {
    findings.iter().filter(|f| f.violated()).collect()
}

/// RFC 4028 §7.1, §5: a request asks no interval below its Min-SE, 90 where
/// it states none, and states no Min-SE below 90.
#[test]
fn a_request_below_its_floor_is_charged_to_its_sender() {
    for (rows, floor) in [
        ("Session-Expires: 60\r\n", 90),
        ("x: 100;refresher=uac\r\nMin-SE: 120\r\n", 120),
        ("Session-Expires: 1800\r\nMin-SE: 60\r\n", 90),
    ] {
        let found = run(&[invite(1_000, (ALICE, B2BUA), "a", rows)]);
        let hits = violated(&found);
        assert_eq!(hits.len(), 1, "{rows}: {found:?}");
        assert_eq!(hits[0].emitter, ALICE);
        let Decision::Violated(Evidence::HeaderValueRejected { expected, .. }) = &hits[0].decision
        else {
            panic!("{:?}", hits[0].decision)
        };
        assert_eq!(expected, &format!("at least {floor} seconds"), "{rows}");
    }
    for rows in [
        "Session-Expires: 90\r\n",
        "Session-Expires: 1800;refresher=uac\r\nMin-SE: 90\r\n",
        "Min-SE: 120\r\n",
    ] {
        let found = run(&[invite(1_000, (ALICE, B2BUA), "a", rows)]);
        assert_eq!(found.len(), 1, "{rows}: {found:?}");
        assert!(matches!(found[0].decision, Decision::Compliant), "{rows}: {found:?}");
    }
    assert!(run(&[invite(1_000, (ALICE, B2BUA), "a", "")]).is_empty(), "no timer, no occasion");
}

/// RFC 4028 §6, §5: a 422 states the floor it asks for, at least 90.
#[test]
fn a_422_carries_a_min_se_of_at_least_90() {
    let asked = invite(1_000, (ALICE, B2BUA), "a", "Supported: timer\r\nSession-Expires: 60\r\n");
    for (rows, breach) in [("", true), ("Min-SE: 60\r\n", true), ("Min-SE: 90\r\n", false)] {
        let found = run(&[asked.clone(), answer(2_000, (B2BUA, ALICE), "a", 422, rows)]);
        let refusal: Vec<_> = found.iter().filter(|f| f.emitter == B2BUA).collect();
        assert_eq!(refusal.len(), 1, "{rows:?}: {found:?}");
        assert_eq!(refusal[0].violated(), breach, "{rows:?}: {:?}", refusal[0].decision);
    }
}

/// RFC 4028 §9: a 2xx answers no interval below its request's Min-SE, 90
/// where the request stated none.
#[test]
fn a_2xx_below_its_requests_floor_is_charged_to_the_uas() {
    let asked = invite(1_000, (ALICE, BOB), "a", "Session-Expires: 1800\r\nMin-SE: 600\r\n");
    let found =
        run(&[asked.clone(), answer(2_000, (BOB, ALICE), "a", 200, "Session-Expires: 300\r\n")]);
    let hits = violated(&found);
    assert_eq!(hits.len(), 1, "{found:?}");
    assert_eq!(hits[0].emitter, BOB);

    let found = run(&[asked, answer(2_000, (BOB, ALICE), "a", 200, "Session-Expires: 600\r\n")]);
    assert!(violated(&found).is_empty(), "{found:?}");

    let unseen = run(&[answer(2_000, (BOB, ALICE), "a", 200, "Session-Expires: 60\r\n")]);
    assert_eq!(violated(&unseen).len(), 1, "below 90 whatever the request: {unseen:?}");
}

/// A back-to-back UA that passes the callee's sub-floor 2xx on to its caller
/// states the callee's interval: undecidable there, while the callee is
/// charged on its own call.
#[test]
fn a_2xx_passed_on_from_another_call_is_undecidable() {
    let msgs = [
        invite(1_000, (ALICE, B2BUA), "a", "Session-Expires: 1800\r\nMin-SE: 600\r\n"),
        invite(2_000, (B2BUA, BOB), "b", "Session-Expires: 1800\r\nMin-SE: 600\r\n"),
        answer(3_000, (BOB, B2BUA), "b", 200, "Session-Expires: 300\r\n"),
        answer(4_000, (B2BUA, ALICE), "a", 200, "Session-Expires: 300\r\n"),
    ];
    let found = run(&msgs);
    let hits = violated(&found);
    assert_eq!(hits.len(), 1, "{found:?}");
    assert_eq!(hits[0].emitter, BOB, "the callee that answered it");
    let relayed: Vec<_> = found.iter().filter(|f| f.emitter == B2BUA && f.anchor == 3).collect();
    assert_eq!(relayed.len(), 1, "{found:?}");
    assert!(matches!(relayed[0].decision, Decision::Undecidable(_)), "{:?}", relayed[0].decision);

    let own = [
        invite(1_000, (ALICE, B2BUA), "a", "Session-Expires: 1800\r\nMin-SE: 600\r\n"),
        answer(4_000, (B2BUA, ALICE), "a", 200, "Session-Expires: 300\r\n"),
    ];
    assert_eq!(violated(&run(&own)).len(), 1, "a 2xx of its own is charged");
}

/// A retransmission is the same act again; an unreadable row settles nothing.
#[test]
fn a_repeat_opens_nothing_and_an_unreadable_row_settles_nothing() {
    let mut repeat = invite(2_000, (ALICE, B2BUA), "a", "Session-Expires: 60\r\n");
    repeat.repeat = true;
    let found = run(&[invite(1_000, (ALICE, B2BUA), "a", "Session-Expires: 60\r\n"), repeat]);
    assert_eq!(found.len(), 1, "{found:?}");

    let found = run(&[invite(1_000, (ALICE, B2BUA), "a", "Session-Expires: soon\r\n")]);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(matches!(found[0].decision, Decision::Undecidable(_)), "{found:?}");
}
