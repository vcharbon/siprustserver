//! A fault of the system or of the document is one named finding, and the flow
//! runs to its end: an INVITE final under a CSeq number the leg never sent
//! (RFC 3261 §13.2.2.4, §17.1.3) and an in-dialog request whose CSeq number
//! goes backwards (§12.2.2).
//!
//! The system side is a scripted agent, the document holds the caller's leg
//! alone.

use std::net::SocketAddr;
use std::sync::atomic::Ordering;

use pivot_interpreter::{Failure, Outcome, VerdictStatus};
use pivot_schema::bundle::recording::Dir;
use pivot_schema::PivotV3;
use scenario_harness::{Agent, Harness, ServerTxn, WaiverScope};
use sip_message::generators::{generate_response, GenerateResponseOpts, InDialogMethod};
use sip_message::header::{Contact, MediaType, Uri};
use sip_message::{SipMessage, SipStr};

use crate::foreign_dialog::{run, ScriptedSystem};

const ANSWER: &str = "v=0\r\no=sys 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";

/// One step of leg `A`, `ms` after step `after` (the trigger where empty).
fn step(id: &str, op: &str, after: &str, ms: u64, msg: serde_json::Value) -> serde_json::Value {
    let from = if after.is_empty() { "trigger".to_string() } else { format!("step:{after}") };
    let mut step = serde_json::json!({
        "id": id, "leg": "A", "op": op, "msg": msg, "in_dialog": id != "s1" && id != "s2",
        "delay": { "compressible": false, "from": from, "ms": ms, "timer_linked": false }
    });
    if op == "expect" {
        step["check"] = "record".into();
    }
    if step["msg"]["method"] == "ACK" {
        step["auto"] = true.into();
        step["confirms_dialog"] = true.into();
    }
    step
}

fn answered(method: &str) -> serde_json::Value {
    serde_json::json!({ "cseq-method": method, "reason": "OK", "status": 200 })
}

/// The caller's leg: `s1` to `s3` set the call up, `middle` runs, then the
/// caller's BYE, `s20`, follows step `last`.
fn document(id: &str, sys: SocketAddr, middle: Vec<serde_json::Value>, last: &str) -> PivotV3 {
    let invite = serde_json::json!({
        "method": "INVITE",
        "body": { "ref": "resources/uac1_offer.sdp", "rewrite": ["c=addr", "m=port"] },
        "ruri": { "frozen": format!("sip:callee@{sys}") },
        "from": { "form": "private", "pos": "caller" },
        "to": { "frozen": "sip:callee@pivot.invalid" }
    });
    let mut flow = vec![
        step("s1", "send", "", 0, invite),
        step("s2", "expect", "s1", 0, answered("INVITE")),
        step("s3", "send", "s2", 0, serde_json::json!({ "cseq": 1, "method": "ACK" })),
    ];
    flow.extend(middle);
    flow.push(step("s20", "send", last, 1000, serde_json::json!({ "method": "BYE" })));
    flow.push(step("s21", "expect", "s20", 0, answered("BYE")));
    let doc = serde_json::json!({
        "pivot_version": 3,
        "actors": [{ "endpoint": "ep-caller", "id": "uac1", "identity": "caller", "kind": "uac" }],
        "calls": [{ "attempts": [], "caller_leg": "A", "id": "c1" }],
        "case": { "family": "transparent", "id": id, "lanes": { "upstream-demo": "ok" },
                  "origin": "authored", "title": id, "variant": "repro" },
        "endpoints": [{ "binding": "dedicated", "id": "ep-caller",
                        "observed": "127.0.0.1:5060", "side": "peer" }],
        "identities": [{ "forms": ["private"], "kind": "external-caller", "name": "caller" }],
        "legs": [{ "actor": "uac1", "dir": "out", "id": "A" }],
        "timing": { "expect_budget_ms": 60000, "settle_budget_ms": 10000 },
        "flow": flow
    });
    PivotV3::from_json(&doc.to_string()).expect("the document parses")
}

/// The system answers `invite` 200, its CSeq number stated as `cseq`.
async fn answer_under_cseq(sys: &Agent, invite: &ServerTxn, caller: SocketAddr, cseq: u32) {
    let contact =
        Uri::sip(SipStr::owned(&sys.addr().ip().to_string())).with_port(sys.addr().port());
    let opts = GenerateResponseOpts {
        to_tag: Some("sys-tag".into()),
        contact: Some(Contact::from_uri(contact)),
        body: ANSWER.as_bytes().to_vec(),
        content_type: Some(MediaType::new("application/sdp")),
        ..Default::default()
    };
    let response = generate_response(invite.request(), 200, "OK", &opts).expect("a 200");
    let wire = String::from_utf8(sip_message::serialize(&SipMessage::Response(response)))
        .expect("a text answer");
    let sent = invite.request().cseq().seq();
    let stated = wire.replace(&format!("CSeq: {sent} INVITE"), &format!("CSeq: {cseq} INVITE"));
    assert_ne!(wire, stated, "the answer states another CSeq number");
    sys.try_send_datagram(stated.as_bytes(), caller).await.expect("the answer leaves");
}

/// The start line and CSeq of every message leg `A` sent, in order.
fn sent(outcome: &Outcome) -> Vec<(String, String)> {
    let legs = outcome.recording.legs();
    legs["A"]
        .iter()
        .filter(|m| m.dir == Dir::Out)
        .map(|m| {
            let text = String::from_utf8_lossy(m.wire()).into_owned();
            let cseq = text.lines().find(|l| l.starts_with("CSeq: ")).unwrap_or_default();
            let method = text.split(' ').next().unwrap_or_default().to_string();
            (method, cseq.trim_start_matches("CSeq: ").to_string())
        })
        .collect()
}

/// The findings that name the final `CSeq 7 INVITE` and the INVITE `sent`.
fn foreign_finals(outcome: &Outcome, sent: &str) -> usize {
    let names = |f: &Failure| {
        matches!(f, Failure::CheckFailed { field, expected, observed, .. }
            if field == "cseq" && expected.contains(sent) && observed.contains('7'))
    };
    outcome.verdict.failures.iter().filter(|f| names(f)).count()
}

/// The 2xx of a re-INVITE states a CSeq number the leg never sent: the ACK
/// step acknowledges the re-INVITE, the fault is one finding, the caller hangs
/// up as scripted.
#[tokio::test(start_paused = true)]
async fn a_final_under_a_cseq_the_leg_never_sent_is_a_finding_and_the_reinvite_is_acked() {
    let h = Harness::new("pivot-foreign-final-reinvite");
    h.waive(
        WaiverScope::rule(
            "response-cseq-matches-transaction",
            "the system's 200 under another CSeq number is the deviation under test",
        )
        .on_party("sys"),
    );
    let alice = h.agent("alice", "127.0.0.1:5162").await;
    let sys = h.agent("sys", "127.0.0.1:5197").await;
    let reinvite = serde_json::json!({
        "method": "INVITE",
        "body": { "ref": "resources/uac1_reoffer.sdp", "rewrite": ["c=addr", "m=port"] }
    });
    let middle = vec![
        step("s4", "send", "s3", 1000, reinvite),
        step("s5", "expect", "s4", 0, answered("INVITE")),
        step("s6", "send", "s5", 0, serde_json::json!({ "cseq": 2, "method": "ACK" })),
    ];
    let document = document("foreign-final-reinvite", sys.addr(), middle, "s6");
    let sut = ScriptedSystem::default();
    let system = async {
        let mut uas = sys.receive("INVITE").await;
        uas.respond(200, "OK").with_to_tag("sys-tag").with_sdp(ANSWER).await;
        sys.receive("ACK").await;
        let reinvite = sys.receive("INVITE").await;
        answer_under_cseq(&sys, &reinvite, alice.addr(), 7).await;
        sys.receive("ACK").await;
        sys.receive("BYE").await.respond(200, "OK").await;
        sut.done.store(true, Ordering::SeqCst);
    };
    let run = run(document, ("uac1", &alice), sys.addr(), &sut, "foreign-final-reinvite");
    let (outcome, ()) = tokio::join!(run, system);

    assert_eq!(foreign_finals(&outcome, "2"), 1, "{:#?}", outcome.verdict.failures);
    assert_eq!(outcome.verdict.status, VerdictStatus::Failed);
    let acks: Vec<_> = sent(&outcome).into_iter().filter(|(method, _)| method == "ACK").collect();
    assert_eq!(acks[1].1, "2 ACK", "the re-INVITE is acknowledged: {acks:?}");
    assert_eq!(outcome.verdict.completed_steps.len(), 8, "{:?}", outcome.verdict);
    let _ = h.finish().await;
}

/// The same fault on the INVITE that opens the call: the call is set up, and
/// ended by the caller's scripted BYE.
#[tokio::test(start_paused = true)]
async fn a_final_under_a_cseq_the_leg_never_sent_does_not_end_the_script() {
    let h = Harness::new("pivot-foreign-final-initial");
    h.waive(
        WaiverScope::rule(
            "response-cseq-matches-transaction",
            "the system's 200 under another CSeq number is the deviation under test",
        )
        .on_party("sys"),
    );
    let alice = h.agent("alice", "127.0.0.1:5163").await;
    let sys = h.agent("sys", "127.0.0.1:5196").await;
    let document = document("foreign-final-initial", sys.addr(), Vec::new(), "s3");
    let sut = ScriptedSystem::default();
    let system = async {
        let invite = sys.receive("INVITE").await;
        answer_under_cseq(&sys, &invite, alice.addr(), 7).await;
        let acked = sys.try_receive("ACK").await.is_ok();
        if let Ok(mut bye) = sys.try_receive("BYE").await {
            bye.respond(200, "OK").await;
        }
        assert!(acked, "the caller acknowledges the 200");
        sut.done.store(true, Ordering::SeqCst);
    };
    let run = run(document, ("uac1", &alice), sys.addr(), &sut, "foreign-final-initial");
    let (outcome, ()) = tokio::join!(run, system);

    assert_eq!(foreign_finals(&outcome, "1"), 1, "{:#?}", outcome.verdict.failures);
    assert_eq!(outcome.verdict.completed_steps.len(), 5, "{:?}", outcome.verdict);
    let _ = h.finish().await;
}

/// The system's OPTIONS under CSeq 5, then another under CSeq 3: both are
/// answered as scripted, and the second is one finding naming both numbers.
#[tokio::test(start_paused = true)]
async fn a_request_whose_cseq_goes_backwards_is_a_finding_and_is_answered_as_scripted() {
    let h = Harness::new("pivot-backwards-cseq");
    h.waive(
        WaiverScope::rule(
            "cseq-in-dialog-order",
            "the system's OPTIONS under a lower CSeq number is the deviation under test",
        )
        .on_party("sys"),
    );
    let alice = h.agent("alice", "127.0.0.1:5164").await;
    let sys = h.agent("sys", "127.0.0.1:5195").await;
    let options = || serde_json::json!({ "method": "OPTIONS" });
    let middle = vec![
        step("s4", "expect", "s3", 0, options()),
        step("s5", "send", "s4", 0, answered("OPTIONS")),
        step("s6", "expect", "s5", 0, options()),
        step("s7", "send", "s6", 0, answered("OPTIONS")),
    ];
    let document = document("backwards-cseq", sys.addr(), middle, "s7");
    let sut = ScriptedSystem::default();
    let system = async {
        let mut uas = sys.receive("INVITE").await;
        uas.respond(200, "OK").with_to_tag("sys-tag").with_sdp(ANSWER).await;
        sys.receive("ACK").await;
        let mut dialog = uas.dialog();
        for cseq in [5, 3] {
            dialog.set_local_cseq(cseq - 1);
            dialog.request(InDialogMethod::Options, None).await.expect(200).await;
        }
        sys.receive("BYE").await.respond(200, "OK").await;
        sut.done.store(true, Ordering::SeqCst);
    };
    let run = run(document, ("uac1", &alice), sys.addr(), &sut, "backwards-cseq");
    let (outcome, ()) = tokio::join!(run, system);

    let failures = &outcome.verdict.failures;
    let backwards = |f: &&Failure| {
        matches!(f, Failure::UnexpectedDatagram { detail: Some(d), .. }
            if d.contains("OPTIONS CSeq 3 goes backwards") && d.contains("last remote CSeq 5"))
    };
    assert_eq!(failures.iter().filter(backwards).count(), 1, "{failures:#?}");
    assert_eq!(failures.len(), 1, "{failures:#?}");
    assert_eq!(outcome.verdict.status, VerdictStatus::Failed);
    assert_eq!(outcome.verdict.completed_steps.len(), 9, "{:?}", outcome.verdict);
    let _ = h.finish().await;
}
