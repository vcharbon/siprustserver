//! A system taking SIP from each side of a call at an address of its own: a
//! leg's requests go to its route target, the lane's route target for the
//! caller's leg and, for a leg `Lane::leg_route_targets` names, that address:
//! the called leg's re-INVITE and BYE reach the called side. An answer to a
//! request whose top Via names no sent-by the run can reach goes to the leg's
//! route target too: a background policy's, a 481 to a request naming no
//! dialog, and the generic close's.
//!
//! The system side is two scripted agents, `front` where the caller dials and
//! `back` where the called party is dialled from, each its own dialog's peer
//! and each stating its own address as its Contact. A message reaching the
//! other agent fails that agent's `receive`.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::time::Duration;

use pivot_interpreter::{
    Booking, ClockMode, IdentityBindings, Lane, Outcome, RunConfig, VerdictStatus,
};
use pivot_schema::bundle::Failure;
use pivot_schema::flow::FlowNode;
use pivot_schema::PivotV3;
use scenario_harness::{Agent, Harness, Inbound, WaiverScope};
use sip_message::SipResponse;

use crate::foreign_dialog::{Composer, ScriptedSystem};
use crate::run_ladder::{recorded_lines, recorded_wire};

pub(super) const SYSTEM_SDP: &str = "v=0\r\no=sys 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";

/// The sent-by of the top Via of each request `back` composes by hand: a name
/// no run resolves (RFC 6761 `.invalid`), so no answer can follow it.
const UNREACHABLE_SENT_BY: &str = "back.invalid:5060";

pub(super) fn delay(from: &str, ms: u64) -> serde_json::Value {
    serde_json::json!({ "compressible": false, "from": from, "ms": ms, "timer_linked": false })
}

fn body(file: &str) -> serde_json::Value {
    serde_json::json!({ "ref": format!("resources/{file}"), "rewrite": ["c=addr", "m=port"] })
}

/// A call from leg `A` (actor `uac1`) to leg `B` (actor `uas1`) set up by
/// `s1` to `s6`, then `tail`; `B`'s actor answers `background` outside the
/// flow, and an expect waits `expect_budget_ms` at most.
pub(super) fn document(
    front: SocketAddr,
    tail: Vec<serde_json::Value>,
    background: serde_json::Value,
    expect_budget_ms: u64,
) -> PivotV3 {
    let mut flow = vec![
        serde_json::json!({ "id": "s1", "leg": "A", "op": "send", "delay": delay("trigger", 0),
          "msg": { "method": "INVITE", "body": body("uac1_offer.sdp"),
                   "ruri": { "frozen": format!("sip:callee@{front}") },
                   "from": { "form": "private", "pos": "caller" },
                   "to": { "frozen": "sip:callee@pivot.invalid" } } }),
        serde_json::json!({ "id": "s2", "leg": "A", "op": "expect", "check": "record", "delay": delay("step:s1", 0),
          "msg": { "cseq-method": "INVITE", "reason": "OK", "status": 200 } }),
        serde_json::json!({ "id": "s3", "leg": "A", "op": "send", "auto": true, "confirms_dialog": true,
          "in_dialog": true, "delay": delay("step:s2", 0), "msg": { "cseq": 1, "method": "ACK" } }),
        serde_json::json!({ "id": "s4", "leg": "B", "op": "expect", "check": "record", "delay": delay("step:s3", 0),
          "msg": { "method": "INVITE" } }),
        serde_json::json!({ "id": "s5", "leg": "B", "op": "send", "delay": delay("step:s4", 0),
          "msg": { "body": body("uas1_answer.sdp"), "cseq-method": "INVITE", "reason": "OK", "status": 200 } }),
        serde_json::json!({ "id": "s6", "leg": "B", "op": "expect", "check": "record", "auto": true,
          "confirms_dialog": true, "in_dialog": true, "delay": delay("step:s5", 0),
          "msg": { "cseq": 1, "method": "ACK" } }),
    ];
    flow.extend(tail);
    document_of(flow, background, expect_budget_ms)
}

/// The document of `flow`, over leg `A` (actor `uac1`) and leg `B` (actor
/// `uas1`), `background` and `expect_budget_ms` as [`document`] has them.
pub(super) fn document_of(
    flow: Vec<serde_json::Value>,
    background: serde_json::Value,
    expect_budget_ms: u64,
) -> PivotV3 {
    let doc = serde_json::json!({
        "pivot_version": 3,
        "actors": [
            { "endpoint": "ep-caller", "id": "uac1", "identity": "caller", "kind": "uac" },
            { "claim": { "by": "arrival-order" }, "endpoint": "ep-callee", "id": "uas1", "kind": "uas",
              "background": background }
        ],
        "calls": [{ "attempts": [{ "branch": 0, "callee": { "identity": "called" }, "leg": "B", "position": 0 }],
                    "caller_leg": "A", "id": "c1" }],
        "case": { "family": "transparent", "id": "two-sided", "lanes": { "upstream-demo": "ok" },
                  "origin": "authored", "title": "two-sided", "variant": "repro" },
        "endpoints": [
            { "binding": "dedicated", "id": "ep-caller", "observed": "127.0.0.1:5060", "side": "peer" },
            { "binding": "dedicated", "id": "ep-callee", "observed": "127.0.0.1:5070", "side": "peer" }
        ],
        "identities": [
            { "forms": ["private"], "kind": "external-caller", "name": "caller" },
            { "forms": [], "kind": "unknown", "name": "called" }
        ],
        "legs": [{ "actor": "uac1", "dir": "out", "id": "A" }, { "actor": "uas1", "dir": "in", "id": "B" }],
        "timing": { "expect_budget_ms": expect_budget_ms, "settle_budget_ms": 10000 },
        "flow": flow
    });
    PivotV3::from_json(&doc.to_string()).expect("the document parses")
}

/// `B` hangs up `dwell_ms` after step `after`, then `A`.
fn hang_up_b_then_a(after: &str, dwell_ms: u64) -> Vec<serde_json::Value> {
    vec![
        serde_json::json!({ "id": "s13", "leg": "B", "op": "send", "in_dialog": true,
          "delay": delay(&format!("step:{after}"), dwell_ms), "msg": { "method": "BYE" } }),
        serde_json::json!({ "id": "s14", "leg": "B", "op": "expect", "check": "record", "in_dialog": true,
          "delay": delay("step:s13", 0), "msg": { "cseq-method": "BYE", "reason": "OK", "status": 200 } }),
        serde_json::json!({ "id": "s15", "leg": "A", "op": "send", "in_dialog": true, "delay": delay("step:s14", 0),
          "msg": { "method": "BYE" } }),
        serde_json::json!({ "id": "s16", "leg": "A", "op": "expect", "check": "record", "in_dialog": true,
          "delay": delay("step:s15", 0), "msg": { "cseq-method": "BYE", "reason": "OK", "status": 200 } }),
    ]
}

/// Run `document` with `alice` and `bob` playing its two actors against a
/// system taking the caller's SIP at `front` and the called leg `B`'s at
/// `back`.
pub(super) async fn run(
    document: PivotV3,
    (alice, bob): (&Agent, &Agent),
    (front, back): (SocketAddr, SocketAddr),
    system: &ScriptedSystem,
    case: &str,
) -> Outcome {
    let base_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let config = RunConfig::new("upstream-demo", ClockMode::Virtual, front.to_string())
        .with_identities(IdentityBindings::new().bind("caller", "private", "0009001"));
    let lane = Lane {
        agents: BTreeMap::from([
            ("uac1".to_string(), alice.clone()),
            ("uas1".to_string(), bob.clone()),
        ]),
        route_target: front,
        leg_route_targets: BTreeMap::from([("B".to_string(), back)]),
        media: Booking::new("127.0.0.1", 40000),
        base_dir,
        composer: &Composer,
        events: None,
        injector: None,
        tap: None,
        window: pivot_interpreter::Window::NONE,
        hangup: Default::default(),
        reader: std::sync::Arc::new(sip_message::CustomParser::built()),
    };
    let dir = std::env::temp_dir().join("pivot-runs").join(case);
    pivot_interpreter::replay(document, config, lane, system, &dir)
        .await
        .expect("the run replays and leaves its bundle")
}

/// The dialog `back` holds with `bob` on leg `B`, as `back`'s hand-composed
/// requests state it.
struct CalledDialog {
    next_cseq: u32,
    local_uri: String,
    target: String,
    local: String,
    remote: String,
    call_id: String,
}

/// The system answers the caller at `front` and dials `bob` from `back`; the
/// called dialog it then holds.
async fn set_up(front: &Agent, back: &Agent, bob: &Agent) -> CalledDialog {
    let mut invite = front.receive("INVITE").await;
    invite.respond(200, "OK").with_sdp(SYSTEM_SDP).await;
    front.receive("ACK").await;
    let mut call = back.invite(bob).with_sdp(SYSTEM_SDP).send().await;
    let answer = call.expect(200).await;
    let dialog = call.ack().await;
    CalledDialog {
        next_cseq: dialog.local_cseq() + 1,
        local_uri: answer.from().uri().to_string(),
        target: answer
            .contacts()
            .as_slice()
            .first()
            .expect("the 2xx states a Contact")
            .uri()
            .to_string(),
        local: answer.from().to_string(),
        remote: answer.to().to_string(),
        call_id: answer.call_id().to_string(),
    }
}

/// The dialog's next in-dialog `method` request, its From as `from` states
/// it, its top Via naming [`UNREACHABLE_SENT_BY`].
fn by_hand(method: &str, dialog: &CalledDialog, from: &str) -> Vec<u8> {
    let cseq = dialog.next_cseq;
    format!(
        "{method} {target} SIP/2.0\r\n\
         Via: SIP/2.0/UDP {UNREACHABLE_SENT_BY};branch=z9hG4bK-two-sided-{method}-{cseq}\r\n\
         Max-Forwards: 70\r\n\
         From: {from}\r\n\
         To: {to}\r\n\
         Call-ID: {call_id}\r\n\
         CSeq: {cseq} {method}\r\n\
         Content-Length: 0\r\n\r\n",
        target = dialog.target,
        to = dialog.remote,
        call_id = dialog.call_id,
    )
    .into_bytes()
}

/// The next datagram `back` takes: the response to its hand-composed request.
async fn answered(back: &Agent) -> SipResponse {
    match back.recv_any().await.expect("back takes a datagram") {
        Inbound::Response(response) => *response,
        Inbound::Request(request) => {
            panic!("back took a request, not the answer: {}", request.request().method())
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_called_legs_requests_reach_the_called_side_and_a_caller_legs_the_caller_side() {
    let h = Harness::new("pivot-two-sided");
    let alice = h.agent("alice", "127.0.0.1:5163").await;
    let bob = h.agent("bob", "127.0.0.1:5173").await;
    let front = h.agent("front", "127.0.0.1:5196").await;
    let back = h.agent("back", "127.0.0.1:5195").await;
    let reinvites = vec![
        serde_json::json!({ "id": "s7", "leg": "A", "op": "send", "in_dialog": true, "delay": delay("step:s6", 0),
          "msg": { "method": "INVITE", "body": body("uac1_reoffer.sdp") } }),
        serde_json::json!({ "id": "s8", "leg": "A", "op": "expect", "check": "record", "in_dialog": true,
          "delay": delay("step:s7", 0), "msg": { "cseq-method": "INVITE", "reason": "OK", "status": 200 } }),
        serde_json::json!({ "id": "s9", "leg": "A", "op": "send", "auto": true, "in_dialog": true,
          "delay": delay("step:s8", 0), "msg": { "cseq": 2, "method": "ACK" } }),
        serde_json::json!({ "id": "s10", "leg": "B", "op": "send", "in_dialog": true, "delay": delay("step:s9", 0),
          "msg": { "method": "INVITE", "body": body("uas1_reoffer.sdp") } }),
        serde_json::json!({ "id": "s11", "leg": "B", "op": "expect", "check": "record", "in_dialog": true,
          "delay": delay("step:s10", 0), "msg": { "cseq-method": "INVITE", "reason": "OK", "status": 200 } }),
        serde_json::json!({ "id": "s12", "leg": "B", "op": "send", "auto": true, "in_dialog": true,
          "delay": delay("step:s11", 0), "msg": { "cseq": 1, "method": "ACK" } }),
    ];
    let mut tail = reinvites;
    tail.extend(hang_up_b_then_a("s12", 0));
    let document = document(front.addr(), tail, serde_json::json!([]), 60_000);
    let sut = ScriptedSystem::default();
    let system = async {
        set_up(&front, &back, &bob).await;
        let mut caller_reinvite = front.receive("INVITE").await;
        caller_reinvite.respond(200, "OK").with_sdp(SYSTEM_SDP).await;
        front.receive("ACK").await;
        let mut called_reinvite = back.receive("INVITE").await;
        called_reinvite.respond(200, "OK").with_sdp(SYSTEM_SDP).await;
        back.receive("ACK").await;
        back.receive("BYE").await.respond(200, "OK").await;
        front.receive("BYE").await.respond(200, "OK").await;
        sut.done.store(true, Ordering::SeqCst);
    };
    let (outcome, ()) = tokio::join!(
        run(document, (&alice, &bob), (front.addr(), back.addr()), &sut, "two-sided"),
        system
    );

    assert_eq!(outcome.verdict.status, VerdictStatus::Ok, "{:#?}", outcome.verdict.failures);
    let _ = h.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_background_answer_to_a_via_naming_no_reachable_sent_by_reaches_the_called_side() {
    let h = Harness::new("pivot-two-sided-background");
    let alice = h.agent("alice", "127.0.0.1:5164").await;
    let bob = h.agent("bob", "127.0.0.1:5174").await;
    let front = h.agent("front", "127.0.0.1:5194").await;
    let back = h.agent("back", "127.0.0.1:5193").await;
    let background =
        serde_json::json!([{ "match": { "method": "OPTIONS" }, "respond": { "status": 200 } }]);
    let document = document(front.addr(), hang_up_b_then_a("s6", 2_000), background, 60_000);
    let sut = ScriptedSystem::default();
    let system = async {
        let dialog = set_up(&front, &back, &bob).await;
        back.try_send_datagram(&by_hand("OPTIONS", &dialog, &dialog.local), bob.addr())
            .await
            .expect("the OPTIONS leaves");
        let answer = answered(&back).await;
        assert_eq!((answer.status(), answer.cseq().method().as_str()), (200, "OPTIONS"));
        back.receive("BYE").await.respond(200, "OK").await;
        front.receive("BYE").await.respond(200, "OK").await;
        sut.done.store(true, Ordering::SeqCst);
    };
    let (outcome, ()) = tokio::join!(
        run(document, (&alice, &bob), (front.addr(), back.addr()), &sut, "two-sided-background"),
        system
    );

    assert_eq!(outcome.verdict.status, VerdictStatus::Ok, "{:#?}", outcome.verdict.failures);
    let _ = h.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_481_to_a_via_naming_no_reachable_sent_by_reaches_the_called_side() {
    let h = Harness::new("pivot-two-sided-foreign");
    for rule in ["in-dialog-from-tag", "no-to-tag-on-initial-request"] {
        let why = "the system's request under a stale tag is the deviation under test";
        h.waive(WaiverScope::rule(rule, why).on_party("back"));
    }
    let alice = h.agent("alice", "127.0.0.1:5165").await;
    let bob = h.agent("bob", "127.0.0.1:5175").await;
    let front = h.agent("front", "127.0.0.1:5192").await;
    let back = h.agent("back", "127.0.0.1:5191").await;
    let document =
        document(front.addr(), hang_up_b_then_a("s6", 2_000), serde_json::json!([]), 60_000);
    let sut = ScriptedSystem::default();
    let system = async {
        let dialog = set_up(&front, &back, &bob).await;
        let stale = format!("<{}>;tag=stale", dialog.local_uri);
        back.try_send_datagram(&by_hand("OPTIONS", &dialog, &stale), bob.addr())
            .await
            .expect("the OPTIONS leaves");
        let answer = answered(&back).await;
        assert_eq!((answer.status(), answer.cseq().method().as_str()), (481, "OPTIONS"));
        back.receive("BYE").await.respond(200, "OK").await;
        front.receive("BYE").await.respond(200, "OK").await;
        sut.done.store(true, Ordering::SeqCst);
    };
    let (outcome, ()) = tokio::join!(
        run(document, (&alice, &bob), (front.addr(), back.addr()), &sut, "two-sided-foreign"),
        system
    );

    let unexpected = outcome
        .verdict
        .failures
        .iter()
        .filter(|f| matches!(f, Failure::UnexpectedDatagram { leg, .. } if leg == "B"))
        .count();
    assert_eq!(unexpected, 1, "{:#?}", outcome.verdict.failures);
    let _ = h.finish().await;
}

/// RFC 3261's T1, when a UAC over UDP first sends an unanswered INVITE again
/// (§17.1.1.2).
const T1_MS: u64 = 500;

/// How long the called leg takes to answer the INVITE it is relayed: past
/// [`T1_MS`], so the system sends it again before the answer.
const ANSWERED_AFTER_MS: u64 = 600;

/// The INVITE `back` relays to `bob` keeping the caller's `call_id`, on a
/// branch of its own.
fn relayed_invite(back: SocketAddr, bob: SocketAddr, call_id: &str) -> Vec<u8> {
    format!(
        "INVITE sip:callee@{bob} SIP/2.0\r\n\
         Via: SIP/2.0/UDP {back};branch=z9hG4bK-two-sided-kept\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:caller@{back}>;tag=kept\r\n\
         To: <sip:callee@{bob}>\r\n\
         Call-ID: {call_id}\r\n\
         CSeq: 1 INVITE\r\n\
         Contact: <sip:back@{back}>\r\n\
         Content-Type: application/sdp\r\n\
         Content-Length: {}\r\n\r\n{SYSTEM_SDP}",
        SYSTEM_SDP.len()
    )
    .into_bytes()
}

/// The ACK of the 2xx `answer` to [`relayed_invite`], sent from `back`.
fn ack_of_relayed(back: SocketAddr, answer: &SipResponse) -> Vec<u8> {
    let target = answer.contacts().as_slice().first().expect("a Contact").uri().to_string();
    format!(
        "ACK {target} SIP/2.0\r\n\
         Via: SIP/2.0/UDP {back};branch=z9hG4bK-two-sided-kept-ack\r\n\
         Max-Forwards: 70\r\n\
         From: {from}\r\n\
         To: {to}\r\n\
         Call-ID: {call_id}\r\n\
         CSeq: 1 ACK\r\n\
         Content-Length: 0\r\n\r\n",
        from = answer.from(),
        to = answer.to(),
        call_id = answer.call_id(),
    )
    .into_bytes()
}

/// Behind a system that keeps the caller's Call-ID on the called leg, the
/// INVITE reaching the called endpoint, and its retransmission, ride the
/// called leg its claim opens there, never the caller's leg carrying that
/// Call-ID on its own endpoint.
#[tokio::test(start_paused = true)]
async fn a_called_invite_keeping_the_callers_call_id_rides_the_called_leg() {
    let h = Harness::new("pivot-two-sided-kept");
    let alice = h.agent("alice", "127.0.0.1:5167").await;
    let bob = h.agent("bob", "127.0.0.1:5177").await;
    let front = h.agent("front", "127.0.0.1:5188").await;
    let back = h.agent("back", "127.0.0.1:5187").await;
    let mut document =
        document(front.addr(), hang_up_b_then_a("s6", 0), serde_json::json!([]), 60_000);
    for node in &mut document.flow {
        let FlowNode::Message(step) = node else { continue };
        match step.id.as_str() {
            "s4" => step.retransmits = Some(1),
            "s5" => step.delay.ms = ANSWERED_AFTER_MS,
            _ => {}
        }
    }
    let sut = ScriptedSystem::default();
    let system = async {
        let mut invite = front.receive("INVITE").await;
        let call_id = invite.request().call_id().to_string();
        invite.respond(200, "OK").with_sdp(SYSTEM_SDP).await;
        front.receive("ACK").await;
        let relayed = relayed_invite(back.addr(), bob.addr(), &call_id);
        back.try_send_datagram(&relayed, bob.addr()).await.expect("the INVITE leaves");
        tokio::time::sleep(Duration::from_millis(T1_MS)).await;
        back.try_send_datagram(&relayed, bob.addr()).await.expect("the INVITE again");
        let answer = loop {
            let answer = answered(&back).await;
            if answer.status() >= 200 {
                break answer;
            }
        };
        assert_eq!((answer.status(), answer.call_id().to_string()), (200, call_id));
        back.try_send_datagram(&ack_of_relayed(back.addr(), &answer), bob.addr())
            .await
            .expect("the ACK leaves");
        loop {
            match back.recv_any().await.expect("back takes the BYE") {
                Inbound::Request(mut bye) => {
                    assert_eq!(bye.request().method(), "BYE");
                    bye.respond(200, "OK").await;
                    break;
                }
                Inbound::Response(again) => assert_eq!(again.status(), 200),
            }
        }
        front.receive("BYE").await.respond(200, "OK").await;
        sut.done.store(true, Ordering::SeqCst);
    };
    let (outcome, ()) = tokio::join!(
        run(document, (&alice, &bob), (front.addr(), back.addr()), &sut, "two-sided-kept"),
        system
    );

    assert_eq!(outcome.verdict.status, VerdictStatus::Ok, "{:#?}", outcome.verdict.failures);
    let dir = std::env::temp_dir().join("pivot-runs").join("two-sided-kept");
    let inbound_invites = |leg: &str| -> Vec<serde_json::Value> {
        recorded_lines(&dir, leg)
            .into_iter()
            .filter(|line| line["dir"] == "in" && recorded_wire(line).starts_with(b"INVITE "))
            .collect()
    };
    let called = inbound_invites("B");
    assert_eq!(called.len(), 2, "{called:#?}");
    let note = called[1]["note"].as_str().unwrap_or_default();
    assert!(note.starts_with("absorbed"), "the second is absorbed: {note}");
    assert!(inbound_invites("A").is_empty(), "the caller's leg took an INVITE");
    let _ = h.finish().await;
}

#[tokio::test(start_paused = true)]
async fn the_closes_answer_to_a_via_naming_no_reachable_sent_by_reaches_the_called_side() {
    let h = Harness::new("pivot-two-sided-close");
    let alice = h.agent("alice", "127.0.0.1:5166").await;
    let bob = h.agent("bob", "127.0.0.1:5176").await;
    let front = h.agent("front", "127.0.0.1:5190").await;
    let back = h.agent("back", "127.0.0.1:5189").await;
    let never =
        vec![serde_json::json!({ "id": "s7", "leg": "A", "op": "expect", "check": "record",
      "in_dialog": true, "delay": delay("step:s6", 0), "msg": { "method": "INFO" } })];
    let document = document(front.addr(), never, serde_json::json!([]), 2_000);
    let sut = ScriptedSystem::default();
    let system = async {
        let dialog = set_up(&front, &back, &bob).await;
        front.receive("BYE").await.respond(200, "OK").await;
        back.try_send_datagram(&by_hand("BYE", &dialog, &dialog.local), bob.addr())
            .await
            .expect("the BYE leaves");
        let answer = answered(&back).await;
        assert_eq!((answer.status(), answer.cseq().method().as_str()), (200, "BYE"));
        sut.done.store(true, Ordering::SeqCst);
    };
    let (outcome, ()) = tokio::join!(
        run(document, (&alice, &bob), (front.addr(), back.addr()), &sut, "two-sided-close"),
        system
    );

    assert_eq!(outcome.verdict.status, VerdictStatus::Failed, "{:#?}", outcome.verdict.failures);
    let _ = h.finish().await;
}
