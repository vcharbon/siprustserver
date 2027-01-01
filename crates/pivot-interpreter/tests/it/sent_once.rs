//! What a reliable transport asks of a sender: a request and a non-2xx final to an INVITE go
//! once (RFC 3261 §17.1.1.2, §17.1.2.2, §17.2.1), a 2xx to an INVITE goes again until its
//! ACK on every transport (§13.3.1.4).

use std::sync::atomic::Ordering;
use std::time::Duration;

use pivot_interpreter::{Failure, Outcome, VerdictStatus};
use scenario_harness::{Harness, SIMULATED_TRANSIT_DELAY_MS};
use serde_json::{json, Value};
use sip_net_testkit::SimulatedSignalingNetwork;

use crate::as_sent_bench::{assert_ok, step, to_callee, Bench};
use crate::foreign_dialog::ScriptedSystem;
use crate::system_by_hand::{lines, Called};
use crate::two_sided::{document, run, SYSTEM_SDP};

/// Longer than two rungs of Timer A and of Timer E.
const SLOW_MS: u64 = 1_600;

fn in_dialog(mut step: Value) -> Value {
    step["in_dialog"] = json!(true);
    step
}

/// A call whose called party answers the INVITE and the BYE it takes [`SLOW_MS`] late, the
/// document stating `declared` copies of each; the system sends each `sendings` times.
async fn answered_late(name: &str, declared: u32, sendings: usize) -> Outcome {
    let net = SimulatedSignalingNetwork::new(SIMULATED_TRANSIT_DELAY_MS);
    let h = Harness::over_connections(name, net);
    let alice = h.agent("alice", "127.0.0.1:5163").await;
    let bob = h.agent("bob", "127.0.0.1:5173").await;
    let front = h.agent("front", "127.0.0.1:5196").await;
    let back = h.agent("back", "127.0.0.1:5195").await;
    let to_bye = json!({ "cseq-method": "BYE", "reason": "OK", "status": 200 });
    let tail = vec![
        in_dialog(step("s7", "B", "expect", ("step:s6", 0), json!({ "method": "BYE" }))),
        in_dialog(step("s8", "B", "send", ("step:s7", SLOW_MS), to_bye.clone())),
        in_dialog(step("s9", "A", "send", ("step:s8", 0), json!({ "method": "BYE" }))),
        in_dialog(step("s10", "A", "expect", ("step:s9", 0), to_bye)),
    ];
    let mut document = document(front.addr(), tail, json!([]), 60_000);
    for node in &mut document.flow {
        let pivot_schema::flow::FlowNode::Message(step) = node else { continue };
        if step.id == "s5" {
            step.delay.ms = SLOW_MS;
        }
        if declared > 0 && ["s4", "s7"].contains(&step.id.as_str()) {
            step.retransmits = Some(declared);
        }
    }
    let sut = ScriptedSystem::default();
    let system = async {
        let mut invited = front.receive("INVITE").await;
        invited.respond(200, "OK").with_sdp(SYSTEM_SDP).await;
        front.receive("ACK").await;
        let mut called = Called::new(&back, &bob);
        for (method, cseq) in [("INVITE", 1), ("BYE", 2)] {
            let request = called.request(method, cseq, method);
            for _ in 0..sendings {
                called.send(&request).await;
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            called.answered().await;
            if method == "INVITE" {
                called.send(&called.request("ACK", 1, "ack")).await;
            }
        }
        front.receive("BYE").await.respond(200, "OK").await;
        sut.done.store(true, Ordering::SeqCst);
    };
    let sides = (front.addr(), back.addr());
    let (outcome, ()) = tokio::join!(run(document, (&alice, &bob), sides, &sut, name), system);
    let _ = h.finish_collecting().await;
    outcome
}

/// The steps whose count is not the one owed, each with what it owed and what came.
fn charged(outcome: &Outcome) -> Vec<(String, u32, u32)> {
    let of = |failure: &Failure| match failure {
        Failure::RetransmitCountMismatch { step, expected, observed, .. } => {
            Some((step.clone(), *expected, *observed))
        }
        _ => None,
    };
    outcome.verdict.failures.iter().filter_map(of).collect()
}

#[tokio::test(start_paused = true)]
async fn a_request_sent_once_over_a_connection_owes_no_copy() {
    for declared in [0, 2] {
        let outcome = answered_late(&format!("sent-once-{declared}"), declared, 1).await;
        assert_ok(&outcome);
    }
}

#[tokio::test(start_paused = true)]
async fn a_copy_of_a_request_over_a_connection_is_charged_to_the_system() {
    for declared in [0, 1] {
        let outcome = answered_late(&format!("sent-twice-{declared}"), declared, 2).await;
        assert_eq!(outcome.verdict.status, VerdictStatus::Failed);
        assert_eq!(charged(&outcome), [("s4".into(), 0, 1), ("s7".into(), 0, 1)]);
    }
}

/// Alice's INVITE, its copies as `invite` states them, taken a final `status` that goes
/// `sendings` times, 500 ms apart, and that she ACKs [`SLOW_MS`] late.
async fn finals(name: &str, invite: Value, status: u16, sendings: usize) -> Outcome {
    let bench = Bench::over_connections(name).await;
    let final_of = json!({ "status": status, "cseq-method": "INVITE" });
    let mut asked = step("s1", "A", "send", ("trigger", 0), to_callee("INVITE", &bench.sys));
    for (field, value) in invite.as_object().expect("fields") {
        asked[field] = value.clone();
    }
    let taken = step("s2", "A", "expect", ("step:s1", 0), final_of);
    let ack = json!({ "cseq": 1, "method": "ACK" });
    let mut ack = step("s3", "A", "send", ("step:s2", SLOW_MS), ack);
    ack["auto"] = json!(true);
    let mut flow = vec![asked, taken, ack];
    if status < 300 {
        flow[2]["confirms_dialog"] = json!(true);
        flow[2]["in_dialog"] = json!(true);
        let ended = json!({ "status": 200, "cseq-method": "BYE" });
        flow.push(in_dialog(step("s4", "A", "send", ("step:s3", 100), json!({ "method": "BYE" }))));
        flow.push(in_dialog(step("s5", "A", "expect", ("step:s4", 0), ended)));
    }
    let system = async {
        let mut invited = bench.sys.receive("INVITE").await;
        for _ in 0..sendings {
            invited.respond(status, "Final").await;
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        bench.sys.receive("ACK").await;
        if status < 300 {
            loop {
                let taken = bench.sys.recv_any().await.expect("the call ends");
                let scenario_harness::Inbound::Request(mut request) = taken else {
                    panic!("no answer is awaited")
                };
                if *request.request().method() == sip_message::Method::Bye {
                    break request.respond(200, "OK").await;
                }
            }
        }
    };
    let (outcome, ()) = tokio::join!(bench.run(&["A"], flow, json!({})), system);
    let _ = bench.h.finish_collecting().await;
    outcome
}

#[tokio::test(start_paused = true)]
async fn a_refusal_sent_once_over_a_connection_owes_no_copy() {
    assert_ok(&finals("refused-once", json!({}), 486, 1).await);
}

#[tokio::test(start_paused = true)]
async fn a_copy_of_a_refusal_over_a_connection_is_charged_to_the_system() {
    let outcome = finals("refused-twice", json!({}), 486, 2).await;
    assert!(charged(&outcome).contains(&("s2".into(), 0, 1)), "{:#?}", outcome.verdict.failures);
}

#[tokio::test(start_paused = true)]
async fn a_2xx_over_a_connection_still_owes_its_copies() {
    let outcome = finals("answered-once", json!({}), 200, 1).await;
    assert_eq!(charged(&outcome).first(), Some(&("s2".into(), 2, 0)));
}

#[tokio::test(start_paused = true)]
async fn the_copies_a_document_states_of_our_request_do_not_go_over_a_connection() {
    for stated in [json!({ "retransmits": 2 }), {
        json!({ "retransmits": 2, "retransmit_intervals_ms": [20, 20] })
    }] {
        let outcome = finals("asked-once", stated, 486, 1).await;
        assert_eq!(lines(&outcome, "A", "INVITE ").len(), 1);
        assert_ok(&outcome);
    }
}

/// A call whose called party a policy has answer OPTIONS, which the system sends it twice,
/// byte for byte: the second within the call, or past its end.
async fn asked_twice(name: &str, h: Harness, in_call: bool) -> Outcome {
    let alice = h.agent("alice", "127.0.0.1:5163").await;
    let bob = h.agent("bob", "127.0.0.1:5173").await;
    let front = h.agent("front", "127.0.0.1:5196").await;
    let back = h.agent("back", "127.0.0.1:5195").await;
    let to_bye = json!({ "cseq-method": "BYE", "reason": "OK", "status": 200 });
    let tail = vec![
        in_dialog(step("s7", "B", "expect", ("step:s6", 0), json!({ "method": "BYE" }))),
        in_dialog(step("s8", "B", "send", ("step:s7", 0), to_bye.clone())),
        in_dialog(step("s9", "A", "send", ("step:s8", 0), json!({ "method": "BYE" }))),
        in_dialog(step("s10", "A", "expect", ("step:s9", 0), to_bye)),
    ];
    let policy = json!([{ "match": { "method": "OPTIONS" }, "respond": { "status": 200 } }]);
    let document = document(front.addr(), tail, policy, 60_000);
    let sut = ScriptedSystem::default();
    let pause = || tokio::time::sleep(Duration::from_millis(500));
    let system = async {
        let mut invited = front.receive("INVITE").await;
        invited.respond(200, "OK").with_sdp(SYSTEM_SDP).await;
        front.receive("ACK").await;
        let mut called = Called::new(&back, &bob);
        called.send(&called.request("INVITE", 1, "invite")).await;
        called.answered().await;
        called.send(&called.request("ACK", 1, "ack")).await;
        pause().await;
        let options = called.request("OPTIONS", 2, "options");
        called.send(&options).await;
        called.answered().await;
        pause().await;
        if in_call {
            called.send(&options).await;
            pause().await;
        }
        called.send(&called.request("BYE", 3, "bye")).await;
        while called.answered().await.cseq().seq() != 3 {}
        front.receive("BYE").await.respond(200, "OK").await;
        pause().await;
        if !in_call {
            called.send(&options).await;
            pause().await;
        }
        sut.done.store(true, Ordering::SeqCst);
    };
    let sides = (front.addr(), back.addr());
    let (outcome, ()) = tokio::join!(run(document, (&alice, &bob), sides, &sut, name), system);
    let _ = h.finish_collecting().await;
    outcome
}

/// A request no step claims, a policy's, is one all the same: its copy on a connection fails
/// the run by name, within the script and past it. Over datagrams it is absorbed.
#[tokio::test(start_paused = true)]
async fn a_copy_no_step_claims_over_a_connection_is_charged_to_the_system_by_name() {
    for (name, in_call) in [("asked-twice", true), ("asked-again-late", false)] {
        let net = SimulatedSignalingNetwork::new(SIMULATED_TRANSIT_DELAY_MS);
        let outcome = asked_twice(name, Harness::over_connections(name, net), in_call).await;
        assert_eq!(lines(&outcome, "B", "OPTIONS ").len(), 2, "{name}");
        let failures = &outcome.verdict.failures;
        assert_eq!(failures.len(), 1, "{name}: {failures:#?}");
        let said = failures[0].to_string();
        assert!(said.starts_with("leg B: ") && said.contains("OPTIONS"), "{name}: {said}");
        assert!(said.contains("sent again over a connection"), "{name}: {said}");
    }
    let why = "a copy of a request is the far end's to send over datagrams";
    let name = "asked-twice-datagrams";
    let h = Harness::over_datagrams(name, SIMULATED_TRANSIT_DELAY_MS, why);
    assert_ok(&asked_twice(name, h, true).await);
}
