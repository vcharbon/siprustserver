//! A 2xx the system repeats across our ACK draws that ACK again (RFC 3261 §13.2.2.4). A
//! system that relays every ACK puts as many on its other leg, and no more. The called party
//! answers before the caller does, as a relay has them.

use std::net::SocketAddr;

use pivot_interpreter::{Failure, Outcome, VerdictStatus};
use pivot_schema::flow::FlowNode;
use pivot_schema::PivotV3;
use scenario_harness::{Harness, SIMULATED_TRANSIT_DELAY_MS};
use serde_json::{json, Value};
use sip_net_testkit::SimulatedSignalingNetwork;

use crate::foreign_dialog::ScriptedSystem;
use crate::system_by_hand::{lines, Called};
use crate::two_sided::{delay, document, run, SYSTEM_SDP};

/// The called side is hung up by the system, the caller's leg by the caller.
fn hung_up() -> Vec<Value> {
    vec![
        json!({ "id": "s7", "leg": "B", "op": "expect", "check": "record", "in_dialog": true,
          "delay": delay("step:s6", 0), "msg": { "method": "BYE" } }),
        json!({ "id": "s8", "leg": "B", "op": "send", "in_dialog": true, "delay": delay("step:s7", 0),
          "msg": { "cseq-method": "BYE", "reason": "OK", "status": 200 } }),
        json!({ "id": "s9", "leg": "A", "op": "send", "in_dialog": true, "delay": delay("step:s8", 0),
          "msg": { "method": "BYE" } }),
        json!({ "id": "s10", "leg": "A", "op": "expect", "check": "record", "in_dialog": true,
          "delay": delay("step:s9", 0), "msg": { "cseq-method": "BYE", "reason": "OK", "status": 200 } }),
    ]
}

/// The call's document, in the order a relay sets it up: the called leg is answered before
/// the caller's, and ACKed after it.
fn relayed_call(front: SocketAddr) -> PivotV3 {
    let mut document = document(front, hung_up(), json!([]), 60_000);
    let set_up = ["s1", "s4", "s5", "s2", "s3", "s6"];
    let place = |node: &FlowNode| match node {
        FlowNode::Message(step) => set_up.iter().position(|id| *id == step.id),
        _ => None,
    };
    document.flow.sort_by_key(|node| place(node).unwrap_or(set_up.len()));
    let mut before: Option<String> = None;
    for node in &mut document.flow {
        let FlowNode::Message(step) = node else { continue };
        if let Some(before) = before.replace(step.id.clone()) {
            step.delay.from = format!("step:{before}").parse().expect("an anchor");
        }
    }
    document
}

/// The system sends the caller's 200 `answers` times at once and puts `relayed` ACKs on the
/// called leg, whose own 200 went once.
async fn relayed(name: &str, h: Harness, answers: usize, relayed: usize) -> Outcome {
    let alice = h.agent("alice", "127.0.0.1:5163").await;
    let bob = h.agent("bob", "127.0.0.1:5173").await;
    let front = h.agent("front", "127.0.0.1:5196").await;
    let back = h.agent("back", "127.0.0.1:5195").await;
    let document = relayed_call(front.addr());
    let sut = ScriptedSystem::default();
    let system = async {
        let mut invited = front.receive("INVITE").await;
        let mut called = Called::new(&back, &bob);
        called.send(&called.request("INVITE", 1, "invite")).await;
        called.answered().await;
        for _ in 0..answers {
            invited.respond(200, "OK").with_sdp(SYSTEM_SDP).await;
        }
        for _ in 0..answers {
            front.receive("ACK").await;
        }
        for _ in 0..relayed {
            called.send(&called.request("ACK", 1, "ack")).await;
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        called.send(&called.request("BYE", 2, "bye")).await;
        called.answered().await;
        front.receive("BYE").await.respond(200, "OK").await;
        sut.done.store(true, std::sync::atomic::Ordering::SeqCst);
    };
    let sides = (front.addr(), back.addr());
    let (outcome, ()) = tokio::join!(run(document, (&alice, &bob), sides, &sut, name), system);
    let _ = h.finish_collecting().await;
    outcome
}

fn over_connections(name: &str) -> Harness {
    Harness::over_connections(name, SimulatedSignalingNetwork::new(SIMULATED_TRANSIT_DELAY_MS))
}

fn over_datagrams(name: &str) -> Harness {
    let why = "a repeat crossing the ACK is relayed on either transport";
    Harness::over_datagrams(name, SIMULATED_TRANSIT_DELAY_MS, why)
}

/// The ACKs of the two legs, where leg A's copies of the 200 crossed its ACK.
fn acks(outcome: &Outcome) -> [usize; 2] {
    ["A", "B"].map(|leg| lines(outcome, leg, "ACK ").len())
}

#[tokio::test(start_paused = true)]
async fn the_ack_a_repeat_drew_is_relayed_and_not_charged() {
    for (name, h) in [
        ("reack-datagrams", over_datagrams("reack-datagrams")),
        ("reack-connections", over_connections("reack-connections")),
    ] {
        let outcome = relayed(name, h, 2, 2).await;
        assert_eq!(acks(&outcome), [2, 2], "{name}");
        let owed_on_b: Vec<_> = outcome.verdict.failures.iter().filter(on_b).collect();
        assert!(owed_on_b.is_empty(), "{name}: {owed_on_b:#?}");
    }
}

/// Whether the failure is of the called leg's ACK.
fn on_b(failure: &&Failure) -> bool {
    matches!(failure, Failure::RetransmitCountMismatch { step, .. } if step == "s6")
}

#[tokio::test(start_paused = true)]
async fn an_ack_more_than_the_repeats_drew_is_charged() {
    for (answers, acks_on_b) in [(1, 2), (2, 3)] {
        let name = format!("reack-more-{answers}");
        let outcome = relayed(&name, over_datagrams(&name), answers, acks_on_b).await;
        assert_eq!(outcome.verdict.status, VerdictStatus::Failed);
        let charged = outcome.verdict.failures.iter().filter(on_b).count();
        assert_eq!(charged, 1, "{:#?}", outcome.verdict.failures);
    }
}
