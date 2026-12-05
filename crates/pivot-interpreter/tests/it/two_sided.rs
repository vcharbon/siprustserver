//! A system taking SIP from each side of a call at an address of its own: the
//! caller's leg sends its requests to the lane's route target, and a leg the
//! lane routes elsewhere (`Lane::leg_route_targets`) sends its own, a
//! re-INVITE and a BYE, to that address (RFC 3261 §12.2.1.1: an in-dialog
//! request goes to the remote target the system stated on that leg).
//!
//! The system side is two scripted agents, `front` where the caller dials and
//! `back` where the called party is dialled from, each its own dialog's peer
//! and each stating its own address as its Contact. A request reaching the
//! other agent fails that agent's `receive`.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::Ordering;

use pivot_interpreter::{
    Booking, ClockMode, IdentityBindings, Lane, Outcome, RunConfig, VerdictStatus,
};
use pivot_schema::PivotV3;
use scenario_harness::{Agent, Harness};

use crate::foreign_dialog::{Composer, ScriptedSystem};

const SYSTEM_SDP: &str = "v=0\r\no=sys 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\n";

/// A call from leg `A` (actor `uac1`) to leg `B` (actor `uas1`): answered,
/// then each leg re-INVITEs its dialog, then `B` hangs up its dialog and `A`
/// its own.
fn document(front: SocketAddr) -> PivotV3 {
    let delay = |from: &str| serde_json::json!({ "compressible": false, "from": from, "ms": 0, "timer_linked": false });
    let body = |file: &str| serde_json::json!({ "ref": format!("resources/{file}"), "rewrite": ["c=addr", "m=port"] });
    let doc = serde_json::json!({
        "pivot_version": 3,
        "actors": [
            { "endpoint": "ep-caller", "id": "uac1", "identity": "caller", "kind": "uac" },
            { "claim": { "by": "arrival-order" }, "endpoint": "ep-callee", "id": "uas1", "kind": "uas" }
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
        "timing": { "expect_budget_ms": 60000, "settle_budget_ms": 10000 },
        "flow": [
            { "id": "s1", "leg": "A", "op": "send", "delay": delay("trigger"),
              "msg": { "method": "INVITE", "body": body("uac1_offer.sdp"),
                       "ruri": { "frozen": format!("sip:callee@{front}") },
                       "from": { "form": "private", "pos": "caller" },
                       "to": { "frozen": "sip:callee@pivot.invalid" } } },
            { "id": "s2", "leg": "A", "op": "expect", "check": "record", "delay": delay("step:s1"),
              "msg": { "cseq-method": "INVITE", "reason": "OK", "status": 200 } },
            { "id": "s3", "leg": "A", "op": "send", "auto": true, "confirms_dialog": true,
              "in_dialog": true, "delay": delay("step:s2"), "msg": { "cseq": 1, "method": "ACK" } },
            { "id": "s4", "leg": "B", "op": "expect", "check": "record", "delay": delay("step:s3"),
              "msg": { "method": "INVITE" } },
            { "id": "s5", "leg": "B", "op": "send", "delay": delay("step:s4"),
              "msg": { "body": body("uas1_answer.sdp"), "cseq-method": "INVITE", "reason": "OK", "status": 200 } },
            { "id": "s6", "leg": "B", "op": "expect", "check": "record", "auto": true, "confirms_dialog": true,
              "in_dialog": true, "delay": delay("step:s5"), "msg": { "cseq": 1, "method": "ACK" } },
            { "id": "s7", "leg": "A", "op": "send", "in_dialog": true, "delay": delay("step:s6"),
              "msg": { "method": "INVITE", "body": body("uac1_reoffer.sdp") } },
            { "id": "s8", "leg": "A", "op": "expect", "check": "record", "in_dialog": true, "delay": delay("step:s7"),
              "msg": { "cseq-method": "INVITE", "reason": "OK", "status": 200 } },
            { "id": "s9", "leg": "A", "op": "send", "auto": true, "in_dialog": true,
              "delay": delay("step:s8"), "msg": { "cseq": 2, "method": "ACK" } },
            { "id": "s10", "leg": "B", "op": "send", "in_dialog": true, "delay": delay("step:s9"),
              "msg": { "method": "INVITE", "body": body("uas1_reoffer.sdp") } },
            { "id": "s11", "leg": "B", "op": "expect", "check": "record", "in_dialog": true, "delay": delay("step:s10"),
              "msg": { "cseq-method": "INVITE", "reason": "OK", "status": 200 } },
            { "id": "s12", "leg": "B", "op": "send", "auto": true, "in_dialog": true,
              "delay": delay("step:s11"), "msg": { "cseq": 1, "method": "ACK" } },
            { "id": "s13", "leg": "B", "op": "send", "in_dialog": true, "delay": delay("step:s12"),
              "msg": { "method": "BYE" } },
            { "id": "s14", "leg": "B", "op": "expect", "check": "record", "in_dialog": true, "delay": delay("step:s13"),
              "msg": { "cseq-method": "BYE", "reason": "OK", "status": 200 } },
            { "id": "s15", "leg": "A", "op": "send", "in_dialog": true, "delay": delay("step:s14"),
              "msg": { "method": "BYE" } },
            { "id": "s16", "leg": "A", "op": "expect", "check": "record", "in_dialog": true, "delay": delay("step:s15"),
              "msg": { "cseq-method": "BYE", "reason": "OK", "status": 200 } }
        ]
    });
    PivotV3::from_json(&doc.to_string()).expect("the document parses")
}

/// Run the call with `alice` and `bob` playing its two actors against a
/// system taking the caller's SIP at `front` and the called leg `B`'s at
/// `back`.
async fn run(
    (alice, bob): (&Agent, &Agent),
    (front, back): (SocketAddr, SocketAddr),
    system: &ScriptedSystem,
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
        reader: std::sync::Arc::new(sip_message::CustomParser::built()),
    };
    let dir = std::env::temp_dir().join("pivot-runs").join("two-sided");
    pivot_interpreter::replay(document(front), config, lane, system, &dir)
        .await
        .expect("the run replays and leaves its bundle")
}

#[tokio::test(start_paused = true)]
async fn a_called_legs_requests_reach_the_called_side_and_a_caller_legs_the_caller_side() {
    let h = Harness::new("pivot-two-sided");
    let alice = h.agent("alice", "127.0.0.1:5163").await;
    let bob = h.agent("bob", "127.0.0.1:5173").await;
    let front = h.agent("front", "127.0.0.1:5196").await;
    let back = h.agent("back", "127.0.0.1:5195").await;
    let sut = ScriptedSystem::default();
    let system = async {
        let mut invite = front.receive("INVITE").await;
        invite.respond(200, "OK").with_sdp(SYSTEM_SDP).await;
        front.receive("ACK").await;
        let mut call = back.invite(&bob).with_sdp(SYSTEM_SDP).send().await;
        call.expect(200).await;
        call.ack().await;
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
    let (outcome, ()) =
        tokio::join!(run((&alice, &bob), (front.addr(), back.addr()), &sut), system);

    assert_eq!(outcome.verdict.status, VerdictStatus::Ok, "{:#?}", outcome.verdict.failures);
    let _ = h.finish().await;
}
