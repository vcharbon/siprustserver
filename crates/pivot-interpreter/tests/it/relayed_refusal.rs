//! RFC 3261 §16.7, §13.2.2.3 at the run level: a non-2xx INVITE final
//! forwarded toward the caller under a To-tag of the relay's choosing.
//!
//! The system side is a scripted relay between the document's two legs: it
//! takes the caller's INVITE, dials the callee, and forwards each provisional
//! and the final under a caller-side To-tag it chooses, one per callee fork.
//! The document's caller expects the final under its first observed fork, as
//! a relay that keeps the first tag sends it.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::Ordering;

use pivot_interpreter::{
    Booking, ClockMode, Failure, IdentityBindings, Lane, Outcome, RunConfig, VerdictStatus,
};
use pivot_schema::bundle::Arrived;
use pivot_schema::PivotV3;
use scenario_harness::{Agent, Harness, WaiverScope, OFFER_SDP};

use super::foreign_dialog::{Composer, ScriptedSystem};

/// The caller's leg A (two rings on observed forks `r1`/`r2`, a `486` on
/// `r1`) and the callee's leg B (rings on `f1`/`f2`, the `486` on
/// `refused_on`), one call.
fn relayed_refusal_document(id: &str, sys: SocketAddr, refused_on: &str) -> PivotV3 {
    let delay = |from: &str, ms: u64| serde_json::json!({ "compressible": false, "from": from, "ms": ms, "timer_linked": false });
    let ring = |id: &str, leg: &str, op: &str, early: &str, from: &str, ms: u64| {
        let mut step = serde_json::json!({ "id": id, "leg": leg, "op": op, "early": early,
            "delay": delay(from, ms),
            "msg": { "cseq-method": "INVITE", "reason": "Ringing", "status": 180 } });
        if op == "expect" {
            step["check"] = "record".into();
        }
        step
    };
    let doc = serde_json::json!({
        "pivot_version": 3,
        "actors": [
            { "endpoint": "ep-caller", "id": "uac1", "identity": "caller", "kind": "uac" },
            { "endpoint": "ep-callee", "id": "uas1", "kind": "uas", "claim": { "by": "arrival-order" } }
        ],
        "calls": [{ "id": "c1", "caller_leg": "A", "attempts": [
            { "branch": 0, "callee": { "identity": "called-0-0" }, "leg": "B", "position": 0 }
        ] }],
        "case": { "family": "transparent", "id": id, "lanes": { "upstream-demo": "ok" },
                  "origin": "authored", "title": id, "variant": "repro" },
        "endpoints": [
            { "binding": "dedicated", "id": "ep-caller", "observed": "127.0.0.1:5060", "side": "peer" },
            { "binding": "dedicated", "id": "ep-callee", "observed": "127.0.0.1:5070", "side": "peer" }
        ],
        "identities": [
            { "forms": ["private"], "kind": "external-caller", "name": "caller" },
            { "forms": ["e164"], "kind": "site", "name": "called-0-0" }
        ],
        "legs": [
            { "actor": "uac1", "dir": "out", "id": "A" },
            { "actor": "uas1", "dir": "in", "id": "B" }
        ],
        "timing": { "expect_budget_ms": 5000, "settle_budget_ms": 10000 },
        "flow": [
            { "id": "s1", "leg": "A", "op": "send", "delay": delay("trigger", 0),
              "msg": { "method": "INVITE",
                       "body": { "ref": "resources/uac1_offer.sdp", "rewrite": ["c=addr", "m=port"] },
                       "ruri": { "frozen": format!("sip:callee@{sys}") },
                       "from": { "form": "private", "pos": "caller" },
                       "to": { "frozen": "sip:callee@pivot.invalid" } } },
            { "id": "b1", "leg": "B", "op": "expect", "check": "record", "delay": delay("step:s1", 0),
              "msg": { "method": "INVITE" } },
            ring("b2", "B", "send", "f1", "step:b1", 10),
            ring("s2", "A", "expect", "r1", "step:b2", 0),
            ring("b3", "B", "send", "f2", "step:b2", 20),
            ring("s3", "A", "expect", "r2", "step:b3", 0),
            { "id": "b4", "leg": "B", "op": "send", "early": refused_on, "delay": delay("step:b3", 20),
              "msg": { "cseq-method": "INVITE", "reason": "Busy Here", "status": 486 } },
            { "id": "b5", "leg": "B", "op": "expect", "auto": true, "check": "record",
              "delay": delay("step:b4", 0), "msg": { "cseq": 1, "method": "ACK" } },
            { "id": "s4", "leg": "A", "op": "expect", "check": "record", "early": "r1",
              "delay": delay("step:b4", 0),
              "msg": { "cseq-method": "INVITE", "reason": "Busy Here", "status": 486 } },
            { "id": "s5", "leg": "A", "op": "send", "auto": true, "delay": delay("step:s4", 0),
              "msg": { "cseq": 1, "method": "ACK" } }
        ]
    });
    PivotV3::from_json(&doc.to_string()).expect("the document parses")
}

/// Run `document` with `caller` and `callee` playing its two actors against
/// the scripted relay, whose caller-side socket is `sys`.
async fn run(
    document: PivotV3,
    caller: &Agent,
    callee: &Agent,
    sys: SocketAddr,
    system: &ScriptedSystem,
    case: &str,
) -> Outcome {
    let base_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let config = RunConfig::new("upstream-demo", ClockMode::Virtual, sys.to_string())
        .with_identities(IdentityBindings::new().bind("caller", "private", "0009001").bind(
            "called-0-0",
            "e164",
            "5550100",
        ));
    let lane = Lane {
        agents: BTreeMap::from([
            ("uac1".to_string(), caller.clone()),
            ("uas1".to_string(), callee.clone()),
        ]),
        route_target: sys,
        leg_route_targets: Default::default(),
        media: Booking::new("127.0.0.1", 40000),
        base_dir,
        composer: &Composer,
        events: None,
        injector: None,
        tap: None,
        window: pivot_interpreter::Window::NONE,
        reader: std::sync::Arc::new(sip_message::CustomParser::built()),
    };
    let dir = std::env::temp_dir().join("pivot-runs").join(case);
    pivot_interpreter::replay(document, config, lane, system, &dir)
        .await
        .expect("the run replays and leaves its bundle")
}

/// The relay: each callee provisional forwarded under its own caller-side
/// tag, `a1` then `a2`, and the callee's final under `final_tag`.
async fn relay(sys_in: &Agent, sys_out: &Agent, callee: &Agent, final_tag: &str) {
    let mut caller_side = sys_in.receive("INVITE").await;
    let mut callee_side = sys_out.invite(callee).with_sdp(OFFER_SDP).send().await;
    callee_side.expect(180).await;
    caller_side.respond(180, "Ringing").with_to_tag("a1").await;
    callee_side.expect(180).await;
    caller_side.respond(180, "Ringing").with_to_tag("a2").await;
    callee_side.expect(486).await;
    caller_side.respond(486, "Busy Here").with_to_tag(final_tag).await;
    sys_in.receive("ACK").await;
}

/// The harness, with the relay's final under a tag its provisionals never
/// carried waived: that final is the shape under test.
fn relay_harness(name: &str) -> Harness {
    let h = Harness::new(name);
    h.waive(
        WaiverScope::rule(
            "tag-consistency",
            "the relay forwards the final under a caller-side tag of its own, the shape under test",
        )
        .on_party("sys"),
    );
    h
}

/// The To-tag the caller's ACK of the final rides.
fn ack_tag(outcome: &Outcome) -> Option<String> {
    outcome.recording.legs()["A"]
        .iter()
        .map(|m| String::from_utf8_lossy(m.wire()).into_owned())
        .find(|m| m.starts_with("ACK "))
        .and_then(|m| {
            let to = m.lines().find(|line| line.starts_with("To:"))?.to_string();
            let tag = to.split("tag=").nth(1)?;
            Some(tag.split(';').next().unwrap_or(tag).trim().to_string())
        })
}

/// The unmatched-datagram failures charged to the caller's final expect.
fn final_refused(outcome: &Outcome) -> Vec<&Failure> {
    outcome
        .verdict
        .failures
        .iter()
        .filter(|f| {
            matches!(f, Failure::UnmatchedDatagram { step, arrived: Arrived::Response { status: 486, .. }, .. }
                if step == "s4")
        })
        .collect()
}

/// The callee rejects under `f3`, a fork that rang nothing, and the relay
/// forwards the `486` under `a3`, a caller-side tag no provisional rode: one
/// fresh tag for one fresh fork. The caller's final expect takes it, and the
/// caller ACKs it under `a3` (RFC 3261 §17.1.1.3).
#[tokio::test(start_paused = true)]
async fn a_refusal_relayed_under_the_tag_of_the_callee_s_own_fork_takes_the_final_expect() {
    let h = relay_harness("pivot-relayed-refusal-own-fork");
    h.waive(
        WaiverScope::rule(
            "tag-consistency",
            "the callee forks, and the branch behind f3 sends only its refusal (RFC 3261 §16.7)",
        )
        .on_party("bob"),
    );
    let alice = h.agent("alice", "127.0.0.1:5164").await;
    let bob = h.agent("bob", "127.0.0.1:5072").await;
    let sys_in = h.agent("sys", "127.0.0.1:5197").await;
    let sys_out = h.agent("sys-out", "127.0.0.1:5196").await;
    let document = relayed_refusal_document("relayed-refusal-own-fork", sys_in.addr(), "f3");
    let sut = ScriptedSystem::default();
    let system = async {
        relay(&sys_in, &sys_out, &bob, "a3").await;
        sut.done.store(true, Ordering::SeqCst);
    };
    let run = run(document, &alice, &bob, sys_in.addr(), &sut, "relayed-refusal-own-fork");
    let (outcome, ()) = tokio::join!(run, system);

    assert!(final_refused(&outcome).is_empty(), "{:#?}", outcome.verdict.failures);
    assert!(outcome.verdict.completed_steps.contains(&"s4".to_string()), "{:#?}", outcome.verdict);
    assert_eq!(ack_tag(&outcome).as_deref(), Some("a3"), "the ACK rides the final's tag");
    assert_eq!(outcome.verdict.status, VerdictStatus::Ok, "{:#?}", outcome.verdict.failures);
    let _ = h.finish().await;
}

/// The callee rejects under `f2`, a fork that rang and that the relay mirrored
/// as `a2`, yet the relay forwards the `486` under `a3`. The final ends every
/// early dialog of the INVITE whatever tag it rides (RFC 3261 §13.2.2.3), so
/// the caller's final expect takes it and the caller ACKs it under `a3`.
#[tokio::test(start_paused = true)]
async fn a_refusal_under_a_tag_no_callee_fork_explains_takes_the_final_expect() {
    let h = relay_harness("pivot-relayed-refusal-unexplained");
    let alice = h.agent("alice", "127.0.0.1:5165").await;
    let bob = h.agent("bob", "127.0.0.1:5073").await;
    let sys_in = h.agent("sys", "127.0.0.1:5195").await;
    let sys_out = h.agent("sys-out", "127.0.0.1:5194").await;
    let document = relayed_refusal_document("relayed-refusal-unexplained", sys_in.addr(), "f2");
    let sut = ScriptedSystem::default();
    let system = async {
        relay(&sys_in, &sys_out, &bob, "a3").await;
        sut.done.store(true, Ordering::SeqCst);
    };
    let run = run(document, &alice, &bob, sys_in.addr(), &sut, "relayed-refusal-unexplained");
    let (outcome, ()) = tokio::join!(run, system);

    assert!(final_refused(&outcome).is_empty(), "{:#?}", outcome.verdict.failures);
    assert!(outcome.verdict.completed_steps.contains(&"s4".to_string()), "{:#?}", outcome.verdict);
    assert_eq!(ack_tag(&outcome).as_deref(), Some("a3"), "the ACK rides the final's tag");
    assert_eq!(outcome.verdict.status, VerdictStatus::Ok, "{:#?}", outcome.verdict.failures);
    let _ = h.finish().await;
}
