//! The bounds of reading a non-2xx INVITE final under a fresh caller-side
//! To-tag as the relay of a callee fork's own refusal (RFC 3261 §16.7,
//! §12.3): the refusal explains the tag only while it is the call's last
//! callee transaction, on the same call, for the INVITE the caller sent.
//!
//! The system side is a scripted relay: it dials each callee, forwards what
//! the document's callees send under caller-side tags it chooses, and ends
//! the caller's INVITE under a tag no callee dialog explains.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::Ordering;

use pivot_interpreter::{
    Booking, ClockMode, Failure, IdentityBindings, Lane, Outcome, RunConfig, VerdictStatus,
};
use pivot_schema::bundle::Arrived;
use pivot_schema::PivotV3;
use scenario_harness::{Agent, Harness, WaiverScope, OFFER_SDP};
use serde_json::{json, Value};
use sip_message::generators::{generate_response, GenerateResponseOpts};
use sip_message::SipMessage;

use super::foreign_dialog::{Composer, ScriptedSystem};

fn delay(from: &str, ms: u64) -> Value {
    json!({ "compressible": false, "from": from, "ms": ms, "timer_linked": false })
}

/// A caller's INVITE, dialled at the system's socket.
pub(super) fn invite(id: &str, leg: &str, from: &str, sys: SocketAddr) -> Value {
    json!({ "id": id, "leg": leg, "op": "send", "delay": delay(from, 0),
            "msg": { "method": "INVITE",
                     "body": { "ref": "resources/uac1_offer.sdp", "rewrite": ["c=addr", "m=port"] },
                     "ruri": { "frozen": format!("sip:callee@{sys}") },
                     "from": { "form": "private", "pos": "caller" },
                     "to": { "frozen": "sip:callee@pivot.invalid" } } })
}

/// An `expect` of `method` on `leg`, recorded.
pub(super) fn takes(id: &str, leg: &str, from: &str, method: &str) -> Value {
    json!({ "id": id, "leg": leg, "op": "expect", "check": "record", "delay": delay(from, 0),
            "msg": { "method": method } })
}

/// A response to an INVITE or a CANCEL, sent or expected under `early`.
pub(super) fn answer(
    id: &str,
    leg: &str,
    op: &str,
    from: &str,
    ms: u64,
    status: u16,
    early: Option<&str>,
) -> Value {
    let (cseq_method, reason) = match status {
        180 => ("INVITE", "Ringing"),
        200 => ("CANCEL", "OK"),
        486 => ("INVITE", "Busy Here"),
        _ => ("INVITE", "Request Terminated"),
    };
    let mut step = json!({ "id": id, "leg": leg, "op": op, "delay": delay(from, ms),
        "msg": { "cseq-method": cseq_method, "reason": reason, "status": status } });
    if let Some(early) = early {
        step["early"] = early.into();
    }
    if op == "expect" {
        step["check"] = "record".into();
    }
    step
}

/// The ACK a non-2xx final draws on `leg`, sent by a caller or taken by a callee.
fn ack(id: &str, leg: &str, op: &str, from: &str) -> Value {
    let mut step = json!({ "id": id, "leg": leg, "op": op, "auto": true, "delay": delay(from, 0),
                           "msg": { "cseq": 1, "method": "ACK" } });
    if op == "expect" {
        step["check"] = "record".into();
    }
    step
}

/// The caller CANCELs; it takes the CANCEL's 200 and its INVITE's 487 under
/// `early`, and ACKs the 487.
pub(super) fn caller_cancels(from: &str, ms: u64, early: &str) -> Vec<Value> {
    vec![
        json!({ "id": "s3", "leg": "A", "op": "send", "delay": delay(from, ms),
                "msg": { "method": "CANCEL" } }),
        json!({ "id": "u1", "op": "unordered", "steps": [
            answer("s4", "A", "expect", "step:s3", 0, 200, None),
            answer("s5", "A", "expect", "step:s3", 0, 487, Some(early)),
        ] }),
        ack("s6", "A", "send", "step:s5"),
    ]
}

/// A callee leg the system CANCELs: it takes the CANCEL, answers it, and
/// ends its INVITE `487` under `early`.
pub(super) fn callee_cancelled(leg: &str, from: &str, early: &str) -> Vec<Value> {
    let id = |n: u8| format!("{}{n}", leg.to_lowercase());
    vec![
        takes(&id(7), leg, from, "CANCEL"),
        answer(&id(8), leg, "send", &format!("step:{}", id(7)), 0, 200, None),
        answer(&id(9), leg, "send", &format!("step:{}", id(8)), 0, 487, Some(early)),
        ack(&format!("{}x", leg.to_lowercase()), leg, "expect", &format!("step:{}", id(9))),
    ]
}

/// One attempt of a call: its callee leg, branch and position.
pub(super) type Attempt<'a> = (&'a str, u32, u32);

/// One call: its caller leg and its attempts.
pub(super) type Call<'a> = (&'a str, &'a [Attempt<'a>]);

/// A document of one caller per call and one callee per attempt.
pub(super) fn document(id: &str, calls: &[Call<'_>], flow: Vec<Value>) -> PivotV3 {
    let mut actors = Vec::new();
    let mut endpoints = Vec::new();
    let mut identities =
        vec![json!({ "forms": ["private"], "kind": "external-caller", "name": "caller" })];
    let mut legs = Vec::new();
    let mut call_rows = Vec::new();
    for (n, (caller, attempts)) in calls.iter().enumerate() {
        let actor = format!("uac{}", n + 1);
        actors.push(json!({ "endpoint": format!("ep-{actor}"), "id": actor, "identity": "caller", "kind": "uac" }));
        endpoints.push(json!({ "binding": "dedicated", "id": format!("ep-{actor}"),
                               "observed": format!("127.0.0.1:{}", 5060 + n), "side": "peer" }));
        legs.push(json!({ "actor": actor, "dir": "out", "id": caller }));
        let mut rows = Vec::new();
        for (leg, branch, position) in attempts.iter() {
            let actor = format!("uas-{leg}");
            let identity = format!("called-{leg}");
            actors.push(json!({ "endpoint": format!("ep-{actor}"), "id": actor, "kind": "uas",
                                "claim": { "by": "arrival-order" } }));
            endpoints.push(json!({ "binding": "dedicated", "id": format!("ep-{actor}"),
                                   "observed": format!("127.0.0.1:{}", 5070 + legs.len()), "side": "peer" }));
            identities.push(json!({ "forms": ["e164"], "kind": "site", "name": identity }));
            legs.push(json!({ "actor": actor, "dir": "in", "id": leg }));
            rows.push(json!({ "branch": branch, "callee": { "identity": identity }, "leg": leg, "position": position }));
        }
        call_rows
            .push(json!({ "id": format!("c{}", n + 1), "caller_leg": caller, "attempts": rows }));
    }
    let doc = json!({
        "pivot_version": 3,
        "actors": actors,
        "calls": call_rows,
        "case": { "family": "transparent", "id": id, "lanes": { "upstream-demo": "ok" },
                  "origin": "authored", "title": id, "variant": "repro" },
        "endpoints": endpoints,
        "identities": identities,
        "legs": legs,
        "timing": { "expect_budget_ms": 5000, "settle_budget_ms": 10000 },
        "flow": flow,
    });
    PivotV3::from_json(&doc.to_string()).expect("the document parses")
}

/// Run `document` with `agents` playing its actors (`uac<n>` for the n-th
/// caller, `uas-<leg>` for a callee) against the scripted relay at `sys`.
pub(super) async fn run(
    document: PivotV3,
    agents: &[(&str, &Agent)],
    sys: SocketAddr,
    system: &ScriptedSystem,
    case: &str,
) -> Outcome {
    let base_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let mut identities = IdentityBindings::new().bind("caller", "private", "0009001");
    for (n, (actor, _)) in agents.iter().enumerate() {
        if let Some(leg) = actor.strip_prefix("uas-") {
            identities = identities.bind(format!("called-{leg}"), "e164", format!("55501{n:02}"));
        }
    }
    let config = RunConfig::new("upstream-demo", ClockMode::Virtual, sys.to_string())
        .with_identities(identities);
    let lane = Lane {
        agents: agents.iter().map(|(actor, agent)| (actor.to_string(), (*agent).clone())).collect(),
        route_target: sys,
        media: Booking::new("127.0.0.1", 40000),
        base_dir,
        composer: &Composer,
        events: None,
        injector: None,
        reader: std::sync::Arc::new(sip_message::CustomParser::built()),
    };
    let dir = std::env::temp_dir().join("pivot-runs").join(case);
    pivot_interpreter::replay(document, config, lane, system, &dir)
        .await
        .expect("the run replays and leaves its bundle")
}

/// The harness, with the relay's caller-side tags of its own waived: they
/// are the shape under test.
fn relay_harness(name: &str) -> Harness {
    let h = Harness::new(name);
    h.waive(
        WaiverScope::rule(
            "tag-consistency",
            "the relay forwards a final under a caller-side tag of its own, the shape under test",
        )
        .on_party("sys"),
    );
    h
}

/// The unmatched-datagram failures charged to `step` for a `status` arrival.
fn refused(outcome: &Outcome, step: &str, status: u16) -> Vec<String> {
    outcome
        .verdict
        .failures
        .iter()
        .filter_map(|f| match f {
            Failure::UnmatchedDatagram {
                step: on,
                reason,
                arrived: Arrived::Response { status: s, .. },
                ..
            } if on == step && *s == status => Some(reason.clone()),
            _ => None,
        })
        .collect()
}

/// The callee B refuses `486` on a fork that rang nothing; the system then
/// dials C, which rings under `g1` (relayed as `a1`). The caller CANCELs and
/// the system ends the caller's INVITE `487` under `a9` while C still rings:
/// B's refusal was relayed to nobody and C was dialled after it, so no
/// callee dialog explains `a9`.
#[tokio::test(start_paused = true)]
async fn a_refusal_the_call_rerouted_past_explains_no_later_final() {
    let h = relay_harness("pivot-refusal-rerouted-past");
    let alice = h.agent("alice", "127.0.0.1:6601").await;
    let bob = h.agent("bob", "127.0.0.1:6602").await;
    let carol = h.agent("carol", "127.0.0.1:6603").await;
    let sys_in = h.agent("sys", "127.0.0.1:6604").await;
    let sys_out = h.agent("sys-out", "127.0.0.1:6605").await;
    let mut flow = vec![
        invite("s1", "A", "trigger", sys_in.addr()),
        takes("b1", "B", "step:s1", "INVITE"),
        answer("b2", "B", "send", "step:b1", 10, 486, Some("fb")),
        ack("b3", "B", "expect", "step:b2"),
        takes("c1", "C", "step:b2", "INVITE"),
        answer("c2", "C", "send", "step:c1", 10, 180, Some("g1")),
        answer("s2", "A", "expect", "step:c2", 0, 180, Some("r1")),
    ];
    flow.extend(caller_cancels("step:s2", 20, "r1"));
    flow.extend(callee_cancelled("C", "step:s3", "g1"));
    let document = document("refusal-rerouted-past", &[("A", &[("B", 0, 0), ("C", 0, 1)])], flow);
    let sut = ScriptedSystem::default();
    let system = async {
        let mut caller_side = sys_in.receive("INVITE").await;
        let mut to_b = sys_out.invite(&bob).with_sdp(OFFER_SDP).send().await;
        to_b.expect(486).await;
        let mut to_c = sys_out.invite(&carol).with_sdp(OFFER_SDP).send().await;
        to_c.expect(180).await;
        caller_side.respond(180, "Ringing").with_to_tag("a1").await;
        let mut cancel = sys_in.receive("CANCEL").await;
        cancel.respond(200, "OK").await;
        caller_side.respond(487, "Request Terminated").with_to_tag("a9").await;
        sys_in.receive("ACK").await;
        to_c.cancel().await.expect(200).await;
        to_c.expect(487).await;
        sut.done.store(true, Ordering::SeqCst);
    };
    let agents = [("uac1", &alice), ("uas-B", &bob), ("uas-C", &carol)];
    let run = run(document, &agents, sys_in.addr(), &sut, "refusal-rerouted-past");
    let (outcome, ()) = tokio::join!(run, system);

    let reasons = refused(&outcome, "s5", 487);
    assert!(
        matches!(reasons.as_slice(), [reason] if reason.contains("To-tag \"a9\" arrived")),
        "the caller's 487 under a9 is refused: {:#?}",
        outcome.verdict.failures
    );
    assert_eq!(outcome.verdict.status, VerdictStatus::Failed);
    let _ = h.finish().await;
}

/// The system dials B and C in parallel; C rings under `g1` (relayed as
/// `a1`) and B refuses `486` on a fork that rang nothing while C still
/// rings. The caller CANCELs and the system ends the caller's INVITE `487`
/// under `a9`: B's refusal was not the call's last callee transaction when
/// it was sent, so it explains no fresh tag.
#[tokio::test(start_paused = true)]
async fn a_refusal_while_a_parallel_fork_still_rings_explains_no_fresh_tag() {
    let h = relay_harness("pivot-refusal-parallel-ringing");
    let alice = h.agent("alice", "127.0.0.1:6611").await;
    let bob = h.agent("bob", "127.0.0.1:6612").await;
    let carol = h.agent("carol", "127.0.0.1:6613").await;
    let sys_in = h.agent("sys", "127.0.0.1:6614").await;
    let sys_out = h.agent("sys-out", "127.0.0.1:6615").await;
    let mut flow = vec![
        invite("s1", "A", "trigger", sys_in.addr()),
        takes("b1", "B", "step:s1", "INVITE"),
        takes("c1", "C", "step:s1", "INVITE"),
        answer("c2", "C", "send", "step:c1", 10, 180, Some("g1")),
        answer("s2", "A", "expect", "step:c2", 0, 180, Some("r1")),
        answer("b2", "B", "send", "step:c2", 20, 486, Some("fb")),
        ack("b3", "B", "expect", "step:b2"),
    ];
    flow.extend(caller_cancels("step:b2", 20, "r1"));
    flow.extend(callee_cancelled("C", "step:s3", "g1"));
    let document =
        document("refusal-parallel-ringing", &[("A", &[("B", 0, 0), ("C", 1, 0)])], flow);
    let sut = ScriptedSystem::default();
    let system = async {
        let mut caller_side = sys_in.receive("INVITE").await;
        let mut to_b = sys_out.invite(&bob).with_sdp(OFFER_SDP).send().await;
        let mut to_c = sys_out.invite(&carol).with_sdp(OFFER_SDP).send().await;
        to_c.expect(180).await;
        caller_side.respond(180, "Ringing").with_to_tag("a1").await;
        to_b.expect(486).await;
        let mut cancel = sys_in.receive("CANCEL").await;
        cancel.respond(200, "OK").await;
        caller_side.respond(487, "Request Terminated").with_to_tag("a9").await;
        sys_in.receive("ACK").await;
        to_c.cancel().await.expect(200).await;
        to_c.expect(487).await;
        sut.done.store(true, Ordering::SeqCst);
    };
    let agents = [("uac1", &alice), ("uas-B", &bob), ("uas-C", &carol)];
    let run = run(document, &agents, sys_in.addr(), &sut, "refusal-parallel-ringing");
    let (outcome, ()) = tokio::join!(run, system);

    let reasons = refused(&outcome, "s5", 487);
    assert!(
        matches!(reasons.as_slice(), [reason] if reason.contains("To-tag \"a9\" arrived")),
        "the caller's 487 under a9 is refused: {:#?}",
        outcome.verdict.failures
    );
    assert_eq!(outcome.verdict.status, VerdictStatus::Failed);
    let _ = h.finish().await;
}

/// Two calls. In the second, D rings under `g1` (relayed to C as `x1`) and
/// refuses `486` on it; in the first, B then refuses on a fork that rang
/// nothing, and the system relays it to A under the fresh `a3`, which A
/// takes. The system relays D's refusal to C under the fresh `x9`: the first
/// call's refusal explains no tag of the second's, and D's rode a fork that
/// rang.
#[tokio::test(start_paused = true)]
async fn a_refusal_of_another_call_explains_no_fresh_tag() {
    let h = relay_harness("pivot-refusal-other-call");
    h.waive(
        WaiverScope::rule(
            "tag-consistency",
            "the callee forks, and the branch behind f3 sends only its refusal (RFC 3261 §16.7)",
        )
        .on_party("bob"),
    );
    let alice = h.agent("alice", "127.0.0.1:6621").await;
    let bob = h.agent("bob", "127.0.0.1:6622").await;
    let carl = h.agent("carl", "127.0.0.1:6623").await;
    let dave = h.agent("dave", "127.0.0.1:6624").await;
    let sys_in = h.agent("sys", "127.0.0.1:6625").await;
    let sys_out = h.agent("sys-out", "127.0.0.1:6626").await;
    let flow = vec![
        invite("s1", "A", "trigger", sys_in.addr()),
        takes("b1", "B", "step:s1", "INVITE"),
        answer("b2", "B", "send", "step:b1", 10, 180, Some("f1")),
        answer("s2", "A", "expect", "step:b2", 0, 180, Some("r1")),
        invite("t1", "C", "step:s2", sys_in.addr()),
        takes("d1", "D", "step:t1", "INVITE"),
        answer("d2", "D", "send", "step:d1", 10, 180, Some("g1")),
        answer("t2", "C", "expect", "step:d2", 0, 180, Some("q1")),
        answer("d3", "D", "send", "step:t2", 10, 486, Some("g1")),
        ack("d4", "D", "expect", "step:d3"),
        answer("b3", "B", "send", "step:d3", 10, 486, Some("f3")),
        ack("b4", "B", "expect", "step:b3"),
        answer("s3", "A", "expect", "step:b3", 0, 486, Some("r1")),
        ack("s4", "A", "send", "step:s3"),
        answer("t3", "C", "expect", "step:b3", 0, 486, Some("q1")),
        ack("t4", "C", "send", "step:t3"),
    ];
    let document =
        document("refusal-other-call", &[("A", &[("B", 0, 0)]), ("C", &[("D", 0, 0)])], flow);
    let sut = ScriptedSystem::default();
    let system = async {
        let mut first = sys_in.receive("INVITE").await;
        let mut to_b = sys_out.invite(&bob).with_sdp(OFFER_SDP).send().await;
        to_b.expect(180).await;
        first.respond(180, "Ringing").with_to_tag("a1").await;
        let mut second = sys_in.receive("INVITE").await;
        let mut to_d = sys_out.invite(&dave).with_sdp(OFFER_SDP).send().await;
        to_d.expect(180).await;
        second.respond(180, "Ringing").with_to_tag("x1").await;
        to_d.expect(486).await;
        to_b.expect(486).await;
        first.respond(486, "Busy Here").with_to_tag("a3").await;
        sys_in.receive("ACK").await;
        second.respond(486, "Busy Here").with_to_tag("x9").await;
        sys_in.receive("ACK").await;
        sut.done.store(true, Ordering::SeqCst);
    };
    let agents = [("uac1", &alice), ("uas-B", &bob), ("uac2", &carl), ("uas-D", &dave)];
    let run = run(document, &agents, sys_in.addr(), &sut, "refusal-other-call");
    let (outcome, ()) = tokio::join!(run, system);

    assert!(refused(&outcome, "s3", 486).is_empty(), "{:#?}", outcome.verdict.failures);
    assert!(outcome.verdict.completed_steps.contains(&"s3".to_string()), "{:#?}", outcome.verdict);
    let reasons = refused(&outcome, "t3", 486);
    assert!(
        matches!(reasons.as_slice(), [reason] if reason.contains("To-tag \"x9\" arrived")),
        "the second caller's 486 under x9 is refused: {:#?}",
        outcome.verdict.failures
    );
    let _ = h.finish().await;
}

/// B refuses `486` on a fork that rang nothing, and the system relays it
/// under the fresh `a3` with a CSeq no INVITE of the caller's carries, then
/// again on the caller's INVITE. Only the second answers the caller's
/// transaction (RFC 3261 §17.1.3): the first is refused, the second taken.
#[tokio::test(start_paused = true)]
async fn a_refusal_relayed_on_a_foreign_cseq_answers_no_caller_invite() {
    let h = relay_harness("pivot-refusal-foreign-cseq");
    h.waive(
        WaiverScope::rule(
            "tag-consistency",
            "the callee forks, and the branch behind f3 sends only its refusal (RFC 3261 §16.7)",
        )
        .on_party("bob"),
    );
    for rule in ["response-correlation", "response-cseq-matches-transaction"] {
        h.waive(
            WaiverScope::rule(
                rule,
                "the relay answers a CSeq the caller never sent, the shape under test",
            )
            .on_party("sys"),
        );
    }
    let alice = h.agent("alice", "127.0.0.1:6631").await;
    let bob = h.agent("bob", "127.0.0.1:6632").await;
    let sys_in = h.agent("sys", "127.0.0.1:6633").await;
    let sys_out = h.agent("sys-out", "127.0.0.1:6634").await;
    let flow = vec![
        invite("s1", "A", "trigger", sys_in.addr()),
        takes("b1", "B", "step:s1", "INVITE"),
        answer("b2", "B", "send", "step:b1", 10, 180, Some("f1")),
        answer("s2", "A", "expect", "step:b2", 0, 180, Some("r1")),
        answer("b3", "B", "send", "step:b2", 20, 486, Some("f3")),
        ack("b4", "B", "expect", "step:b3"),
        answer("s3", "A", "expect", "step:b3", 0, 486, Some("r1")),
        ack("s4", "A", "send", "step:s3"),
    ];
    let document = document("refusal-foreign-cseq", &[("A", &[("B", 0, 0)])], flow);
    let sut = ScriptedSystem::default();
    let system = async {
        let mut caller_side = sys_in.receive("INVITE").await;
        let mut to_b = sys_out.invite(&bob).with_sdp(OFFER_SDP).send().await;
        to_b.expect(180).await;
        caller_side.respond(180, "Ringing").with_to_tag("a1").await;
        to_b.expect(486).await;
        let invite = caller_side.request().clone();
        let opts = GenerateResponseOpts { to_tag: Some("a3".into()), ..Default::default() };
        let refusal = generate_response(&invite, 486, "Busy Here", &opts).expect("a 486");
        let wire = String::from_utf8(sip_message::serialize(&SipMessage::Response(refusal)))
            .expect("the 486 is text");
        let cseq = invite.cseq().seq();
        let foreign =
            wire.replace(&format!("CSeq: {cseq} INVITE"), &format!("CSeq: {} INVITE", cseq + 7));
        assert_ne!(foreign, wire, "the relay rewrote the CSeq");
        sys_in.try_send_datagram(foreign.as_bytes(), alice.addr()).await.expect("sent");
        caller_side.respond(486, "Busy Here").with_to_tag("a3").await;
        sys_in.receive("ACK").await;
        sut.done.store(true, Ordering::SeqCst);
    };
    let agents = [("uac1", &alice), ("uas-B", &bob)];
    let run = run(document, &agents, sys_in.addr(), &sut, "refusal-foreign-cseq");
    let (outcome, ()) = tokio::join!(run, system);

    assert_eq!(
        refused(&outcome, "s3", 486).len(),
        1,
        "the 486 on the foreign CSeq is refused: {:#?}",
        outcome.verdict.failures
    );
    assert!(outcome.verdict.completed_steps.contains(&"s3".to_string()), "{:#?}", outcome.verdict);
    let _ = h.finish().await;
}
