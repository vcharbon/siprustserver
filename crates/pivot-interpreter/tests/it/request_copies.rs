//! The copies a party of an authored document sends of a request the system leaves without
//! a final (RFC 3261 §17.1.2.2), which requests go once, and how a run reads what its
//! copies draw.
//!
//! The system side is a scripted agent that takes each copy, none absorbed beneath it.

use std::sync::atomic::Ordering;
use std::time::Duration;

use pivot_interpreter::{Dir, Failure, Outcome, RequestCopies};
use pivot_schema::case::Origin;
use pivot_schema::PivotV3;
use scenario_harness::{Agent, Harness, Inbound, ServerTxn, SIMULATED_TRANSIT_DELAY_MS};
use serde_json::{json, Value};
use sip_net_testkit::SimulatedSignalingNetwork;

use crate::as_sent_bench::{assert_ok, raw, step, to_callee, Bench};
use crate::foreign_dialog::ScriptedSystem;
use crate::two_sided::{document, run, SYSTEM_SDP};

const WHY: &str = "a request is sent again over datagrams alone";

/// Past the first rung of Timer E, before the second.
const LATE_MS: u64 = 600;

/// Past 64·T1.
const PATIENT_MS: u64 = 40_000;

fn in_dialog(mut step: Value) -> Value {
    step["in_dialog"] = json!(true);
    step
}

/// Alice's answered call, then `request` sent in its dialog as the step `asked`.
fn call_then(bench: &Bench, request: Value) -> Vec<Value> {
    let answered = json!({ "status": 200, "cseq-method": "INVITE" });
    let ack = json!({ "cseq": 1, "method": "ACK" });
    let mut ack = in_dialog(step("s3", "A", "send", ("step:s2", 0), ack));
    ack["auto"] = json!(true);
    ack["confirms_dialog"] = json!(true);
    vec![
        step("s1", "A", "send", ("trigger", 0), to_callee("INVITE", &bench.sys)),
        step("s2", "A", "expect", ("step:s1", 0), answered),
        ack,
        in_dialog(step("asked", "A", "send", ("step:s3", 0), request)),
    ]
}

/// Alice's wait, as the step `id` behind `after`, for `status` to her `method`.
fn awaits(id: &str, after: &str, status: u16, method: &str) -> Value {
    let message = json!({ "status": status, "cseq-method": method });
    let mut step = in_dialog(step(id, "A", "expect", (after, 0), message));
    step["within_ms"] = json!(PATIENT_MS);
    step
}

/// Takes the call, each copy of what follows reaching the script.
async fn takes_the_call(sys: &Agent) {
    sys.receive("INVITE").await.respond(200, "OK").await;
    sys.receive("ACK").await;
    sys.drop_to_raw_wire();
}

/// The next request `sys` takes, a `method`.
async fn next(sys: &Agent, method: &str) -> Box<ServerTxn> {
    match sys.recv_any().await.expect("a request") {
        Inbound::Request(request) => {
            assert_eq!(request.request().method(), method);
            request
        }
        Inbound::Response(response) => panic!("took a {}", response.status()),
    }
}

/// Answers `taken` 200 as its next copy, `rung_ms` after the last one taken, is on its way:
/// that copy draws the same 200 (RFC 3261 §17.2.2).
async fn answers_across_a_copy(sys: &Agent, taken: &mut ServerTxn, rung_ms: u64) {
    tokio::time::sleep(Duration::from_millis(rung_ms - SIMULATED_TRANSIT_DELAY_MS)).await;
    taken.respond(200, "OK").await;
    let method = taken.request().method().to_string();
    next(sys, &method).await;
    taken.respond(200, "OK").await;
}

/// What the verdict says of the step `asked`, sent again `copies` times.
fn copied(copies: u32) -> RequestCopies {
    RequestCopies { step: "asked".to_string(), leg: "A".to_string(), copies }
}

/// When alice sent each copy of the step `id`, the first included, in ms from it.
fn sendings(outcome: &Outcome, id: &str) -> Vec<u64> {
    let legs = outcome.recording.legs();
    let of_step = legs["A"].iter().filter(|m| m.dir == Dir::Out && m.step.as_deref() == Some(id));
    let at: Vec<u64> = of_step.map(|m| m.at_us).collect();
    at.iter().map(|us| (us - at[0]) / 1_000).collect()
}

#[tokio::test(start_paused = true)]
async fn a_request_the_system_forgets_is_sent_again_until_its_final() {
    let bench = Bench::over_datagrams("forgotten", WHY).await;
    let mut flow = call_then(&bench, json!({ "method": "BYE" }));
    flow.push(awaits("s5", "step:asked", 200, "BYE"));
    let system = async {
        takes_the_call(&bench.sys).await;
        for _ in 0..3 {
            next(&bench.sys, "BYE").await;
        }
        next(&bench.sys, "BYE").await.respond(200, "OK").await;
    };
    let (outcome, ()) = tokio::join!(bench.run(&["A"], flow, json!({})), system);

    assert_ok(&outcome);
    assert_eq!(sendings(&outcome, "asked"), [0, 500, 1_500, 3_500]);
    let legs = outcome.recording.legs();
    let first = legs["A"].iter().find(|m| m.step.as_deref() == Some("asked")).expect("the BYE");
    let copies = legs["A"].iter().filter(|m| m.repeat_of == Some(first.seq)).count();
    assert_eq!(copies, 3, "each copy names the request it repeats");
    assert_eq!(outcome.verdict.request_copies, [copied(3)], "the verdict says it");
    bench.h.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_request_never_answered_is_sent_until_timer_f_and_no_longer() {
    let bench = Bench::over_datagrams("never-answered", WHY).await;
    let mut flow = call_then(&bench, json!({ "method": "BYE" }));
    flow.push(awaits("s5", "step:asked", 200, "BYE"));
    let (outcome, ()) =
        tokio::join!(bench.run(&["A"], flow, json!({})), takes_the_call(&bench.sys));

    let at = [0, 500, 1_500, 3_500, 7_500, 11_500, 15_500, 19_500, 23_500, 27_500, 31_500];
    assert_eq!(sendings(&outcome, "asked"), at);
    assert_eq!(outcome.verdict.request_copies, [copied(10)]);
    let _ = bench.h.finish_collecting().await;
}

/// A provisional sets Timer E to T2 from its next firing on, and a system that took a copy
/// sends its latest response again (RFC 3261 §17.2.2): neither the provisional nor the final
/// is then an arrival the flow did not script. A request answered in time is no finding.
#[tokio::test(start_paused = true)]
async fn a_provisional_slows_the_copies_and_what_they_draw_again_is_no_finding() {
    let bench = Bench::over_datagrams("provisional", WHY).await;
    let mut flow = call_then(&bench, json!({ "method": "INFO" }));
    flow.push(awaits("s5", "step:asked", 183, "INFO"));
    flow.push(awaits("s6", "step:s5", 200, "INFO"));
    flow.push(in_dialog(step("s7", "A", "send", ("step:s6", 100), json!({ "method": "BYE" }))));
    flow.push(awaits("s8", "step:s7", 200, "BYE"));
    let system = async {
        takes_the_call(&bench.sys).await;
        let mut info = next(&bench.sys, "INFO").await;
        info.respond(183, "Session Progress").await;
        for _ in 0..2 {
            next(&bench.sys, "INFO").await;
            info.respond(183, "Session Progress").await;
        }
        answers_across_a_copy(&bench.sys, &mut info, 4_000).await;
        next(&bench.sys, "BYE").await.respond(200, "OK").await;
    };
    let (outcome, ()) = tokio::join!(bench.run(&["A"], flow, json!({})), system);

    assert_ok(&outcome);
    assert_eq!(sendings(&outcome, "asked"), [0, 500, 4_500, 8_500]);
    assert_eq!(outcome.verdict.request_copies, [copied(3)]);
    bench.h.finish().await;
}

/// A CANCEL is a request of its own (RFC 3261 §9.1): its copies go until its own final.
#[tokio::test(start_paused = true)]
async fn a_cancel_the_system_forgets_is_sent_again() {
    let bench = Bench::over_datagrams("cancel-forgotten", WHY).await;
    let answer = |status: u16, method: &str| json!({ "status": status, "cseq-method": method });
    let ack = json!({ "cseq": 1, "method": "ACK" });
    let mut ack = step("s6", "A", "send", ("step:s5", 0), ack);
    ack["auto"] = json!(true);
    let flow = vec![
        step("s1", "A", "send", ("trigger", 0), to_callee("INVITE", &bench.sys)),
        step("s2", "A", "expect", ("step:s1", 0), answer(180, "INVITE")),
        step("asked", "A", "send", ("step:s2", 0), json!({ "method": "CANCEL" })),
        step("s4", "A", "expect", ("step:asked", 0), answer(200, "CANCEL")),
        step("s5", "A", "expect", ("step:s4", 0), answer(487, "INVITE")),
        ack,
    ];
    let system = async {
        let mut invited = bench.sys.receive("INVITE").await;
        invited.respond(180, "Ringing").await;
        bench.sys.drop_to_raw_wire();
        next(&bench.sys, "CANCEL").await;
        next(&bench.sys, "CANCEL").await.respond(200, "OK").await;
        invited.respond(487, "Request Terminated").await;
    };
    let (outcome, ()) = tokio::join!(bench.run(&["A"], flow, json!({})), system);

    assert_ok(&outcome);
    assert_eq!(sendings(&outcome, "asked"), [0, 500]);
    bench.h.finish().await;
}

/// Alice's BYE, answered by `system`, its flow over at the first `status` and the document
/// stating 5 s of silence from there.
async fn bye_then_silence(name: &str, status: u16, system: impl AsyncFnOnce(&Agent)) -> Outcome {
    let bench = Bench::over_datagrams(name, WHY).await;
    let mut flow = call_then(&bench, json!({ "method": "BYE" }));
    flow.push(awaits("s5", "step:asked", status, "BYE"));
    let system = async {
        takes_the_call(&bench.sys).await;
        system(&bench.sys).await;
    };
    let silent = json!({ "postconditions": { "silent_ms": 5_000 } });
    let (outcome, ()) = tokio::join!(bench.run(&["A"], flow, silent), system);
    let _ = bench.h.finish_collecting().await;
    outcome
}

/// The silence of `outcome` was broken, and nothing else failed.
fn assert_silence_broken(outcome: &Outcome) {
    let failures = &outcome.verdict.failures;
    assert!(matches!(failures[..], [Failure::DatagramAfterFlow { .. }]), "{failures:#?}");
}

#[tokio::test(start_paused = true)]
async fn the_answer_a_copy_draws_breaks_no_silence_and_one_more_does() {
    let drawn = bye_then_silence("drawn-in-the-silence", 200, async |sys| {
        let mut bye = next(sys, "BYE").await;
        answers_across_a_copy(sys, &mut bye, 500).await;
    });
    assert_ok(&drawn.await);
    let one_more = bye_then_silence("one-too-many-in-the-silence", 200, async |sys| {
        let mut bye = next(sys, "BYE").await;
        answers_across_a_copy(sys, &mut bye, 500).await;
        bye.respond(200, "OK").await;
    });
    assert_silence_broken(&one_more.await);
}

/// The system forgets the BYE and answers its copy: the same 200 sent 4 s later answers
/// neither.
#[tokio::test(start_paused = true)]
async fn an_answer_sent_again_long_after_the_last_copy_breaks_the_silence() {
    let outcome = bye_then_silence("repeated-late-in-the-silence", 200, async |sys| {
        next(sys, "BYE").await;
        let mut copy = next(sys, "BYE").await;
        copy.respond(200, "OK").await;
        tokio::time::sleep(Duration::from_secs(4)).await;
        copy.respond(200, "OK").await;
    });
    assert_silence_broken(&outcome.await);
}

/// A provisional sent again 2 s after the last copy, which the system forgot, answers none.
#[tokio::test(start_paused = true)]
async fn a_provisional_sent_again_long_after_the_last_copy_breaks_the_silence() {
    let outcome = bye_then_silence("provisional-late-in-the-silence", 183, async |sys| {
        let mut bye = next(sys, "BYE").await;
        bye.respond(183, "Session Progress").await;
        next(sys, "BYE").await;
        tokio::time::sleep(Duration::from_secs(2)).await;
        bye.respond(183, "Session Progress").await;
    });
    assert_silence_broken(&outcome.await);
}

/// A system that takes a request and its copies late answers each of them at once.
#[tokio::test(start_paused = true)]
async fn the_copies_a_system_takes_late_draw_their_answers_from_its_first() {
    let outcome = bye_then_silence("taken-late-in-the-silence", 183, async |sys| {
        let mut bye = next(sys, "BYE").await;
        for _ in 0..2 {
            next(sys, "BYE").await;
        }
        tokio::time::sleep(Duration::from_millis(1_200)).await;
        for _ in 0..3 {
            bye.respond(183, "Session Progress").await;
        }
    });
    assert_ok(&outcome.await);
}

/// A flow that ends on alice's BYE still sends it again while the system holds the call.
#[tokio::test(start_paused = true)]
async fn a_request_the_flow_ends_on_is_sent_again_in_the_settle() {
    let bench = Bench::over_datagrams("forgotten-at-the-end", WHY).await;
    let flow = call_then(&bench, json!({ "method": "BYE" }));
    let sut = ScriptedSystem::default();
    let system = async {
        takes_the_call(&bench.sys).await;
        next(&bench.sys, "BYE").await;
        next(&bench.sys, "BYE").await.respond(200, "OK").await;
        sut.done.store(true, Ordering::SeqCst);
    };
    let run = bench.run_against(&sut, &["A"], flow, json!({}));
    let (outcome, ()) = tokio::join!(run, system);

    assert_ok(&outcome);
    assert_eq!(sendings(&outcome, "asked"), [0, 500]);
    bench.h.finish().await;
}

#[tokio::test(start_paused = true)]
async fn a_request_whose_answer_no_step_awaits_does_not_hold_the_run() {
    let bench = Bench::over_datagrams("unawaited", WHY).await;
    let flow = call_then(&bench, json!({ "method": "BYE" }));
    let (outcome, ()) =
        tokio::join!(bench.run(&["A"], flow, json!({})), takes_the_call(&bench.sys));

    assert_ok(&outcome);
    assert!(outcome.timing.settled_at_ms.is_some_and(|at| at < 500), "{:?}", outcome.timing);
    let _ = bench.h.finish_collecting().await;
}

#[tokio::test(start_paused = true)]
async fn a_count_the_document_states_is_the_count_sent() {
    for stated in [0, 1] {
        let bench = Bench::over_datagrams(&format!("stated-{stated}"), WHY).await;
        let mut flow = call_then(&bench, json!({ "method": "BYE" }));
        flow[3]["retransmits"] = json!(stated);
        flow.push(awaits("s5", "step:asked", 200, "BYE"));
        let system = async {
            takes_the_call(&bench.sys).await;
            let mut bye = next(&bench.sys, "BYE").await;
            tokio::time::sleep(Duration::from_secs(10)).await;
            bye.respond(200, "OK").await;
        };
        let (outcome, ()) = tokio::join!(bench.run(&["A"], flow, json!({})), system);

        assert_ok(&outcome);
        assert_eq!(sendings(&outcome, "asked").len(), 1 + stated, "{stated} stated");
        bench.h.finish().await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_message_the_document_states_as_it_is_sent_goes_once() {
    let bench = Bench::over_datagrams("stated-once", WHY).await;
    let options = "OPTIONS sip:callee@${leg:A.remote-hostport} SIP/2.0\r\n\
        Via: SIP/2.0/UDP ${leg:A.local-hostport};branch=${step:asked.via-branch}\r\n\
        Max-Forwards: 70\r\n\
        From: <sip:caller@pivot.invalid>;tag=once\r\n\
        To: <sip:callee@pivot.invalid>\r\n\
        Call-ID: once@pivot.invalid\r\n\
        CSeq: 1 OPTIONS\r\n\
        Content-Length: 0\r\n\r\n";
    bench.resource("options", options.as_bytes());
    let flow = vec![
        step("asked", "A", "send", ("trigger", 0), json!({ "method": "OPTIONS" })),
        step(
            "s2",
            "A",
            "expect",
            ("step:asked", 0),
            json!({ "status": 200, "cseq-method": "OPTIONS" }),
        ),
    ];
    let system = async {
        let mut asked = bench.sys.receive("OPTIONS").await;
        tokio::time::sleep(Duration::from_millis(LATE_MS)).await;
        asked.respond(200, "OK").await;
    };
    let stated = json!({ "deviations": [raw("asked", "options")] });
    let (outcome, ()) = tokio::join!(bench.run(&["A"], flow, stated), system);

    assert_ok(&outcome);
    assert_eq!(sendings(&outcome, "asked"), [0]);
    bench.h.finish().await;
}

/// How often alice sends the BYE of a two-sided call that the system answers [`LATE_MS`]
/// late, the document come from `origin`.
async fn byes_answered_late(name: &str, h: Harness, origin: Origin) -> usize {
    let alice = h.agent("alice", "127.0.0.1:5163").await;
    let bob = h.agent("bob", "127.0.0.1:5173").await;
    let front = h.agent("front", "127.0.0.1:5196").await;
    let back = h.agent("back", "127.0.0.1:5195").await;
    let to_bye = json!({ "cseq-method": "BYE", "reason": "OK", "status": 200 });
    let tail = vec![
        in_dialog(step("s7", "B", "expect", ("step:s6", 0), json!({ "method": "BYE" }))),
        in_dialog(step("s8", "B", "send", ("step:s7", 0), to_bye.clone())),
        in_dialog(step("asked", "A", "send", ("step:s8", 0), json!({ "method": "BYE" }))),
        in_dialog(step("s10", "A", "expect", ("step:asked", 0), to_bye)),
    ];
    let mut document: PivotV3 = document(front.addr(), tail, json!([]), PATIENT_MS);
    document.case.origin = origin;
    let sut = ScriptedSystem::default();
    let system = async {
        front.receive("INVITE").await.respond(200, "OK").with_sdp(SYSTEM_SDP).await;
        front.receive("ACK").await;
        let mut call = back.invite(&bob).with_sdp(SYSTEM_SDP).send().await;
        call.expect(200).await;
        call.ack().await.bye().await.expect(200).await;
        let mut bye = front.receive("BYE").await;
        tokio::time::sleep(Duration::from_millis(LATE_MS)).await;
        bye.respond(200, "OK").await;
        sut.done.store(true, Ordering::SeqCst);
    };
    let sides = (front.addr(), back.addr());
    let (outcome, ()) = tokio::join!(run(document, (&alice, &bob), sides, &sut, name), system);
    assert_ok(&outcome);
    h.finish().await;
    sendings(&outcome, "asked").len()
}

/// A captured party sends the copies its capture states and no other, and a connection
/// carries a request once (RFC 3261 §17.1.2.2).
#[tokio::test(start_paused = true)]
async fn a_party_of_an_authored_document_alone_copies_its_request_and_over_datagrams_alone() {
    let datagrams = |name| Harness::over_datagrams(name, SIMULATED_TRANSIT_DELAY_MS, WHY);
    let authored = byes_answered_late("late-a", datagrams("late-a"), Origin::Authored).await;
    let captured = byes_answered_late("late-c", datagrams("late-c"), Origin::Capture).await;
    let net = SimulatedSignalingNetwork::new(SIMULATED_TRANSIT_DELAY_MS);
    let over = Harness::over_connections("late-o", net);
    let connected = byes_answered_late("late-o", over, Origin::Authored).await;
    assert_eq!((authored, captured, connected), (2, 1, 1));
}
