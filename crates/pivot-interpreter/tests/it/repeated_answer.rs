//! A 2xx the system sends again as one whose ACK never reached it does (RFC 3261
//! §13.3.1.4), and the ACK each copy is owed (§13.2.2.4).

use std::time::Duration;

use pivot_interpreter::{Dir, Failure, Outcome};
use scenario_harness::Inbound;
use serde_json::json;
use sip_message::Method;

use super::as_sent_bench::{step, to_callee, Bench};

/// Alice's call, its BYE well after two copies of its 200, which the document states
/// `declared` of.
async fn answered_thrice(name: &str, declared: u32) -> Outcome {
    let bench = Bench::over_datagrams(name, "the system repeats a 2xx it took the ACK of").await;
    let mut ack = step("s3", "A", "send", ("step:s2", 0), json!({ "cseq": 1, "method": "ACK" }));
    for field in ["auto", "confirms_dialog", "in_dialog"] {
        ack[field] = json!(true);
    }
    let answered = json!({ "status": 200, "cseq-method": "INVITE" });
    let mut answer = step("s2", "A", "expect", ("step:s1", 0), answered);
    if declared > 0 {
        answer["retransmits"] = json!(declared);
    }
    let mut bye = step("s4", "A", "send", ("step:s3", 3000), json!({ "method": "BYE" }));
    bye["in_dialog"] = json!(true);
    let ended = json!({ "status": 200, "cseq-method": "BYE" });
    let mut ended = step("s5", "A", "expect", ("step:s4", 0), ended);
    ended["in_dialog"] = json!(true);
    let invite = step("s1", "A", "send", ("trigger", 0), to_callee("INVITE", &bench.sys));
    let flow = vec![invite, answer, ack, bye, ended];
    let system = async {
        let mut invited = bench.sys.receive("INVITE").await;
        invited.respond(200, "OK").await;
        for t1s in [1, 2] {
            tokio::time::sleep(Duration::from_millis(500 * t1s)).await;
            invited.respond(200, "OK").await;
        }
        loop {
            let taken = bench.sys.recv_any().await.expect("the call ends");
            let Inbound::Request(mut request) = taken else { panic!("no answer is awaited") };
            if *request.request().method() == Method::Bye {
                break request.respond(200, "OK").await;
            }
        }
    };
    let (outcome, ()) = tokio::join!(bench.run(&["A"], flow, json!({})), system);
    bench.h.finish().await;
    outcome
}

/// When leg A took or sent each message whose start line starts with `start`.
fn instants(outcome: &Outcome, dir: Dir, start: &str, method: &str) -> Vec<u64> {
    let legs = outcome.recording.legs();
    let of = |wire: &[u8]| {
        let text = String::from_utf8_lossy(wire).into_owned();
        text.starts_with(start) && text.contains(&format!(" {method}\r\n"))
    };
    legs["A"].iter().filter(|m| m.dir == dir && of(m.wire())).map(|m| m.at_us).collect()
}

/// The document states no copy: each draws the ACK again, the call ends as it states, and the
/// copies fail the run.
#[tokio::test(start_paused = true)]
async fn each_copy_of_a_2xx_the_document_states_none_of_draws_the_ack_again() {
    let outcome = answered_thrice("copies-not-stated", 0).await;

    let taken = instants(&outcome, Dir::In, "SIP/2.0 200", "INVITE");
    assert_eq!(taken.len(), 3, "{taken:?}");
    assert_eq!(instants(&outcome, Dir::Out, "ACK ", "ACK"), taken);
    assert_eq!(outcome.verdict.completed_steps.len(), 5, "{:#?}", outcome.verdict.failures);
    let failures = &outcome.verdict.failures;
    assert!(
        matches!(&failures[..], [Failure::RetransmitCountMismatch { step, .. }] if step == "s2"),
        "{failures:#?}"
    );
}

/// The document states the copies and no ACK of them: the caller it models sends one.
#[tokio::test(start_paused = true)]
async fn copies_of_a_2xx_the_document_states_with_one_ack_draw_no_other() {
    let outcome = answered_thrice("copies-stated", 2).await;

    assert_eq!(instants(&outcome, Dir::In, "SIP/2.0 200", "INVITE").len(), 3);
    assert_eq!(instants(&outcome, Dir::Out, "ACK ", "ACK").len(), 1);
}
