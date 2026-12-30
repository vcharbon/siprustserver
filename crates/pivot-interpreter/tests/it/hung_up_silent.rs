//! A run told to hang up in the silence its document states after the flow.

use std::time::Duration;

use serde_json::json;
use tokio::time::Instant;

use super::as_sent_bench::{assert_ok, step, to_callee, Bench};

/// The order ends the silence: the leg's BYE and its answer break none, and the
/// run holds to its end no longer.
#[tokio::test(start_paused = true)]
async fn the_answer_to_the_bye_of_a_run_told_to_hang_up_breaks_no_silence() {
    let bench = Bench::new("hung-up-silent").await;
    let mut ack = step("s3", "A", "send", ("step:s2", 0), json!({ "cseq": 1, "method": "ACK" }));
    for field in ["auto", "confirms_dialog", "in_dialog"] {
        ack[field] = json!(true);
    }
    let answered = json!({ "status": 200, "cseq-method": "INVITE" });
    let flow = vec![
        step("s1", "A", "send", ("trigger", 0), to_callee("INVITE", &bench.sys)),
        step("s2", "A", "expect", ("step:s1", 0), answered),
        ack,
    ];
    let system = async {
        bench.sys.receive("INVITE").await.respond(200, "OK").await;
        bench.sys.receive("ACK").await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        bench.hangup.raise();
        bench.sys.receive("BYE").await.respond(200, "OK").await;
    };
    let started = Instant::now();
    let run = bench.run(&["A"], flow, json!({ "postconditions": { "silent_ms": 50000 } }));
    let (outcome, ()) = tokio::join!(run, system);

    assert_ok(&outcome);
    assert_eq!(outcome.hung_up, Some(Vec::new()));
    assert!(started.elapsed() < Duration::from_secs(5), "{:?}", started.elapsed());
    bench.h.finish().await;
}
