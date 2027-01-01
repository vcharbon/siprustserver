//! A caller that states a second INVITE of its own call before the first is
//! over (`PCAP2TEST_PIVOT_V3.md` §11), and whose script is then given up: each
//! INVITE is cancelled once at most (RFC 3261 §9.1).
//!
//! The system side is a scripted agent.

use std::time::Duration;

use pivot_interpreter::{Dir, Failure, Outcome};
use pivot_schema::bundle::CloseOwed;
use scenario_harness::ServerTxn;
use serde_json::{json, Value};
use sip_message::sniff;

use super::as_sent_bench::{raw, step, to_callee, Bench};

/// The second INVITE, sent by the step `raw`: the Call-ID and the tag of the
/// first, the CSeq after it, and no To-tag.
const AGAIN: &[u8] = b"INVITE sip:callee@${leg:A.remote-hostport} SIP/2.0\r\n\
    Via: SIP/2.0/UDP ${leg:A.local-hostport};branch=${step:raw.via-branch}\r\n\
    Max-Forwards: 70\r\n\
    From: ${step:s1.header.From}\r\n\
    To: ${step:s1.header.To}\r\n\
    Call-ID: ${leg:A.call-id}\r\n\
    CSeq: 2 INVITE\r\n\
    Contact: <sip:caller@${leg:A.local-hostport}>\r\n\
    Content-Length: 0\r\n\r\n";

fn status(status: u16) -> Value {
    json!({ "status": status, "cseq-method": "INVITE" })
}

/// A run of `bench`'s caller, whose first INVITE is answered `first`, its steps
/// after that `then`, the last of them the `s9` no 200 comes for.
async fn given_up(bench: &Bench, first: u16, then: Vec<Value>) -> Outcome {
    bench.resource("again.sip", AGAIN);
    let mut flow = vec![
        step("s1", "A", "send", ("trigger", 0), to_callee("INVITE", &bench.sys)),
        step("raw", "A", "send", ("step:s1", 150), json!({ "method": "INVITE" })),
        step("s2", "A", "expect", ("step:s1", 0), status(first)),
    ];
    flow.extend(then);
    let extra = json!({
        "deviations": [raw("raw", "again.sip")],
        "timing": { "expect_budget_ms": 1000, "settle_budget_ms": 60000 },
    });
    bench.run(&["A"], flow, extra).await
}

/// The system ends `invite` on its CANCEL, the 487 long after the 200.
async fn cancelled(bench: &Bench, mut invite: ServerTxn) {
    bench.sys.receive("CANCEL").await.respond(200, "OK").await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    invite.respond(487, "Request Terminated").await;
    invite.expect_ack().await;
}

/// The CSeq of each CANCEL the caller put on the wire, once the run failed on
/// the wait of `s9` alone and closed by as many acts of the kind.
fn cancels(outcome: &Outcome) -> Vec<u32> {
    let failures = outcome.verdict.failures.as_slice();
    assert!(
        matches!(failures, [Failure::ExpectTimedOut { step, .. }] if step == "s9"),
        "{failures:#?}"
    );
    let legs = outcome.recording.legs();
    let cancel = |wire: &[u8]| sniff::req_method(wire).as_deref() == Some("CANCEL");
    let sent = legs["A"].iter().filter(|m| m.dir == Dir::Out && cancel(m.wire()));
    let sent: Vec<u32> = sent.filter_map(|m| sniff::cseq_number(m.wire())).collect();
    let closed = &outcome.verdict.abandoned.as_ref().expect("a script given up").closed;
    assert_eq!(closed.iter().filter(|act| act.owed == CloseOwed::Cancel).count(), sent.len());
    sent
}

/// Both INVITEs ring when the script is given up. The last one is cancelled,
/// once; the system refuses the first itself.
#[tokio::test(start_paused = true)]
async fn the_second_of_two_ringing_invites_is_cancelled_once() {
    let bench = Bench::new("cancel-overlap").await;
    let system = async {
        let mut first = bench.sys.receive("INVITE").await;
        first.respond(180, "Ringing").with_to_tag("t1").await;
        let mut again = bench.sys.receive("INVITE").await;
        again.respond(180, "Ringing").with_to_tag("t2").await;
        cancelled(&bench, again).await;
        first.respond(486, "Busy Here").await;
        first.expect_ack().await;
    };
    let then = vec![
        step("s3", "A", "expect", ("step:raw", 0), status(180)),
        step("s9", "A", "expect", ("step:s3", 0), status(200)),
    ];
    let (outcome, ()) = tokio::join!(given_up(&bench, 180, then), system);
    assert_eq!(cancels(&outcome), [2]);
    bench.h.finish().await;
}

/// The first INVITE is challenged (RFC 3261 §22.2) while the second one is on
/// its way: that one rings, and is the one cancelled.
#[tokio::test(start_paused = true)]
async fn the_invite_that_crosses_the_refusal_of_the_first_is_cancelled_once() {
    let bench = Bench::new("cancel-crossing").await;
    let system = async {
        let mut first = bench.sys.receive("INVITE").await;
        first
            .respond(401, "Unauthorized")
            .with_header("WWW-Authenticate", "Digest realm=\"sip\", nonce=\"n1\"")
            .await;
        let mut again = bench.sys.receive("INVITE").await;
        first.expect_ack().await;
        again.respond(180, "Ringing").with_to_tag("t2").await;
        cancelled(&bench, again).await;
    };
    let then = vec![
        step("s3", "A", "send", ("step:s2", 0), json!({ "method": "ACK" })),
        step("s4", "A", "expect", ("step:s3", 0), status(180)),
        step("s9", "A", "expect", ("step:s4", 0), status(200)),
    ];
    let (outcome, ()) = tokio::join!(given_up(&bench, 401, then), system);
    assert_eq!(cancels(&outcome), [2]);
    bench.h.finish().await;
}
