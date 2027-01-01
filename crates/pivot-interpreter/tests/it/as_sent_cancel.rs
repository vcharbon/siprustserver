//! A caller that states a second INVITE of its own call before the first is
//! over (`PCAP2TEST_PIVOT_V3.md` §11), and whose script is then given up: the
//! INVITE that rings is cancelled, once (RFC 3261 §9.1).
//!
//! The system side is a scripted agent.

use std::time::Duration;

use pivot_interpreter::{Dir, Failure};
use pivot_schema::bundle::CloseOwed;
use serde_json::json;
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

/// The first INVITE is challenged (RFC 3261 §22.2) while the second one is on
/// its way. The system ends the second long after it took the CANCEL, which
/// the caller does not send again.
#[tokio::test(start_paused = true)]
async fn the_invite_that_crosses_the_refusal_of_the_first_is_cancelled_once() {
    let bench = Bench::new("cancel-crossing").await;
    bench.resource("again.sip", AGAIN);
    let system = async {
        let mut first = bench.sys.receive("INVITE").await;
        first
            .respond(401, "Unauthorized")
            .with_header("WWW-Authenticate", "Digest realm=\"sip\", nonce=\"n1\"")
            .await;
        let mut again = bench.sys.receive("INVITE").await;
        first.expect_ack().await;
        again.respond(180, "Ringing").with_to_tag("t2").await;
        bench.sys.receive("CANCEL").await.respond(200, "OK").await;
        tokio::time::sleep(Duration::from_secs(5)).await;
        again.respond(487, "Request Terminated").await;
        again.expect_ack().await;
    };
    let status = |status: u16| json!({ "status": status, "cseq-method": "INVITE" });
    let flow = vec![
        step("s1", "A", "send", ("trigger", 0), to_callee("INVITE", &bench.sys)),
        step("raw", "A", "send", ("step:s1", 150), json!({ "method": "INVITE" })),
        step("s2", "A", "expect", ("step:s1", 0), status(401)),
        step("s3", "A", "send", ("step:s2", 0), json!({ "method": "ACK" })),
        step("s4", "A", "expect", ("step:s3", 0), status(180)),
        step("s5", "A", "expect", ("step:s4", 0), status(200)),
    ];
    let extra = json!({
        "deviations": [raw("raw", "again.sip")],
        "timing": { "expect_budget_ms": 1000, "settle_budget_ms": 60000 },
    });
    let (outcome, ()) = tokio::join!(bench.run(&["A"], flow, extra), system);

    let legs = outcome.recording.legs();
    let cancel = |wire: &[u8]| sniff::req_method(wire).as_deref() == Some("CANCEL");
    let sent = legs["A"].iter().filter(|m| m.dir == Dir::Out && cancel(m.wire()));
    let sent: Vec<_> = sent.filter_map(|m| sniff::cseq_number(m.wire())).collect();
    assert_eq!(sent, [2]);
    let closed = &outcome.verdict.abandoned.as_ref().expect("a script given up").closed;
    let acts: Vec<CloseOwed> = closed.iter().map(|act| act.owed).collect();
    assert_eq!(acts, [CloseOwed::Cancel, CloseOwed::Ack]);
    let failures = outcome.verdict.failures.as_slice();
    assert!(
        matches!(failures, [Failure::ExpectTimedOut { step, .. }] if step == "s5"),
        "{failures:#?}"
    );
    bench.h.finish().await;
}
