//! The headers a lane adds to the INVITE that opens a call, on a raw INVITE
//! that is not the caller's first (`PCAP2TEST_PIVOT_V3.md` §4.3, §11).
//!
//! The system side is a scripted agent.

use serde_json::json;
use sip_message::sniff;

use super::as_sent_bench::{assert_ok, raw, sent, step, to_callee, Bench};

/// The `cseq`-th INVITE of leg `leg`, sent by the step `step` to the
/// `(Request-URI, To)` of `callee`, `rows` its further rows.
fn invite(leg: &str, step: &str, cseq: u32, callee: (&str, &str), rows: &str) -> Vec<u8> {
    let (uri, to) = callee;
    format!(
        "INVITE {uri} SIP/2.0\r\n\
         Via: SIP/2.0/UDP ${{leg:{leg}.local-hostport}};branch=${{step:{step}.via-branch}}\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:caller@pivot.invalid>;tag=${{leg:{leg}.local-tag}}\r\n\
         To: {to}\r\n\
         Call-ID: ${{leg:{leg}.call-id}}\r\n\
         CSeq: {cseq} INVITE\r\n\
         Contact: <sip:caller@${{leg:{leg}.local-hostport}}>\r\n\
         {rows}${{step:{step}.lane-headers}}Content-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

/// A challenged caller's second INVITE opens the call as its first did, and
/// carries the headers of the call and the run's; the re-INVITE of the dialog
/// it opened, and the INVITE of a leg that calls for no call, carry the run's
/// alone.
#[tokio::test(start_paused = true)]
async fn the_invite_sent_again_after_a_challenge_carries_the_headers_of_its_call() {
    let mut bench = Bench::new("lane-headers-again").await;
    bench.config =
        bench.config.clone().with_call_header("c1", "X-Route", "bob").with_header("X-Run", "7");
    let credentials = "Authorization: Digest username=\"caller\", realm=\"sip\", nonce=\"n1\", \
                       uri=\"sip:callee@pivot.invalid\", \
                       response=\"6629fae49393a05397450978507c4ef1\"\r\n";
    let callee = ("sip:callee@127.0.0.1:5193", "<sip:callee@pivot.invalid>");
    let answered = ("${leg:A.remote-target}", "${step:s5.header.To}");
    bench.resource("again.sip", &invite("A", "s4", 2, callee, credentials));
    bench.resource("within.sip", &invite("A", "s7", 3, answered, ""));
    bench.resource("beside.sip", &invite("B", "s10", 1, callee, ""));
    let system = async {
        let mut first = bench.sys.receive("INVITE").await;
        first
            .respond(401, "Unauthorized")
            .with_header("WWW-Authenticate", "Digest realm=\"sip\", nonce=\"n1\"")
            .await;
        first.expect_ack().await;
        bench.sys.receive("INVITE").await.respond(200, "OK").await;
        bench.sys.receive("ACK").await;
        bench.sys.receive("INVITE").await.respond(200, "OK").await;
        bench.sys.receive("ACK").await;
        let mut beside = bench.sys.receive("INVITE").await;
        beside.respond(486, "Busy Here").await;
        beside.expect_ack().await;
        bench.sys.receive("BYE").await.respond(200, "OK").await;
    };
    let status = |status: u16, of: &str| json!({ "status": status, "cseq-method": of });
    let bare = |method: &str| json!({ "method": method });
    let mut flow = vec![
        step("s1", "A", "send", ("trigger", 0), to_callee("INVITE", &bench.sys)),
        step("s2", "A", "expect", ("step:s1", 0), status(401, "INVITE")),
        step("s3", "A", "send", ("step:s2", 0), bare("ACK")),
        step("s4", "A", "send", ("step:s3", 0), bare("INVITE")),
        step("s5", "A", "expect", ("step:s4", 0), status(200, "INVITE")),
        step("s6", "A", "send", ("step:s5", 0), bare("ACK")),
        step("s7", "A", "send", ("step:s6", 0), bare("INVITE")),
        step("s8", "A", "expect", ("step:s7", 0), status(200, "INVITE")),
        step("s9", "A", "send", ("step:s8", 0), bare("ACK")),
        step("s10", "B", "send", ("step:s9", 0), bare("INVITE")),
        step("s11", "B", "expect", ("step:s10", 0), status(486, "INVITE")),
        step("s12", "B", "send", ("step:s11", 0), bare("ACK")),
        step("s13", "A", "send", ("step:s12", 0), bare("BYE")),
        step("s14", "A", "expect", ("step:s13", 0), status(200, "BYE")),
    ];
    for at in [5, 6, 7, 8, 12, 13] {
        flow[at]["in_dialog"] = json!(true);
    }
    flow[5]["confirms_dialog"] = json!(true);
    let call =
        json!({ "id": "c1", "caller_leg": "A", "attempts": [], "refused": { "step": "s2" } });
    let stated = [raw("s4", "again.sip"), raw("s7", "within.sip"), raw("s10", "beside.sip")];
    let extra = json!({ "calls": [call], "deviations": stated });
    let (outcome, ()) = tokio::join!(bench.run(&["A", "B"], flow, extra), system);
    assert_ok(&outcome);
    let added = |leg: &str, step: &str| {
        let wire = sent(&outcome, leg, step);
        ["X-Route", "X-Run"].map(|name| sniff::header_value(wire.wire(), name))
    };
    let (route, run) = (Some("bob".to_string()), Some("7".to_string()));
    assert_eq!(added("A", "s1"), [route.clone(), run.clone()]);
    assert_eq!(added("A", "s4"), [route, run.clone()]);
    assert_eq!(added("A", "s7"), [None, run.clone()]);
    assert_eq!(added("B", "s10"), [None, run]);
    bench.h.finish().await;
}
