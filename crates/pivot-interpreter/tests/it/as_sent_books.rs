//! What a message stated as it is sent leaves alone (`PCAP2TEST_PIVOT_V3.md`
//! §8.1, §11): the exchange of every other message, the dialog and the INVITE
//! its leg already has, and the values a later one reads.
//!
//! The system side is a scripted agent. Each breach is the scripted party's
//! that the test names, and its stated purpose.

use pivot_interpreter::{Failure, Outcome};
use serde_json::{json, Value};
use sip_message::{sniff, Method, SipRequest};

use super::as_sent_bench::{assert_ok, raw, sent, step, to_callee, Bench};

fn status(status: u16, of: &str) -> Value {
    json!({ "status": status, "cseq-method": of })
}

/// The response `status` to `request`, under the Call-ID `call_id`.
fn answered_under(request: &SipRequest, status: &str, call_id: &str) -> Vec<u8> {
    let row = |name: &str| sniff::header_value(request.image(), name).unwrap_or_default();
    format!(
        "SIP/2.0 {status}\r\nVia: {}\r\nFrom: {}\r\nTo: {};tag=sys\r\nCall-ID: {call_id}\r\n\
         CSeq: {}\r\nContent-Length: 0\r\n\r\n",
        row("Via"),
        row("From"),
        row("To"),
        row("CSeq")
    )
    .into_bytes()
}

/// An answer is its request's by the branch and the Call-ID both, the request
/// a stated one or an ordinary one of the same run.
#[tokio::test(start_paused = true)]
async fn an_answer_under_another_call_id_is_no_answer() {
    for wrong in [1, 2] {
        let bench = Bench::new(&format!("wrong-call-id-{wrong}")).await;
        let system = async {
            for nth in 1..=wrong {
                let mut options = bench.sys.receive("OPTIONS").await;
                if nth == wrong {
                    let answer = answered_under(options.request(), "200 OK", "other@pivot.invalid");
                    let to = bench.alice.addr();
                    bench.sys.try_send_datagram(&answer, to).await.expect("sent");
                } else {
                    options.respond(200, "OK").await;
                }
            }
        };
        let flow = vec![
            step("s1", "A", "send", ("trigger", 0), to_callee("OPTIONS", &bench.sys)),
            step("s2", "A", "expect", ("step:s1", 0), status(200, "OPTIONS")),
            step("s3", "A", "send", ("step:s1", 100), to_callee("OPTIONS", &bench.sys)),
            step("s4", "A", "expect", ("step:s3", 0), status(200, "OPTIONS")),
        ];
        let stated = json!([{ "id": "d1", "kind": "stated-lines", "step": "s1",
                              "lines": [{ "name": "Max-Forwards", "value": "69" }] }]);
        let run = bench.run(&["A"], flow, json!({ "deviations": stated }));
        let (outcome, ()) = tokio::join!(run, system);
        let refused = |f: &Failure| {
            matches!(f, Failure::UnexpectedDatagram { detail: Some(detail), .. }
                if detail.contains("other@pivot.invalid"))
        };
        assert!(
            outcome.verdict.failures.iter().any(refused),
            "answer {wrong}: {:#?}",
            outcome.verdict.failures
        );
        bench.h.finish().await;
    }
}

/// A request with no Call-ID to echo takes its answer by the branch alone,
/// under whatever Call-ID the system gives it.
#[tokio::test(start_paused = true)]
async fn the_answer_to_a_request_with_no_call_id_is_told_by_its_branch() {
    let bench = Bench::new("no-call-id").await;
    let system = async {
        assert!(bench.sys.recv_any().await.is_err(), "no SIP message this side reads");
        let answer = format!(
            "SIP/2.0 400 Missing Call-ID\r\nVia: SIP/2.0/UDP {alice};branch=z9hG4bK-bare\r\n\
             From: <sip:caller@pivot.invalid>;tag=a\r\nTo: <sip:callee@pivot.invalid>;tag=b\r\n\
             Call-ID: given@pivot.invalid\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n",
            alice = bench.alice.addr()
        );
        bench.sys.try_send_datagram(answer.as_bytes(), bench.alice.addr()).await.expect("sent");
    };
    let flow = vec![
        step("s1", "A", "send", ("trigger", 0), to_callee("OPTIONS", &bench.sys)),
        step("s2", "A", "expect", ("step:s1", 0), status(400, "OPTIONS")),
    ];
    let via = "SIP/2.0/UDP ${leg:A.local-hostport};branch=z9hG4bK-bare";
    let stated = json!([{ "id": "d1", "kind": "stated-lines", "step": "s1", "omit": ["Call-ID"],
                          "lines": [{ "name": "Via", "value": via }] }]);
    let run = bench.run(&["A"], flow, json!({ "deviations": stated }));
    let (outcome, ()) = tokio::join!(run, system);
    assert_ok(&outcome);
    bench.h.finish().await;
}

/// A request of leg A inside the dialog of `s2`'s response, numbered as the
/// leg's next.
fn raw_in_dialog(method: &str) -> Vec<u8> {
    format!(
        "{method} sip:callee@${{leg:A.remote-hostport}} SIP/2.0\r\n\
         Via: SIP/2.0/UDP ${{leg:A.local-hostport}};branch=${{step:raw.via-branch}}\r\n\
         Max-Forwards: 70\r\n\
         From: ${{step:s1.header.From}}\r\n\
         To: ${{step:s2.header.To}}\r\n\
         Call-ID: ${{leg:A.call-id}}\r\n\
         CSeq: ${{leg:A.cseq.next}} {method}\r\n\
         Contact: <sip:caller@${{leg:A.local-hostport}}>\r\n\
         Content-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

fn supporting_reliability(bench: &Bench) -> Value {
    let mut invite = to_callee("INVITE", &bench.sys);
    invite["headers"] = json!([{ "name": "Supported", "value": "100rel" }]);
    invite
}

fn in_dialog(mut step: Value) -> Value {
    step["in_dialog"] = json!(true);
    step
}

/// The next CSeq of a leg whose call rings is the early dialog's: past the
/// PRACK the stack sent on it.
#[tokio::test(start_paused = true)]
async fn the_next_cseq_of_a_ringing_leg_is_past_its_prack() {
    let bench = Bench::new("next-early").await;
    bench.resource("info.sip", &raw_in_dialog("INFO"));
    let system = async {
        let mut uas = bench.sys.receive("INVITE").await;
        uas.respond(183, "Session Progress")
            .with_header("Require", "100rel")
            .with_header("RSeq", "1")
            .with_to_tag("t1")
            .await;
        bench.sys.receive("PRACK").await.respond(200, "OK").await;
        let mut info = bench.sys.receive("INFO").await;
        info.respond(200, "OK").await;
        uas.respond(200, "OK").with_to_tag("t1").await;
        bench.sys.receive("ACK").await;
        let mut bye = bench.sys.receive("BYE").await;
        bye.respond(200, "OK").await;
        (info.request().cseq().seq(), bye.request().cseq().seq())
    };
    let mut ack = in_dialog(step("s8", "A", "send", ("step:s7", 0), json!({ "method": "ACK" })));
    ack["confirms_dialog"] = json!(true);
    let flow = vec![
        step("s1", "A", "send", ("trigger", 0), supporting_reliability(&bench)),
        step("s2", "A", "expect", ("step:s1", 0), status(183, "INVITE")),
        step("s3", "A", "send", ("step:s2", 0), json!({ "method": "PRACK" })),
        step("s4", "A", "expect", ("step:s3", 0), status(200, "PRACK")),
        step("raw", "A", "send", ("step:s4", 10), json!({ "method": "INFO" })),
        step("s6", "A", "expect", ("step:raw", 0), status(200, "INFO")),
        step("s7", "A", "expect", ("step:s6", 0), status(200, "INVITE")),
        ack,
        in_dialog(step("s9", "A", "send", ("step:s8", 100), json!({ "method": "BYE" }))),
        in_dialog(step("s10", "A", "expect", ("step:s9", 0), status(200, "BYE"))),
    ];
    let run = bench.run(&["A"], flow, json!({ "deviations": [raw("raw", "info.sip")] }));
    let (outcome, cseqs) = tokio::join!(run, system);
    assert_eq!(cseqs, (3, 4));
    assert_ok(&outcome);
    bench.h.finish().await;
}

/// Why the run refused to send `step` as its deviation states it.
fn refusal(outcome: &Outcome) -> &str {
    let reason = |f: &'_ Failure| matches!(f, Failure::DeviationUnimplemented { .. });
    match outcome.verdict.failures.iter().find(|f| reason(f)) {
        Some(Failure::DeviationUnimplemented { reason, .. }) => reason,
        _ => panic!("nothing refused: {:#?}", outcome.verdict.failures),
    }
}

/// A leg ringing two early dialogs has no one next CSeq: a message reading it
/// is refused before the wire.
#[tokio::test(start_paused = true)]
async fn the_next_cseq_of_a_leg_ringing_two_dialogs_is_refused() {
    let bench = Bench::new("next-forked").await;
    bench.resource("info.sip", &raw_in_dialog("INFO"));
    let system = async {
        let mut uas = bench.sys.receive("INVITE").await;
        uas.respond(180, "Ringing").with_to_tag("t1").await;
        uas.respond(180, "Ringing").with_to_tag("t2").await;
        bench.sys.receive("CANCEL").await.respond(200, "OK").await;
        uas.respond(487, "Request Terminated").with_to_tag("t1").await;
        uas.expect_ack().await;
    };
    let ringing = |id: &str, after: &str, fork: &str| {
        let mut ringing = step(id, "A", "expect", (after, 0), status(180, "INVITE"));
        ringing["early"] = json!(fork);
        ringing
    };
    let flow = vec![
        step("s1", "A", "send", ("trigger", 0), to_callee("INVITE", &bench.sys)),
        ringing("s2", "step:s1", "e1"),
        ringing("s3", "step:s2", "e2"),
        step("raw", "A", "send", ("step:s3", 10), json!({ "method": "INFO" })),
    ];
    let run = bench.run(&["A"], flow, json!({ "deviations": [raw("raw", "info.sip")] }));
    let (outcome, ()) = tokio::join!(run, system);
    assert!(refusal(&outcome).contains("2 early dialogs"), "{}", refusal(&outcome));
    bench.h.finish().await;
}

/// The remote target of a leg no message gave one is refused by name, never
/// written empty.
#[tokio::test(start_paused = true)]
async fn the_remote_target_no_message_gave_is_refused_before_the_wire() {
    let bench = Bench::new("no-target").await;
    bench.resource(
        "bye.sip",
        b"BYE ${leg:A.remote-target} SIP/2.0\r\n\
          Via: SIP/2.0/UDP ${leg:A.local-hostport};branch=${step:s1.via-branch}\r\n\
          Max-Forwards: 70\r\n\
          From: <sip:caller@pivot.invalid>;tag=stray\r\n\
          To: <sip:callee@pivot.invalid>;tag=nobody\r\n\
          Call-ID: stray@pivot.invalid\r\nCSeq: 7 BYE\r\nContent-Length: 0\r\n\r\n",
    );
    let flow = vec![step("s1", "A", "send", ("trigger", 0), json!({ "method": "BYE" }))];
    let extra =
        json!({ "deviations": [raw("s1", "bye.sip")], "postconditions": { "silent_ms": 1000 } });
    let outcome = bench.run(&["A"], flow, extra).await;
    assert!(outcome.recording.is_empty(), "{:#?}", outcome.recording);
    assert!(refusal(&outcome).contains("remote target"), "{}", refusal(&outcome));
    bench.h.finish().await;
}

/// A raw INVITE under a Call-ID, a tag and a CSeq of its own.
const FOREIGN_INVITE: &[u8] = b"INVITE sip:callee@${leg:A.remote-hostport} SIP/2.0\r\n\
    Via: SIP/2.0/UDP ${leg:A.local-hostport};branch=${step:s2.via-branch}\r\n\
    Max-Forwards: 70\r\n\
    From: <sip:caller@pivot.invalid>;tag=other\r\n\
    To: <sip:callee@pivot.invalid>\r\n\
    Call-ID: other@pivot.invalid\r\n\
    CSeq: 70 INVITE\r\n\
    Contact: <sip:caller@${leg:A.local-hostport}>\r\n\
    Content-Length: 0\r\n\r\n";

/// A leg calls, then sends an INVITE of another call: that one is refused and
/// acknowledged, and the leg's own is answered, acknowledged and ended.
#[tokio::test(start_paused = true)]
async fn an_invite_of_another_call_leaves_the_leg_s_own_to_go_on() {
    let bench = Bench::new("two-calls").await;
    bench.resource("invite.sip", FOREIGN_INVITE);
    let system = async {
        let mut own = bench.sys.receive("INVITE").await;
        let mut other = bench.sys.receive("INVITE").await;
        other.respond(486, "Busy Here").await;
        let refused = bench.sys.receive("ACK").await.request().clone();
        own.respond(200, "OK").await;
        let acked = bench.sys.receive("ACK").await.request().clone();
        let mut bye = bench.sys.receive("BYE").await;
        bye.respond(200, "OK").await;
        [refused, acked, bye.request().clone()]
    };
    let mut ack = in_dialog(step("s6", "A", "send", ("step:s5", 0), json!({ "method": "ACK" })));
    ack["confirms_dialog"] = json!(true);
    let flow = vec![
        step("s1", "A", "send", ("trigger", 0), to_callee("INVITE", &bench.sys)),
        step("s2", "A", "send", ("step:s1", 100), json!({ "method": "INVITE" })),
        step("s3", "A", "expect", ("step:s2", 0), status(486, "INVITE")),
        step("s4", "A", "send", ("step:s3", 0), json!({ "method": "ACK" })),
        step("s5", "A", "expect", ("step:s4", 0), status(200, "INVITE")),
        ack,
        in_dialog(step("s7", "A", "send", ("step:s6", 100), json!({ "method": "BYE" }))),
        in_dialog(step("s8", "A", "expect", ("step:s7", 0), status(200, "BYE"))),
    ];
    let run = bench.run(&["A"], flow, json!({ "deviations": [raw("s2", "invite.sip")] }));
    let (outcome, seen) = tokio::join!(run, system);
    assert_ok(&outcome);
    let own = sniff::call_id(sent(&outcome, "A", "s1").wire()).expect("a Call-ID");
    let named = |r: &SipRequest| (r.method().clone(), r.call_id().to_string(), r.cseq().seq());
    assert_eq!(
        seen.each_ref().map(named),
        [
            (Method::Ack, "other@pivot.invalid".to_string(), 70),
            (Method::Ack, own.clone(), 1),
            (Method::Bye, own, 2),
        ]
    );
    bench.h.finish().await;
}

/// The refusals of two INVITEs on one leg are each acknowledged, the leg's own
/// where no step scripts its ACK too (RFC 3261 §17.1.1.3).
#[tokio::test(start_paused = true)]
async fn the_leg_acknowledges_its_own_refusal_behind_another_call_s() {
    let bench = Bench::new("two-refusals").await;
    bench.resource("invite.sip", FOREIGN_INVITE);
    let system = async {
        let mut own = bench.sys.receive("INVITE").await;
        let mut other = bench.sys.receive("INVITE").await;
        other.respond(486, "Busy Here").await;
        let first = bench.sys.receive("ACK").await.request().cseq().seq();
        own.respond(486, "Busy Here").await;
        [first, bench.sys.receive("ACK").await.request().cseq().seq()]
    };
    let flow = vec![
        step("s1", "A", "send", ("trigger", 0), to_callee("INVITE", &bench.sys)),
        step("s2", "A", "send", ("step:s1", 100), json!({ "method": "INVITE" })),
        step("s3", "A", "expect", ("step:s2", 0), status(486, "INVITE")),
        step("s4", "A", "send", ("step:s3", 0), json!({ "method": "ACK" })),
        step("s5", "A", "expect", ("step:s4", 0), status(486, "INVITE")),
    ];
    let run = bench.run(&["A"], flow, json!({ "deviations": [raw("s2", "invite.sip")] }));
    let (outcome, acked) = tokio::join!(run, system);
    assert_eq!(acked, [70, 1]);
    assert_ok(&outcome);
    bench.h.finish().await;
}

/// A stated silence covers the INVITE a deviation stated, not the stack's own
/// of the same leg and the same CSeq number.
#[tokio::test(start_paused = true)]
async fn a_stated_silence_covers_no_ordinary_invite_of_the_same_number() {
    let bench = Bench::new("same-number").await;
    let numbered = String::from_utf8(FOREIGN_INVITE.to_vec()).expect("text");
    bench.resource("invite.sip", numbered.replace("CSeq: 70", "CSeq: 1").as_bytes());
    let flow = vec![
        step("s1", "A", "send", ("trigger", 0), to_callee("INVITE", &bench.sys)),
        step("s2", "A", "send", ("step:s1", 100), json!({ "method": "INVITE" })),
    ];
    let extra = json!({ "deviations": [raw("s2", "invite.sip")],
                        "postconditions": { "silent_ms": 40000 } });
    let outcome = bench.run(&["A"], flow, extra).await;
    assert!(
        matches!(outcome.verdict.failures.as_slice(), [Failure::InviteUnanswered { cseq: 1, .. }]),
        "{:#?}",
        outcome.verdict.failures
    );
    bench.h.finish().await;
}
