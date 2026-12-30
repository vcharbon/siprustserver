//! What one leg holds beside an INVITE a deviation stated
//! (`PCAP2TEST_PIVOT_V3.md` §11): each refusal is acknowledged, the ACK of a
//! refusal the leg sent is still its own, and its own INVITE is awaited
//! whatever becomes of the other.
//!
//! The system side is a scripted agent.

use pivot_interpreter::{Dir, Failure, Outcome};
use scenario_harness::WaiverScope;
use serde_json::{json, Value};
use sip_message::sniff;

use super::as_sent_bench::{assert_ok, raw, sent, step, to_callee, Bench};

const OTHER: &str = "other@pivot.invalid";

fn status(status: u16, of: &str) -> Value {
    json!({ "status": status, "cseq-method": of })
}

fn in_dialog(mut step: Value) -> Value {
    step["in_dialog"] = json!(true);
    step
}

fn confirming(id: &str, after: &str) -> Value {
    let mut ack = in_dialog(step(id, "A", "send", (after, 0), json!({ "method": "ACK" })));
    ack["confirms_dialog"] = json!(true);
    ack
}

/// An INVITE of leg `leg` under a Call-ID, a tag and a CSeq of its own, sent
/// by the step `raw`.
fn other_invite(leg: &str) -> Vec<u8> {
    format!(
        "INVITE sip:callee@${{leg:{leg}.remote-hostport}} SIP/2.0\r\n\
         Via: SIP/2.0/UDP ${{leg:{leg}.local-hostport}};branch=${{step:raw.via-branch}}\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:caller@pivot.invalid>;tag=other\r\n\
         To: <sip:callee@pivot.invalid>\r\n\
         Call-ID: {OTHER}\r\n\
         CSeq: 70 INVITE\r\n\
         Contact: <sip:caller@${{leg:{leg}.local-hostport}}>\r\n\
         Content-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

/// The Call-ID and CSeq of each ACK leg A sent, in wire order.
fn acked(outcome: &Outcome) -> Vec<(String, u32)> {
    outcome.recording.legs()["A"]
        .iter()
        .filter(|m| m.dir == Dir::Out && sniff::req_method(m.wire()).as_deref() == Some("ACK"))
        .map(|m| {
            let call_id = sniff::call_id(m.wire()).expect("a Call-ID");
            (call_id, sniff::cseq_number(m.wire()).expect("a CSeq"))
        })
        .collect()
}

/// The other call's INVITE is refused while the leg's own rings, and the flow
/// scripts one ACK, that of its own 200: the leg acknowledges the refusal at
/// once (RFC 3261 §17.1.1.3), and that ACK is still the 200's.
#[tokio::test(start_paused = true)]
async fn a_refusal_taken_before_the_leg_s_own_answer_is_acknowledged() {
    let bench = Bench::new("refused-beside").await;
    bench.resource("invite.sip", &other_invite("A"));
    let system = async {
        let mut own = bench.sys.receive("INVITE").await;
        let mut other = bench.sys.receive("INVITE").await;
        other.respond(486, "Busy Here").await;
        let _ = bench.sys.try_receive("ACK").await;
        own.respond(200, "OK").await;
        let _ = bench.sys.try_receive("ACK").await;
        bench.sys.receive("BYE").await.respond(200, "OK").await;
    };
    let flow = vec![
        step("s1", "A", "send", ("trigger", 0), to_callee("INVITE", &bench.sys)),
        step("raw", "A", "send", ("step:s1", 100), json!({ "method": "INVITE" })),
        step("s3", "A", "expect", ("step:raw", 0), status(486, "INVITE")),
        step("s4", "A", "expect", ("step:s3", 0), status(200, "INVITE")),
        confirming("s5", "step:s4"),
        in_dialog(step("s6", "A", "send", ("step:s5", 100), json!({ "method": "BYE" }))),
        in_dialog(step("s7", "A", "expect", ("step:s6", 0), status(200, "BYE"))),
    ];
    let run = bench.run(&["A"], flow, json!({ "deviations": [raw("raw", "invite.sip")] }));
    let (outcome, ()) = tokio::join!(run, system);
    let own = sniff::call_id(sent(&outcome, "A", "s1").wire()).expect("a Call-ID");
    assert_eq!(acked(&outcome), [(OTHER.to_string(), 70), (own, 1)]);
    assert_ok(&outcome);
    bench.h.finish().await;
}

/// A called leg refuses its call and states an INVITE of another before the
/// refusal is acknowledged: the ACK is still the leg's.
#[tokio::test(start_paused = true)]
async fn the_ack_of_a_refusal_reaches_the_leg_past_the_stated_invite() {
    let bench = Bench::new("acked-beside").await;
    bench.resource("invite.sip", &other_invite("B"));
    let system = async {
        let mut call = bench.sys.invite(&bench.alice).send().await;
        call.expect(486).await;
        let mut other = bench.sys.receive("INVITE").await;
        other.respond(486, "Busy Here").await;
        let _ = bench.sys.try_receive("ACK").await;
    };
    let flow = vec![
        step("s1", "B", "expect", ("trigger", 0), json!({ "method": "INVITE" })),
        step("s2", "B", "send", ("step:s1", 0), status(486, "INVITE")),
        step("raw", "B", "send", ("step:s2", 0), json!({ "method": "INVITE" })),
        step("s4", "B", "expect", ("step:s2", 0), json!({ "method": "ACK" })),
        step("s5", "B", "expect", ("step:s4", 0), status(486, "INVITE")),
        step("s6", "B", "send", ("step:s5", 0), json!({ "method": "ACK" })),
    ];
    let extra = json!({
        "deviations": [raw("raw", "invite.sip")],
        "actors": [{ "endpoint": "ep-caller", "id": "uac1", "kind": "uas",
                     "claim": { "by": "arrival-order" } }],
        "legs": [{ "actor": "uac1", "dir": "in", "id": "B" }],
    });
    let outcome = tokio::join!(bench.run(&["B"], flow, extra), system).0;
    assert_ok(&outcome);
    bench.h.finish().await;
}

/// The leg's own INVITE sent again on another branch is refused 482 by the
/// system's transaction layer (RFC 3261 §8.2.2.2) and leaves the first
/// ringing: a run that ends there has not settled.
#[tokio::test(start_paused = true)]
async fn the_refusal_of_a_second_copy_leaves_the_ringing_invite_awaited() {
    let bench = Bench::new("copy-refused").await;
    let own_482 = "the system's transaction layer tagged the 482 this ACK echoes";
    bench.h.waive(WaiverScope::rule("dialog-unknown", own_482).on_party("sys"));
    let stated = "the second copy of the INVITE, stated by the caller";
    bench.h.waive(WaiverScope::rule("cseq-in-dialog-order", stated).on_party("alice"));
    bench.resource(
        "copy.sip",
        b"INVITE sip:callee@${leg:A.remote-hostport} SIP/2.0\r\n\
          Via: SIP/2.0/UDP ${leg:A.local-hostport};branch=${step:raw.via-branch}\r\n\
          Max-Forwards: 70\r\n\
          From: ${step:s1.header.From}\r\n\
          To: ${step:s1.header.To}\r\n\
          Call-ID: ${leg:A.call-id}\r\n\
          CSeq: ${step:s1.cseq} INVITE\r\n\
          Contact: <sip:caller@${leg:A.local-hostport}>\r\n\
          Content-Length: 0\r\n\r\n",
    );
    let system = async {
        let mut own = bench.sys.receive("INVITE").await;
        own.respond(180, "Ringing").with_to_tag("t1").await;
        let _ = bench.sys.recv_any().await;
        own
    };
    let flow = vec![
        step("s1", "A", "send", ("trigger", 0), to_callee("INVITE", &bench.sys)),
        step("s2", "A", "expect", ("step:s1", 0), status(180, "INVITE")),
        step("raw", "A", "send", ("step:s2", 100), json!({ "method": "INVITE" })),
        step("s4", "A", "expect", ("step:raw", 0), status(482, "INVITE")),
        step("s5", "A", "send", ("step:s4", 0), json!({ "method": "ACK" })),
    ];
    let run = bench.run(&["A"], flow, json!({ "deviations": [raw("raw", "copy.sip")] }));
    let (outcome, _own) = tokio::join!(run, system);
    assert!(
        matches!(outcome.verdict.failures.as_slice(), [Failure::SettleTimedOut { .. }]),
        "{:#?}",
        outcome.verdict.failures
    );
}
