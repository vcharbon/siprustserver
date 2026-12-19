//! RFC 3262 §3 at the run level: a PRACK the callee leg answers `481`, its
//! RAck naming no reliable provisional the leg sent, is no acknowledgement of
//! the sending stack's own. It arrives while the leg waits on a CANCEL and
//! is charged to that step as the out-of-order message it is.

use std::sync::atomic::Ordering;

use pivot_interpreter::{Failure, Outcome};
use pivot_schema::bundle::recording::Dir;
use pivot_schema::bundle::Arrived;
use scenario_harness::{Harness, WaiverScope, OFFER_SDP};
use serde_json::json;
use sip_message::generators::InDialogMethod;

use super::foreign_dialog::ScriptedSystem;
use super::relayed_refusal_bounds::{
    answer, callee_cancelled, caller_cancels, document, invite, run, takes,
};

/// Every failure a run recorded against a PRACK arrival.
fn prack_failures(outcome: &Outcome) -> Vec<&Failure> {
    outcome
        .verdict
        .failures
        .iter()
        .filter(|f| match f {
            Failure::UnexpectedDatagram { arrived, .. }
            | Failure::UnmatchedDatagram { arrived, .. } => {
                matches!(arrived, Arrived::Request { method, .. } if method == "PRACK")
            }
            _ => false,
        })
        .collect()
}

/// The callee B rings reliably under `f1` (RSeq 1) and waits on the CANCEL;
/// the system PRACKs it under an RAck naming RSeq 9, which B never sent, and
/// never PRACKs RSeq 1, then relays the caller's CANCEL. B answers the PRACK
/// `481`, so the PRACK is charged to B's CANCEL step, which still takes the
/// CANCEL.
#[tokio::test(start_paused = true)]
async fn a_prack_the_leg_refuses_481_is_charged_to_the_step_waiting_on_a_cancel() {
    let h = Harness::new("pivot-refused-prack-beside-cancel");
    h.waive(
        WaiverScope::rule(
            "unacked-reliable-provisional",
            "the system acknowledges no reliable provisional B sent, the shape under test",
        )
        .on_party("sys-out"),
    );
    let alice = h.agent("alice", "127.0.0.1:6641").await;
    let bob = h.agent("bob", "127.0.0.1:6642").await;
    let sys_in = h.agent("sys", "127.0.0.1:6643").await;
    let sys_out = h.agent("sys-out", "127.0.0.1:6644").await;
    let mut offer = invite("s1", "A", "trigger", sys_in.addr());
    offer["msg"]["headers"] = json!([{ "name": "Supported", "value": "100rel" }]);
    let mut ring = answer("b2", "B", "send", "step:b1", 10, 180, Some("f1"));
    ring["msg"]["headers"] =
        json!([{ "name": "Require", "value": "100rel" }, { "name": "RSeq", "value": "1" }]);
    let mut flow = vec![
        offer,
        takes("b1", "B", "step:s1", "INVITE"),
        ring,
        answer("s2", "A", "expect", "step:b2", 0, 180, Some("r1")),
    ];
    flow.extend(caller_cancels("step:s2", 50, "r1"));
    flow.extend(callee_cancelled("B", "step:s3", "f1"));
    let document = document("refused-prack-beside-cancel", &[("A", &[("B", 0, 0)])], flow);
    let sut = ScriptedSystem::default();
    let system = async {
        let mut caller_side = sys_in.receive("INVITE").await;
        let mut to_b = sys_out
            .invite(&bob)
            .with_sdp(OFFER_SDP)
            .with_header("Supported", "100rel")
            .send()
            .await;
        let ringing = to_b.expect(180).await;
        caller_side.respond(180, "Ringing").with_to_tag("a1").await;
        let fork = ringing.to().tag().expect("the 180 rides a fork").to_string();
        let rack = format!("9 {} INVITE", to_b.invite_cseq());
        let mut prack = to_b
            .send_request(InDialogMethod::Prack)
            .with_rack(&rack)
            .with_to_tag(&fork)
            .send()
            .await;
        prack.expect(481).await;
        let mut cancel = sys_in.receive("CANCEL").await;
        cancel.respond(200, "OK").await;
        caller_side.respond(487, "Request Terminated").with_to_tag("a1").await;
        sys_in.receive("ACK").await;
        to_b.cancel().await.expect(200).await;
        to_b.expect(487).await;
        sut.done.store(true, Ordering::SeqCst);
    };
    let agents = [("uac1", &alice), ("uas-B", &bob)];
    let run = run(document, &agents, sys_in.addr(), &sut, "refused-prack-beside-cancel");
    let (outcome, ()) = tokio::join!(run, system);

    let pracks = prack_failures(&outcome);
    assert!(
        matches!(
            pracks.as_slice(),
            [Failure::UnmatchedDatagram { step, leg, .. }] if step == "b7" && leg == "B"
        ),
        "the refused PRACK is charged to B's CANCEL step: {:#?}",
        outcome.verdict.failures
    );
    assert!(outcome.verdict.completed_steps.contains(&"b7".to_string()), "the CANCEL was taken");
    let text = |m: &pivot_schema::bundle::recording::RecordedMessage| {
        String::from_utf8_lossy(m.wire()).into_owned()
    };
    let b_leg = &outcome.recording.legs()["B"];
    let answered = b_leg.iter().any(|m| {
        m.dir == Dir::Out && text(m).starts_with("SIP/2.0 481") && text(m).contains(" PRACK\r\n")
    });
    assert!(answered, "B answers the PRACK 481: {b_leg:#?}");
    let _ = h.finish().await;
}
