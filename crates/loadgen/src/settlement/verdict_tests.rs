use std::time::Duration;

use scenario_harness::actor::ScenarioVerdict;
use scenario_harness::{AgentBinder, CseqOp, CseqOpAt, CseqPattern, WaiverScope};
use sip_message::generators::InDialogMethod;
use sip_net_testkit::RfcFinding;

use super::{audited, standing, Audit};
use crate::class::CallOutcome;
use crate::ctx::CallCtx;
use crate::report::{Reporter, ReporterCfg};

const RULE: &str = "cseq-in-dialog-order";

/// A two-party call on the fake fabric, its in-dialog OPTIONS reusing the
/// INVITE's CSeq when `reuse` (RFC 3261 §12.2.1.1): the audit's
/// `cseq-in-dialog-order` finding.
async fn recorded_call(reuse: bool) -> AgentBinder {
    let binder = AgentBinder::fake(1, Duration::from_secs(5), true);
    let alice = binder.agent("alice", "127.0.0.1:5060").await;
    let bob = binder.agent("bob", "127.0.0.1:5070").await;
    let mut call = alice.invite(&bob).send().await;
    bob.receive("INVITE").await.respond(200, "OK").send().await;
    call.expect(200).await;
    let mut dialog = call.ack().await;
    bob.receive("ACK").await;
    let ops = match reuse {
        true => vec![CseqOpAt { at: 0, op: CseqOp::Reuse }],
        false => Vec::new(),
    };
    dialog.set_cseq_pattern(CseqPattern { offset: 0, ops });
    let mut options = dialog.send_request(InDialogMethod::Options).send().await;
    bob.receive("OPTIONS").await.respond(200, "OK").await;
    options.expect(200).await;
    let mut bye = dialog.bye().await;
    bob.receive("BYE").await.respond(200, "OK").await;
    bye.expect(200).await;
    binder
}

/// ADR-0024 §6: a waiver the audit of a failed call used is used for the
/// run's tally, though the findings it leaves stay beside the failure.
#[tokio::test]
#[ignore = "slow lane: loadgen"]
async fn a_waiver_a_failed_call_used_is_no_stale_waiver() {
    let reporter = Reporter::new(ReporterCfg { sample_cap: 0, background_record_every: 0 });
    let ctx = CallCtx::new();
    let waivers = [WaiverScope::rule(RULE, "reuse")];
    let clean = recorded_call(false).await;
    let a = Audit { id: "basic_call", binder: &clean, ctx: &ctx, reporter: &reporter };
    let (outcome, accepted, _) =
        audited(Ok(ScenarioVerdict::Success { branch: "ok" }), &waivers, &a);
    assert!(accepted && matches!(outcome, CallOutcome::Ok { .. }), "{outcome:?}");
    assert_eq!(reporter.unused_waivers().len(), 1, "unused after a clean call");
    let reused = recorded_call(true).await;
    let a = Audit { binder: &reused, ..a };
    let (outcome, accepted, beside) = audited(Err("boom".into()), &waivers, &a);
    assert!(!accepted && matches!(outcome, CallOutcome::Panic(_)), "{outcome:?}");
    assert!(beside.iter().all(|f| f.rule != RULE), "the waiver covers its finding: {beside:?}");
    assert_eq!(reporter.unused_waivers(), Vec::new(), "the failed call used the waiver");
}

/// A finding of the `lane` that `charged` a party with a missing ACK.
fn missing_ack(lane: &str, charged: &str) -> RfcFinding {
    RfcFinding {
        rule: "unacked-invite-non-2xx-final".into(),
        lane: lane.into(),
        detail: "no ACK".into(),
        advisory: false,
        offending: None,
        charged: Some(charged.into()),
        counterpart: None,
        at_ms: None,
    }
}

/// A finding of the failure is kept while its rule still charges its party on
/// its lane, wherever its message now stands; the same rule on another lane or
/// against another party does not keep it, nor is it stated itself.
#[test]
#[ignore = "slow lane: loadgen"]
fn only_a_finding_of_the_failure_that_still_holds_stands() {
    let (bob, charlie) = (missing_ack("bob", "sut"), missing_ack("charlie", "sut"));
    let moved = RfcFinding { offending: Some(9), ..bob.clone() };
    let kept = standing(vec![bob.clone()], &[charlie.clone(), moved]);
    assert_eq!(kept, std::slice::from_ref(&bob));
    for later in [charlie, missing_ack("bob", "bob")] {
        assert_eq!(standing(vec![bob.clone()], &[later]), []);
    }
}
