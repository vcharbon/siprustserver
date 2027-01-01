//! The meeting ahead of a turn ([`super::meet_ahead`]) of a call this node
//! reclaimed: what runs it, over a wired core.

use call::CallModelState;

use super::tests::{answered, body, live_versions};
use super::{meet_ahead, reconcile_reverse_flush, write_or_meet};
use crate::effects::{HandlerResult, QuietTurn};
use crate::router::commit::commit_turn;
use crate::router::readmission::{admit, ReadmissionGate};
use crate::router::test_support::{node, Node};
use crate::router::ReplCommand;
use crate::setup_budget::SetupBudget;
use crate::store::{CallStore, PartitionRole, PutOpts};

/// A call `n` reclaimed alone from its stored record, whose backup's next
/// write is stored with no meeting of it run yet.
async fn reclaimed_with_a_write_unmet(n: &Node) -> String {
    let ctx = n.core.router_ctx();
    let (pri, opts) = (PartitionRole::Primary, PutOpts::default());
    let read = answered(4, 2, CallModelState::Active);
    let call_ref = read.call.call_ref.clone();
    let first = body(&read);
    n.store.put_call(pri, "w0", &call_ref, first, &[], 60_000, 4, 2, &opts).await.unwrap();
    reconcile_reverse_flush(ctx, &call_ref).await;
    sip_clock::testkit::settle().await;
    let ((p, b), _) = live_versions(n, &call_ref);
    assert_eq!(b, 2, "reclaimed");
    let next = body(&answered(p, 3, CallModelState::Active));
    n.store.put_call(pri, "w0", &call_ref, next, &[], 60_000, p, 3, &opts).await.unwrap();
    call_ref
}

/// **Every turn of a call reclaimed alone meets the backup's next write
/// first.** The backup answered its catch-up before the call was here, so the
/// reclaim itself has the call rechecked (ADR-0045 item 12): an event's turn,
/// the re-send turn and the re-ask turn each run on the met call.
#[tokio::test(start_paused = true)]
async fn every_turn_of_a_call_reclaimed_alone_meets_the_next_write_first() {
    for turn in ["event", "re-send", "re-ask"] {
        let n = node("w0").await;
        let call_ref = reclaimed_with_a_write_unmet(&n).await;
        let ctx = n.core.router_ctx();
        match turn {
            "event" => meet_ahead(ctx, &ctx.state.lock(&call_ref).await).await,
            "re-send" => crate::router::resend::resend_turn(ctx, &call_ref, None).await,
            _ => {
                let timeout = ctx.config.call_control_timeout();
                let budget = SetupBudget::from_receipt(tokio::time::Instant::now(), timeout);
                crate::router::undecided::reask_turn(ctx, &call_ref, budget).await;
            }
        }
        assert_eq!(live_versions(&n, &call_ref).0 .1, 3, "{turn}: the copies met");
        assert_eq!(n.metrics.repl_met_ahead_total(), 1, "{turn}: ahead of it");
    }
}

/// **A write that gave way to the backup's has the copies met by the next
/// turn**, whatever a turn before it found (ADR-0045 item 12): it need not
/// wait for the meeting the readmission gate holds.
#[tokio::test(start_paused = true)]
async fn a_write_that_gave_way_has_the_next_turn_meet_the_backups() {
    let n = node("w0").await;
    let call_ref = reclaimed_with_a_write_unmet(&n).await;
    let ctx = n.core.router_ctx();
    ctx.thaw.as_ref().expect("a fence").recheck_passed(&call_ref);
    meet_ahead(ctx, &ctx.state.lock(&call_ref).await).await;
    assert_eq!(n.metrics.repl_met_ahead_total(), 0, "no turn reads the store any more");

    let live = ctx.state.peek(&call_ref).expect("live");
    let held = ctx.state.lock(&call_ref).await;
    assert!(write_or_meet(ctx, &held, live, None).is_err(), "the backup's write is the record");
    drop(held);
    assert_eq!(live_versions(&n, &call_ref).0 .1, 2, "the live copy as the turn read it");
    meet_ahead(ctx, &ctx.state.lock(&call_ref).await).await;
    assert_eq!(live_versions(&n, &call_ref).0 .1, 3, "the copies met");
}

/// **A write that gave way to the backup's asks for the meeting itself**: a
/// write stored by a bootstrap scan draws no command of the puller, and a call
/// no event reaches has no next turn.
#[tokio::test(start_paused = true)]
async fn a_write_that_gave_way_asks_for_the_meeting() {
    let n = node("w0").await;
    let call_ref = reclaimed_with_a_write_unmet(&n).await;
    sip_clock::testkit::settle().await;
    assert_eq!(live_versions(&n, &call_ref).0 .1, 2, "nothing else asks for it");
    let ctx = n.core.router_ctx();
    let live = ctx.state.peek(&call_ref).expect("live");
    let held = ctx.state.lock(&call_ref).await;
    assert!(write_or_meet(ctx, &held, live, None).is_err(), "the backup's write is the record");
    drop(held);
    sip_clock::testkit::settle().await;
    assert_eq!(live_versions(&n, &call_ref).0 .1, 3, "the copies met");
}

/// **The check ends with the turn that writes the call**, never with a quiet
/// one: a quiet turn writes nothing the backup's copy could stand down on.
#[tokio::test(start_paused = true)]
async fn a_writing_turn_ends_the_check_and_a_quiet_one_does_not() {
    for quiet in [None, Some(QuietTurn::AbsorbedAck)] {
        let n = node("w0").await;
        let call_ref = reclaimed_with_a_write_unmet(&n).await;
        let ctx = n.core.router_ctx();
        meet_ahead(ctx, &ctx.state.lock(&call_ref).await).await;
        let live = ctx.state.peek(&call_ref).expect("live");
        let mut result = HandlerResult::new(live);
        result.effects.quiet = quiet;
        let now_ms = ctx.clock.now_ms();
        assert!(
            commit_turn(
                ctx,
                &ctx.state.lock(&call_ref).await,
                result,
                now_ms,
                &"a turn",
                None,
                None
            )
            .await
        );
        let fence = ctx.thaw.as_ref().expect("a fence");
        assert_eq!(fence.rechecks(&call_ref), quiet.is_some(), "{quiet:?}");
    }
}

/// **A meeting the readmission gate holds runs ahead of the call's next
/// turn**, whatever a turn before it found (ADR-0045 item 12). A call that is
/// not live here is left to its reclaim.
#[tokio::test(start_paused = true)]
async fn a_meeting_held_at_the_gate_runs_ahead_of_the_next_turn() {
    let n = node("w0").await;
    let call_ref = reclaimed_with_a_write_unmet(&n).await;
    let ctx = n.core.router_ctx();
    let fence = ctx.thaw.as_ref().expect("a fence");
    fence.recheck_passed(&call_ref);

    let (_unready, ready) = tokio::sync::watch::channel(false);
    let mut gate = ReadmissionGate::new(Some(ready));
    for of in [call_ref.as_str(), "not-live"] {
        assert!(admit(ctx, &mut gate, ReplCommand::ReclaimCall(of.into())).is_none(), "held");
    }
    assert!(!fence.rechecks("not-live"));
    meet_ahead(ctx, &ctx.state.lock(&call_ref).await).await;
    assert_eq!(live_versions(&n, &call_ref).0 .1, 3, "the copies met");
}
