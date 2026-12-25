//! The meeting ahead of a turn ([`super::meet_ahead`]) of a call this node
//! reclaimed: what runs it, over a wired core.

use call::CallModelState;

use super::tests::{answered, body, live_versions};
use super::{meet_ahead, reconcile_reverse_flush};
use crate::router::test_support::{node, Node};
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
            "event" => meet_ahead(ctx, &call_ref).await,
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
