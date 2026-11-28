//! **A worker that outlives its removal from the slice**, as a force-deleted
//! pod's process runs on for about 2 s: its departure is confirmed on its
//! backup's own replication stream, and the departure sweep runs on that
//! confirmation, not on the membership alone (ADR-0047).
//!
//! ```text
//!   alice ── proxy ──┬── b1 primary (removed from the slice, runs 2 s more)
//!                    └── b2 backup  (holds the replica)
//! ```
//!
//! Timing axes: a call still undecided at the removal; its decision answers
//! on the primary inside the 2 s it lives on, and the primary dials the callee;
//! the callee stays silent until the process ended, so no message of the call
//! reaches the proxy inside the window.

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use b2bua::decision::ScriptedDecisionEngine;
use failover_harness::FailoverHarness;

use crate::departure_support::{bring_up_deciding, placed, CountedDecision};
use crate::inflight_resend::{settle_to_one_cdr, split_mut};
use crate::ringing_call_taken_over_on_departure::OFFER;
use crate::undecided_call_settled_on_departure::{answer_and_hang_up, dialled, rejections_to};

const ALICE: &str = "127.0.0.1:5060";
const BOB: &str = "127.0.0.1:5070";
/// How long the routing decision takes.
const DECISION_DELAY: Duration = Duration::from_secs(3);
/// When the primary's endpoint leaves the slice: inside its decision.
const REMOVED_AFTER: Duration = Duration::from_millis(1_500);
/// How long the primary's process runs on past its removal: past its decision.
const OUTLIVES_ITS_REMOVAL: Duration = Duration::from_secs(2);

/// The primary leaves the slice while its call is undecided and lives on: its
/// decision answers and it dials the callee. Its backup takes nothing over
/// while it hears its stream, so the call is asked once and the callee dialled
/// once; once the process ended, the backup serves the call, the callee's 200
/// reaches the caller, and the call ends with one CDR.
#[tokio::test(start_paused = true)]
async fn an_undecided_call_whose_primary_outlives_its_removal_is_asked_and_dialled_once() {
    let name = "departure-confirmed-on-the-stream";
    let mut fh = FailoverHarness::new(name, &["b1", "b2"]);
    let alice = fh.agent("alice", ALICE).await;
    let bob = fh.agent("bob", BOB).await;
    let route = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.1", 5070));
    let (decision, consults) = CountedDecision::counting(route, DECISION_DELAY);
    let (proxy, mut w_b1, mut w_b2) = bring_up_deciding(&mut fh, decision).await;

    let mut call = alice.invite(&bob).with_sdp(OFFER).through(proxy.addr()).send().await;
    call.expect(100).await;
    let (pri_ord, call_ref) = placed(&fh, &w_b1, &w_b2).await;
    fh.advance(REMOVED_AFTER).await;
    fh.depart(&pri_ord);
    fh.advance(OUTLIVES_ITS_REMOVAL).await;
    let (primary, _) = split_mut(&pri_ord, &mut w_b1, &mut w_b2);
    fh.mark(&pri_ord, None, "crash", "the removed process ends");
    primary.crash();

    answer_and_hang_up(&mut call, &bob).await;
    fh.advance(Duration::from_secs(10)).await;
    assert_eq!(consults.load(Ordering::SeqCst), 1, "the decision is asked once");
    assert_eq!(dialled(&fh, &bob), 1, "the callee is dialled once");
    assert_eq!(rejections_to(&fh, &alice), 0, "the caller is not refused");
    settle_to_one_cdr(&fh, &[&alice, &bob], &[&w_b1, &w_b2], &call_ref).await;
    fh.assert_sip_rfc_clean(name);
    drop(proxy);
}
