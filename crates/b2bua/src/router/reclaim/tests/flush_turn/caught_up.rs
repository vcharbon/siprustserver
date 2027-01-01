//! The write a catch-up with the call's backup draws, crossing a holder of the
//! call's lock: it reads the record once the lock is free, so it carries what
//! the holder wrote.

use call::CallModelState;
use sip_net_testkit::SimulatedSignalingNetwork;

use super::super::{live_versions, unanswered};
use crate::router::test_support::node_on;
use crate::router::ReplCommand;
use crate::store::MaterialiseOrigin;

/// The holder owes the release of the call's limiter key, a change no write
/// announces: the catch-up's write waits for the lock, then takes it to the
/// backup.
#[tokio::test(start_paused = true)]
async fn a_catch_up_write_crossing_a_turn_carries_what_that_turn_wrote() {
    let net = SimulatedSignalingNetwork::new(1);
    let n = node_on(&net, "w0", |_| {}, Vec::new()).await;
    let ctx = n.core.router_ctx();
    let live = unanswered(4, 0, CallModelState::Active);
    let call_ref = live.call.call_ref.clone();
    assert!(ctx.state.materialize_if_absent(live, MaterialiseOrigin::Reclaim));
    let asked = ctx.thaw.as_ref().expect("a replicating node").stream_opening("w1");
    let held = ctx.state.lock(&call_ref).await;
    let mut call = ctx.state.peek(&call_ref).expect("resident");

    let answer = ReplCommand::CaughtUp { peer: "w1".into(), asked };
    n.core.fail_back_sender().expect("a wired node").send(answer).unwrap();
    sip_clock::testkit::settle().await;
    assert_eq!(live_versions(&n, &call_ref).0, (4, 0), "the turn holding the lock runs first");

    assert_eq!(call.limiter.owed_release(), None);
    call.limiter.owe_release();
    ctx.state.update_quiet(call);
    drop(held);
    sip_clock::testkit::settle().await;
    assert_eq!(live_versions(&n, &call_ref).0, (5, 0), "the catch-up wrote the call");
    let (stored, _) = ctx.state.own_record(&call_ref).expect("written for the backup");
    assert!(stored.call.limiter.owed_release().is_some(), "with what the turn owed");
}
