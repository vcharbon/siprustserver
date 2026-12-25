//! A parked call's record states a limiter change counter past every number
//! its previous holder could have sent (ADR-0040 decision 8): the park moves
//! the counter to its next epoch, and the write that announces the call to its
//! backup (ADR-0055 §8) carries the moved counter, so an owner that restores
//! the call from that write numbers its next admit above them too.

use std::time::Duration;

use sip_net_testkit::SimulatedSignalingNetwork;

use crate::config::B2buaConfig;
use crate::initial_invite::build_initial_call;
use crate::router::test_support::{invite, node_on, put_body, src};
use crate::router::ReplCommand;
use crate::store::PartitionRole;

/// The number of the next admit `call` would send.
fn next_change(mut call: call::Call) -> u64 {
    call.limiter.number_admit().0
}

/// The previous holder replicated four numbers of its epoch and may have sent
/// any later one of it. The restarted node parks the call, its endpoint not
/// reading ready, and writes it once.
#[tokio::test(start_paused = true)]
async fn the_write_of_a_parked_call_numbers_its_next_admit_above_its_previous_holders() {
    let n = node_on(&SimulatedSignalingNetwork::new(1), "w0", |_| {}, Vec::new()).await;
    n.membership.set_conditions("w0", false, false);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let config = B2buaConfig { self_ordinal: "w0".into(), ..Default::default() };
    let mut ids = sip_ids::TurnIds::fixed(1);
    let mut call = build_initial_call(&invite("w0", "w1", "numbered"), src(), &config, &mut ids, 0);
    let _ = call.limiter.owe_consult(4);
    put_body(&n.store, PartitionRole::Primary, "w0", &call).await;

    let ctx = n.core.router_ctx();
    n.core.fail_back_sender().expect("a wired node").send(ReplCommand::ReclaimAll).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(ctx.state.is_parked(&call.call_ref), "parked, not armed");

    let (written, _) = ctx.state.peek_reclaimable_raw(&call.call_ref).await.expect("the record");
    let topology = written.topology.expect("a placed record");
    assert_eq!(topology.vector(), (2, 0), "the park wrote the call once");
    let last_of_the_holder = call::CHANGE_EPOCH - 1;
    let written = next_change(written.call);
    assert!(written > last_of_the_holder, "the written record's next admit: {written}");
    let resident = next_change(ctx.state.peek(&call.call_ref).expect("resident"));
    assert!(resident > last_of_the_holder, "the parked call's next admit: {resident}");
}
