//! The discharge of a call a stuck poll holds (ADR-0057 §6), its record
//! owing a relay session, releases the session by name, from the record as
//! the store holds it: a live record ends through the one enforcement path,
//! whose settle owes the release; a record the stuck turn already landed
//! terminated has its key and its session released with no turn, since the
//! turn that settled them never left. Each record here owes the session as a
//! creation write leaves it.

use std::sync::Arc;

use call::{CallModelState, LegState};

use super::discharge_stuck;
use super::test_relay::{born, node, Relay};
use crate::anchor::session_name;
use crate::decision::ScriptedDecisionEngine;

/// Discharge the call `call`, created on a worker given a test relay, as a
/// stuck poll's exit does; the sessions the relay was told to release.
async fn discharged(call: call::Call) -> (String, Vec<String>) {
    let relay = Arc::new(Relay::default());
    let decision = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.2", 9));
    let node = node(decision, |_| {}, &relay).await;
    let ctx = node.core.router_ctx().clone();
    let (call_ref, name) = (call.call_ref.clone(), session_name(&call).to_string());
    ctx.state.create(call, None);
    let stuck = tokio::spawn(std::future::pending::<()>());
    let fenced = ctx.dispatcher.in_flight().fence(stuck.id()).expect("the first fence");
    assert!(discharge_stuck(&ctx, &call_ref, fenced, 0).await, "the call is discharged");
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    (name, relay.released())
}

#[tokio::test(start_paused = true)]
async fn the_discharge_of_a_live_record_owing_a_session_releases_it() {
    let (name, released) = discharged(born()).await;
    assert_eq!(released, vec![name], "the forced end releases the session by its name");
}

#[tokio::test(start_paused = true)]
async fn the_discharge_of_a_landed_terminated_record_owing_a_session_releases_it() {
    let mut call = born();
    call.state = CallModelState::Terminated;
    call::testkit::stage_leg(&mut call.a_leg, LegState::Terminated);
    let (name, released) = discharged(call).await;
    assert_eq!(released, vec![name], "the landed end's release is sent with no turn");
}
