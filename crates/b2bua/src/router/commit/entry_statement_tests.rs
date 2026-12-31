//! What an outbox entry tells the media relay of its parties: its statement
//! once it leaves, nothing where the call's backup served the call since.

use std::sync::Arc;
use std::time::Duration;

use super::super::TurnKind;
use super::TurnEntry;
use crate::anchor::{session_name, AnchorCommand, AnchorSideId, Direction, Far};
use crate::decision::ScriptedDecisionEngine;
use crate::effects::FireAndForgetEffect;
use crate::router::test_relay::{born, node, Relay};
use crate::turn_probe::Released;

/// The statements the relay was told by an entry carrying one, of the callee's
/// address, released as `released`; and that one.
async fn told_by(released: Released) -> (Vec<(AnchorSideId, String)>, (AnchorSideId, String)) {
    let relay = Arc::new(Relay::default());
    let decision = Arc::new(ScriptedDecisionEngine::route_all_to("127.0.0.2", 9));
    let node = node(decision, |_| {}, &relay).await;
    let ctx = node.core.router_ctx().clone();
    let call = born();
    let call_ref = call.call_ref.clone();
    ctx.state.create(call.clone(), None);
    let session = session_name(&call).to_string();
    let bob = "198.51.100.20:5004".parse().unwrap();
    let far = Far::new(session.clone(), AnchorSideId::Callee, bob, None, Direction::SendRecv);
    let mark = ((1, 0), true, TurnKind::on_request());
    let entry = TurnEntry {
        callouts: vec![FireAndForgetEffect::Anchor(AnchorCommand::Far(far))],
        ..TurnEntry::new(&ctx, &call_ref, Arc::new(call), 0, Vec::new(), mark)
    };
    entry.run(released).await;
    tokio::time::sleep(Duration::from_millis(10)).await;
    (relay.told(), (AnchorSideId::Callee, session))
}

#[tokio::test(start_paused = true)]
async fn an_entry_that_leaves_tells_the_relay_its_statement_once() {
    let (told, stated) = told_by(Released::AtOnce).await;
    assert_eq!(told, [stated]);
}

#[tokio::test(start_paused = true)]
async fn an_entry_its_call_s_backup_superseded_tells_the_relay_nothing() {
    let (told, _) = told_by(Released::Superseded).await;
    assert_eq!(told, []);
}
