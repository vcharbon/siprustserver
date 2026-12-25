//! Entries a call's outbox still holds that panic past the outbox's contract
//! cost its release neither the CDR nor the call's leaving the live map.

use repl_net::frame::{Partition, Watermark};

use super::release_from_record;
use crate::router::outbox::Effects;
use crate::router::test_support::{answered, node, Node};
use crate::store::HoldTarget;

/// The backup of the test's call.
const PEER: &str = "w1";

/// A node holding a live call whose outbox holds `effects`, each waiting for
/// a write the call's backup has not applied, and the call's callRef.
async fn queued(effects: Vec<Effects>) -> (Node, String, Box<dyn std::any::Any + Send>) {
    let node = node("w0").await;
    let ctx = node.core.router_ctx().clone();
    let call = answered("w0", PEER, "queued@unit");
    let call_ref = call.call_ref.clone();
    ctx.state.create(call, None);
    let log = node.store.changelog();
    let serving = log.serving(PEER, Partition::Bak);
    let held = effects.len();
    for effects in effects {
        let at = log.bump_put(PEER, &call_ref, Partition::Bak);
        log.note_applied(PEER, None, Partition::Bak, Watermark::new(at.gen, 0));
        let wait = HoldTarget { peer: PEER.to_string(), partition: Partition::Bak, at };
        ctx.outboxes.push(&call_ref, Some(wait), effects).await;
    }
    assert_eq!(ctx.outboxes.depth(), held, "every entry waits");
    (node, call_ref, Box::new(serving))
}

fn panics() -> Effects {
    Box::new(|_| Box::pin(async { panic!("probe: an entry panics") }))
}

/// The first release panics on one entry and the second on the other.
#[tokio::test(start_paused = true)]
async fn a_release_that_panics_each_time_still_drops_the_call() {
    let (node, call_ref, _serving) = queued(vec![panics(), panics()]).await;
    let ctx = node.core.router_ctx().clone();
    let guard = ctx.state.lock(&call_ref).await;
    release_from_record(&ctx, &call_ref, 0).await;
    drop(guard);
    assert!(!ctx.state.contains(&call_ref), "the call left");
    assert_eq!(node.cdr.snapshot().len(), 1, "with its CDR");
    assert_eq!(node.metrics.handler_panics_total(), 1, "counted once");
}
