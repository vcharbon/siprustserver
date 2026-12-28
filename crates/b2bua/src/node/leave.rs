//! How a worker that stops ends the links of its front proxies: it asks each for no more,
//! once, serves what they had written, and has its answers written. Only then may the drain
//! take its exit, read again after this. What a proxy is given from the request on waits there
//! until this worker's process ends, and goes to the call's other owner.

use std::time::Duration;

use tokio::time::Instant;

use crate::router::RouterCtx;

/// How often the router's turn is looked at.
const LOOK: Duration = Duration::from_millis(1);

/// Resolves once every message that came on a link is served and what it drew is written, or
/// after `within`; at once on a worker with no link.
pub(super) async fn leave(ctx: &RouterCtx, within: Duration) {
    let served = async {
        if !ctx.txn.leave().await {
            return;
        }
        end_of_turn(&ctx.router_pulse).await;
        ctx.dispatcher.served().await;
        ctx.txn.leave().await;
    };
    if tokio::time::timeout(within, served).await.is_err() {
        tracing::warn!(
            node = observe::node(),
            within_ms = sip_clock::wall::millis_u64(within),
            "a front proxy's link was not read to its end: its last messages may be lost"
        );
    }
}

/// Resolves once the turn a loop is on, or was about to stamp, is over.
async fn end_of_turn(pulse: &sip_txn::LoopPulse) {
    let from = Instant::now();
    loop {
        tokio::time::sleep(LOOK).await;
        if pulse.busy_for().is_none_or(|busy| busy + LOOK < from.elapsed()) {
            return;
        }
    }
}
