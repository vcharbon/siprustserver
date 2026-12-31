//! The writes a catch-up with a backup draws (ADR-0045 item 12): each call
//! this node is primary of, that backup's and with an INVITE transaction to
//! serve, writes once on its own queue. They are queued a batch per turn of
//! the router loop, so the calls of one backup hold off no other work.

use std::collections::BTreeSet;
use std::sync::Arc;

use super::{flush_turn, RouterCtx};

/// The calls looked at per turn of the loop.
const BATCH: usize = 128;

/// The calls of the backups this node caught up with, not looked at yet.
#[derive(Default)]
pub(super) struct CaughtUpWrites {
    calls: BTreeSet<String>,
}

impl CaughtUpWrites {
    /// `peer` answered a catch-up.
    pub(super) fn owed_to(&mut self, ctx: &RouterCtx, peer: &str) {
        self.calls.extend(ctx.state.backed_by(&ctx.config.self_ordinal, peer));
    }

    /// Whether a batch is left.
    pub(super) fn due(&self) -> bool {
        !self.calls.is_empty()
    }

    /// Queue the writes of the next batch.
    pub(super) async fn step(&mut self, ctx: &Arc<RouterCtx>) {
        for _ in 0..BATCH {
            let Some(call_ref) = self.calls.pop_first() else { return };
            flush_turn::offer_caught_up(ctx, call_ref).await;
        }
    }
}

#[cfg(test)]
mod bench;
#[cfg(test)]
mod tests;
