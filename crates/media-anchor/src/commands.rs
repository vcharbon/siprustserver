//! The anchor's command task: each command the B2BUA handed over, run
//! against the relay in the order handed over, one at a time.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use b2bua::anchor::{AnchorCommand, AnchorSideId};
use media_relay::RelayHandle;
use media_relay_core::{FarAddress, SessionId, Side};
use tokio::sync::mpsc;

/// Run every command of `queue` on `relay` until the queue closes, counting
/// on `refused` each one the relay refuses or cannot take.
pub(crate) async fn run(
    relay: RelayHandle,
    mut queue: mpsc::UnboundedReceiver<AnchorCommand>,
    refused: Arc<AtomicU64>,
) {
    while let Some(command) = queue.recv().await {
        if !perform(&relay, command).await {
            refused.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Whether `relay` took `command`.
async fn perform(relay: &RelayHandle, command: AnchorCommand) -> bool {
    match command {
        AnchorCommand::Far { session, side, far } => {
            let Some(session) = session_id(&session) else { return false };
            relay.expect_far(session, relay_side(side), FarAddress::new(far)).await.is_ok()
        }
        AnchorCommand::Release { session } => {
            let Some(session) = session_id(&session) else { return false };
            relay.release(session).await.is_ok()
        }
    }
}

/// The relay session a name this anchor gave stands for.
fn session_id(name: &str) -> Option<SessionId> {
    name.parse().ok().map(SessionId)
}

/// The relay side facing the B2BUA's side `side`.
fn relay_side(side: AnchorSideId) -> Side {
    match side {
        AnchorSideId::Caller => Side::A,
        AnchorSideId::Callee => Side::B,
    }
}
