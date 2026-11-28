//! The anchor's command task: each command the B2BUA handed over, run
//! against the relay in the order handed over, one at a time.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use b2bua::anchor::{AnchorCommand, AnchorSideId};
use media_relay::RelayHandle;
use media_relay_core::{FarAddress, SessionId, Side};
use tokio::sync::mpsc;

/// What the command task counts.
#[derive(Debug, Default)]
pub(crate) struct Counters {
    /// The commands the relay refused or could not take.
    pub(crate) refused: AtomicU64,
    /// The sides told to have a party naming no address the relay can send
    /// to.
    pub(crate) unaddressed: AtomicU64,
}

/// What became of one command.
enum Outcome {
    Taken,
    Refused,
    Unaddressed,
}

/// Run every command of `queue` on `relay` until the queue closes, counting
/// on `counters` each one the relay refuses or cannot take and each side
/// left unaddressed.
pub(crate) async fn run(
    relay: RelayHandle,
    mut queue: mpsc::UnboundedReceiver<AnchorCommand>,
    counters: Arc<Counters>,
) {
    while let Some(command) = queue.recv().await {
        let counter = match perform(&relay, command).await {
            Outcome::Taken => continue,
            Outcome::Refused => &counters.refused,
            Outcome::Unaddressed => &counters.unaddressed,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }
}

/// What `relay` made of `command`.
async fn perform(relay: &RelayHandle, command: AnchorCommand) -> Outcome {
    let taken = match command {
        AnchorCommand::Far { session, side, far } => {
            let Some(session) = session_id(&session) else { return Outcome::Refused };
            relay.expect_far(session, relay_side(side), FarAddress::new(far)).await.is_ok()
        }
        AnchorCommand::Unaddressed { .. } => return Outcome::Unaddressed,
        AnchorCommand::Release { session } => {
            let Some(session) = session_id(&session) else { return Outcome::Refused };
            relay.release(session).await.is_ok()
        }
    };
    if taken {
        Outcome::Taken
    } else {
        Outcome::Refused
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
