//! A swept call whose lock another task holds: its step tells the sweep, which
//! goes on with the next call, and waits for the lock in its own subtask.

use tokio::sync::oneshot;

use crate::router::RouterCtx;
use crate::store::TurnGuard;

/// Tells the sweep that this call's step waits for the call's lock.
pub(super) struct HeldLock(oneshot::Sender<()>);

/// What the sweep hears a step's wait on; an error once the step ended or got
/// its lock without a wait.
pub(super) type Waits = oneshot::Receiver<()>;

impl HeldLock {
    pub(super) fn new() -> (Self, Waits) {
        let (tell, waits) = oneshot::channel();
        (Self(tell), waits)
    }

    /// `call_ref`'s lock, the sweep told first when another task holds it. The
    /// step is a task of its own, so the lock never goes to a wait nobody
    /// polls.
    pub(super) async fn lock(self, ctx: &RouterCtx, call_ref: &str) -> TurnGuard {
        if let Some(guard) = ctx.state.try_lock(call_ref) {
            return guard.of_its_own_task();
        }
        let _ = self.0.send(());
        ctx.state.lock(call_ref).await
    }
}
