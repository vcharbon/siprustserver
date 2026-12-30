//! What tells a run, from outside it, to stop its script where it stands and
//! end its calls (§11.2).

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;

/// How long a run told to hang up has to end its calls, from the instant it
/// is told; what is still open then is named ([`crate::Outcome::hung_up`]).
pub const HANG_UP_WITHIN: Duration = Duration::from_secs(10);

/// The order to hang up, shared by whoever gives it and the run it is given
/// to: raised once, from any thread, before the run starts or while it runs.
#[derive(Clone, Default)]
pub struct HangUp(Arc<watch::Sender<bool>>);

impl HangUp {
    /// Tells the run to end its calls.
    pub fn raise(&self) {
        self.0.send_replace(true);
    }

    /// Whether the run was told.
    pub fn raised(&self) -> bool {
        *self.0.borrow()
    }

    /// Returns once the run is told.
    pub(crate) async fn told(&self) {
        let _ = self.0.subscribe().wait_for(|raised| *raised).await;
    }
}
