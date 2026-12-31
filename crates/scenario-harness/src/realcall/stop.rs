//! The stop of a run ([`RunStop`]): what makes each of its calls end now, in
//! place of running its scenario to its end.

use std::sync::Arc;

use tokio::sync::watch;

/// Whether a run is stopped. Every clone reads and raises the same stop,
/// which is never taken back.
#[derive(Clone, Debug)]
pub struct RunStop(Arc<watch::Sender<bool>>);

impl RunStop {
    /// A run not stopped.
    pub fn new() -> Self {
        Self(Arc::new(watch::Sender::new(false)))
    }

    /// Stop the run: each call of it leaves its scenario and ends on the wire,
    /// by CANCEL and 487 or by BYE; its teardown then CANCELs or BYEs what is
    /// still open.
    pub fn stop(&self) {
        self.0.send_replace(true);
    }

    /// Resolves once the run is stopped, at once when it already is.
    pub async fn stopped(&self) {
        let mut seen = self.0.subscribe();
        if seen.wait_for(|stopped| *stopped).await.is_err() {
            std::future::pending().await
        }
    }
}

impl Default for RunStop {
    fn default() -> Self {
        Self::new()
    }
}
