//! A placed call's place in the reporter's in-flight count.

use std::sync::Arc;

use crate::report::Reporter;

/// A placed call counted in flight from [`admit`](Self::admit) until the
/// guard drops: once settled, once refused before any datagram, or once
/// unwound by a panic outside the scenario's own boundary.
pub(crate) struct InFlight(Arc<Reporter>);

impl InFlight {
    /// Count a call started and in flight.
    pub(crate) fn admit(reporter: Arc<Reporter>) -> Self {
        reporter.inc_inflight();
        Self(reporter)
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.dec_inflight();
    }
}
