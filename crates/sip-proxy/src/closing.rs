//! [`Closing`]: when a proxy told to stop closes the connections of its peers, so that each
//! opens another at the proxy its address is led to by then (ADR-0090).

use std::sync::Arc;
use std::time::Duration;

use sip_net::{Closed, UdpEndpoint};
use tokio::time::sleep;

/// The two instants of a drain at which the connections are closed, each in order. The
/// proxy forwards all along.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Closing {
    /// How long after it was told to stop its addresses are led elsewhere for sure: a peer
    /// connected there does not know it. One that connects to this proxy again is served.
    pub routes_gone_after: Duration,
    /// How long before its exit it closes what is left, and takes no connection any more.
    pub before_exit: Duration,
}

impl Closing {
    pub const DEFAULT: Self =
        Self { routes_gone_after: Duration::from_secs(5), before_exit: Duration::from_secs(1) };

    /// `Err` where a drain of `grace` does not hold both.
    pub fn fits(self, grace: Duration) -> Result<(), String> {
        let Self { routes_gone_after, before_exit } = self;
        if before_exit.is_zero() {
            return Err("the connections close no time before the exit: none would be \
                 written to its end"
                .to_string());
        }
        if routes_gone_after.saturating_add(before_exit) <= grace {
            return Ok(());
        }
        Err(format!(
            "the connections close {routes_gone_after:?} into a drain, and {before_exit:?} \
             before its end: it lasts {grace:?}"
        ))
    }

    /// Lasts `grace`, and closes the connections of `listeners` at its two instants.
    pub async fn drain(self, listeners: &[Arc<dyn UdpEndpoint>], grace: Duration) {
        let last = grace.saturating_sub(self.before_exit);
        let first = self.routes_gone_after.min(last);
        sleep(first).await;
        listeners.iter().for_each(|listener| listener.close_connections(Closed::OpenNow));
        sleep(last.saturating_sub(first)).await;
        listeners.iter().for_each(|listener| listener.close_connections(Closed::ForGood));
        sleep(grace.saturating_sub(last)).await;
    }
}

impl Default for Closing {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[cfg(test)]
mod tests;
