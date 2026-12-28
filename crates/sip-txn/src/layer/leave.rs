//! How a layer whose node stops empties the links its messages come on
//! ([`sip_net::link`]): whoever writes there is asked for no more, and each message
//! written before is handled by the consumer. What comes elsewhere goes on meanwhile and is
//! not waited for.

use std::time::Duration;

use super::handle::{Command, TransactionLayer};

/// How often a stage a message passes is looked at. It has no waker of its own, and is
/// waited for once in the life of a node.
const LOOK: Duration = Duration::from_millis(1);

impl TransactionLayer {
    /// Resolves once the consumer handled every message that came on a link, its far ends
    /// writing no more, and what this layer sent there is written; `false` at once where no
    /// home is on a link. The layer goes on sending. A second call waits for what was sent
    /// since the first. The caller bounds the wait.
    pub async fn leave(&self) -> bool {
        let mut left = Vec::new();
        for endpoint in self.metrics().endpoints() {
            if endpoint.leave().await {
                left.push(endpoint);
            }
        }
        if left.is_empty() {
            return false;
        }
        while left.iter().any(|endpoint| endpoint.queue_depth() > 0) {
            tokio::time::sleep(LOOK).await;
        }
        let entered = loop {
            match self.roundtrip(|reply| Command::EventsEntered { reply }).await {
                Ok(Some(entered)) => break entered,
                Ok(None) => tokio::time::sleep(LOOK).await,
                Err(_) => return true,
            }
        };
        while !self.metrics().ages().handled.is_past(entered) {
            tokio::time::sleep(LOOK).await;
        }
        true
    }
}
