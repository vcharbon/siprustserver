//! A media relay every worker of a cluster shares, standing in for one relay
//! pair: it holds a session per name it was asked to allocate, an allocation
//! repeated under one name holds nothing more, and a release by name, from
//! any worker, frees it.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use b2bua::anchor::{AnchorCommand, AnchorGrant, AnchorPort, AnchorRefused};
use failover_harness::FailoverHarness;

/// The shared relay's sessions, by name.
#[derive(Default)]
pub(crate) struct SharedRelay {
    held: Mutex<BTreeSet<String>>,
}

impl SharedRelay {
    /// The names of the sessions held now.
    pub(crate) fn held(&self) -> Vec<String> {
        self.held.lock().unwrap().iter().cloned().collect()
    }
}

/// The relay's address of `port` (RFC 5737).
fn at(port: u16) -> SocketAddr {
    SocketAddr::from(([203, 0, 113, 1], port))
}

#[async_trait]
impl AnchorPort for SharedRelay {
    fn pair(&self) -> &str {
        "pair-a"
    }

    async fn allocate(&self, session: &str) -> Result<AnchorGrant, AnchorRefused> {
        self.held.lock().unwrap().insert(session.to_string());
        Ok(AnchorGrant { caller: at(30000), callee: at(30002) })
    }

    fn command(&self, command: AnchorCommand) {
        if let AnchorCommand::Release { session } = command {
            self.held.lock().unwrap().remove(&session);
        }
    }
}

/// A harness named `name` over workers `b1` and `b2`, every worker it spawns
/// given one shared relay, and that relay.
pub(crate) fn anchored(name: &str) -> (FailoverHarness, Arc<SharedRelay>) {
    let relay = Arc::new(SharedRelay::default());
    let fh = FailoverHarness::new(name, &["b1", "b2"]).with_worker_anchor(relay.clone());
    (fh, relay)
}
