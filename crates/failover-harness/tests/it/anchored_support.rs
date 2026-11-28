//! A media relay every worker of a cluster shares, standing in for one relay
//! pair: it holds a session per name it was asked to allocate, an allocation
//! repeated under one name holds nothing more, and a release by name, from
//! any worker, frees it.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use b2bua::anchor::{AnchorCommand, AnchorGrant, AnchorPort, AnchorRefused};
use failover_harness::FailoverHarness;

/// The shared relay's sessions, by name.
#[derive(Default)]
pub(crate) struct SharedRelay {
    held: Mutex<BTreeSet<String>>,
    asked: Mutex<Vec<String>>,
    released: Mutex<Vec<String>>,
    hang_next: AtomicBool,
    hung: Mutex<Option<tokio::task::Id>>,
}

impl SharedRelay {
    /// A relay that holds the session its first allocation names and never
    /// answers that allocation: the node asking it stops inside it.
    pub(crate) fn hanging_first() -> Self {
        Self { hang_next: AtomicBool::new(true), ..Self::default() }
    }

    /// The names of the sessions held now.
    pub(crate) fn held(&self) -> Vec<String> {
        self.held.lock().unwrap().iter().cloned().collect()
    }

    /// The name every allocation asked for, in order.
    pub(crate) fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }

    /// The name every release named, in order, a repeated one included.
    pub(crate) fn released(&self) -> Vec<String> {
        self.released.lock().unwrap().clone()
    }

    /// The task of the allocation never answered, once one was asked.
    pub(crate) fn hung_task(&self) -> Option<tokio::task::Id> {
        *self.hung.lock().unwrap()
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
        self.asked.lock().unwrap().push(session.to_string());
        if self.hang_next.swap(false, Ordering::SeqCst) {
            *self.hung.lock().unwrap() = tokio::task::try_id();
            std::future::pending::<()>().await;
        }
        Ok(AnchorGrant { caller: at(30000), callee: at(30002) })
    }

    fn command(&self, command: AnchorCommand) {
        if let AnchorCommand::Release { session } = command {
            self.held.lock().unwrap().remove(&session);
            self.released.lock().unwrap().push(session);
        }
    }
}

/// A harness named `name` over workers `b1` and `b2`, every worker it spawns
/// given one shared relay, and that relay.
pub(crate) fn anchored(name: &str) -> (FailoverHarness, Arc<SharedRelay>) {
    anchored_on(name, SharedRelay::default())
}

/// [`anchored`] on the relay `relay`.
pub(crate) fn anchored_on(name: &str, relay: SharedRelay) -> (FailoverHarness, Arc<SharedRelay>) {
    let relay = Arc::new(relay);
    let fh = FailoverHarness::new(name, &["b1", "b2"]).with_worker_anchor(relay.clone());
    (fh, relay)
}
