//! A media relay every worker of a cluster shares, standing in for one relay
//! pair: it holds a session per name it was asked to allocate, an allocation
//! repeated under one name holds nothing more, and a release by name, from
//! any worker, frees it.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use b2bua::anchor::{
    AnchorCommand, AnchorGrant, AnchorPort, AnchorRefused, Answer, Open, Probe, RelayBounds,
    SessionReport, Unreachable,
};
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

    async fn open(&self, open: &Open) -> Result<AnchorGrant, AnchorRefused> {
        self.held.lock().unwrap().insert(open.session.clone());
        self.asked.lock().unwrap().push(open.session.clone());
        if self.hang_next.swap(false, Ordering::SeqCst) {
            *self.hung.lock().unwrap() = tokio::task::try_id();
            std::future::pending::<()>().await;
        }
        Ok(AnchorGrant { caller: at(30000), callee: at(30002) })
    }

    async fn send(&self, command: &AnchorCommand) -> Result<Answer, Unreachable> {
        let AnchorCommand::Release(release) = command else { return Ok(Answer::Taken) };
        let held = self.held.lock().unwrap().remove(&release.session);
        self.released.lock().unwrap().push(release.session.clone());
        Ok(if held { Answer::Released(SessionReport::default()) } else { Answer::NotHeld })
    }

    async fn list(&self) -> Result<BTreeSet<String>, Unreachable> {
        Ok(self.held.lock().unwrap().clone())
    }

    async fn probe(&self) -> Result<Probe, Unreachable> {
        let held = self.held.lock().unwrap().clone();
        let granted = self.asked.lock().unwrap().iter().collect::<BTreeSet<_>>().len() as u64;
        let released = granted - held.len() as u64;
        Ok(Probe { held, granted, released })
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

/// [`anchored`] on a relay that never answers its first allocation
/// ([`SharedRelay::hanging_first`]), every worker awaiting an opening past
/// its setup budget: the node asking stays inside the allocation until the
/// budget, or the scene, ends it.
pub(crate) fn anchored_hanging(name: &str) -> (FailoverHarness, Arc<SharedRelay>) {
    let relay = Arc::new(SharedRelay::hanging_first());
    let bounds = RelayBounds { open: Duration::from_secs(60), ..RelayBounds::default() };
    let fh =
        FailoverHarness::new(name, &["b1", "b2"]).with_worker_anchor_bounded(relay.clone(), bounds);
    (fh, relay)
}
