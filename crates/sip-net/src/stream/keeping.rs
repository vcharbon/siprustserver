//! The connections kept open to the peers a listener states, whatever there is to
//! send: one that ends is opened again after a while, longer each time.

use std::collections::{HashMap, HashSet};
use std::hash::BuildHasher;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::{sleep, Instant};

use super::endpoint::Shared;
use super::secure::PeerName;

/// The longest wait before the first attempt after a connection that lasted.
const PAUSE_MIN: Duration = Duration::from_secs(1);

/// The longest wait before any attempt but one after nobody answered.
const PAUSE_MAX: Duration = Duration::from_secs(60);

/// What a connection lasts for its peer to be sound.
const LASTED: Duration = Duration::from_secs(60);

/// The task that holds one peer's connection, ended once dropped. The connection
/// goes on.
struct Holding(JoinHandle<()>);

impl Drop for Holding {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Keeps one connection this side opens to each peer `kept` states, for as long as
/// it states it.
pub(super) async fn keep(shared: Arc<Shared>, mut kept: watch::Receiver<Arc<[PeerName]>>) {
    let mut held: HashMap<PeerName, Holding> = HashMap::new();
    loop {
        let wanted: HashSet<PeerName> = kept.borrow_and_update().iter().cloned().collect();
        held.retain(|name, _| wanted.contains(name));
        for name in wanted {
            let holding = || Holding(tokio::spawn(hold(shared.clone(), name.clone())));
            held.entry(name.clone()).or_insert_with(holding);
        }
        if kept.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// Opens a connection to `name`, waits for its end, and begins again. Nobody answers a
/// machine the network does not lead its own address to: it tries often, for the day it does.
async fn hold(shared: Arc<Shared>, name: PeerName) {
    let mut longest = PAUSE_MIN;
    loop {
        let from = Instant::now();
        let mut most = PAUSE_MAX;
        if let Some(connection) = shared.connected_to(&name) {
            connection.outbox.until_gone().await;
            if connection.outbox.is_unanswered() {
                most = shared.limits.redialled_within;
            }
        }
        if from.elapsed() >= LASTED {
            longest = PAUSE_MIN;
        }
        longest = longest.min(most);
        sleep(drawn(longest)).await;
        longest = longest.saturating_mul(2).min(PAUSE_MAX);
    }
}

/// A wait of between half `longest` and all of it, so that the nodes a peer left
/// together do not come back together.
fn drawn(longest: Duration) -> Duration {
    let half = longest.checked_div(2).unwrap_or_default();
    let nanos = u64::try_from(half.as_nanos()).unwrap_or(u64::MAX).max(1);
    let draw = std::hash::RandomState::new().hash_one(nanos) % nanos;
    half.saturating_add(Duration::from_nanos(draw))
}
