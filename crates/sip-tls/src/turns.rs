//! Whose lists are read when: each authority's connections take turns of their own.

use std::sync::Arc;

use sip_net::stream::Insecure;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// The new connections of one authority judged at once.
const NEW: usize = 2;

/// The new ones that wait for that: a quarter of the connections a listener secures
/// at once ([`max_securing`](sip_net::stream::StreamLimits::max_securing)).
const WAITING: usize = 64;

/// The open ones judged again at once as something changed.
const AGAIN: usize = 1;

/// The turns of one authority's connections. Its lists may be long, and a change
/// has every open connection read them again: neither keeps another authority's
/// waiting, nor its own new ones.
#[derive(Clone)]
pub(crate) struct Turns {
    new: Arc<Semaphore>,
    waiting: Arc<Semaphore>,
    again: Arc<Semaphore>,
}

/// A turn, over as it is dropped: by the judging that took it, which goes on when
/// its connection closes.
pub(crate) type Turn = OwnedSemaphorePermit;

#[expect(clippy::disallowed_methods, reason = "asked for the three constants alone")]
fn places(number: usize) -> Arc<Semaphore> {
    Arc::new(Semaphore::new(number))
}

impl Turns {
    pub fn new() -> Self {
        Self { new: places(NEW), waiting: places(WAITING), again: places(AGAIN) }
    }

    /// Refused where too many wait already: each holds a place of the listener's.
    pub async fn of_a_new_one(&self) -> Result<Turn, Insecure> {
        let waiting = self.waiting.clone().try_acquire_owned();
        let _waiting = waiting.map_err(|_| Insecure::Crowded)?;
        self.new.clone().acquire_owned().await.map_err(|_| Insecure::Fault)
    }

    pub async fn of_an_open_one(&self) -> Result<Turn, Insecure> {
        self.again.clone().acquire_owned().await.map_err(|_| Insecure::Fault)
    }
}
