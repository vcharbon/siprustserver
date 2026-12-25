//! The accepted connections being secured: so many at once, fewer from addresses nobody
//! knows. Where those are too many, a newcomer takes the place of the oldest from the
//! address that has the most, so that few addresses never keep the others out.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard};

use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};

use super::door::Site;
use super::limits::{places, StreamLimits};
use crate::poison;

struct Stranger {
    nth: u64,
    given_up: Arc<Notify>,
}

/// Those from addresses nobody knows, oldest first. One told to give up is no more here,
/// though its place is held until its socket is gone.
#[derive(Default)]
struct Strangers {
    of: HashMap<Site, VecDeque<Stranger>>,
    all: usize,
    next: u64,
}

impl Strangers {
    fn remove(&mut self, site: Site, nth: u64) {
        let Some(of_site) = self.of.get_mut(&site) else { return };
        let before = of_site.len();
        of_site.retain(|one| one.nth != nth);
        self.all = self.all.saturating_sub(before.saturating_sub(of_site.len()));
        if of_site.is_empty() {
            self.of.remove(&site);
        }
    }

    /// Tells the oldest of the site that has the most to give up, of several the one
    /// whose oldest came first; `false` where `site` itself has as many.
    fn make_room_for(&mut self, site: Site) -> bool {
        let own = self.of.get(&site).map_or(0, VecDeque::len);
        let oldest = self.of.iter().filter_map(|(site, of_site)| {
            Some((of_site.len(), std::cmp::Reverse(of_site.front()?.nth), *site))
        });
        let heaviest = oldest.max_by_key(|(len, first, _)| (*len, *first));
        let Some((len, std::cmp::Reverse(nth), heaviest)) = heaviest else { return false };
        if len <= own {
            return false;
        }
        let first = self.of.get(&heaviest).and_then(VecDeque::front);
        first.iter().for_each(|first| first.given_up.notify_one());
        self.remove(heaviest, nth);
        true
    }

    fn add(&mut self, site: Site) -> (u64, Arc<Notify>) {
        self.next = self.next.wrapping_add(1);
        let (nth, given_up) = (self.next, Arc::new(Notify::new()));
        let one = Stranger { nth, given_up: given_up.clone() };
        self.of.entry(site).or_default().push_back(one);
        self.all = self.all.saturating_add(1);
        (nth, given_up)
    }
}

/// The places of the accepted connections being secured.
pub(super) struct Securings {
    all: Arc<Semaphore>,
    max: usize,
    of_strangers: Arc<Semaphore>,
    max_strangers: usize,
    strangers: Arc<Mutex<Strangers>>,
}

impl Securings {
    pub fn new(limits: &StreamLimits) -> Self {
        Self {
            all: Arc::new(places(limits.max_securing)),
            max: limits.max_securing.min(Semaphore::MAX_PERMITS),
            of_strangers: Arc::new(places(limits.max_securing_unknown)),
            max_strangers: limits.max_securing_unknown,
            strangers: Arc::default(),
        }
    }

    pub fn max(&self) -> usize {
        self.max
    }

    pub fn count(&self) -> usize {
        self.max.saturating_sub(self.all.available_permits())
    }

    /// One from `address`, which `is_known` to be some peer's; `None` where there is no
    /// place for it.
    pub fn enter(&self, address: IpAddr, is_known: bool) -> Option<Entered> {
        if is_known {
            return Some(Entered { listed: None, given_up: None });
        }
        let site = Site::of(address);
        let mut strangers = poison::securings(&self.strangers);
        if strangers.all >= self.max_strangers && !strangers.make_room_for(site) {
            return None;
        }
        let (nth, given_up) = strangers.add(site);
        drop(strangers);
        let listed = Listed { strangers: self.strangers.clone(), site, nth };
        Some(Entered { listed: Some(listed), given_up: Some(given_up) })
    }

    /// The place of one that `entered`, waited for while the one that gives it up lets
    /// go of it; `None` where there is none.
    pub async fn place(&self, listed: Option<Listed>) -> Option<Place> {
        let stranger = match listed {
            None => None,
            Some(listed) => Some((self.of_strangers.clone().acquire_owned().await.ok()?, listed)),
        };
        let all = self.all.clone().try_acquire_owned().ok()?;
        Some(Place { _all: all, _stranger: stranger })
    }
}

/// One that may wait for a place, and be told to give it up.
pub(super) struct Entered {
    pub listed: Option<Listed>,
    given_up: Option<Arc<Notify>>,
}

impl Entered {
    /// What resolves once another takes its place; never for one that is known.
    pub fn given_up(&self) -> impl std::future::Future<Output = ()> + Send + 'static {
        let given_up = self.given_up.clone();
        async move {
            match given_up {
                Some(given_up) => given_up.notified().await,
                None => std::future::pending().await,
            }
        }
    }
}

/// Counted among the strangers until it is dropped, or told to give up.
pub(super) struct Listed {
    strangers: Arc<Mutex<Strangers>>,
    site: Site,
    nth: u64,
}

impl Listed {
    fn strangers(&self) -> MutexGuard<'_, Strangers> {
        poison::securings(&self.strangers)
    }
}

impl Drop for Listed {
    fn drop(&mut self) {
        self.strangers().remove(self.site, self.nth);
    }
}

/// The place of one connection, given back when dropped: that among all first, so who
/// waits for that of a stranger finds both.
pub(super) struct Place {
    _all: OwnedSemaphorePermit,
    _stranger: Option<(OwnedSemaphorePermit, Listed)>,
}

#[cfg(test)]
#[path = "securings_tests.rs"]
mod tests;
