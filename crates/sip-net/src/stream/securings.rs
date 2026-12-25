//! The accepted connections being secured: so many at once, fewer from addresses nobody
//! knows. Where there are too many, a newcomer takes the place of the oldest from the
//! address that has the most, so that few addresses never keep the others out, be they
//! known.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard};

use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};

use super::door::Site;
use super::limits::{places, StreamLimits};
use crate::poison;

struct Waiting {
    nth: u64,
    given_up: Arc<Notify>,
}

/// Those from addresses that are known, or from those that are not, oldest first. One told
/// to give up is no more here, though its place is held until its socket is gone.
#[derive(Default)]
struct Line {
    of: HashMap<Site, VecDeque<Waiting>>,
    all: usize,
    next: u64,
}

impl Line {
    fn remove(&mut self, site: Site, nth: u64) {
        let Some(of_site) = self.of.get_mut(&site) else { return };
        let before = of_site.len();
        of_site.retain(|one| one.nth != nth);
        self.all = self.all.saturating_sub(before.saturating_sub(of_site.len()));
        if of_site.is_empty() {
            self.of.remove(&site);
        }
    }

    fn count_of(&self, site: Site) -> usize {
        self.of.get(&site).map_or(0, VecDeque::len)
    }

    /// Tells the oldest of the site that has the most to give up, of several the one
    /// whose oldest came first; `false` where none has more than `most`.
    fn make_room(&mut self, most: usize) -> bool {
        let oldest = self.of.iter().filter_map(|(site, of_site)| {
            Some((of_site.len(), std::cmp::Reverse(of_site.front()?.nth), *site))
        });
        let heaviest = oldest.max_by_key(|(len, first, _)| (*len, *first));
        let Some((len, std::cmp::Reverse(nth), heaviest)) = heaviest else { return false };
        if len <= most {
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
        let one = Waiting { nth, given_up: given_up.clone() };
        self.of.entry(site).or_default().push_back(one);
        self.all = self.all.saturating_add(1);
        (nth, given_up)
    }
}

#[derive(Default)]
struct Lines {
    known: Line,
    strangers: Line,
}

impl Lines {
    fn line(&mut self, is_known: bool) -> &mut Line {
        if is_known {
            &mut self.known
        } else {
            &mut self.strangers
        }
    }
}

/// The places of the accepted connections being secured.
pub(super) struct Securings {
    all: Arc<Semaphore>,
    max: usize,
    of_strangers: Arc<Semaphore>,
    max_strangers: usize,
    lines: Arc<Mutex<Lines>>,
}

impl Securings {
    pub fn new(limits: &StreamLimits) -> Self {
        Self {
            all: Arc::new(places(limits.max_securing)),
            max: limits.max_securing.min(Semaphore::MAX_PERMITS),
            of_strangers: Arc::new(places(limits.max_securing_unknown)),
            max_strangers: limits.max_securing_unknown,
            lines: Arc::default(),
        }
    }

    pub fn max(&self) -> usize {
        self.max
    }

    pub fn count(&self) -> usize {
        self.max.saturating_sub(self.all.available_permits())
    }

    /// One from `address`, which `is_known` to be some peer's; `None` where there is no
    /// place for it. One of a known address makes way only for an address that would
    /// still have fewer: those that come back together let each other end.
    pub fn enter(&self, address: IpAddr, is_known: bool) -> Option<Entered> {
        let site = Site::of(address);
        let mut lines = poison::securings(&self.lines);
        let own = lines.line(is_known).count_of(site);
        let is_full = lines.known.all.saturating_add(lines.strangers.all) >= self.max;
        let may_enter = if !is_known && lines.strangers.all >= self.max_strangers {
            lines.strangers.make_room(own)
        } else if is_full {
            lines.known.make_room(own.saturating_add(1))
                || (!is_known && lines.strangers.make_room(own))
        } else {
            true
        };
        if !may_enter {
            return None;
        }
        let (nth, given_up) = lines.line(is_known).add(site);
        drop(lines);
        let listed = Listed { lines: self.lines.clone(), is_known, site, nth };
        Some(Entered { listed, given_up })
    }

    /// The place of one that `entered`, waited for while the one that gives it up lets
    /// go of it.
    pub async fn place(&self, listed: Listed) -> Option<Place> {
        let stranger = if listed.is_known {
            None
        } else {
            Some(self.of_strangers.clone().acquire_owned().await.ok()?)
        };
        let all = self.all.clone().acquire_owned().await.ok()?;
        Some(Place { _all: all, _stranger: stranger, _listed: listed })
    }
}

/// One that may wait for a place, and be told to give it up.
pub(super) struct Entered {
    pub listed: Listed,
    given_up: Arc<Notify>,
}

impl Entered {
    /// What resolves once another takes its place.
    pub fn given_up(&self) -> impl std::future::Future<Output = ()> + Send + 'static {
        let given_up = self.given_up.clone();
        async move { given_up.notified().await }
    }
}

/// Counted in its line until it is dropped, or told to give up.
pub(super) struct Listed {
    lines: Arc<Mutex<Lines>>,
    is_known: bool,
    site: Site,
    nth: u64,
}

impl Listed {
    fn lines(&self) -> MutexGuard<'_, Lines> {
        poison::securings(&self.lines)
    }
}

impl Drop for Listed {
    fn drop(&mut self) {
        self.lines().line(self.is_known).remove(self.site, self.nth);
    }
}

/// The place of one connection, given back when dropped: that among all first, so who
/// waits for that of a stranger finds both.
pub(super) struct Place {
    _all: OwnedSemaphorePermit,
    _stranger: Option<OwnedSemaphorePermit>,
    _listed: Listed,
}

#[cfg(test)]
#[path = "securings_tests.rs"]
mod tests;
