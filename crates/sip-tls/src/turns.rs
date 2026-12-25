//! Whose lists are read when: each authority's connections take turns of their own.

use std::collections::HashMap;
use std::sync::Arc;

use sip_net::stream::Insecure;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// The new connections of one authority judged at once.
const NEW: usize = 2;

/// The new ones that wait for that: a quarter of the connections a listener secures
/// at once ([`max_securing`](sip_net::stream::StreamLimits::max_securing)).
const WAITING: usize = 64;

/// The new ones of all authorities together that wait for it: half of those a listener
/// secures at once, so that checks that never answer leave room for whoever needs none.
const WAITING_OF_ALL: usize = 128;

/// The open ones judged again at once as something changed.
const AGAIN: usize = 1;

/// The turns of one authority's connections. Its lists may be long, and a change
/// has every open connection read them again: neither keeps another authority's
/// waiting, nor its own new ones.
#[derive(Clone)]
pub(crate) struct Turns {
    new: Arc<Semaphore>,
    waiting: Arc<Semaphore>,
    waiting_of_all: Arc<Semaphore>,
    again: Arc<Semaphore>,
}

/// A turn, over as it is dropped: by the judging that took it, which goes on when
/// its connection closes.
pub(crate) type Turn = OwnedSemaphorePermit;

#[expect(clippy::disallowed_methods, reason = "asked for the constants above alone")]
fn places(number: usize) -> Arc<Semaphore> {
    Arc::new(Semaphore::new(number))
}

impl Turns {
    fn new(waiting_of_all: &Arc<Semaphore>) -> Self {
        Self {
            new: places(NEW),
            waiting: places(WAITING),
            waiting_of_all: waiting_of_all.clone(),
            again: places(AGAIN),
        }
    }

    /// Those of each of `authorities`, by its label.
    pub fn of_each<'a>(authorities: impl Iterator<Item = &'a Arc<str>>) -> HashMap<Arc<str>, Self> {
        let of_all = places(WAITING_OF_ALL);
        authorities.map(|label| (label.clone(), Self::new(&of_all))).collect()
    }

    /// Makes `turns` those of `before`, for each authority of both, and all of them
    /// wait among the same.
    pub fn keep(turns: &mut HashMap<Arc<str>, Self>, before: &HashMap<Arc<str>, Self>) {
        let Some(of_all) = before.values().next().map(|one| one.waiting_of_all.clone()) else {
            return;
        };
        for (label, turns) in turns {
            match before.get(label) {
                Some(before) => *turns = before.clone(),
                None => turns.waiting_of_all = of_all.clone(),
            }
        }
    }

    /// Refused where too many wait already: each holds a place of the listener's. One
    /// this side `dialled` holds none of those, and waits with those of its authority
    /// alone.
    pub async fn of_a_new_one(&self, dialled: bool) -> Result<Turn, Insecure> {
        if let Ok(turn) = self.new.clone().try_acquire_owned() {
            return Ok(turn);
        }
        let waiting = self.waiting.clone().try_acquire_owned();
        let _waiting = waiting.map_err(|_| Insecure::Crowded)?;
        let of_all = (!dialled).then(|| self.waiting_of_all.clone().try_acquire_owned());
        let _of_all = of_all.transpose().map_err(|_| Insecure::Crowded)?;
        self.new.clone().acquire_owned().await.map_err(|_| Insecure::Fault)
    }

    pub async fn of_an_open_one(&self) -> Result<Turn, Insecure> {
        self.again.clone().acquire_owned().await.map_err(|_| Insecure::Fault)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Settings replaced over and over give nobody more places to wait in.
    #[test]
    fn an_authority_added_waits_among_all_the_others() {
        let labels: [Arc<str>; 2] = ["old".into(), "new".into()];
        let before = Turns::of_each(labels.iter().take(1));
        let mut after = Turns::of_each(labels.iter());
        Turns::keep(&mut after, &before);
        let of_all = |turns: &HashMap<Arc<str>, Turns>, label: &Arc<str>| {
            turns.get(label).expect("its turns").waiting_of_all.clone()
        };
        let [old, new] = &labels;
        assert!(Arc::ptr_eq(&of_all(&after, old), &of_all(&before, old)));
        assert!(Arc::ptr_eq(&of_all(&after, new), &of_all(&before, old)));
    }
}
