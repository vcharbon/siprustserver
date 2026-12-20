//! The network between a party and the system: an ordered chain of hops that
//! what the party sends crosses, and the address translator it may stand
//! behind. The chain loses, delays and repeats datagrams and never reads one,
//! so any traffic crosses it; a hop kind is one variant of [`Hop`] and its
//! arm in [`chain`].
//!
//! A [`PathEndpoint`] stands around the endpoints it sends from, so a
//! recording of those holds what left the path, never what was lost on it.

mod chain;
mod endpoint;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::time::Instant;

pub use endpoint::PathEndpoint;

/// One hop, crossed by what the party sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hop {
    /// Loses `percent` of the datagrams, in runs of `burst`.
    Loss { percent: u8, burst: u8 },
    /// Holds each datagram for `by` and up to `jitter` more, so one may
    /// overtake another.
    Delay { by: Duration, jitter: Duration },
    /// Sends `percent` of the datagrams twice.
    Duplicate { percent: u8 },
}

/// A party's path, shared by every socket of it.
#[derive(Debug, Clone, Default)]
pub struct Path(Arc<Shared>);

#[derive(Debug, Default)]
struct Shared {
    hops: Vec<Hop>,
    /// Nothing enters from an address nothing left to (RFC 4787 §5,
    /// address and port dependent filtering).
    filtered: bool,
    /// Nothing leaves before this instant.
    cut_until: Mutex<Option<Instant>>,
    /// How many times the translator changed the party's public ports.
    rebinds: AtomicUsize,
    rebound: Notify,
}

impl Path {
    /// The path over `hops`, in the order a datagram the party sends
    /// crosses them, its translator keeping out what nothing was sent to
    /// where `filtered`.
    pub fn new(hops: Vec<Hop>, filtered: bool) -> Self {
        Self(Arc::new(Shared { hops, filtered, ..Shared::default() }))
    }

    /// Loses everything the party sends for `lasts` from now.
    pub fn cut(&self, lasts: Duration) {
        let until = Instant::now() + lasts;
        let mut cut = self.0.cut_until.lock().unwrap_or_else(PoisonError::into_inner);
        *cut = (*cut).max(Some(until));
    }

    /// Moves each socket of the party to its next public port. What is sent
    /// to the one before no longer enters.
    pub fn rebind(&self) {
        self.0.rebinds.fetch_add(1, Ordering::AcqRel);
        self.0.rebound.notify_waiters();
    }

    fn is_cut(&self) -> bool {
        let until = *self.0.cut_until.lock().unwrap_or_else(PoisonError::into_inner);
        until.is_some_and(|until| Instant::now() < until)
    }

    fn rebinds(&self) -> usize {
        self.0.rebinds.load(Ordering::Acquire)
    }
}

#[cfg(test)]
mod tests;
