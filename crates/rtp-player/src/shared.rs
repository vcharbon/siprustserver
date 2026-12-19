//! The state a player's tasks share: the core's stream and listener, the far
//! address, the origin of the core's time, and the wake-up of a held play.
//! Every lock is held for one call into the core and never across an
//! `await`, and no task holds two at once.

use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use lock_poison::Recoveries;
use rtp_player_core::{Listener, Stream};
use tokio::sync::watch;
use tokio::time::Instant;

use crate::config::Far;
use crate::send_errors::SendErrors;

/// The player's named locks.
static LOCKS: Recoveries<3> =
    Recoveries::new(["rtp_player_stream", "rtp_player_listener", "rtp_player_far"]);

pub(crate) struct Shared {
    origin: Instant,
    stream: Mutex<Stream>,
    listener: Mutex<Listener>,
    far: Mutex<Option<Far>>,
    wake: watch::Sender<u64>,
    send_errors: SendErrors,
}

impl Shared {
    /// The state of `stream` and `listener`, whose time counts from
    /// `origin`.
    pub(crate) fn new(origin: Instant, stream: Stream, listener: Listener) -> Self {
        Self {
            origin,
            stream: Mutex::new(stream),
            listener: Mutex::new(listener),
            far: Mutex::new(None),
            wake: watch::Sender::new(0),
            send_errors: SendErrors::default(),
        }
    }

    /// The time since the origin, the core's `now`.
    pub(crate) fn now(&self) -> Duration {
        Instant::now().saturating_duration_since(self.origin)
    }

    pub(crate) fn stream(&self) -> MutexGuard<'_, Stream> {
        LOCKS.mutex(&self.stream, "rtp_player_stream")
    }

    pub(crate) fn listener(&self) -> MutexGuard<'_, Listener> {
        LOCKS.mutex(&self.listener, "rtp_player_listener")
    }

    pub(crate) fn far(&self) -> Option<Far> {
        *LOCKS.mutex(&self.far, "rtp_player_far")
    }

    pub(crate) fn set_far(&self, far: Far) {
        *LOCKS.mutex(&self.far, "rtp_player_far") = Some(far);
    }

    pub(crate) fn clear_far(&self) {
        *LOCKS.mutex(&self.far, "rtp_player_far") = None;
    }

    /// Wake every play waiting on a hold: the stream changed under it.
    pub(crate) fn wake(&self) {
        self.wake.send_modify(|generation| *generation = generation.wrapping_add(1));
    }

    /// The wake-ups from now on.
    pub(crate) fn wakes(&self) -> watch::Receiver<u64> {
        self.wake.subscribe()
    }

    pub(crate) fn send_failed(&self) {
        self.send_errors.add();
    }

    pub(crate) fn send_errors(&self) -> SendErrors {
        self.send_errors.clone()
    }
}
