//! [`DrainWindow`]: how long a draining node still accepts a new call (the
//! accept window W, `B2BUA_DRAIN_ACCEPT_MS`), counted from the instant it
//! latched `Draining`. A proxy that has not read the drain yet, or a static
//! pool that learns it from the next probe answer only, may still send a new
//! INVITE that long; past it the node answers each with a bare 503, and no
//! clean drain exit is taken before it ends.

use std::sync::Mutex;
use std::time::Duration;

use tokio::time::Instant;

use crate::drain::AcceptWindow;

/// The latch instant and the window a drain opened on it.
#[derive(Debug, Default)]
pub(super) struct DrainWindow {
    inner: Mutex<Window>,
}

#[derive(Debug, Default, Clone, Copy)]
struct Window {
    since: Option<Instant>,
    accept: Option<Duration>,
}

impl DrainWindow {
    /// Record `now` as the latch instant; a later latch keeps the first.
    pub(super) fn latch(&self, now: Instant) {
        let mut window = self.lock();
        window.since.get_or_insert(now);
    }

    /// Accept new calls for `accept` after the latch instant; the first
    /// drain's window stands.
    pub(super) fn open(&self, accept: Duration) {
        let mut window = self.lock();
        window.accept.get_or_insert(accept);
    }

    /// The window at `now`: closed, refusing every new call, once latched,
    /// opened and `now` at or past its end; open before its end; unopened
    /// with no latch or no window, which refuses nothing.
    pub(super) fn at(&self, now: Instant) -> AcceptWindow {
        let window = *self.lock();
        match (window.since, window.accept) {
            (Some(since), Some(accept)) if now >= since + accept => AcceptWindow::Closed,
            (Some(_), Some(_)) => AcceptWindow::Open,
            _ => AcceptWindow::Unopened,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Window> {
        self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const W: Duration = Duration::from_millis(2_600);

    #[test]
    fn the_window_runs_from_the_first_latch() {
        let t0 = Instant::now();
        let window = DrainWindow::default();
        window.latch(t0);
        window.open(W);
        window.latch(t0 + Duration::from_secs(1));
        assert_eq!(window.at(t0 + W - Duration::from_millis(1)), AcceptWindow::Open, "inside W");
        assert_eq!(window.at(t0 + W), AcceptWindow::Closed, "at W: refused");
    }

    #[test]
    fn a_window_opened_before_the_latch_counts_from_the_latch() {
        let t0 = Instant::now();
        let window = DrainWindow::default();
        window.open(W);
        assert_eq!(window.at(t0 + W * 2), AcceptWindow::Unopened, "not latched");
        window.latch(t0 + W);
        assert_eq!(window.at(t0 + W * 2 - Duration::from_millis(1)), AcceptWindow::Open);
        assert_eq!(window.at(t0 + W * 2), AcceptWindow::Closed);
    }

    #[test]
    fn a_latch_with_no_window_refuses_nothing_and_the_first_window_stands() {
        let t0 = Instant::now();
        let window = DrainWindow::default();
        window.latch(t0);
        let late = t0 + Duration::from_secs(3_600);
        assert_eq!(window.at(late), AcceptWindow::Unopened, "no drain opened a window");
        window.open(W);
        window.open(Duration::ZERO);
        let inside = t0 + W - Duration::from_millis(1);
        assert_eq!(window.at(inside), AcceptWindow::Open, "the first window stands");
    }
}
