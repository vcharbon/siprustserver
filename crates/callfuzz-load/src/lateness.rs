//! How late a load generator's own process runs: when it was not run though it
//! had something due. What it reads as it is run again may have arrived at any
//! time since.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use sip_clock::Clock;

/// How often the process is seen to run, and how late it is past which it is
/// noted, in ms.
const TICK_MS: u64 = 5;

/// The times a process was not run: from when, until when. In the order they
/// came.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Stalls(Vec<(u64, u64)>);

impl Stalls {
    /// The earliest instant what was read at `at_ms` may have arrived at: where
    /// the process had just been run again, that at which it last ran.
    pub(crate) fn arrived_ms(&self, at_ms: u64) -> u64 {
        let next = self.0.partition_point(|(from_ms, _)| *from_ms < at_ms);
        let before = self.0.get(..next).and_then(<[_]>::last);
        let woke = before.filter(|(_, until_ms)| at_ms <= until_ms + TICK_MS);
        woke.map_or(at_ms, |(from_ms, _)| *from_ms)
    }

    /// The longest, in ms.
    pub(crate) fn worst_ms(&self) -> u64 {
        self.0.iter().map(|(from_ms, until_ms)| until_ms - from_ms).max().unwrap_or(0)
    }
}

/// The watch kept on this process while it runs.
#[derive(Debug, Default)]
pub(crate) struct Lateness(Mutex<Stalls>);

impl Lateness {
    /// A watch by `clock`, from now until no one holds it.
    pub(crate) fn watched(clock: Clock) -> Arc<Self> {
        let watch = Arc::new(Self::default());
        let kept = Arc::downgrade(&watch);
        tokio::spawn(async move {
            let now_ms = || u64::try_from(clock.now_ms()).unwrap_or(0);
            loop {
                let due_ms = now_ms() + TICK_MS;
                tokio::time::sleep(Duration::from_millis(TICK_MS)).await;
                let Some(watch) = kept.upgrade() else { return };
                watch.ran(due_ms, now_ms());
            }
        });
        watch
    }

    /// The process, due at `due_ms`, ran at `at_ms`.
    fn ran(&self, due_ms: u64, at_ms: u64) {
        if at_ms > due_ms + TICK_MS {
            self.0.lock().unwrap_or_else(PoisonError::into_inner).0.push((due_ms, at_ms));
        }
    }

    /// The times it was not run since `from_ms`.
    pub(crate) fn since(&self, from_ms: u64) -> Stalls {
        let stalls = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let first = stalls.0.partition_point(|(_, until_ms)| *until_ms < from_ms);
        Stalls(stalls.0.get(first..).unwrap_or_default().to_vec())
    }
}

#[cfg(test)]
impl From<(u64, u64)> for Stalls {
    fn from(stall: (u64, u64)) -> Self {
        Self(vec![stall])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_read_as_a_process_runs_again_may_have_come_since_it_last_ran() {
        let watch = Lateness::default();
        for (due_ms, at_ms) in [(100, 104), (200, 260), (300, 305), (400, 900)] {
            watch.ran(due_ms, at_ms);
        }
        let stalls = watch.since(0);
        let read = [104, 199, 200, 201, 262, 266, 305, 399, 905, 906];
        let came = [104, 199, 200, 200, 200, 266, 305, 399, 400, 906];
        assert_eq!(read.map(|at_ms| stalls.arrived_ms(at_ms)), came);
        assert_eq!((stalls.worst_ms(), watch.since(261).worst_ms()), (500, 500));
        assert_eq!(watch.since(901), Stalls::default());
    }

    /// The process kept busy by another task for 80 ms.
    #[tokio::test]
    async fn a_process_that_does_not_run_is_noted() {
        let clock = Clock::system();
        let watch = Lateness::watched(clock);
        tokio::time::sleep(Duration::from_millis(20)).await;
        std::thread::sleep(Duration::from_millis(80));
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!((60..500).contains(&watch.since(0).worst_ms()), "{watch:?}");
    }
}
