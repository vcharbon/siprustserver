//! The process panic hook: a panic is passed to the hook that was installed
//! before (the default one prints the message, the location and, when asked,
//! a backtrace) at most once per source location per [`REPORT_INTERVAL`];
//! the others at that location are only counted ([`counters::PANICS_REPEATED`]).
//! A panic a shared loop catches (ADR-0051 §5) can repeat at a peer's
//! datagram rate, and the default hook writes stderr synchronously on the
//! panicking task: one report per site per interval is the evidence, the
//! repeats are a count, and a later panic at the same site is still reported
//! once the interval has passed. A process logging through the lossy writer
//! reports through it too ([`through`]): a panicking thread never waits on a
//! stderr nobody reads.

use std::backtrace::{Backtrace, BacktraceStatus};
use std::collections::HashMap;
use std::io::Write;
use std::panic::{Location, PanicHookInfo};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use tracing_subscriber::fmt::MakeWriter;

use crate::counters;
use crate::writer::LossyStdout;

/// How long a reported site's further panics are only counted.
pub const REPORT_INTERVAL: Duration = Duration::from_secs(60);

/// When each source location last reported a panic. Bounded by the code, not
/// by input: a location is a panic site compiled into the binary.
#[derive(Debug)]
pub struct PerLocation {
    interval: Duration,
    reported: Mutex<HashMap<(String, u32, u32), Instant>>,
}

impl PerLocation {
    /// A rate limit of one report per site per `interval`.
    pub fn new(interval: Duration) -> Self {
        Self { interval, reported: Mutex::new(HashMap::new()) }
    }

    /// Whether a panic at `location` at `now` is reported; one that is not is
    /// counted.
    pub fn report(&self, location: &Location<'_>, now: Instant) -> bool {
        let key = (location.file().to_owned(), location.line(), location.column());
        #[expect(clippy::disallowed_methods, reason = "poison recovered on the spot, in a hook")]
        let mut reported = self.reported.lock().unwrap_or_else(PoisonError::into_inner);
        let due = reported
            .get(&key)
            .is_none_or(|last| now.saturating_duration_since(*last) >= self.interval);
        if due {
            reported.insert(key, now);
        } else {
            counters::bump(&counters::PANICS_REPEATED);
        }
        due
    }
}

/// Install the hook over the one in place, one report per site per
/// [`REPORT_INTERVAL`] on the system clock. A panic with no location is
/// always reported.
pub fn install() {
    install_with(REPORT_INTERVAL, Instant::now);
}

/// [`install`] with the interval and the clock given.
pub fn install_with(interval: Duration, now: impl Fn() -> Instant + Send + Sync + 'static) {
    let previous = std::panic::take_hook();
    let limit = PerLocation::new(interval);
    std::panic::set_hook(Box::new(move |info| {
        if info.location().is_none_or(|location| limit.report(location, now())) {
            previous(info);
        }
    }));
}

/// A panic hook that writes the report the default hook writes, the
/// panicking thread's name, the message and its location, and the backtrace
/// when one is captured, as one line through `writer`, tail-dropped and
/// counted like any line when the writer's queue is full.
pub(crate) fn through(writer: LossyStdout) -> impl Fn(&PanicHookInfo<'_>) + Send + Sync + 'static {
    move |info| {
        let mut line = writer.make_writer();
        let thread = std::thread::current();
        let name = thread.name().unwrap_or("<unnamed>");
        let _ = writeln!(line, "thread '{name}' {info}");
        let backtrace = Backtrace::capture();
        if backtrace.status() == BacktraceStatus::Captured {
            let _ = writeln!(line, "{backtrace}");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    /// A sink the test reads once the writer has ended.
    #[derive(Clone, Default)]
    struct Written(Arc<Mutex<Vec<u8>>>);

    impl Write for Written {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(data);
            Ok(data.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// A panic reported through the lossy writer reaches its sink, named by
    /// its thread, its message and its location.
    #[test]
    fn a_panic_is_reported_through_the_lossy_writer() {
        let written = Written::default();
        let (make, guard) = crate::writer::spawn_into(written.clone(), 16).unwrap();
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(through(make.clone())));
        let panicked = std::thread::Builder::new()
            .name("panicking".into())
            .spawn(|| panic!("probe: reported through the writer"))
            .unwrap()
            .join();
        std::panic::set_hook(previous);
        drop(guard);
        drop(make);
        assert!(panicked.is_err());
        let text = String::from_utf8(written.0.lock().unwrap().clone()).unwrap();
        assert!(text.contains("thread 'panicking' panicked at"), "{text}");
        assert!(text.contains("panic_report.rs"), "{text}");
        assert!(text.contains("probe: reported through the writer"), "{text}");
    }

    #[track_caller]
    fn here() -> &'static Location<'static> {
        Location::caller()
    }

    #[test]
    fn a_site_reports_once_per_interval_and_its_repeats_are_counted() {
        let limit = PerLocation::new(Duration::from_secs(60));
        let (site, other) = (here(), here());
        let t0 = Instant::now();
        let before = counters::get(&counters::PANICS_REPEATED);
        assert!(limit.report(site, t0), "the first panic at a site is reported");
        assert!(!limit.report(site, t0 + Duration::from_secs(1)), "a repeat inside is not");
        assert!(!limit.report(site, t0 + Duration::from_secs(59)));
        assert!(limit.report(other, t0 + Duration::from_secs(1)), "another site on its own");
        assert!(limit.report(site, t0 + Duration::from_secs(60)), "past the interval, again");
        assert_eq!(counters::get(&counters::PANICS_REPEATED) - before, 2);
    }
}
