//! The bound on a loop that only panics (ADR-0051 §5): it serves nothing while its probes
//! may read it idle, so [`PanicRun`] ends it, for its process to restart.

use std::any::Any;
use std::collections::HashSet;
use std::panic::resume_unwind;
use std::time::Duration;

use tokio::time::Instant;

/// The calls in a row, a message of each panicking, that end the loop: few enough that a loop
/// broken under traffic ends within seconds.
const FATAL_CALLS_IN_A_ROW: usize = 32;

/// How far apart two panics of one run are at most, 64·T1: every copy of the message that drew
/// the first is spent by then (RFC 3261 §17.1.1.2, §17.1.2.2).
const RUN_SPACING: Duration = Duration::from_millis(64 * 500);

/// How a loop's handling of one message, or of one event, ended.
pub enum Handled {
    /// A message of a call is queued, routed, answered or dropped.
    Served,
    /// So is what shows no call served: a peer's supervision, what the process raises itself,
    /// what is held for later.
    Taken,
    /// The handling unwound with `panic`, on what is of `call`: `None` where none reads.
    Panicked { panic: Box<dyn Any + Send>, call: Option<String> },
}

/// The calls whose message the loop panicked on since it last served another, each panic at
/// most 64·T1 behind the one before. A call counts once for each name its loop reads
/// it by, however many of its messages panic, so none ends the loop the others share; what no
/// call reads of counts as one. A message served of a call outside the run ends it. What
/// reaches a loop that serves no other call leaves it as it stands: the rest of a call of the
/// run, and what is [`Taken`](Handled::Taken).
pub struct PanicRun {
    calls: HashSet<Option<String>>,
    last: Option<Instant>,
    ending: &'static str,
}

impl PanicRun {
    /// No run yet, of a loop whose end by one is logged as `ending`.
    pub fn new(ending: &'static str) -> Self {
        Self { calls: HashSet::new(), last: None, ending }
    }

    /// Whether a message served may end the run: its call is read for that alone.
    pub fn is_on(&self) -> bool {
        !self.calls.is_empty()
    }

    /// Note how a handling ended, of a message of the call `call` reads; the panic that makes
    /// the run 32 calls long goes on.
    pub fn note(&mut self, handled: Handled, call: impl FnOnce() -> Option<String>) {
        let (panic, call) = match handled {
            Handled::Served => {
                if self.is_on() && !self.calls.contains(&call()) {
                    self.calls.clear();
                }
                return;
            }
            Handled::Taken => return,
            Handled::Panicked { panic, call } => (panic, call),
        };
        let now = Instant::now();
        if self.last.is_some_and(|last| now.duration_since(last) > RUN_SPACING) {
            self.calls.clear();
        }
        self.last = Some(now);
        self.calls.insert(call);
        if self.calls.len() >= FATAL_CALLS_IN_A_ROW {
            tracing::error!(calls_in_a_row = self.calls.len(), "{}", self.ending);
            resume_unwind(panic);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::panic::{catch_unwind, AssertUnwindSafe};

    use super::*;

    impl PanicRun {
        /// Whether the loop goes on behind a panic of each of `calls`.
        fn outlives(&mut self, calls: std::ops::Range<usize>) -> bool {
            let mut note = |call: usize| {
                let handled = Handled::Panicked { panic: Box::new("lost"), call: name(call) };
                self.note(handled, || None);
            };
            catch_unwind(AssertUnwindSafe(|| calls.for_each(&mut note))).is_ok()
        }
    }

    fn name(call: usize) -> Option<String> {
        Some(format!("call-{call}"))
    }

    #[tokio::test(start_paused = true)]
    async fn the_thirty_second_call_in_a_row_ends_the_loop_with_its_panic() {
        let mut run = PanicRun::new("it ends");
        for _ in 0..3 {
            assert!(run.outlives(0..31), "a call counts once");
        }
        let handled = Handled::Panicked { panic: Box::new("the last"), call: None };
        let ended = catch_unwind(AssertUnwindSafe(|| run.note(handled, || None)));
        assert_eq!(ended.expect_err("it ends").downcast_ref(), Some(&"the last"));
    }

    #[tokio::test(start_paused = true)]
    async fn only_a_message_served_of_another_call_ends_the_run() {
        let mut run = PanicRun::new("it ends");
        assert!(run.outlives(0..31));
        run.note(Handled::Served, || name(100));
        assert!(run.outlives(31..62), "the call served ended the run");
        run.note(Handled::Taken, || name(100));
        run.note(Handled::Served, || name(37));
        assert!(!run.outlives(62..63), "neither ended the run");
    }

    /// Panics more than 64·T1 behind the last one are another run.
    #[tokio::test(start_paused = true)]
    async fn a_run_long_past_is_forgotten() {
        let mut run = PanicRun::new("it ends");
        assert!(run.outlives(0..31));
        tokio::time::advance(RUN_SPACING + Duration::from_millis(1)).await;
        assert!(run.outlives(31..62));
        tokio::time::advance(RUN_SPACING).await;
        assert!(!run.outlives(62..63), "the second run goes on");
    }
}
