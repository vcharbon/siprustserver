//! Which events of the layer's outputs its consumer is done with, read by who waits for
//! what a link carried ([`leave`](super::leave)). An event is handled once the consumer asks
//! for another one, from whichever output: the one consumer takes them all in turn.

use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::{Acquire, Relaxed, Release};

/// The outputs of the layer.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Output {
    Events,
    Unattributed,
    Keepalive,
}

#[derive(Default)]
struct Passed {
    entered: AtomicU64,
    taken: AtomicU64,
    handled: AtomicU64,
}

/// How many events passed each output.
#[derive(Default)]
pub(crate) struct Handled([Passed; 3]);

/// How many events had entered each output at one instant.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Mark([u64; 3]);

impl Handled {
    fn of(&self, output: Output) -> &Passed {
        let [events, unattributed, keepalive] = &self.0;
        match output {
            Output::Events => events,
            Output::Unattributed => unattributed,
            Output::Keepalive => keepalive,
        }
    }

    /// One event is in `output`. Producer only.
    pub(crate) fn entered(&self, output: Output) {
        self.of(output).entered.fetch_add(1, Release);
    }

    /// The consumer took one event from `output`.
    pub(crate) fn taken(&self, output: Output) {
        self.of(output).taken.fetch_add(1, Relaxed);
    }

    /// The consumer asks for another event.
    pub(crate) fn asks_for_more(&self) {
        for passed in &self.0 {
            passed.handled.store(passed.taken.load(Relaxed), Release);
        }
    }

    /// What entered so far.
    pub(crate) fn mark(&self) -> Mark {
        Mark(self.0.each_ref().map(|passed| passed.entered.load(Acquire)))
    }

    /// Whether all that `mark` counts is handled.
    pub(crate) fn is_past(&self, mark: Mark) -> bool {
        self.0.iter().zip(mark.0).all(|(passed, count)| passed.handled.load(Acquire) >= count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_event_of_any_output_is_handled_once_the_consumer_is_back() {
        for output in [Output::Events, Output::Unattributed, Output::Keepalive] {
            let handled = Handled::default();
            assert!(handled.is_past(handled.mark()), "nothing entered");
            handled.entered(output);
            let mark = handled.mark();
            handled.asks_for_more();
            assert!(!handled.is_past(mark), "{output:?}: it waits");
            handled.taken(output);
            assert!(!handled.is_past(mark), "{output:?}: it is being handled");
            handled.asks_for_more();
            assert!(handled.is_past(mark), "{output:?}");
            handled.entered(output);
            assert!(handled.is_past(mark), "{output:?}: a later one is not counted");
        }
    }
}
