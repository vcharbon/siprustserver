//! The reads of the counters of the datagrams the parser refused, and of the
//! turns that panicked.

use std::sync::atomic::Ordering;

use super::TransactionMetrics;

impl TransactionMetrics {
    /// Inbound packets the parser refused and the layer dropped unanswered
    /// (counter).
    pub fn parse_errors(&self) -> u64 {
        self.inner.parse_errors.load(Ordering::Relaxed)
    }

    /// Refused requests answered with a stateless 400, 415 or 505 (counter).
    pub fn parse_refusals_answered(&self) -> u64 {
        self.inner.parse_refusals_answered.load(Ordering::Relaxed)
    }

    /// Answerable refused requests dropped by the cap on those answers
    /// (counter).
    pub fn parse_refusals_capped(&self) -> u64 {
        self.inner.parse_refusals_capped.load(Ordering::Relaxed)
    }

    /// Inbound packets the parser panicked on and dropped (counter).
    pub fn parse_panics(&self) -> u64 {
        self.inner.parse_panics.load(Ordering::Relaxed)
    }

    /// Count an inbound packet the parser panicked on, the layer untouched.
    #[cfg(feature = "testkit")]
    pub fn count_parse_panic(&self) {
        self.inner.parse_panics.fetch_add(1, Ordering::Relaxed);
    }

    /// Turns of the layer's loop that panicked, each costing the transaction it was
    /// for (counter).
    pub fn turn_panics(&self) -> u64 {
        self.inner.turn_panics.load(Ordering::Relaxed)
    }
}
