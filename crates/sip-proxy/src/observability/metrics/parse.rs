//! The datagrams the parser refused or panicked on, dropped unanswered,
//! answered with a stateless 400, 415 or 505, or dropped by the cap on
//! those answers; those whose handling panicked behind the parse; and the turns
//! that panicked under the proxy's own requests.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

use sip_txn::TransactionMetrics;

use super::super::catalogue as c;
use super::ProxyMetrics;

#[derive(Default)]
pub(super) struct ParseCounts {
    panics: AtomicU64,
    handling_panics: AtomicU64,
    probe_txn: OnceLock<TransactionMetrics>,
    notifier_txn: OnceLock<TransactionMetrics>,
    errors: AtomicU64,
    answered: AtomicU64,
    capped: AtomicU64,
}

impl ParseCounts {
    pub(super) fn render(&self, s: &mut String) {
        let load = |a: &AtomicU64| a.load(Ordering::Relaxed);
        c::PARSE_PANICS.render_value(s, load(&self.panics));
        c::HANDLING_PANICS.render_value(s, load(&self.handling_panics));
        c::TXN_TURN_PANICS.render_value(s, self.txn_turn_panics());
        c::PARSE_ERRORS.render_value(s, load(&self.errors));
        c::PARSE_REFUSALS_ANSWERED.render_value(s, load(&self.answered));
        c::PARSE_REFUSALS_CAPPED.render_value(s, load(&self.capped));
    }

    fn layers(&self) -> impl Iterator<Item = &TransactionMetrics> {
        [&self.probe_txn, &self.notifier_txn].into_iter().filter_map(OnceLock::get)
    }

    fn txn_turn_panics(&self) -> u64 {
        self.layers().map(TransactionMetrics::turn_panics).sum()
    }
}

impl ProxyMetrics {
    /// One inbound datagram the parser panicked on, dropped.
    pub fn record_parse_panic(&self) {
        self.parse.panics.fetch_add(1, Ordering::Relaxed);
    }

    pub fn parse_panics(&self) -> u64 {
        self.parse.panics.load(Ordering::Relaxed)
    }

    /// One message whose handling panicked behind the parse, dropped.
    pub fn record_handling_panic(&self) {
        self.parse.handling_panics.fetch_add(1, Ordering::Relaxed);
    }

    pub fn handling_panics(&self) -> u64 {
        self.parse.handling_panics.load(Ordering::Relaxed)
    }

    /// Counts the turns that panic under the health probe with the proxy's.
    pub(crate) fn watch_probe(&self, txn: &TransactionMetrics) {
        let _ = self.parse.probe_txn.set(txn.clone());
    }

    /// Counts the turns that panic under the dead notifier with the proxy's.
    pub(crate) fn watch_notifier(&self, txn: &TransactionMetrics) {
        let _ = self.parse.notifier_txn.set(txn.clone());
    }

    /// What panicked of the proxy and was contained: the parse of a datagram, the
    /// handling of a message, a turn under a request of its own.
    pub fn contained_panics(&self) -> u64 {
        let parsed = self.parse.layers().map(TransactionMetrics::parse_panics).sum::<u64>();
        self.parse_panics() + self.handling_panics() + self.parse.txn_turn_panics() + parsed
    }

    /// One inbound datagram the parser refused, dropped unanswered.
    pub fn record_parse_error(&self) {
        self.parse.errors.fetch_add(1, Ordering::Relaxed);
    }

    pub fn parse_errors(&self) -> u64 {
        self.parse.errors.load(Ordering::Relaxed)
    }

    /// One refused request answered with a stateless 400, 415 or 505.
    pub fn record_parse_refusal_answered(&self) {
        self.parse.answered.fetch_add(1, Ordering::Relaxed);
    }

    pub fn parse_refusals_answered(&self) -> u64 {
        self.parse.answered.load(Ordering::Relaxed)
    }

    /// One answerable refused request dropped by the cap on those answers.
    pub fn record_parse_refusal_capped(&self) {
        self.parse.capped.fetch_add(1, Ordering::Relaxed);
    }

    pub fn parse_refusals_capped(&self) -> u64 {
        self.parse.capped.load(Ordering::Relaxed)
    }
}
