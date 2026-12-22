//! The limiter process's `/metrics` body: the limiter's own exposition
//! ([`call_limiter::LimiterMetrics::prometheus_text`]), then the runner's
//! ([`appended`]).

use metric_catalogue::Catalogue;

use crate::janitor;

/// Every family of the body, in order.
pub const CATALOGUE: Catalogue = Catalogue {
    binary: "call-limiter-runner",
    sections: &[
        call_limiter::FAMILIES,
        call_limiter::poison::FAMILIES,
        observe::counters::FAMILIES,
        janitor::FAMILIES,
    ],
};

/// The runner's sections of [`CATALOGUE`], the text the server appends to the
/// limiter's own at each scrape.
pub fn appended() -> String {
    janitor::prometheus_text()
}
