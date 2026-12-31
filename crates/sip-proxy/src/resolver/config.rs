//! The named-target resolver's cache and concurrency policy.

#[derive(Debug, Clone, Copy)]
pub struct ResolverConfig {
    /// How long a successful resolution is served from cache.
    pub positive_ttl_ms: u64,
    /// How long a FAILED resolution short-circuits further lookups.
    pub negative_ttl_ms: u64,
    /// Cache size cap (names are wire-influenceable; see [`crate::resolver`]).
    pub max_entries: usize,
    /// The most lookups running for names with no address yet, each counted
    /// until it returns, past its bound included. The refresh of a name in use
    /// is not one of them: its number is bounded by the names cached.
    pub max_in_flight: usize,
    /// The most lookups running for one call, the refreshes of the names it
    /// alone uses included.
    pub max_per_call: usize,
    /// The bound on one name lookup (see [`crate::resolver`]).
    pub lookup_timeout_ms: u64,
    /// The most packets held on one name's in-flight resolve, the one that
    /// started it included.
    pub max_waiting_per_name: usize,
    /// The most of them that are one call's.
    pub max_waiting_per_call: usize,
}

impl Default for ResolverConfig {
    fn default() -> Self {
        Self {
            positive_ttl_ms: 60_000,
            negative_ttl_ms: 5_000,
            max_entries: 4096,
            max_in_flight: 64,
            max_per_call: 4,
            lookup_timeout_ms: 2_000,
            max_waiting_per_name: 32,
            max_waiting_per_call: 8,
        }
    }
}

impl ResolverConfig {
    /// When the proactive refresh fires, relative to a positive store:
    /// `positive_ttl − margin`, margin = min(ttl/4, 5 s). Both the margin and
    /// the delay are clamped ≥ 1 ms so degenerate tiny TTLs still schedule
    /// (a refresh landing at/after expiry idle-stops harmlessly).
    pub(crate) fn refresh_after_ms(&self) -> u64 {
        let margin = (self.positive_ttl_ms / 4).clamp(1, 5_000);
        self.positive_ttl_ms.saturating_sub(margin).max(1)
    }
}
