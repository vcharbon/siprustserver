//! The RFC 3261 transaction timers at their defaults over UDP (§17, Table 4),
//! the one place the load generator states them.

use std::time::Duration;

/// T1: the round-trip estimate, and a request's first retransmit interval.
pub(crate) const T1: Duration = Duration::from_millis(500);

/// T2: the cap of a non-INVITE request's and a 2xx's retransmit interval.
pub(crate) const T2: Duration = Duration::from_secs(4);

/// 64·T1: Timers B, F and H, a transaction's lifetime (§17.1.1.2, §17.1.2.2,
/// §17.2.1).
pub(crate) const T1_64: Duration = T1.saturating_mul(64);
