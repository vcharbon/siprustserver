//! The RFC 3261 timer values the harness's simulated endpoints keep (§17,
//! Table 4), over UDP. The harness owns its copy: a mutant of the stack's own
//! timers is judged against these values, never against itself.

use std::time::Duration;

const T1_MS: u64 = 500;

/// T1, the round-trip estimate: the first retransmit interval.
pub const T1: Duration = Duration::from_millis(T1_MS);

/// T2, the cap of a non-INVITE request's and an INVITE response's interval.
pub const T2: Duration = Duration::from_secs(4);

/// T4, the longest a message stays in the network: Timer I and Timer K.
pub const T4: Duration = Duration::from_secs(5);

/// 64·T1: Timers B, D, F, H, J, L and M over UDP.
pub const SIXTY_FOUR_T1: Duration = Duration::from_millis(64 * T1_MS);
