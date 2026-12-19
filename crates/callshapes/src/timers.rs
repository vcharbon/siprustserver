//! The timers a generated call's talks and ceilings are derived from: the
//! RFC 3261 timers the harness endpoints keep ([`scenario_harness::rfc_timers`])
//! and the keepalive interval a harness B2BUA runs with. A talk outlives the
//! timer it is past by [`PAST`]; a ceiling waits out its timers with a stated
//! factor.

use std::time::Duration;

use scenario_harness::rfc_timers::SIXTY_FOUR_T1;

/// The keepalive interval a harness B2BUA runs with (`b2bua-harness` reads it).
pub const HARNESS_KEEPALIVE: Duration = Duration::from_secs(30);

/// How far a talk runs past the timer it outlives.
pub const PAST: Duration = Duration::from_secs(8);

/// A talk past the harness keepalive interval, so the system under test's
/// keepalive requests reach both parties mid-call.
pub const PAST_KEEPALIVE: Duration = HARNESS_KEEPALIVE.saturating_add(PAST);

/// A talk past the 64·T1 timeout of every PRACK or NOTIFY a silent party
/// leaves open, so the call outlives it (RFC 3261 §17.1.2.2).
pub const PAST_TIMER_F: Duration = SIXTY_FOUR_T1.saturating_add(PAST);

/// The wait a withheld ACK or PRACK allows for the give-up: 64·T1 (RFC 3261
/// §13.3.1.4, RFC 3262 §3), twice over.
pub const GIVE_UP_CEILING: Duration = SIXTY_FOUR_T1.saturating_mul(2);

/// The wait a call outliving an unanswered PRACK or NOTIFY allows: its talk
/// ([`PAST_TIMER_F`], under two 64·T1) and a third 64·T1 for the teardown.
pub const TIMER_F_CEILING: Duration = SIXTY_FOUR_T1.saturating_mul(3);

/// The wait a callee leaving the keepalive unanswered allows for the system
/// under test's give-up: the keepalive interval and its 64·T1 Timer F, half
/// as much again.
pub const KEEPALIVE_GIVE_UP_CEILING: Duration =
    match HARNESS_KEEPALIVE.saturating_add(SIXTY_FOUR_T1).saturating_mul(3).checked_div(2) {
        Some(ceiling) => ceiling,
        None => Duration::MAX,
    };
