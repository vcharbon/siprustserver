//! The loop-liveness env grammar.
//!
//! | variable | meaning | default |
//! |---|---|---|
//! | `B2BUA_LOOP_STALL_MS` | how long one turn of the transaction owner or router may run before the loop reads stalled | 10000 |
//! | `B2BUA_LOOP_EXIT_MS` | how long one such turn may run before the worker exits non-zero | the larger of 15000 and `B2BUA_LOOP_STALL_MS` + 5000 |
//!
//! A stalled loop turns `/ready` and `/healthz` to 503. No turn waits on
//! anything of one call: not its lock, its thaw catch-up, its outbox or its
//! decision (ADR-0033 §4). What a turn waits for is a round trip to the
//! transaction owner or to the timer driver, themselves such loops, so neither
//! threshold depends on a per-call bound. A stall threshold a healthy worker
//! may pass refuses boot: an idle router stamps its pulse once per
//! [`ROUTER_TICK`], and the threshold sits above [`IDLE_TICKS`] of them.
//!
//! A loop that stays stalled ends the process, its limiter release flush and
//! CDR close bounded as for a loop task that ended (`shutdown`). The exit
//! threshold sits above the stall threshold, so the worker reads not ready
//! before it goes; one that does not refuses boot. Past the livenessProbe's own
//! bound (three misses 10 s apart) the probe ends the stall first.
//!
//! CPU starvation sets the defaults, a starved worker's turns running long: a
//! lower stall threshold would read a worker that still serves its calls not
//! ready, a lower exit threshold would end it. The `cpu_starve` chaos primitive
//! caps the container's cgroup at 0.5 CPU per 100 ms period, a quota
//! every runnable thread shares, so with N runtime threads busy one turn's
//! thread gets about 0.5/N of a CPU. At 10 s a turn reads stalled only when its
//! own work needs more than 5/N CPU-seconds, 625 ms with 8 busy threads; at the
//! 15 s exit, more than 7.5/N, 937 ms; one SIP event, timer firing or sweep
//! takes milliseconds.
//!
//! Unset or blank takes the default; zero, or a value that is not a count of
//! milliseconds, refuses boot.

use std::time::Duration;

use b2bua::router::ROUTER_TICK;

use crate::stated;

/// The default stall threshold.
pub const DEFAULT_LOOP_STALL: Duration = Duration::from_millis(10_000);

/// The default exit threshold when the stall threshold leaves room.
pub const DEFAULT_LOOP_EXIT: Duration = Duration::from_millis(15_000);

/// The margin the default exit threshold leaves above the stall threshold.
const DEFAULT_EXIT_ABOVE_STALL: Duration = Duration::from_millis(5_000);

/// The router ticks a stall threshold sits above: an idle router's pulse is up
/// to one tick old, and the rest is how late a busy node may run the next.
const IDLE_TICKS: u32 = 4;

/// The stall threshold `lookup` states, else the default. An unparsable or
/// zero value is an `Err` naming it.
pub(crate) fn loop_stall_from_lookup(
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<Duration, String> {
    const KEY: &str = "B2BUA_LOOP_STALL_MS";
    let Some(v) = stated(lookup(KEY)) else {
        return Ok(DEFAULT_LOOP_STALL);
    };
    match v.trim().parse::<u64>() {
        Ok(0) => Err(format!("{KEY}=0: a loop would read stalled on every turn")),
        Ok(ms) => Ok(Duration::from_millis(ms)),
        Err(e) => Err(format!("{KEY}={v:?}: {e}")),
    }
}

/// The exit threshold `lookup` states, the default derived from `loop_stall`.
/// An unparsable or zero value is an `Err` naming it.
pub(crate) fn loop_exit_from_lookup(
    lookup: impl Fn(&str) -> Option<String>,
    loop_stall: Duration,
) -> Result<Duration, String> {
    const KEY: &str = "B2BUA_LOOP_EXIT_MS";
    let Some(v) = stated(lookup(KEY)) else {
        return Ok(DEFAULT_LOOP_EXIT.max(loop_stall + DEFAULT_EXIT_ABOVE_STALL));
    };
    match v.trim().parse::<u64>() {
        Ok(0) => Err(format!("{KEY}=0: a worker would exit on every turn")),
        Ok(ms) => Ok(Duration::from_millis(ms)),
        Err(e) => Err(format!("{KEY}={v:?}: {e}")),
    }
}

/// `Err` when `loop_exit` is not above `loop_stall`: a worker would exit
/// reading ready.
pub(crate) fn check_loop_exit(loop_exit: Duration, loop_stall: Duration) -> Result<(), String> {
    if loop_exit > loop_stall {
        return Ok(());
    }
    Err(format!(
        "B2BUA_LOOP_EXIT_MS={} must exceed B2BUA_LOOP_STALL_MS={}: a worker would exit before it \
         reads not ready",
        loop_exit.as_millis(),
        loop_stall.as_millis()
    ))
}

/// `Err` when `loop_stall` is not above [`IDLE_TICKS`] router ticks: an idle
/// worker would read stalled.
pub(crate) fn check_idle_stall(loop_stall: Duration) -> Result<(), String> {
    let floor = ROUTER_TICK * IDLE_TICKS;
    if loop_stall > floor {
        return Ok(());
    }
    Err(format!(
        "B2BUA_LOOP_STALL_MS={} must exceed {}, {IDLE_TICKS} router ticks of {} ms: an idle \
         worker would read stalled",
        loop_stall.as_millis(),
        floor.as_millis(),
        ROUTER_TICK.as_millis()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: Duration = Duration::from_millis(1);
    const STALL: Duration = Duration::from_millis(10_000);

    fn from(value: Option<&str>) -> Result<Duration, String> {
        loop_stall_from_lookup(|_| value.map(str::to_string))
    }

    #[test]
    fn unset_or_blank_takes_the_default_and_a_stated_value_is_taken() {
        assert_eq!(from(None), Ok(STALL));
        assert_eq!(from(Some(" ")), Ok(STALL));
        assert_eq!(from(Some("8000")), Ok(Duration::from_millis(8_000)));
    }

    #[test]
    fn zero_or_a_value_that_is_not_milliseconds_refuses_boot() {
        assert!(from(Some("0")).is_err());
        assert!(from(Some("5s")).is_err());
    }

    fn exit_from(value: Option<&str>, stall: Duration) -> Result<Duration, String> {
        loop_exit_from_lookup(|_| value.map(str::to_string), stall)
    }

    #[test]
    fn the_exit_threshold_defaults_above_the_stall_threshold_and_a_stated_value_is_taken() {
        assert_eq!(exit_from(None, STALL), Ok(Duration::from_millis(15_000)));
        assert_eq!(exit_from(Some(" "), STALL), Ok(Duration::from_millis(15_000)));
        let long = Duration::from_millis(14_000);
        assert_eq!(exit_from(None, long), Ok(Duration::from_millis(19_000)));
        assert_eq!(exit_from(Some("20000"), long), Ok(Duration::from_millis(20_000)));
        assert!(exit_from(Some("0"), long).is_err());
        assert!(exit_from(Some("15s"), long).is_err());
    }

    #[test]
    fn an_exit_threshold_not_above_the_stall_threshold_refuses_boot() {
        assert_eq!(check_loop_exit(STALL + MS, STALL), Ok(()));
        let refused = check_loop_exit(STALL, STALL).unwrap_err();
        for stated in ["B2BUA_LOOP_EXIT_MS=10000", "B2BUA_LOOP_STALL_MS=10000"] {
            assert!(refused.contains(stated), "{stated} missing from: {refused}");
        }
    }
}
