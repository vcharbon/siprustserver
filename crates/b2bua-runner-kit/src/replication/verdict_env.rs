//! The dead-verdict bounds a runner reads from env at boot (ADR-0050 §3,
//! ADR-0047 D1).
//!
//! ```text
//!   B2BUA_DEAD_VERDICT_HOLD_MS    how long what a proxy told on a worker is
//!                                 kept: a repeat of its last notice inside it
//!                                 is the same verdict, an older one refused
//!                                                                       (42000)
//!   B2BUA_DEAD_VERDICT_HELD_MAX   the most messages held per worker while its
//!                                 death is confirmed, each whole; past it one
//!                                 is left to the worker               (1024)
//! ```
//!
//! Unset takes the default. A value that is not a positive integer refuses the
//! boot naming its variable, and so does a hold under Timer F (32 s): the
//! proxy repeats a notice on Timer E up to Timer F, and a repeat the hold no
//! longer covers would be taken as a new verdict. No clock is compared: a
//! notice is ordered by its number within its proxy's incarnation.

use b2bua::repl::VerdictBounds;

use super::link_env::positive;

/// Reads the verdict bounds through `get`; `Err` names the variable.
pub(crate) fn verdict_bounds(
    get: impl Fn(&str) -> Option<String>,
) -> Result<VerdictBounds, String> {
    let d = VerdictBounds::default();
    let key = "B2BUA_DEAD_VERDICT_HOLD_MS";
    let v = positive(&get, key, u64::try_from(d.hold_ms).unwrap_or(0))?;
    let hold_ms = i64::try_from(v).map_err(|_| format!("{key} is out of range"))?;
    let held_key = "B2BUA_DEAD_VERDICT_HELD_MAX";
    let most = positive(&get, held_key, u64::try_from(d.held_max).unwrap_or(0))?;
    let held_max = usize::try_from(most).map_err(|_| format!("{held_key} is out of range"))?;
    let bounds = VerdictBounds { hold_ms, held_max };
    bounds.validate().map_err(|why| format!("{key}: {why}"))?;
    Ok(bounds)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(pairs: &[(&str, &str)]) -> Result<VerdictBounds, String> {
        verdict_bounds(|key| pairs.iter().find(|(k, _)| *k == key).map(|(_, v)| v.to_string()))
    }

    #[test]
    fn unset_takes_the_default() {
        assert_eq!(read(&[]), Ok(VerdictBounds::default()));
    }

    #[test]
    fn the_bounds_are_read() {
        let set =
            [("B2BUA_DEAD_VERDICT_HOLD_MS", "40000"), ("B2BUA_DEAD_VERDICT_HELD_MAX", "4096")];
        assert_eq!(read(&set), Ok(VerdictBounds { hold_ms: 40_000, held_max: 4_096 }));
    }

    #[test]
    fn a_hold_under_timer_f_refuses_the_boot_naming_it() {
        let err = read(&[("B2BUA_DEAD_VERDICT_HOLD_MS", "20000")]).unwrap_err();
        assert!(err.contains("B2BUA_DEAD_VERDICT_HOLD_MS") && err.contains("Timer F"), "{err}");
    }

    #[test]
    fn a_bound_that_is_not_a_positive_integer_refuses_the_boot() {
        for key in ["B2BUA_DEAD_VERDICT_HOLD_MS", "B2BUA_DEAD_VERDICT_HELD_MAX"] {
            assert!(read(&[(key, "0")]).unwrap_err().contains(key));
        }
    }
}
