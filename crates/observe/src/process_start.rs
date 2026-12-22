//! When this process started, as the kernel states it:
//! `process_start_time_seconds`, the standard Prometheus name. A restart
//! shows in it whatever ended the process before, a crash that no counter
//! outlived included.

use std::fmt;
use std::sync::OnceLock;

use metric_catalogue::{Family, Labels};

/// The process's start instant.
pub const PROCESS_START_TIME_SECONDS: Family = Family::gauge(
    "process_start_time_seconds",
    Labels::None,
    "Start time of the process since the unix epoch in seconds, from /proc; NaN where unreadable.",
);

/// The kernel's clock tick rate toward user space, fixed on every Linux ABI
/// this stack builds for.
const TICKS_PER_SECOND: u64 = 100;

/// Seconds since the epoch, or `NaN`.
#[derive(Clone, Copy)]
struct Reading(Option<u64>);

impl fmt::Display for Reading {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(v) => write!(f, "{v}"),
            None => f.write_str("NaN"),
        }
    }
}

/// Write the family, the instant read once: the kernel's boot time moves with
/// each step of the wall clock, the process's start does not.
pub(crate) fn render(out: &mut String) {
    static START: OnceLock<Option<u64>> = OnceLock::new();
    let start = *START.get_or_init(|| {
        let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
        let system = std::fs::read_to_string("/proc/stat").ok()?;
        started_at(&stat, &system)
    });
    PROCESS_START_TIME_SECONDS.render_value(out, Reading(start));
}

/// The start of the process of `stat` (`/proc/<pid>/stat`) on the host whose
/// `/proc/stat` is `system`. The command name, the second field, may hold
/// spaces and parentheses: the fields are counted after its last one.
fn started_at(stat: &str, system: &str) -> Option<u64> {
    let (_, after_name) = stat.rsplit_once(')')?;
    let ticks: u64 = after_name.split_whitespace().nth(19)?.parse().ok()?;
    let boot: u64 = system.lines().find_map(|l| l.strip_prefix("btime "))?.trim().parse().ok()?;
    boot.checked_add(ticks / TICKS_PER_SECOND)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SYSTEM: &str = "cpu  1 2 3\nbtime 1700000000\nprocesses 7\n";

    /// The start is the boot time plus field 22 in ticks, whatever the
    /// command name holds.
    #[test]
    fn the_start_is_read_past_a_command_name_of_any_shape() {
        let stat = "42 (a) b (c) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 12345 99 98";
        assert_eq!(started_at(stat, SYSTEM), Some(1_700_000_123));
    }

    #[test]
    fn an_unreadable_proc_states_no_start() {
        assert_eq!(started_at("42 (a) S 1 2", SYSTEM), None);
        assert_eq!(started_at("no name", SYSTEM), None);
        let stat = "42 (a) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 12345";
        assert_eq!(started_at(stat, "cpu 1\n"), None);
        assert_eq!(Reading(None).to_string(), "NaN");
    }

    /// This test's own process started before now and after the host booted.
    #[test]
    fn this_process_states_its_start_once() {
        let mut first = String::new();
        render(&mut first);
        assert_eq!(PROCESS_START_TIME_SECONDS.check(&first), Ok(()));
        let boot: u64 = std::fs::read_to_string("/proc/stat")
            .unwrap()
            .lines()
            .find_map(|l| l.strip_prefix("btime ")?.trim().parse().ok())
            .unwrap();
        let start: u64 = first.lines().last().unwrap().rsplit(' ').next().unwrap().parse().unwrap();
        assert!(start >= boot, "{start} is before the boot at {boot}");
        let mut again = String::new();
        render(&mut again);
        assert_eq!(first, again);
    }
}
