//! The process may open the files its listeners may ask of it: each connection is one, and
//! a process that ran out of them would accept nobody, its established peers included.

use rustix::process::{getrlimit, setrlimit, Resource, Rlimit};

use super::StreamLimits;

/// What the process opens beside the connections of its listeners: its sockets, its files and
/// its backends.
const RESERVE: u64 = 1_024;

/// What listeners that hold their connections to `limits` may have open together, and the
/// reserve; `None` where there is none.
fn needed(limits: impl Iterator<Item = StreamLimits>) -> Option<u64> {
    let of_one = |one: StreamLimits| {
        let open =
            [one.door.max_connections, one.max_securing, one.max_securing_unknown, one.dials.max];
        u64::try_from(open.into_iter().fold(0, usize::saturating_add)).unwrap_or(u64::MAX)
    };
    limits.map(of_one).reduce(u64::saturating_add).map(|all| all.saturating_add(RESERVE))
}

/// Raises the process's soft limit of open files to its hard one where it has listeners held to
/// `limits`. `Err`, the refusal of the boot, where that is too few for them.
pub fn enough_for(limits: impl Iterator<Item = StreamLimits>) -> Result<(), String> {
    let Some(needed) = needed(limits) else { return Ok(()) };
    let mut limit = getrlimit(Resource::Nofile);
    let is_enough = |limit: &Rlimit| limit.current.is_none_or(|most| most >= needed);
    if !is_enough(&limit) {
        let raised = Rlimit { current: limit.maximum, maximum: limit.maximum };
        setrlimit(Resource::Nofile, raised)
            .map_err(|e| format!("the limit of open files is not raised: {e}"))?;
        limit = raised;
    }
    if is_enough(&limit) {
        return Ok(());
    }
    Err(format!(
        "the listeners may have {needed} files open (their max_connections, \
         max_securing, max_securing_unknown and dials.max, and {RESERVE}), and this process no more than {}: raise its limit \
         or lower theirs",
        limit.maximum.unwrap_or(u64::MAX)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(max_connections: usize) -> StreamLimits {
        let mut limits = StreamLimits::DEFAULT;
        limits.door.max_connections = max_connections;
        limits
    }

    #[test]
    fn a_listener_needs_what_it_may_hold() {
        assert_eq!(needed(std::iter::empty()), None);
        assert_eq!(needed([with(4_096)].into_iter()), Some(4_096 + 256 + 192 + 1_024 + 1_024));
        assert_eq!(
            needed([with(100), with(200)].into_iter()),
            Some(300 + 2 * (256 + 192 + 1_024) + 1_024)
        );
        assert_eq!(needed([with(usize::MAX), with(1)].into_iter()), Some(u64::MAX));
    }

    /// Lowering a limit is always permitted, and `cargo nextest` runs this in a process of its own.
    #[test]
    fn the_limit_is_raised_to_what_it_may_be_and_no_listener_boots_past_it() {
        let low = Rlimit { current: Some(1_024), maximum: Some(8_192) };
        setrlimit(Resource::Nofile, low).expect("a process may lower its limits");
        enough_for(std::iter::empty()).expect("no listener");
        assert_eq!(getrlimit(Resource::Nofile).current, Some(1_024), "left as it was");
        enough_for([with(4_096)].into_iter()).expect("raised");
        assert_eq!(getrlimit(Resource::Nofile).current, Some(8_192));
        let refused = enough_for([with(4_096), with(4_096)].into_iter()).expect_err("too few");
        assert!(refused.contains("12160") && refused.contains("8192"), "{refused}");
    }
}
