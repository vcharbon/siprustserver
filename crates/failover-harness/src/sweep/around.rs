//! How long a call is silent around a loss to be promised its uncut run: the one table of
//! ADR-0089 §2. Every quiet cell is cut and judged by it.

use std::time::Duration;

use b2bua::repl::WritePath;
use sip_proxy::Closing;

use crate::incident::Incident;

/// The silence asked for after a proxy crashed, or lost an address its peers told nobody of:
/// past the longest a connection the network cut off passes for open, and a dial that nobody
/// answers.
pub(crate) const AFTER_A_CRASH: Duration = Duration::from_secs(30);

/// How long a proxy told to stop drains, by default (`PROXY_DRAIN_GRACE_MS`), and how long
/// its address is still led to it meanwhile (ADR-0056): it is struck then.
const PROXY_DRAINS: Duration = Duration::from_millis(8_800);
const ROUTES_GONE_AFTER: Duration = Duration::from_secs(4);
pub(super) const DRAINS_ON_FOR: Duration = PROXY_DRAINS.saturating_sub(ROUTES_GONE_AFTER);
/// How long after that it closes its connections, by default: its peers learn it then.
pub(super) const CLOSED_AFTER: Duration =
    Closing::DEFAULT.routes_gone_after.saturating_sub(ROUTES_GONE_AFTER);

/// How far from the instant a silence ends the cuts on both sides of it are.
const BESIDE: Duration = Duration::from_millis(50);

/// The silence a call keeps around a loss to be quiet at it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Around {
    pub before: Duration,
    pub after: Duration,
}

impl Around {
    pub fn of(incident: Incident) -> Self {
        let before = WritePath::default().sync_cap;
        let after = match incident {
            Incident::ProxyKilled | Incident::ProxyVanished | Incident::AddressMovedUnnoticed => {
                AFTER_A_CRASH
            }
            Incident::ProxyStopped => CLOSED_AFTER + before,
            Incident::AddressMoved => before,
            _ => Duration::ZERO,
        };
        Self { before, after }
    }

    /// Whether a call is quiet that had been silent for `silent_for` at the loss, its next
    /// message sent `next_after` it.
    pub fn is_kept(self, silent_for: Duration, next_after: Option<Duration>) -> bool {
        silent_for >= self.before && next_after.is_none_or(|next| next >= self.after)
    }

    /// How long before the message that ends a silence the loss strikes: at each of `usual`,
    /// and on both sides of [`after`](Self::after).
    pub fn cuts(self, usual: &[Duration]) -> Vec<Duration> {
        let beside = [self.after.saturating_sub(BESIDE), self.after + BESIDE];
        let mut cuts = usual.to_vec();
        cuts.extend(beside.into_iter().filter(|_| !self.after.is_zero()));
        cuts.sort_unstable();
        cuts
    }

    /// How long the parties pause for a silence to hold every cut, `usual` being enough
    /// where nothing is asked for after the loss.
    pub fn pause(self, usual: Duration) -> Duration {
        usual.max(self.after + self.before + 10 * BESIDE)
    }
}

#[cfg(test)]
mod tests {
    use sip_net::link::LinkLimits;
    use sip_net::stream::{StreamLimits, TcpStreams};

    use super::*;

    /// The proxy an address left has found every connection there dead, and one dial nobody
    /// answers is over, within the silence asked for.
    #[test]
    fn the_silence_after_a_crash_outlasts_a_dead_connection_and_a_dial() {
        let dial = StreamLimits::default().connect_within;
        assert!(TcpStreams::default().dead_within() + dial < AFTER_A_CRASH);
    }

    /// It has not heard a peer there for long enough to ask another proxy, too.
    #[test]
    fn the_silence_after_a_crash_outlasts_the_time_a_proxy_holds_its_address() {
        assert!(LinkLimits::default().held_within < AFTER_A_CRASH);
    }

    #[test]
    fn a_call_is_quiet_by_what_came_before_and_what_came_after() {
        let ms = Duration::from_millis;
        let is_quiet = |incident, before, after: Option<u64>| {
            Around::of(incident).is_kept(ms(before), after.map(ms))
        };
        assert!(is_quiet(Incident::PrimaryKilled, 100, Some(0)));
        assert!(!is_quiet(Incident::PrimaryKilled, 99, None));
        assert!(is_quiet(Incident::AddressMoved, 100, Some(100)));
        assert!(!is_quiet(Incident::AddressMoved, 100, Some(99)));
        assert!(is_quiet(Incident::ProxyStopped, 100, Some(1_100)));
        assert!(!is_quiet(Incident::ProxyStopped, 100, Some(1_099)));
        assert!(is_quiet(Incident::ProxyKilled, 100, Some(30_000)));
        assert!(!is_quiet(Incident::ProxyVanished, 100, Some(29_999)));
        assert!(is_quiet(Incident::AddressMovedUnnoticed, 100, None));
    }
}
