//! What a leg's session timer settles on, as pure functions of the leg's state
//! and the values read off a message (RFC 4028 §7 to §10, ADR-0094). Every
//! value a party states is untrusted: no reading shortens a session under
//! [`LEAST_SESSION_INTERVAL_SEC`], and no delay passes [`MAX_DELAY_MS`].

use b2bua_sdk::timer_delay::MAX_DELAY_MS;
use call::features::LEAST_SESSION_INTERVAL_SEC;
use call::{AskedSessionTimer, LegSessionTimer, RefreshedBy, RunningSessionTimer};
use sip_message::generators::{Refresher, SessionTimerLines};

/// The longest a session ends before its interval does (RFC 4028 §10).
const LONGEST_MARGIN_MS: i64 = 32_000;

/// How long after its 2xx a session of `interval_sec` ends unless refreshed:
/// the interval less the smaller of 32 seconds and a third of it.
pub fn expiry_delay_ms(interval_sec: u32) -> i64 {
    let interval = i64::from(interval_sec).saturating_mul(1000);
    let margin = (interval / 3).min(LONGEST_MARGIN_MS);
    interval.saturating_sub(margin).min(MAX_DELAY_MS)
}

/// How long after its 2xx this stack refreshes a session of `interval_sec`
/// that is its own to refresh: half the interval, and before the expiry.
pub fn refresh_delay_ms(interval_sec: u32) -> i64 {
    i64::from(interval_sec).saturating_mul(500).min(MAX_DELAY_MS / 2)
}

/// The interval this stack asks of the party: the side's, raised to the
/// largest floor the party stated.
fn asks(timer: &LegSessionTimer) -> u32 {
    timer.wanted.interval().max(timer.min_se_seen)
}

/// Whether the floor `min_se` a party refuses this stack's request with is
/// above the interval that request asked: only then does the next ask more.
pub fn raises(timer: &LegSessionTimer, min_se: u32) -> bool {
    min_se > asks(timer)
}

/// What an INVITE or UPDATE sent on the leg states. It names a refresher only
/// once a session runs, the one it has (RFC 4028 §7.4), and a floor only where
/// it is not the default.
pub fn asked_lines(timer: &LegSessionTimer) -> SessionTimerLines {
    let refresher = timer.running.map(|running| match running.refresher {
        RefreshedBy::Us => Refresher::Uac,
        RefreshedBy::Peer => Refresher::Uas,
    });
    let floor = timer.wanted.min_se().max(timer.min_se_seen);
    let min_se = (floor > LEAST_SESSION_INTERVAL_SEC).then_some(floor);
    SessionTimerLines { interval: asks(timer), refresher, min_se }
}

/// What the 2xx this stack answers a request with settles: the shorter of the
/// interval asked and the side's, never under the request's `Min-SE`, nor
/// above what it asked (RFC 4028 §9). An interval under the side's floor from a
/// party that names no `timer`, which no 422 answers, is raised to that floor
/// (§8.1). The party refreshes only where it asks to and names `timer`.
pub fn answers(timer: &LegSessionTimer, asked: Option<&AskedSessionTimer>) -> RunningSessionTimer {
    let ours = timer.wanted.interval();
    let raised = asked.filter(|a| !a.takes_part).map_or(0, |_| timer.wanted.min_se());
    let theirs = asked.and_then(|a| a.interval_sec).map(|t| t.max(raised));
    let floor = asked.and_then(|a| a.min_se_sec).unwrap_or(0).max(LEAST_SESSION_INTERVAL_SEC);
    let most = theirs.map_or(u32::MAX, |t| t.max(LEAST_SESSION_INTERVAL_SEC));
    let interval_sec = theirs.map_or(ours, |t| t.min(ours)).max(floor).min(most);
    let peer = asked.is_some_and(|a| a.takes_part && a.refresher == Some(RefreshedBy::Peer));
    let refresher = if peer { RefreshedBy::Peer } else { RefreshedBy::Us };
    RunningSessionTimer { interval_sec, refresher }
}

/// What a 2xx to this stack's own request settles: the interval it states,
/// else the one asked. The party refreshes only where the 2xx names it.
pub fn takes(
    timer: &LegSessionTimer,
    stated: Option<u32>,
    named: Option<Refresher>,
) -> RunningSessionTimer {
    let interval_sec = stated.unwrap_or_else(|| asks(timer)).max(LEAST_SESSION_INTERVAL_SEC);
    let refresher = match (stated, named) {
        (Some(_), Some(Refresher::Uas)) => RefreshedBy::Peer,
        _ => RefreshedBy::Us,
    };
    RunningSessionTimer { interval_sec, refresher }
}

/// What the 2xx to a request of the party's states of the session `running`.
pub fn answered_lines(running: RunningSessionTimer) -> SessionTimerLines {
    let refresher = match running.refresher {
        RefreshedBy::Us => Refresher::Uas,
        RefreshedBy::Peer => Refresher::Uac,
    };
    let interval = running.interval_sec;
    SessionTimerLines { interval, refresher: Some(refresher), min_se: None }
}

#[cfg(test)]
mod tests {
    use super::*;
    use call::features::SessionTimer;
    use proptest::prelude::*;

    fn leg(interval_sec: u32, min_se_sec: u32) -> LegSessionTimer {
        LegSessionTimer::new(SessionTimer { interval_sec, min_se_sec })
    }

    fn asked(interval_sec: Option<u32>, min_se_sec: Option<u32>) -> AskedSessionTimer {
        let refresher = Some(RefreshedBy::Peer);
        AskedSessionTimer { cseq: 1, takes_part: true, interval_sec, min_se_sec, refresher }
    }

    #[test]
    fn a_session_ends_a_third_early_and_no_more_than_32_seconds() {
        let ends = [90, 96, 600, 1800].map(expiry_delay_ms);
        assert_eq!(ends, [60_000, 64_000, 568_000, 1_768_000]);
        assert_eq!(refresh_delay_ms(600), 300_000);
        assert_eq!(expiry_delay_ms(u32::MAX), MAX_DELAY_MS);
    }

    #[test]
    fn an_answer_takes_the_shorter_interval_the_party_admits() {
        let interval = |asks: Option<&AskedSessionTimer>| answers(&leg(600, 90), asks).interval_sec;
        assert_eq!(interval(None), 600);
        assert_eq!(interval(Some(&asked(Some(300), None))), 300);
        assert_eq!(interval(Some(&asked(Some(1800), None))), 600);
        assert_eq!(interval(Some(&asked(Some(1800), Some(900)))), 900);
        assert_eq!(interval(Some(&asked(None, Some(1200)))), 1200);
        assert_eq!(interval(Some(&asked(Some(10), None))), 90);
    }

    #[test]
    fn the_party_refreshes_only_where_it_asks_and_takes_part() {
        let role = |a: AskedSessionTimer| answers(&leg(600, 90), Some(&a)).refresher;
        let asks = asked(Some(600), None);
        assert_eq!(role(asks), RefreshedBy::Peer);
        assert_eq!(role(AskedSessionTimer { takes_part: false, ..asks }), RefreshedBy::Us);
        assert_eq!(role(AskedSessionTimer { refresher: None, ..asks }), RefreshedBy::Us);
        let to_us = AskedSessionTimer { refresher: Some(RefreshedBy::Us), ..asks };
        assert_eq!(role(to_us), RefreshedBy::Us);
    }

    /// A refresher beside an interval that does not read names nobody.
    #[test]
    fn a_2xx_that_states_no_interval_leaves_the_session_to_us_at_ours() {
        let ours = RunningSessionTimer { interval_sec: 600, refresher: RefreshedBy::Us };
        assert_eq!(takes(&leg(600, 90), None, None), ours);
        assert_eq!(takes(&leg(600, 90), None, Some(Refresher::Uas)), ours);
    }

    #[test]
    fn a_floor_the_party_stated_raises_the_next_ask() {
        let mut timer = leg(600, 90);
        timer.min_se_seen = 1200;
        let lines = SessionTimerLines { interval: 1200, refresher: None, min_se: Some(1200) };
        assert_eq!(asked_lines(&timer), lines);
    }

    #[test]
    fn only_a_floor_above_the_ask_raises_it() {
        let mut timer = leg(600, 90);
        assert_eq!([90, 600, 601].map(|floor| raises(&timer, floor)), [false, false, true]);
        timer.min_se_seen = 1200;
        assert_eq!([601, 1200, u32::MAX].map(|floor| raises(&timer, floor)), [false, false, true]);
    }

    proptest! {
        /// Whatever either side states, a session runs 90 seconds at least,
        /// ends within the engine's longest delay, and is refreshed before it
        /// ends.
        #[test]
        fn every_reading_gives_a_session_that_ends(
            (interval, min_se, seen) in any::<(u32, u32, u32)>(),
            theirs in any::<(Option<u32>, Option<u32>)>(),
        ) {
            let mut timer = leg(interval, min_se);
            timer.min_se_seen = seen;
            let asks = asked(theirs.0, theirs.1);
            let taken = takes(&timer, theirs.0, None);
            for run in [taken, answers(&timer, Some(&asks)), answers(&timer, None)] {
                prop_assert!(run.interval_sec >= LEAST_SESSION_INTERVAL_SEC);
                let (refresh, end) =
                    (refresh_delay_ms(run.interval_sec), expiry_delay_ms(run.interval_sec));
                prop_assert!(45_000 <= refresh && refresh < end && end <= MAX_DELAY_MS);
            }
            let lines = asked_lines(&timer);
            prop_assert!(lines.min_se.unwrap_or(0) <= lines.interval);
        }
    }
}
