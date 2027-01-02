//! The B2BUA's report of a session from the relay's, its instants put on the
//! wall clock.

use std::time::Duration;

use b2bua::anchor::{
    Dropped, JitterMicros, Numbers, Reported, RtpStatistics, SessionReport, SideReport,
    SideStatistics, SourceStatistics, StreamStatistics, Tally,
};
use media_relay::RelayHandle;
use media_relay_core::{Flow, Side, SideCounters, Unseals};
use sip_clock::Clock;

/// Where the instants a relay reports stand on the wall clock.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Epoch {
    /// The relay's origin, in epoch milliseconds; `None`: on no clock.
    origin_ms: Option<i64>,
}

impl Epoch {
    /// That of `relay` on `clock`.
    pub(crate) fn of(clock: Option<&Clock>, relay: &RelayHandle) -> Self {
        let origin = |clock: &Clock| clock.now_ms().saturating_sub(millis(relay.since_origin()));
        Self { origin_ms: clock.map(origin) }
    }

    fn at(self, instant: Option<Duration>) -> Option<i64> {
        Some(self.origin_ms?.saturating_add(millis(instant?)))
    }
}

fn millis(span: Duration) -> i64 {
    i64::try_from(span.as_millis()).unwrap_or(i64::MAX)
}

/// The B2BUA's report of the relay's `report`, its side A the caller's, its
/// instants at `epoch`.
pub(crate) fn reported(report: &media_relay_core::SessionReport, epoch: Epoch) -> SessionReport {
    let side = |side| report.side(side).map(|held| side_report(held, epoch));
    SessionReport { caller: side(Side::A), callee: side(Side::B) }
}

fn side_report(held: &media_relay_core::SideReport, epoch: Epoch) -> SideReport {
    let (counters, counted) = (&held.counters, &held.statistics);
    let sources = counted.sources().map(|(ssrc, source)| SourceStatistics {
        ssrc: ssrc.get(),
        stream: stream(&source, epoch),
    });
    let statistics = SideStatistics {
        received_rtcp: Some(tally(counted.received_rtcp)),
        sent_rtcp: Some(tally(counted.sent_rtcp)),
        rtp: Some(RtpStatistics {
            all: stream(&counted.rtp(), epoch),
            unfollowed: Some(counted.unfollowed()),
            sources: Some(sources.collect()),
        }),
        dropped: Some(dropped(counters, held.overflowed)),
        unsealed: Some(unsealed(&counters.unsealed)),
        reported: counted.reported().map(said),
    };
    SideReport {
        received: tally(counters.received),
        sent: tally(counters.sent),
        statistics: Some(Box::new(statistics)),
    }
}

fn stream(counted: &media_relay_core::StreamStatistics, epoch: Epoch) -> StreamStatistics {
    let media_relay_core::Numbers {
        expected,
        lost,
        duplicated,
        out_of_order,
        restarts,
        gaps_forgiven,
    } = counted.numbers;
    StreamStatistics {
        packets: counted.packets,
        numbers: Some(Numbers {
            expected,
            lost,
            duplicated,
            out_of_order,
            restarts,
            gaps_forgiven,
        }),
        first_at: epoch.at(counted.first),
        last_at: epoch.at(counted.last),
        jitter_us: counted
            .jitter
            .map(|jitter| JitterMicros { mean: jitter.mean_us, highest: jitter.highest_us }),
        payload_types: Some(counted.payload_types.iter().collect()),
    }
}

fn said(
    media_relay_core::Reported { loss_percent, jitter_ms, round_trip_ms, samples }: media_relay_core::Reported,
) -> Reported {
    Reported { loss_percent, jitter_ms, round_trip_ms, samples }
}

fn dropped(counters: &SideCounters, overflowed: Option<u64>) -> Dropped {
    Dropped {
        strict_source: counters.dropped_strict_source,
        not_stated: counters.dropped_not_stated,
        no_destination: counters.dropped_no_destination,
        withheld: counters.dropped_withheld,
        malformed: counters.dropped_malformed,
        not_authentic: counters.dropped_not_authentic,
        replayed: counters.dropped_replayed,
        key_spent: counters.dropped_key_spent,
        overflowed,
    }
}

fn unsealed(unseals: &Unseals) -> u64 {
    let Unseals { withdrawn, malformed, repeated, unconfirmed, key_spent } = *unseals;
    [withdrawn, malformed, repeated, unconfirmed, key_spent]
        .into_iter()
        .fold(0, u64::saturating_add)
}

fn tally(flow: Flow) -> Tally {
    Tally { packets: flow.packets, bytes: flow.bytes }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_drop_is_told_under_its_own_reason_and_every_cause_unsealed_in_one_sum() {
        let counters = SideCounters {
            dropped_strict_source: 1,
            dropped_not_stated: 2,
            dropped_no_destination: 3,
            dropped_withheld: 4,
            dropped_malformed: 5,
            dropped_not_authentic: 6,
            dropped_replayed: 7,
            dropped_key_spent: 8,
            ..SideCounters::default()
        };
        let told = Dropped {
            strict_source: 1,
            not_stated: 2,
            no_destination: 3,
            withheld: 4,
            malformed: 5,
            not_authentic: 6,
            replayed: 7,
            key_spent: 8,
            overflowed: Some(9),
        };
        assert_eq!(dropped(&counters, Some(9)), told);
        let causes = Unseals {
            withdrawn: 1,
            malformed: 10,
            repeated: 100,
            unconfirmed: 1_000,
            key_spent: 10_000,
        };
        assert_eq!(unsealed(&causes), 11_111);
    }
}
