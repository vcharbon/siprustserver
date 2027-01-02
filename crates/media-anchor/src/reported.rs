//! The B2BUA's report of a session from the relay's, its instants put on the
//! wall clock.

use std::time::Duration;

use b2bua::anchor::{
    Dropped, JitterMicros, Numbers, RtpStatistics, SessionReport, SideReport, SideStatistics,
    SourceStatistics, StreamStatistics, Tally,
};
use media_relay_core::{Flow, Side, SideCounters, Unseals};

/// Where the instants a relay reports stand on the wall clock.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Epoch {
    /// The relay's origin, in epoch milliseconds.
    origin_ms: i64,
}

impl Epoch {
    /// The relay having run `since_origin` at `now_ms`.
    pub(crate) fn of(now_ms: i64, since_origin: Duration) -> Self {
        Self { origin_ms: now_ms.saturating_sub(millis(since_origin)) }
    }

    fn at(self, instant: Duration) -> i64 {
        self.origin_ms.saturating_add(millis(instant))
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
        reported: None,
    };
    SideReport {
        received: tally(counters.received),
        sent: tally(counters.sent),
        statistics: Some(Box::new(statistics)).filter(|_| false),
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
        first_at: counted.first.map(|first| epoch.at(first)),
        last_at: counted.last.map(|last| epoch.at(last)),
        jitter_us: counted
            .jitter
            .map(|jitter| JitterMicros { mean: jitter.mean_us, highest: jitter.highest_us }),
        payload_types: Some(counted.payload_types.iter().collect()),
    }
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
