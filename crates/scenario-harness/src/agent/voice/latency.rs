//! The media path's latency from a speaker's bind to its listener's, read
//! off the run's media trace: a datagram delivered to the listener is
//! matched, by its payload, with the one send of the speaker that carried
//! that payload within [`MATCHED_WITHIN`] before, whatever elements relayed
//! it; the latency is the least delay of the datagrams matched.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

use rtp_trace::{Fate, MediaTrace, PayloadHash};

/// How far before its delivery a datagram's send is looked for: a payload
/// the speaker sent twice within it, a silent frame repeated, matches none.
const MATCHED_WITHIN: u64 = 1000;

/// The latency of the media path from `speaker` to `listener` in `trace`,
/// `None` when no datagram delivered to the listener matches one send of
/// the speaker.
pub(super) fn path_latency(
    trace: &MediaTrace,
    speaker: SocketAddr,
    listener: SocketAddr,
) -> Option<Duration> {
    let mut sent: HashMap<PayloadHash, Vec<u64>> = HashMap::new();
    for record in trace.records().iter().filter(|r| r.from == speaker) {
        sent.entry(record.seen.hash).or_default().push(record.at_ms);
    }
    let delays = trace.records().iter().filter(|r| r.to == listener).filter_map(|record| {
        let Fate::Delivered { at_ms, .. } = record.fate else { return None };
        let sends = sent.get(&record.seen.hash)?;
        let from = at_ms.saturating_sub(MATCHED_WITHIN);
        let mut within = sends.iter().filter(|send| (from..=at_ms).contains(*send));
        let send = within.next()?;
        within.next().is_none().then(|| at_ms.saturating_sub(*send))
    });
    delays.min().map(Duration::from_millis)
}
