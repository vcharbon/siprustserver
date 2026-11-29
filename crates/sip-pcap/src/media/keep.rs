//! Which datagrams of a capture are media, and the record each one is.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;

use rtp_trace::{Fate, Flow, MediaRecord, PayloadHash, Seen};

use super::statement::Stated;
use super::Capture;

/// The media records of a capture in stamp order, the aligned instant of
/// each in microseconds, and the capture duplicates left out.
#[derive(Debug, Default)]
pub(super) struct Kept {
    pub records: Vec<MediaRecord>,
    pub at_us: Vec<u64>,
    pub capture_dups: BTreeMap<Flow, u64>,
    pub unreadable_dups: u64,
}

/// What makes two datagrams one packet the capture saw twice.
type CopyKey = (SocketAddr, SocketAddr, PayloadHash, usize);

/// The records of the datagrams of `capture` the SIP filter passed over
/// whose source or destination a statement of `stated` names, in
/// capture-time order. A datagram identical to one kept less than the
/// dedup window before it, by any probe once aligned, is counted as a
/// capture copy and not kept, as a SIP datagram is.
pub(super) fn keep(capture: &Capture<'_>, stated: &Stated) -> Kept {
    let mut kept = Kept::default();
    let mut last_kept: HashMap<CopyKey, u64> = HashMap::new();
    for (position, input) in capture.order.iter().enumerate() {
        let (Some(d), Some(&at_us), Some(None)) =
            (capture.datagrams.get(*input), capture.ts.get(*input), capture.sip.get(*input))
        else {
            continue;
        };
        if !stated.states(d.src) && !stated.states(d.dst) {
            continue;
        }
        let seen = Seen::of(&d.payload);
        let key = (d.src, d.dst, PayloadHash::of(&d.payload), d.payload.len());
        let copy = last_kept
            .get(&key)
            .is_some_and(|before| at_us.saturating_sub(*before) < capture.dedup_window_us);
        let stamp = u64::try_from(position).unwrap_or(u64::MAX);
        let record = MediaRecord {
            stamp,
            at_ms: at_us / 1_000,
            from: d.src,
            to: d.dst,
            seen,
            fate: Fate::InFlight,
        };
        if copy {
            match record.flow() {
                Some(flow) => {
                    let dups = kept.capture_dups.entry(flow).or_default();
                    *dups = dups.saturating_add(1);
                }
                None => kept.unreadable_dups = kept.unreadable_dups.saturating_add(1),
            }
            continue;
        }
        last_kept.insert(key, at_us);
        kept.records.push(record);
        kept.at_us.push(at_us);
    }
    kept
}
