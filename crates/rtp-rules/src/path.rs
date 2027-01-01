//! Rule 4 over one path (source and destination): the source its RTP
//! names, what a new one starts with, and an earlier one sending again
//! while the later one still sends.

use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;

use rtp_trace::{MediaRecord, RtpFields};
use rtp_wire::{Seq, Ssrc};

use crate::finding::Findings;
use crate::rule::Kind;
use crate::tolerance::Tolerance;

/// How many sources a path remembers before its latest one: a source
/// older than these sending again reads as a new one.
const EARLIER_SOURCES: usize = 8;

/// A source's pace on a path: the time between its two latest packets
/// there, when it sent two in a row.
type Interval = Option<u64>;

/// One path's sources: its latest packet's source, sequence number and
/// instant, that source's pace since it took the path, and the sources
/// before it with their pace, the most recent last.
#[derive(Debug, Clone)]
struct PathState {
    latest: (Ssrc, Seq),
    latest_ms: u64,
    interval: Interval,
    earlier: VecDeque<(Ssrc, Interval)>,
}

/// The sources of each path.
#[derive(Debug, Clone, Default)]
pub(crate) struct Paths {
    paths: BTreeMap<(SocketAddr, SocketAddr), PathState>,
}

impl Paths {
    /// `rtp`, of `record`, on its path: a change of source noted, a new
    /// source whose first number follows the previous one's last noted,
    /// and an earlier source sending again while the one it displaced
    /// still sends: two sources interleaved. The displaced one still sends
    /// when its latest packet is no further back than its pace, else the
    /// returning one's, past the `tolerance` and the millisecond instants
    /// are rounded to; with neither pace known, it does. No packet is read
    /// ahead: a source that stops within one pace of the other's return
    /// reads as interleaved.
    pub(crate) fn feed(
        &mut self,
        record: &MediaRecord,
        rtp: &RtpFields,
        tolerance: Tolerance,
        findings: &mut Findings,
    ) {
        let path = (record.from, record.to);
        let (now, at_ms) = ((rtp.ssrc, rtp.seq), record.at_ms);
        let Some(state) = self.paths.get_mut(&path) else {
            let state = PathState {
                latest: now,
                latest_ms: at_ms,
                interval: None,
                earlier: VecDeque::new(),
            };
            self.paths.insert(path, state);
            return;
        };
        let (previous, last) = std::mem::replace(&mut state.latest, now);
        let since_ms = at_ms.saturating_sub(std::mem::replace(&mut state.latest_ms, at_ms));
        if previous == rtp.ssrc {
            state.interval = Some(since_ms);
            return;
        }
        let (new, old) = (rtp.ssrc.get(), previous.get());
        let returning = state.earlier.iter().position(|(s, _)| *s == rtp.ssrc);
        let displaced = (previous, std::mem::take(&mut state.interval));
        state.earlier.push_back(displaced);
        if let Some(at) = returning {
            let pace = state.earlier.remove(at).and_then(|(_, pace)| pace);
            let slack = tolerance.interval_ms.saturating_add(1);
            let still_sends =
                displaced.1.or(pace).is_none_or(|i| since_ms <= i.saturating_add(slack));
            if still_sends {
                findings.note(Kind::SsrcInterleaved, record, || {
                    format!("SSRC {new:#010x} again after {old:#010x}, interleaved on one path")
                });
            } else {
                findings.note(Kind::SsrcChange, record, || {
                    format!("SSRC {new:#010x} again after {old:#010x}, which stopped")
                });
            }
            return;
        }
        if state.earlier.len() > EARLIER_SOURCES {
            state.earlier.pop_front();
        }
        findings.note(Kind::SsrcChange, record, || format!("SSRC {new:#010x} after {old:#010x}"));
        if last.advanced_by(1) == rtp.seq {
            let seq = rtp.seq.get();
            findings.note(Kind::SsrcContinues, record, || {
                format!("SSRC {new:#010x} starts at sequence {seq}, next after {old:#010x}'s last")
            });
        }
    }
}
