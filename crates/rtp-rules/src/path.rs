//! Rule 4 over one path (source and destination): the source its RTP
//! names, what a new one starts with, and an earlier one sending again.

use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;

use rtp_trace::{MediaRecord, RtpFields};
use rtp_wire::{Seq, Ssrc};

use crate::finding::Findings;
use crate::rule::Kind;

/// How many sources a path remembers before its latest one: a source
/// older than these sending again reads as a new one.
const EARLIER_SOURCES: usize = 8;

/// One path's sources: its latest packet's source and sequence number,
/// and the sources before it, the most recent last.
#[derive(Debug, Clone)]
struct PathState {
    latest: (Ssrc, Seq),
    earlier: VecDeque<Ssrc>,
}

/// The sources of each path.
#[derive(Debug, Clone, Default)]
pub(crate) struct Paths {
    paths: BTreeMap<(SocketAddr, SocketAddr), PathState>,
}

impl Paths {
    /// `rtp`, of `record`, on its path: a change of source noted, a new
    /// source whose first number follows the previous one's last noted, and
    /// an earlier source sending again: two sources interleaved.
    pub(crate) fn feed(&mut self, record: &MediaRecord, rtp: &RtpFields, findings: &mut Findings) {
        let path = (record.from, record.to);
        let now = (rtp.ssrc, rtp.seq);
        let Some(state) = self.paths.get_mut(&path) else {
            self.paths.insert(path, PathState { latest: now, earlier: VecDeque::new() });
            return;
        };
        let (previous, last) = std::mem::replace(&mut state.latest, now);
        if previous == rtp.ssrc {
            return;
        }
        let (new, old) = (rtp.ssrc.get(), previous.get());
        let returning = state.earlier.iter().position(|s| *s == rtp.ssrc);
        state.earlier.push_back(previous);
        if let Some(at) = returning {
            state.earlier.remove(at);
            findings.note(Kind::SsrcInterleaved, record, || {
                format!("SSRC {new:#010x} again after {old:#010x}, interleaved on one path")
            });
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
