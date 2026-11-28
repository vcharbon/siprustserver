//! Rule 4 over one path (source and destination): the source its RTP
//! names, and what a new one starts with.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use rtp_trace::{MediaRecord, RtpFields};
use rtp_wire::{Seq, Ssrc};

use crate::finding::Findings;
use crate::rule::Kind;

/// The latest RTP packet of each path: its source and sequence number.
#[derive(Debug, Clone, Default)]
pub(crate) struct Paths {
    latest: BTreeMap<(SocketAddr, SocketAddr), (Ssrc, Seq)>,
}

impl Paths {
    /// `rtp`, of `record`, on its path: a change of source noted, and a new
    /// source whose first number follows the previous one's last.
    pub(crate) fn feed(&mut self, record: &MediaRecord, rtp: &RtpFields, findings: &mut Findings) {
        let path = (record.from, record.to);
        let latest = self.latest.insert(path, (rtp.ssrc, rtp.seq));
        let Some((previous, last)) = latest.filter(|(previous, _)| *previous != rtp.ssrc) else {
            return;
        };
        let (new, old) = (rtp.ssrc.get(), previous.get());
        findings.note(Kind::SsrcChange, record, || format!("SSRC {new:#010x} after {old:#010x}"));
        if last.advanced_by(1) == rtp.seq {
            let seq = rtp.seq.get();
            findings.note(Kind::SsrcContinues, record, || {
                format!("SSRC {new:#010x} starts at sequence {seq}, next after {old:#010x}'s last")
            });
        }
    }
}
