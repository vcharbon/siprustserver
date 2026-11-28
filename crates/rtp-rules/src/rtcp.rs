//! Rule 7: an SR names a source that sends RTP on the paired flow, and
//! RTCP goes where RTP is.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};

use rtp_trace::{MediaRecord, RtcpFields, RtpFields};
use rtp_wire::Ssrc;

use crate::finding::Findings;
use crate::rule::Kind;

/// The packet type of a sender report (RFC 3550 §6.4.1).
const SENDER_REPORT: u8 = 200;

/// The first RTCP compound sent to an address, judged at the check's end.
#[derive(Debug, Clone, Copy)]
struct FirstReport {
    stamp: u64,
    at_ms: u64,
    from: SocketAddr,
    ssrc: Option<Ssrc>,
}

/// What the RTCP checks read of the RTP sent so far, and the RTCP
/// destinations they judge at the end.
#[derive(Debug, Clone, Default)]
pub(crate) struct Rtcp {
    rtp_endpoints: BTreeSet<SocketAddr>,
    rtp_sent: BTreeSet<(IpAddr, SocketAddr, Ssrc)>,
    destinations: BTreeMap<SocketAddr, FirstReport>,
}

impl Rtcp {
    /// `rtp`, of `record`, sent.
    pub(crate) fn rtp(&mut self, record: &MediaRecord, rtp: &RtpFields) {
        self.rtp_endpoints.insert(record.from);
        self.rtp_endpoints.insert(record.to);
        self.rtp_sent.insert((record.from.ip(), record.to, rtp.ssrc));
    }

    /// The compound `rtcp`, of `record`: an SR's sender sent RTP before,
    /// from the SR's host to the SR's destination or the port below it.
    pub(crate) fn rtcp(
        &mut self,
        record: &MediaRecord,
        rtcp: &RtcpFields,
        findings: &mut Findings,
    ) {
        self.destinations.entry(record.to).or_insert(FirstReport {
            stamp: record.stamp,
            at_ms: record.at_ms,
            from: record.from,
            ssrc: rtcp.sender,
        });
        let Some(sender) = rtcp.sender.filter(|_| rtcp.first_type == SENDER_REPORT) else {
            return;
        };
        let host = record.from.ip();
        let sent_to = |to: SocketAddr| self.rtp_sent.contains(&(host, to, sender));
        if sent_to(record.to) || below(record.to).is_some_and(sent_to) {
            return;
        }
        let (ssrc, to) = (sender.get(), record.to);
        findings.note(Kind::RtcpSenderSilent, record, || {
            format!("SR of SSRC {ssrc:#010x}, which sent no RTP toward {to}")
        });
    }

    /// The end of the check: each RTCP destination is an RTP address or the
    /// port above one (RFC 3550 §11, RFC 5761 §4).
    pub(crate) fn close(&self, findings: &mut Findings) {
        for (to, first) in &self.destinations {
            let rtp_at = |at: SocketAddr| self.rtp_endpoints.contains(&at);
            if rtp_at(*to) || below(*to).is_some_and(rtp_at) {
                continue;
            }
            let to = *to;
            findings.note_on(
                Kind::RtcpPort,
                first.stamp,
                first.at_ms,
                (first.from, to, first.ssrc),
                || format!("RTCP to {to}, where no RTP is, nor on the port below"),
            );
        }
    }
}

/// The address on the port below `at`'s.
fn below(at: SocketAddr) -> Option<SocketAddr> {
    at.port().checked_sub(1).map(|port| SocketAddr::new(at.ip(), port))
}
