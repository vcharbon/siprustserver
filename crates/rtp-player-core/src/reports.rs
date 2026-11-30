//! A stream's RTCP: one compound packet each stated interval (RFC 3550
//! §6.1), an SR when the stream sent RTP since the report before the last
//! one and an RR otherwise (§6.4), then an SDES with the CNAME (§6.5.1); a
//! BYE closes the last one (§6.6). The interval is the configuration's,
//! fixed: no randomisation and no scaling by session size (§6.2, §6.3.1).

use std::time::Duration;

use rtp_wire::rtcp::{
    write_bye, write_cname, write_receiver_report, write_sender_report, NtpTime, ReportBlock,
    SenderInfo,
};
use rtp_wire::WriteError;

use crate::bits::low32;
use crate::clock::ticks_floor;
use crate::numbering::Numbering;

/// The most report blocks an SR or RR carries (RFC 3550 §6.4.1).
const MAX_BLOCKS: usize = 31;

/// Room for the largest compound packet written: an SR of 31 blocks (28 +
/// 31 × 24 octets), an SDES of a 255-octet CNAME (268), and a BYE of one
/// source (8).
const COMPOUND_MAX: usize = 1048;

/// The schedule and the contents of a stream's reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Reports {
    interval: Duration,
    cname: String,
    ntp_base: NtpTime,
    next_at: Duration,
    sent_since_last: bool,
    sent_since_previous: bool,
    /// The reports left to send at their interval, where a limit is set:
    /// those its owner sent count, those it could not send do not.
    left: Option<u64>,
}

impl Reports {
    /// Reports every `interval` from `start`, the first one interval after
    /// it, `limit` of them at most, each NTP timestamp `ntp_base` plus the
    /// time since the origin.
    pub(crate) fn new(
        interval: Duration,
        cname: String,
        limit: Option<u64>,
        ntp_base: NtpTime,
        start: Duration,
    ) -> Self {
        Self {
            interval,
            cname,
            ntp_base,
            next_at: start.saturating_add(interval),
            sent_since_last: false,
            sent_since_previous: false,
            left: limit,
        }
    }

    /// Whether every report the limit allows was sent at its interval.
    pub(crate) fn exhausted(&self) -> bool {
        self.left == Some(0)
    }

    /// A report due at its interval was sent.
    pub(crate) fn sent(&mut self) {
        self.left = self.left.map(|left| left.saturating_sub(1));
    }

    /// The instant the next report is due.
    pub(crate) const fn next_at(&self) -> Duration {
        self.next_at
    }

    /// An RTP packet was sent.
    pub(crate) fn note_rtp(&mut self) {
        self.sent_since_last = true;
    }

    /// A new numbering began: a report is an SR once its SSRC sent RTP.
    pub(crate) fn restarted(&mut self) {
        self.sent_since_last = false;
        self.sent_since_previous = false;
    }

    /// The report due at `now`, with `blocks`, its first 31 kept, and a BYE
    /// of the numbering's SSRC when `goodbye`; the next one is due an interval
    /// after this one's due time, or after `now` when the shell fell that far
    /// behind.
    pub(crate) fn report(
        &mut self,
        now: Duration,
        numbering: &Numbering,
        blocks: &[ReportBlock],
        goodbye: bool,
    ) -> Result<Vec<u8>, WriteError> {
        let sender = self.sent_since_last || self.sent_since_previous;
        self.sent_since_previous = self.sent_since_last;
        self.sent_since_last = false;
        let following = self.next_at.saturating_add(self.interval);
        self.next_at = if following > now { following } else { now.saturating_add(self.interval) };
        let blocks = blocks.get(..MAX_BLOCKS).unwrap_or(blocks);
        let ssrc = numbering.ssrc();
        let mut buf = vec![0; COMPOUND_MAX];
        let mut written = if sender {
            let info = SenderInfo {
                ntp: ntp_at(self.ntp_base, now),
                rtp_timestamp: numbering.timestamp_at(ticks_floor(now)),
                packet_count: numbering.packets(),
                octet_count: numbering.octets(),
            };
            write_sender_report(ssrc, &info, blocks, &mut buf)?
        } else {
            write_receiver_report(ssrc, blocks, &mut buf)?
        };
        written = written.saturating_add(write_cname(ssrc, &self.cname, rest(&mut buf, written))?);
        if goodbye {
            written = written.saturating_add(write_bye(&[ssrc], None, rest(&mut buf, written))?);
        }
        buf.truncate(written);
        Ok(buf)
    }
}

/// The bytes of `buf` after the first `written`.
fn rest(buf: &mut [u8], written: usize) -> &mut [u8] {
    buf.get_mut(written..).unwrap_or_default()
}

/// The NTP timestamp `base` plus `elapsed` (RFC 3550 §4): with `base` zero,
/// the time since the origin, the relative timestamp §6.4.1 allows a sender
/// with no wallclock.
pub fn ntp_at(base: NtpTime, elapsed: Duration) -> NtpTime {
    let fraction = (u64::from(elapsed.subsec_nanos()) << 32) / 1_000_000_000;
    let (fraction, carry) = base.fraction.overflowing_add(low32(fraction));
    let seconds =
        base.seconds.wrapping_add(low32(elapsed.as_secs())).wrapping_add(u32::from(carry));
    NtpTime { seconds, fraction }
}
