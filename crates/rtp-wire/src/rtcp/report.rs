//! The sender and receiver reports (RFC 3550 §6.4): the reporter, the
//! sender information of an SR, the report blocks, and the profile-specific
//! extension after them.

use crate::cursor::Reader;
use crate::ids::Ssrc;
use crate::rtcp::{packet_type, RtcpError};
use crate::serial::Timestamp;

/// The bytes of a report block (RFC 3550 §6.4.1).
pub(crate) const REPORT_BLOCK_LEN: usize = 24;

/// The largest cumulative loss the field's 24 signed bits state (RFC 3550
/// §6.4.1); appendix A.3 clamps a larger loss to it.
pub const MAX_CUMULATIVE_LOST: i32 = 0x7f_ffff;

/// The smallest cumulative loss, more duplicates than losses, the field
/// states; appendix A.3 clamps a smaller one to it.
pub const MIN_CUMULATIVE_LOST: i32 = -0x80_0000;

/// A 64-bit NTP timestamp (RFC 3550 §4): whole seconds since 1900 and the
/// fraction of a second in units of 2^-32 s.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NtpTime {
    pub seconds: u32,
    pub fraction: u32,
}

impl NtpTime {
    /// The middle 32 bits, the low 16 of the seconds over the high 16 of
    /// the fraction: a receiver's last SR field (LSR, RFC 3550 §6.4.1).
    pub const fn middle(self) -> u32 {
        let [_, _, s2, s3] = self.seconds.to_be_bytes();
        let [f0, f1, _, _] = self.fraction.to_be_bytes();
        u32::from_be_bytes([s2, s3, f0, f1])
    }
}

/// The sender information of an SR (RFC 3550 §6.4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SenderInfo {
    pub ntp: NtpTime,
    pub rtp_timestamp: Timestamp,
    pub packet_count: u32,
    pub octet_count: u32,
}

/// One report block of an SR or RR (RFC 3550 §6.4.1), about the source
/// `ssrc`. `cumulative_lost` is the field's 24 signed bits, in
/// [`MIN_CUMULATIVE_LOST`]`..=`[`MAX_CUMULATIVE_LOST`] when read; a writer
/// clamps a value past them (appendix A.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReportBlock {
    pub ssrc: Ssrc,
    pub fraction_lost: u8,
    pub cumulative_lost: i32,
    pub extended_highest_seq: u32,
    pub jitter: u32,
    pub last_sr: u32,
    pub delay_since_last_sr: u32,
}

impl ReportBlock {
    fn read(b: &[u8; REPORT_BLOCK_LEN]) -> Self {
        let [s0, s1, s2, s3, fraction_lost, c0, c1, c2, h0, h1, h2, h3, j0, j1, j2, j3, l0, l1, l2, l3, d0, d1, d2, d3] =
            *b;
        let sign = if c0 & 0x80 == 0 { 0 } else { 0xff };
        Self {
            ssrc: Ssrc::new(u32::from_be_bytes([s0, s1, s2, s3])),
            fraction_lost,
            cumulative_lost: i32::from_be_bytes([sign, c0, c1, c2]),
            extended_highest_seq: u32::from_be_bytes([h0, h1, h2, h3]),
            jitter: u32::from_be_bytes([j0, j1, j2, j3]),
            last_sr: u32::from_be_bytes([l0, l1, l2, l3]),
            delay_since_last_sr: u32::from_be_bytes([d0, d1, d2, d3]),
        }
    }

    /// The cumulative loss field's 3 octets, the loss clamped to the 24
    /// signed bits (RFC 3550 appendix A.3).
    pub(crate) fn cumulative_lost_field(self) -> [u8; 3] {
        let [_, c0, c1, c2] =
            self.cumulative_lost.clamp(MIN_CUMULATIVE_LOST, MAX_CUMULATIVE_LOST).to_be_bytes();
        [c0, c1, c2]
    }
}

/// The body of an SR (RFC 3550 §6.4.1), borrowed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SenderReport<'a> {
    ssrc: Ssrc,
    sender: SenderInfo,
    blocks: &'a [[u8; REPORT_BLOCK_LEN]],
    extension: &'a [u8],
}

impl<'a> SenderReport<'a> {
    /// The sender, whose SSRC the packet reports from.
    pub const fn ssrc(&self) -> Ssrc {
        self.ssrc
    }

    pub const fn sender(&self) -> SenderInfo {
        self.sender
    }

    /// The report blocks, as many as the report count states.
    pub fn reports(&self) -> impl ExactSizeIterator<Item = ReportBlock> + 'a {
        self.blocks.iter().map(ReportBlock::read)
    }

    /// The profile-specific extension after the report blocks (RFC 3550
    /// §6.4.1), empty when there is none.
    pub const fn extension(&self) -> &'a [u8] {
        self.extension
    }
}

/// The body of an RR (RFC 3550 §6.4.2), borrowed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceiverReport<'a> {
    ssrc: Ssrc,
    blocks: &'a [[u8; REPORT_BLOCK_LEN]],
    extension: &'a [u8],
}

impl<'a> ReceiverReport<'a> {
    /// The receiver, whose SSRC the packet reports from.
    pub const fn ssrc(&self) -> Ssrc {
        self.ssrc
    }

    /// The report blocks, as many as the report count states.
    pub fn reports(&self) -> impl ExactSizeIterator<Item = ReportBlock> + 'a {
        self.blocks.iter().map(ReportBlock::read)
    }

    /// The profile-specific extension after the report blocks (RFC 3550
    /// §6.4.2), empty when there is none.
    pub const fn extension(&self) -> &'a [u8] {
        self.extension
    }
}

/// The SR body `body` with `count` report blocks.
pub(crate) fn sender_report(count: u8, body: &[u8]) -> Result<SenderReport<'_>, RtcpError> {
    let short = RtcpError::ShortReport { packet_type: packet_type::SR, available: body.len() };
    let mut r = Reader::new(body);
    let [x0, x1, x2, x3, n0, n1, n2, n3, f0, f1, f2, f3, t0, t1, t2, t3, p0, p1, p2, p3, o0, o1, o2, o3] =
        r.array().ok_or(short)?;
    let sender = SenderInfo {
        ntp: NtpTime {
            seconds: u32::from_be_bytes([n0, n1, n2, n3]),
            fraction: u32::from_be_bytes([f0, f1, f2, f3]),
        },
        rtp_timestamp: Timestamp::new(u32::from_be_bytes([t0, t1, t2, t3])),
        packet_count: u32::from_be_bytes([p0, p1, p2, p3]),
        octet_count: u32::from_be_bytes([o0, o1, o2, o3]),
    };
    let blocks = blocks(&mut r, count)?;
    Ok(SenderReport {
        ssrc: Ssrc::new(u32::from_be_bytes([x0, x1, x2, x3])),
        sender,
        blocks,
        extension: r.rest(),
    })
}

/// The RR body `body` with `count` report blocks.
pub(crate) fn receiver_report(count: u8, body: &[u8]) -> Result<ReceiverReport<'_>, RtcpError> {
    let mut r = Reader::new(body);
    let ssrc = r
        .u32()
        .ok_or(RtcpError::ShortReport { packet_type: packet_type::RR, available: body.len() })?;
    let blocks = blocks(&mut r, count)?;
    Ok(ReceiverReport { ssrc: Ssrc::new(ssrc), blocks, extension: r.rest() })
}

fn blocks<'a>(r: &mut Reader<'a>, count: u8) -> Result<&'a [[u8; REPORT_BLOCK_LEN]], RtcpError> {
    r.records::<REPORT_BLOCK_LEN>(usize::from(count))
        .ok_or(RtcpError::ReportsPastEnd { count, available: r.len() })
}
