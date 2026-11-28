//! The RTCP packets written (RFC 3550 §6.4 to §6.6) into a caller's buffer,
//! one packet per call, version 2, no padding. A compound packet is the
//! packets written one after the other into the rest of the buffer.

use crate::ids::Ssrc;
use crate::out::{Out, WriteError};
use crate::rtcp::{packet_type, ReportBlock, SenderInfo, MAX_COUNT};
use crate::rtp::VERSION_2;

/// The SDES item type of a CNAME (RFC 3550 §6.5.1).
const CNAME: u8 = 1;

/// The 32-bit words of a report block.
const REPORT_BLOCK_WORDS: u16 = 6;

/// An SR from `ssrc` with its sender information and up to 31 report
/// blocks (RFC 3550 §6.4.1), written at the front of `buf`; its length.
pub fn write_sender_report(
    ssrc: Ssrc,
    sender: &SenderInfo,
    reports: &[ReportBlock],
    buf: &mut [u8],
) -> Result<usize, WriteError> {
    let count = count_of(reports.len(), WriteError::TooManyReportBlocks)?;
    let words = u16::from(count).saturating_add(1).saturating_mul(REPORT_BLOCK_WORDS);
    let mut out = packet(buf, count, packet_type::SR, words)?;
    out.u32(ssrc.get())?;
    out.u32(sender.ntp.seconds)?;
    out.u32(sender.ntp.fraction)?;
    out.u32(sender.rtp_timestamp.get())?;
    out.u32(sender.packet_count)?;
    out.u32(sender.octet_count)?;
    for block in reports {
        report_block(&mut out, block)?;
    }
    out.finish()
}

/// An RR from `ssrc` with up to 31 report blocks (RFC 3550 §6.4.2),
/// written at the front of `buf`; its length.
pub fn write_receiver_report(
    ssrc: Ssrc,
    reports: &[ReportBlock],
    buf: &mut [u8],
) -> Result<usize, WriteError> {
    let count = count_of(reports.len(), WriteError::TooManyReportBlocks)?;
    let words = u16::from(count).saturating_mul(REPORT_BLOCK_WORDS).saturating_add(1);
    let mut out = packet(buf, count, packet_type::RR, words)?;
    out.u32(ssrc.get())?;
    for block in reports {
        report_block(&mut out, block)?;
    }
    out.finish()
}

/// An SDES of one chunk, `ssrc` and its CNAME item of up to 255 bytes
/// (RFC 3550 §6.5.1), written at the front of `buf`; its length.
pub fn write_cname(ssrc: Ssrc, cname: &str, buf: &mut [u8]) -> Result<usize, WriteError> {
    let length = text_length(cname)?;
    let item_end = usize::from(length).saturating_add(6);
    let words = u16::from(length).saturating_add(7).div_ceil(4);
    let mut out = packet(buf, 1, packet_type::SDES, words)?;
    out.u32(ssrc.get())?;
    out.u8(CNAME)?;
    out.u8(length)?;
    out.bytes(cname.as_bytes())?;
    out.zeros(usize::from(words).saturating_mul(4).saturating_sub(item_end))?;
    out.finish()
}

/// A BYE of up to 31 `sources` and, when given, a `reason` of up to 255
/// bytes (RFC 3550 §6.6), written at the front of `buf`; its length.
pub fn write_bye(
    sources: &[Ssrc],
    reason: Option<&str>,
    buf: &mut [u8],
) -> Result<usize, WriteError> {
    let count = count_of(sources.len(), WriteError::TooManySources)?;
    let reason = reason.map(|text| text_length(text).map(|length| (text, length))).transpose()?;
    let reason_words =
        reason.map_or(0, |(_, length)| u16::from(length).saturating_add(1).div_ceil(4));
    let mut out =
        packet(buf, count, packet_type::BYE, u16::from(count).saturating_add(reason_words))?;
    for source in sources {
        out.u32(source.get())?;
    }
    if let Some((text, length)) = reason {
        out.u8(length)?;
        out.bytes(text.as_bytes())?;
        let used = usize::from(length).saturating_add(1);
        out.zeros(usize::from(reason_words).saturating_mul(4).saturating_sub(used))?;
    }
    out.finish()
}

/// A writer of a packet of `words` 32-bit words after its header, the
/// header written.
fn packet(buf: &mut [u8], count: u8, packet_type: u8, words: u16) -> Result<Out<'_>, WriteError> {
    let mut out = Out::sized(buf, usize::from(words).saturating_add(1).saturating_mul(4))?;
    out.u8(VERSION_2 | count)?;
    out.u8(packet_type)?;
    out.u16(words)?;
    Ok(out)
}

/// `len` as a 5-bit count, or `refused`.
fn count_of(len: usize, refused: fn(usize) -> WriteError) -> Result<u8, WriteError> {
    u8::try_from(len).ok().filter(|n| usize::from(*n) <= MAX_COUNT).ok_or(refused(len))
}

/// The length octet of `text`, up to 255.
fn text_length(text: &str) -> Result<u8, WriteError> {
    u8::try_from(text.len()).map_err(|_| WriteError::TextTooLong(text.len()))
}

fn report_block(out: &mut Out<'_>, block: &ReportBlock) -> Result<(), WriteError> {
    out.u32(block.ssrc.get())?;
    out.u8(block.fraction_lost)?;
    out.bytes(&block.cumulative_lost_field())?;
    out.u32(block.extended_highest_seq)?;
    out.u32(block.jitter)?;
    out.u32(block.last_sr)?;
    out.u32(block.delay_since_last_sr)
}
