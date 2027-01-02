//! rtp-wire: RTP and RTCP on the wire, pure.
//!
//! - **Reading** borrows the datagram and allocates nothing.
//!   [`RtpPacket::parse`] reads the fixed header, the CSRC list, the header
//!   extension and the payload with its padding removed (RFC 3550 §5.1,
//!   §5.3.1); [`RtpPacket::parse_opaque`] leaves the padding in it, as a
//!   protected packet needs (RFC 3711 §3.1). [`rtcp::packets`] walks a
//!   compound RTCP packet (RFC 3550 §6.1) and [`rtcp::RtcpPacket::view`]
//!   reads an SR, RR, SDES or BYE body; any
//!   other type is its type, count and body. [`TelephoneEvent::parse_all`]
//!   reads the RFC 4733 payload. Every length is checked against the bytes left
//!   before it is used, and an error names what was short or inconsistent.
//! - **Writing** goes into a caller's buffer, `&mut [u8]`, and answers the
//!   length written or [`WriteError`]: a short buffer is refused, never
//!   overrun, and a send path reuses one buffer with no allocation per
//!   packet.
//! - **Numbers that wrap** are types of their own. [`Seq`] and [`Timestamp`]
//!   compare and subtract by serial arithmetic only (RFC 1982); neither
//!   implements `Ord` or a `Sub` to a plain integer. [`SeqTracker`] gives
//!   each sequence number its [`ExtendedSeq`] (RFC 3550 appendix A.1) and
//!   counts the [`Reception`] a report block carries (appendix A.3); [`Jitter`]
//!   estimates a source's interarrival jitter (appendix A.8).
//! - [`demux`] tells RTP from RTCP on one port (RFC 5761 §4).
//!
//! No input panics: the crate indexes nothing, and clippy's
//! `arithmetic_side_effects` is denied, so every addition, subtraction and
//! multiplication is checked, wrapping or saturating by name; the plain
//! operators left cannot overflow: a shift, a division or a remainder by a
//! constant.

#![cfg_attr(
    not(test),
    deny(
        clippy::arithmetic_side_effects,
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::iter_over_hash_type,
        clippy::panic,
        clippy::string_slice,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::unwrap_used
    )
)]

mod cursor;
mod demux;
mod event;
mod extended;
mod ids;
mod jitter;
mod out;
mod reception;
pub mod rtcp;
mod rtp;
mod rtp_write;
mod serial;

pub use demux::{demux, Demux};
pub use event::{EventError, TelephoneEvent, EVENT_BLOCK_LEN, MAX_VOLUME};
pub use extended::{Arrival, ExtendedSeq, SeqLimits, SeqTracker};
pub use ids::{PayloadType, Ssrc};
pub use jitter::Jitter;
pub use out::WriteError;
pub use reception::Reception;
pub use rtp::{Extension, RtpError, RtpPacket, FIXED_HEADER_LEN};
pub use rtp_write::RtpHeader;
pub use serial::{Seq, Timestamp};
