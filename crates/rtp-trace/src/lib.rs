//! rtp-trace: the media plane of a trace, pure.
//!
//! - [`Seen::read`] keeps of an RTP or RTCP datagram what a trace needs and
//!   no more: the RTP header fields `rtp-wire` reads, the payload's length,
//!   the packet types and sender of an RTCP compound, and a [`PayloadHash`]
//!   in place of the payload. [`Seen::of`] keeps of any datagram between
//!   media endpoints what `read` reads, else its length and hash.
//! - A [`MediaRecord`] is one datagram of a trace: the trace's stamp and
//!   instant of its send, its source and destination, what [`Seen`] kept of
//!   it, and its [`Fate`]. It is `Copy` and holds no heap data, so a
//!   recorder keeps one per packet with no allocation of its own.
//! - A [`MediaTrace`] holds a run's or a capture's records in stamp order
//!   and the positions of each [`Flow`]'s, so a query by flow reads that
//!   flow alone.
//! - A [`StreamView`] is one RTP flow as one stream: its first and last
//!   instant, its counts, its payload types and its [`StreamEvent`]s. It
//!   names no harness or capture type: a ladder draws it, a capture reader
//!   produces it, the media rules read it.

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

mod hash;
mod record;
mod seen;
mod stream;
mod trace;

pub use hash::PayloadHash;
pub use record::{Fate, Flow, MediaRecord};
pub use seen::{Packet, RtcpFields, RtcpTypes, RtpFields, Seen};
pub use stream::{StreamEvent, StreamEventKind, StreamOptions, StreamView, DEFAULT_GAP_MS};
pub use trace::MediaTrace;
